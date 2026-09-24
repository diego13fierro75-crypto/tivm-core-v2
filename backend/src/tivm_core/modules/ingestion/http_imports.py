"""API tenant-scoped I2/I3/I4 de import, preview, resolución y publicación."""

from datetime import datetime
from typing import Annotated, Any, Literal
from urllib.parse import quote
from uuid import UUID

import sqlalchemy as sa
from fastapi import (
    APIRouter,
    Cookie,
    Depends,
    File,
    Form,
    Header,
    HTTPException,
    Query,
    Response,
    UploadFile,
)
from sqlalchemy.orm import Session

from tivm_core.core.config import Settings, get_settings
from tivm_core.db.session import get_db_session
from tivm_core.modules.iam.http_auth import NO_STORE_HEADERS, SESSION_COOKIE_NAME
from tivm_core.modules.iam.http_tenants import require_capability
from tivm_core.modules.iam.session_tokens import digest_token
from tivm_core.modules.iam.tenant_access import TenantAccessContext, record_platform_action
from tivm_core.modules.ingestion import (
    asset_resolution_service,
    classification_review_service,
    historical_comparison_service,
    import_act_service,
    intake_service,
    known_contract_processing,
    profile_service,
    publication_service,
    quarantine_service,
    scanner_report_service,
    tenant_mapping_service,
)
from tivm_core.modules.ingestion import json_import_service as service
from tivm_core.modules.ingestion import service as ingestion_service
from tivm_core.modules.ingestion.artifact_detection import (
    ArtifactDetectionError,
    detect_artifact,
)
from tivm_core.modules.ingestion.csv_dispatch import CsvSourceContext, run_csv_dry_run
from tivm_core.modules.ingestion.greenbone_gvm_xml import GreenboneXmlError
from tivm_core.modules.ingestion.http_models import (
    ApproveImportRequest,
    AssetResolutionCountsResponse,
    AssetResolutionRecordResponse,
    CancelImportRequest,
    ClassificationReviewItemResponse,
    ClassificationReviewListResponse,
    CreateDefaultImportSourceRequest,
    HistoricalComparisonCountsResponse,
    HistoricalComparisonRecordResponse,
    HistoricalComparisonResponse,
    ImportActResponse,
    ImportApprovalResponse,
    ImportBatchResponse,
    ImportIntakeResponse,
    ImportListResponse,
    ImportReconciliationResponse,
    IntakeArtifactResponse,
    IntakeFormatPolicyResponse,
    IntakePolicyResponse,
    MappingActionRequest,
    MappingActivationResponse,
    MappingContextResponse,
    MappingDryRunIssueResponse,
    MappingDryRunResponse,
    OpenvasDryRunResponse,
    OpenvasPublicationResponse,
    OpenvasPublishedRowResponse,
    OpenvasSourceListResponse,
    OpenvasSourceResponse,
    PrepareHistoricalComparisonRequest,
    ProcessImportRequest,
    ProcessImportResponse,
    ProfileFieldListResponse,
    ProfileFieldResponse,
    ProfileRunResponse,
    ProfileSummaryResponse,
    PublicationCountsResponse,
    PublicationRecordResponse,
    PublishImportRequest,
    PublishImportResponse,
    QuarantineImportOriginResponse,
    QuarantineImportRecordEvidenceResponse,
    QuarantineImportRecordListResponse,
    QuarantineImportRecordResponse,
    QuarantineImportSourceResponse,
    ResolveAssetsRequest,
    ResolveAssetsResponse,
    ResolveClassificationReviewRequest,
    ResolveClassificationReviewResponse,
    RetireMappingRequest,
    SaveTenantMappingRequest,
    ScannerReportAssetResponse,
    ScannerReportDetailResponse,
    ScannerReportEvidenceCountsResponse,
    ScannerReportIssueSummaryResponse,
    ScannerReportListResponse,
    ScannerReportServiceContextResponse,
    ScannerReportSeverityCountsResponse,
    ScannerReportSummaryResponse,
    ScannerReportTechnicalContextResponse,
    SelectImportSourceRequest,
    SourceAvailabilityResponse,
    SourceCandidateListResponse,
    SourceCandidateResponse,
    SourceListResponse,
    StagingIssueListResponse,
    StagingIssueResponse,
    StagingRecordListResponse,
    StagingRecordPreviewResponse,
    StartProfileRequest,
    TechnicalAccountingResponse,
    TechnicalPreviewResponse,
    TenantMappingResponse,
)
from tivm_core.modules.ingestion.multiscanner_csv import OPENVAS_CSV_V1
from tivm_core.modules.ingestion.openvas_models import OpenvasPublication
from tivm_core.modules.ingestion.openvas_persistence import (
    AuthenticatedOpenvasContext,
    OpenvasCustodyMetadata,
    persist_openvas_csv,
)
from tivm_core.modules.ingestion.openvas_publication import (
    get_openvas_publication,
    publish_openvas_snapshot,
)
from tivm_core.modules.ingestion.service import IngestionError
from tivm_core.modules.ingestion.storage import (
    ArtifactStorageError,
    ArtifactTooLarge,
    LocalArtifactStorage,
)
from tivm_core.modules.ingestion.universal_models import TechnicalSnapshotV2
from tivm_core.modules.source_management.models import SourceContract, SourceInstance

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}", tags=["imports"])
DatabaseSession = Annotated[Session, Depends(get_db_session, scope="function")]
SettingsDependency = Annotated[Settings, Depends(get_settings)]
CorrelationId = Annotated[UUID, Header(alias="X-Correlation-ID")]
ReadAccess = Annotated[TenantAccessContext, Depends(require_capability("imports.read"))]
EvidenceAccess = Annotated[
    TenantAccessContext, Depends(require_capability("vulnerabilities.evidence.read"))
]
UploadAccess = Annotated[TenantAccessContext, Depends(require_capability("imports.upload"))]
MappingAccess = Annotated[
    TenantAccessContext, Depends(require_capability("imports.mapping.manage"))
]
PublishAccess = Annotated[TenantAccessContext, Depends(require_capability("imports.publish"))]
ReconcileAccess = Annotated[TenantAccessContext, Depends(require_capability("imports.reconcile"))]
OriginalDownloadAccess = Annotated[
    TenantAccessContext, Depends(require_capability("imports.original.download"))
]
SessionCookie = Annotated[str | None, Cookie(alias=SESSION_COOKIE_NAME)]


def _openvas_error(code: str, status_code: int = 409) -> HTTPException:
    return HTTPException(status_code, {"code": code}, headers=NO_STORE_HEADERS)


def _openvas_schema_guard(db: Session) -> None:
    try:
        ready = db.scalar(
            sa.text(
                "SELECT to_regclass('ingestion.openvas_publications') IS NOT NULL "
                "AND to_regclass('ingestion.openvas_observation_lineage') IS NOT NULL "
                "AND to_regclass('asset.openvas_contextual_bindings') IS NOT NULL "
                "AND to_regclass('knowledge.openvas_definitions') IS NOT NULL "
                "AND to_regprocedure('source.is_openvas_csv_contract_enabled_v1(uuid)') "
                "IS NOT NULL"
            )
        )
    except Exception as exc:
        raise _openvas_error("OPENVAS_SCHEMA_UNAVAILABLE", 503) from exc
    if not ready:
        raise _openvas_error("OPENVAS_SCHEMA_UNAVAILABLE", 503)


def _openvas_source(db: Session, access: TenantAccessContext, source_id: UUID) -> SourceInstance:
    source = db.scalar(
        sa.select(SourceInstance)
        .join(SourceContract, SourceContract.id == SourceInstance.source_contract_id)
        .where(
            SourceInstance.tenant_id == access.tenant_id,
            SourceInstance.id == source_id,
            SourceInstance.status == "ACTIVE",
            SourceContract.status == "ACTIVE",
            SourceContract.format_kind == "CSV",
            SourceContract.parser_key == "openvas-csv",
            SourceContract.descriptor_hash == OPENVAS_CSV_V1.descriptor_sha256,
            sa.func.source.is_openvas_csv_contract_enabled_v1(SourceContract.id).is_(True),
        )
    )
    if source is None:
        raise _openvas_error("OPENVAS_SOURCE_UNAVAILABLE")
    return source


def _openvas_result_response(
    db: Session, access: TenantAccessContext, batch_id: UUID
) -> OpenvasPublicationResponse:
    publication = db.scalar(
        sa.select(OpenvasPublication).where(
            OpenvasPublication.tenant_id == access.tenant_id,
            OpenvasPublication.batch_id == batch_id,
        )
    )
    if publication is None:
        raise _openvas_error("OPENVAS_PUBLICATION_NOT_FOUND", 404)
    snapshot = db.scalar(
        sa.select(TechnicalSnapshotV2).where(
            TechnicalSnapshotV2.tenant_id == access.tenant_id,
            TechnicalSnapshotV2.id == publication.snapshot_id,
        )
    )
    result = get_openvas_publication(db, access, publication.snapshot_id)
    if snapshot is None or result is None:
        raise _openvas_error("OPENVAS_PUBLICATION_INCOMPLETE", 503)
    return OpenvasPublicationResponse(
        contract_key="OPENVAS_CSV_V1",
        contract_version=1,
        batch_id=batch_id,
        snapshot_id=snapshot.id,
        snapshot_state=snapshot.state,
        logical_records=snapshot.total_records,
        staging_records=snapshot.total_records,
        canonical_records=snapshot.canonical_records,
        processable_records=snapshot.processable_records,
        not_processable_records=snapshot.not_processable_records,
        issue_count=sum(result.issue_counts.values()),
        issue_code_counts=result.issue_counts,
        actionable_count=publication.actionable_count,
        informational_count=publication.informational_count,
        assets_created=publication.assets_created,
        assets_reused=publication.assets_reused,
        definitions_created=publication.definitions_created,
        definitions_reused=publication.definitions_reused,
        findings_created=publication.findings_created,
        findings_reused=publication.findings_reused,
        observations_created=publication.observations_created,
        observations_reused=publication.observations_reused,
        duplicate_count=publication.duplicate_count,
        not_published_count=publication.not_published_count,
        state=publication.state,
        rows=tuple(
            OpenvasPublishedRowResponse(
                staging_record_id=row.staging_record_id,
                asset_id=row.asset_id,
                finding_id=row.finding_id,
                observation_id=row.observation_id,
                classification=row.classification,
                finding_type=row.finding_type,
                replay_state=row.replay_state,
            )
            for row in result.rows
        ),
    )


def _import_act(item: Any) -> ImportActResponse:
    return ImportActResponse.model_validate(item, from_attributes=True)


def _present(payload: dict[str, object], name: str) -> object | None:
    value = payload.get(name)
    if isinstance(value, dict) and value.get("state") == "PRESENT":
        return value.get("value")
    return value if not isinstance(value, dict) else None


def _quarantine_import_record(row: Any) -> QuarantineImportRecordResponse:
    item = row.StagingRecord
    payload = item.normalized_payload if isinstance(item.normalized_payload, dict) else {}
    title = _present(payload, "reported_title") or _present(payload, "plugin_name")
    description = _present(payload, "description") or _present(payload, "reported_description")
    identifiers: list[str] = []
    for identifier in payload.get("observed_asset_identifiers", []):
        if not isinstance(identifier, dict):
            continue
        value = identifier.get("value")
        if isinstance(value, dict) and value.get("state") == "PRESENT":
            value = value.get("value")
        if isinstance(value, str) and value.strip():
            identifiers.append(value.strip())
    return QuarantineImportRecordResponse(
        id=item.id,
        record_sequence=item.record_sequence,
        raw_locator=item.raw_locator,
        source_record_id=item.source_record_id,
        source_occurrence_id=item.source_occurrence_id,
        title=str(title) if title is not None else None,
        description=str(description) if description is not None else None,
        validation_state=item.validation_state,
        resolution_state=item.resolution_state,
        publication_state=item.publication_state,
        final_disposition=item.final_disposition,
        resolved_asset_id=item.resolved_asset_id,
        resolved_asset_name=row.asset_display_name,
        resolved_asset_type=row.asset_type,
        issue_severity=row.issue_severity,
        issue_code=row.issue_code,
        issue_message=row.issue_message,
        issue_field=row.issue_field,
        issue_details=row.issue_details or {},
        created_at=item.created_at,
        updated_at=item.updated_at,
        source=QuarantineImportSourceResponse(
            display_name=row.source_display_name or row.source_code or "Fuente no identificada",
            code=row.source_code or "NO_IDENTIFICADA",
            namespace=row.source_namespace or "no-reportado",
            source_instance_id=row.source_instance_id,
        ),
        origin=QuarantineImportOriginResponse(
            import_id=item.batch_id,
            artifact_id=row.artifact_id,
            original_filename=row.original_filename,
        ),
        received_asset_identifiers=tuple(identifiers),
        parser=payload.get("parser") if isinstance(payload.get("parser"), str) else None,
        mapping=payload.get("mapping") if isinstance(payload.get("mapping"), str) else None,
    )


def _error(exc: Exception) -> HTTPException:
    if isinstance(exc, ingestion_service.IngestionNotFound):
        return HTTPException(status_code=404, detail="Not found", headers=NO_STORE_HEADERS)
    if isinstance(exc, ingestion_service.CancelledImportReupload):
        return HTTPException(
            status_code=409,
            detail={"code": "CANCELLED_IMPORT_REUPLOAD_BLOCKED"},
            headers=NO_STORE_HEADERS,
        )
    if ingestion_service.is_published_import_violation(exc):
        return HTTPException(
            status_code=409,
            detail={"code": "OPENVAS_IMPORT_ALREADY_PUBLISHED"},
            headers=NO_STORE_HEADERS,
        )
    if isinstance(exc, scanner_report_service.ScannerReportIntegrityError):
        return HTTPException(
            status_code=409,
            detail={"code": exc.code, "import_id": str(exc.import_id)},
            headers=NO_STORE_HEADERS,
        )
    if isinstance(
        exc,
        (
            ingestion_service.CorrelationConflict,
            ingestion_service.InvalidBatchTransition,
            ingestion_service.IngestionVersionConflict,
        ),
    ):
        return HTTPException(status_code=409, detail="Conflict", headers=NO_STORE_HEADERS)
    if isinstance(exc, ingestion_service.InvalidIngestionInput):
        return HTTPException(status_code=422, detail="Invalid request", headers=NO_STORE_HEADERS)
    if isinstance(exc, GreenboneXmlError):
        return HTTPException(
            status_code=422, detail="Invalid XML artifact", headers=NO_STORE_HEADERS
        )
    return HTTPException(status_code=503, detail="Service unavailable", headers=NO_STORE_HEADERS)


def _batch(item: Any, *, replay: bool = False) -> ImportBatchResponse:
    return ImportBatchResponse(
        id=item.id,
        state=item.state,
        source_instance_id=item.source_instance_id,
        source_contract_id=item.source_contract_id,
        processing_generation=item.processing_generation,
        total_records=item.total_records,
        parsed_records=item.parsed_records,
        valid_records=item.valid_records,
        invalid_records=item.invalid_records,
        unresolved_records=item.unresolved_records,
        ambiguous_records=item.ambiguous_records,
        conflict_records=item.conflict_records,
        quarantined_records=item.quarantined_records,
        ready_records=item.ready_records,
        published_records=item.published_records,
        duplicate_records=item.duplicate_records,
        cancelled_records=item.cancelled_records,
        last_error_code=item.last_error_code,
        created_at=item.created_at,
        updated_at=item.updated_at,
        completed_at=item.completed_at,
        version_no=item.version_no,
        replay=replay,
    )


def _intake(result: intake_service.IntakeResult) -> ImportIntakeResponse:
    batch = result.batch
    artifact = result.artifact
    if artifact.status == "QUARANTINED":
        processing_path = "QUARANTINED"
        next_action = "NONE"
    elif batch.state == "AWAITING_SOURCE_SELECTION":
        processing_path = "SOURCE_SELECTION_REQUIRED"
        next_action = "SELECT_SOURCE"
    elif batch.state == "AWAITING_MAPPING":
        processing_path = "MAPPING_REQUIRED"
        next_action = "AWAIT_MAPPING"
    elif batch.state == "PROFILED":
        processing_path = "PROFILED"
        next_action = "PROCESS"
    elif batch.state == "TECHNICAL_PREVIEW_READY":
        processing_path = "TECHNICAL_PREVIEW_READY"
        next_action = "RESOLVE_ASSETS"
    elif batch.state == "ASSET_RESOLUTION_COMPLETED":
        processing_path = "ASSET_RESOLUTION_COMPLETED"
        next_action = "PREPARE_COMPARISON"
    elif batch.state == "HISTORICAL_COMPARISON_READY":
        processing_path = "HISTORICAL_COMPARISON_READY"
        next_action = "APPROVE"
    elif batch.state == "READY_TO_PUBLISH":
        processing_path = "READY_TO_PUBLISH"
        next_action = "PUBLISH"
    elif batch.state in {
        "RECEIVED",
        "PROFILING",
        "PARSING",
        "PARSED",
        "VALIDATING",
        "VALIDATED",
        "RESOLVING_ASSETS",
        "PUBLISHING",
        "PUBLICATION_INTERRUPTED",
    }:
        processing_path = str(batch.state)
        next_action = "WAIT"
    elif batch.state in {
        "COMPLETED",
        "COMPLETED_WITH_QUARANTINE",
        "FAILED_BEFORE_PUBLISH",
        "CANCELLED_BEFORE_PUBLISH",
    }:
        processing_path = str(batch.state)
        next_action = "NONE"
    elif batch.source_contract_id is None:
        processing_path = "PROFILING_ONLY"
        next_action = "PROFILE"
    else:
        processing_path = "KNOWN_CONTRACT"
        next_action = "PROFILE"
    return ImportIntakeResponse(
        id=batch.id,
        state=batch.state,
        version_no=batch.version_no,
        artifact=IntakeArtifactResponse(
            id=artifact.id,
            original_filename=artifact.original_filename,
            byte_size=artifact.byte_size,
            sha256=artifact.sha256.hex(),
            declared_media_type=artifact.declared_media_type,
            detected_media_type=artifact.detected_media_type,
            detected_format_kind=artifact.detected_format_kind,
            detection_outcome=artifact.detection_outcome,
            detected_profile_key=artifact.detected_profile_key,
            detected_profile_version=artifact.detected_profile_version,
            status=artifact.status,
            quarantine_reason=artifact.quarantine_reason,
            received_at=artifact.received_at,
        ),
        source_contract_id=batch.source_contract_id,
        source_instance_id=batch.source_instance_id,
        source_selection_method=batch.source_selection_method,
        processing_path=processing_path,
        next_action=next_action,
        original_download_available=True,
        replay=result.replay,
    )


def _profile_run(item: Any, batch: Any, *, replay: bool = False) -> ProfileRunResponse:
    return ProfileRunResponse(
        id=item.id,
        import_id=item.batch_id,
        run_sequence=item.run_sequence,
        state=item.state,
        batch_state=batch.state,
        format_kind=item.format_kind,
        structure_kind=item.structure_kind,
        profiler_key=item.profiler_key,
        profiler_version=item.profiler_version,
        record_count=item.record_count,
        field_count=item.field_count,
        value_count=item.value_count,
        warning_count=item.warning_count,
        error_count=item.error_count,
        summary=item.summary,
        safe_error_code=item.safe_error_code,
        started_at=item.started_at,
        finished_at=item.finished_at,
        version_no=item.version_no,
        replay=replay,
    )


def _tenant_mapping(item: Any) -> TenantMappingResponse:
    return TenantMappingResponse(
        id=item.id,
        source_contract_id=item.source_contract_id,
        format_kind=item.format_kind,
        structural_signature_version=item.structural_signature_version,
        structural_signature_sha256=item.structural_signature_sha256.hex(),
        mapping_key=item.mapping_key,
        version=item.version,
        descriptor_schema_version=item.descriptor_schema_version,
        descriptor=item.descriptor,
        descriptor_sha256=item.descriptor_sha256.hex(),
        normalized_schema_version=item.normalized_schema_version,
        status=item.status,
        created_at=item.created_at,
        updated_at=item.updated_at,
        activated_at=item.activated_at,
        retired_at=item.retired_at,
        version_no=item.version_no,
    )


def _dry_run(item: tenant_mapping_service.DryRunResult) -> MappingDryRunResponse:
    return MappingDryRunResponse(
        sampled=item.sampled,
        valid=item.valid,
        invalid=item.invalid,
        warning_count=item.warning_count,
        error_count=item.error_count,
        record_count=item.record_count,
        issues=tuple(
            MappingDryRunIssueResponse(
                code=code,
                field_path=field_path,
                safe_message=safe_message,
                severity="WARNING" if warning else "ERROR",
            )
            for code, field_path, safe_message, warning in item.issues
        ),
    )


def _historical_comparison(
    view: historical_comparison_service.ComparisonView,
) -> HistoricalComparisonResponse:
    item = view.comparison
    return HistoricalComparisonResponse(
        id=item.id,
        import_id=item.batch_id,
        technical_snapshot_id=item.technical_snapshot_id,
        snapshot_sha256=item.snapshot_sha256.hex(),
        comparison_sha256=item.comparison_sha256.hex(),
        state=view.batch.state,
        version_no=view.batch.version_no,
        counts=HistoricalComparisonCountsResponse.model_validate(view.counts, from_attributes=True),
        records=tuple(
            HistoricalComparisonRecordResponse.model_validate(record, from_attributes=True)
            for record in view.records
        ),
    )


def _preview(payload: dict[str, object]) -> dict[str, object]:
    if payload.get("schema_version") == 2:
        references = payload.get("references")
        cves: list[str] = []
        reference_namespaces: dict[str, int] = {}
        if isinstance(references, list):
            for item in references:
                if not isinstance(item, dict):
                    continue
                kind = item.get("identifier_type")
                namespace = item.get("namespace")
                value = item.get("normalized_value")
                if kind == "CVE" and isinstance(value, str):
                    cves.append(value)
                elif kind == "ADVISORY" and isinstance(namespace, str):
                    reference_namespaces[namespace] = reference_namespaces.get(namespace, 0) + 1
        flags = payload.get("evidence_sensitivity_flags")
        sensitive = False
        if isinstance(flags, dict):
            sensitive = any(
                flags.get(key) is True
                for key in (
                    "credentials",
                    "command_output",
                    "long_banner_or_raw_response",
                    "internal_url",
                    "internal_path",
                )
            )
        allowed = (
            "source_record_id",
            "source_occurrence_id",
            "source_asset_id",
            "observed_asset_identifiers",
            "reported_title",
            "reported_severity",
            "normalized_technical_severity_candidate",
            "finding_type_candidate",
            "plugin_id",
            "plugin_name",
            "plugin_family",
            "cvss_base_score",
            "cvss_vector",
            "cvss_version",
            "cvss_source",
            "qod_value",
            "qod_type",
            "service_context",
            "solution_type",
            "description_policy",
            "parser_key",
            "parser_version",
            "mapping_version",
            "normalized_contract_version",
            "parser_error",
        )
        preview = {key: payload[key] for key in allowed if key in payload}
        preview["cves"] = sorted(set(cves))
        preview["cve_count"] = len(set(cves))
        preview["reference_count"] = len(references) if isinstance(references, list) else 0
        preview["reference_namespaces"] = dict(sorted(reference_namespaces.items()))
        preview["sensitive_evidence"] = sensitive
        preview["evidence_sanitized"] = (
            isinstance(flags, dict) and flags.get("redaction_applied") is True
        )
        return preview
    allowed = (
        "source_record_id",
        "source_occurrence_id",
        "source_asset_id",
        "observed_asset_identifiers",
        "reported_title",
        "reported_severity",
        "normalized_technical_severity_candidate",
        "finding_type_candidate",
        "plugin_id",
        "plugin_name",
        "service_context",
        "parser_key",
        "parser_version",
        "mapping_version",
        "normalized_contract_version",
        "parser_error",
    )
    preview = {key: payload[key] for key in allowed if key in payload}
    references = payload.get("references")
    cves: list[str] = []
    if isinstance(references, list):
        for item in references:
            if not isinstance(item, dict):
                continue
            kind = item.get("identifier_type")
            value = item.get("normalized_value")
            if kind == "CVE" and isinstance(value, str):
                cves.append(value)
    preview["cves"] = sorted(set(cves))
    preview["cve_count"] = len(set(cves))
    preview["sensitive_evidence"] = False
    preview["evidence_sanitized"] = False
    return preview


def _scanner_severities(item: Any) -> ScannerReportSeverityCountsResponse:
    return ScannerReportSeverityCountsResponse.model_validate(item, from_attributes=True)


def _scanner_summary(item: Any) -> ScannerReportSummaryResponse:
    return ScannerReportSummaryResponse(
        import_id=item.import_id,
        original_filename=item.original_filename,
        source_code=item.source_code,
        source_display_name=item.source_display_name,
        requested_by_display_name=item.requested_by_display_name,
        status=item.status,
        created_at=item.created_at,
        completed_at=item.completed_at,
        total_records=item.total_records,
        valid_records=item.valid_records,
        rejected_records=item.rejected_records,
        published_records=item.published_records,
        quarantined_records=item.quarantined_records,
        unresolved_records=item.unresolved_records,
        ambiguous_records=item.ambiguous_records,
        conflict_records=item.conflict_records,
        cancelled_records=item.cancelled_records,
        resolved_assets_count=item.resolved_assets_count,
        severity_counts=_scanner_severities(item.severity_counts),
        records_with_cve=item.records_with_cve,
        records_without_cve=item.records_without_cve,
        distinct_cve_count=item.distinct_cve_count,
        sensitive_evidence_records=item.sensitive_evidence_records,
        unsafe_url_not_promoted_count=item.unsafe_url_not_promoted_count,
        informational_records=item.informational_records,
        new_records=item.new_records,
        reobserved_records=item.reobserved_records,
        evidence_variant_records=item.evidence_variant_records,
        duplicate_records=item.duplicate_records,
        not_processable_records=item.not_processable_records,
        findings_published_count=item.findings_published_count,
        act_available=item.act_available,
        integrity_error_code=getattr(item, "integrity_error_code", None),
    )


def _scanner_detail(item: Any) -> ScannerReportDetailResponse:
    return ScannerReportDetailResponse(
        summary=_scanner_summary(item.summary),
        technical_context=ScannerReportTechnicalContextResponse.model_validate(
            item.technical_context, from_attributes=True
        ),
        evidence_sensitivity_counts=ScannerReportEvidenceCountsResponse.model_validate(
            item.evidence_sensitivity_counts, from_attributes=True
        ),
        assets=tuple(
            ScannerReportAssetResponse(
                resolved_asset_id=asset.resolved_asset_id,
                display_name=asset.display_name,
                preferred_display_name=asset.preferred_display_name,
                source_asset_ids=asset.source_asset_ids,
                observed_ips=asset.observed_ips,
                observed_hostnames=asset.observed_hostnames,
                service_contexts=tuple(
                    ScannerReportServiceContextResponse.model_validate(
                        context, from_attributes=True
                    )
                    for context in asset.service_contexts
                ),
                severity_counts=_scanner_severities(asset.severity_counts),
                published_findings_count=asset.published_findings_count,
                new_count=asset.new_count,
                reobserved_count=asset.reobserved_count,
                informational_count=asset.informational_count,
            )
            for asset in item.assets
        ),
        issues=tuple(
            ScannerReportIssueSummaryResponse.model_validate(issue, from_attributes=True)
            for issue in item.issues
        ),
        messages=item.messages,
    )


@router.get("/scanner-reports", response_model=ScannerReportListResponse)
def scanner_reports(
    response: Response,
    db: DatabaseSession,
    access: ReadAccess,
    cursor: str | None = None,
    status_group: Literal["ALL", "IN_PROGRESS", "COMPLETED", "CANCELLED"] = "ALL",
    limit: Annotated[int, Query(ge=1, le=scanner_report_service.MAX_PAGE_SIZE)] = 50,
) -> ScannerReportListResponse:
    try:
        page = scanner_report_service.list_scanner_reports(
            db,
            access,
            cursor=cursor,
            limit=limit,
            status_group=status_group,
        )
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return ScannerReportListResponse(
        items=tuple(_scanner_summary(item) for item in page.items),
        next_cursor=page.next_cursor,
    )


@router.get("/scanner-reports/{import_id}", response_model=ScannerReportDetailResponse)
def scanner_report_detail(
    import_id: UUID,
    response: Response,
    db: DatabaseSession,
    access: ReadAccess,
) -> ScannerReportDetailResponse:
    try:
        item = scanner_report_service.get_scanner_report(db, access, import_id)
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _scanner_detail(item)


@router.post("/imports/{import_id}/act", response_model=ImportActResponse)
def generate_import_act(
    import_id: UUID,
    response: Response,
    db: DatabaseSession,
    settings: SettingsDependency,
    access: PublishAccess,
    _correlation_id: CorrelationId,
) -> ImportActResponse:
    try:
        item = import_act_service.ensure_import_act(
            db, access, import_id, artifact_storage_root=settings.artifact_storage_dir
        )
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _import_act(item)


@router.get("/imports/{import_id}/act", response_model=ImportActResponse)
def import_act_metadata(
    import_id: UUID,
    response: Response,
    db: DatabaseSession,
    access: ReadAccess,
) -> ImportActResponse:
    try:
        item = import_act_service.get_import_act(db, access, import_id)
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _import_act(item)


@router.get("/imports/{import_id}/act/download")
def import_act_download(
    import_id: UUID,
    db: DatabaseSession,
    settings: SettingsDependency,
    access: OriginalDownloadAccess,
) -> Response:
    try:
        metadata, payload = import_act_service.download_import_act(
            db, access, import_id, artifact_storage_root=settings.artifact_storage_dir
        )
    except Exception as exc:
        raise _error(exc) from exc
    return Response(
        content=payload,
        media_type="application/pdf",
        headers={
            **NO_STORE_HEADERS,
            "Content-Disposition": f'attachment; filename="acta-importacion-{import_id}-v2.pdf"',
            "X-Content-Type-Options": "nosniff",
            "Content-Length": str(metadata.byte_size),
            "X-Content-SHA256": metadata.sha256,
        },
    )


@router.get("/sources", response_model=SourceListResponse)
def sources(response: Response, db: DatabaseSession, access: ReadAccess) -> SourceListResponse:
    try:
        items = service.list_available_sources(db, access)
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return SourceListResponse(
        items=tuple(
            SourceAvailabilityResponse(
                source_system_id=item.source_system.id,
                source_code=item.source_system.code,
                source_display_name=item.source_system.display_name,
                source_contract_id=item.source_contract.id,
                contract_code=item.source_contract.contract_code,
                contract_version=item.source_contract.contract_version,
                format_kind=item.source_contract.format_kind,
                parser_key=item.source_contract.parser_key,
                parser_version=item.source_contract.parser_version,
                mapping_version=item.mapping_version.version,
                source_instance_id=(item.source_instance.id if item.source_instance else None),
                namespace=(item.source_instance.namespace if item.source_instance else None),
            )
            for item in items
        )
    )


@router.get("/imports", response_model=ImportListResponse)
def imports(
    response: Response,
    db: DatabaseSession,
    access: ReadAccess,
    cursor: str | None = None,
    limit: Annotated[int, Query(ge=1, le=service.MAX_PAGE_SIZE)] = 50,
) -> ImportListResponse:
    try:
        page = service.list_imports(db, access, cursor=cursor, limit=limit)
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return ImportListResponse(
        items=tuple(_batch(item) for item in page.items), next_cursor=page.next_cursor
    )


@router.get("/imports/intake-policy", response_model=IntakePolicyResponse)
def intake_policy(
    response: Response, settings: SettingsDependency, access: UploadAccess
) -> IntakePolicyResponse:
    del access
    response.headers.update(NO_STORE_HEADERS)
    return IntakePolicyResponse(
        maximum_bytes=settings.artifact_upload_max_bytes,
        formats=(
            IntakeFormatPolicyResponse(
                format_kind="JSON", extensions=(".json",), intake_status="ACCEPTED"
            ),
            IntakeFormatPolicyResponse(
                format_kind="XML", extensions=(".xml",), intake_status="ACCEPTED"
            ),
            IntakeFormatPolicyResponse(
                format_kind="CSV", extensions=(".csv", ".tsv"), intake_status="PROFILING_ONLY"
            ),
            IntakeFormatPolicyResponse(
                format_kind="XLSX", extensions=(".xlsx",), intake_status="PROFILING_ONLY"
            ),
            IntakeFormatPolicyResponse(
                format_kind="XLS",
                extensions=(".xls",),
                intake_status="REJECTED",
                safe_code="XLS_SUPPORT_NOT_ENABLED",
            ),
        ),
    )


@router.post("/imports", response_model=ImportIntakeResponse, status_code=201)
def upload_import(
    response: Response,
    db: DatabaseSession,
    access: UploadAccess,
    settings: SettingsDependency,
    correlation_id: CorrelationId,
    artifact: Annotated[UploadFile, File()],
) -> ImportIntakeResponse:
    storage = LocalArtifactStorage(
        settings.artifact_storage_dir, maximum_bytes=settings.artifact_upload_max_bytes
    )
    filename = artifact.filename or "artifact"
    try:
        staged = storage.stage(
            artifact.file,
            declared_media_type=artifact.content_type,
            original_filename=filename,
            format_kind=None,
        )
    except ArtifactTooLarge as exc:
        raise HTTPException(
            status_code=413, detail="Artifact too large", headers=NO_STORE_HEADERS
        ) from exc
    except ArtifactStorageError as exc:
        raise HTTPException(
            status_code=503, detail="Service unavailable", headers=NO_STORE_HEADERS
        ) from exc
    try:
        detection = detect_artifact(staged.temporary_path, filename)
        result = intake_service.create_intake(
            db,
            access,
            staged=staged,
            detection=detection,
            storage=storage,
            original_filename=filename,
            declared_media_type=artifact.content_type,
            correlation_id=correlation_id,
        )
    except ArtifactDetectionError as exc:
        storage.discard(staged)
        raise HTTPException(
            status_code=415,
            detail={"code": exc.code, "message": exc.safe_message},
            headers=NO_STORE_HEADERS,
        ) from exc
    except IngestionError as exc:
        storage.discard(staged)
        raise _error(exc) from exc
    except Exception as exc:
        storage.discard(staged)
        raise _error(exc) from exc
    if result.replay:
        storage.discard(staged)
    response.headers.update(NO_STORE_HEADERS)
    return _intake(result)


@router.get("/imports/{import_id}/intake", response_model=ImportIntakeResponse)
def import_intake_detail(
    import_id: UUID, response: Response, db: DatabaseSession, access: ReadAccess
) -> ImportIntakeResponse:
    try:
        result = intake_service.get_intake(db, access, import_id)
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _intake(result)


@router.post("/imports/{import_id}/profile", response_model=ProfileRunResponse)
def start_import_profile(
    import_id: UUID,
    payload: StartProfileRequest,
    response: Response,
    db: DatabaseSession,
    access: UploadAccess,
    settings: SettingsDependency,
    correlation_id: CorrelationId,
) -> ProfileRunResponse:
    storage = LocalArtifactStorage(
        settings.artifact_storage_dir, maximum_bytes=settings.artifact_upload_max_bytes
    )
    try:
        result = profile_service.profile_import(
            db,
            access,
            import_id=import_id,
            expected_version=payload.expected_version,
            correlation_id=correlation_id,
            storage=storage,
        )
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _profile_run(result.run, result.batch, replay=result.replay)


@router.get("/imports/{import_id}/profile", response_model=ProfileRunResponse)
def import_profile(
    import_id: UUID, response: Response, db: DatabaseSession, access: ReadAccess
) -> ProfileRunResponse:
    try:
        result = profile_service.get_profile_run(db, access, import_id)
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _profile_run(result.run, result.batch)


@router.get("/imports/{import_id}/profile/summary", response_model=ProfileSummaryResponse)
def import_profile_summary(
    import_id: UUID, response: Response, db: DatabaseSession, access: ReadAccess
) -> ProfileSummaryResponse:
    try:
        summary = profile_service.get_profile_summary(db, access, import_id)
        batch = service.get_import(db, access, import_id)
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return ProfileSummaryResponse(
        profile=_profile_run(summary.run, batch),
        absence_count=summary.absence_count,
        invalid_count=summary.invalid_count,
        issue_info_count=summary.issue_info_count,
        issue_warning_count=summary.issue_warning_count,
        issue_error_count=summary.issue_error_count,
    )


@router.get("/imports/{import_id}/mapping", response_model=MappingContextResponse)
def import_mapping_context(
    import_id: UUID, response: Response, db: DatabaseSession, access: ReadAccess
) -> MappingContextResponse:
    try:
        context = tenant_mapping_service.get_mapping_context(db, access, import_id)
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return MappingContextResponse(
        import_id=context.batch.id,
        batch_state=context.batch.state,
        batch_version=context.batch.version_no,
        source_contract_id=context.batch.source_contract_id,
        source_instance_id=context.batch.source_instance_id,
        mapping=(_tenant_mapping(context.mapping) if context.mapping is not None else None),
        exact_signature_reused=(context.mapping is not None and context.mapping.status == "ACTIVE"),
        can_process=(
            context.batch.state == "PROFILED"
            and context.mapping is not None
            and context.mapping.status == "ACTIVE"
            and context.batch.source_instance_id is not None
        ),
    )


@router.put("/imports/{import_id}/mapping", response_model=TenantMappingResponse)
def save_import_mapping(
    import_id: UUID,
    payload: SaveTenantMappingRequest,
    response: Response,
    db: DatabaseSession,
    access: MappingAccess,
    correlation_id: CorrelationId,
) -> TenantMappingResponse:
    del correlation_id
    try:
        mapping = tenant_mapping_service.save_draft(
            db,
            access,
            import_id=import_id,
            expected_batch_version=payload.expected_batch_version,
            mapping_key=payload.mapping_key,
            normalized_schema_version=payload.normalized_schema_version,
            descriptor_payload=payload.descriptor,
            mapping_id=payload.mapping_id,
            expected_mapping_version=payload.expected_mapping_version,
        )
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _tenant_mapping(mapping)


@router.post(
    "/imports/{import_id}/mapping/{mapping_id}/validate",
    response_model=MappingDryRunResponse,
)
def validate_import_mapping(
    import_id: UUID,
    mapping_id: UUID,
    response: Response,
    db: DatabaseSession,
    access: MappingAccess,
    settings: SettingsDependency,
    correlation_id: CorrelationId,
) -> MappingDryRunResponse:
    del correlation_id
    storage = LocalArtifactStorage(
        settings.artifact_storage_dir, maximum_bytes=settings.artifact_upload_max_bytes
    )
    try:
        result = tenant_mapping_service.dry_run_mapping(
            db,
            access,
            import_id=import_id,
            mapping_id=mapping_id,
            storage=storage,
        )
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _dry_run(result)


@router.post(
    "/imports/{import_id}/mapping/{mapping_id}/activate",
    response_model=MappingActivationResponse,
)
def activate_import_mapping(
    import_id: UUID,
    mapping_id: UUID,
    payload: MappingActionRequest,
    response: Response,
    db: DatabaseSession,
    access: MappingAccess,
    settings: SettingsDependency,
    correlation_id: CorrelationId,
) -> MappingActivationResponse:
    del correlation_id
    storage = LocalArtifactStorage(
        settings.artifact_storage_dir, maximum_bytes=settings.artifact_upload_max_bytes
    )
    try:
        mapping, dry_run, batch = tenant_mapping_service.activate_mapping(
            db,
            access,
            import_id=import_id,
            mapping_id=mapping_id,
            expected_batch_version=payload.expected_batch_version,
            expected_mapping_version=payload.expected_mapping_version,
            storage=storage,
        )
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return MappingActivationResponse(
        mapping=_tenant_mapping(mapping),
        dry_run=_dry_run(dry_run),
        import_state=batch.state,
        import_version=batch.version_no,
    )


@router.post("/mappings/{mapping_id}/retire", response_model=TenantMappingResponse)
def retire_import_mapping(
    mapping_id: UUID,
    payload: RetireMappingRequest,
    response: Response,
    db: DatabaseSession,
    access: MappingAccess,
    correlation_id: CorrelationId,
) -> TenantMappingResponse:
    del correlation_id
    try:
        mapping = tenant_mapping_service.retire_mapping(
            db,
            access,
            mapping_id=mapping_id,
            expected_mapping_version=payload.expected_mapping_version,
        )
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _tenant_mapping(mapping)


@router.post("/imports/{import_id}/process", response_model=ProcessImportResponse)
def process_import(
    import_id: UUID,
    payload: ProcessImportRequest,
    response: Response,
    db: DatabaseSession,
    access: UploadAccess,
    settings: SettingsDependency,
    correlation_id: CorrelationId,
) -> ProcessImportResponse:
    storage = LocalArtifactStorage(
        settings.artifact_storage_dir, maximum_bytes=settings.artifact_upload_max_bytes
    )
    try:
        result = known_contract_processing.process_import(
            db,
            access,
            import_id=import_id,
            expected_version=payload.expected_version,
            correlation_id=correlation_id,
            storage=storage,
            maximum_records=settings.artifact_import_max_records,
        )
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    if result.safe_error_code == "ARTIFACT_INTEGRITY_FAILED":
        response.status_code = 409
    elif result.safe_error_code is not None:
        response.status_code = 422
    return ProcessImportResponse(
        import_id=result.batch.id,
        state=result.batch.state,
        version_no=result.batch.version_no,
        parser_run_id=(result.parser_run.id if result.parser_run is not None else None),
        parser_state=(result.parser_run.state if result.parser_run is not None else None),
        safe_error_code=result.safe_error_code,
        replay=result.replay,
    )


@router.get(
    "/imports/{import_id}/classification-reviews",
    response_model=ClassificationReviewListResponse,
)
def classification_reviews(
    import_id: UUID,
    response: Response,
    db: DatabaseSession,
    access: ReadAccess,
) -> ClassificationReviewListResponse:
    try:
        result = classification_review_service.list_classification_reviews(db, access, import_id)
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return ClassificationReviewListResponse(
        import_id=result.import_id,
        batch_state=result.batch_state,
        batch_version_no=result.batch_version_no,
        pending_count=result.pending_count,
        items=tuple(
            ClassificationReviewItemResponse.model_validate(item, from_attributes=True)
            for item in result.items
        ),
    )


@router.put(
    "/imports/{import_id}/classification-reviews/{review_id}",
    response_model=ResolveClassificationReviewResponse,
)
def resolve_classification_review(
    import_id: UUID,
    review_id: UUID,
    payload: ResolveClassificationReviewRequest,
    response: Response,
    db: DatabaseSession,
    access: PublishAccess,
    correlation_id: CorrelationId,
) -> ResolveClassificationReviewResponse:
    try:
        result = classification_review_service.resolve_classification_review(
            db,
            access,
            import_id=import_id,
            review_id=review_id,
            final_classification=payload.final_classification,
            reason=payload.reason,
            expected_batch_version=payload.expected_batch_version,
            expected_review_version=payload.expected_review_version,
            correlation_id=correlation_id,
        )
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return ResolveClassificationReviewResponse(
        import_id=result.batch.id,
        batch_state=result.batch.state,
        batch_version_no=result.batch.version_no,
        pending_count=result.pending_count,
        review=ClassificationReviewItemResponse.model_validate(result.review, from_attributes=True),
        snapshot_id=result.snapshot.id if result.snapshot is not None else None,
        replay=result.replay,
    )


@router.get("/imports/{import_id}/technical-preview", response_model=TechnicalPreviewResponse)
def import_technical_preview(
    import_id: UUID,
    response: Response,
    db: DatabaseSession,
    access: ReadAccess,
) -> TechnicalPreviewResponse:
    try:
        preview = known_contract_processing.get_technical_preview(db, access, import_id)
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return TechnicalPreviewResponse(
        import_id=preview.batch.id,
        state=preview.batch.state,
        version_no=preview.batch.version_no,
        parser_run_id=preview.parser_run.id,
        records_read=preview.records_read,
        valid_records=preview.valid_records,
        rejected_records=preview.rejected_records,
        not_processable_records=preview.not_processable_records,
        informational_records=preview.informational_records,
        warning_count=preview.warning_count,
        error_count=preview.error_count,
        sensitive_evidence_records=preview.sensitive_evidence_records,
        sanitized_evidence_records=preview.sanitized_evidence_records,
        severity_counts=preview.severity_counts,
        accounting=TechnicalAccountingResponse.model_validate(
            preview.accounting, from_attributes=True
        ),
        snapshot_id=(preview.snapshot.id if preview.snapshot is not None else None),
        snapshot_state=(preview.snapshot.state if preview.snapshot is not None else None),
        snapshot_sha256=(
            preview.snapshot.snapshot_sha256.hex() if preview.snapshot is not None else None
        ),
        mapping_version_id=(
            preview.snapshot.mapping_version_id if preview.snapshot is not None else None
        ),
        tenant_mapping_version_id=(
            preview.snapshot.tenant_mapping_version_id if preview.snapshot is not None else None
        ),
        normalization_key=(
            preview.snapshot.normalization_key if preview.snapshot is not None else None
        ),
        normalization_version=(
            preview.snapshot.normalization_version if preview.snapshot is not None else None
        ),
    )


@router.get("/imports/{import_id}/profile/fields", response_model=ProfileFieldListResponse)
def import_profile_fields(
    import_id: UUID,
    response: Response,
    db: DatabaseSession,
    access: ReadAccess,
    cursor: str | None = None,
    limit: Annotated[int, Query(ge=1, le=profile_service.MAX_PAGE_SIZE)] = 50,
) -> ProfileFieldListResponse:
    try:
        page = profile_service.list_profile_fields(
            db, access, import_id, cursor=cursor, limit=limit
        )
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return ProfileFieldListResponse(
        items=tuple(
            ProfileFieldResponse(
                id=item.id,
                field_sequence=item.field_sequence,
                scope=item.scope,
                field_path=item.field_path,
                source_name=item.source_name,
                ordinal=item.ordinal,
                field_kind=item.field_kind,
                inferred_type=item.inferred_type,
                requiredness=item.requiredness,
                total_count=item.total_count,
                present_count=item.present_count,
                null_count=item.null_count,
                empty_count=item.empty_count,
                whitespace_count=item.whitespace_count,
                not_applicable_count=item.not_applicable_count,
                na_count=item.na_count,
                none_count=item.none_count,
                textual_null_count=item.textual_null_count,
                missing_count=item.missing_count,
                unknown_count=item.unknown_count,
                invalid_count=item.invalid_count,
                distinct_count=item.distinct_count,
                distinct_count_is_exact=item.distinct_count_is_exact,
                min_cardinality=item.min_cardinality,
                max_cardinality=item.max_cardinality,
                type_counts=item.type_counts,
                safe_examples=tuple(str(value) for value in item.safe_examples),
            )
            for item in page.items
        ),
        next_cursor=page.next_cursor,
    )


@router.get("/imports/{import_id}/profile/issues", response_model=StagingIssueListResponse)
def import_profile_issues(
    import_id: UUID,
    response: Response,
    db: DatabaseSession,
    access: ReadAccess,
    cursor: str | None = None,
    limit: Annotated[int, Query(ge=1, le=profile_service.MAX_PAGE_SIZE)] = 50,
) -> StagingIssueListResponse:
    try:
        page = profile_service.list_profile_issues(
            db, access, import_id, cursor=cursor, limit=limit
        )
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return StagingIssueListResponse(
        items=tuple(
            StagingIssueResponse(
                id=item.id,
                staging_record_id=item.staging_record_id,
                phase=item.phase,
                issue_code=item.issue_code,
                severity=item.severity,
                field_path=item.field_path,
                safe_message=item.safe_message,
                disposition_effect=item.disposition_effect,
                occurred_at=item.occurred_at,
            )
            for item in page.items
        ),
        next_cursor=page.next_cursor,
    )


@router.get("/imports/{import_id}/source-candidates", response_model=SourceCandidateListResponse)
def import_source_candidates(
    import_id: UUID, response: Response, db: DatabaseSession, access: ReadAccess
) -> SourceCandidateListResponse:
    try:
        candidates = intake_service.list_source_candidates(db, access, import_id)
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return SourceCandidateListResponse(
        detected_source_code=candidates.source_code,
        detected_source_display_name=candidates.source_display_name,
        can_create_default=candidates.can_create_default,
        items=tuple(
            SourceCandidateResponse.model_validate(candidate, from_attributes=True)
            for candidate in candidates.items
        ),
    )


@router.post("/imports/{import_id}/source-instance", response_model=ImportBatchResponse)
def create_default_import_source(
    import_id: UUID,
    payload: CreateDefaultImportSourceRequest,
    response: Response,
    db: DatabaseSession,
    access: UploadAccess,
    correlation_id: CorrelationId,
    session_token: SessionCookie = None,
) -> ImportBatchResponse:
    try:
        result = intake_service.create_default_source_and_select(
            db,
            access,
            import_id=import_id,
            expected_version=payload.expected_version,
            correlation_id=correlation_id,
        )
        if result.source_created and not result.replay and session_token is not None:
            record_platform_action(
                db.connection(),
                session_token,
                tenant_id=access.tenant_id,
                subject_id=result.source_instance_id,
                event_type="SOURCE_INSTANCE_CREATED",
                previous_status=None,
                new_status="ACTIVE",
                correlation_id=correlation_id,
            )
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _batch(result.batch, replay=result.replay)


@router.post("/imports/{import_id}/source-selection", response_model=ImportBatchResponse)
def select_import_source(
    import_id: UUID,
    payload: SelectImportSourceRequest,
    response: Response,
    db: DatabaseSession,
    access: UploadAccess,
    correlation_id: CorrelationId,
) -> ImportBatchResponse:
    try:
        batch, replay = intake_service.select_source(
            db,
            access,
            import_id=import_id,
            source_instance_id=payload.source_instance_id,
            expected_version=payload.expected_version,
            correlation_id=correlation_id,
            automatic_unique=payload.automatic_unique,
        )
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _batch(batch, replay=replay)


@router.get("/imports/{import_id}", response_model=ImportBatchResponse)
def import_detail(
    import_id: UUID, response: Response, db: DatabaseSession, access: ReadAccess
) -> ImportBatchResponse:
    try:
        item = service.get_import(db, access, import_id)
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _batch(item)


@router.get("/imports/{import_id}/original", response_class=Response)
def download_import_original(
    import_id: UUID,
    db: DatabaseSession,
    access: OriginalDownloadAccess,
    settings: SettingsDependency,
    correlation_id: CorrelationId,
) -> Response:
    storage = LocalArtifactStorage(
        settings.artifact_storage_dir, maximum_bytes=settings.artifact_upload_max_bytes
    )
    try:
        result = intake_service.issue_original_download(
            db,
            access,
            import_id=import_id,
            correlation_id=correlation_id,
            storage=storage,
        )
    except Exception as exc:
        raise _error(exc) from exc
    if result.integrity_failed:
        return Response(
            content='{"detail":"Artifact unavailable"}',
            status_code=409,
            media_type="application/json",
            headers=NO_STORE_HEADERS,
        )
    assert result.payload is not None
    fallback = (
        "".join(
            character
            for character in result.artifact.original_filename
            if character.isascii() and (character.isalnum() or character in "._-")
        )
        or "artifact"
    )
    encoded = quote(result.artifact.original_filename, safe="")
    return Response(
        content=result.payload,
        media_type="application/octet-stream",
        headers={
            **NO_STORE_HEADERS,
            "Content-Disposition": (
                f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}"
            ),
            "X-Content-Type-Options": "nosniff",
            "Content-Length": str(len(result.payload)),
        },
    )


@router.get("/imports/{import_id}/records", response_model=StagingRecordListResponse)
def import_records(
    import_id: UUID,
    response: Response,
    db: DatabaseSession,
    access: ReadAccess,
    cursor: str | None = None,
    limit: Annotated[int, Query(ge=1, le=service.MAX_PAGE_SIZE)] = 50,
) -> StagingRecordListResponse:
    try:
        page = service.list_records(db, access, import_id, cursor=cursor, limit=limit)
    except Exception as exc:
        raise _error(exc) from exc
    record_ids = tuple(item.id for item in page.items)
    audit = {}
    if record_ids:
        rows = db.execute(
            sa.text(
                """
SELECT DISTINCT ON (sr.id) sr.id,hcr.result,hcr.is_informational,
 issue.severity AS issue_severity,issue.issue_code,issue.safe_message
FROM ingestion.staging_records sr
LEFT JOIN ingestion.historical_comparison_records hcr
 ON hcr.tenant_id=sr.tenant_id AND hcr.batch_id=sr.batch_id AND hcr.staging_record_id=sr.id
LEFT JOIN ingestion.staging_issues issue
 ON issue.tenant_id=sr.tenant_id AND issue.batch_id=sr.batch_id AND issue.staging_record_id=sr.id
WHERE sr.tenant_id=:tenant_id AND sr.batch_id=:import_id AND sr.id=ANY(:record_ids)
ORDER BY sr.id,CASE issue.severity WHEN 'ERROR' THEN 1 WHEN 'WARNING' THEN 2 ELSE 3 END,
 issue.occurred_at,issue.id
"""
            ),
            {"tenant_id": access.tenant_id, "import_id": import_id, "record_ids": list(record_ids)},
        )
        audit = {row.id: row for row in rows}
    response.headers.update(NO_STORE_HEADERS)
    return StagingRecordListResponse(
        items=tuple(
            StagingRecordPreviewResponse(
                id=item.id,
                import_id=item.batch_id,
                record_sequence=item.record_sequence,
                validation_state=item.validation_state,
                resolution_state=item.resolution_state,
                publication_state=item.publication_state,
                final_disposition=item.final_disposition,
                resolved_asset_id=item.resolved_asset_id,
                source_record_id=item.source_record_id,
                source_occurrence_id=item.source_occurrence_id,
                comparison_result=(audit[item.id].result if item.id in audit else None),
                is_informational=(
                    bool(audit[item.id].is_informational) if item.id in audit else False
                ),
                safe_issue_severity=(audit[item.id].issue_severity if item.id in audit else None),
                safe_issue_code=(audit[item.id].issue_code if item.id in audit else None),
                safe_issue_message=(audit[item.id].safe_message if item.id in audit else None),
                preview=_preview(item.normalized_payload),
                created_at=item.created_at,
            )
            for item in page.items
        ),
        next_cursor=page.next_cursor,
    )


@router.get("/non-published-records", response_model=StagingRecordListResponse)
def non_published_import_records(
    response: Response,
    db: DatabaseSession,
    access: ReadAccess,
    cursor: str | None = None,
    limit: Annotated[int, Query(ge=1, le=service.MAX_PAGE_SIZE)] = 50,
) -> StagingRecordListResponse:
    """Expone evidencia segura ya contabilizada como NOT_PROCESSABLE."""
    try:
        page = service.list_non_published_records(db, access, cursor=cursor, limit=limit)
    except Exception as exc:
        raise _error(exc) from exc
    record_ids = tuple(item.id for item in page.items)
    audit = {}
    if record_ids:
        rows = db.execute(
            sa.text(
                """
SELECT DISTINCT ON (sr.id) sr.id,hcr.result,hcr.is_informational,
 issue.severity AS issue_severity,issue.issue_code,issue.safe_message
FROM ingestion.staging_records sr
JOIN ingestion.historical_comparison_records hcr
 ON hcr.tenant_id=sr.tenant_id AND hcr.batch_id=sr.batch_id AND hcr.staging_record_id=sr.id
LEFT JOIN ingestion.staging_issues issue
 ON issue.tenant_id=sr.tenant_id AND issue.batch_id=sr.batch_id AND issue.staging_record_id=sr.id
WHERE sr.tenant_id=:tenant_id AND sr.id=ANY(:record_ids) AND hcr.result='NOT_PROCESSABLE'
ORDER BY sr.id,CASE issue.severity WHEN 'ERROR' THEN 1 WHEN 'WARNING' THEN 2 ELSE 3 END,
 issue.occurred_at,issue.id
"""
            ),
            {"tenant_id": access.tenant_id, "record_ids": list(record_ids)},
        )
        audit = {row.id: row for row in rows}
    response.headers.update(NO_STORE_HEADERS)
    total = db.scalar(
        sa.text(
            """
SELECT count(*)
FROM ingestion.historical_comparison_records
WHERE tenant_id=:tenant_id AND result='NOT_PROCESSABLE'
"""
        ),
        {"tenant_id": access.tenant_id},
    )
    return StagingRecordListResponse(
        items=tuple(
            StagingRecordPreviewResponse(
                id=item.id,
                import_id=item.batch_id,
                record_sequence=item.record_sequence,
                validation_state=item.validation_state,
                resolution_state=item.resolution_state,
                publication_state=item.publication_state,
                final_disposition=item.final_disposition,
                resolved_asset_id=item.resolved_asset_id,
                source_record_id=item.source_record_id,
                source_occurrence_id=item.source_occurrence_id,
                comparison_result=audit[item.id].result,
                is_informational=bool(audit[item.id].is_informational),
                safe_issue_severity=audit[item.id].issue_severity,
                safe_issue_code=audit[item.id].issue_code,
                safe_issue_message=audit[item.id].safe_message,
                preview=_preview(item.normalized_payload),
                created_at=item.created_at,
            )
            for item in page.items
        ),
        next_cursor=page.next_cursor,
        total=int(total or 0),
    )


@router.get("/quarantine-import-records", response_model=QuarantineImportRecordListResponse)
def quarantine_import_records(
    response: Response,
    db: DatabaseSession,
    access: ReadAccess,
    search: Annotated[str | None, Query(min_length=1, max_length=200)] = None,
    source: Annotated[str | None, Query(min_length=1, max_length=200)] = None,
    status: Annotated[str | None, Query(min_length=1, max_length=32)] = None,
    received_from: datetime | None = None,
    received_to: datetime | None = None,
    asset_resolved: bool | None = None,
    import_id: UUID | None = None,
    reason: Annotated[str | None, Query(min_length=1, max_length=100)] = None,
    sort: Literal[
        "received_desc", "received_asc", "source_asc", "status_asc", "reason_asc"
    ] = "received_desc",
    cursor: str | None = None,
    limit: Annotated[int, Query(ge=1, le=quarantine_service.MAX_PAGE_SIZE)] = 50,
) -> QuarantineImportRecordListResponse:
    try:
        page = quarantine_service.list_records(
            db,
            access,
            search=search,
            source=source,
            status=status,
            received_from=received_from,
            received_to=received_to,
            asset_resolved=asset_resolved,
            import_id=import_id,
            reason=reason,
            sort=sort,
            cursor=cursor,
            limit=limit,
        )
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return QuarantineImportRecordListResponse(
        items=tuple(_quarantine_import_record(row) for row in page.items),
        next_cursor=page.next_cursor,
        total=page.total,
    )


@router.get(
    "/quarantine-import-records/{record_id}",
    response_model=QuarantineImportRecordResponse,
)
def quarantine_import_record_detail(
    record_id: UUID, response: Response, db: DatabaseSession, access: ReadAccess
) -> QuarantineImportRecordResponse:
    try:
        row = quarantine_service.get_record(db, access, record_id)
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _quarantine_import_record(row)


@router.get(
    "/quarantine-import-records/{record_id}/evidence",
    response_model=QuarantineImportRecordEvidenceResponse,
)
def quarantine_import_record_evidence(
    record_id: UUID, response: Response, db: DatabaseSession, access: EvidenceAccess
) -> QuarantineImportRecordEvidenceResponse:
    try:
        row = quarantine_service.get_record(db, access, record_id)
    except Exception as exc:
        raise _error(exc) from exc
    item = row.StagingRecord
    response.headers.update(NO_STORE_HEADERS)
    return QuarantineImportRecordEvidenceResponse(
        normalized_payload=item.normalized_payload,
        raw_record_sha256=item.raw_record_sha256.hex(),
    )


@router.get("/imports/{import_id}/issues", response_model=StagingIssueListResponse)
def import_issues(
    import_id: UUID,
    response: Response,
    db: DatabaseSession,
    access: ReadAccess,
    cursor: str | None = None,
    limit: Annotated[int, Query(ge=1, le=service.MAX_PAGE_SIZE)] = 50,
) -> StagingIssueListResponse:
    try:
        page = service.list_issues(db, access, import_id, cursor=cursor, limit=limit)
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return StagingIssueListResponse(
        items=tuple(
            StagingIssueResponse(
                id=item.id,
                staging_record_id=item.staging_record_id,
                phase=item.phase,
                issue_code=item.issue_code,
                severity=item.severity,
                field_path=item.field_path,
                safe_message=item.safe_message,
                disposition_effect=item.disposition_effect,
                occurred_at=item.occurred_at,
            )
            for item in page.items
        ),
        next_cursor=page.next_cursor,
    )


@router.post("/imports/{import_id}/cancel", response_model=ImportBatchResponse)
def cancel_import(
    import_id: UUID,
    payload: CancelImportRequest,
    response: Response,
    db: DatabaseSession,
    access: UploadAccess,
    correlation_id: CorrelationId,
) -> ImportBatchResponse:
    try:
        item, replay = service.cancel_import(
            db,
            access,
            import_id=import_id,
            correlation_id=correlation_id,
            reason=payload.reason,
        )
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _batch(item, replay=replay)


@router.post("/imports/{import_id}/resolve-assets", response_model=ResolveAssetsResponse)
def resolve_import_assets(
    import_id: UUID,
    payload: ResolveAssetsRequest,
    response: Response,
    db: DatabaseSession,
    access: UploadAccess,
    correlation_id: CorrelationId,
) -> ResolveAssetsResponse:
    try:
        result = asset_resolution_service.resolve_import_assets(
            db,
            access,
            import_id=import_id,
            expected_version=payload.expected_version,
            correlation_id=correlation_id,
        )
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return ResolveAssetsResponse(
        import_id=result.batch.id,
        previous_state=result.previous_state,
        current_state=result.batch.state,
        version_no=result.batch.version_no,
        counts=AssetResolutionCountsResponse.model_validate(result.counts, from_attributes=True),
        records=tuple(
            AssetResolutionRecordResponse.model_validate(item, from_attributes=True)
            for item in result.records
        ),
        replay=result.replay,
    )


@router.post(
    "/imports/{import_id}/historical-comparison",
    response_model=HistoricalComparisonResponse,
)
def prepare_historical_comparison(
    import_id: UUID,
    payload: PrepareHistoricalComparisonRequest,
    response: Response,
    db: DatabaseSession,
    access: ReconcileAccess,
    correlation_id: CorrelationId,
) -> HistoricalComparisonResponse:
    try:
        result = historical_comparison_service.prepare_historical_comparison(
            db,
            access,
            import_id=import_id,
            expected_version=payload.expected_version,
            correlation_id=correlation_id,
        )
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _historical_comparison(result)


@router.get(
    "/imports/{import_id}/historical-comparison",
    response_model=HistoricalComparisonResponse,
)
def historical_comparison(
    import_id: UUID,
    response: Response,
    db: DatabaseSession,
    access: ReadAccess,
) -> HistoricalComparisonResponse:
    try:
        result = historical_comparison_service.get_historical_comparison(db, access, import_id)
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _historical_comparison(result)


@router.post("/imports/{import_id}/approve", response_model=ImportApprovalResponse)
def approve_import(
    import_id: UUID,
    payload: ApproveImportRequest,
    response: Response,
    db: DatabaseSession,
    access: PublishAccess,
    correlation_id: CorrelationId,
) -> ImportApprovalResponse:
    try:
        result = historical_comparison_service.approve_import(
            db,
            access,
            import_id=import_id,
            comparison_id=payload.comparison_id,
            expected_version=payload.expected_version,
            accept_warnings=payload.accept_warnings,
            correlation_id=correlation_id,
        )
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return ImportApprovalResponse(
        id=result.approval.id,
        import_id=result.batch.id,
        comparison_id=result.approval.comparison_id,
        technical_snapshot_id=result.approval.technical_snapshot_id,
        approved_by_principal_id=result.approval.approved_by_principal_id,
        approved_at=result.approval.approved_at,
        warnings_accepted=result.approval.warnings_accepted,
        state=result.batch.state,
        version_no=result.batch.version_no,
        replay=result.replay,
    )


@router.post("/imports/{import_id}/publish", response_model=PublishImportResponse)
def publish_import(
    import_id: UUID,
    payload: PublishImportRequest,
    response: Response,
    db: DatabaseSession,
    access: PublishAccess,
    correlation_id: CorrelationId,
) -> PublishImportResponse:
    try:
        result = publication_service.publish_import(
            db,
            access,
            import_id=import_id,
            expected_version=payload.expected_version,
            correlation_id=correlation_id,
        )
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return PublishImportResponse(
        import_id=result.batch.id,
        previous_state=result.previous_state,
        current_state=result.batch.state,
        version_no=result.batch.version_no,
        replay=result.replay,
        counts=PublicationCountsResponse.model_validate(result.counts, from_attributes=True),
        records=tuple(
            PublicationRecordResponse.model_validate(item, from_attributes=True)
            for item in result.records
        ),
        reconciliation=ImportReconciliationResponse.model_validate(
            result.reconciliation, from_attributes=True
        ),
    )


@router.get("/imports/openvas/sources", response_model=OpenvasSourceListResponse)
def openvas_sources(
    response: Response, db: DatabaseSession, access: ReadAccess
) -> OpenvasSourceListResponse:
    _openvas_schema_guard(db)
    rows = db.scalars(
        sa.select(SourceInstance)
        .join(SourceContract, SourceContract.id == SourceInstance.source_contract_id)
        .where(
            SourceInstance.tenant_id == access.tenant_id,
            SourceInstance.status == "ACTIVE",
            SourceContract.status == "ACTIVE",
            SourceContract.descriptor_hash == OPENVAS_CSV_V1.descriptor_sha256,
            sa.func.source.is_openvas_csv_contract_enabled_v1(SourceContract.id).is_(True),
        )
        .order_by(SourceInstance.display_name, SourceInstance.id)
    )
    response.headers.update(NO_STORE_HEADERS)
    return OpenvasSourceListResponse(
        items=tuple(
            OpenvasSourceResponse(
                id=item.id, namespace=item.namespace, display_name=item.display_name
            )
            for item in rows
        )
    )


@router.post("/imports/openvas/dry-run", response_model=OpenvasDryRunResponse)
def openvas_dry_run(
    response: Response,
    db: DatabaseSession,
    access: UploadAccess,
    settings: SettingsDependency,
    artifact: Annotated[UploadFile, File()],
    source_instance_id: Annotated[UUID, Form()],
) -> OpenvasDryRunResponse:
    _openvas_schema_guard(db)
    source = _openvas_source(db, access, source_instance_id)
    content = artifact.file.read(settings.artifact_upload_max_bytes + 1)
    if len(content) > settings.artifact_upload_max_bytes:
        raise _openvas_error("OPENVAS_ARTIFACT_TOO_LARGE", 413)
    try:
        dispatch = run_csv_dry_run(
            content, source_context=CsvSourceContext(source.id, source.namespace)
        )
    except Exception as exc:
        raise _openvas_error("OPENVAS_INVALID_INPUT", 422) from exc
    summary = dispatch.summary
    matched = (
        dispatch.recognition.status == "MATCHED"
        and dispatch.recognition.contract_key == "OPENVAS_CSV_V1"
        and dispatch.validation_status == "ACCEPTED"
        and summary is not None
    )
    response.headers.update(NO_STORE_HEADERS)
    return OpenvasDryRunResponse(
        recognition_status=dispatch.recognition.status,
        contract_key=dispatch.recognition.contract_key,
        contract_version=1 if dispatch.recognition.contract_key == "OPENVAS_CSV_V1" else None,
        adapter_status=dispatch.validation_status,
        logical_records=summary.canonical_count if summary else 0,
        canonical_records=summary.canonical_count if summary else 0,
        processable_records=summary.processable_count if summary else 0,
        not_processable_records=summary.not_processable_count if summary else 0,
        issue_count=summary.issue_count if summary else 0,
        issue_code_counts=dict(summary.issue_code_counts) if summary else {},
        publishable=matched,
    )


@router.post("/imports/openvas/publish", response_model=OpenvasPublicationResponse, status_code=201)
def publish_openvas_csv(
    response: Response,
    db: DatabaseSession,
    access: PublishAccess,
    settings: SettingsDependency,
    artifact: Annotated[UploadFile, File()],
    source_instance_id: Annotated[UUID, Form()],
    confirmed: Annotated[bool, Form()],
    session_token: SessionCookie = None,
) -> OpenvasPublicationResponse:
    _openvas_schema_guard(db)
    if not confirmed:
        raise _openvas_error("OPENVAS_CONFIRMATION_REQUIRED", 422)
    if session_token is None:
        raise _openvas_error("OPENVAS_AUTH_REQUIRED", 401)
    source = _openvas_source(db, access, source_instance_id)
    storage = LocalArtifactStorage(
        settings.artifact_storage_dir, maximum_bytes=settings.artifact_upload_max_bytes
    )
    staged = None
    stored = None
    try:
        staged = storage.stage(
            artifact.file,
            declared_media_type=artifact.content_type,
            original_filename=artifact.filename or "artifact.csv",
            format_kind=None,
        )
        content = storage.read(staged)
        dispatch = run_csv_dry_run(
            content, source_context=CsvSourceContext(source.id, source.namespace)
        )
        if (
            dispatch.recognition.status != "MATCHED"
            or dispatch.recognition.contract_key != "OPENVAS_CSV_V1"
            or dispatch.validation_status != "ACCEPTED"
        ):
            raise _openvas_error("OPENVAS_CONTRACT_REJECTED", 422)
        stored = storage.finalize(staged, tenant_id=access.tenant_id)
        persisted = persist_openvas_csv(
            db,
            artifact_bytes=content,
            auth=AuthenticatedOpenvasContext(access, digest_token(session_token)),
            source_instance_id=source.id,
            source_namespace=source.namespace,
            custody=OpenvasCustodyMetadata(
                original_filename=artifact.filename or "artifact.csv",
                storage_provider="LOCAL",
                storage_reference=stored.storage_reference,
            ),
        )
        publish_openvas_snapshot(
            db,
            artifact_bytes=content,
            auth=AuthenticatedOpenvasContext(access, digest_token(session_token)),
            persisted=persisted,
        )
        result = _openvas_result_response(db, access, persisted.batch_id)
    except ArtifactTooLarge as exc:
        raise _openvas_error("OPENVAS_ARTIFACT_TOO_LARGE", 413) from exc
    except HTTPException:
        raise
    except Exception as exc:
        raise _openvas_error("OPENVAS_PUBLICATION_FAILED", 409) from exc
    finally:
        if staged is not None and stored is None:
            storage.discard(staged)
        if stored is not None and "result" not in locals():
            storage.delete_for_tenant(stored.storage_reference, tenant_id=access.tenant_id)
    response.headers.update(NO_STORE_HEADERS)
    return result


@router.get("/imports/{import_id}/openvas", response_model=OpenvasPublicationResponse)
def openvas_import_result(
    import_id: UUID, response: Response, db: DatabaseSession, access: ReadAccess
) -> OpenvasPublicationResponse:
    _openvas_schema_guard(db)
    result = _openvas_result_response(db, access, import_id)
    response.headers.update(NO_STORE_HEADERS)
    return result


# FastAPI evalúa rutas en orden de registro. Las rutas estáticas OpenVAS se
# registran aquí, después de las históricas con {import_id}; adelántalas para
# que "openvas" nunca se interprete como un UUID de una importación legacy.
_openvas_static_paths = {
    f"{router.prefix}/imports/openvas/sources",
    f"{router.prefix}/imports/openvas/dry-run",
    f"{router.prefix}/imports/openvas/publish",
}
router.routes[:] = [
    *(route for route in router.routes if route.path in _openvas_static_paths),
    *(route for route in router.routes if route.path not in _openvas_static_paths),
]
