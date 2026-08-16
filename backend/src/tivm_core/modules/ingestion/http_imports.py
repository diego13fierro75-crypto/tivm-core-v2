"""API tenant-scoped I2/I3/I4 de import, preview, resolución y publicación."""

from typing import Annotated, Any
from uuid import UUID

from fastapi import (
    APIRouter,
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
from tivm_core.modules.iam.http_auth import NO_STORE_HEADERS
from tivm_core.modules.iam.http_tenants import require_capability
from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion import (
    asset_resolution_service,
    greenbone_import_service,
    publication_service,
)
from tivm_core.modules.ingestion import json_import_service as service
from tivm_core.modules.ingestion import service as ingestion_service
from tivm_core.modules.ingestion.greenbone_gvm_xml import GreenboneXmlError
from tivm_core.modules.ingestion.http_models import (
    AssetResolutionCountsResponse,
    AssetResolutionRecordResponse,
    ImportBatchResponse,
    ImportListResponse,
    PublicationCountsResponse,
    PublicationRecordResponse,
    PublishImportRequest,
    PublishImportResponse,
    ResolveAssetsRequest,
    ResolveAssetsResponse,
    SourceAvailabilityResponse,
    SourceListResponse,
    StagingIssueListResponse,
    StagingIssueResponse,
    StagingRecordListResponse,
    StagingRecordPreviewResponse,
)
from tivm_core.modules.ingestion.service import IngestionError
from tivm_core.modules.ingestion.storage import (
    ArtifactStorageError,
    ArtifactTooLarge,
    LocalArtifactStorage,
    UnsupportedArtifactType,
)
from tivm_core.modules.source_management.builtin import (
    GREENBONE_GVM_XML_SOURCE_CODE,
    TIVM_JSON_SOURCE_CODE,
)
from tivm_core.modules.source_management.service import SourceManagementError

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}", tags=["imports"])
DatabaseSession = Annotated[Session, Depends(get_db_session, scope="function")]
SettingsDependency = Annotated[Settings, Depends(get_settings)]
CorrelationId = Annotated[UUID, Header(alias="X-Correlation-ID")]
ReadAccess = Annotated[TenantAccessContext, Depends(require_capability("imports.read"))]
UploadAccess = Annotated[TenantAccessContext, Depends(require_capability("imports.upload"))]
PublishAccess = Annotated[TenantAccessContext, Depends(require_capability("imports.publish"))]


def _error(exc: Exception) -> HTTPException:
    if isinstance(exc, ingestion_service.IngestionNotFound):
        return HTTPException(status_code=404, detail="Not found", headers=NO_STORE_HEADERS)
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
        cancelled_records=item.cancelled_records,
        last_error_code=item.last_error_code,
        created_at=item.created_at,
        updated_at=item.updated_at,
        completed_at=item.completed_at,
        version_no=item.version_no,
        replay=replay,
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
        return preview
    allowed = (
        "source_record_id",
        "source_occurrence_id",
        "source_asset_id",
        "reported_title",
        "reported_severity",
        "normalized_technical_severity_candidate",
        "finding_type_candidate",
        "references",
        "parser_key",
        "parser_version",
        "mapping_version",
        "normalized_contract_version",
        "parser_error",
    )
    return {key: payload[key] for key in allowed if key in payload}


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


@router.post("/imports", response_model=ImportBatchResponse, status_code=201)
def upload_import(
    response: Response,
    db: DatabaseSession,
    access: UploadAccess,
    settings: SettingsDependency,
    correlation_id: CorrelationId,
    artifact: Annotated[UploadFile, File()],
    source_code: Annotated[str, Form()] = TIVM_JSON_SOURCE_CODE,
) -> ImportBatchResponse:
    storage = LocalArtifactStorage(
        settings.artifact_storage_dir, maximum_bytes=settings.artifact_upload_max_bytes
    )
    selected_source = source_code.strip().upper()
    if selected_source not in {TIVM_JSON_SOURCE_CODE, GREENBONE_GVM_XML_SOURCE_CODE}:
        raise HTTPException(
            status_code=422, detail="Invalid source contract", headers=NO_STORE_HEADERS
        )
    format_kind = "XML" if selected_source == GREENBONE_GVM_XML_SOURCE_CODE else "JSON"
    filename = artifact.filename or ("artifact.xml" if format_kind == "XML" else "artifact.json")
    try:
        staged = storage.stage(
            artifact.file,
            declared_media_type=artifact.content_type,
            original_filename=filename,
            format_kind=format_kind,
        )
    except ArtifactTooLarge as exc:
        raise HTTPException(
            status_code=413, detail="Artifact too large", headers=NO_STORE_HEADERS
        ) from exc
    except UnsupportedArtifactType as exc:
        raise HTTPException(
            status_code=415, detail="Unsupported media type", headers=NO_STORE_HEADERS
        ) from exc
    except ArtifactStorageError as exc:
        raise HTTPException(
            status_code=503, detail="Service unavailable", headers=NO_STORE_HEADERS
        ) from exc
    try:
        create_import = (
            greenbone_import_service.create_greenbone_import
            if selected_source == GREENBONE_GVM_XML_SOURCE_CODE
            else service.create_json_import
        )
        result = create_import(
            db,
            access,
            staged=staged,
            storage=storage,
            original_filename=filename,
            declared_media_type=artifact.content_type,
            correlation_id=correlation_id,
            maximum_records=settings.artifact_import_max_records,
        )
    except (IngestionError, SourceManagementError) as exc:
        storage.discard(staged)
        raise _error(exc) from exc
    except Exception as exc:
        storage.discard(staged)
        raise _error(exc) from exc
    if result.replay:
        storage.discard(staged)
    response.headers.update(NO_STORE_HEADERS)
    return _batch(result.batch, replay=result.replay)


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
    response.headers.update(NO_STORE_HEADERS)
    return StagingRecordListResponse(
        items=tuple(
            StagingRecordPreviewResponse(
                id=item.id,
                record_sequence=item.record_sequence,
                validation_state=item.validation_state,
                resolution_state=item.resolution_state,
                publication_state=item.publication_state,
                final_disposition=item.final_disposition,
                source_record_id=item.source_record_id,
                source_occurrence_id=item.source_occurrence_id,
                preview=_preview(item.normalized_payload),
                created_at=item.created_at,
            )
            for item in page.items
        ),
        next_cursor=page.next_cursor,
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
    response: Response,
    db: DatabaseSession,
    access: UploadAccess,
    correlation_id: CorrelationId,
) -> ImportBatchResponse:
    try:
        item = service.cancel_import(db, access, import_id=import_id, correlation_id=correlation_id)
    except Exception as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _batch(item)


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
    )
