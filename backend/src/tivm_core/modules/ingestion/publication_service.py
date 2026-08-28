"""Publicación I4 de staging validado hacia la frontera canónica de Findings."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.orm import Session

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.classification_review_service import (
    classification_for_record,
    resolved_classifications,
)
from tivm_core.modules.ingestion.fingerprints import fingerprint_payload
from tivm_core.modules.ingestion.models import (
    HistoricalComparison,
    HistoricalComparisonRecord,
    ImportApproval,
    ImportBatch,
    ImportReconciliation,
    IngestionArtifact,
    StagingRecord,
    TechnicalSnapshot,
)
from tivm_core.modules.ingestion.persistent_pentest_severity import (
    persistent_pentest_technical_severity,
)
from tivm_core.modules.ingestion.service import (
    CorrelationConflict,
    IngestionNotFound,
    IngestionVersionConflict,
    InvalidBatchTransition,
    InvalidIngestionInput,
    _require_transaction,
    lock_command_correlation,
    record_event,
    register_command_receipt,
    replay_command_batch,
    transition_batch,
)
from tivm_core.modules.ingestion.states import (
    ActorKind,
    BatchState,
    EventType,
    FinalDisposition,
    PublicationState,
    ResolutionState,
)
from tivm_core.modules.source_management.models import SourceContract, SourceInstance, SourceSystem
from tivm_core.modules.vulnerability_management.identifiers import VulnerabilityIdentifierType
from tivm_core.modules.vulnerability_management.models import (
    Finding,
    FindingType,
    Observation,
    PublicationStatus,
    TechnicalSeverity,
)
from tivm_core.modules.vulnerability_management.service import (
    FindingConflict,
    InvalidFindingInput,
    ObservationInput,
    ReferenceInput,
    SourceIdentityContextInput,
    historical_identity_key,
    historical_identity_version,
    publish_observation,
)

COMMAND_TYPE = "PUBLISH_IMPORT"


@dataclass(frozen=True, slots=True)
class PublicationRecordSummary:
    staging_record_id: UUID
    previous_publication_state: PublicationState
    publication_state: PublicationState
    final_disposition: FinalDisposition
    observation_id: UUID | None
    finding_id: UUID | None
    comparison_result: str


@dataclass(frozen=True, slots=True)
class PublicationCounts:
    ready: int
    published: int
    not_publishable: int
    quarantined: int
    failed: int
    new: int
    reobserved: int
    evidence_variant: int
    duplicate: int
    rejected: int
    not_processable: int
    reconciled: bool


@dataclass(frozen=True, slots=True)
class PublishImportResult:
    batch: ImportBatch
    previous_state: BatchState
    counts: PublicationCounts
    records: tuple[PublicationRecordSummary, ...]
    reconciliation: ImportReconciliation
    replay: bool


@dataclass(frozen=True, slots=True)
class _SourceAuthority:
    artifact: IngestionArtifact
    instance: SourceInstance
    contract: SourceContract
    source_code: str


@dataclass(frozen=True, slots=True)
class _MappedObservation:
    item: ObservationInput
    fingerprint: bytes
    quarantine_issue: str | None


def _present(payload: dict[str, object], name: str) -> object | None:
    field = payload.get(name)
    if not isinstance(field, dict) or field.get("state") != "PRESENT":
        return None
    return field.get("value")


def _present_text(payload: dict[str, object], name: str) -> str | None:
    value = _present(payload, name)
    if not isinstance(value, str):
        return None
    normalized = value.strip()
    return normalized or None


def _timestamp(payload: dict[str, object], name: str) -> datetime | None:
    value = _present_text(payload, name)
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise InvalidIngestionInput("validated timestamp is invalid") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise InvalidIngestionInput("validated timestamp requires timezone")
    return parsed.astimezone(UTC)


def _present_decimal(payload: dict[str, object], name: str) -> Decimal | None:
    value = _present(payload, name)
    if not isinstance(value, int | float | str) or isinstance(value, bool):
        return None
    try:
        return Decimal(str(value))
    except InvalidOperation as exc:
        raise InvalidIngestionInput("validated decimal is invalid") from exc


def _service_context(payload: dict[str, object]) -> tuple[int | None, str | None, str | None]:
    raw = payload.get("service_context")
    if not isinstance(raw, dict):
        return None, None, None

    def value(name: str) -> object | None:
        field = raw.get(name)
        if isinstance(field, dict) and field.get("state") == "PRESENT":
            return field.get("value")
        return None

    port = value("port")
    protocol = value("protocol")
    service = value("service")
    return (
        port if isinstance(port, int) and not isinstance(port, bool) else None,
        protocol.strip().lower() if isinstance(protocol, str) and protocol.strip() else None,
        service.strip().lower() if isinstance(service, str) and service.strip() else None,
    )


def _affected_resource_context(payload: dict[str, object]) -> tuple[bytes | None, int | None]:
    raw = payload.get("affected_resource_context")
    if raw is None:
        return None, None
    if (
        not isinstance(raw, dict)
        or raw.get("kind") != "WEB_RESOURCE_SET_SHA256"
        or raw.get("normalization_version") != 1
        or not isinstance(raw.get("fingerprint_sha256"), str)
    ):
        raise InvalidIngestionInput("validated affected resource context is invalid")
    try:
        fingerprint = bytes.fromhex(raw["fingerprint_sha256"])
    except ValueError as exc:
        raise InvalidIngestionInput("validated affected resource context is invalid") from exc
    if len(fingerprint) != 32:
        raise InvalidIngestionInput("validated affected resource context is invalid")
    return fingerprint, 1


def _references(payload: dict[str, object]) -> tuple[tuple[ReferenceInput, ...], str | None]:
    raw_references = payload.get("references", [])
    if not isinstance(raw_references, list):
        raise InvalidIngestionInput("validated references are invalid")
    references: list[ReferenceInput] = []
    quarantine_issue: str | None = None
    for raw in raw_references:
        if not isinstance(raw, dict):
            quarantine_issue = "PUBLISH_REFERENCE_UNSUPPORTED"
            continue
        kind = raw.get("identifier_type")
        value = raw.get("normalized_value") or raw.get("raw_value")
        namespace = raw.get("namespace")
        if kind == "CVE" and isinstance(value, str):
            references.append(ReferenceInput(VulnerabilityIdentifierType.CVE, "CVE", value.strip()))
        elif (
            kind == "ADVISORY"
            and isinstance(namespace, str)
            and namespace.strip()
            and isinstance(value, str)
            and value.strip()
        ):
            references.append(
                ReferenceInput(
                    VulnerabilityIdentifierType.ADVISORY,
                    namespace.strip(),
                    value.strip(),
                )
            )
        else:
            quarantine_issue = "PUBLISH_REFERENCE_UNSUPPORTED"
    return tuple(references), quarantine_issue


def _source_identity_context(payload: dict[str, object]) -> SourceIdentityContextInput | None:
    raw = payload.get("source_identity_context")
    if raw is None:
        return None
    if (
        not isinstance(raw, dict)
        or raw.get("kind") != "SOURCE_REFERENCE_SET"
        or not isinstance(raw.get("policy_key"), str)
        or raw.get("normalization_version") != 1
        or raw.get("evidence_aggregation") not in {"WITHIN_FINDING", "HISTORICAL_OCCURRENCES"}
        or not isinstance(raw.get("references"), list)
    ):
        raise InvalidIngestionInput("validated source identity context is invalid")
    references: list[ReferenceInput] = []
    for item in raw["references"]:
        if (
            not isinstance(item, dict)
            or item.get("identifier_type") != "CVE"
            or item.get("namespace") != "CVE"
            or not isinstance(item.get("normalized_value"), str)
        ):
            raise InvalidIngestionInput("validated source identity context is invalid")
        references.append(
            ReferenceInput(
                VulnerabilityIdentifierType.CVE,
                "CVE",
                item["normalized_value"],
            )
        )
    return SourceIdentityContextInput(
        policy_key=raw["policy_key"],
        normalization_version=1,
        references=tuple(references),
        evidence_aggregation=raw["evidence_aggregation"],
    )


def staging_record_to_observation_input(
    record: StagingRecord,
    *,
    authority: _SourceAuthority,
    snapshot: TechnicalSnapshot | None = None,
    classification_override: str | None = None,
) -> _MappedObservation:
    """Mapea solo datos validados; tenant y autoridad se obtienen de relaciones persistentes."""
    payload = record.normalized_payload
    if (
        payload.get("source_system") != authority.source_code
        or payload.get("source_namespace") != authority.instance.namespace
    ):
        raise InvalidBatchTransition("validated source authority does not match the batch")
    if record.resolved_asset_id is None:
        raise InvalidBatchTransition("ready record has no resolved asset")

    finding_type_raw = classification_override or payload.get("finding_type_candidate")
    severity_raw = payload.get("normalized_technical_severity_candidate")
    if classification_override is not None and payload.get("parser_key") == (
        "persistent-pentest-occurrence-csv"
    ):
        normalized = persistent_pentest_technical_severity(
            _present_text(payload, "reported_severity"), classification_override
        )
        severity_raw = normalized.value if normalized is not None else None
    try:
        finding_type = FindingType(finding_type_raw) if finding_type_raw is not None else None
        severity = TechnicalSeverity(severity_raw) if severity_raw is not None else None
    except ValueError as exc:
        raise InvalidIngestionInput("validated classification is invalid") from exc
    if finding_type is FindingType.INFORMATIONAL:
        severity = None

    evidence_payload = _present(payload, "evidence_payload")
    if evidence_payload is not None and not isinstance(evidence_payload, dict):
        raise InvalidIngestionInput("validated evidence payload is invalid")
    evidence_reference = _present_text(payload, "evidence_reference")
    evidence_sha256 = payload.get("evidence_sha256")
    if not isinstance(evidence_sha256, str):
        raise InvalidIngestionInput("validated evidence fingerprint is invalid")
    try:
        evidence_digest = bytes.fromhex(evidence_sha256)
    except ValueError as exc:
        raise InvalidIngestionInput("validated evidence fingerprint is invalid") from exc

    references, quarantine_issue = _references(payload)
    is_v2 = payload.get("schema_version") == 2
    cvss_version = _present_text(payload, "cvss_version") if is_v2 else None
    cvss_vector = _present_text(payload, "cvss_vector") if is_v2 else None
    cvss_base_score = _present_decimal(payload, "cvss_base_score") if is_v2 else None
    cvss_source = _present_text(payload, "cvss_source") if is_v2 else None
    service_port, service_protocol, affected_service = _service_context(payload)
    affected_resource_fingerprint, affected_resource_version = _affected_resource_context(payload)
    item = ObservationInput(
        asset_id=record.resolved_asset_id,
        source_system=authority.source_code,
        source_namespace=authority.instance.namespace,
        source_record_id=_present_text(payload, "source_record_id"),
        source_record_fingerprint=record.source_record_fingerprint,
        source_occurrence_id=_present_text(payload, "source_occurrence_id"),
        plugin_namespace=_present_text(payload, "plugin_namespace"),
        plugin_id=_present_text(payload, "plugin_id"),
        reported_title=_present_text(payload, "reported_title")
        or _present_text(payload, "plugin_name"),
        reported_classification=(finding_type.value if finding_type else None),
        normalized_finding_type=finding_type,
        reported_severity=_present_text(payload, "reported_severity"),
        normalized_technical_severity=severity,
        reported_cvss_version=cvss_version,
        reported_cvss_vector=cvss_vector,
        reported_cvss_base_score=cvss_base_score,
        reported_cvss_source=cvss_source,
        source_first_seen_at=_timestamp(payload, "source_first_seen_at"),
        source_last_seen_at=_timestamp(payload, "source_last_seen_at"),
        observed_at=_timestamp(payload, "observed_at"),
        received_at=authority.artifact.received_at,
        evidence_payload=evidence_payload,
        evidence_reference=evidence_reference,
        evidence_sha256=evidence_digest,
        references=references,
        quarantine_reason=quarantine_issue,
        service_port=service_port,
        service_protocol=service_protocol,
        affected_service=affected_service,
        affected_resource_fingerprint=affected_resource_fingerprint,
        affected_resource_normalization_version=affected_resource_version,
        source_identity_context=_source_identity_context(payload),
        import_batch_id=(record.batch_id if snapshot is not None else None),
        artifact_id=(authority.artifact.id if snapshot is not None else None),
        source_instance_id=(authority.instance.id if snapshot is not None else None),
        technical_snapshot_id=(snapshot.id if snapshot is not None else None),
        staging_record_id=(record.id if snapshot is not None else None),
    )
    fingerprint_material: dict[str, object] = {
        "asset_id": str(record.resolved_asset_id),
        "evidence_sha256": evidence_sha256,
        "finding_type": finding_type.value if finding_type else None,
        "mapping_version": payload.get("mapping_version"),
        "normalized_record_fingerprint": (
            record.validation_fingerprint.hex() if record.validation_fingerprint else None
        ),
        "parser_version": payload.get("parser_version"),
        "references": sorted(
            (item.identifier_type.value, item.namespace, item.value) for item in references
        ),
        "resolution_fingerprint": (
            record.resolution_fingerprint.hex() if record.resolution_fingerprint else None
        ),
        "source_instance_id": str(authority.instance.id),
        "technical_snapshot_id": str(snapshot.id) if snapshot is not None else None,
    }
    if is_v2:
        normalized_v2: dict[str, object] = {
            "cvss_base_score": str(cvss_base_score) if cvss_base_score is not None else None,
            "cvss_source": cvss_source,
            "cvss_vector": cvss_vector,
            "cvss_version": cvss_version,
            "description_policy": payload.get("description_policy"),
            "plugin_family": payload.get("plugin_family"),
            "qod_type": payload.get("qod_type"),
            "qod_value": payload.get("qod_value"),
            "solution_type": payload.get("solution_type"),
        }
        if "affected_resource_context" in payload:
            normalized_v2["affected_resource_context"] = payload["affected_resource_context"]
        fingerprint_material["normalized_v2"] = normalized_v2
    publication_fingerprint = fingerprint_payload(fingerprint_material)
    return _MappedObservation(item, publication_fingerprint, quarantine_issue)


def _load_batch_authority(
    session: Session, access: TenantAccessContext, import_id: UUID
) -> tuple[ImportBatch, _SourceAuthority]:
    row = session.execute(
        sa.select(ImportBatch, IngestionArtifact, SourceInstance, SourceContract, SourceSystem.code)
        .join(
            IngestionArtifact,
            sa.and_(
                IngestionArtifact.tenant_id == ImportBatch.tenant_id,
                IngestionArtifact.id == ImportBatch.artifact_id,
            ),
        )
        .join(
            SourceInstance,
            sa.and_(
                SourceInstance.tenant_id == ImportBatch.tenant_id,
                SourceInstance.id == ImportBatch.source_instance_id,
            ),
        )
        .join(SourceContract, SourceContract.id == ImportBatch.source_contract_id)
        .join(SourceSystem, SourceSystem.id == SourceInstance.source_system_id)
        .where(ImportBatch.tenant_id == access.tenant_id, ImportBatch.id == import_id)
        .with_for_update(of=ImportBatch)
    ).one_or_none()
    if row is None:
        raise IngestionNotFound("import not found")
    batch, artifact, instance, contract, source_code = row
    return batch, _SourceAuthority(artifact, instance, contract, source_code)


def _records(
    session: Session, access: TenantAccessContext, batch_id: UUID
) -> tuple[StagingRecord, ...]:
    return tuple(
        session.scalars(
            sa.select(StagingRecord)
            .where(
                StagingRecord.tenant_id == access.tenant_id,
                StagingRecord.batch_id == batch_id,
            )
            .order_by(StagingRecord.record_sequence)
            .with_for_update()
        )
    )


def _non_publishable_disposition(record: StagingRecord) -> FinalDisposition:
    return {
        ResolutionState.UNRESOLVED: FinalDisposition.UNRESOLVED_ASSET,
        ResolutionState.AMBIGUOUS: FinalDisposition.AMBIGUOUS_ASSET,
        ResolutionState.CONFLICT: FinalDisposition.CONFLICT,
    }.get(ResolutionState(record.resolution_state), FinalDisposition.QUARANTINED)


def _publication_scope(
    session: Session,
    access: TenantAccessContext,
    batch: ImportBatch,
) -> tuple[
    HistoricalComparison,
    ImportApproval,
    TechnicalSnapshot,
    tuple[HistoricalComparisonRecord, ...],
]:
    comparison = session.scalar(
        sa.select(HistoricalComparison).where(
            HistoricalComparison.tenant_id == access.tenant_id,
            HistoricalComparison.batch_id == batch.id,
        )
    )
    approval = session.scalar(
        sa.select(ImportApproval).where(
            ImportApproval.tenant_id == access.tenant_id,
            ImportApproval.batch_id == batch.id,
        )
    )
    if comparison is None or approval is None:
        raise InvalidBatchTransition("human approval is required")
    snapshot = session.scalar(
        sa.select(TechnicalSnapshot).where(
            TechnicalSnapshot.tenant_id == access.tenant_id,
            TechnicalSnapshot.id == comparison.technical_snapshot_id,
            TechnicalSnapshot.batch_id == batch.id,
            TechnicalSnapshot.state == "CURRENT",
        )
    )
    if (
        snapshot is None
        or approval.comparison_id != comparison.id
        or approval.technical_snapshot_id != snapshot.id
        or approval.artifact_id != batch.artifact_id
        or approval.snapshot_sha256 != snapshot.snapshot_sha256
        or approval.comparison_sha256 != comparison.comparison_sha256
    ):
        raise InvalidBatchTransition("approved snapshot or comparison changed")
    entries = tuple(
        session.scalars(
            sa.select(HistoricalComparisonRecord)
            .where(
                HistoricalComparisonRecord.tenant_id == access.tenant_id,
                HistoricalComparisonRecord.comparison_id == comparison.id,
            )
            .order_by(HistoricalComparisonRecord.record_sequence)
        )
    )
    if len(entries) != comparison.total_records:
        raise InvalidBatchTransition("approved comparison accounting changed")
    entries = tuple(
        sorted(
            entries,
            key=lambda entry: (
                entry.planned_from_staging_record_id is not None,
                entry.record_sequence,
            ),
        )
    )
    return comparison, approval, snapshot, entries


def _request_fingerprint(
    access: TenantAccessContext,
    batch: ImportBatch,
    approval: ImportApproval,
    comparison: HistoricalComparison,
    expected_version: int,
) -> bytes:
    return fingerprint_payload(
        {
            "approval_id": str(approval.id),
            "approval_sha256": approval.approval_sha256.hex(),
            "command": COMMAND_TYPE,
            "comparison_id": str(comparison.id),
            "comparison_sha256": comparison.comparison_sha256.hex(),
            "expected_version": expected_version,
            "import_id": str(batch.id),
            "tenant_id": str(access.tenant_id),
        }
    )


def _finding_for_identity(
    session: Session,
    access: TenantAccessContext,
    record: StagingRecord,
    mapped: _MappedObservation,
    identity_key: bytes,
) -> Finding | None:
    query = sa.select(Finding).where(
        Finding.tenant_id == access.tenant_id,
        Finding.asset_id == record.resolved_asset_id,
        Finding.deduplication_version == historical_identity_version(mapped.item),
        Finding.deduplication_key == identity_key,
    )
    if mapped.item.source_identity_context is None:
        query = query.where(Finding.finding_type == mapped.item.normalized_finding_type.value)
    return session.scalar(query.with_for_update())


def _verify_history_unchanged(
    session: Session,
    access: TenantAccessContext,
    authority: _SourceAuthority,
    snapshot: TechnicalSnapshot,
    records_by_id: dict[UUID, StagingRecord],
    entries: tuple[HistoricalComparisonRecord, ...],
    classification_decisions: dict[str, str],
) -> dict[UUID, _MappedObservation]:
    keys = sorted(
        {
            entry.historical_identity_key
            for entry in entries
            if entry.result in {"NEW", "REOBSERVED", "EVIDENCE_VARIANT"}
            and entry.historical_identity_key is not None
        }
    )
    for key in keys:
        session.execute(
            sa.text(
                "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(:identity,0))"
            ),
            {"identity": f"finding-dedup:{access.tenant_id}:{key.hex()}"},
        )
    mapped_by_record: dict[UUID, _MappedObservation] = {}
    entries_by_record = {entry.staging_record_id: entry for entry in entries}
    for entry in entries:
        if entry.result not in {"NEW", "REOBSERVED", "EVIDENCE_VARIANT"}:
            continue
        record = records_by_id.get(entry.staging_record_id)
        if record is None:
            raise InvalidBatchTransition("approved staging record is missing")
        mapped = staging_record_to_observation_input(
            record,
            authority=authority,
            snapshot=snapshot,
            classification_override=classification_for_record(record, classification_decisions),
        )
        key = historical_identity_key(access, mapped.item)
        if (
            key is None
            or key != entry.historical_identity_key
            or historical_identity_version(mapped.item) != entry.historical_identity_version
        ):
            raise InvalidBatchTransition("approved historical identity changed")
        finding = _finding_for_identity(session, access, record, mapped, key)
        if entry.result == "NEW" and finding is not None:
            raise InvalidBatchTransition("historical state changed after comparison")
        if entry.result == "REOBSERVED":
            if entry.planned_from_staging_record_id is not None:
                root = entries_by_record.get(entry.planned_from_staging_record_id)
                if (
                    finding is not None
                    or root is None
                    or root.result != "NEW"
                    or root.historical_identity_key != entry.historical_identity_key
                ):
                    raise InvalidBatchTransition("planned historical identity changed")
            elif (
                finding is None
                or finding.id != entry.matched_finding_id
                or finding.version_no != entry.matched_finding_version
            ):
                raise InvalidBatchTransition("historical state changed after comparison")
        if entry.result == "EVIDENCE_VARIANT" and (
            (entry.matched_finding_id is None and finding is not None)
            or (
                entry.matched_finding_id is not None
                and (
                    finding is None
                    or finding.id != entry.matched_finding_id
                    or finding.version_no != entry.matched_finding_version
                )
            )
        ):
            raise InvalidBatchTransition("historical state changed after comparison")
        mapped_by_record[record.id] = mapped
    return mapped_by_record


def _counts_from_comparison(comparison: HistoricalComparison) -> PublicationCounts:
    published = (
        comparison.new_count + comparison.reobserved_count + comparison.evidence_variant_count
    )
    return PublicationCounts(
        ready=published,
        published=published,
        not_publishable=(
            comparison.duplicate_count
            + comparison.rejected_count
            + comparison.not_processable_count
        ),
        quarantined=comparison.not_processable_count,
        failed=0,
        new=comparison.new_count,
        reobserved=comparison.reobserved_count,
        evidence_variant=comparison.evidence_variant_count,
        duplicate=comparison.duplicate_count,
        rejected=comparison.rejected_count,
        not_processable=comparison.not_processable_count,
        reconciled=True,
    )


def _replay_summaries(
    session: Session,
    access: TenantAccessContext,
    records_by_id: dict[UUID, StagingRecord],
    entries: tuple[HistoricalComparisonRecord, ...],
) -> tuple[PublicationRecordSummary, ...]:
    summaries: list[PublicationRecordSummary] = []
    for entry in entries:
        record = records_by_id[entry.staging_record_id]
        observation = session.scalar(
            sa.select(Observation).where(
                Observation.tenant_id == access.tenant_id,
                Observation.import_batch_id == record.batch_id,
                Observation.staging_record_id == record.id,
            )
        )
        summaries.append(
            PublicationRecordSummary(
                staging_record_id=record.id,
                previous_publication_state=PublicationState.READY,
                publication_state=PublicationState(record.publication_state),
                final_disposition=FinalDisposition(record.final_disposition),
                observation_id=observation.id if observation else None,
                finding_id=observation.finding_id if observation else entry.matched_finding_id,
                comparison_result=entry.result,
            )
        )
    return tuple(summaries)


def publish_import(
    session: Session,
    access: TenantAccessContext,
    *,
    import_id: UUID,
    expected_version: int,
    correlation_id: UUID,
) -> PublishImportResult:
    """Publica atómicamente solo el snapshot/comparación aprobados y reconcilia todo."""
    _require_transaction(session)
    lock_command_correlation(session, access, correlation_id)
    batch, authority = _load_batch_authority(session, access, import_id)
    records = _records(session, access, batch.id)
    records_by_id = {record.id: record for record in records}
    comparison, approval, snapshot, entries = _publication_scope(session, access, batch)
    request_fingerprint = _request_fingerprint(
        access, batch, approval, comparison, expected_version
    )
    replay = replay_command_batch(
        session,
        access,
        correlation_id=correlation_id,
        command_type=COMMAND_TYPE,
        request_fingerprint=request_fingerprint,
    )
    if replay is not None:
        reconciliation = session.scalar(
            sa.select(ImportReconciliation).where(
                ImportReconciliation.tenant_id == access.tenant_id,
                ImportReconciliation.batch_id == replay.id,
            )
        )
        if reconciliation is None:
            raise IngestionNotFound("import reconciliation not found")
        return PublishImportResult(
            replay,
            BatchState.READY_TO_PUBLISH,
            _counts_from_comparison(comparison),
            _replay_summaries(session, access, records_by_id, entries),
            reconciliation,
            True,
        )
    if batch.state != BatchState.READY_TO_PUBLISH:
        raise InvalidBatchTransition("import cannot publish without approval")
    if batch.version_no != expected_version:
        raise IngestionVersionConflict("import version is stale")
    if len(records) != comparison.total_records:
        raise InvalidBatchTransition("approved record accounting changed")

    classification_decisions = resolved_classifications(session, access, batch.id)
    mapped_by_record = _verify_history_unchanged(
        session,
        access,
        authority,
        snapshot,
        records_by_id,
        entries,
        classification_decisions,
    )
    now = datetime.now(UTC)
    transition_batch(session, access, batch_id=batch.id, new_state=BatchState.PUBLISHING, now=now)
    summaries: list[PublicationRecordSummary] = []
    findings_created = 0
    findings_reused = 0
    observations_created = 0
    published_finding_by_record: dict[UUID, UUID] = {}
    for entry in entries:
        record = records_by_id[entry.staging_record_id]
        previous_state = PublicationState(record.publication_state)
        observation_id: UUID | None = None
        finding_id: UUID | None = entry.matched_finding_id
        if entry.result in {"NEW", "REOBSERVED", "EVIDENCE_VARIANT"}:
            mapped = mapped_by_record[record.id]
            record.publication_state = PublicationState.PUBLISHING
            record.updated_at = now
            record.version_no += 1
            try:
                canonical = publish_observation(
                    session,
                    access,
                    mapped.item,
                    correlation_id=record.id,
                    observation_sequence=1,
                )
            except FindingConflict as exc:
                raise CorrelationConflict("canonical publication conflict") from exc
            except InvalidFindingInput as exc:
                raise InvalidIngestionInput("canonical publication input is invalid") from exc
            if canonical.status is not PublicationStatus.PUBLISHED or canonical.finding is None:
                raise InvalidBatchTransition("approved canonical result changed")
            if entry.result == "REOBSERVED":
                expected_finding_id = entry.matched_finding_id
                if entry.planned_from_staging_record_id is not None:
                    expected_finding_id = published_finding_by_record.get(
                        entry.planned_from_staging_record_id
                    )
                if expected_finding_id is None or canonical.finding.id != expected_finding_id:
                    raise InvalidBatchTransition("approved finding identity changed")
            if entry.result == "EVIDENCE_VARIANT":
                original_finding_id = published_finding_by_record.get(
                    entry.consolidated_into_staging_record_id
                )
                if original_finding_id is None or canonical.finding.id != original_finding_id:
                    raise InvalidBatchTransition("approved evidence aggregation changed")
            record.publication_fingerprint = mapped.fingerprint
            record.publication_state = PublicationState.PUBLISHED
            disposition = FinalDisposition.PUBLISHED
            observation_id = canonical.observation.id
            finding_id = canonical.finding.id
            observations_created += 1
            if entry.result == "NEW":
                findings_created += 1
            elif entry.result == "REOBSERVED":
                findings_reused += 1
            published_finding_by_record[record.id] = canonical.finding.id
        elif entry.result == "DUPLICATE":
            disposition = FinalDisposition.DUPLICATE
            record.publication_state = PublicationState.NOT_PUBLISHABLE
        elif entry.result == "REJECTED":
            disposition = FinalDisposition.REJECTED
            record.publication_state = PublicationState.NOT_PUBLISHABLE
        else:
            disposition = _non_publishable_disposition(record)
            record.publication_state = PublicationState.NOT_PUBLISHABLE
        record.final_disposition = disposition
        record.disposed_at = now
        record.updated_at = now
        if entry.result not in {"NEW", "REOBSERVED", "EVIDENCE_VARIANT"}:
            record.version_no += 1
        summaries.append(
            PublicationRecordSummary(
                staging_record_id=record.id,
                previous_publication_state=previous_state,
                publication_state=PublicationState(record.publication_state),
                final_disposition=disposition,
                observation_id=observation_id,
                finding_id=finding_id,
                comparison_result=entry.result,
            )
        )

    unresolved = sum(
        entry.result == "NOT_PROCESSABLE"
        and records_by_id[entry.staging_record_id].resolution_state == ResolutionState.UNRESOLVED
        for entry in entries
    )
    ambiguous = sum(
        entry.result == "NOT_PROCESSABLE"
        and records_by_id[entry.staging_record_id].resolution_state == ResolutionState.AMBIGUOUS
        for entry in entries
    )
    conflict = sum(
        entry.result == "NOT_PROCESSABLE"
        and records_by_id[entry.staging_record_id].resolution_state == ResolutionState.CONFLICT
        for entry in entries
    )
    quarantined = comparison.not_processable_count - unresolved - ambiguous - conflict
    batch.invalid_records = comparison.rejected_count
    batch.unresolved_records = unresolved
    batch.ambiguous_records = ambiguous
    batch.conflict_records = conflict
    batch.quarantined_records = quarantined
    batch.ready_records = 0
    batch.published_records = observations_created
    batch.duplicate_records = comparison.duplicate_count
    reconciled = (
        comparison.total_records
        == comparison.new_count
        + comparison.reobserved_count
        + comparison.evidence_variant_count
        + comparison.duplicate_count
        + comparison.rejected_count
        + comparison.not_processable_count
        and findings_created == comparison.new_count
        and findings_reused == comparison.reobserved_count
        and observations_created
        == comparison.new_count + comparison.reobserved_count + comparison.evidence_variant_count
    )
    if not reconciled:
        raise InvalidBatchTransition("publication reconciliation failed")
    reconciliation_hash = fingerprint_payload(
        {
            "approval_id": str(approval.id),
            "comparison_id": str(comparison.id),
            "counts": {
                "duplicate": comparison.duplicate_count,
                "evidence_variant": comparison.evidence_variant_count,
                "findings_created": findings_created,
                "findings_reused": findings_reused,
                "new": comparison.new_count,
                "not_processable": comparison.not_processable_count,
                "observations_created": observations_created,
                "rejected": comparison.rejected_count,
                "reobserved": comparison.reobserved_count,
                "total": comparison.total_records,
            },
            "snapshot_id": str(snapshot.id),
        }
    )
    reconciliation = ImportReconciliation(
        tenant_id=access.tenant_id,
        batch_id=batch.id,
        technical_snapshot_id=snapshot.id,
        comparison_id=comparison.id,
        approval_id=approval.id,
        expected_records=comparison.total_records,
        new_count=comparison.new_count,
        reobserved_count=comparison.reobserved_count,
        evidence_variant_count=comparison.evidence_variant_count,
        duplicate_count=comparison.duplicate_count,
        rejected_count=comparison.rejected_count,
        not_processable_count=comparison.not_processable_count,
        informational_count=comparison.informational_count,
        findings_created=findings_created,
        findings_reused=findings_reused,
        observations_created=observations_created,
        matched_assets_count=comparison.matched_assets_count,
        unmatched_assets_count=comparison.unmatched_assets_count,
        reconciliation_sha256=reconciliation_hash,
        reconciled=True,
    )
    session.add(reconciliation)
    session.flush()
    final_state = (
        BatchState.COMPLETED
        if comparison.rejected_count == 0 and comparison.not_processable_count == 0
        else BatchState.COMPLETED_WITH_QUARANTINE
    )
    transition_batch(session, access, batch_id=batch.id, new_state=final_state, now=now)
    register_command_receipt(
        session,
        access,
        correlation_id=correlation_id,
        command_type=COMMAND_TYPE,
        request_fingerprint=request_fingerprint,
        batch_id=batch.id,
        result_type="IMPORT_RECONCILIATION",
        result_status=final_state,
        result_id=reconciliation.id,
    )
    record_event(
        session,
        access,
        batch_id=batch.id,
        correlation_id=correlation_id,
        event_sequence=1,
        event_type=EventType.BATCH_STATE_CHANGED,
        actor_kind=ActorKind.HUMAN,
        previous_state=BatchState.READY_TO_PUBLISH,
        new_state=BatchState.PUBLISHING,
        changes={"approval_id": str(approval.id), "state": BatchState.PUBLISHING},
    )
    record_event(
        session,
        access,
        batch_id=batch.id,
        correlation_id=correlation_id,
        event_sequence=2,
        event_type=EventType.BATCH_STATE_CHANGED,
        actor_kind=ActorKind.HUMAN,
        previous_state=BatchState.PUBLISHING,
        new_state=final_state,
        changes={
            "duplicate": comparison.duplicate_count,
            "evidence_variant": comparison.evidence_variant_count,
            "new": comparison.new_count,
            "reconciliation_id": str(reconciliation.id),
            "reobserved": comparison.reobserved_count,
            "state": final_state,
        },
        reason=(
            "NON_PUBLISHABLE_RECORDS_RETAINED"
            if final_state is BatchState.COMPLETED_WITH_QUARANTINE
            else None
        ),
    )
    return PublishImportResult(
        batch,
        BatchState.READY_TO_PUBLISH,
        _counts_from_comparison(comparison),
        tuple(summaries),
        reconciliation,
        False,
    )
