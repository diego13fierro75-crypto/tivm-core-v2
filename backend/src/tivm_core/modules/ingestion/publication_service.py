"""Publicación I4 de staging validado hacia la frontera canónica de Findings."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.orm import Session

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.fingerprints import fingerprint_payload
from tivm_core.modules.ingestion.models import ImportBatch, IngestionArtifact, StagingRecord
from tivm_core.modules.ingestion.service import (
    CorrelationConflict,
    IngestionNotFound,
    IngestionVersionConflict,
    InvalidBatchTransition,
    InvalidIngestionInput,
    _require_transaction,
    add_staging_issue,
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
    IssuePhase,
    IssueSeverity,
    PublicationState,
    ResolutionState,
    ValidationState,
)
from tivm_core.modules.source_management.models import SourceContract, SourceInstance, SourceSystem
from tivm_core.modules.vulnerability_management.identifiers import VulnerabilityIdentifierType
from tivm_core.modules.vulnerability_management.models import (
    FindingType,
    PublicationStatus,
    TechnicalSeverity,
)
from tivm_core.modules.vulnerability_management.service import (
    FindingConflict,
    InvalidFindingInput,
    ObservationInput,
    ReferenceInput,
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


@dataclass(frozen=True, slots=True)
class PublicationCounts:
    ready: int
    published: int
    not_publishable: int
    quarantined: int
    failed: int


@dataclass(frozen=True, slots=True)
class PublishImportResult:
    batch: ImportBatch
    previous_state: BatchState
    counts: PublicationCounts
    records: tuple[PublicationRecordSummary, ...]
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


def staging_record_to_observation_input(
    record: StagingRecord,
    *,
    authority: _SourceAuthority,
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

    finding_type_raw = payload.get("finding_type_candidate")
    severity_raw = payload.get("normalized_technical_severity_candidate")
    try:
        finding_type = FindingType(finding_type_raw) if finding_type_raw is not None else None
        severity = TechnicalSeverity(severity_raw) if severity_raw is not None else None
    except ValueError as exc:
        raise InvalidIngestionInput("validated classification is invalid") from exc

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
    }
    if is_v2:
        fingerprint_material["normalized_v2"] = {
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


def _request_fingerprint(
    access: TenantAccessContext,
    batch: ImportBatch,
    records: tuple[StagingRecord, ...],
    expected_version: int,
) -> bytes:
    publishable = [
        {
            "id": str(record.id),
            "record_sequence": record.record_sequence,
            "resolved_asset_id": str(record.resolved_asset_id),
            "resolution_fingerprint": (
                record.resolution_fingerprint.hex() if record.resolution_fingerprint else None
            ),
            "source_record_fingerprint": (
                record.source_record_fingerprint.hex() if record.source_record_fingerprint else None
            ),
            "validation_fingerprint": (
                record.validation_fingerprint.hex() if record.validation_fingerprint else None
            ),
        }
        for record in records
        if record.validation_state == ValidationState.VALID
        and record.resolution_state == ResolutionState.MATCHED
        and record.resolved_asset_id is not None
    ]
    return fingerprint_payload(
        {
            "command": COMMAND_TYPE,
            "expected_version": expected_version,
            "import_id": str(batch.id),
            "records": publishable,
            "tenant_id": str(access.tenant_id),
        }
    )


def _non_publishable_disposition(record: StagingRecord) -> FinalDisposition:
    if record.validation_state == ValidationState.INVALID:
        return FinalDisposition.REJECTED
    return {
        ResolutionState.UNRESOLVED: FinalDisposition.UNRESOLVED_ASSET,
        ResolutionState.AMBIGUOUS: FinalDisposition.AMBIGUOUS_ASSET,
        ResolutionState.CONFLICT: FinalDisposition.CONFLICT,
        ResolutionState.QUARANTINED: FinalDisposition.QUARANTINED,
    }.get(ResolutionState(record.resolution_state), FinalDisposition.QUARANTINED)


def _summaries_for_replay(
    session: Session,
    access: TenantAccessContext,
    authority: _SourceAuthority,
    records: tuple[StagingRecord, ...],
) -> tuple[PublicationRecordSummary, ...]:
    summaries: list[PublicationRecordSummary] = []
    for record in records:
        observation_id: UUID | None = None
        finding_id: UUID | None = None
        if record.final_disposition == FinalDisposition.PUBLISHED:
            mapped = staging_record_to_observation_input(record, authority=authority)
            result = publish_observation(
                session, access, mapped.item, correlation_id=record.id, observation_sequence=1
            )
            observation_id = result.observation.id
            finding_id = result.finding.id if result.finding else None
        disposition = FinalDisposition(record.final_disposition)
        if disposition is FinalDisposition.PUBLISHED:
            previous_state = PublicationState.READY
        elif disposition is FinalDisposition.REJECTED:
            previous_state = PublicationState.NOT_PUBLISHABLE
        else:
            previous_state = PublicationState.NOT_READY
        summaries.append(
            PublicationRecordSummary(
                record.id,
                previous_state,
                PublicationState(record.publication_state),
                disposition,
                observation_id,
                finding_id,
            )
        )
    return tuple(summaries)


def _counts(summaries: tuple[PublicationRecordSummary, ...], ready: int) -> PublicationCounts:
    return PublicationCounts(
        ready=ready,
        published=sum(item.final_disposition is FinalDisposition.PUBLISHED for item in summaries),
        not_publishable=sum(
            item.publication_state is PublicationState.NOT_PUBLISHABLE for item in summaries
        ),
        quarantined=sum(
            item.final_disposition is FinalDisposition.QUARANTINED for item in summaries
        ),
        failed=0,
    )


def publish_import(
    session: Session,
    access: TenantAccessContext,
    *,
    import_id: UUID,
    expected_version: int,
    correlation_id: UUID,
) -> PublishImportResult:
    """Publica atómicamente records READY mediante el servicio canónico existente."""
    _require_transaction(session)
    lock_command_correlation(session, access, correlation_id)
    batch, authority = _load_batch_authority(session, access, import_id)
    records = _records(session, access, batch.id)
    request_fingerprint = _request_fingerprint(access, batch, records, expected_version)
    replay = replay_command_batch(
        session,
        access,
        correlation_id=correlation_id,
        command_type=COMMAND_TYPE,
        request_fingerprint=request_fingerprint,
    )
    if replay is not None:
        summaries = _summaries_for_replay(session, access, authority, records)
        original_ready = sum(
            record.validation_state == ValidationState.VALID
            and record.resolution_state == ResolutionState.MATCHED
            and record.resolved_asset_id is not None
            for record in records
        )
        return PublishImportResult(
            replay,
            BatchState.READY_TO_PUBLISH,
            _counts(summaries, ready=original_ready),
            summaries,
            True,
        )

    if batch.state != BatchState.READY_TO_PUBLISH:
        raise InvalidBatchTransition("import cannot publish in its current state")
    if batch.version_no != expected_version:
        raise IngestionVersionConflict("import version is stale")
    ready_records = tuple(
        record
        for record in records
        if record.validation_state == ValidationState.VALID
        and record.resolution_state == ResolutionState.MATCHED
        and record.publication_state == PublicationState.READY
        and record.resolved_asset_id is not None
    )
    if not ready_records:
        raise InvalidBatchTransition("import has no ready records")

    now = datetime.now(UTC)
    transition_batch(session, access, batch_id=batch.id, new_state=BatchState.PUBLISHING, now=now)
    summaries: list[PublicationRecordSummary] = []
    for record in records:
        previous_state = PublicationState(record.publication_state)
        observation_id: UUID | None = None
        finding_id: UUID | None = None
        if record in ready_records:
            record.publication_state = PublicationState.PUBLISHING
            record.updated_at = now
            record.version_no += 1
            mapped = staging_record_to_observation_input(record, authority=authority)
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
            observation_id = canonical.observation.id
            finding_id = canonical.finding.id if canonical.finding else None
            record.publication_fingerprint = mapped.fingerprint
            if canonical.status is PublicationStatus.PUBLISHED:
                record.publication_state = PublicationState.PUBLISHED
                disposition = FinalDisposition.PUBLISHED
            else:
                record.publication_state = PublicationState.NOT_PUBLISHABLE
                disposition = FinalDisposition.QUARANTINED
                issue_code = mapped.quarantine_issue or f"CANONICAL_{canonical.status.value}"
                add_staging_issue(
                    session,
                    access,
                    batch_id=batch.id,
                    staging_record_id=record.id,
                    phase=IssuePhase.PUBLISH,
                    issue_code=issue_code,
                    severity=IssueSeverity.WARNING,
                    safe_message="Canonical publication retained the record without a finding.",
                    disposition_effect=disposition,
                )
        else:
            disposition = _non_publishable_disposition(record)
            if record.publication_state != PublicationState.NOT_PUBLISHABLE:
                record.publication_state = PublicationState.NOT_PUBLISHABLE
                record.updated_at = now
                record.version_no += 1
        record.final_disposition = disposition
        record.disposed_at = now
        record.updated_at = now
        summaries.append(
            PublicationRecordSummary(
                record.id,
                previous_state,
                PublicationState(record.publication_state),
                disposition,
                observation_id,
                finding_id,
            )
        )

    published = sum(item.final_disposition is FinalDisposition.PUBLISHED for item in summaries)
    batch.invalid_records = sum(
        item.final_disposition is FinalDisposition.REJECTED for item in summaries
    )
    batch.unresolved_records = sum(
        item.final_disposition is FinalDisposition.UNRESOLVED_ASSET for item in summaries
    )
    batch.ambiguous_records = sum(
        item.final_disposition is FinalDisposition.AMBIGUOUS_ASSET for item in summaries
    )
    batch.conflict_records = sum(
        item.final_disposition is FinalDisposition.CONFLICT for item in summaries
    )
    batch.quarantined_records = sum(
        item.final_disposition is FinalDisposition.QUARANTINED for item in summaries
    )
    batch.ready_records = 0
    batch.published_records = published
    session.flush()
    final_state = (
        BatchState.COMPLETED if published == len(records) else BatchState.COMPLETED_WITH_QUARANTINE
    )
    transition_batch(session, access, batch_id=batch.id, new_state=final_state, now=now)
    register_command_receipt(
        session,
        access,
        correlation_id=correlation_id,
        command_type=COMMAND_TYPE,
        request_fingerprint=request_fingerprint,
        batch_id=batch.id,
        result_type="IMPORT_BATCH",
        result_status=final_state,
        result_id=batch.id,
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
        changes={"state": BatchState.PUBLISHING},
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
        changes={"published_records": published, "state": final_state},
        reason=(
            "NON_PUBLISHABLE_RECORDS_RETAINED"
            if final_state is BatchState.COMPLETED_WITH_QUARANTINE
            else None
        ),
    )
    frozen = tuple(summaries)
    return PublishImportResult(
        batch,
        BatchState.READY_TO_PUBLISH,
        _counts(frozen, ready=len(ready_records)),
        frozen,
        False,
    )
