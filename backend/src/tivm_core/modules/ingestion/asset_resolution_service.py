"""Caso de uso I3 para resolución conservadora, sin DML canónico."""

from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID, uuid5

import sqlalchemy as sa
from sqlalchemy.orm import Session

from tivm_core.modules.asset_identity.models import AssetIdentifierType
from tivm_core.modules.asset_identity.service import (
    IdentifierInput,
    ensure_import_observed_asset,
    find_asset_resolution_candidates,
)
from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.asset_resolution import (
    AssetResolutionDecision,
    AssetResolutionInput,
    decide_asset_resolution,
    resolution_input_from_payload,
)
from tivm_core.modules.ingestion.classification_review_service import (
    classification_for_record,
    resolved_classifications,
)
from tivm_core.modules.ingestion.fingerprints import fingerprint_payload
from tivm_core.modules.ingestion.models import ImportBatch, StagingRecord
from tivm_core.modules.ingestion.service import (
    IngestionNotFound,
    IngestionVersionConflict,
    InvalidBatchTransition,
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
from tivm_core.modules.source_management.models import (
    SourceContract,
    SourceInstance,
    SourceInstanceStatus,
    SourceSystem,
)

COMMAND_TYPE = "RESOLVE_IMPORT_ASSETS"


def _asset_display_name(resolution_input: AssetResolutionInput) -> str:
    weak = resolution_input.weak_identifiers
    preference = (
        AssetIdentifierType.IP_ADDRESS,
        AssetIdentifierType.FQDN,
        AssetIdentifierType.HOSTNAME,
    )
    for preferred_type in preference:
        for identifier_type, value in weak:
            if identifier_type is preferred_type:
                return value.strip()[:200]
    assert resolution_input.source_asset_id is not None
    return resolution_input.source_asset_id.strip()[:200]


def _ensure_deterministic_asset(
    session: Session,
    access: TenantAccessContext,
    *,
    record: StagingRecord,
    authority: "_SourceAuthority",
    authority_matches: bool,
    resolution_input: AssetResolutionInput,
) -> None:
    source_asset_id = resolution_input.source_asset_id
    if not (
        authority_matches
        and authority.instance.status == SourceInstanceStatus.ACTIVE
        and authority.contract.supports_strong_source_asset_id
        and source_asset_id is not None
    ):
        return
    source_reference = f"import:{record.batch_id}:staging:{record.id}"
    observed = tuple(
        IdentifierInput(kind, value, authority.instance.namespace, source_reference)
        for kind, value in resolution_input.weak_identifiers
    )
    ensure_import_observed_asset(
        session,
        access,
        source_namespace=authority.instance.namespace,
        source_asset_id=source_asset_id,
        display_name=_asset_display_name(resolution_input),
        observed_identifiers=observed,
        source_reference=source_reference,
        correlation_id=uuid5(record.id, "import-observed-asset-v1"),
    )


@dataclass(frozen=True, slots=True)
class ResolvedRecordSummary:
    id: UUID
    record_sequence: int
    resolution_state: ResolutionState
    publication_state: PublicationState
    resolved_asset_id: UUID | None


@dataclass(frozen=True, slots=True)
class AssetResolutionCounts:
    total: int
    matched: int
    unresolved: int
    ambiguous: int
    conflict: int
    quarantined: int
    ready: int


@dataclass(frozen=True, slots=True)
class ResolveImportResult:
    batch: ImportBatch
    previous_state: BatchState
    counts: AssetResolutionCounts
    records: tuple[ResolvedRecordSummary, ...]
    replay: bool


@dataclass(frozen=True, slots=True)
class _SourceAuthority:
    instance: SourceInstance
    contract: SourceContract
    source_code: str


def _classification_ready(record: StagingRecord, decisions: dict[str, str]) -> bool:
    payload = record.normalized_payload
    return (
        payload.get("schema_version") != 2
        or classification_for_record(record, decisions) is not None
    )


def _load_batch_authority(
    session: Session, access: TenantAccessContext, import_id: UUID
) -> tuple[ImportBatch, _SourceAuthority]:
    row = session.execute(
        sa.select(ImportBatch, SourceInstance, SourceContract, SourceSystem.code)
        .join(
            SourceInstance,
            sa.and_(
                SourceInstance.tenant_id == ImportBatch.tenant_id,
                SourceInstance.id == ImportBatch.source_instance_id,
            ),
        )
        .join(SourceContract, SourceContract.id == ImportBatch.source_contract_id)
        .join(SourceSystem, SourceSystem.id == SourceInstance.source_system_id)
        .where(
            ImportBatch.tenant_id == access.tenant_id,
            ImportBatch.id == import_id,
        )
        .with_for_update(of=ImportBatch)
    ).one_or_none()
    if row is None:
        raise IngestionNotFound("import not found")
    batch, instance, contract, source_code = row
    return batch, _SourceAuthority(instance, contract, source_code)


def _issue_effect(state: ResolutionState) -> FinalDisposition:
    return {
        ResolutionState.UNRESOLVED: FinalDisposition.UNRESOLVED_ASSET,
        ResolutionState.AMBIGUOUS: FinalDisposition.AMBIGUOUS_ASSET,
        ResolutionState.CONFLICT: FinalDisposition.CONFLICT,
        ResolutionState.QUARANTINED: FinalDisposition.QUARANTINED,
    }[state]


def _severity(state: ResolutionState) -> IssueSeverity:
    return (
        IssueSeverity.WARNING
        if state in {ResolutionState.UNRESOLVED, ResolutionState.AMBIGUOUS}
        else IssueSeverity.ERROR
    )


def _record_fingerprint(
    record: StagingRecord,
    authority: _SourceAuthority,
    decision: AssetResolutionDecision,
) -> bytes:
    return fingerprint_payload(
        {
            "contract_id": str(authority.contract.id),
            "contract_version": authority.contract.contract_version,
            "decision": decision.state.value,
            "normalized_record_fingerprint": (
                record.validation_fingerprint.hex() if record.validation_fingerprint else None
            ),
            "resolved_asset_id": (
                str(decision.resolved_asset_id) if decision.resolved_asset_id else None
            ),
            "source_instance_id": str(authority.instance.id),
            "source_instance_version": authority.instance.version_no,
        }
    )


def _summaries(
    session: Session, access: TenantAccessContext, batch_id: UUID
) -> tuple[ResolvedRecordSummary, ...]:
    records = session.scalars(
        sa.select(StagingRecord)
        .where(
            StagingRecord.tenant_id == access.tenant_id,
            StagingRecord.batch_id == batch_id,
            StagingRecord.validation_state == ValidationState.VALID,
        )
        .order_by(StagingRecord.record_sequence)
    )
    return tuple(
        ResolvedRecordSummary(
            record.id,
            record.record_sequence,
            ResolutionState(record.resolution_state),
            PublicationState(record.publication_state),
            record.resolved_asset_id,
        )
        for record in records
    )


def _counts(records: tuple[ResolvedRecordSummary, ...]) -> AssetResolutionCounts:
    return AssetResolutionCounts(
        total=len(records),
        matched=sum(item.resolution_state is ResolutionState.MATCHED for item in records),
        unresolved=sum(item.resolution_state is ResolutionState.UNRESOLVED for item in records),
        ambiguous=sum(item.resolution_state is ResolutionState.AMBIGUOUS for item in records),
        conflict=sum(item.resolution_state is ResolutionState.CONFLICT for item in records),
        quarantined=sum(item.resolution_state is ResolutionState.QUARANTINED for item in records),
        ready=sum(item.publication_state is PublicationState.READY for item in records),
    )


def resolve_import_assets(
    session: Session,
    access: TenantAccessContext,
    *,
    import_id: UUID,
    expected_version: int,
    correlation_id: UUID,
) -> ResolveImportResult:
    _require_transaction(session)
    lock_command_correlation(session, access, correlation_id)
    request_fingerprint = fingerprint_payload(
        {
            "command": COMMAND_TYPE,
            "expected_version": expected_version,
            "import_id": str(import_id),
        }
    )
    replay = replay_command_batch(
        session,
        access,
        correlation_id=correlation_id,
        command_type=COMMAND_TYPE,
        request_fingerprint=request_fingerprint,
    )
    if replay is not None:
        records = _summaries(session, access, replay.id)
        return ResolveImportResult(
            replay, BatchState.TECHNICAL_PREVIEW_READY, _counts(records), records, True
        )

    batch, authority = _load_batch_authority(session, access, import_id)
    previous_state = BatchState(batch.state)
    if previous_state not in {
        BatchState.VALIDATED,
        BatchState.TECHNICAL_PREVIEW_READY,
    }:
        raise InvalidBatchTransition("import cannot resolve assets in its current state")
    if batch.version_no != expected_version:
        raise IngestionVersionConflict("import version is stale")

    records = tuple(
        session.scalars(
            sa.select(StagingRecord)
            .where(
                StagingRecord.tenant_id == access.tenant_id,
                StagingRecord.batch_id == batch.id,
                StagingRecord.validation_state == ValidationState.VALID,
                StagingRecord.resolution_state == ResolutionState.NOT_ATTEMPTED,
            )
            .order_by(StagingRecord.record_sequence)
            .with_for_update()
        )
    )
    decisions: list[tuple[StagingRecord, AssetResolutionDecision]] = []
    for record in records:
        resolution_input = resolution_input_from_payload(record.normalized_payload)
        payload_namespace = record.normalized_payload.get("source_namespace")
        payload_source = record.normalized_payload.get("source_system")
        authority_matches = (
            payload_namespace == authority.instance.namespace
            and payload_source == authority.source_code
        )
        _ensure_deterministic_asset(
            session,
            access,
            record=record,
            authority=authority,
            authority_matches=authority_matches,
            resolution_input=resolution_input,
        )
        candidates = find_asset_resolution_candidates(
            session,
            access,
            source_system=authority.instance.namespace,
            source_asset_id=resolution_input.source_asset_id,
            weak_identifiers=resolution_input.weak_identifiers,
        )
        decisions.append(
            (
                record,
                decide_asset_resolution(
                    resolution_input,
                    candidates,
                    source_authority_matches=authority_matches,
                    source_instance_active=(
                        authority.instance.status == SourceInstanceStatus.ACTIVE
                    ),
                    supports_strong_source_asset_id=(
                        authority.contract.supports_strong_source_asset_id
                    ),
                ),
            )
        )

    final_state = BatchState.ASSET_RESOLUTION_COMPLETED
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
    sequence = 1
    transition_batch(
        session,
        access,
        batch_id=batch.id,
        new_state=BatchState.RESOLVING_ASSETS,
        now=datetime.now(UTC),
    )
    record_event(
        session,
        access,
        batch_id=batch.id,
        correlation_id=correlation_id,
        event_sequence=sequence,
        event_type=EventType.BATCH_STATE_CHANGED,
        actor_kind=ActorKind.HUMAN,
        previous_state=previous_state,
        new_state=BatchState.RESOLVING_ASSETS,
        changes={"state": BatchState.RESOLVING_ASSETS},
    )
    sequence += 1

    classification_decisions = resolved_classifications(session, access, batch.id)
    for record, decision in decisions:
        record.resolution_state = decision.state
        record.resolved_asset_id = decision.resolved_asset_id
        classification_ready = _classification_ready(record, classification_decisions)
        record.publication_state = (
            PublicationState.READY
            if decision.state is ResolutionState.MATCHED and classification_ready
            else PublicationState.NOT_READY
        )
        record.resolution_fingerprint = _record_fingerprint(record, authority, decision)
        record.updated_at = datetime.now(UTC)
        record.version_no += 1
        if decision.issue_code is not None:
            add_staging_issue(
                session,
                access,
                batch_id=batch.id,
                staging_record_id=record.id,
                phase=IssuePhase.RESOLVE_ASSET,
                issue_code=decision.issue_code,
                severity=_severity(decision.state),
                safe_message=decision.safe_message or "Asset resolution requires review.",
                disposition_effect=_issue_effect(decision.state),
            )
        if decision.state is ResolutionState.MATCHED and not classification_ready:
            add_staging_issue(
                session,
                access,
                batch_id=batch.id,
                staging_record_id=record.id,
                phase=IssuePhase.CLASSIFY,
                issue_code="CLASSIFICATION_UNRESOLVED",
                severity=IssueSeverity.WARNING,
                safe_message="Finding classification requires review before publication.",
            )
        record_event(
            session,
            access,
            batch_id=batch.id,
            staging_record_id=record.id,
            correlation_id=correlation_id,
            event_sequence=sequence,
            event_type=EventType.STAGING_RECORD_RESOLVED,
            actor_kind=ActorKind.HUMAN,
            previous_state=ResolutionState.NOT_ATTEMPTED,
            new_state=decision.state,
            changes={
                "publication_state": record.publication_state,
                "resolution_state": decision.state,
                "resolved_asset_id": (
                    str(decision.resolved_asset_id) if decision.resolved_asset_id else None
                ),
            },
            reason=(decision.issue_code.value if decision.issue_code else None),
        )
        sequence += 1

    result_records = tuple(
        ResolvedRecordSummary(
            record.id,
            record.record_sequence,
            decision.state,
            PublicationState(record.publication_state),
            decision.resolved_asset_id,
        )
        for record, decision in decisions
    )
    counts = _counts(result_records)
    batch.unresolved_records = counts.unresolved
    batch.ambiguous_records = counts.ambiguous
    batch.conflict_records = counts.conflict
    batch.quarantined_records = counts.quarantined
    batch.ready_records = counts.ready
    transition_batch(
        session,
        access,
        batch_id=batch.id,
        new_state=final_state,
        now=datetime.now(UTC),
    )
    record_event(
        session,
        access,
        batch_id=batch.id,
        correlation_id=correlation_id,
        event_sequence=sequence,
        event_type=EventType.BATCH_STATE_CHANGED,
        actor_kind=ActorKind.HUMAN,
        previous_state=BatchState.RESOLVING_ASSETS,
        new_state=final_state,
        changes={
            "ambiguous": counts.ambiguous,
            "conflict": counts.conflict,
            "matched": counts.matched,
            "quarantined": counts.quarantined,
            "ready": counts.ready,
            "state": final_state,
            "unresolved": counts.unresolved,
        },
    )
    return ResolveImportResult(batch, previous_state, counts, result_records, False)
