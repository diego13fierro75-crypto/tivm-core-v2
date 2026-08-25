"""Comparación histórica reproducible y aprobación humana de imports."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.orm import Session

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.classification_review_service import (
    classification_for_record,
    pending_review_count,
    resolved_classifications,
)
from tivm_core.modules.ingestion.fingerprints import fingerprint_payload
from tivm_core.modules.ingestion.models import (
    HistoricalComparison,
    HistoricalComparisonRecord,
    ImportApproval,
    ImportBatch,
    IngestionArtifact,
    StagingRecord,
    TechnicalSnapshot,
)
from tivm_core.modules.ingestion.publication_service import (
    _SourceAuthority,
    staging_record_to_observation_input,
)
from tivm_core.modules.ingestion.service import (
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
    PublicationState,
    ResolutionState,
    TechnicalSnapshotState,
    ValidationState,
)
from tivm_core.modules.source_management.models import SourceContract, SourceInstance, SourceSystem
from tivm_core.modules.vulnerability_management.models import Finding, Observation
from tivm_core.modules.vulnerability_management.service import (
    InvalidFindingInput,
    historical_identity_key,
    historical_identity_version,
)

COMPARE_COMMAND = "PREPARE_HISTORICAL_COMPARISON"
APPROVE_COMMAND = "APPROVE_IMPORT"


class ComparisonResult(StrEnum):
    NEW = "NEW"
    REOBSERVED = "REOBSERVED"
    EVIDENCE_VARIANT = "EVIDENCE_VARIANT"
    DUPLICATE = "DUPLICATE"
    REJECTED = "REJECTED"
    NOT_PROCESSABLE = "NOT_PROCESSABLE"


@dataclass(frozen=True, slots=True)
class ComparisonCounts:
    total: int
    new: int
    reobserved: int
    evidence_variant: int
    duplicate: int
    rejected: int
    not_processable: int
    informational: int
    matched_assets: int
    unmatched_assets: int
    warnings: int


@dataclass(frozen=True, slots=True)
class ComparisonRecordSummary:
    staging_record_id: UUID
    record_sequence: int
    result: ComparisonResult
    is_informational: bool
    matched_finding_id: UUID | None
    reason_code: str | None


@dataclass(frozen=True, slots=True)
class ComparisonView:
    batch: ImportBatch
    comparison: HistoricalComparison
    counts: ComparisonCounts
    records: tuple[ComparisonRecordSummary, ...]


@dataclass(frozen=True, slots=True)
class ApprovalResult:
    approval: ImportApproval
    batch: ImportBatch
    replay: bool


def _counts(comparison: HistoricalComparison) -> ComparisonCounts:
    return ComparisonCounts(
        total=comparison.total_records,
        new=comparison.new_count,
        reobserved=comparison.reobserved_count,
        evidence_variant=comparison.evidence_variant_count,
        duplicate=comparison.duplicate_count,
        rejected=comparison.rejected_count,
        not_processable=comparison.not_processable_count,
        informational=comparison.informational_count,
        matched_assets=comparison.matched_assets_count,
        unmatched_assets=comparison.unmatched_assets_count,
        warnings=comparison.warning_count,
    )


def _view(session: Session, comparison: HistoricalComparison) -> ComparisonView:
    batch = session.scalar(
        sa.select(ImportBatch).where(
            ImportBatch.tenant_id == comparison.tenant_id,
            ImportBatch.id == comparison.batch_id,
        )
    )
    if batch is None:
        raise IngestionNotFound("import not found")
    rows = tuple(
        session.scalars(
            sa.select(HistoricalComparisonRecord)
            .where(
                HistoricalComparisonRecord.tenant_id == comparison.tenant_id,
                HistoricalComparisonRecord.comparison_id == comparison.id,
            )
            .order_by(HistoricalComparisonRecord.record_sequence)
        )
    )
    return ComparisonView(
        batch=batch,
        comparison=comparison,
        counts=_counts(comparison),
        records=tuple(
            ComparisonRecordSummary(
                staging_record_id=row.staging_record_id,
                record_sequence=row.record_sequence,
                result=ComparisonResult(row.result),
                is_informational=row.is_informational,
                matched_finding_id=row.matched_finding_id,
                reason_code=row.reason_code,
            )
            for row in rows
        ),
    )


def get_historical_comparison(
    session: Session, access: TenantAccessContext, import_id: UUID
) -> ComparisonView:
    _require_transaction(session)
    comparison = session.scalar(
        sa.select(HistoricalComparison).where(
            HistoricalComparison.tenant_id == access.tenant_id,
            HistoricalComparison.batch_id == import_id,
        )
    )
    if comparison is None:
        raise IngestionNotFound("historical comparison not found")
    return _view(session, comparison)


def _load_scope(
    session: Session, access: TenantAccessContext, import_id: UUID
) -> tuple[ImportBatch, _SourceAuthority, TechnicalSnapshot, tuple[StagingRecord, ...]]:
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
    snapshot = session.scalar(
        sa.select(TechnicalSnapshot).where(
            TechnicalSnapshot.tenant_id == access.tenant_id,
            TechnicalSnapshot.batch_id == batch.id,
            TechnicalSnapshot.state == TechnicalSnapshotState.CURRENT,
        )
    )
    if snapshot is None:
        raise InvalidBatchTransition("current technical snapshot is required")
    records = tuple(
        session.scalars(
            sa.select(StagingRecord)
            .where(
                StagingRecord.tenant_id == access.tenant_id,
                StagingRecord.batch_id == batch.id,
            )
            .order_by(StagingRecord.record_sequence)
            .with_for_update()
        )
    )
    return batch, _SourceAuthority(artifact, instance, contract, source_code), snapshot, records


def _existing_source_observation(
    session: Session,
    access: TenantAccessContext,
    authority: _SourceAuthority,
    record: StagingRecord,
    source_occurrence_id: str | None,
) -> tuple[Observation | None, bool]:
    if source_occurrence_id is not None:
        return (
            session.scalar(
                sa.select(Observation).where(
                    Observation.tenant_id == access.tenant_id,
                    Observation.source_instance_id == authority.instance.id,
                    Observation.source_namespace == authority.instance.namespace,
                    Observation.source_occurrence_id == source_occurrence_id,
                )
            ),
            True,
        )
    if record.source_record_fingerprint is None:
        return None, False
    return (
        session.scalar(
            sa.select(Observation).where(
                Observation.tenant_id == access.tenant_id,
                Observation.source_system == authority.source_code,
                Observation.source_namespace == authority.instance.namespace,
                Observation.source_record_fingerprint == record.source_record_fingerprint,
            )
        ),
        False,
    )


def _chronological_record_key(record: StagingRecord) -> tuple[datetime, int]:
    observed = record.normalized_payload.get("observed_at")
    value = observed.get("value") if isinstance(observed, dict) else None
    try:
        parsed = datetime.fromisoformat(value) if isinstance(value, str) else datetime.max
    except ValueError:
        parsed = datetime.max
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed, record.record_sequence


def prepare_historical_comparison(
    session: Session,
    access: TenantAccessContext,
    *,
    import_id: UUID,
    expected_version: int,
    correlation_id: UUID,
) -> ComparisonView:
    """Compara sin DML canónico y congela el resultado contra el snapshot exacto."""
    _require_transaction(session)
    lock_command_correlation(session, access, correlation_id)
    batch, authority, snapshot, records = _load_scope(session, access, import_id)
    request_fingerprint = fingerprint_payload(
        {
            "command": COMPARE_COMMAND,
            "expected_version": expected_version,
            "import_id": str(import_id),
            "snapshot_id": str(snapshot.id),
            "snapshot_sha256": snapshot.snapshot_sha256.hex(),
            "records": [
                {
                    "id": str(record.id),
                    "version": record.version_no,
                    "resolution_fingerprint": (
                        record.resolution_fingerprint.hex()
                        if record.resolution_fingerprint is not None
                        else None
                    ),
                }
                for record in records
            ],
        }
    )
    replay = replay_command_batch(
        session,
        access,
        correlation_id=correlation_id,
        command_type=COMPARE_COMMAND,
        request_fingerprint=request_fingerprint,
    )
    if replay is not None:
        comparison = session.scalar(
            sa.select(HistoricalComparison).where(
                HistoricalComparison.tenant_id == access.tenant_id,
                HistoricalComparison.batch_id == replay.id,
            )
        )
        if comparison is None:
            raise IngestionNotFound("historical comparison not found")
        return _view(session, comparison)
    if batch.state != BatchState.ASSET_RESOLUTION_COMPLETED:
        raise InvalidBatchTransition("import is not ready for historical comparison")
    if batch.version_no != expected_version:
        raise IngestionVersionConflict("import version is stale")
    if pending_review_count(session, access, import_id):
        raise InvalidBatchTransition("classification reviews must be resolved before comparison")
    if len(records) != snapshot.total_records:
        raise InvalidBatchTransition("snapshot record accounting changed")

    prepared: list[dict[str, object]] = []
    classification_decisions = resolved_classifications(session, access, batch.id)
    seen_identity: dict[bytes, tuple[UUID, set[bytes], Finding | None]] = {}
    seen_occurrence: dict[str, UUID] = {}
    matched_assets: set[UUID] = set()
    for record in sorted(records, key=_chronological_record_key):
        payload = record.normalized_payload
        classification = classification_for_record(record, classification_decisions)
        informational = classification == "INFORMATIONAL"
        result = ComparisonResult.NOT_PROCESSABLE
        reason: str | None = None
        identity_key: bytes | None = None
        identity_version: int | None = None
        finding: Finding | None = None
        existing_observation: Observation | None = None
        duplicate_of: UUID | None = None
        consolidated_into: UUID | None = None
        planned_from: UUID | None = None

        if record.validation_state == ValidationState.INVALID:
            result = (
                ComparisonResult.NOT_PROCESSABLE
                if "parser_error" in payload
                else ComparisonResult.REJECTED
            )
            reason = (
                "PARSER_RECORD_NOT_PROCESSABLE"
                if result is ComparisonResult.NOT_PROCESSABLE
                else "VALIDATION_REJECTED"
            )
        elif (
            record.resolution_state != ResolutionState.MATCHED
            or record.resolved_asset_id is None
            or record.publication_state != PublicationState.READY
        ):
            result = ComparisonResult.NOT_PROCESSABLE
            reason = f"ASSET_{record.resolution_state}"
        else:
            matched_assets.add(record.resolved_asset_id)
            try:
                mapped = staging_record_to_observation_input(
                    record,
                    authority=authority,
                    snapshot=snapshot,
                    classification_override=classification,
                )
                identity_key = historical_identity_key(access, mapped.item)
                identity_version = historical_identity_version(mapped.item)
            except (InvalidFindingInput, InvalidIngestionInput):
                mapped = None
            if mapped is None or mapped.quarantine_issue is not None:
                identity_key = None
                reason = (
                    mapped.quarantine_issue if mapped is not None else "MAPPING_NOT_PROCESSABLE"
                )
            elif identity_key is None:
                reason = "HISTORICAL_IDENTITY_INSUFFICIENT"
            else:
                source_occurrence_id = mapped.item.source_occurrence_id
                existing_observation, strong_replay = _existing_source_observation(
                    session, access, authority, record, source_occurrence_id
                )
                if existing_observation is not None:
                    if strong_replay or (
                        existing_observation.evidence_sha256 == mapped.item.evidence_sha256
                    ):
                        result = ComparisonResult.DUPLICATE
                        finding = (
                            session.scalar(
                                sa.select(Finding).where(
                                    Finding.tenant_id == access.tenant_id,
                                    Finding.id == existing_observation.finding_id,
                                )
                            )
                            if existing_observation.finding_id is not None
                            else None
                        )
                        reason = "SOURCE_RECORD_ALREADY_PUBLISHED"
                    else:
                        identity_key = None
                        existing_observation = None
                        reason = "SOURCE_RECORD_CONFLICT"
                elif source_occurrence_id is not None and source_occurrence_id in seen_occurrence:
                    result = ComparisonResult.DUPLICATE
                    duplicate_of = seen_occurrence[source_occurrence_id]
                    reason = "SOURCE_OCCURRENCE_REPLAY_WITHIN_IMPORT"
                elif identity_key in seen_identity:
                    original_id, evidence_hashes, original_finding = seen_identity[identity_key]
                    identity_context = payload.get("source_identity_context")
                    aggregation = (
                        identity_context.get("evidence_aggregation")
                        if isinstance(identity_context, dict)
                        else None
                    )
                    if aggregation == "HISTORICAL_OCCURRENCES":
                        result = ComparisonResult.REOBSERVED
                        finding = original_finding
                        planned_from = original_id if original_finding is None else None
                        evidence_hashes.add(mapped.item.evidence_sha256)
                        reason = "HISTORICAL_REOBSERVATION_WITHIN_IMPORT"
                    elif (
                        aggregation == "WITHIN_FINDING"
                        and mapped.item.evidence_sha256 not in evidence_hashes
                    ):
                        result = ComparisonResult.EVIDENCE_VARIANT
                        consolidated_into = original_id
                        finding = original_finding
                        evidence_hashes.add(mapped.item.evidence_sha256)
                        reason = "EVIDENCE_VARIANT_WITHIN_IMPORT"
                    else:
                        result = ComparisonResult.DUPLICATE
                        duplicate_of = original_id
                        reason = "DUPLICATE_WITHIN_IMPORT"
                else:
                    finding_query = sa.select(Finding).where(
                        Finding.tenant_id == access.tenant_id,
                        Finding.asset_id == record.resolved_asset_id,
                        Finding.deduplication_version == identity_version,
                        Finding.deduplication_key == identity_key,
                    )
                    if mapped.item.source_identity_context is None:
                        finding_query = finding_query.where(
                            Finding.finding_type == mapped.item.normalized_finding_type.value
                        )
                    finding = session.scalar(finding_query)
                    result = (
                        ComparisonResult.REOBSERVED if finding is not None else ComparisonResult.NEW
                    )
                    seen_identity[identity_key] = (
                        record.id,
                        {mapped.item.evidence_sha256},
                        finding,
                    )
                if source_occurrence_id is not None:
                    seen_occurrence.setdefault(source_occurrence_id, record.id)

        prepared.append(
            {
                "record": record,
                "result": result,
                "informational": informational,
                "identity_key": identity_key,
                "identity_version": identity_version if identity_key is not None else None,
                "finding": finding,
                "observation": existing_observation,
                "duplicate_of": duplicate_of,
                "consolidated_into": consolidated_into,
                "planned_from": planned_from,
                "reason": reason,
            }
        )

    def result_count(value: ComparisonResult) -> int:
        return sum(item["result"] is value for item in prepared)

    history_basis = fingerprint_payload(
        {
            "identity_versions": sorted(
                {
                    item["identity_version"]
                    for item in prepared
                    if isinstance(item["identity_version"], int)
                }
            ),
            "rows": [
                {
                    "identity": (
                        item["identity_key"].hex()
                        if isinstance(item["identity_key"], bytes)
                        else None
                    ),
                    "finding_id": (
                        str(item["finding"].id) if isinstance(item["finding"], Finding) else None
                    ),
                    "finding_version": (
                        item["finding"].version_no if isinstance(item["finding"], Finding) else None
                    ),
                    "informational": bool(item["informational"]),
                    "matched_observation_id": (
                        str(item["observation"].id)
                        if isinstance(item["observation"], Observation)
                        else None
                    ),
                    "duplicate_of_staging_record_id": (
                        str(item["duplicate_of"])
                        if isinstance(item["duplicate_of"], UUID)
                        else None
                    ),
                    "consolidated_into_staging_record_id": (
                        str(item["consolidated_into"])
                        if isinstance(item["consolidated_into"], UUID)
                        else None
                    ),
                    "planned_from_staging_record_id": (
                        str(item["planned_from"])
                        if isinstance(item["planned_from"], UUID)
                        else None
                    ),
                    "reason": item["reason"],
                    "record_id": str(item["record"].id),
                    "result": item["result"].value,
                }
                for item in prepared
            ],
        }
    )
    counts_payload = {
        "total": len(prepared),
        "new": result_count(ComparisonResult.NEW),
        "reobserved": result_count(ComparisonResult.REOBSERVED),
        "evidence_variant": result_count(ComparisonResult.EVIDENCE_VARIANT),
        "duplicate": result_count(ComparisonResult.DUPLICATE),
        "rejected": result_count(ComparisonResult.REJECTED),
        "not_processable": result_count(ComparisonResult.NOT_PROCESSABLE),
        "informational": sum(bool(item["informational"]) for item in prepared),
        "matched_assets": len(matched_assets),
        "unmatched_assets": sum(item["record"].resolved_asset_id is None for item in prepared),
        "warnings": snapshot.warning_count,
    }
    comparison_hash = fingerprint_payload(
        {
            "artifact_id": str(authority.artifact.id),
            "batch_id": str(batch.id),
            "counts": counts_payload,
            "history_basis_sha256": history_basis.hex(),
            "snapshot_id": str(snapshot.id),
            "snapshot_sha256": snapshot.snapshot_sha256.hex(),
        }
    )
    comparison = HistoricalComparison(
        tenant_id=access.tenant_id,
        batch_id=batch.id,
        artifact_id=authority.artifact.id,
        technical_snapshot_id=snapshot.id,
        source_instance_id=authority.instance.id,
        snapshot_sha256=snapshot.snapshot_sha256,
        history_basis_sha256=history_basis,
        comparison_sha256=comparison_hash,
        total_records=counts_payload["total"],
        new_count=counts_payload["new"],
        reobserved_count=counts_payload["reobserved"],
        evidence_variant_count=counts_payload["evidence_variant"],
        duplicate_count=counts_payload["duplicate"],
        rejected_count=counts_payload["rejected"],
        not_processable_count=counts_payload["not_processable"],
        informational_count=counts_payload["informational"],
        matched_assets_count=counts_payload["matched_assets"],
        unmatched_assets_count=counts_payload["unmatched_assets"],
        warning_count=counts_payload["warnings"],
        created_by_principal_id=access.principal_id,
    )
    session.add(comparison)
    session.flush()
    for item in prepared:
        finding = item["finding"]
        observation = item["observation"]
        session.add(
            HistoricalComparisonRecord(
                tenant_id=access.tenant_id,
                comparison_id=comparison.id,
                batch_id=batch.id,
                staging_record_id=item["record"].id,
                record_sequence=item["record"].record_sequence,
                result=item["result"],
                is_informational=item["informational"],
                historical_identity_key=item["identity_key"],
                historical_identity_version=(
                    item["identity_version"] if item["identity_key"] is not None else None
                ),
                matched_finding_id=(finding.id if isinstance(finding, Finding) else None),
                matched_finding_version=(
                    finding.version_no if isinstance(finding, Finding) else None
                ),
                matched_observation_id=(
                    observation.id if isinstance(observation, Observation) else None
                ),
                duplicate_of_staging_record_id=item["duplicate_of"],
                consolidated_into_staging_record_id=item["consolidated_into"],
                planned_from_staging_record_id=item["planned_from"],
                reason_code=item["reason"],
            )
        )
    register_command_receipt(
        session,
        access,
        correlation_id=correlation_id,
        command_type=COMPARE_COMMAND,
        request_fingerprint=request_fingerprint,
        batch_id=batch.id,
        result_type="HISTORICAL_COMPARISON",
        result_status=BatchState.HISTORICAL_COMPARISON_READY,
        result_id=comparison.id,
    )
    transition_batch(
        session,
        access,
        batch_id=batch.id,
        new_state=BatchState.HISTORICAL_COMPARISON_READY,
        now=datetime.now(UTC),
    )
    record_event(
        session,
        access,
        batch_id=batch.id,
        correlation_id=correlation_id,
        event_sequence=1,
        event_type=EventType.BATCH_STATE_CHANGED,
        actor_kind=ActorKind.HUMAN,
        previous_state=BatchState.ASSET_RESOLUTION_COMPLETED,
        new_state=BatchState.HISTORICAL_COMPARISON_READY,
        changes={"comparison_id": str(comparison.id), **counts_payload},
    )
    session.flush()
    return _view(session, comparison)


def approve_import(
    session: Session,
    access: TenantAccessContext,
    *,
    import_id: UUID,
    comparison_id: UUID,
    expected_version: int,
    accept_warnings: bool,
    correlation_id: UUID,
) -> ApprovalResult:
    """Aprueba exactamente artifact, snapshot, comparación y conteos persistidos."""
    _require_transaction(session)
    lock_command_correlation(session, access, correlation_id)
    batch = session.scalar(
        sa.select(ImportBatch)
        .where(ImportBatch.tenant_id == access.tenant_id, ImportBatch.id == import_id)
        .with_for_update()
    )
    if batch is None:
        raise IngestionNotFound("import not found")
    comparison = session.scalar(
        sa.select(HistoricalComparison).where(
            HistoricalComparison.tenant_id == access.tenant_id,
            HistoricalComparison.id == comparison_id,
            HistoricalComparison.batch_id == import_id,
        )
    )
    if comparison is None:
        raise IngestionNotFound("historical comparison not found")
    request_fingerprint = fingerprint_payload(
        {
            "accept_warnings": accept_warnings,
            "command": APPROVE_COMMAND,
            "comparison_id": str(comparison.id),
            "comparison_sha256": comparison.comparison_sha256.hex(),
            "expected_version": expected_version,
            "import_id": str(import_id),
            "snapshot_sha256": comparison.snapshot_sha256.hex(),
        }
    )
    replay = replay_command_batch(
        session,
        access,
        correlation_id=correlation_id,
        command_type=APPROVE_COMMAND,
        request_fingerprint=request_fingerprint,
    )
    if replay is not None:
        approval = session.scalar(
            sa.select(ImportApproval).where(
                ImportApproval.tenant_id == access.tenant_id,
                ImportApproval.batch_id == replay.id,
            )
        )
        if approval is None:
            raise IngestionNotFound("import approval not found")
        return ApprovalResult(approval, replay, True)
    if batch.state != BatchState.HISTORICAL_COMPARISON_READY:
        raise InvalidBatchTransition("import is not ready for approval")
    if batch.version_no != expected_version:
        raise IngestionVersionConflict("import version is stale")
    if pending_review_count(session, access, import_id):
        raise InvalidBatchTransition("classification reviews must be resolved before approval")
    snapshot = session.scalar(
        sa.select(TechnicalSnapshot).where(
            TechnicalSnapshot.tenant_id == access.tenant_id,
            TechnicalSnapshot.id == comparison.technical_snapshot_id,
            TechnicalSnapshot.batch_id == batch.id,
            TechnicalSnapshot.state == TechnicalSnapshotState.CURRENT,
        )
    )
    if snapshot is None or snapshot.snapshot_sha256 != comparison.snapshot_sha256:
        raise InvalidBatchTransition("technical snapshot changed")
    if comparison.warning_count and not accept_warnings:
        raise InvalidIngestionInput("comparison warnings require explicit acceptance")
    approval_hash = fingerprint_payload(
        {
            "actor": str(access.principal_id),
            "artifact_id": str(comparison.artifact_id),
            "comparison_id": str(comparison.id),
            "comparison_sha256": comparison.comparison_sha256.hex(),
            "counts": asdict(_counts(comparison)),
            "snapshot_id": str(snapshot.id),
            "snapshot_sha256": snapshot.snapshot_sha256.hex(),
            "warnings_accepted": accept_warnings,
        }
    )
    approval = ImportApproval(
        tenant_id=access.tenant_id,
        batch_id=batch.id,
        artifact_id=comparison.artifact_id,
        technical_snapshot_id=snapshot.id,
        comparison_id=comparison.id,
        snapshot_sha256=snapshot.snapshot_sha256,
        comparison_sha256=comparison.comparison_sha256,
        approval_sha256=approval_hash,
        warning_count=comparison.warning_count,
        warnings_accepted=accept_warnings,
        approved_by_principal_id=access.principal_id,
    )
    session.add(approval)
    session.flush()
    register_command_receipt(
        session,
        access,
        correlation_id=correlation_id,
        command_type=APPROVE_COMMAND,
        request_fingerprint=request_fingerprint,
        batch_id=batch.id,
        result_type="IMPORT_APPROVAL",
        result_status=BatchState.READY_TO_PUBLISH,
        result_id=approval.id,
    )
    transition_batch(
        session,
        access,
        batch_id=batch.id,
        new_state=BatchState.READY_TO_PUBLISH,
        now=datetime.now(UTC),
    )
    record_event(
        session,
        access,
        batch_id=batch.id,
        correlation_id=correlation_id,
        event_sequence=1,
        event_type=EventType.BATCH_STATE_CHANGED,
        actor_kind=ActorKind.HUMAN,
        previous_state=BatchState.HISTORICAL_COMPARISON_READY,
        new_state=BatchState.READY_TO_PUBLISH,
        changes={
            "approval_id": str(approval.id),
            "comparison_id": str(comparison.id),
            "snapshot_id": str(snapshot.id),
            "warnings_accepted": accept_warnings,
        },
    )
    session.flush()
    return ApprovalResult(approval, batch, False)
