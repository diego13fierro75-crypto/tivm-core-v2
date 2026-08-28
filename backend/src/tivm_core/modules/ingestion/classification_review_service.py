"""Resolución auditable, agrupada y tenant-aware de REVIEW_REQUIRED en imports."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.orm import Session

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.fingerprints import fingerprint_payload
from tivm_core.modules.ingestion.models import (
    ClassificationReview,
    ImportBatch,
    IngestionArtifact,
    ParserRun,
    ProfileRun,
    StagingRecord,
    TechnicalSnapshot,
)
from tivm_core.modules.ingestion.persistent_pentest_severity import (
    normalize_persistent_pentest_reported_severity,
    persistent_pentest_technical_severity,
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
from tivm_core.modules.ingestion.states import ActorKind, BatchState, EventType, ParserRunState
from tivm_core.modules.ingestion.technical_snapshot import create_technical_snapshot

COMMAND_TYPE = "RESOLVE_IMPORT_CLASSIFICATION_REVIEW"
ALLOWED_DECISIONS = frozenset({"ACTIONABLE", "INFORMATIONAL"})


@dataclass(frozen=True, slots=True)
class ReviewItem:
    id: UUID
    import_id: UUID
    source_instance_id: UUID
    source_definition_key: str
    source_definition_name: str
    proposed_classification: str
    final_classification: str | None
    source_record_count: int
    decided_by_principal_id: UUID | None
    decided_at: datetime | None
    decision_reason: str | None
    correlation_id: UUID | None
    version_no: int


@dataclass(frozen=True, slots=True)
class ReviewList:
    import_id: UUID
    batch_state: str
    batch_version_no: int
    pending_count: int
    items: tuple[ReviewItem, ...]


@dataclass(frozen=True, slots=True)
class ResolveReviewResult:
    batch: ImportBatch
    review: ReviewItem
    pending_count: int
    snapshot: TechnicalSnapshot | None
    replay: bool


def _present_text(payload: dict[str, object], name: str) -> str | None:
    field = payload.get(name)
    if not isinstance(field, dict) or field.get("state") != "PRESENT":
        return None
    value = field.get("value")
    return value.strip() if isinstance(value, str) and value.strip() else None


def _source_definition(record: StagingRecord) -> tuple[str, str] | None:
    payload = record.normalized_payload
    key = _present_text(payload, "plugin_id")
    name = _present_text(payload, "reported_title") or _present_text(payload, "plugin_name")
    if key is None or name is None:
        return None
    return key, name


def _record_definition(record: StagingRecord) -> tuple[str, str] | None:
    if record.normalized_payload.get("finding_type_candidate") is not None:
        return None
    return _source_definition(record)


def create_classification_reviews(
    session: Session,
    access: TenantAccessContext,
    *,
    batch: ImportBatch,
    source_instance_id: UUID,
    records: tuple[StagingRecord, ...],
) -> tuple[ClassificationReview, ...]:
    """Crea una fila pendiente por definición; nunca clasifica por default."""
    _require_transaction(session)
    grouped: dict[str, str] = {}
    for record in records:
        definition = _record_definition(record)
        if definition is None:
            continue
        key, name = definition
        previous = grouped.setdefault(key, name)
        if previous != name:
            raise InvalidIngestionInput("source definition name is inconsistent within import")
    reviews = tuple(
        ClassificationReview(
            tenant_id=access.tenant_id,
            batch_id=batch.id,
            source_instance_id=source_instance_id,
            source_definition_key=key,
            source_definition_name=name,
            proposed_classification="REVIEW_REQUIRED",
        )
        for key, name in sorted(grouped.items())
    )
    session.add_all(reviews)
    session.flush()
    return reviews


def _batch(
    session: Session, access: TenantAccessContext, import_id: UUID, *, lock: bool = False
) -> ImportBatch:
    query = sa.select(ImportBatch).where(
        ImportBatch.tenant_id == access.tenant_id,
        ImportBatch.id == import_id,
    )
    if lock:
        query = query.with_for_update()
    batch = session.scalar(query)
    if batch is None:
        raise IngestionNotFound("import not found")
    return batch


def _records(
    session: Session, access: TenantAccessContext, import_id: UUID
) -> tuple[StagingRecord, ...]:
    return tuple(
        session.scalars(
            sa.select(StagingRecord)
            .where(
                StagingRecord.tenant_id == access.tenant_id,
                StagingRecord.batch_id == import_id,
            )
            .order_by(StagingRecord.record_sequence)
        )
    )


def _review_item(review: ClassificationReview, records: tuple[StagingRecord, ...]) -> ReviewItem:
    record_count = 0
    for record in records:
        definition = _source_definition(record)
        if definition is not None and definition[0] == review.source_definition_key:
            record_count += 1
    return ReviewItem(
        id=review.id,
        import_id=review.batch_id,
        source_instance_id=review.source_instance_id,
        source_definition_key=review.source_definition_key,
        source_definition_name=review.source_definition_name,
        proposed_classification=review.proposed_classification,
        final_classification=review.final_classification,
        source_record_count=record_count,
        decided_by_principal_id=review.decided_by_principal_id,
        decided_at=review.decided_at,
        decision_reason=review.decision_reason,
        correlation_id=review.correlation_id,
        version_no=review.version_no,
    )


def list_classification_reviews(
    session: Session, access: TenantAccessContext, import_id: UUID
) -> ReviewList:
    _require_transaction(session)
    batch = _batch(session, access, import_id)
    reviews = tuple(
        session.scalars(
            sa.select(ClassificationReview)
            .where(
                ClassificationReview.tenant_id == access.tenant_id,
                ClassificationReview.batch_id == import_id,
            )
            .order_by(ClassificationReview.source_definition_key)
        )
    )
    records = _records(session, access, import_id)
    return ReviewList(
        import_id=batch.id,
        batch_state=batch.state,
        batch_version_no=batch.version_no,
        pending_count=sum(review.final_classification is None for review in reviews),
        items=tuple(_review_item(review, records) for review in reviews),
    )


def pending_review_count(session: Session, access: TenantAccessContext, import_id: UUID) -> int:
    return int(
        session.scalar(
            sa.select(sa.func.count())
            .select_from(ClassificationReview)
            .where(
                ClassificationReview.tenant_id == access.tenant_id,
                ClassificationReview.batch_id == import_id,
                ClassificationReview.final_classification.is_(None),
            )
        )
        or 0
    )


def resolved_classifications(
    session: Session, access: TenantAccessContext, import_id: UUID
) -> dict[str, str]:
    return {
        key: classification
        for key, classification in session.execute(
            sa.select(
                ClassificationReview.source_definition_key,
                ClassificationReview.final_classification,
            ).where(
                ClassificationReview.tenant_id == access.tenant_id,
                ClassificationReview.batch_id == import_id,
                ClassificationReview.final_classification.is_not(None),
            )
        )
        if classification is not None
    }


def classification_for_record(record: StagingRecord, decisions: dict[str, str]) -> str | None:
    candidate = record.normalized_payload.get("finding_type_candidate")
    if isinstance(candidate, str):
        return candidate
    definition = _source_definition(record)
    return decisions.get(definition[0]) if definition is not None else None


def _validate_final_classification(
    records: tuple[StagingRecord, ...],
    *,
    source_definition_key: str,
    final_classification: str,
) -> int:
    matched = 0
    for record in records:
        definition = _source_definition(record)
        if definition is None or definition[0] != source_definition_key:
            continue
        payload = record.normalized_payload
        reported = _present_text(payload, "reported_severity")
        normalized = normalize_persistent_pentest_reported_severity(reported)
        final_severity = persistent_pentest_technical_severity(reported, final_classification)
        candidate = payload.get("normalized_technical_severity_candidate")
        expected_candidate = normalized.value if normalized is not None else None
        if candidate not in {None, expected_candidate}:
            raise InvalidBatchTransition("reported severity normalization is inconsistent")
        if (
            final_classification == "ACTIONABLE"
            and (final_severity.value if final_severity is not None else None) != expected_candidate
        ):
            raise InvalidBatchTransition("final technical severity is inconsistent")
        matched += 1
    return matched


def _finalize_snapshot(
    session: Session,
    access: TenantAccessContext,
    batch: ImportBatch,
    *,
    correlation_id: UUID,
) -> TechnicalSnapshot:
    artifact = session.scalar(
        sa.select(IngestionArtifact).where(
            IngestionArtifact.tenant_id == access.tenant_id,
            IngestionArtifact.id == batch.artifact_id,
        )
    )
    profile = session.scalar(
        sa.select(ProfileRun)
        .where(ProfileRun.tenant_id == access.tenant_id, ProfileRun.batch_id == batch.id)
        .order_by(ProfileRun.run_sequence.desc())
        .limit(1)
    )
    parser = session.scalar(
        sa.select(ParserRun)
        .where(ParserRun.tenant_id == access.tenant_id, ParserRun.batch_id == batch.id)
        .order_by(ParserRun.run_sequence.desc())
        .limit(1)
    )
    if (
        artifact is None
        or profile is None
        or parser is None
        or parser.state != ParserRunState.SUCCEEDED
    ):
        raise InvalidBatchTransition("reviewed import technical authority is incomplete")
    snapshot = create_technical_snapshot(
        session,
        access,
        batch=batch,
        artifact=artifact,
        profile=profile,
        parser_run=parser,
    )
    previous = str(batch.state)
    transition_batch(
        session,
        access,
        batch_id=batch.id,
        new_state=BatchState.TECHNICAL_PREVIEW_READY,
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
        previous_state=previous,
        new_state=BatchState.TECHNICAL_PREVIEW_READY,
        changes={"classification_reviews_pending": 0, "snapshot_id": str(snapshot.id)},
    )
    return snapshot


def resolve_classification_review(
    session: Session,
    access: TenantAccessContext,
    *,
    import_id: UUID,
    review_id: UUID,
    final_classification: str,
    reason: str,
    expected_batch_version: int,
    expected_review_version: int,
    correlation_id: UUID,
) -> ResolveReviewResult:
    _require_transaction(session)
    decision = final_classification.strip().upper()
    rationale = reason.strip()
    if decision not in ALLOWED_DECISIONS or not 1 <= len(rationale) <= 1000:
        raise InvalidIngestionInput("classification decision and reason are required")
    lock_command_correlation(session, access, correlation_id)
    request_fingerprint = fingerprint_payload(
        {
            "command": COMMAND_TYPE,
            "decision": decision,
            "expected_batch_version": expected_batch_version,
            "expected_review_version": expected_review_version,
            "import_id": str(import_id),
            "reason": rationale,
            "review_id": str(review_id),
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
        review = session.scalar(
            sa.select(ClassificationReview).where(
                ClassificationReview.tenant_id == access.tenant_id,
                ClassificationReview.id == review_id,
                ClassificationReview.batch_id == import_id,
            )
        )
        if review is None:
            raise IngestionNotFound("classification review not found")
        records = _records(session, access, import_id)
        return ResolveReviewResult(
            replay,
            _review_item(review, records),
            pending_review_count(session, access, import_id),
            None,
            True,
        )
    batch = _batch(session, access, import_id, lock=True)
    review = session.scalar(
        sa.select(ClassificationReview)
        .where(
            ClassificationReview.tenant_id == access.tenant_id,
            ClassificationReview.id == review_id,
            ClassificationReview.batch_id == import_id,
            ClassificationReview.source_instance_id == batch.source_instance_id,
        )
        .with_for_update()
    )
    if review is None:
        raise IngestionNotFound("classification review not found")
    if batch.state != BatchState.AWAITING_CLASSIFICATION_REVIEW:
        raise InvalidBatchTransition("import is not awaiting classification review")
    if batch.version_no != expected_batch_version or review.version_no != expected_review_version:
        raise IngestionVersionConflict("classification review version is stale")
    if review.final_classification is not None:
        raise InvalidBatchTransition("classification review is already resolved")

    records = _records(session, access, import_id)
    now = datetime.now(UTC)
    matched = _validate_final_classification(
        records,
        source_definition_key=review.source_definition_key,
        final_classification=decision,
    )
    if matched == 0:
        raise InvalidBatchTransition("classification review has no staging records")
    review.final_classification = decision
    review.decided_by_principal_id = access.principal_id
    review.decided_at = now
    review.decision_reason = rationale
    review.correlation_id = correlation_id
    review.version_no += 1
    batch.updated_at = now
    batch.version_no += 1
    register_command_receipt(
        session,
        access,
        correlation_id=correlation_id,
        command_type=COMMAND_TYPE,
        request_fingerprint=request_fingerprint,
        batch_id=batch.id,
        result_type="CLASSIFICATION_REVIEW",
        result_status="RESOLVED",
        result_id=batch.id,
    )
    session.flush()
    pending = pending_review_count(session, access, import_id)
    snapshot = (
        _finalize_snapshot(session, access, batch, correlation_id=correlation_id)
        if pending == 0
        else None
    )
    session.flush()
    return ResolveReviewResult(
        batch,
        _review_item(review, records),
        pending,
        snapshot,
        False,
    )
