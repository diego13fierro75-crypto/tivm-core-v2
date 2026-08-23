"""Orquestación tenant-aware de profiling de artifacts ya custodiados."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.orm import Session

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.fingerprints import fingerprint_payload
from tivm_core.modules.ingestion.models import (
    CommandReceipt,
    ImportBatch,
    IngestionArtifact,
    ProfileField,
    ProfileRun,
    StagingIssue,
)
from tivm_core.modules.ingestion.profiling import (
    PROFILER_KEY,
    PROFILER_VERSION,
    ProfileDocument,
    ProfilingError,
    profile_artifact,
)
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
    transition_batch,
)
from tivm_core.modules.ingestion.states import (
    ActorKind,
    ArtifactStatus,
    BatchState,
    EventType,
    IssuePhase,
    IssueSeverity,
    ProfileRunState,
)
from tivm_core.modules.ingestion.storage import (
    ArtifactIntegrityError,
    LocalArtifactStorage,
)
from tivm_core.modules.ingestion.tenant_mapping_service import bind_profile_scope

COMMAND_TYPE = "PROFILE_IMPORT_V1"
MAX_PAGE_SIZE = 100


@dataclass(frozen=True, slots=True)
class ProfileResult:
    batch: ImportBatch
    run: ProfileRun
    replay: bool


@dataclass(frozen=True, slots=True)
class Page:
    items: tuple[object, ...]
    next_cursor: str | None


@dataclass(frozen=True, slots=True)
class ProfileSummary:
    run: ProfileRun
    absence_count: int
    invalid_count: int
    issue_info_count: int
    issue_warning_count: int
    issue_error_count: int


def _encode_cursor(value: int | UUID) -> str:
    return base64.urlsafe_b64encode(str(value).encode()).decode().rstrip("=")


def _decode_cursor(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)).decode()
        parsed = int(decoded)
    except (ValueError, UnicodeDecodeError) as exc:
        raise InvalidIngestionInput("invalid cursor") from exc
    if parsed < 1:
        raise InvalidIngestionInput("invalid cursor")
    return parsed


def _decode_uuid_cursor(value: str | None) -> UUID | None:
    if value is None:
        return None
    try:
        decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)).decode()
        return UUID(decoded)
    except (ValueError, UnicodeDecodeError) as exc:
        raise InvalidIngestionInput("invalid cursor") from exc


def _profile_run(
    session: Session,
    access: TenantAccessContext,
    *,
    batch: ImportBatch,
    artifact: IngestionArtifact,
) -> ProfileRun:
    previous = session.scalar(
        sa.select(sa.func.max(ProfileRun.run_sequence)).where(
            ProfileRun.tenant_id == access.tenant_id,
            ProfileRun.batch_id == batch.id,
        )
    )
    run = ProfileRun(
        tenant_id=access.tenant_id,
        batch_id=batch.id,
        run_sequence=(previous or 0) + 1,
        artifact_sha256=artifact.sha256,
        profiler_key=PROFILER_KEY,
        profiler_version=PROFILER_VERSION,
        format_kind=artifact.detected_format_kind,
        structure_kind=(
            "TABULAR"
            if artifact.detected_format_kind == "CSV"
            else "CONTAINER"
            if artifact.detected_format_kind == "XLSX"
            else "STRUCTURAL"
        ),
        requested_by_principal_id=access.principal_id,
    )
    session.add(run)
    session.flush()
    return run


def _persist_document(
    session: Session,
    access: TenantAccessContext,
    *,
    run: ProfileRun,
    document: ProfileDocument,
) -> None:
    for item in document.fields:
        session.add(
            ProfileField(
                tenant_id=access.tenant_id,
                batch_id=run.batch_id,
                profile_run_id=run.id,
                field_sequence=item.sequence,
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
                safe_examples=list(item.safe_examples),
            )
        )
    for issue in document.issues:
        add_staging_issue(
            session,
            access,
            batch_id=run.batch_id,
            profile_run_id=run.id,
            phase=IssuePhase.PROFILE,
            issue_code=issue.code,
            severity=IssueSeverity(issue.severity),
            field_path=issue.field_path,
            safe_message=issue.safe_message,
            details=issue.details,
        )
    run.state = ProfileRunState.SUCCEEDED
    run.structural_signature_sha256 = document.structural_signature
    run.record_count = document.record_count
    run.field_count = len(document.fields)
    run.value_count = document.value_count
    run.warning_count = sum(issue.severity == "WARNING" for issue in document.issues)
    run.error_count = sum(issue.severity == "ERROR" for issue in document.issues)
    run.summary = document.summary
    run.finished_at = datetime.now(UTC)
    run.version_no += 1
    session.flush()


def _fail_run(
    session: Session,
    access: TenantAccessContext,
    *,
    run: ProfileRun,
    error: ProfilingError,
) -> None:
    run.state = ProfileRunState.FAILED
    run.safe_error_code = error.code
    run.error_count = 1
    run.finished_at = datetime.now(UTC)
    run.version_no += 1
    add_staging_issue(
        session,
        access,
        batch_id=run.batch_id,
        profile_run_id=run.id,
        phase=IssuePhase.PROFILE,
        issue_code=error.code,
        severity=IssueSeverity.ERROR,
        safe_message=error.safe_message,
    )
    session.flush()


def _state_event(
    session: Session,
    access: TenantAccessContext,
    *,
    batch: ImportBatch,
    correlation_id: UUID,
    sequence: int,
    previous: str,
    new: BatchState,
    run_id: UUID,
    reason: str | None = None,
) -> None:
    record_event(
        session,
        access,
        batch_id=batch.id,
        correlation_id=correlation_id,
        event_sequence=sequence,
        event_type=EventType.BATCH_STATE_CHANGED,
        actor_kind=ActorKind.HUMAN if new == BatchState.PROFILING else ActorKind.SYSTEM,
        previous_state=previous,
        new_state=new,
        changes={"state": new, "profile_run_id": str(run_id)},
        reason=reason,
    )


def profile_import(
    session: Session,
    access: TenantAccessContext,
    *,
    import_id: UUID,
    expected_version: int,
    correlation_id: UUID,
    storage: LocalArtifactStorage,
) -> ProfileResult:
    _require_transaction(session)
    lock_command_correlation(session, access, correlation_id)
    row = session.execute(
        sa.select(ImportBatch, IngestionArtifact)
        .join(
            IngestionArtifact,
            sa.and_(
                IngestionArtifact.tenant_id == ImportBatch.tenant_id,
                IngestionArtifact.id == ImportBatch.artifact_id,
            ),
        )
        .where(ImportBatch.tenant_id == access.tenant_id, ImportBatch.id == import_id)
        .with_for_update(of=ImportBatch)
    ).one_or_none()
    if row is None:
        raise IngestionNotFound("import not found")
    batch, artifact = row
    request_fingerprint = fingerprint_payload(
        {
            "command": COMMAND_TYPE,
            "import_id": str(import_id),
            "artifact_sha256": artifact.sha256.hex(),
            "profiler_key": PROFILER_KEY,
            "profiler_version": PROFILER_VERSION,
            "expected_version": expected_version,
        }
    )
    receipt = session.get(CommandReceipt, (access.tenant_id, correlation_id))
    if receipt is not None:
        if (
            receipt.command_type != COMMAND_TYPE
            or receipt.request_fingerprint != request_fingerprint
            or receipt.fingerprint_version != 1
        ):
            raise CorrelationConflict("correlation id was used by a different command")
        run = session.scalar(
            sa.select(ProfileRun).where(
                ProfileRun.tenant_id == access.tenant_id,
                ProfileRun.id == receipt.result_id,
                ProfileRun.batch_id == batch.id,
            )
        )
        if run is None:
            raise IngestionNotFound("profile run not found")
        return ProfileResult(batch, run, True)
    if batch.version_no != expected_version:
        raise IngestionVersionConflict("import version changed")
    if batch.state != BatchState.STORED:
        raise InvalidBatchTransition("import is not ready for profiling")
    if artifact.status != ArtifactStatus.STORED:
        raise InvalidBatchTransition("artifact is not available for profiling")
    run = _profile_run(session, access, batch=batch, artifact=artifact)
    register_command_receipt(
        session,
        access,
        correlation_id=correlation_id,
        command_type=COMMAND_TYPE,
        request_fingerprint=request_fingerprint,
        batch_id=batch.id,
        result_type="PROFILE_RUN",
        result_status="PROFILE_REQUESTED",
        result_id=run.id,
    )
    try:
        content = storage.read_verified(
            artifact.storage_reference,
            tenant_id=access.tenant_id,
            expected_sha256=artifact.sha256,
            expected_byte_size=artifact.byte_size,
        )
    except ArtifactIntegrityError:
        artifact.status = ArtifactStatus.QUARANTINED
        artifact.quarantine_reason = "ARTIFACT_INTEGRITY_FAILED"
        artifact.version_no += 1
        error = ProfilingError(
            "ARTIFACT_INTEGRITY_FAILED", "Artifact integrity verification failed."
        )
        _fail_run(session, access, run=run, error=error)
        previous = str(batch.state)
        transition_batch(
            session,
            access,
            batch_id=batch.id,
            new_state=BatchState.FAILED_BEFORE_PUBLISH,
            now=datetime.now(UTC),
            last_error_code=error.code,
        )
        _state_event(
            session,
            access,
            batch=batch,
            correlation_id=correlation_id,
            sequence=1,
            previous=previous,
            new=BatchState.FAILED_BEFORE_PUBLISH,
            run_id=run.id,
            reason=error.code,
        )
        return ProfileResult(batch, run, False)
    if artifact.detected_format_kind == "XLSX":
        error = ProfilingError(
            "XLSX_PROFILING_NOT_ENABLED", "XLSX profiling is not enabled in this phase."
        )
        _fail_run(session, access, run=run, error=error)
        return ProfileResult(batch, run, False)
    previous = str(batch.state)
    transition_batch(
        session,
        access,
        batch_id=batch.id,
        new_state=BatchState.PROFILING,
        now=datetime.now(UTC),
    )
    _state_event(
        session,
        access,
        batch=batch,
        correlation_id=correlation_id,
        sequence=1,
        previous=previous,
        new=BatchState.PROFILING,
        run_id=run.id,
    )
    try:
        document = profile_artifact(
            content,
            format_kind=artifact.detected_format_kind,
            profile_key=artifact.detected_profile_key,
        )
    except ProfilingError as error:
        _fail_run(session, access, run=run, error=error)
        previous = str(batch.state)
        transition_batch(
            session,
            access,
            batch_id=batch.id,
            new_state=BatchState.FAILED_BEFORE_PUBLISH,
            now=datetime.now(UTC),
            last_error_code=error.code,
        )
        _state_event(
            session,
            access,
            batch=batch,
            correlation_id=correlation_id,
            sequence=2,
            previous=previous,
            new=BatchState.FAILED_BEFORE_PUBLISH,
            run_id=run.id,
        )
        return ProfileResult(batch, run, False)
    _persist_document(session, access, run=run, document=document)
    batch.total_records = document.record_count
    generic_processable = bind_profile_scope(
        session,
        access,
        batch=batch,
        artifact=artifact,
        profile=run,
        content=content,
    )
    previous = str(batch.state)
    transition_batch(
        session,
        access,
        batch_id=batch.id,
        new_state=BatchState.PROFILED,
        now=datetime.now(UTC),
    )
    _state_event(
        session,
        access,
        batch=batch,
        correlation_id=correlation_id,
        sequence=2,
        previous=previous,
        new=BatchState.PROFILED,
        run_id=run.id,
    )
    if artifact.detection_outcome == "PROFILING_ONLY" and not generic_processable:
        previous = str(batch.state)
        transition_batch(
            session,
            access,
            batch_id=batch.id,
            new_state=BatchState.AWAITING_MAPPING,
            now=datetime.now(UTC),
        )
        _state_event(
            session,
            access,
            batch=batch,
            correlation_id=correlation_id,
            sequence=3,
            previous=previous,
            new=BatchState.AWAITING_MAPPING,
            run_id=run.id,
        )
    return ProfileResult(batch, run, False)


def get_profile_run(
    session: Session, access: TenantAccessContext, import_id: UUID
) -> ProfileResult:
    _require_transaction(session)
    batch = session.scalar(
        sa.select(ImportBatch).where(
            ImportBatch.tenant_id == access.tenant_id, ImportBatch.id == import_id
        )
    )
    if batch is None:
        raise IngestionNotFound("import not found")
    run = session.scalar(
        sa.select(ProfileRun)
        .where(ProfileRun.tenant_id == access.tenant_id, ProfileRun.batch_id == import_id)
        .order_by(ProfileRun.run_sequence.desc())
        .limit(1)
    )
    if run is None:
        raise IngestionNotFound("profile run not found")
    return ProfileResult(batch, run, False)


def list_profile_fields(
    session: Session,
    access: TenantAccessContext,
    import_id: UUID,
    *,
    cursor: str | None,
    limit: int,
) -> Page:
    result = get_profile_run(session, access, import_id)
    sequence = _decode_cursor(cursor)
    query = sa.select(ProfileField).where(
        ProfileField.tenant_id == access.tenant_id,
        ProfileField.profile_run_id == result.run.id,
    )
    if sequence is not None:
        query = query.where(ProfileField.field_sequence > sequence)
    rows = tuple(session.scalars(query.order_by(ProfileField.field_sequence).limit(limit + 1)))
    items = rows[:limit]
    return Page(
        items,
        _encode_cursor(items[-1].field_sequence) if len(rows) > limit else None,
    )


def list_profile_issues(
    session: Session,
    access: TenantAccessContext,
    import_id: UUID,
    *,
    cursor: str | None,
    limit: int,
) -> Page:
    result = get_profile_run(session, access, import_id)
    cursor_id = _decode_uuid_cursor(cursor)
    query = sa.select(StagingIssue).where(
        StagingIssue.tenant_id == access.tenant_id,
        StagingIssue.batch_id == import_id,
        StagingIssue.profile_run_id == result.run.id,
        StagingIssue.phase == IssuePhase.PROFILE,
    )
    if cursor_id is not None:
        query = query.where(StagingIssue.id > cursor_id)
    rows = tuple(session.scalars(query.order_by(StagingIssue.id).limit(limit + 1)))
    items = rows[:limit]
    return Page(items, _encode_cursor(items[-1].id) if len(rows) > limit else None)


def get_profile_summary(
    session: Session, access: TenantAccessContext, import_id: UUID
) -> ProfileSummary:
    result = get_profile_run(session, access, import_id)
    absence = session.scalar(
        sa.select(
            sa.func.coalesce(
                sa.func.sum(
                    ProfileField.null_count
                    + ProfileField.empty_count
                    + ProfileField.whitespace_count
                    + ProfileField.not_applicable_count
                    + ProfileField.na_count
                    + ProfileField.none_count
                    + ProfileField.textual_null_count
                    + ProfileField.missing_count
                    + ProfileField.unknown_count
                ),
                0,
            )
        ).where(
            ProfileField.tenant_id == access.tenant_id,
            ProfileField.profile_run_id == result.run.id,
        )
    )
    invalid = session.scalar(
        sa.select(sa.func.coalesce(sa.func.sum(ProfileField.invalid_count), 0)).where(
            ProfileField.tenant_id == access.tenant_id,
            ProfileField.profile_run_id == result.run.id,
        )
    )
    issue_counts = dict(
        session.execute(
            sa.select(StagingIssue.severity, sa.func.count())
            .where(
                StagingIssue.tenant_id == access.tenant_id,
                StagingIssue.profile_run_id == result.run.id,
                StagingIssue.phase == IssuePhase.PROFILE,
            )
            .group_by(StagingIssue.severity)
        ).all()
    )
    return ProfileSummary(
        result.run,
        int(absence or 0),
        int(invalid or 0),
        int(issue_counts.get(IssueSeverity.INFO, 0)),
        int(issue_counts.get(IssueSeverity.WARNING, 0)),
        int(issue_counts.get(IssueSeverity.ERROR, 0)),
    )
