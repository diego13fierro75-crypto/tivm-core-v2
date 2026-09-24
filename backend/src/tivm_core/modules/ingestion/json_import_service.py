"""Caso de uso I2 para upload/preview JSON TIVM v1, sin publicación canónica."""

import base64
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.orm import Session

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.fingerprints import fingerprint_payload
from tivm_core.modules.ingestion.json_tivm_v1 import (
    JsonTivmError,
    ParsedJsonRecord,
    parse_json_tivm_v1,
)
from tivm_core.modules.ingestion.models import (
    HistoricalComparisonRecord,
    ImportBatch,
    ParserRun,
    StagingIssue,
    StagingRecord,
)
from tivm_core.modules.ingestion.parser_runs import finish_parser_run, start_parser_run
from tivm_core.modules.ingestion.service import (
    IngestionNotFound,
    InvalidBatchTransition,
    InvalidIngestionInput,
    _require_transaction,
    add_staging_issue,
    add_staging_record,
    create_import_batch,
    lock_command_correlation,
    record_event,
    register_artifact_metadata,
    register_command_receipt,
    reject_published_import_mutation,
    replay_command_batch,
    set_record_disposition,
    transition_batch,
)
from tivm_core.modules.ingestion.states import (
    CANCELLABLE_BATCH_STATES,
    ActorKind,
    ArtifactStatus,
    BatchState,
    EventType,
    FinalDisposition,
    IssuePhase,
    IssueSeverity,
    ParserRunState,
    PublicationState,
    ResolutionState,
    ValidationState,
)
from tivm_core.modules.ingestion.storage import LocalArtifactStorage, StagedArtifact
from tivm_core.modules.ingestion.validation_service import validate_and_stage_record
from tivm_core.modules.source_management.builtin import (
    TIVM_JSON_MAPPING_VERSION_ID,
    TIVM_JSON_SOURCE_CODE,
)
from tivm_core.modules.source_management.models import (
    MappingVersion,
    SourceContract,
    SourceInstance,
    SourceSystem,
)
from tivm_core.modules.source_management.service import ensure_default_json_source_instance

MAX_PAGE_SIZE = 100


@dataclass(frozen=True)
class ImportResult:
    batch: ImportBatch
    replay: bool
    storage_reference: str | None


@dataclass(frozen=True)
class Page:
    items: tuple[object, ...]
    next_cursor: str | None


@dataclass(frozen=True)
class AvailableSource:
    source_system: SourceSystem
    source_contract: SourceContract
    mapping_version: MappingVersion
    source_instance: SourceInstance | None


def _encode_cursor(value: str) -> str:
    return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")


def _decode_cursor(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)).decode()
    except (ValueError, UnicodeDecodeError) as exc:
        raise InvalidIngestionInput("invalid cursor") from exc


def list_available_sources(
    session: Session, access: TenantAccessContext
) -> tuple[AvailableSource, ...]:
    _require_transaction(session)
    rows = session.execute(
        sa.select(SourceSystem, SourceContract, MappingVersion, SourceInstance)
        .join(SourceContract, SourceContract.source_system_id == SourceSystem.id)
        .join(
            MappingVersion,
            MappingVersion.source_contract_id == SourceContract.id,
        )
        .outerjoin(
            SourceInstance,
            sa.and_(
                SourceInstance.tenant_id == access.tenant_id,
                SourceInstance.source_contract_id == SourceContract.id,
            ),
        )
        .where(
            SourceSystem.status == "ACTIVE",
            SourceContract.status == "ACTIVE",
            MappingVersion.status == "ACTIVE",
            SourceContract.parser_key.in_(("tivm-json", "greenbone-gvm-xml")),
        )
        .order_by(
            sa.case((SourceSystem.code == TIVM_JSON_SOURCE_CODE, 0), else_=1),
            SourceSystem.code,
            SourceContract.contract_version,
        )
    ).all()
    return tuple(AvailableSource(*row) for row in rows)


def _batch_event(
    session: Session,
    access: TenantAccessContext,
    *,
    batch: ImportBatch,
    correlation_id: UUID,
    sequence: int,
    previous: str | None,
    new: str,
    reason: str | None = None,
) -> None:
    record_event(
        session,
        access,
        batch_id=batch.id,
        correlation_id=correlation_id,
        event_sequence=sequence,
        event_type=(EventType.BATCH_CREATED if previous is None else EventType.BATCH_STATE_CHANGED),
        actor_kind=ActorKind.HUMAN,
        previous_state=previous,
        new_state=new,
        changes={"state": new},
        reason=reason,
    )


def _transition(
    session: Session,
    access: TenantAccessContext,
    batch: ImportBatch,
    correlation_id: UUID,
    sequence: int,
    state: BatchState,
    *,
    error: str | None = None,
    reason: str | None = None,
) -> int:
    previous = str(batch.state)
    transition_batch(
        session,
        access,
        batch_id=batch.id,
        new_state=state,
        now=datetime.now(UTC),
        last_error_code=error,
    )
    _batch_event(
        session,
        access,
        batch=batch,
        correlation_id=correlation_id,
        sequence=sequence,
        previous=previous,
        new=state,
        reason=(reason or error if state == BatchState.CANCELLED_BEFORE_PUBLISH else None),
    )
    return sequence + 1


def _stage_parser_error(
    session: Session,
    access: TenantAccessContext,
    *,
    batch: ImportBatch,
    run: ParserRun,
    parsed: ParsedJsonRecord,
) -> StagingRecord:
    record = add_staging_record(
        session,
        access,
        batch_id=batch.id,
        record_sequence=parsed.record_sequence,
        raw_locator=parsed.raw_locator,
        raw_record_sha256=parsed.raw_record_sha256,
        normalized_contract_version=run.normalized_schema_version,
        normalized_payload={
            "schema": "tivm.normalized-record",
            "schema_version": 1,
            "parser_error": parsed.issues[0].code,
        },
    )
    set_record_disposition(
        record,
        validation_state=ValidationState.INVALID,
        resolution_state=ResolutionState.NOT_ATTEMPTED,
        publication_state=PublicationState.NOT_PUBLISHABLE,
        final_disposition=FinalDisposition.REJECTED,
        now=datetime.now(UTC),
    )
    batch.parsed_records += 1
    batch.invalid_records += 1
    run.total_records += 1
    run.invalid_records += 1
    for issue in parsed.issues:
        add_staging_issue(
            session,
            access,
            batch_id=batch.id,
            staging_record_id=record.id,
            phase=IssuePhase.PARSE,
            issue_code=issue.code,
            severity=IssueSeverity.WARNING if issue.warning else IssueSeverity.ERROR,
            field_path=issue.field_path,
            safe_message=issue.safe_message,
            disposition_effect=FinalDisposition.REJECTED,
        )
    return record


def create_json_import(
    session: Session,
    access: TenantAccessContext,
    *,
    staged: StagedArtifact,
    storage: LocalArtifactStorage,
    original_filename: str,
    declared_media_type: str | None,
    correlation_id: UUID,
    maximum_records: int,
) -> ImportResult:
    _require_transaction(session)
    lock_command_correlation(session, access, correlation_id)
    request_fingerprint = fingerprint_payload(
        {"command": "UPLOAD_TIVM_JSON_V1", "artifact_sha256": staged.sha256.hex()}
    )
    replay = replay_command_batch(
        session,
        access,
        correlation_id=correlation_id,
        command_type="UPLOAD_TIVM_JSON_V1",
        request_fingerprint=request_fingerprint,
    )
    if replay is not None:
        return ImportResult(replay, True, None)

    instance = ensure_default_json_source_instance(session, access)
    stored = storage.finalize(staged, tenant_id=access.tenant_id)
    try:
        artifact = register_artifact_metadata(
            session,
            access,
            source_instance_id=instance.id,
            original_filename=original_filename,
            byte_size=stored.byte_size,
            sha256=stored.sha256,
            storage_provider="LOCAL_PRIVATE",
            storage_reference=stored.storage_reference,
            declared_media_type=declared_media_type,
            detected_media_type=stored.detected_media_type,
        )
        artifact.status = ArtifactStatus.STORED
        artifact.stored_at = datetime.now(UTC)
        batch = create_import_batch(session, access, artifact_id=artifact.id)
        register_command_receipt(
            session,
            access,
            correlation_id=correlation_id,
            command_type="UPLOAD_TIVM_JSON_V1",
            request_fingerprint=request_fingerprint,
            batch_id=batch.id,
            result_type="IMPORT_BATCH",
            result_status="RECEIVED",
            result_id=batch.id,
        )
        sequence = 1
        _batch_event(
            session,
            access,
            batch=batch,
            correlation_id=correlation_id,
            sequence=sequence,
            previous=None,
            new=BatchState.RECEIVED,
        )
        sequence += 1
        sequence = _transition(session, access, batch, correlation_id, sequence, BatchState.STORED)
        run = start_parser_run(
            session,
            access,
            batch_id=batch.id,
            run_sequence=1,
            mapping_version_id=TIVM_JSON_MAPPING_VERSION_ID,
        )
        sequence = _transition(session, access, batch, correlation_id, sequence, BatchState.PARSING)
        try:
            envelope = parse_json_tivm_v1(
                storage.read_reference(stored.storage_reference),
                source_namespace=instance.namespace,
                maximum_records=maximum_records,
            )
        except JsonTivmError as exc:
            add_staging_issue(
                session,
                access,
                batch_id=batch.id,
                phase=IssuePhase.PARSE,
                issue_code=exc.code,
                severity=IssueSeverity.ERROR,
                safe_message=exc.safe_message,
            )
            finish_parser_run(
                session,
                access,
                parser_run_id=run.id,
                state=ParserRunState.FAILED,
                safe_error_code=exc.code,
            )
            _transition(
                session,
                access,
                batch,
                correlation_id,
                sequence,
                BatchState.FAILED_BEFORE_PUBLISH,
                error=exc.code,
            )
            return ImportResult(batch, False, stored.storage_reference)

        for issue in envelope.issues:
            add_staging_issue(
                session,
                access,
                batch_id=batch.id,
                phase=IssuePhase.PARSE,
                issue_code=issue.code,
                severity=IssueSeverity.WARNING,
                field_path=issue.field_path,
                safe_message=issue.safe_message,
            )
        for parsed in envelope.records:
            if parsed.normalized is None:
                _stage_parser_error(session, access, batch=batch, run=run, parsed=parsed)
                continue
            staged_record, result = validate_and_stage_record(
                session,
                access,
                parser_run_id=run.id,
                record_sequence=parsed.record_sequence,
                raw_record_sha256=parsed.raw_record_sha256,
                record=parsed.normalized,
            )
            for issue in parsed.issues:
                add_staging_issue(
                    session,
                    access,
                    batch_id=batch.id,
                    staging_record_id=staged_record.id,
                    phase=IssuePhase.PARSE,
                    issue_code=issue.code,
                    severity=IssueSeverity.WARNING,
                    field_path=issue.field_path,
                    safe_message=issue.safe_message,
                )
            del result
        finish_parser_run(session, access, parser_run_id=run.id, state=ParserRunState.SUCCEEDED)
        sequence = _transition(session, access, batch, correlation_id, sequence, BatchState.PARSED)
        sequence = _transition(
            session, access, batch, correlation_id, sequence, BatchState.VALIDATING
        )
        _transition(session, access, batch, correlation_id, sequence, BatchState.VALIDATED)
        return ImportResult(batch, False, stored.storage_reference)
    except Exception:
        storage.delete(stored.storage_reference)
        raise


def get_import(session: Session, access: TenantAccessContext, import_id: UUID) -> ImportBatch:
    _require_transaction(session)
    batch = session.scalar(
        sa.select(ImportBatch).where(
            ImportBatch.tenant_id == access.tenant_id, ImportBatch.id == import_id
        )
    )
    if batch is None:
        raise IngestionNotFound("import not found")
    return batch


def list_imports(
    session: Session,
    access: TenantAccessContext,
    *,
    cursor: str | None,
    limit: int,
) -> Page:
    _require_transaction(session)
    decoded = _decode_cursor(cursor)
    try:
        cursor_id = UUID(decoded) if decoded is not None else None
    except ValueError as exc:
        raise InvalidIngestionInput("invalid cursor") from exc
    query = sa.select(ImportBatch).where(ImportBatch.tenant_id == access.tenant_id)
    if cursor_id is not None:
        query = query.where(ImportBatch.id > cursor_id)
    rows = tuple(session.scalars(query.order_by(ImportBatch.id).limit(limit + 1)))
    items = rows[:limit]
    return Page(items, _encode_cursor(str(items[-1].id)) if len(rows) > limit else None)


def list_records(
    session: Session,
    access: TenantAccessContext,
    import_id: UUID,
    *,
    cursor: str | None,
    limit: int,
) -> Page:
    get_import(session, access, import_id)
    decoded = _decode_cursor(cursor)
    try:
        sequence = int(decoded) if decoded is not None else None
    except ValueError as exc:
        raise InvalidIngestionInput("invalid cursor") from exc
    query = sa.select(StagingRecord).where(
        StagingRecord.tenant_id == access.tenant_id, StagingRecord.batch_id == import_id
    )
    if sequence is not None:
        query = query.where(StagingRecord.record_sequence > sequence)
    rows = tuple(session.scalars(query.order_by(StagingRecord.record_sequence).limit(limit + 1)))
    items = rows[:limit]
    return Page(
        items,
        _encode_cursor(str(items[-1].record_sequence)) if len(rows) > limit else None,
    )


def list_non_published_records(
    session: Session,
    access: TenantAccessContext,
    *,
    cursor: str | None,
    limit: int,
) -> Page:
    """Proyecta una vez cada unidad persistida como NOT_PROCESSABLE."""
    _require_transaction(session)
    decoded = _decode_cursor(cursor)
    try:
        cursor_id = UUID(decoded) if decoded is not None else None
    except ValueError as exc:
        raise InvalidIngestionInput("invalid cursor") from exc
    query = (
        sa.select(StagingRecord)
        .join(
            HistoricalComparisonRecord,
            sa.and_(
                HistoricalComparisonRecord.tenant_id == StagingRecord.tenant_id,
                HistoricalComparisonRecord.batch_id == StagingRecord.batch_id,
                HistoricalComparisonRecord.staging_record_id == StagingRecord.id,
            ),
        )
        .where(
            StagingRecord.tenant_id == access.tenant_id,
            HistoricalComparisonRecord.result == "NOT_PROCESSABLE",
        )
    )
    if cursor_id is not None:
        query = query.where(StagingRecord.id > cursor_id)
    rows = tuple(session.scalars(query.order_by(StagingRecord.id).limit(limit + 1)))
    items = rows[:limit]
    return Page(items, _encode_cursor(str(items[-1].id)) if len(rows) > limit else None)


def list_issues(
    session: Session,
    access: TenantAccessContext,
    import_id: UUID,
    *,
    cursor: str | None,
    limit: int,
) -> Page:
    get_import(session, access, import_id)
    decoded = _decode_cursor(cursor)
    try:
        cursor_id = UUID(decoded) if decoded is not None else None
    except ValueError as exc:
        raise InvalidIngestionInput("invalid cursor") from exc
    query = sa.select(StagingIssue).where(
        StagingIssue.tenant_id == access.tenant_id, StagingIssue.batch_id == import_id
    )
    if cursor_id is not None:
        query = query.where(StagingIssue.id > cursor_id)
    rows = tuple(session.scalars(query.order_by(StagingIssue.id).limit(limit + 1)))
    items = rows[:limit]
    return Page(items, _encode_cursor(str(items[-1].id)) if len(rows) > limit else None)


def cancel_import(
    session: Session,
    access: TenantAccessContext,
    *,
    import_id: UUID,
    correlation_id: UUID,
    reason: str,
) -> tuple[ImportBatch, bool]:
    _require_transaction(session)
    normalized_reason = reason.strip()
    if not 3 <= len(normalized_reason) <= 1000:
        raise InvalidIngestionInput("cancellation reason must contain 3 to 1000 characters")
    lock_command_correlation(session, access, correlation_id)
    request_fingerprint = fingerprint_payload(
        {
            "command": "CANCEL_IMPORT",
            "import_id": str(import_id),
            "reason": normalized_reason,
        }
    )
    replay = replay_command_batch(
        session,
        access,
        correlation_id=correlation_id,
        command_type="CANCEL_IMPORT",
        request_fingerprint=request_fingerprint,
    )
    if replay is not None:
        return replay, True
    batch = session.scalar(
        sa.select(ImportBatch)
        .where(ImportBatch.tenant_id == access.tenant_id, ImportBatch.id == import_id)
        .with_for_update()
    )
    if batch is None:
        raise IngestionNotFound("import not found")
    reject_published_import_mutation(session, access, batch.id)
    if batch.state == BatchState.CANCELLED_BEFORE_PUBLISH:
        return batch, True
    if BatchState(batch.state) not in CANCELLABLE_BATCH_STATES:
        raise InvalidBatchTransition("import cannot be cancelled in its current state")
    register_command_receipt(
        session,
        access,
        correlation_id=correlation_id,
        command_type="CANCEL_IMPORT",
        request_fingerprint=request_fingerprint,
        batch_id=batch.id,
        result_type="IMPORT_BATCH",
        result_status="CANCELLED_BEFORE_PUBLISH",
        result_id=batch.id,
    )
    records = tuple(
        session.scalars(
            sa.select(StagingRecord)
            .where(
                StagingRecord.tenant_id == access.tenant_id,
                StagingRecord.batch_id == batch.id,
            )
            .with_for_update()
        )
    )
    now = datetime.now(UTC)
    for record in records:
        if record.final_disposition is not None:
            continue
        set_record_disposition(
            record,
            validation_state=ValidationState(record.validation_state),
            resolution_state=ResolutionState(record.resolution_state),
            publication_state=PublicationState.NOT_PUBLISHABLE,
            final_disposition=FinalDisposition.CANCELLED,
            now=now,
        )
    dispositions = Counter(record.final_disposition for record in records)
    represented_records = len(records)
    if represented_records > batch.total_records:
        raise InvalidBatchTransition("staging records exceed import source units")
    batch.invalid_records = dispositions[FinalDisposition.REJECTED]
    batch.unresolved_records = dispositions[FinalDisposition.UNRESOLVED_ASSET]
    batch.ambiguous_records = dispositions[FinalDisposition.AMBIGUOUS_ASSET]
    batch.conflict_records = dispositions[FinalDisposition.CONFLICT]
    batch.quarantined_records = dispositions[FinalDisposition.QUARANTINED]
    batch.published_records = dispositions[FinalDisposition.PUBLISHED]
    batch.duplicate_records = dispositions[FinalDisposition.DUPLICATE]
    batch.cancelled_records = (
        dispositions[FinalDisposition.CANCELLED] + batch.total_records - represented_records
    )
    batch.ready_records = 0
    session.flush()
    _transition(
        session,
        access,
        batch,
        correlation_id,
        1,
        BatchState.CANCELLED_BEFORE_PUBLISH,
        error="USER_CANCELLED",
        reason=normalized_reason,
    )
    return batch, False
