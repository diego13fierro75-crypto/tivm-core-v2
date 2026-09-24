"""Servicios internos I0; reciben Session activa y nunca hacen commit."""

import hashlib
import re
from datetime import UTC, datetime
from pathlib import PurePath
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.orm import Session

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.fingerprints import require_sha256
from tivm_core.modules.ingestion.models import (
    CommandReceipt,
    ImportBatch,
    IngestionArtifact,
    IngestionEvent,
    StagingIssue,
    StagingRecord,
)
from tivm_core.modules.ingestion.states import (
    ALLOWED_BATCH_TRANSITIONS,
    TERMINAL_BATCH_STATES,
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
from tivm_core.modules.source_management.models import SourceInstance

_OPAQUE_STORAGE_REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/=-]{0,511}", re.ASCII)


class IngestionError(RuntimeError):
    pass


class InvalidIngestionInput(IngestionError):
    pass


class IngestionNotFound(IngestionError):
    pass


class CorrelationConflict(IngestionError):
    pass


class InvalidBatchTransition(IngestionError):
    pass


class PublishedImportImmutable(InvalidBatchTransition):
    """El batch tiene una publicación OpenVAS confirmada; su ciclo legacy terminó."""


PUBLISHED_IMPORT_IMMUTABLE_MESSAGE = "OpenVAS published import is immutable"


def reject_published_import_mutation(
    session: Session, access: TenantAccessContext, batch_id: UUID
) -> None:
    """Frontera irreversible: ninguna transición legacy tras publicar en OpenVAS."""
    from tivm_core.modules.ingestion.openvas_models import OpenvasPublication

    published = session.scalar(
        sa.select(
            sa.exists().where(
                OpenvasPublication.tenant_id == access.tenant_id,
                OpenvasPublication.batch_id == batch_id,
                OpenvasPublication.state == "PUBLISHED",
            )
        )
    )
    if published:
        raise PublishedImportImmutable(PUBLISHED_IMPORT_IMMUTABLE_MESSAGE)


def is_published_import_violation(exc: BaseException) -> bool:
    """Reconoce el rechazo equivalente del trigger de base de datos de 0034."""
    return isinstance(exc, PublishedImportImmutable) or (
        isinstance(exc, sa.exc.DBAPIError) and PUBLISHED_IMPORT_IMMUTABLE_MESSAGE in str(exc.orig)
    )


class CancelledImportReupload(IngestionError):
    pass


class IngestionVersionConflict(IngestionError):
    pass


def _require_transaction(session: Session) -> None:
    if not session.in_transaction():
        raise RuntimeError("ingestion service requires an active transaction")


def lock_command_correlation(
    session: Session, access: TenantAccessContext, correlation_id: UUID
) -> None:
    """Serializa un comando tenant sin asumir ownership de la transacción."""
    _require_transaction(session)
    digest = hashlib.sha256(access.tenant_id.bytes + correlation_id.bytes).digest()
    lock_key = int.from_bytes(digest[:8], byteorder="big", signed=True)
    session.execute(sa.select(sa.func.pg_advisory_xact_lock(lock_key)))


def replay_command_batch(
    session: Session,
    access: TenantAccessContext,
    *,
    correlation_id: UUID,
    command_type: str,
    request_fingerprint: bytes,
) -> ImportBatch | None:
    """Devuelve el batch de un replay exacto o rechaza correlation conflict."""
    _require_transaction(session)
    receipt = session.get(CommandReceipt, (access.tenant_id, correlation_id))
    if receipt is None:
        return None
    if (
        receipt.command_type != command_type
        or receipt.request_fingerprint != request_fingerprint
        or receipt.fingerprint_version != 1
    ):
        raise CorrelationConflict("correlation id was used by a different command")
    batch = session.scalar(
        sa.select(ImportBatch).where(
            ImportBatch.tenant_id == access.tenant_id,
            ImportBatch.id == receipt.result_id,
        )
    )
    if batch is None:
        raise IngestionNotFound("receipt result not found")
    return batch


def sanitize_original_filename(value: str) -> str:
    """Conserva solo nombre descriptivo; nunca devuelve una ruta utilizable."""
    normalized = value.replace("\\", "/")
    filename = PurePath(normalized).name.strip()
    filename = "".join(char for char in filename if char >= " " and char != "\x7f")
    if filename in {"", ".", ".."} or len(filename) > 255:
        raise InvalidIngestionInput("invalid original filename")
    return filename


def validate_storage_reference(value: str) -> str:
    reference = value.strip()
    if (
        _OPAQUE_STORAGE_REFERENCE.fullmatch(reference) is None
        or reference.startswith(("/", "\\"))
        or ".." in reference.split("/")
    ):
        raise InvalidIngestionInput("invalid opaque storage reference")
    return reference


def register_artifact_metadata(
    session: Session,
    access: TenantAccessContext,
    *,
    source_instance_id: UUID | None,
    original_filename: str,
    byte_size: int,
    sha256: bytes,
    storage_provider: str,
    storage_reference: str,
    declared_media_type: str | None = None,
    detected_media_type: str | None = None,
    detected_format_kind: str | None = None,
    detection_outcome: str = "KNOWN_CONTRACT",
    detector_key: str = "legacy-upload-selection",
    detector_version: str = "1",
    detected_profile_key: str | None = None,
    detected_profile_version: str | None = None,
    retention_until: datetime | None = None,
) -> IngestionArtifact:
    _require_transaction(session)
    if byte_size < 0:
        raise InvalidIngestionInput("byte_size must be nonnegative")
    instance = None
    if source_instance_id is not None:
        instance = session.scalar(
            sa.select(SourceInstance).where(
                SourceInstance.tenant_id == access.tenant_id,
                SourceInstance.id == source_instance_id,
            )
        )
        if instance is None:
            raise IngestionNotFound("source instance not found")
    provider = storage_provider.strip()
    if not 1 <= len(provider) <= 64:
        raise InvalidIngestionInput("invalid storage provider")
    artifact = IngestionArtifact(
        tenant_id=access.tenant_id,
        source_instance_id=(instance.id if instance is not None else None),
        original_filename=sanitize_original_filename(original_filename),
        byte_size=byte_size,
        declared_media_type=declared_media_type,
        detected_media_type=detected_media_type,
        sha256=require_sha256(sha256, field_name="sha256"),
        storage_provider=provider,
        storage_reference=validate_storage_reference(storage_reference),
        detected_format_kind=(
            detected_format_kind or ("XML" if detected_media_type == "application/xml" else "JSON")
        ),
        detection_outcome=detection_outcome,
        detector_key=detector_key,
        detector_version=detector_version,
        detected_profile_key=detected_profile_key,
        detected_profile_version=detected_profile_version,
        received_by_principal_id=access.principal_id,
        retention_until=retention_until,
    )
    session.add(artifact)
    session.flush()
    return artifact


def create_import_batch(
    session: Session,
    access: TenantAccessContext,
    *,
    artifact_id: UUID,
    source_instance_id: UUID | None = None,
    source_contract_id: UUID | None = None,
    source_selection_method: str | None = None,
    processing_generation: int = 1,
) -> ImportBatch:
    _require_transaction(session)
    if processing_generation < 1:
        raise InvalidIngestionInput("processing_generation must be positive")
    artifact = session.scalar(
        sa.select(IngestionArtifact).where(
            IngestionArtifact.tenant_id == access.tenant_id,
            IngestionArtifact.id == artifact_id,
        )
    )
    if artifact is None:
        raise IngestionNotFound("artifact not found")
    selected_instance_id = source_instance_id or artifact.source_instance_id
    instance = None
    if selected_instance_id is not None:
        instance = session.scalar(
            sa.select(SourceInstance).where(
                SourceInstance.tenant_id == access.tenant_id,
                SourceInstance.id == selected_instance_id,
            )
        )
        if instance is None:
            raise IngestionNotFound("source instance not found")
    selected_contract_id = source_contract_id or (
        instance.source_contract_id if instance is not None else None
    )
    if instance is not None and instance.source_contract_id != selected_contract_id:
        raise InvalidIngestionInput("source instance does not satisfy source contract")
    selection_method = source_selection_method or (
        "LEGACY_UPLOAD" if instance is not None else None
    )
    batch = ImportBatch(
        tenant_id=access.tenant_id,
        artifact_id=artifact.id,
        source_instance_id=(instance.id if instance is not None else None),
        source_contract_id=selected_contract_id,
        processing_generation=processing_generation,
        requested_by_principal_id=access.principal_id,
        source_selection_method=selection_method,
        source_selected_at=(datetime.now(UTC) if instance is not None else None),
        source_selected_by_principal_id=(
            access.principal_id
            if instance is not None and selection_method != "AUTO_UNIQUE"
            else None
        ),
    )
    session.add(batch)
    session.flush()
    return batch


def _tenant_batch(session: Session, access: TenantAccessContext, batch_id: UUID) -> ImportBatch:
    batch = session.scalar(
        sa.select(ImportBatch)
        .where(ImportBatch.tenant_id == access.tenant_id, ImportBatch.id == batch_id)
        .with_for_update()
    )
    if batch is None:
        raise IngestionNotFound("batch not found")
    return batch


def add_staging_record(
    session: Session,
    access: TenantAccessContext,
    *,
    batch_id: UUID,
    record_sequence: int,
    raw_locator: dict[str, object],
    raw_record_sha256: bytes,
    normalized_contract_version: int,
    normalized_payload: dict[str, object],
    source_record_id: str | None = None,
    source_occurrence_id: str | None = None,
    source_record_fingerprint: bytes | None = None,
    increment_total: bool = True,
) -> StagingRecord:
    _require_transaction(session)
    batch = _tenant_batch(session, access, batch_id)
    if record_sequence < 1 or normalized_contract_version < 1:
        raise InvalidIngestionInput("record and contract versions must be positive")
    if not isinstance(raw_locator, dict) or not isinstance(normalized_payload, dict):
        raise InvalidIngestionInput("locator and normalized payload must be objects")
    if source_record_fingerprint is not None:
        require_sha256(source_record_fingerprint, field_name="source_record_fingerprint")
    record = StagingRecord(
        tenant_id=access.tenant_id,
        batch_id=batch.id,
        record_sequence=record_sequence,
        raw_locator=raw_locator,
        raw_record_sha256=require_sha256(raw_record_sha256, field_name="raw_record_sha256"),
        source_record_id=source_record_id,
        source_occurrence_id=source_occurrence_id,
        source_record_fingerprint=source_record_fingerprint,
        normalized_contract_version=normalized_contract_version,
        normalized_payload=normalized_payload,
    )
    session.add(record)
    if increment_total:
        batch.total_records += 1
    session.flush()
    return record


def add_staging_issue(
    session: Session,
    access: TenantAccessContext,
    *,
    batch_id: UUID,
    phase: IssuePhase,
    issue_code: str,
    severity: IssueSeverity,
    safe_message: str,
    staging_record_id: UUID | None = None,
    profile_run_id: UUID | None = None,
    field_path: str | None = None,
    disposition_effect: FinalDisposition | None = None,
    details: dict[str, object] | None = None,
) -> StagingIssue:
    _require_transaction(session)
    _tenant_batch(session, access, batch_id)
    if not issue_code.strip() or not safe_message.strip():
        raise InvalidIngestionInput("issue code and safe message are required")
    if not isinstance(details or {}, dict):
        raise InvalidIngestionInput("issue details must be an object")
    issue = StagingIssue(
        tenant_id=access.tenant_id,
        batch_id=batch_id,
        staging_record_id=staging_record_id,
        profile_run_id=profile_run_id,
        phase=phase,
        issue_code=issue_code.strip(),
        severity=severity,
        field_path=field_path,
        safe_message=safe_message.strip(),
        disposition_effect=disposition_effect,
        details=details or {},
    )
    session.add(issue)
    session.flush()
    return issue


def register_command_receipt(
    session: Session,
    access: TenantAccessContext,
    *,
    correlation_id: UUID,
    command_type: str,
    request_fingerprint: bytes,
    result_type: str,
    result_status: str,
    result_id: UUID,
    batch_id: UUID | None = None,
    record_id: UUID | None = None,
    fingerprint_version: int = 1,
) -> tuple[CommandReceipt, bool]:
    """Devuelve (receipt, replay); rechaza reutilización con semántica distinta."""
    _require_transaction(session)
    fingerprint = require_sha256(request_fingerprint, field_name="request_fingerprint")
    existing = session.get(CommandReceipt, (access.tenant_id, correlation_id))
    if existing is not None:
        if (
            existing.command_type != command_type
            or existing.request_fingerprint != fingerprint
            or existing.fingerprint_version != fingerprint_version
        ):
            raise CorrelationConflict("correlation id was used by a different command")
        return existing, True
    receipt = CommandReceipt(
        tenant_id=access.tenant_id,
        correlation_id=correlation_id,
        command_type=command_type,
        request_fingerprint=fingerprint,
        fingerprint_version=fingerprint_version,
        batch_id=batch_id,
        record_id=record_id,
        result_type=result_type,
        result_status=result_status,
        result_id=result_id,
    )
    session.add(receipt)
    session.flush()
    return receipt, False


def record_event(
    session: Session,
    access: TenantAccessContext,
    *,
    batch_id: UUID,
    correlation_id: UUID,
    event_sequence: int,
    event_type: EventType,
    actor_kind: ActorKind,
    staging_record_id: UUID | None = None,
    previous_state: str | None = None,
    new_state: str | None = None,
    changes: dict[str, object] | None = None,
    reason: str | None = None,
) -> IngestionEvent:
    _require_transaction(session)
    _tenant_batch(session, access, batch_id)
    if event_sequence < 1 or not isinstance(changes or {}, dict):
        raise InvalidIngestionInput("invalid event sequence or changes")
    if session.get(CommandReceipt, (access.tenant_id, correlation_id)) is None:
        raise IngestionNotFound("command receipt not found")
    if event_type == EventType.BATCH_CREATED:
        if previous_state is not None or new_state != BatchState.RECEIVED:
            raise InvalidIngestionInput("invalid batch creation event state")
    elif event_type == EventType.BATCH_STATE_CHANGED and (
        previous_state is None or new_state is None or previous_state == new_state
    ):
        raise InvalidIngestionInput("invalid batch transition event state")
    if new_state in {
        BatchState.CANCELLED_BEFORE_PUBLISH,
        BatchState.COMPLETED_WITH_QUARANTINE,
    } and not (reason and reason.strip()):
        raise InvalidIngestionInput("event reason is required")
    event = IngestionEvent(
        tenant_id=access.tenant_id,
        batch_id=batch_id,
        staging_record_id=staging_record_id,
        correlation_id=correlation_id,
        event_sequence=event_sequence,
        event_type=event_type,
        actor_kind=actor_kind,
        actor_principal_id=(access.principal_id if actor_kind == ActorKind.HUMAN else None),
        previous_state=previous_state,
        new_state=new_state,
        changes=changes or {},
        reason=reason,
    )
    session.add(event)
    session.flush()
    return event


def transition_batch(
    session: Session,
    access: TenantAccessContext,
    *,
    batch_id: UUID,
    new_state: BatchState,
    now: datetime,
    last_error_code: str | None = None,
) -> ImportBatch:
    _require_transaction(session)
    batch = _tenant_batch(session, access, batch_id)
    reject_published_import_mutation(session, access, batch.id)
    current = BatchState(batch.state)
    if new_state not in ALLOWED_BATCH_TRANSITIONS[current]:
        raise InvalidBatchTransition(f"cannot transition {current} to {new_state}")
    if new_state in TERMINAL_BATCH_STATES:
        disposed = session.scalar(
            sa.select(sa.func.count())
            .select_from(StagingRecord)
            .where(
                StagingRecord.tenant_id == access.tenant_id,
                StagingRecord.batch_id == batch.id,
                StagingRecord.final_disposition.is_(None),
            )
        )
        if disposed:
            raise InvalidBatchTransition("terminal batch requires a disposition for every record")
        batch.completed_at = now
    if new_state == BatchState.PARSED:
        batch.parsed_at = now
    elif new_state == BatchState.VALIDATED:
        batch.validated_at = now
    elif new_state == BatchState.PUBLISHING and batch.publication_started_at is None:
        batch.publication_started_at = now
    batch.state = new_state
    batch.last_error_code = last_error_code
    batch.updated_at = now
    batch.version_no += 1
    session.flush()
    return batch


def set_record_disposition(
    record: StagingRecord,
    *,
    validation_state: ValidationState,
    resolution_state: ResolutionState,
    publication_state: PublicationState,
    final_disposition: FinalDisposition,
    now: datetime,
) -> None:
    """Helper I0 explícito; no publica ni resuelve activos por sí mismo."""
    record.validation_state = validation_state
    record.resolution_state = resolution_state
    record.publication_state = publication_state
    record.final_disposition = final_disposition
    record.disposed_at = now
    record.updated_at = now
    record.version_no += 1
