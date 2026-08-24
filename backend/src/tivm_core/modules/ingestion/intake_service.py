"""Custodia, source selection y descarga auditada de originals de importación."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.orm import Session

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.artifact_detection import (
    DETECTOR_KEY,
    DETECTOR_VERSION,
    DetectionResult,
)
from tivm_core.modules.ingestion.fingerprints import fingerprint_payload
from tivm_core.modules.ingestion.models import (
    CommandReceipt,
    ImportBatch,
    IngestionArtifact,
)
from tivm_core.modules.ingestion.service import (
    CancelledImportReupload,
    CorrelationConflict,
    IngestionNotFound,
    IngestionVersionConflict,
    InvalidBatchTransition,
    _require_transaction,
    add_staging_issue,
    create_import_batch,
    lock_command_correlation,
    record_event,
    register_artifact_metadata,
    register_command_receipt,
    replay_command_batch,
    sanitize_original_filename,
    transition_batch,
)
from tivm_core.modules.ingestion.states import (
    ActorKind,
    ArtifactStatus,
    BatchState,
    EventType,
    IssuePhase,
    IssueSeverity,
)
from tivm_core.modules.ingestion.storage import (
    ArtifactIntegrityError,
    LocalArtifactStorage,
    StagedArtifact,
)
from tivm_core.modules.source_management import service as source_management_service
from tivm_core.modules.source_management.models import (
    SourceContract,
    SourceContractStatus,
    SourceInstance,
    SourceInstanceStatus,
    SourceSystem,
)

UPLOAD_COMMAND = "UPLOAD_IMPORT_INTAKE_V1"
SOURCE_SELECTION_COMMAND = "SELECT_IMPORT_SOURCE_V1"
CREATE_DEFAULT_SOURCE_COMMAND = "CREATE_DEFAULT_IMPORT_SOURCE_V1"
DOWNLOAD_COMMAND = "DOWNLOAD_IMPORT_ORIGINAL_V1"


@dataclass(frozen=True)
class IntakeResult:
    batch: ImportBatch
    artifact: IngestionArtifact
    replay: bool


@dataclass(frozen=True)
class SourceCandidate:
    source_instance_id: UUID
    source_code: str
    display_name: str
    namespace: str


@dataclass(frozen=True)
class SourceCandidateSet:
    source_code: str | None
    source_display_name: str | None
    can_create_default: bool
    items: tuple[SourceCandidate, ...]


@dataclass(frozen=True)
class InlineSourceResult:
    batch: ImportBatch
    source_instance_id: UUID
    source_created: bool
    replay: bool


@dataclass(frozen=True)
class DownloadResult:
    artifact: IngestionArtifact
    payload: bytes | None
    integrity_failed: bool
    replay: bool


def _active_instances(
    session: Session, access: TenantAccessContext, source_contract_id: UUID
) -> tuple[SourceInstance, ...]:
    return tuple(
        session.scalars(
            sa.select(SourceInstance)
            .where(
                SourceInstance.tenant_id == access.tenant_id,
                SourceInstance.source_contract_id == source_contract_id,
                SourceInstance.status == SourceInstanceStatus.ACTIVE,
            )
            .order_by(SourceInstance.namespace, SourceInstance.id)
        )
    )


def _artifact_for_batch(
    session: Session, access: TenantAccessContext, batch: ImportBatch
) -> IngestionArtifact:
    artifact = session.scalar(
        sa.select(IngestionArtifact).where(
            IngestionArtifact.tenant_id == access.tenant_id,
            IngestionArtifact.id == batch.artifact_id,
        )
    )
    if artifact is None:
        raise IngestionNotFound("artifact not found")
    return artifact


def get_intake(session: Session, access: TenantAccessContext, import_id: UUID) -> IntakeResult:
    _require_transaction(session)
    batch = session.scalar(
        sa.select(ImportBatch).where(
            ImportBatch.tenant_id == access.tenant_id,
            ImportBatch.id == import_id,
        )
    )
    if batch is None:
        raise IngestionNotFound("import not found")
    return IntakeResult(batch, _artifact_for_batch(session, access, batch), False)


def create_intake(
    session: Session,
    access: TenantAccessContext,
    *,
    staged: StagedArtifact,
    detection: DetectionResult,
    storage: LocalArtifactStorage,
    original_filename: str,
    declared_media_type: str | None,
    correlation_id: UUID,
) -> IntakeResult:
    _require_transaction(session)
    filename = sanitize_original_filename(original_filename)
    lock_command_correlation(session, access, correlation_id)
    request_fingerprint = fingerprint_payload(
        {
            "command": UPLOAD_COMMAND,
            "artifact_sha256": staged.sha256.hex(),
            "original_filename": filename,
            "declared_media_type": declared_media_type,
        }
    )
    replay = replay_command_batch(
        session,
        access,
        correlation_id=correlation_id,
        command_type=UPLOAD_COMMAND,
        request_fingerprint=request_fingerprint,
    )
    if replay is not None:
        return IntakeResult(replay, _artifact_for_batch(session, access, replay), True)

    contract_id = detection.source_contract_id
    if contract_id is not None:
        contract = session.scalar(
            sa.select(SourceContract).where(
                SourceContract.id == contract_id,
                SourceContract.status == SourceContractStatus.ACTIVE,
            )
        )
        if contract is None:
            raise IngestionNotFound("detected source contract is unavailable")
    instances = _active_instances(session, access, contract_id) if contract_id is not None else ()
    instance = instances[0] if len(instances) == 1 else None
    session.execute(
        sa.text(
            "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(:artifact_key,0))"
        ),
        {"artifact_key": f"import-artifact:{access.tenant_id}:{staged.sha256.hex()}"},
    )
    instance_match = (
        ImportBatch.source_instance_id == instance.id
        if instance is not None
        else ImportBatch.source_instance_id.is_(None)
    )
    existing = session.execute(
        sa.select(ImportBatch, IngestionArtifact)
        .join(
            IngestionArtifact,
            sa.and_(
                IngestionArtifact.tenant_id == ImportBatch.tenant_id,
                IngestionArtifact.id == ImportBatch.artifact_id,
            ),
        )
        .where(
            ImportBatch.tenant_id == access.tenant_id,
            IngestionArtifact.sha256 == staged.sha256,
            IngestionArtifact.byte_size == staged.byte_size,
            ImportBatch.source_contract_id == contract_id,
            sa.or_(
                instance_match,
                sa.and_(
                    ImportBatch.state.in_(
                        {
                            BatchState.AWAITING_SOURCE_SELECTION,
                            BatchState.CANCELLED_BEFORE_PUBLISH,
                        }
                    ),
                    ImportBatch.source_instance_id.is_(None),
                ),
            ),
        )
        .order_by(
            sa.case(
                (ImportBatch.state == BatchState.AWAITING_SOURCE_SELECTION, 0),
                (ImportBatch.state == BatchState.CANCELLED_BEFORE_PUBLISH, 1),
                else_=2,
            ),
            ImportBatch.created_at,
            ImportBatch.id,
        )
        .limit(1)
    ).one_or_none()
    if existing is not None:
        batch, artifact = existing
        storage.discard(staged)
        if batch.state == BatchState.CANCELLED_BEFORE_PUBLISH:
            raise CancelledImportReupload(
                "cancelled imports require an explicit future reprocessing operation"
            )
        register_command_receipt(
            session,
            access,
            correlation_id=correlation_id,
            command_type=UPLOAD_COMMAND,
            request_fingerprint=request_fingerprint,
            batch_id=batch.id,
            result_type="IMPORT_BATCH",
            result_status=str(batch.state),
            result_id=batch.id,
        )
        return IntakeResult(batch, artifact, True)
    stored = storage.finalize(staged, tenant_id=access.tenant_id)
    try:
        artifact = register_artifact_metadata(
            session,
            access,
            source_instance_id=None,
            original_filename=filename,
            byte_size=stored.byte_size,
            sha256=stored.sha256,
            storage_provider="LOCAL_PRIVATE",
            storage_reference=stored.storage_reference,
            declared_media_type=declared_media_type,
            detected_media_type=detection.detected_media_type,
            detected_format_kind=detection.format_kind,
            detection_outcome=detection.outcome,
            detector_key=DETECTOR_KEY,
            detector_version=DETECTOR_VERSION,
            detected_profile_key=detection.profile_key,
            detected_profile_version=detection.profile_version,
        )
        now = datetime.now(UTC)
        if detection.outcome == "QUARANTINED":
            artifact.status = ArtifactStatus.QUARANTINED
            artifact.quarantine_reason = detection.quarantine_reason
        else:
            artifact.status = ArtifactStatus.STORED
        artifact.stored_at = now
        batch = create_import_batch(
            session,
            access,
            artifact_id=artifact.id,
            source_instance_id=(instance.id if instance is not None else None),
            source_contract_id=contract_id,
            source_selection_method=("AUTO_UNIQUE" if instance is not None else None),
        )
        register_command_receipt(
            session,
            access,
            correlation_id=correlation_id,
            command_type=UPLOAD_COMMAND,
            request_fingerprint=request_fingerprint,
            batch_id=batch.id,
            result_type="IMPORT_BATCH",
            result_status="RECEIVED",
            result_id=batch.id,
        )
        record_event(
            session,
            access,
            batch_id=batch.id,
            correlation_id=correlation_id,
            event_sequence=1,
            event_type=EventType.BATCH_CREATED,
            actor_kind=ActorKind.HUMAN,
            new_state=BatchState.RECEIVED,
            changes={"state": BatchState.RECEIVED},
        )
        record_event(
            session,
            access,
            batch_id=batch.id,
            correlation_id=correlation_id,
            event_sequence=2,
            event_type=EventType.ARTIFACT_STORED,
            actor_kind=ActorKind.HUMAN,
            changes={"artifact_id": str(artifact.id), "byte_size": artifact.byte_size},
        )
        record_event(
            session,
            access,
            batch_id=batch.id,
            correlation_id=correlation_id,
            event_sequence=3,
            event_type=EventType.DETECTION_COMPLETED,
            actor_kind=ActorKind.SYSTEM,
            changes={
                "format_kind": detection.format_kind,
                "outcome": detection.outcome,
                "profile_key": detection.profile_key,
                "profile_version": detection.profile_version,
                "compatible_source_instances": len(instances),
            },
        )
        sequence = 4
        if instance is not None:
            record_event(
                session,
                access,
                batch_id=batch.id,
                correlation_id=correlation_id,
                event_sequence=sequence,
                event_type=EventType.SOURCE_SELECTED,
                actor_kind=ActorKind.SYSTEM,
                changes={
                    "source_instance_id": str(instance.id),
                    "selection_method": "AUTO_UNIQUE",
                },
            )
            sequence += 1
        target = (
            BatchState.FAILED_BEFORE_PUBLISH
            if detection.outcome == "QUARANTINED"
            else (
                BatchState.AWAITING_SOURCE_SELECTION
                if contract_id is not None and instance is None
                else BatchState.STORED
            )
        )
        previous = str(batch.state)
        transition_batch(
            session,
            access,
            batch_id=batch.id,
            new_state=target,
            now=now,
            last_error_code=detection.quarantine_reason,
        )
        record_event(
            session,
            access,
            batch_id=batch.id,
            correlation_id=correlation_id,
            event_sequence=sequence,
            event_type=EventType.BATCH_STATE_CHANGED,
            actor_kind=ActorKind.SYSTEM,
            previous_state=previous,
            new_state=target,
            changes={"state": target},
        )
        for warning in detection.warnings:
            add_staging_issue(
                session,
                access,
                batch_id=batch.id,
                phase=IssuePhase.STORE,
                issue_code=warning,
                severity=IssueSeverity.WARNING,
                safe_message="Filename extension does not match the detected artifact format.",
            )
        return IntakeResult(batch, artifact, False)
    except Exception:
        storage.delete(stored.storage_reference)
        raise


def list_source_candidates(
    session: Session, access: TenantAccessContext, import_id: UUID
) -> SourceCandidateSet:
    _require_transaction(session)
    batch = session.scalar(
        sa.select(ImportBatch).where(
            ImportBatch.tenant_id == access.tenant_id,
            ImportBatch.id == import_id,
        )
    )
    if batch is None:
        raise IngestionNotFound("import not found")
    if batch.source_contract_id is None:
        return SourceCandidateSet(None, None, False, ())
    catalog = session.execute(
        sa.select(SourceContract, SourceSystem)
        .join(SourceSystem, SourceSystem.id == SourceContract.source_system_id)
        .where(
            SourceContract.id == batch.source_contract_id,
            SourceContract.status == SourceContractStatus.ACTIVE,
            SourceSystem.status == "ACTIVE",
        )
    ).one_or_none()
    if catalog is None:
        raise IngestionNotFound("source catalog is unavailable")
    contract, system = catalog
    rows = session.execute(
        sa.select(SourceInstance, SourceSystem.code)
        .join(SourceSystem, SourceSystem.id == SourceInstance.source_system_id)
        .where(
            SourceInstance.tenant_id == access.tenant_id,
            SourceInstance.source_contract_id == batch.source_contract_id,
            SourceInstance.status == SourceInstanceStatus.ACTIVE,
        )
        .order_by(SourceInstance.namespace, SourceInstance.id)
    ).all()
    items = tuple(
        SourceCandidate(instance.id, code, instance.display_name, instance.namespace)
        for instance, code in rows
    )
    can_create_default = source_management_service.supports_default_source_instance(
        system.code, contract.contract_code, contract.contract_version
    )
    return SourceCandidateSet(system.code, system.display_name, can_create_default, items)


def _assign_source(
    session: Session,
    access: TenantAccessContext,
    *,
    batch: ImportBatch,
    instance: SourceInstance,
    correlation_id: UUID,
    selection_method: str,
    actor_kind: ActorKind,
) -> None:
    batch.source_instance_id = instance.id
    batch.source_selection_method = selection_method
    batch.source_selected_at = datetime.now(UTC)
    batch.source_selected_by_principal_id = (
        None if selection_method == "AUTO_UNIQUE" else access.principal_id
    )
    record_event(
        session,
        access,
        batch_id=batch.id,
        correlation_id=correlation_id,
        event_sequence=1,
        event_type=EventType.SOURCE_SELECTED,
        actor_kind=actor_kind,
        changes={
            "source_instance_id": str(instance.id),
            "selection_method": selection_method,
        },
    )
    previous = str(batch.state)
    target = (
        BatchState.STORED
        if batch.state == BatchState.AWAITING_SOURCE_SELECTION
        else BatchState.PROFILED
        if batch.tenant_mapping_version_id is not None
        else None
    )
    if target is not None:
        transition_batch(
            session,
            access,
            batch_id=batch.id,
            new_state=target,
            now=datetime.now(UTC),
        )
        record_event(
            session,
            access,
            batch_id=batch.id,
            correlation_id=correlation_id,
            event_sequence=2,
            event_type=EventType.BATCH_STATE_CHANGED,
            actor_kind=actor_kind,
            previous_state=previous,
            new_state=target,
            changes={"state": target},
        )
    else:
        batch.updated_at = datetime.now(UTC)
        batch.version_no += 1


def create_default_source_and_select(
    session: Session,
    access: TenantAccessContext,
    *,
    import_id: UUID,
    expected_version: int,
    correlation_id: UUID,
) -> InlineSourceResult:
    """Crea la instancia builtin detectada y la liga atómicamente al mismo import."""
    _require_transaction(session)
    lock_command_correlation(session, access, correlation_id)
    request_fingerprint = fingerprint_payload(
        {
            "command": CREATE_DEFAULT_SOURCE_COMMAND,
            "import_id": str(import_id),
            "expected_version": expected_version,
        }
    )
    replay = replay_command_batch(
        session,
        access,
        correlation_id=correlation_id,
        command_type=CREATE_DEFAULT_SOURCE_COMMAND,
        request_fingerprint=request_fingerprint,
    )
    if replay is not None:
        if replay.source_instance_id is None:
            raise IngestionNotFound("receipt source instance not found")
        return InlineSourceResult(replay, replay.source_instance_id, False, True)
    batch = session.scalar(
        sa.select(ImportBatch)
        .where(ImportBatch.tenant_id == access.tenant_id, ImportBatch.id == import_id)
        .with_for_update()
    )
    if batch is None:
        raise IngestionNotFound("import not found")
    if batch.version_no != expected_version:
        raise IngestionVersionConflict("import version changed")
    if (
        batch.state != BatchState.AWAITING_SOURCE_SELECTION
        or batch.source_contract_id is None
        or batch.source_instance_id is not None
    ):
        raise InvalidBatchTransition("import is not awaiting source creation")
    active = _active_instances(session, access, batch.source_contract_id)
    if len(active) > 1:
        raise InvalidBatchTransition("multiple compatible sources require explicit selection")
    source_created = False
    if active:
        instance = active[0]
    else:
        try:
            instance = source_management_service.ensure_default_source_instance(
                session,
                access,
                source_contract_id=batch.source_contract_id,
            )
        except source_management_service.SourceManagementError as exc:
            raise InvalidBatchTransition("default source could not be created") from exc
        if instance.status != SourceInstanceStatus.ACTIVE:
            raise InvalidBatchTransition("default source instance is not active")
        source_created = True
    register_command_receipt(
        session,
        access,
        correlation_id=correlation_id,
        command_type=CREATE_DEFAULT_SOURCE_COMMAND,
        request_fingerprint=request_fingerprint,
        batch_id=batch.id,
        result_type="IMPORT_BATCH",
        result_status="SOURCE_SELECTED",
        result_id=batch.id,
    )
    _assign_source(
        session,
        access,
        batch=batch,
        instance=instance,
        correlation_id=correlation_id,
        selection_method="HUMAN",
        actor_kind=ActorKind.HUMAN,
    )
    return InlineSourceResult(batch, instance.id, source_created, False)


def select_source(
    session: Session,
    access: TenantAccessContext,
    *,
    import_id: UUID,
    source_instance_id: UUID,
    expected_version: int,
    correlation_id: UUID,
    automatic_unique: bool = False,
) -> tuple[ImportBatch, bool]:
    _require_transaction(session)
    lock_command_correlation(session, access, correlation_id)
    request_fingerprint = fingerprint_payload(
        {
            "command": SOURCE_SELECTION_COMMAND,
            "import_id": str(import_id),
            "source_instance_id": str(source_instance_id),
            "expected_version": expected_version,
            "automatic_unique": automatic_unique,
        }
    )
    replay = replay_command_batch(
        session,
        access,
        correlation_id=correlation_id,
        command_type=SOURCE_SELECTION_COMMAND,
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
    if batch.version_no != expected_version:
        raise IngestionVersionConflict("import version changed")
    if (
        batch.state
        not in {
            BatchState.AWAITING_SOURCE_SELECTION,
            BatchState.AWAITING_MAPPING,
        }
        or batch.source_contract_id is None
    ):
        raise InvalidBatchTransition("import is not awaiting source selection")
    instance = session.scalar(
        sa.select(SourceInstance).where(
            SourceInstance.tenant_id == access.tenant_id,
            SourceInstance.id == source_instance_id,
            SourceInstance.source_contract_id == batch.source_contract_id,
            SourceInstance.status == SourceInstanceStatus.ACTIVE,
        )
    )
    if instance is None:
        raise IngestionNotFound("source instance not found")
    if automatic_unique:
        active = _active_instances(session, access, batch.source_contract_id)
        if len(active) != 1 or active[0].id != instance.id:
            raise InvalidBatchTransition("source is not the unique compatible instance")
    register_command_receipt(
        session,
        access,
        correlation_id=correlation_id,
        command_type=SOURCE_SELECTION_COMMAND,
        request_fingerprint=request_fingerprint,
        batch_id=batch.id,
        result_type="IMPORT_BATCH",
        result_status="SOURCE_SELECTED",
        result_id=batch.id,
    )
    _assign_source(
        session,
        access,
        batch=batch,
        instance=instance,
        correlation_id=correlation_id,
        selection_method="AUTO_UNIQUE" if automatic_unique else "HUMAN",
        actor_kind=ActorKind.SYSTEM if automatic_unique else ActorKind.HUMAN,
    )
    return batch, False


def issue_original_download(
    session: Session,
    access: TenantAccessContext,
    *,
    import_id: UUID,
    correlation_id: UUID,
    storage: LocalArtifactStorage,
) -> DownloadResult:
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
        .with_for_update(of=IngestionArtifact)
    ).one_or_none()
    if row is None:
        raise IngestionNotFound("import not found")
    batch, artifact = row
    request_fingerprint = fingerprint_payload(
        {
            "command": DOWNLOAD_COMMAND,
            "import_id": str(batch.id),
            "artifact_id": str(artifact.id),
            "artifact_sha256": artifact.sha256.hex(),
        }
    )
    receipt = session.get(CommandReceipt, (access.tenant_id, correlation_id))
    replay = receipt is not None
    if receipt is not None and (
        receipt.command_type != DOWNLOAD_COMMAND
        or receipt.request_fingerprint != request_fingerprint
        or receipt.fingerprint_version != 1
    ):
        raise CorrelationConflict("correlation id was used by a different command")
    try:
        payload = storage.read_verified(
            artifact.storage_reference,
            tenant_id=access.tenant_id,
            expected_sha256=artifact.sha256,
            expected_byte_size=artifact.byte_size,
        )
    except ArtifactIntegrityError:
        artifact.status = ArtifactStatus.QUARANTINED
        artifact.quarantine_reason = "ARTIFACT_INTEGRITY_FAILED"
        artifact.version_no += 1
        if receipt is None:
            register_command_receipt(
                session,
                access,
                correlation_id=correlation_id,
                command_type=DOWNLOAD_COMMAND,
                request_fingerprint=request_fingerprint,
                batch_id=batch.id,
                result_type="INGESTION_ARTIFACT",
                result_status="INTEGRITY_FAILED",
                result_id=artifact.id,
            )
            record_event(
                session,
                access,
                batch_id=batch.id,
                correlation_id=correlation_id,
                event_sequence=1,
                event_type=EventType.ARTIFACT_INTEGRITY_FAILED,
                actor_kind=ActorKind.HUMAN,
                changes={"artifact_id": str(artifact.id), "download_issued": False},
            )
        return DownloadResult(artifact, None, True, replay)
    if receipt is None:
        register_command_receipt(
            session,
            access,
            correlation_id=correlation_id,
            command_type=DOWNLOAD_COMMAND,
            request_fingerprint=request_fingerprint,
            batch_id=batch.id,
            result_type="INGESTION_ARTIFACT",
            result_status="ISSUED",
            result_id=artifact.id,
        )
        record_event(
            session,
            access,
            batch_id=batch.id,
            correlation_id=correlation_id,
            event_sequence=1,
            event_type=EventType.ORIGINAL_DOWNLOAD_ISSUED,
            actor_kind=ActorKind.HUMAN,
            changes={
                "artifact_id": str(artifact.id),
                "byte_size": artifact.byte_size,
                "integrity_verified": True,
            },
        )
    return DownloadResult(artifact, payload, False, replay)
