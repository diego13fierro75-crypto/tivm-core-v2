"""Procesamiento técnico de contratos builtin sobre artifacts ya custodiados."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.orm import Session

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.classification_review_service import (
    classification_for_record,
    create_classification_reviews,
    resolved_classifications,
)
from tivm_core.modules.ingestion.contracts import NormalizedRecordV1, NormalizedRecordV2
from tivm_core.modules.ingestion.fingerprints import fingerprint_payload
from tivm_core.modules.ingestion.greenbone_gvm_xml import (
    GreenboneXmlError,
    parse_greenbone_gvm_xml_v1_content,
)
from tivm_core.modules.ingestion.json_tivm_v1 import JsonTivmError, parse_json_tivm_v1
from tivm_core.modules.ingestion.models import (
    CommandReceipt,
    ImportBatch,
    IngestionArtifact,
    ParserRun,
    ProfileRun,
    StagingIssue,
    StagingRecord,
    TechnicalSnapshot,
)
from tivm_core.modules.ingestion.parser_runs import finish_parser_run, start_parser_run
from tivm_core.modules.ingestion.persistent_pentest_occurrence_csv import (
    PersistentPentestCsvError,
    parse_persistent_pentest_occurrence_csv_v1_content,
)
from tivm_core.modules.ingestion.service import (
    CorrelationConflict,
    IngestionNotFound,
    IngestionVersionConflict,
    InvalidBatchTransition,
    InvalidIngestionInput,
    _require_transaction,
    add_staging_issue,
    add_staging_record,
    lock_command_correlation,
    record_event,
    register_command_receipt,
    set_record_disposition,
    transition_batch,
)
from tivm_core.modules.ingestion.states import (
    ActorKind,
    ArtifactStatus,
    BatchState,
    EventType,
    FinalDisposition,
    IssuePhase,
    IssueSeverity,
    ParserRunState,
    ProfileRunState,
    PublicationState,
    ResolutionState,
    ValidationState,
)
from tivm_core.modules.ingestion.storage import ArtifactIntegrityError, LocalArtifactStorage
from tivm_core.modules.ingestion.technical_snapshot import (
    create_technical_snapshot,
    get_current_snapshot,
)
from tivm_core.modules.ingestion.tenable_nessus_csv import (
    TenableCsvError,
    parse_tenable_nessus_csv_v1_content,
)
from tivm_core.modules.ingestion.tenant_mapping import (
    MappingDescriptorV1,
    MappingDslError,
    extract_generic_records,
    map_generic_records,
)
from tivm_core.modules.ingestion.validation_service import validate_and_stage_record
from tivm_core.modules.source_management.builtin import (
    GENERIC_CONTRACTS,
    GENERIC_FILE_SOURCE_CODE,
    GENERIC_FILE_SOURCE_SYSTEM_ID,
    GREENBONE_GVM_XML_CONTRACT_DESCRIPTOR_SHA256,
    GREENBONE_GVM_XML_MAPPING_DESCRIPTOR_SHA256,
    GREENBONE_GVM_XML_MAPPING_VERSION_ID,
    GREENBONE_GVM_XML_PARSER_KEY,
    GREENBONE_GVM_XML_PARSER_VERSION,
    GREENBONE_GVM_XML_SCHEMA_VERSION,
    GREENBONE_GVM_XML_SOURCE_CODE,
    GREENBONE_GVM_XML_SOURCE_CONTRACT_ID,
    GREENBONE_GVM_XML_SOURCE_SYSTEM_ID,
    PERSISTENT_PENTEST_OCCURRENCE_CSV_CONTRACT_DESCRIPTOR_SHA256,
    PERSISTENT_PENTEST_OCCURRENCE_CSV_MAPPING_DESCRIPTOR_SHA256,
    PERSISTENT_PENTEST_OCCURRENCE_CSV_MAPPING_VERSION_ID,
    PERSISTENT_PENTEST_OCCURRENCE_CSV_PARSER_KEY,
    PERSISTENT_PENTEST_OCCURRENCE_CSV_PARSER_VERSION,
    PERSISTENT_PENTEST_OCCURRENCE_CSV_SCHEMA_VERSION,
    PERSISTENT_PENTEST_OCCURRENCE_CSV_SOURCE_CODE,
    PERSISTENT_PENTEST_OCCURRENCE_CSV_SOURCE_CONTRACT_ID,
    PERSISTENT_PENTEST_OCCURRENCE_CSV_SOURCE_SYSTEM_ID,
    TENABLE_NESSUS_CSV_CONTRACT_DESCRIPTOR_SHA256,
    TENABLE_NESSUS_CSV_MAPPING_DESCRIPTOR_SHA256,
    TENABLE_NESSUS_CSV_MAPPING_VERSION_ID,
    TENABLE_NESSUS_CSV_PARSER_KEY,
    TENABLE_NESSUS_CSV_PARSER_VERSION,
    TENABLE_NESSUS_CSV_SCHEMA_VERSION,
    TENABLE_NESSUS_CSV_SOURCE_CODE,
    TENABLE_NESSUS_CSV_SOURCE_CONTRACT_ID,
    TENABLE_NESSUS_CSV_SOURCE_SYSTEM_ID,
    TIVM_JSON_CONTRACT_DESCRIPTOR_SHA256,
    TIVM_JSON_MAPPING_DESCRIPTOR_SHA256,
    TIVM_JSON_MAPPING_VERSION_ID,
    TIVM_JSON_PARSER_KEY,
    TIVM_JSON_PARSER_VERSION,
    TIVM_JSON_SCHEMA_VERSION,
    TIVM_JSON_SOURCE_CODE,
    TIVM_JSON_SOURCE_CONTRACT_ID,
    TIVM_JSON_SOURCE_SYSTEM_ID,
)
from tivm_core.modules.source_management.models import (
    MappingVersion,
    MappingVersionStatus,
    SourceContract,
    SourceContractStatus,
    SourceInstance,
    SourceInstanceStatus,
    SourceSystem,
    SourceSystemStatus,
    TenantMappingVersion,
)

COMMAND_TYPE = "PROCESS_KNOWN_IMPORT_V1"
GENERIC_COMMAND_TYPE = "PROCESS_TENANT_MAPPED_IMPORT_V1"


@dataclass(frozen=True, slots=True)
class _KnownContract:
    source_code: str
    source_system_id: UUID
    source_contract_id: UUID
    format_kind: str
    parser_key: str
    parser_version: str
    schema_version: int
    mapping_version_id: UUID
    contract_descriptor_sha256: bytes
    mapping_descriptor_sha256: bytes


_REGISTRY = {
    GREENBONE_GVM_XML_SOURCE_CONTRACT_ID: _KnownContract(
        GREENBONE_GVM_XML_SOURCE_CODE,
        GREENBONE_GVM_XML_SOURCE_SYSTEM_ID,
        GREENBONE_GVM_XML_SOURCE_CONTRACT_ID,
        "XML",
        GREENBONE_GVM_XML_PARSER_KEY,
        GREENBONE_GVM_XML_PARSER_VERSION,
        GREENBONE_GVM_XML_SCHEMA_VERSION,
        GREENBONE_GVM_XML_MAPPING_VERSION_ID,
        GREENBONE_GVM_XML_CONTRACT_DESCRIPTOR_SHA256,
        GREENBONE_GVM_XML_MAPPING_DESCRIPTOR_SHA256,
    ),
    TIVM_JSON_SOURCE_CONTRACT_ID: _KnownContract(
        TIVM_JSON_SOURCE_CODE,
        TIVM_JSON_SOURCE_SYSTEM_ID,
        TIVM_JSON_SOURCE_CONTRACT_ID,
        "JSON",
        TIVM_JSON_PARSER_KEY,
        TIVM_JSON_PARSER_VERSION,
        TIVM_JSON_SCHEMA_VERSION,
        TIVM_JSON_MAPPING_VERSION_ID,
        TIVM_JSON_CONTRACT_DESCRIPTOR_SHA256,
        TIVM_JSON_MAPPING_DESCRIPTOR_SHA256,
    ),
    TENABLE_NESSUS_CSV_SOURCE_CONTRACT_ID: _KnownContract(
        TENABLE_NESSUS_CSV_SOURCE_CODE,
        TENABLE_NESSUS_CSV_SOURCE_SYSTEM_ID,
        TENABLE_NESSUS_CSV_SOURCE_CONTRACT_ID,
        "CSV",
        TENABLE_NESSUS_CSV_PARSER_KEY,
        TENABLE_NESSUS_CSV_PARSER_VERSION,
        TENABLE_NESSUS_CSV_SCHEMA_VERSION,
        TENABLE_NESSUS_CSV_MAPPING_VERSION_ID,
        TENABLE_NESSUS_CSV_CONTRACT_DESCRIPTOR_SHA256,
        TENABLE_NESSUS_CSV_MAPPING_DESCRIPTOR_SHA256,
    ),
    PERSISTENT_PENTEST_OCCURRENCE_CSV_SOURCE_CONTRACT_ID: _KnownContract(
        PERSISTENT_PENTEST_OCCURRENCE_CSV_SOURCE_CODE,
        PERSISTENT_PENTEST_OCCURRENCE_CSV_SOURCE_SYSTEM_ID,
        PERSISTENT_PENTEST_OCCURRENCE_CSV_SOURCE_CONTRACT_ID,
        "CSV",
        PERSISTENT_PENTEST_OCCURRENCE_CSV_PARSER_KEY,
        PERSISTENT_PENTEST_OCCURRENCE_CSV_PARSER_VERSION,
        PERSISTENT_PENTEST_OCCURRENCE_CSV_SCHEMA_VERSION,
        PERSISTENT_PENTEST_OCCURRENCE_CSV_MAPPING_VERSION_ID,
        PERSISTENT_PENTEST_OCCURRENCE_CSV_CONTRACT_DESCRIPTOR_SHA256,
        PERSISTENT_PENTEST_OCCURRENCE_CSV_MAPPING_DESCRIPTOR_SHA256,
    ),
}


@dataclass(frozen=True, slots=True)
class _GenericContract:
    source_code: str
    format_kind: str
    parser_key: str
    parser_version: str
    mapping: TenantMappingVersion
    instance: SourceInstance


def _generic_catalog(
    session: Session,
    access: TenantAccessContext,
    *,
    batch: ImportBatch,
    artifact: IngestionArtifact,
    profile: ProfileRun,
) -> _GenericContract:
    expected = GENERIC_CONTRACTS.get(artifact.detected_format_kind)
    if expected is None or batch.source_contract_id != expected[0]:
        raise InvalidBatchTransition("generic source contract is incompatible")
    row = session.execute(
        sa.select(SourceInstance, SourceContract, SourceSystem)
        .join(SourceContract, SourceContract.id == SourceInstance.source_contract_id)
        .join(SourceSystem, SourceSystem.id == SourceInstance.source_system_id)
        .where(
            SourceInstance.tenant_id == access.tenant_id,
            SourceInstance.id == batch.source_instance_id,
        )
    ).one_or_none()
    if row is None:
        raise IngestionNotFound("source instance not found")
    instance, contract, source_system = row
    mapping = session.scalar(
        sa.select(TenantMappingVersion).where(
            TenantMappingVersion.tenant_id == access.tenant_id,
            TenantMappingVersion.id == batch.tenant_mapping_version_id,
            TenantMappingVersion.source_contract_id == contract.id,
            TenantMappingVersion.status == MappingVersionStatus.ACTIVE,
        )
    )
    if (
        mapping is None
        or source_system.id != GENERIC_FILE_SOURCE_SYSTEM_ID
        or source_system.code != GENERIC_FILE_SOURCE_CODE
        or source_system.status != SourceSystemStatus.ACTIVE
        or contract.status != SourceContractStatus.ACTIVE
        or contract.id != expected[0]
        or contract.contract_code != expected[1]
        or contract.format_kind != artifact.detected_format_kind
        or contract.parser_key != "generic-declarative"
        or contract.parser_version != "1.0.0"
        or instance.status != SourceInstanceStatus.ACTIVE
        or profile.format_kind != mapping.format_kind
        or profile.structural_signature_version != mapping.structural_signature_version
        or profile.structural_signature_sha256 != mapping.structural_signature_sha256
    ):
        raise InvalidBatchTransition("tenant mapping is inactive or incompatible")
    return _GenericContract(
        source_system.code,
        artifact.detected_format_kind,
        contract.parser_key,
        contract.parser_version,
        mapping,
        instance,
    )


class _ParserIssue(Protocol):
    code: str
    field_path: str
    safe_message: str
    warning: bool


class _ParsedRecord(Protocol):
    record_sequence: int
    raw_locator: dict[str, object]
    raw_record_sha256: bytes
    normalized: NormalizedRecordV1 | NormalizedRecordV2 | None
    issues: tuple[_ParserIssue, ...]


@dataclass(frozen=True, slots=True)
class TechnicalAccounting:
    profile_records: int
    batch_records: int
    parser_records: int
    staging_records: int
    reconciled: bool


@dataclass(frozen=True, slots=True)
class TechnicalPreview:
    batch: ImportBatch
    parser_run: ParserRun
    records_read: int
    valid_records: int
    rejected_records: int
    not_processable_records: int
    informational_records: int
    warning_count: int
    error_count: int
    sensitive_evidence_records: int
    sanitized_evidence_records: int
    severity_counts: dict[str, int]
    accounting: TechnicalAccounting
    snapshot: TechnicalSnapshot | None


@dataclass(frozen=True, slots=True)
class ProcessResult:
    batch: ImportBatch
    parser_run: ParserRun | None
    replay: bool
    safe_error_code: str | None = None
    snapshot: TechnicalSnapshot | None = None


def _event(
    session: Session,
    access: TenantAccessContext,
    *,
    batch: ImportBatch,
    correlation_id: UUID,
    sequence: int,
    previous_state: str,
    new_state: BatchState,
    parser_run_id: UUID | None,
    actor_kind: ActorKind,
) -> None:
    changes: dict[str, object] = {"state": new_state}
    if parser_run_id is not None:
        changes["parser_run_id"] = str(parser_run_id)
    record_event(
        session,
        access,
        batch_id=batch.id,
        correlation_id=correlation_id,
        event_sequence=sequence,
        event_type=EventType.BATCH_STATE_CHANGED,
        actor_kind=actor_kind,
        previous_state=previous_state,
        new_state=new_state,
        changes=changes,
    )


def _transition(
    session: Session,
    access: TenantAccessContext,
    *,
    batch: ImportBatch,
    correlation_id: UUID,
    sequence: int,
    new_state: BatchState,
    parser_run_id: UUID | None,
    actor_kind: ActorKind = ActorKind.SYSTEM,
    safe_error_code: str | None = None,
) -> int:
    previous = str(batch.state)
    transition_batch(
        session,
        access,
        batch_id=batch.id,
        new_state=new_state,
        now=datetime.now(UTC),
        last_error_code=safe_error_code,
    )
    _event(
        session,
        access,
        batch=batch,
        correlation_id=correlation_id,
        sequence=sequence,
        previous_state=previous,
        new_state=new_state,
        parser_run_id=parser_run_id,
        actor_kind=actor_kind,
    )
    return sequence + 1


def _latest_profile_run(
    session: Session, access: TenantAccessContext, batch_id: UUID
) -> ProfileRun:
    run = session.scalar(
        sa.select(ProfileRun)
        .where(ProfileRun.tenant_id == access.tenant_id, ProfileRun.batch_id == batch_id)
        .order_by(ProfileRun.run_sequence.desc())
        .limit(1)
    )
    if run is None:
        raise IngestionNotFound("profile run not found")
    return run


def _latest_parser_run(
    session: Session, access: TenantAccessContext, batch_id: UUID
) -> ParserRun | None:
    return session.scalar(
        sa.select(ParserRun)
        .where(ParserRun.tenant_id == access.tenant_id, ParserRun.batch_id == batch_id)
        .order_by(ParserRun.run_sequence.desc())
        .limit(1)
    )


def _catalog(
    session: Session,
    access: TenantAccessContext,
    *,
    batch: ImportBatch,
    artifact: IngestionArtifact,
    profile: ProfileRun,
) -> tuple[_KnownContract, SourceInstance, MappingVersion]:
    contract_definition = _REGISTRY.get(batch.source_contract_id)
    if contract_definition is None:
        raise InvalidIngestionInput("source contract is not enabled for known processing")
    row = session.execute(
        sa.select(SourceInstance, SourceContract, SourceSystem)
        .join(SourceContract, SourceContract.id == SourceInstance.source_contract_id)
        .join(SourceSystem, SourceSystem.id == SourceInstance.source_system_id)
        .where(
            SourceInstance.tenant_id == access.tenant_id,
            SourceInstance.id == batch.source_instance_id,
        )
    ).one_or_none()
    if row is None:
        raise IngestionNotFound("source instance not found")
    instance, contract, source_system = row
    mapping = session.scalar(
        sa.select(MappingVersion).where(
            MappingVersion.id == contract_definition.mapping_version_id,
            MappingVersion.source_contract_id == contract.id,
        )
    )
    catalog_matches = (
        source_system.id == contract_definition.source_system_id
        and source_system.code == contract_definition.source_code
        and source_system.status == SourceSystemStatus.ACTIVE
        and contract.id == contract_definition.source_contract_id
        and contract.status == SourceContractStatus.ACTIVE
        and contract.contract_version == 1
        and contract.format_kind == contract_definition.format_kind
        and contract.parser_key == contract_definition.parser_key
        and contract.parser_version == contract_definition.parser_version
        and contract.normalized_schema_version == contract_definition.schema_version
        and contract.descriptor_hash == contract_definition.contract_descriptor_sha256
        and instance.status == SourceInstanceStatus.ACTIVE
        and instance.source_system_id == source_system.id
        and instance.source_contract_id == contract.id
        and artifact.detection_outcome == "KNOWN_CONTRACT"
        and artifact.detected_format_kind == contract_definition.format_kind
        and artifact.detected_profile_key == contract_definition.source_code
        and artifact.detected_profile_version == "1"
        and profile.format_kind == contract_definition.format_kind
    )
    if not catalog_matches:
        raise InvalidBatchTransition("known source contract is inactive or incompatible")
    if (
        mapping is None
        or mapping.status != MappingVersionStatus.ACTIVE
        or mapping.normalized_schema_version != contract_definition.schema_version
        or mapping.descriptor_sha256 != contract_definition.mapping_descriptor_sha256
    ):
        raise InvalidBatchTransition("builtin mapping is inactive or incompatible")
    return contract_definition, instance, mapping


def _stage_parser_error(
    session: Session,
    access: TenantAccessContext,
    *,
    batch: ImportBatch,
    run: ParserRun,
    parsed: _ParsedRecord,
    issue_phase: IssuePhase = IssuePhase.PARSE,
) -> None:
    code = parsed.issues[0].code if parsed.issues else "PARSER_RECORD_REJECTED"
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
            "schema_version": run.normalized_schema_version,
            "parser_error": code,
        },
        increment_total=False,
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
            phase=issue_phase,
            issue_code=issue.code,
            severity=IssueSeverity.WARNING if issue.warning else IssueSeverity.ERROR,
            field_path=issue.field_path,
            safe_message=issue.safe_message,
            disposition_effect=FinalDisposition.REJECTED,
        )


def _stage_records(
    session: Session,
    access: TenantAccessContext,
    *,
    batch: ImportBatch,
    run: ParserRun,
    records: tuple[_ParsedRecord, ...],
    generic: bool = False,
) -> None:
    for parsed in records:
        if parsed.normalized is None:
            _stage_parser_error(
                session,
                access,
                batch=batch,
                run=run,
                parsed=parsed,
                issue_phase=IssuePhase.MAP if generic else IssuePhase.PARSE,
            )
            continue
        staged, _ = validate_and_stage_record(
            session,
            access,
            parser_run_id=run.id,
            record_sequence=parsed.record_sequence,
            raw_record_sha256=parsed.raw_record_sha256,
            record=parsed.normalized,
            increment_total=False,
        )
        for issue in parsed.issues:
            add_staging_issue(
                session,
                access,
                batch_id=batch.id,
                staging_record_id=staged.id,
                phase=(
                    IssuePhase.NORMALIZE
                    if generic and issue.code == "FIELD_NOT_PROMOTED_BY_SCHEMA"
                    else IssuePhase.MAP
                    if generic
                    else IssuePhase.PARSE
                ),
                issue_code=issue.code,
                severity=IssueSeverity.WARNING if issue.warning else IssueSeverity.ERROR,
                field_path=issue.field_path,
                safe_message=issue.safe_message,
            )


def _record_envelope_issues(
    session: Session,
    access: TenantAccessContext,
    *,
    batch_id: UUID,
    issues: tuple[_ParserIssue, ...],
) -> None:
    for issue in issues:
        add_staging_issue(
            session,
            access,
            batch_id=batch_id,
            phase=IssuePhase.PARSE,
            issue_code=issue.code,
            severity=IssueSeverity.WARNING if issue.warning else IssueSeverity.ERROR,
            field_path=issue.field_path,
            safe_message=issue.safe_message,
        )


def _fail_before_parser(
    session: Session,
    access: TenantAccessContext,
    *,
    batch: ImportBatch,
    artifact: IngestionArtifact,
    correlation_id: UUID,
    safe_error_code: str,
) -> ProcessResult:
    artifact.status = ArtifactStatus.QUARANTINED
    artifact.quarantine_reason = safe_error_code
    artifact.version_no += 1
    batch.quarantined_records = batch.total_records
    add_staging_issue(
        session,
        access,
        batch_id=batch.id,
        phase=IssuePhase.PARSE,
        issue_code=safe_error_code,
        severity=IssueSeverity.ERROR,
        safe_message="Artifact integrity verification failed before parsing.",
        disposition_effect=FinalDisposition.QUARANTINED,
    )
    record_event(
        session,
        access,
        batch_id=batch.id,
        correlation_id=correlation_id,
        event_sequence=1,
        event_type=EventType.ARTIFACT_INTEGRITY_FAILED,
        actor_kind=ActorKind.SYSTEM,
        changes={"artifact_status": ArtifactStatus.QUARANTINED},
        reason=safe_error_code,
    )
    _transition(
        session,
        access,
        batch=batch,
        correlation_id=correlation_id,
        sequence=2,
        new_state=BatchState.FAILED_BEFORE_PUBLISH,
        parser_run_id=None,
        safe_error_code=safe_error_code,
    )
    return ProcessResult(batch, None, False, safe_error_code)


def _fail_parser(
    session: Session,
    access: TenantAccessContext,
    *,
    batch: ImportBatch,
    run: ParserRun,
    correlation_id: UUID,
    sequence: int,
    safe_error_code: str,
    safe_message: str,
) -> ProcessResult:
    add_staging_issue(
        session,
        access,
        batch_id=batch.id,
        phase=IssuePhase.PARSE,
        issue_code=safe_error_code,
        severity=IssueSeverity.ERROR,
        safe_message=safe_message,
        disposition_effect=FinalDisposition.REJECTED,
    )
    finish_parser_run(
        session,
        access,
        parser_run_id=run.id,
        state=ParserRunState.FAILED,
        safe_error_code=safe_error_code,
    )
    batch.invalid_records = batch.total_records
    _transition(
        session,
        access,
        batch=batch,
        correlation_id=correlation_id,
        sequence=sequence,
        new_state=BatchState.FAILED_BEFORE_PUBLISH,
        parser_run_id=run.id,
        safe_error_code=safe_error_code,
    )
    return ProcessResult(batch, run, False, safe_error_code)


def process_import(
    session: Session,
    access: TenantAccessContext,
    *,
    import_id: UUID,
    expected_version: int,
    correlation_id: UUID,
    storage: LocalArtifactStorage,
    maximum_records: int,
) -> ProcessResult:
    """Parsea y valida contratos builtin o tenant-mapped sin custodiar ni publicar."""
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
    profile = _latest_profile_run(session, access, batch.id)
    is_generic = batch.tenant_mapping_version_id is not None
    command_type = GENERIC_COMMAND_TYPE if is_generic else COMMAND_TYPE
    request_fingerprint = fingerprint_payload(
        {
            "command": command_type,
            "import_id": str(batch.id),
            "expected_version": expected_version,
            "artifact_sha256": artifact.sha256.hex(),
            "profile_run_id": str(profile.id),
            "profile_signature": (
                profile.structural_signature_sha256.hex()
                if profile.structural_signature_sha256 is not None
                else None
            ),
            "source_instance_id": str(batch.source_instance_id),
            "source_contract_id": str(batch.source_contract_id),
            "tenant_mapping_version_id": (
                str(batch.tenant_mapping_version_id)
                if batch.tenant_mapping_version_id is not None
                else None
            ),
        }
    )
    receipt = session.get(CommandReceipt, (access.tenant_id, correlation_id))
    if receipt is not None:
        if (
            receipt.command_type != command_type
            or receipt.request_fingerprint != request_fingerprint
            or receipt.fingerprint_version != 1
            or receipt.result_id != batch.id
        ):
            raise CorrelationConflict("correlation id was used by a different command")
        replay_snapshot = None
        if batch.state == BatchState.TECHNICAL_PREVIEW_READY:
            try:
                replay_snapshot = get_current_snapshot(session, access, batch.id)
            except IngestionNotFound:
                replay_snapshot = None
        return ProcessResult(
            batch,
            _latest_parser_run(session, access, batch.id),
            True,
            batch.last_error_code,
            replay_snapshot,
        )
    if batch.version_no != expected_version:
        raise IngestionVersionConflict("import version changed")
    if batch.state == BatchState.AWAITING_MAPPING:
        raise InvalidBatchTransition("import requires an explicit mapping")
    if batch.state != BatchState.PROFILED:
        raise InvalidBatchTransition("import is not ready for known processing")
    if artifact.status != ArtifactStatus.STORED:
        raise InvalidBatchTransition("artifact is not available for processing")
    if profile.state != ProfileRunState.SUCCEEDED or profile.artifact_sha256 != artifact.sha256:
        raise InvalidBatchTransition("successful compatible profile is required")
    if not is_generic and profile.record_count != batch.total_records:
        raise InvalidBatchTransition("successful compatible profile is required")
    generic_definition: _GenericContract | None = None
    definition: _KnownContract | None = None
    mapping: MappingVersion | TenantMappingVersion
    if is_generic:
        generic_definition = _generic_catalog(
            session, access, batch=batch, artifact=artifact, profile=profile
        )
        mapping = generic_definition.mapping
        instance = generic_definition.instance
    else:
        definition, instance, mapping = _catalog(
            session, access, batch=batch, artifact=artifact, profile=profile
        )
    if _latest_parser_run(session, access, batch.id) is not None:
        raise InvalidBatchTransition("import already has a parser run")
    staged_count = session.scalar(
        sa.select(sa.func.count())
        .select_from(StagingRecord)
        .where(
            StagingRecord.tenant_id == access.tenant_id,
            StagingRecord.batch_id == batch.id,
        )
    )
    if staged_count:
        raise InvalidBatchTransition("import already has staged records")
    register_command_receipt(
        session,
        access,
        correlation_id=correlation_id,
        command_type=command_type,
        request_fingerprint=request_fingerprint,
        batch_id=batch.id,
        result_type="IMPORT_BATCH",
        result_status="PROCESS_REQUESTED",
        result_id=batch.id,
    )
    try:
        content = storage.read_verified(
            artifact.storage_reference,
            tenant_id=access.tenant_id,
            expected_sha256=artifact.sha256,
            expected_byte_size=artifact.byte_size,
        )
    except ArtifactIntegrityError:
        return _fail_before_parser(
            session,
            access,
            batch=batch,
            artifact=artifact,
            correlation_id=correlation_id,
            safe_error_code="ARTIFACT_INTEGRITY_FAILED",
        )

    run = start_parser_run(
        session,
        access,
        batch_id=batch.id,
        run_sequence=1,
        mapping_version_id=(mapping.id if not is_generic else None),
        tenant_mapping_version_id=(mapping.id if is_generic else None),
    )
    sequence = _transition(
        session,
        access,
        batch=batch,
        correlation_id=correlation_id,
        sequence=1,
        new_state=BatchState.PARSING,
        parser_run_id=run.id,
        actor_kind=ActorKind.HUMAN,
    )
    try:
        if generic_definition is not None:
            try:
                descriptor = MappingDescriptorV1.model_validate(
                    generic_definition.mapping.descriptor
                )
                generic_records = extract_generic_records(
                    content,
                    format_kind=generic_definition.format_kind,
                    profile_summary=profile.summary,
                    descriptor=descriptor,
                )
                records = map_generic_records(
                    generic_records,
                    descriptor=descriptor,
                    normalized_schema_version=generic_definition.mapping.normalized_schema_version,
                    source_system=generic_definition.source_code,
                    source_namespace=generic_definition.instance.namespace,
                    mapping_version=generic_definition.mapping.version,
                )
            except (MappingDslError, ValueError) as exc:
                code = (
                    exc.code if isinstance(exc, MappingDslError) else "MAPPING_DESCRIPTOR_INVALID"
                )
                message = (
                    exc.safe_message
                    if isinstance(exc, MappingDslError)
                    else "Tenant mapping descriptor is invalid."
                )
                return _fail_parser(
                    session,
                    access,
                    batch=batch,
                    run=run,
                    correlation_id=correlation_id,
                    sequence=sequence,
                    safe_error_code=code,
                    safe_message=message,
                )
        elif definition is not None and definition.parser_key == GREENBONE_GVM_XML_PARSER_KEY:
            envelope = parse_greenbone_gvm_xml_v1_content(
                content,
                source_namespace=instance.namespace,
                maximum_records=maximum_records,
            )
            records: tuple[_ParsedRecord, ...] = envelope.records
            _record_envelope_issues(session, access, batch_id=batch.id, issues=envelope.issues)
            add_staging_issue(
                session,
                access,
                batch_id=batch.id,
                phase=IssuePhase.PARSE,
                issue_code="GREENBONE_IMPORT_QUALITY",
                severity=IssueSeverity.INFO,
                safe_message="Greenbone import quality metrics were recorded.",
                details=asdict(envelope.metrics),
            )
        elif definition is not None and definition.parser_key == TIVM_JSON_PARSER_KEY:
            json_envelope = parse_json_tivm_v1(
                content,
                source_namespace=instance.namespace,
                maximum_records=maximum_records,
            )
            records = json_envelope.records
            _record_envelope_issues(session, access, batch_id=batch.id, issues=json_envelope.issues)
        elif definition is not None and definition.parser_key == TENABLE_NESSUS_CSV_PARSER_KEY:
            tenable_envelope = parse_tenable_nessus_csv_v1_content(
                content,
                source_namespace=instance.namespace,
                maximum_records=maximum_records,
            )
            records = tenable_envelope.records
            _record_envelope_issues(
                session, access, batch_id=batch.id, issues=tenable_envelope.issues
            )
            add_staging_issue(
                session,
                access,
                batch_id=batch.id,
                phase=IssuePhase.PARSE,
                issue_code="TENABLE_IMPORT_QUALITY",
                severity=IssueSeverity.INFO,
                safe_message="Tenable import quality metrics were recorded.",
                details=asdict(tenable_envelope.metrics),
            )
        elif (
            definition is not None
            and definition.parser_key == PERSISTENT_PENTEST_OCCURRENCE_CSV_PARSER_KEY
        ):
            persistent_envelope = parse_persistent_pentest_occurrence_csv_v1_content(
                content,
                source_namespace=instance.namespace,
                maximum_records=maximum_records,
            )
            records = persistent_envelope.records
            _record_envelope_issues(
                session, access, batch_id=batch.id, issues=persistent_envelope.issues
            )
            add_staging_issue(
                session,
                access,
                batch_id=batch.id,
                phase=IssuePhase.PARSE,
                issue_code="PERSISTENT_PENTEST_IMPORT_QUALITY",
                severity=IssueSeverity.INFO,
                safe_message="Historical occurrence import quality metrics were recorded.",
                details=asdict(persistent_envelope.metrics),
            )
        else:  # pragma: no cover - registry is closed above
            raise InvalidIngestionInput("unsupported parser registry entry")
    except (GreenboneXmlError, JsonTivmError, PersistentPentestCsvError, TenableCsvError) as exc:
        return _fail_parser(
            session,
            access,
            batch=batch,
            run=run,
            correlation_id=correlation_id,
            sequence=sequence,
            safe_error_code=exc.code,
            safe_message=exc.safe_message,
        )
    expected_records = batch.total_records if is_generic else profile.record_count
    if len(records) != expected_records:
        return _fail_parser(
            session,
            access,
            batch=batch,
            run=run,
            correlation_id=correlation_id,
            sequence=sequence,
            safe_error_code="PROFILE_PARSER_COUNT_MISMATCH",
            safe_message="Profile and parser source-unit counts do not match.",
        )

    sequence = _transition(
        session,
        access,
        batch=batch,
        correlation_id=correlation_id,
        sequence=sequence,
        new_state=BatchState.PARSED,
        parser_run_id=run.id,
    )
    sequence = _transition(
        session,
        access,
        batch=batch,
        correlation_id=correlation_id,
        sequence=sequence,
        new_state=BatchState.VALIDATING,
        parser_run_id=run.id,
    )
    _stage_records(
        session,
        access,
        batch=batch,
        run=run,
        records=records,
        generic=is_generic,
    )
    staging_count = session.scalar(
        sa.select(sa.func.count())
        .select_from(StagingRecord)
        .where(
            StagingRecord.tenant_id == access.tenant_id,
            StagingRecord.batch_id == batch.id,
        )
    )
    if not (
        expected_records
        == batch.total_records
        == run.total_records
        == staging_count
        == batch.parsed_records
    ):
        raise InvalidBatchTransition("technical record accounting did not reconcile")
    finish_parser_run(session, access, parser_run_id=run.id, state=ParserRunState.SUCCEEDED)
    sequence = _transition(
        session,
        access,
        batch=batch,
        correlation_id=correlation_id,
        sequence=sequence,
        new_state=BatchState.VALIDATED,
        parser_run_id=run.id,
    )
    staged_records = tuple(
        session.scalars(
            sa.select(StagingRecord)
            .where(
                StagingRecord.tenant_id == access.tenant_id,
                StagingRecord.batch_id == batch.id,
            )
            .order_by(StagingRecord.record_sequence)
        )
    )
    reviews = (
        create_classification_reviews(
            session,
            access,
            batch=batch,
            source_instance_id=instance.id,
            records=staged_records,
        )
        if definition is not None
        and definition.parser_key == PERSISTENT_PENTEST_OCCURRENCE_CSV_PARSER_KEY
        else ()
    )
    if reviews:
        _transition(
            session,
            access,
            batch=batch,
            correlation_id=correlation_id,
            sequence=sequence,
            new_state=BatchState.AWAITING_CLASSIFICATION_REVIEW,
            parser_run_id=run.id,
        )
        return ProcessResult(batch, run, False)
    snapshot = create_technical_snapshot(
        session,
        access,
        batch=batch,
        artifact=artifact,
        profile=profile,
        parser_run=run,
    )
    _transition(
        session,
        access,
        batch=batch,
        correlation_id=correlation_id,
        sequence=sequence,
        new_state=BatchState.TECHNICAL_PREVIEW_READY,
        parser_run_id=run.id,
    )
    return ProcessResult(batch, run, False, snapshot=snapshot)


# Compatibilidad interna con las pruebas y callers cerrados de FASE 2C.
process_known_import = process_import


def get_technical_preview(
    session: Session, access: TenantAccessContext, import_id: UUID
) -> TechnicalPreview:
    _require_transaction(session)
    batch = session.scalar(
        sa.select(ImportBatch).where(
            ImportBatch.tenant_id == access.tenant_id,
            ImportBatch.id == import_id,
        )
    )
    if batch is None:
        raise IngestionNotFound("import not found")
    if batch.state not in {
        BatchState.TECHNICAL_PREVIEW_READY,
        BatchState.RESOLVING_ASSETS,
        BatchState.ASSET_RESOLUTION_COMPLETED,
        BatchState.HISTORICAL_COMPARISON_READY,
        BatchState.READY_TO_PUBLISH,
        BatchState.PUBLISHING,
        BatchState.COMPLETED,
        BatchState.COMPLETED_WITH_QUARANTINE,
    }:
        raise InvalidBatchTransition("technical preview is not ready")
    profile = _latest_profile_run(session, access, import_id)
    run = _latest_parser_run(session, access, import_id)
    if run is None or run.state != ParserRunState.SUCCEEDED:
        raise InvalidBatchTransition("successful parser run is required")
    try:
        snapshot = get_current_snapshot(session, access, import_id)
    except IngestionNotFound:
        snapshot = None

    parser_error = StagingRecord.normalized_payload.op("?")("parser_error")
    informational = (
        StagingRecord.normalized_payload["finding_type_candidate"].as_string() == "INFORMATIONAL"
    )
    flags = StagingRecord.normalized_payload["evidence_sensitivity_flags"]
    sensitive = sa.or_(
        flags["credentials"].as_boolean().is_(True),
        flags["command_output"].as_boolean().is_(True),
        flags["long_banner_or_raw_response"].as_boolean().is_(True),
        flags["internal_url"].as_boolean().is_(True),
        flags["internal_path"].as_boolean().is_(True),
    )
    sanitized = flags["redaction_applied"].as_boolean().is_(True)
    aggregate = session.execute(
        sa.select(
            sa.func.count(),
            sa.func.count().filter(parser_error),
            sa.func.count().filter(informational),
            sa.func.count().filter(sensitive),
            sa.func.count().filter(sanitized),
        ).where(
            StagingRecord.tenant_id == access.tenant_id,
            StagingRecord.batch_id == import_id,
        )
    ).one()
    staging_count, not_processable, informational_count, sensitive_count, sanitized_count = (
        int(value) for value in aggregate
    )
    decisions = resolved_classifications(session, access, import_id)
    if decisions:
        review_records = tuple(
            session.scalars(
                sa.select(StagingRecord).where(
                    StagingRecord.tenant_id == access.tenant_id,
                    StagingRecord.batch_id == import_id,
                )
            )
        )
        informational_count = sum(
            classification_for_record(record, decisions) == "INFORMATIONAL"
            for record in review_records
        )
    issue_counts = dict(
        session.execute(
            sa.select(StagingIssue.severity, sa.func.count())
            .where(
                StagingIssue.tenant_id == access.tenant_id,
                StagingIssue.batch_id == import_id,
            )
            .group_by(StagingIssue.severity)
        ).all()
    )
    severity_expression = sa.func.coalesce(
        StagingRecord.normalized_payload["normalized_technical_severity_candidate"].as_string(),
        "UNKNOWN",
    )
    raw_severities = dict(
        session.execute(
            sa.select(severity_expression, sa.func.count())
            .where(
                StagingRecord.tenant_id == access.tenant_id,
                StagingRecord.batch_id == import_id,
            )
            .group_by(severity_expression)
        ).all()
    )
    severity_counts = {
        key: int(raw_severities.get(key, 0))
        for key in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
    }
    accounting = TechnicalAccounting(
        profile_records=(
            batch.total_records
            if run.tenant_mapping_version_id is not None
            else profile.record_count
        ),
        batch_records=batch.total_records,
        parser_records=run.total_records,
        staging_records=staging_count,
        reconciled=(
            (
                batch.total_records
                if run.tenant_mapping_version_id is not None
                else profile.record_count
            )
            == batch.total_records
            == run.total_records
            == staging_count
        ),
    )
    if not accounting.reconciled:
        raise InvalidBatchTransition("technical record accounting did not reconcile")
    return TechnicalPreview(
        batch=batch,
        parser_run=run,
        records_read=run.total_records,
        valid_records=batch.valid_records,
        rejected_records=max(batch.invalid_records - not_processable, 0),
        not_processable_records=not_processable,
        informational_records=informational_count,
        warning_count=int(issue_counts.get(IssueSeverity.WARNING, 0)),
        error_count=int(issue_counts.get(IssueSeverity.ERROR, 0)),
        sensitive_evidence_records=sensitive_count,
        sanitized_evidence_records=sanitized_count,
        severity_counts=severity_counts,
        accounting=accounting,
        snapshot=snapshot,
    )
