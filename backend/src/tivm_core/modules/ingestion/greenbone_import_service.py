"""Caso de uso de upload/staging para GREENBONE_GVM_XML v1."""

from __future__ import annotations

from dataclasses import asdict
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy.orm import Session

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.fingerprints import fingerprint_payload
from tivm_core.modules.ingestion.greenbone_gvm_xml import (
    GreenboneXmlError,
    ParsedGreenboneRecord,
    parse_greenbone_gvm_xml_v1,
    reject_unsafe_xml,
)
from tivm_core.modules.ingestion.json_import_service import (
    ImportResult,
    _batch_event,
    _transition,
)
from tivm_core.modules.ingestion.models import ImportBatch, ParserRun, StagingRecord
from tivm_core.modules.ingestion.parser_runs import finish_parser_run, start_parser_run
from tivm_core.modules.ingestion.service import (
    _require_transaction,
    add_staging_issue,
    add_staging_record,
    create_import_batch,
    lock_command_correlation,
    register_artifact_metadata,
    register_command_receipt,
    replay_command_batch,
    set_record_disposition,
)
from tivm_core.modules.ingestion.states import (
    ArtifactStatus,
    BatchState,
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
    GREENBONE_GVM_XML_MAPPING_VERSION_ID,
)
from tivm_core.modules.source_management.service import (
    ensure_default_greenbone_source_instance,
)

COMMAND_TYPE = "UPLOAD_GREENBONE_GVM_XML_V1"


def _stage_parser_error(
    session: Session,
    access: TenantAccessContext,
    *,
    batch: ImportBatch,
    run: ParserRun,
    parsed: ParsedGreenboneRecord,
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
            "schema_version": 2,
            "parser_error": parsed.issues[-1].code,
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


def create_greenbone_import(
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
    """Importa XML seguro sin derivar tenant ni namespace desde el artifact."""
    _require_transaction(session)
    reject_unsafe_xml(staged.temporary_path)
    lock_command_correlation(session, access, correlation_id)
    request_fingerprint = fingerprint_payload(
        {"command": COMMAND_TYPE, "artifact_sha256": staged.sha256.hex()}
    )
    replay = replay_command_batch(
        session,
        access,
        correlation_id=correlation_id,
        command_type=COMMAND_TYPE,
        request_fingerprint=request_fingerprint,
    )
    if replay is not None:
        return ImportResult(replay, True, None)

    instance = ensure_default_greenbone_source_instance(session, access)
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
            command_type=COMMAND_TYPE,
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
            mapping_version_id=GREENBONE_GVM_XML_MAPPING_VERSION_ID,
        )
        sequence = _transition(session, access, batch, correlation_id, sequence, BatchState.PARSING)
        try:
            envelope = parse_greenbone_gvm_xml_v1(
                storage.path_for_reference(stored.storage_reference),
                source_namespace=instance.namespace,
                maximum_records=maximum_records,
            )
        except GreenboneXmlError as exc:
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
        for parsed in envelope.records:
            if parsed.normalized is None:
                _stage_parser_error(session, access, batch=batch, run=run, parsed=parsed)
                continue
            staged_record, _ = validate_and_stage_record(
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
                    severity=IssueSeverity.WARNING if issue.warning else IssueSeverity.ERROR,
                    field_path=issue.field_path,
                    safe_message=issue.safe_message,
                )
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
