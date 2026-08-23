"""Integra validación I1 con staging I0 sin resolver ni publicar."""

from datetime import UTC, datetime
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.orm import Session

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.contracts import (
    NormalizedRecordV1,
    NormalizedRecordV2,
    PresenceState,
)
from tivm_core.modules.ingestion.models import ImportBatch, ParserRun, StagingRecord
from tivm_core.modules.ingestion.service import (
    IngestionNotFound,
    InvalidIngestionInput,
    _require_transaction,
    add_staging_issue,
    add_staging_record,
)
from tivm_core.modules.ingestion.states import (
    FinalDisposition,
    IssuePhase,
    IssueSeverity,
    ParserRunState,
    PublicationState,
    ValidationState,
)
from tivm_core.modules.ingestion.validation import (
    ValidationIssueSeverity,
    ValidationResult,
    validate_normalized_record,
)
from tivm_core.modules.ingestion.validation_v2 import validate_normalized_record_v2
from tivm_core.modules.source_management.models import (
    MappingVersion,
    SourceInstance,
    SourceSystem,
    TenantMappingVersion,
)


def _present_text(record_field: object) -> str | None:
    state = getattr(record_field, "state", None)
    value = getattr(record_field, "value", None)
    return value if state == PresenceState.PRESENT and isinstance(value, str) else None


def validate_record_contract(record: NormalizedRecordV1 | NormalizedRecordV2) -> ValidationResult:
    """Despacha por tipo/versión sin alterar la validación ni fingerprint V1."""
    if isinstance(record, NormalizedRecordV2):
        if record.schema_version != 2 or record.normalized_contract_version != 2:
            raise InvalidIngestionInput("normalized V2 version is invalid")
        return validate_normalized_record_v2(record)
    if record.normalized_contract_version != 1:
        raise InvalidIngestionInput("unsupported normalized contract version")
    return validate_normalized_record(record)


def validate_and_stage_record(
    session: Session,
    access: TenantAccessContext,
    *,
    parser_run_id: UUID,
    record_sequence: int,
    raw_record_sha256: bytes,
    record: NormalizedRecordV1 | NormalizedRecordV2,
    increment_total: bool = True,
) -> tuple[StagingRecord, ValidationResult]:
    _require_transaction(session)
    row = session.execute(
        sa.select(ParserRun, ImportBatch, SourceInstance, SourceSystem.code)
        .join(
            ImportBatch,
            sa.and_(
                ImportBatch.tenant_id == ParserRun.tenant_id,
                ImportBatch.id == ParserRun.batch_id,
            ),
        )
        .join(
            SourceInstance,
            sa.and_(
                SourceInstance.tenant_id == ImportBatch.tenant_id,
                SourceInstance.id == ImportBatch.source_instance_id,
            ),
        )
        .join(SourceSystem, SourceSystem.id == SourceInstance.source_system_id)
        .where(ParserRun.tenant_id == access.tenant_id, ParserRun.id == parser_run_id)
        .with_for_update(of=ParserRun)
    ).one_or_none()
    if row is None:
        raise IngestionNotFound("parser run not found")
    run, batch, instance, source_system = row
    if run.state != ParserRunState.STARTED:
        raise InvalidIngestionInput("parser run is not active")
    mapping_version: int | None = None
    if run.mapping_version_id is not None:
        mapping_version = session.scalar(
            sa.select(MappingVersion.version).where(MappingVersion.id == run.mapping_version_id)
        )
    elif run.tenant_mapping_version_id is not None:
        mapping_version = session.scalar(
            sa.select(TenantMappingVersion.version).where(
                TenantMappingVersion.tenant_id == access.tenant_id,
                TenantMappingVersion.id == run.tenant_mapping_version_id,
            )
        )
    if record.source_system != source_system or record.source_namespace != instance.namespace:
        raise InvalidIngestionInput("normalized source authority differs from the batch")
    if (
        record.parser_key != run.parser_key
        or record.parser_version != run.parser_version
        or record.normalized_contract_version != run.normalized_schema_version
        or mapping_version != record.mapping_version
    ):
        raise InvalidIngestionInput("normalized versions differ from the parser run")

    result = validate_record_contract(record)
    staged = add_staging_record(
        session,
        access,
        batch_id=batch.id,
        record_sequence=record_sequence,
        raw_locator=record.raw_locator,
        raw_record_sha256=raw_record_sha256,
        normalized_contract_version=record.normalized_contract_version,
        normalized_payload=result.normalized_payload,
        source_record_id=_present_text(record.source_record_id),
        source_occurrence_id=_present_text(record.source_occurrence_id),
        source_record_fingerprint=result.fingerprint,
        increment_total=increment_total,
    )
    staged.validation_state = ValidationState.VALID if result.valid else ValidationState.INVALID
    staged.validation_fingerprint = result.fingerprint
    batch.parsed_records += 1
    run.total_records += 1
    if result.valid:
        batch.valid_records += 1
        run.valid_records += 1
    else:
        batch.invalid_records += 1
        run.invalid_records += 1
        staged.publication_state = PublicationState.NOT_PUBLISHABLE
        staged.final_disposition = FinalDisposition.REJECTED
        staged.disposed_at = datetime.now(UTC)
    for issue in result.issues:
        add_staging_issue(
            session,
            access,
            batch_id=batch.id,
            staging_record_id=staged.id,
            phase=IssuePhase.VALIDATE,
            issue_code=issue.code,
            severity=(
                IssueSeverity.ERROR
                if issue.severity == ValidationIssueSeverity.ERROR
                else IssueSeverity.WARNING
            ),
            field_path=issue.field_path,
            safe_message=issue.safe_message,
            disposition_effect=(FinalDisposition.REJECTED if not result.valid else None),
            details={"parser_run_id": str(run.id)},
        )
    session.flush()
    return staged, result
