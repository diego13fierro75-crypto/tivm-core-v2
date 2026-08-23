"""Ciclo mínimo de parser runs I1; no ejecuta parsers ni abre transacciones."""

from datetime import UTC, datetime
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.orm import Session

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.models import ImportBatch, IngestionArtifact, ParserRun
from tivm_core.modules.ingestion.service import (
    IngestionNotFound,
    InvalidBatchTransition,
    InvalidIngestionInput,
    _require_transaction,
)
from tivm_core.modules.ingestion.states import ExecutorKind, ParserRunState
from tivm_core.modules.source_management.models import (
    MappingVersion,
    SourceContract,
    TenantMappingVersion,
)


def start_parser_run(
    session: Session,
    access: TenantAccessContext,
    *,
    batch_id: UUID,
    run_sequence: int,
    mapping_version_id: UUID | None = None,
    tenant_mapping_version_id: UUID | None = None,
    executor_kind: ExecutorKind = ExecutorKind.HUMAN,
) -> ParserRun:
    _require_transaction(session)
    if run_sequence < 1:
        raise InvalidIngestionInput("run_sequence must be positive")
    row = session.execute(
        sa.select(ImportBatch, IngestionArtifact.sha256, SourceContract)
        .join(
            IngestionArtifact,
            sa.and_(
                IngestionArtifact.tenant_id == ImportBatch.tenant_id,
                IngestionArtifact.id == ImportBatch.artifact_id,
            ),
        )
        .join(SourceContract, SourceContract.id == ImportBatch.source_contract_id)
        .where(ImportBatch.tenant_id == access.tenant_id, ImportBatch.id == batch_id)
        .with_for_update(of=ImportBatch)
    ).one_or_none()
    if row is None:
        raise IngestionNotFound("batch not found")
    batch, artifact_sha256, contract = row
    if mapping_version_id is not None and tenant_mapping_version_id is not None:
        raise InvalidIngestionInput("parser run cannot use two mapping authorities")
    mapping: MappingVersion | None = None
    tenant_mapping: TenantMappingVersion | None = None
    if mapping_version_id is not None:
        mapping = session.scalar(
            sa.select(MappingVersion).where(
                MappingVersion.id == mapping_version_id,
                MappingVersion.source_contract_id == contract.id,
                MappingVersion.status == "ACTIVE",
            )
        )
        if mapping is None:
            raise IngestionNotFound("active mapping version not found")
        if mapping.normalized_schema_version != contract.normalized_schema_version:
            raise InvalidIngestionInput("mapping and contract schema versions differ")
    if tenant_mapping_version_id is not None:
        tenant_mapping = session.scalar(
            sa.select(TenantMappingVersion).where(
                TenantMappingVersion.tenant_id == access.tenant_id,
                TenantMappingVersion.id == tenant_mapping_version_id,
                TenantMappingVersion.source_contract_id == contract.id,
                TenantMappingVersion.status == "ACTIVE",
            )
        )
        if tenant_mapping is None:
            raise IngestionNotFound("active tenant mapping version not found")
        if batch.tenant_mapping_version_id != tenant_mapping.id:
            raise InvalidIngestionInput("batch and parser tenant mappings differ")
    run = ParserRun(
        tenant_id=access.tenant_id,
        batch_id=batch.id,
        run_sequence=run_sequence,
        source_contract_id=contract.id,
        mapping_version_id=mapping.id if mapping else None,
        tenant_mapping_version_id=tenant_mapping.id if tenant_mapping else None,
        parser_key=contract.parser_key,
        parser_version=contract.parser_version,
        normalized_schema_version=(
            tenant_mapping.normalized_schema_version
            if tenant_mapping
            else contract.normalized_schema_version
        ),
        artifact_sha256=artifact_sha256,
        executor_kind=executor_kind,
        executor_principal_id=(
            access.principal_id if executor_kind == ExecutorKind.HUMAN else None
        ),
    )
    session.add(run)
    session.flush()
    return run


def finish_parser_run(
    session: Session,
    access: TenantAccessContext,
    *,
    parser_run_id: UUID,
    state: ParserRunState,
    safe_error_code: str | None = None,
) -> ParserRun:
    _require_transaction(session)
    run = session.scalar(
        sa.select(ParserRun)
        .where(ParserRun.tenant_id == access.tenant_id, ParserRun.id == parser_run_id)
        .with_for_update()
    )
    if run is None:
        raise IngestionNotFound("parser run not found")
    if run.state != ParserRunState.STARTED or state == ParserRunState.STARTED:
        raise InvalidBatchTransition("parser run can transition once from STARTED")
    code = safe_error_code.strip() if safe_error_code else None
    if state == ParserRunState.FAILED and not code:
        raise InvalidIngestionInput("failed parser run requires safe_error_code")
    if state == ParserRunState.SUCCEEDED and code:
        raise InvalidIngestionInput("successful parser run cannot have safe_error_code")
    run.state = state
    run.safe_error_code = code
    run.finished_at = datetime.now(UTC)
    run.version_no += 1
    session.flush()
    return run
