"""Persistencia atómica OpenVAS CSV sobre el contrato físico 0033."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from types import MappingProxyType
from uuid import UUID, uuid4

import sqlalchemy as sa
from sqlalchemy.orm import Session

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.csv_dispatch import (
    CsvSourceContext,
    CsvValidationStatus,
    run_csv_dry_run,
)
from tivm_core.modules.ingestion.csv_recognition import CsvRecognitionStatus
from tivm_core.modules.ingestion.models import ParserRun, ProfileRun, StagingRecord
from tivm_core.modules.ingestion.multiscanner_csv import CanonicalCsvRow
from tivm_core.modules.ingestion.service import (
    add_staging_record,
    create_import_batch,
    register_artifact_metadata,
    transition_batch,
)
from tivm_core.modules.ingestion.states import BatchState
from tivm_core.modules.source_management.models import SourceInstance


class OpenvasPersistenceError(RuntimeError):
    """Fallo estable y sin datos privados en la frontera 4D."""


@dataclass(frozen=True, slots=True)
class OpenvasCustodyMetadata:
    """Metadatos de custodia que no participan en identidades funcionales."""

    original_filename: str
    storage_provider: str
    storage_reference: str
    retention_until: datetime | None = None


@dataclass(frozen=True, slots=True)
class AuthenticatedOpenvasContext:
    """Contexto IAM ya autenticado; el digest vuelve a verificarse en PostgreSQL."""

    access: TenantAccessContext
    session_digest: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.session_digest, bytes) or len(self.session_digest) != 32:
            raise ValueError("session_digest must contain exactly 32 bytes")


@dataclass(frozen=True, slots=True)
class OpenvasPersistenceSummary:
    tenant_id: UUID
    batch_id: UUID
    artifact_id: UUID
    snapshot_id: UUID
    snapshot_sha256: bytes
    artifact_sha256: bytes
    logical_records: int
    staging_records: int
    canonical_records: int
    processable_records: int
    not_processable_records: int
    issue_records: int
    classification_records: int
    canonical_members: int
    issue_members: int
    replay_counts: MappingProxyType[str, int]


FailureHook = Callable[[str], None]


def _checkpoint(hook: FailureHook | None, name: str) -> None:
    if hook is not None:
        hook(name)


def _verify_context(
    session: Session,
    auth: AuthenticatedOpenvasContext,
    source_instance_id: UUID,
    source_namespace: str,
) -> SourceInstance:
    principal = session.scalar(
        sa.text("SELECT principal_id FROM iam.resolve_auth_session(:digest)"),
        {"digest": auth.session_digest},
    )
    if principal != auth.access.principal_id:
        raise OpenvasPersistenceError("authenticated principal mismatch")
    instance = session.scalar(
        sa.select(SourceInstance).where(
            SourceInstance.tenant_id == auth.access.tenant_id,
            SourceInstance.id == source_instance_id,
            SourceInstance.status == "ACTIVE",
        )
    )
    if instance is None or instance.namespace != source_namespace:
        raise OpenvasPersistenceError("OpenVAS source context unavailable")
    return instance


def persist_openvas_csv(
    session: Session,
    *,
    artifact_bytes: bytes,
    auth: AuthenticatedOpenvasContext,
    source_instance_id: UUID,
    source_namespace: str,
    custody: OpenvasCustodyMetadata,
    baseline_batch_id: UUID | None = None,
    finalization_correlation_id: UUID | None = None,
    failure_hook: FailureHook | None = None,
) -> OpenvasPersistenceSummary:
    """Canonicaliza una sola vez y persiste/finaliza sin ejecutar commit."""

    if not session.in_transaction():
        raise RuntimeError("OpenVAS persistence requires an active transaction")
    if not isinstance(artifact_bytes, bytes) or not artifact_bytes:
        raise OpenvasPersistenceError("artifact bytes are required")
    instance = _verify_context(session, auth, source_instance_id, source_namespace)
    dispatch = run_csv_dry_run(
        artifact_bytes,
        source_context=CsvSourceContext(source_instance_id, source_namespace),
    )
    if (
        dispatch.recognition.status is not CsvRecognitionStatus.MATCHED
        or dispatch.recognition.contract_key != "OPENVAS_CSV_V1"
        or dispatch.validation_status is not CsvValidationStatus.ACCEPTED
        or dispatch.canonical_records is None
        or dispatch.summary is None
    ):
        raise OpenvasPersistenceError("artifact is not accepted OPENVAS_CSV_V1")

    artifact_sha256 = hashlib.sha256(artifact_bytes).digest()
    now = datetime.now(UTC)
    artifact = register_artifact_metadata(
        session,
        auth.access,
        source_instance_id=source_instance_id,
        original_filename=custody.original_filename,
        byte_size=len(artifact_bytes),
        sha256=artifact_sha256,
        storage_provider=custody.storage_provider,
        storage_reference=custody.storage_reference,
        declared_media_type="text/csv",
        detected_media_type="text/csv",
        detected_format_kind="CSV",
        detector_key="multiscanner-csv-recognition",
        detector_version="1",
        detected_profile_key="OPENVAS_CSV_V1",
        detected_profile_version="1",
        retention_until=custody.retention_until,
    )
    batch = create_import_batch(
        session,
        auth.access,
        artifact_id=artifact.id,
        source_instance_id=source_instance_id,
        source_contract_id=instance.source_contract_id,
        source_selection_method="HUMAN",
    )
    _checkpoint(failure_hook, "after_batch")
    transition_batch(session, auth.access, batch_id=batch.id, new_state=BatchState.STORED, now=now)
    transition_batch(
        session, auth.access, batch_id=batch.id, new_state=BatchState.PROFILING, now=now
    )
    profile = ProfileRun(
        tenant_id=auth.access.tenant_id,
        batch_id=batch.id,
        run_sequence=1,
        artifact_sha256=artifact_sha256,
        profiler_key="multiscanner-csv-profile",
        profiler_version="1",
        format_kind="CSV",
        structure_kind="TABULAR",
        state="SUCCEEDED",
        structural_signature_version=1,
        structural_signature_sha256=hashlib.sha256(b"OPENVAS_CSV_V1").digest(),
        record_count=len(dispatch.canonical_records),
        field_count=0,
        value_count=0,
        warning_count=0,
        error_count=0,
        summary={},
        requested_by_principal_id=auth.access.principal_id,
        finished_at=now,
        version_no=2,
    )
    session.add(profile)
    session.flush()
    transition_batch(
        session, auth.access, batch_id=batch.id, new_state=BatchState.PROFILED, now=now
    )
    transition_batch(session, auth.access, batch_id=batch.id, new_state=BatchState.PARSING, now=now)

    staged: list[tuple[StagingRecord, CanonicalCsvRow]] = []
    for row in dispatch.canonical_records:
        canonical_bytes = row.canonical_bytes()
        record = add_staging_record(
            session,
            auth.access,
            batch_id=batch.id,
            record_sequence=row.record_sequence,
            raw_locator=row.raw_locator,
            raw_record_sha256=row.raw_record_sha256,
            normalized_contract_version=1,
            normalized_payload={
                "schema": "TIVM_MULTISCANNER_CSV_CANONICAL_ROW",
                "canonical_sha256": hashlib.sha256(canonical_bytes).hexdigest(),
            },
            source_occurrence_id=(
                str(row.source_occurrence_id.normalized)
                if row.source_occurrence_id.normalized is not None
                else None
            ),
        )
        staged.append((record, row))
        _checkpoint(failure_hook, "during_staging")

    parser = ParserRun(
        tenant_id=auth.access.tenant_id,
        batch_id=batch.id,
        run_sequence=1,
        source_contract_id=instance.source_contract_id,
        parser_key="openvas-csv",
        parser_version="1.0.0",
        normalized_schema_version=1,
        artifact_sha256=artifact_sha256,
        state="SUCCEEDED",
        total_records=len(staged),
        valid_records=dispatch.summary.processable_count,
        invalid_records=dispatch.summary.not_processable_count,
        finished_at=now,
        executor_kind="HUMAN",
        executor_principal_id=auth.access.principal_id,
        version_no=2,
    )
    session.add(parser)
    session.flush()
    transition_batch(session, auth.access, batch_id=batch.id, new_state=BatchState.PARSED, now=now)
    transition_batch(
        session, auth.access, batch_id=batch.id, new_state=BatchState.VALIDATING, now=now
    )
    initialized = session.scalar(
        sa.text("SELECT ingestion.initialize_import_batch_universal_v2(:tenant,:batch,:count)"),
        {"tenant": auth.access.tenant_id, "batch": batch.id, "count": len(staged)},
    )
    if initialized != "INITIALIZED":
        raise OpenvasPersistenceError("OpenVAS universal batch initialization failed")

    for record, row in staged:
        canonical_bytes = row.canonical_bytes()
        evidence_raw = row.evidence.raw_bytes or b""
        session.scalar(
            sa.text(
                "SELECT ingestion.insert_multiscanner_csv_row_v1"
                "(:tenant,:batch,:staging,:canonical,:evidence)"
            ),
            {
                "tenant": auth.access.tenant_id,
                "batch": batch.id,
                "staging": record.id,
                "canonical": canonical_bytes,
                "evidence": evidence_raw,
            },
        )
        record.validation_state = (
            "VALID" if row.processability.state == "PROCESSABLE" else "INVALID"
        )
        record.validation_fingerprint = hashlib.sha256(canonical_bytes).digest()
        record.updated_at = now
        record.version_no += 1
        _checkpoint(failure_hook, "during_canonicalization")
        if row.issues:
            _checkpoint(failure_hook, "during_issues")
    session.flush()
    batch.parsed_records = len(staged)
    batch.valid_records = dispatch.summary.processable_count
    batch.invalid_records = dispatch.summary.not_processable_count
    transition_batch(
        session, auth.access, batch_id=batch.id, new_state=BatchState.VALIDATED, now=now
    )
    _checkpoint(failure_hook, "before_seal")

    correlation_id = finalization_correlation_id or uuid4()
    finalized = session.execute(
        sa.text(
            "SELECT snapshot_id,snapshot_sha256,replayed FROM "
            "ingestion.finalize_technical_snapshot_v2(:tenant,:batch,:digest,:correlation)"
        ),
        {
            "tenant": auth.access.tenant_id,
            "batch": batch.id,
            "digest": auth.session_digest,
            "correlation": correlation_id,
        },
    ).one()
    _checkpoint(failure_hook, "during_finalization")

    counts = session.execute(
        sa.text("""
            SELECT
             (SELECT count(*) FROM ingestion.staging_records
               WHERE tenant_id=:tenant AND batch_id=:batch),
             (SELECT count(*) FROM ingestion.staging_canonical_observations
               WHERE tenant_id=:tenant AND batch_id=:batch),
             (SELECT count(*) FROM ingestion.staging_canonical_observations
               WHERE tenant_id=:tenant AND batch_id=:batch
                 AND processability_state='PROCESSABLE'),
             (SELECT count(*) FROM ingestion.staging_canonical_observations
               WHERE tenant_id=:tenant AND batch_id=:batch
                 AND processability_state='NOT_PROCESSABLE'),
             (SELECT count(*) FROM ingestion.staging_issues
               WHERE tenant_id=:tenant AND batch_id=:batch),
             (SELECT count(*) FROM ingestion.staging_classification_materializations
               WHERE tenant_id=:tenant AND batch_id=:batch),
             (SELECT count(*) FROM ingestion.technical_snapshot_v2_record_members
               WHERE tenant_id=:tenant AND snapshot_id=:snapshot),
             (SELECT count(*) FROM ingestion.technical_snapshot_v2_issue_members
               WHERE tenant_id=:tenant AND snapshot_id=:snapshot)
        """),
        {"tenant": auth.access.tenant_id, "batch": batch.id, "snapshot": finalized.snapshot_id},
    ).one()
    replay_counts: dict[str, int] = {}
    if baseline_batch_id is not None:
        for state, count in session.execute(
            sa.text(
                "SELECT replay_state,count(*) FROM "
                "ingestion.compare_multiscanner_csv_replay_v1(:tenant,:baseline,:candidate) "
                "GROUP BY replay_state ORDER BY replay_state"
            ),
            {
                "tenant": auth.access.tenant_id,
                "baseline": baseline_batch_id,
                "candidate": batch.id,
            },
        ):
            replay_counts[state] = count
    return OpenvasPersistenceSummary(
        tenant_id=auth.access.tenant_id,
        batch_id=batch.id,
        artifact_id=artifact.id,
        snapshot_id=finalized.snapshot_id,
        snapshot_sha256=finalized.snapshot_sha256,
        artifact_sha256=artifact_sha256,
        logical_records=len(staged),
        staging_records=counts[0],
        canonical_records=counts[1],
        processable_records=counts[2],
        not_processable_records=counts[3],
        issue_records=counts[4],
        classification_records=counts[5],
        canonical_members=counts[6],
        issue_members=counts[7],
        replay_counts=MappingProxyType(replay_counts),
    )
