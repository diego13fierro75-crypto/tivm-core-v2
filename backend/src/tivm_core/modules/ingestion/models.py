"""Modelos persistentes I0 para artifacts, batches, staging y auditoría."""

from datetime import datetime
from enum import StrEnum
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PostgreSQLUUID
from sqlalchemy.orm import Mapped, mapped_column, validates

from tivm_core.db.base import Base
from tivm_core.modules.ingestion.states import (
    ActorKind,
    ArtifactStatus,
    BatchState,
    EventType,
    ExecutorKind,
    FinalDisposition,
    IssuePhase,
    IssueSeverity,
    ParserRunState,
    ProfileRunState,
    PublicationState,
    ResolutionState,
    TechnicalSnapshotState,
    UniversalIssueCode,
    ValidationState,
)


def _quoted(values: type[StrEnum]) -> str:
    return ",".join(f"'{item.value}'" for item in values)


class IngestionArtifact(Base):
    __tablename__ = "ingestion_artifacts"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_ingestion_artifacts"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_ingestion_artifacts_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "source_instance_id"],
            ["source.source_instances.tenant_id", "source.source_instances.id"],
            name="fk_ingestion_artifacts_tenant_source_instance",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["received_by_principal_id"],
            ["iam.principals.id"],
            name="fk_ingestion_artifacts_received_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_ingestion_artifacts_tenant_id_id"),
        sa.UniqueConstraint(
            "tenant_id",
            "id",
            "source_instance_id",
            name="uq_ingestion_artifacts_tenant_id_source_instance",
        ),
        sa.CheckConstraint(
            "char_length(original_filename) BETWEEN 1 AND 255",
            name="original_filename",
        ),
        sa.CheckConstraint("byte_size >= 0", name="byte_size_nonnegative"),
        sa.CheckConstraint("octet_length(sha256)=32", name="sha256"),
        sa.CheckConstraint(
            "char_length(storage_provider) BETWEEN 1 AND 64",
            name="storage_provider",
        ),
        sa.CheckConstraint(
            "char_length(storage_reference) BETWEEN 1 AND 512",
            name="storage_reference",
        ),
        sa.CheckConstraint(
            "detected_format_kind IN ('JSON','XML','CSV','XLSX')",
            name="detected_format_kind",
        ),
        sa.CheckConstraint(
            "detection_outcome IN ('KNOWN_CONTRACT','PROFILING_ONLY','QUARANTINED')",
            name="detection_outcome",
        ),
        sa.CheckConstraint(
            "char_length(btrim(detector_key)) BETWEEN 1 AND 128",
            name="detector_key",
        ),
        sa.CheckConstraint(
            "char_length(btrim(detector_version)) BETWEEN 1 AND 64",
            name="detector_version",
        ),
        sa.CheckConstraint(
            "((detected_profile_key IS NULL AND detected_profile_version IS NULL) OR "
            "(char_length(btrim(detected_profile_key)) BETWEEN 1 AND 128 AND "
            "char_length(btrim(detected_profile_version)) BETWEEN 1 AND 64))",
            name="detected_profile_pair",
        ),
        sa.CheckConstraint(f"status IN ({_quoted(ArtifactStatus)})", name="status"),
        sa.CheckConstraint(
            "((status='QUARANTINED') = (quarantine_reason IS NOT NULL))",
            name="quarantine_reason",
        ),
        sa.CheckConstraint(
            "quarantine_reason IS NULL OR char_length(btrim(quarantine_reason)) BETWEEN 1 AND 500",
            name="quarantine_reason_length",
        ),
        sa.CheckConstraint(
            "stored_at IS NULL OR stored_at >= received_at", name="stored_not_before_received"
        ),
        sa.CheckConstraint(
            "retention_until IS NULL OR retention_until >= received_at",
            name="retention_not_before_received",
        ),
        sa.CheckConstraint("version_no >= 1", name="version_no_gte_1"),
        sa.Index(
            "ix_ingestion_artifacts_tenant_status_received",
            "tenant_id",
            "status",
            sa.desc("received_at"),
            "id",
        ),
        sa.Index("ix_ingestion_artifacts_tenant_sha256", "tenant_id", "sha256"),
        {"schema": "ingestion"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    source_instance_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    original_filename: Mapped[str] = mapped_column(sa.String(255), nullable=False)
    byte_size: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)
    declared_media_type: Mapped[str | None] = mapped_column(sa.String(255))
    detected_media_type: Mapped[str | None] = mapped_column(sa.String(255))
    sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    storage_provider: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    storage_reference: Mapped[str] = mapped_column(sa.String(512), nullable=False)
    detected_format_kind: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    detection_outcome: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    detector_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    detector_version: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    detected_profile_key: Mapped[str | None] = mapped_column(sa.String(128))
    detected_profile_version: Mapped[str | None] = mapped_column(sa.String(64))
    status: Mapped[str] = mapped_column(
        sa.String(24), server_default=sa.text("'RECEIVED'"), nullable=False
    )
    quarantine_reason: Mapped[str | None] = mapped_column(sa.String(500))
    received_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    stored_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    received_by_principal_id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), nullable=False
    )
    retention_until: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )

    @validates("id", "tenant_id", "source_instance_id", "sha256", "storage_reference")
    def validate_identity(
        self, key: str, value: UUID | bytes | str | None
    ) -> UUID | bytes | str | None:
        current = getattr(self, key, None)
        if current is not None and current != value:
            raise ValueError("artifact identity and evidence reference are immutable")
        return value


class ImportBatch(Base):
    __tablename__ = "import_batches"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_import_batches"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_import_batches_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "artifact_id"],
            ["ingestion.ingestion_artifacts.tenant_id", "ingestion.ingestion_artifacts.id"],
            name="fk_import_batches_tenant_artifact",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["source_contract_id"],
            ["source.source_contracts.id"],
            name="fk_import_batches_source_contract",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "source_instance_id", "source_contract_id"],
            [
                "source.source_instances.tenant_id",
                "source.source_instances.id",
                "source.source_instances.source_contract_id",
            ],
            name="fk_import_batches_tenant_source_instance_contract",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "tenant_mapping_version_id", "source_contract_id"],
            [
                "source.tenant_mapping_versions.tenant_id",
                "source.tenant_mapping_versions.id",
                "source.tenant_mapping_versions.source_contract_id",
            ],
            name="fk_import_batches_tenant_mapping_contract",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["requested_by_principal_id"],
            ["iam.principals.id"],
            name="fk_import_batches_requested_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["source_selected_by_principal_id"],
            ["iam.principals.id"],
            name="fk_import_batches_source_selected_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_import_batches_tenant_id_id"),
        sa.UniqueConstraint(
            "tenant_id",
            "id",
            "source_contract_id",
            name="uq_import_batches_tenant_id_contract",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "artifact_id",
            "processing_generation",
            name="uq_import_batches_execution_identity",
        ),
        sa.CheckConstraint(
            "source_instance_id IS NULL OR source_contract_id IS NOT NULL",
            name="source_instance_requires_contract",
        ),
        sa.CheckConstraint(
            "(source_selection_method IS NULL AND source_selected_at IS NULL "
            "AND source_selected_by_principal_id IS NULL AND source_instance_id IS NULL) OR "
            "(source_selection_method IN ('AUTO_UNIQUE','HUMAN','LEGACY_UPLOAD') "
            "AND source_selected_at IS NOT NULL AND source_instance_id IS NOT NULL "
            "AND ((source_selection_method='AUTO_UNIQUE') = "
            "(source_selected_by_principal_id IS NULL)))",
            name="source_selection_audit",
        ),
        sa.CheckConstraint("processing_generation >= 1", name="processing_generation_gte_1"),
        sa.CheckConstraint(f"state IN ({_quoted(BatchState)})", name="state"),
        sa.CheckConstraint(
            "total_records >= 0 AND parsed_records >= 0 AND valid_records >= 0 "
            "AND invalid_records >= 0 AND unresolved_records >= 0 "
            "AND ambiguous_records >= 0 AND conflict_records >= 0 "
            "AND quarantined_records >= 0 AND ready_records >= 0 "
            "AND published_records >= 0 AND duplicate_records >= 0 "
            "AND cancelled_records >= 0",
            name="counters_nonnegative",
        ),
        sa.CheckConstraint(
            "parsed_records <= total_records AND valid_records <= total_records "
            "AND invalid_records <= total_records AND unresolved_records <= total_records "
            "AND ambiguous_records <= total_records AND conflict_records <= total_records "
            "AND quarantined_records <= total_records AND ready_records <= total_records "
            "AND published_records <= total_records AND duplicate_records <= total_records "
            "AND cancelled_records <= total_records",
            name="counters_not_above_total",
        ),
        sa.CheckConstraint(
            "state NOT IN ('COMPLETED','COMPLETED_WITH_QUARANTINE',"
            "'FAILED_BEFORE_PUBLISH','CANCELLED_BEFORE_PUBLISH') OR "
            "total_records = invalid_records + unresolved_records + ambiguous_records + "
            "conflict_records + quarantined_records + published_records + duplicate_records + "
            "cancelled_records",
            name="terminal_dispositions_complete",
        ),
        sa.CheckConstraint(
            "state <> 'COMPLETED' OR "
            "(published_records+duplicate_records=total_records AND total_records>0)",
            name="completed_all_published",
        ),
        sa.CheckConstraint("updated_at >= created_at", name="updated_not_before_created"),
        sa.CheckConstraint(
            "completed_at IS NULL OR completed_at >= created_at",
            name="completed_not_before_created",
        ),
        sa.CheckConstraint("version_no >= 1", name="version_no_gte_1"),
        sa.Index(
            "ix_import_batches_tenant_state_created",
            "tenant_id",
            "state",
            sa.desc("created_at"),
            "id",
        ),
        sa.Index("ix_import_batches_tenant_artifact", "tenant_id", "artifact_id", "id"),
        {"schema": "ingestion"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    artifact_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    source_instance_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    source_contract_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    tenant_mapping_version_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    processing_generation: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    state: Mapped[str] = mapped_column(
        sa.String(40), server_default=sa.text("'RECEIVED'"), nullable=False
    )
    requested_by_principal_id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), nullable=False
    )
    source_selection_method: Mapped[str | None] = mapped_column(sa.String(24))
    source_selected_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    source_selected_by_principal_id: Mapped[UUID | None] = mapped_column(
        PostgreSQLUUID(as_uuid=True)
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    parsed_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    validated_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    publication_started_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    total_records: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    parsed_records: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    valid_records: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    invalid_records: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    unresolved_records: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    ambiguous_records: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    conflict_records: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    quarantined_records: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    ready_records: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    published_records: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    duplicate_records: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    cancelled_records: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    last_error_code: Mapped[str | None] = mapped_column(sa.String(100))
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )

    @validates("id", "tenant_id", "artifact_id")
    def validate_identity(self, key: str, value: UUID) -> UUID:
        current = getattr(self, key, None)
        if current is not None and current != value:
            raise ValueError("batch identity is immutable")
        return value


class ProfileRun(Base):
    """Ejecución tenant-aware de profiling sin conservar contenido fuente."""

    __tablename__ = "profile_runs"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_profile_runs"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_profile_runs_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "batch_id"],
            ["ingestion.import_batches.tenant_id", "ingestion.import_batches.id"],
            name="fk_profile_runs_tenant_batch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["requested_by_principal_id"],
            ["iam.principals.id"],
            name="fk_profile_runs_requested_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_profile_runs_tenant_id_id"),
        sa.UniqueConstraint("tenant_id", "id", "batch_id", name="uq_profile_runs_tenant_id_batch"),
        sa.UniqueConstraint(
            "tenant_id", "batch_id", "run_sequence", name="uq_profile_runs_batch_sequence"
        ),
        sa.CheckConstraint("run_sequence >= 1", name="run_sequence"),
        sa.CheckConstraint("octet_length(artifact_sha256)=32", name="artifact_sha256"),
        sa.CheckConstraint(
            "char_length(btrim(profiler_key)) BETWEEN 1 AND 128", name="profiler_key"
        ),
        sa.CheckConstraint(
            "char_length(btrim(profiler_version)) BETWEEN 1 AND 64", name="profiler_version"
        ),
        sa.CheckConstraint("format_kind IN ('CSV','JSON','XML','XLSX')", name="format_kind"),
        sa.CheckConstraint(
            "structure_kind IN ('TABULAR','STRUCTURAL','CONTAINER')", name="structure_kind"
        ),
        sa.CheckConstraint(f"state IN ({_quoted(ProfileRunState)})", name="state"),
        sa.CheckConstraint("structural_signature_version >= 1", name="signature_version"),
        sa.CheckConstraint(
            "structural_signature_sha256 IS NULL OR octet_length(structural_signature_sha256)=32",
            name="signature_sha256",
        ),
        sa.CheckConstraint(
            "record_count>=0 AND field_count>=0 AND value_count>=0 "
            "AND warning_count>=0 AND error_count>=0",
            name="counters",
        ),
        sa.CheckConstraint("jsonb_typeof(summary)='object'", name="summary"),
        sa.CheckConstraint(
            "(state='STARTED' AND finished_at IS NULL AND safe_error_code IS NULL "
            "AND structural_signature_sha256 IS NULL) OR "
            "(state='SUCCEEDED' AND finished_at IS NOT NULL AND safe_error_code IS NULL "
            "AND structural_signature_sha256 IS NOT NULL) OR "
            "(state='FAILED' AND finished_at IS NOT NULL AND safe_error_code IS NOT NULL) OR "
            "(state='SUPERSEDED' AND finished_at IS NOT NULL)",
            name="lifecycle",
        ),
        sa.CheckConstraint(
            "finished_at IS NULL OR finished_at>=started_at", name="finished_not_before_started"
        ),
        sa.CheckConstraint("version_no >= 1", name="version_no"),
        sa.Index(
            "ix_profile_runs_tenant_batch_state",
            "tenant_id",
            "batch_id",
            "state",
            "run_sequence",
        ),
        {"schema": "ingestion"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    batch_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    run_sequence: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    artifact_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    profiler_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    profiler_version: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    format_kind: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    structure_kind: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    state: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'STARTED'"), nullable=False
    )
    structural_signature_version: Mapped[int] = mapped_column(
        sa.SmallInteger, server_default=sa.text("1"), nullable=False
    )
    structural_signature_sha256: Mapped[bytes | None] = mapped_column(sa.LargeBinary)
    record_count: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    field_count: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    value_count: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("0"), nullable=False
    )
    warning_count: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    error_count: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    summary: Mapped[dict[str, object]] = mapped_column(
        JSONB, server_default=sa.text("'{}'::jsonb"), nullable=False
    )
    safe_error_code: Mapped[str | None] = mapped_column(sa.String(100))
    requested_by_principal_id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), nullable=False
    )
    started_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    finished_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )

    @validates(
        "id",
        "tenant_id",
        "batch_id",
        "run_sequence",
        "artifact_sha256",
        "profiler_key",
        "profiler_version",
        "format_kind",
        "structure_kind",
        "requested_by_principal_id",
    )
    def validate_identity(self, key: str, value: object) -> object:
        current = getattr(self, key, None)
        if current is not None and current != value:
            raise ValueError("profile run identity is immutable")
        return value


class ProfileField(Base):
    """Métrica estructural inmutable de una columna o path perfilado."""

    __tablename__ = "profile_fields"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_profile_fields"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_profile_fields_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "profile_run_id", "batch_id"],
            [
                "ingestion.profile_runs.tenant_id",
                "ingestion.profile_runs.id",
                "ingestion.profile_runs.batch_id",
            ],
            name="fk_profile_fields_tenant_run_batch",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_profile_fields_tenant_id_id"),
        sa.UniqueConstraint(
            "tenant_id",
            "profile_run_id",
            "field_sequence",
            name="uq_profile_fields_run_sequence",
        ),
        sa.CheckConstraint("field_sequence >= 1", name="field_sequence"),
        sa.CheckConstraint("char_length(btrim(scope)) BETWEEN 1 AND 200", name="scope"),
        sa.CheckConstraint("char_length(btrim(field_path)) BETWEEN 1 AND 2000", name="field_path"),
        sa.CheckConstraint(
            "source_name IS NULL OR char_length(source_name)<=32768", name="source_name"
        ),
        sa.CheckConstraint("ordinal IS NULL OR ordinal>=1", name="ordinal"),
        sa.CheckConstraint("field_kind IN ('COLUMN','PATH','ATTRIBUTE','TEXT')", name="field_kind"),
        sa.CheckConstraint(
            "inferred_type IN ('UNKNOWN','NULL','BOOLEAN','INTEGER','DECIMAL','DATETIME',"
            "'IP_ADDRESS','CVE','STRING','OBJECT','ARRAY','MIXED')",
            name="inferred_type",
        ),
        sa.CheckConstraint(
            "requiredness IN ('REQUIRED','OPTIONAL','UNKNOWN')", name="requiredness"
        ),
        sa.CheckConstraint(
            "total_count>=0 AND present_count>=0 AND null_count>=0 AND empty_count>=0 "
            "AND whitespace_count>=0 AND not_applicable_count>=0 AND na_count>=0 "
            "AND none_count>=0 AND textual_null_count>=0 AND missing_count>=0 "
            "AND unknown_count>=0 AND invalid_count>=0 AND distinct_count>=0",
            name="counters_nonnegative",
        ),
        sa.CheckConstraint(
            "present_count<=total_count AND "
            "null_count+empty_count+whitespace_count+not_applicable_count+na_count+"
            "none_count+textual_null_count+missing_count+unknown_count<=total_count "
            "AND invalid_count<=present_count",
            name="counters_bounded",
        ),
        sa.CheckConstraint(
            "(min_cardinality IS NULL AND max_cardinality IS NULL) OR "
            "(min_cardinality>=0 AND max_cardinality>=min_cardinality)",
            name="cardinality",
        ),
        sa.CheckConstraint("jsonb_typeof(type_counts)='object'", name="type_counts"),
        sa.CheckConstraint("jsonb_typeof(safe_examples)='array'", name="safe_examples"),
        sa.Index(
            "ix_profile_fields_tenant_run_sequence",
            "tenant_id",
            "profile_run_id",
            "field_sequence",
        ),
        {"schema": "ingestion"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    batch_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    profile_run_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    field_sequence: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    scope: Mapped[str] = mapped_column(sa.String(200), nullable=False)
    field_path: Mapped[str] = mapped_column(sa.String(2000), nullable=False)
    source_name: Mapped[str | None] = mapped_column(sa.String(32768))
    ordinal: Mapped[int | None] = mapped_column(sa.Integer)
    field_kind: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    inferred_type: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    requiredness: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'UNKNOWN'"), nullable=False
    )
    total_count: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    present_count: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    null_count: Mapped[int] = mapped_column(sa.Integer, server_default=sa.text("0"), nullable=False)
    empty_count: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    whitespace_count: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    not_applicable_count: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    na_count: Mapped[int] = mapped_column(sa.Integer, server_default=sa.text("0"), nullable=False)
    none_count: Mapped[int] = mapped_column(sa.Integer, server_default=sa.text("0"), nullable=False)
    textual_null_count: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    missing_count: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    unknown_count: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    invalid_count: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    distinct_count: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    distinct_count_is_exact: Mapped[bool] = mapped_column(
        sa.Boolean, server_default=sa.true(), nullable=False
    )
    min_cardinality: Mapped[int | None] = mapped_column(sa.Integer)
    max_cardinality: Mapped[int | None] = mapped_column(sa.Integer)
    type_counts: Mapped[dict[str, object]] = mapped_column(
        JSONB, server_default=sa.text("'{}'::jsonb"), nullable=False
    )
    safe_examples: Mapped[list[object]] = mapped_column(
        JSONB, server_default=sa.text("'[]'::jsonb"), nullable=False
    )


class StagingRecord(Base):
    __tablename__ = "staging_records"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_staging_records"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_staging_records_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "batch_id"],
            ["ingestion.import_batches.tenant_id", "ingestion.import_batches.id"],
            name="fk_staging_records_tenant_batch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "resolved_asset_id"],
            ["asset.assets.tenant_id", "asset.assets.id"],
            name="fk_staging_records_tenant_resolved_asset",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_staging_records_tenant_id_id"),
        sa.UniqueConstraint(
            "tenant_id", "batch_id", "record_sequence", name="uq_staging_records_batch_sequence"
        ),
        sa.UniqueConstraint(
            "tenant_id", "id", "batch_id", name="uq_staging_records_tenant_id_batch"
        ),
        sa.CheckConstraint("record_sequence >= 1", name="record_sequence_gte_1"),
        sa.CheckConstraint("jsonb_typeof(raw_locator)='object'", name="raw_locator_object"),
        sa.CheckConstraint("octet_length(raw_record_sha256)=32", name="raw_record_sha256"),
        sa.CheckConstraint(
            "source_record_fingerprint IS NULL OR octet_length(source_record_fingerprint)=32",
            name="source_record_fingerprint",
        ),
        sa.CheckConstraint(
            "normalized_contract_version >= 1", name="normalized_contract_version_gte_1"
        ),
        sa.CheckConstraint(
            "jsonb_typeof(normalized_payload)='object'", name="normalized_payload_object"
        ),
        sa.CheckConstraint(
            f"validation_state IN ({_quoted(ValidationState)})", name="validation_state"
        ),
        sa.CheckConstraint(
            f"resolution_state IN ({_quoted(ResolutionState)})", name="resolution_state"
        ),
        sa.CheckConstraint(
            "((resolution_state='MATCHED') = (resolved_asset_id IS NOT NULL))",
            name="resolved_asset_matches_state",
        ),
        sa.CheckConstraint(
            f"publication_state IN ({_quoted(PublicationState)})", name="publication_state"
        ),
        sa.CheckConstraint(
            f"final_disposition IS NULL OR final_disposition IN ({_quoted(FinalDisposition)})",
            name="final_disposition",
        ),
        sa.CheckConstraint(
            "(final_disposition IS NULL) = (disposed_at IS NULL)",
            name="disposition_timestamp_pair",
        ),
        sa.CheckConstraint("updated_at >= created_at", name="updated_not_before_created"),
        sa.CheckConstraint("version_no >= 1", name="version_no_gte_1"),
        sa.Index(
            "ix_staging_records_tenant_batch_state",
            "tenant_id",
            "batch_id",
            "final_disposition",
            "record_sequence",
        ),
        sa.Index("ix_staging_records_tenant_source_record", "tenant_id", "source_record_id"),
        sa.Index("ix_staging_records_tenant_resolved_asset", "tenant_id", "resolved_asset_id"),
        {"schema": "ingestion"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    batch_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    record_sequence: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    raw_locator: Mapped[dict[str, object]] = mapped_column(JSONB, nullable=False)
    raw_record_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    source_record_id: Mapped[str | None] = mapped_column(sa.String(500))
    source_occurrence_id: Mapped[str | None] = mapped_column(sa.String(500))
    source_record_fingerprint: Mapped[bytes | None] = mapped_column(sa.LargeBinary)
    normalized_contract_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    normalized_payload: Mapped[dict[str, object]] = mapped_column(JSONB, nullable=False)
    validation_state: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'PENDING'"), nullable=False
    )
    resolution_state: Mapped[str] = mapped_column(
        sa.String(24), server_default=sa.text("'NOT_ATTEMPTED'"), nullable=False
    )
    resolved_asset_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    publication_state: Mapped[str] = mapped_column(
        sa.String(24), server_default=sa.text("'NOT_READY'"), nullable=False
    )
    final_disposition: Mapped[str | None] = mapped_column(sa.String(32))
    validation_fingerprint: Mapped[bytes | None] = mapped_column(sa.LargeBinary)
    resolution_fingerprint: Mapped[bytes | None] = mapped_column(sa.LargeBinary)
    publication_fingerprint: Mapped[bytes | None] = mapped_column(sa.LargeBinary)
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    disposed_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )

    @validates("id", "tenant_id", "batch_id", "record_sequence", "raw_record_sha256")
    def validate_identity(self, key: str, value: UUID | int | bytes) -> UUID | int | bytes:
        current = getattr(self, key, None)
        if current is not None and current != value:
            raise ValueError("staging record identity and raw evidence hash are immutable")
        return value


class StagingIssue(Base):
    __tablename__ = "staging_issues"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_staging_issues"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_staging_issues_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "profile_run_id", "batch_id"],
            [
                "ingestion.profile_runs.tenant_id",
                "ingestion.profile_runs.id",
                "ingestion.profile_runs.batch_id",
            ],
            name="fk_staging_issues_tenant_profile_run_batch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "batch_id"],
            ["ingestion.import_batches.tenant_id", "ingestion.import_batches.id"],
            name="fk_staging_issues_tenant_batch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "staging_record_id", "batch_id"],
            [
                "ingestion.staging_records.tenant_id",
                "ingestion.staging_records.id",
                "ingestion.staging_records.batch_id",
            ],
            name="fk_staging_issues_tenant_record_batch",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_staging_issues_tenant_id_id"),
        sa.CheckConstraint(f"phase IN ({_quoted(IssuePhase)})", name="phase"),
        sa.CheckConstraint("(phase='PROFILE')=(profile_run_id IS NOT NULL)", name="profile_scope"),
        sa.CheckConstraint(f"severity IN ({_quoted(IssueSeverity)})", name="severity"),
        sa.CheckConstraint("char_length(issue_code) BETWEEN 1 AND 100", name="issue_code"),
        sa.CheckConstraint(
            f"issue_sequence IS NULL OR issue_code IN ({_quoted(UniversalIssueCode)})",
            name=sa.schema.conv("ck_staging_issues_universal_code"),
        ),
        sa.CheckConstraint("char_length(safe_message) BETWEEN 1 AND 1000", name="safe_message"),
        sa.CheckConstraint("jsonb_typeof(details)='object'", name="details_object"),
        sa.Index(
            "ix_staging_issues_tenant_batch_record",
            "tenant_id",
            "batch_id",
            "staging_record_id",
            "occurred_at",
        ),
        sa.Index(
            "uq_staging_issues_universal_sequence",
            "tenant_id",
            "batch_id",
            "issue_sequence",
            unique=True,
            postgresql_where=sa.text("issue_sequence IS NOT NULL"),
        ),
        {"schema": "ingestion"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    batch_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    staging_record_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    profile_run_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    phase: Mapped[str] = mapped_column(sa.String(24), nullable=False)
    issue_code: Mapped[str] = mapped_column(sa.String(100), nullable=False)
    issue_sequence: Mapped[int | None] = mapped_column(sa.BigInteger)
    severity: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    field_path: Mapped[str | None] = mapped_column(sa.String(500))
    safe_message: Mapped[str] = mapped_column(sa.String(1000), nullable=False)
    disposition_effect: Mapped[str | None] = mapped_column(sa.String(32))
    details: Mapped[dict[str, object]] = mapped_column(
        JSONB, server_default=sa.text("'{}'::jsonb"), nullable=False
    )
    occurred_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )


class ClassificationReview(Base):
    """Decisión humana por definición fuente dentro de una importación."""

    __tablename__ = "classification_reviews"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_classification_reviews"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "batch_id"],
            ["ingestion.import_batches.tenant_id", "ingestion.import_batches.id"],
            name="fk_classification_reviews_tenant_batch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "source_instance_id"],
            ["source.source_instances.tenant_id", "source.source_instances.id"],
            name="fk_classification_reviews_tenant_source_instance",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["decided_by_principal_id"],
            ["iam.principals.id"],
            name="fk_classification_reviews_decided_by_principal",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_classification_reviews_tenant_id"),
        sa.UniqueConstraint(
            "tenant_id",
            "batch_id",
            "source_instance_id",
            "source_definition_key",
            name="uq_classification_reviews_definition",
        ),
        sa.CheckConstraint(
            "char_length(btrim(source_definition_key)) BETWEEN 1 AND 128",
            name="definition_key",
        ),
        sa.CheckConstraint(
            "char_length(btrim(source_definition_name)) BETWEEN 1 AND 1000",
            name="definition_name",
        ),
        sa.CheckConstraint(
            "proposed_classification='REVIEW_REQUIRED'",
            name="proposed_classification",
        ),
        sa.CheckConstraint(
            "final_classification IS NULL OR "
            "final_classification IN ('ACTIONABLE','INFORMATIONAL')",
            name="final_classification",
        ),
        sa.CheckConstraint(
            "(final_classification IS NULL AND decided_by_principal_id IS NULL "
            "AND decided_at IS NULL AND decision_reason IS NULL AND correlation_id IS NULL) OR "
            "(final_classification IS NOT NULL AND decided_by_principal_id IS NOT NULL "
            "AND decided_at IS NOT NULL "
            "AND char_length(btrim(decision_reason)) BETWEEN 1 AND 1000 "
            "AND correlation_id IS NOT NULL)",
            name="decision_shape",
        ),
        sa.CheckConstraint("version_no>=1", name="version_no"),
        sa.Index(
            "ix_classification_reviews_tenant_batch_pending",
            "tenant_id",
            "batch_id",
            "source_definition_key",
            postgresql_where=sa.text("final_classification IS NULL"),
        ),
        {"schema": "ingestion"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    batch_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    source_instance_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    source_definition_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    source_definition_name: Mapped[str] = mapped_column(sa.String(1000), nullable=False)
    proposed_classification: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    final_classification: Mapped[str | None] = mapped_column(sa.String(16))
    decided_by_principal_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    decided_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    decision_reason: Mapped[str | None] = mapped_column(sa.String(1000))
    correlation_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )


class CommandReceipt(Base):
    __tablename__ = "command_receipts"
    __table_args__ = (
        sa.PrimaryKeyConstraint(
            "tenant_id", "correlation_id", name="pk_ingestion_command_receipts"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_ingestion_command_receipts_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "batch_id"],
            ["ingestion.import_batches.tenant_id", "ingestion.import_batches.id"],
            name="fk_ingestion_command_receipts_tenant_batch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "record_id", "batch_id"],
            [
                "ingestion.staging_records.tenant_id",
                "ingestion.staging_records.id",
                "ingestion.staging_records.batch_id",
            ],
            name="fk_ingestion_command_receipts_tenant_record_batch",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint("char_length(command_type) BETWEEN 1 AND 100", name="command_type"),
        sa.CheckConstraint("octet_length(request_fingerprint)=32", name="request_fingerprint"),
        sa.CheckConstraint("fingerprint_version >= 1", name="fingerprint_version_gte_1"),
        sa.CheckConstraint("char_length(result_type) BETWEEN 1 AND 100", name="result_type"),
        sa.CheckConstraint("char_length(result_status) BETWEEN 1 AND 100", name="result_status"),
        sa.CheckConstraint(
            "NOT (record_id IS NOT NULL AND batch_id IS NULL)", name="record_requires_batch"
        ),
        sa.Index(
            "ix_ingestion_command_receipts_tenant_completed", "tenant_id", sa.desc("completed_at")
        ),
        {"schema": "ingestion"},
    )

    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    correlation_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    command_type: Mapped[str] = mapped_column(sa.String(100), nullable=False)
    request_fingerprint: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    fingerprint_version: Mapped[int] = mapped_column(
        sa.SmallInteger, server_default=sa.text("1"), nullable=False
    )
    batch_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    record_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    result_type: Mapped[str] = mapped_column(sa.String(100), nullable=False)
    result_status: Mapped[str] = mapped_column(sa.String(100), nullable=False)
    result_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    completed_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )


class IngestionEvent(Base):
    __tablename__ = "events"
    __table_args__ = (
        sa.PrimaryKeyConstraint("event_id", name="pk_ingestion_events"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_ingestion_events_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "batch_id"],
            ["ingestion.import_batches.tenant_id", "ingestion.import_batches.id"],
            name="fk_ingestion_events_tenant_batch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "staging_record_id", "batch_id"],
            [
                "ingestion.staging_records.tenant_id",
                "ingestion.staging_records.id",
                "ingestion.staging_records.batch_id",
            ],
            name="fk_ingestion_events_tenant_record_batch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["actor_principal_id"],
            ["iam.principals.id"],
            name="fk_ingestion_events_actor_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "correlation_id"],
            [
                "ingestion.command_receipts.tenant_id",
                "ingestion.command_receipts.correlation_id",
            ],
            name="fk_ingestion_events_tenant_correlation_receipt",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "correlation_id",
            "event_sequence",
            name="uq_ingestion_events_correlation_sequence",
        ),
        sa.CheckConstraint("event_sequence >= 1", name="event_sequence_gte_1"),
        sa.CheckConstraint(f"event_type IN ({_quoted(EventType)})", name="event_type"),
        sa.CheckConstraint(f"actor_kind IN ({_quoted(ActorKind)})", name="actor_kind"),
        sa.CheckConstraint(
            "((actor_kind='HUMAN') = (actor_principal_id IS NOT NULL))", name="actor_principal"
        ),
        sa.CheckConstraint("jsonb_typeof(changes)='object'", name="changes_object"),
        sa.CheckConstraint(
            "(event_type='BATCH_CREATED' AND previous_state IS NULL "
            "AND new_state='RECEIVED') OR "
            "(event_type='BATCH_STATE_CHANGED' AND previous_state IS NOT NULL "
            "AND new_state IS NOT NULL AND previous_state<>new_state) OR "
            "(event_type='STAGING_RECORD_RESOLVED' AND staging_record_id IS NOT NULL "
            "AND previous_state='NOT_ATTEMPTED' AND new_state IN "
            "('MATCHED','UNRESOLVED','AMBIGUOUS','CONFLICT','QUARANTINED')) OR "
            "event_type IN ('ARTIFACT_STORED','DETECTION_COMPLETED','SOURCE_SELECTED',"
            "'ORIGINAL_DOWNLOAD_ISSUED','ARTIFACT_INTEGRITY_FAILED',"
            "'STAGING_RECORD_ADDED','STAGING_ISSUE_ADDED')",
            name="state_transition_shape",
        ),
        sa.CheckConstraint(
            "new_state NOT IN ('CANCELLED_BEFORE_PUBLISH',"
            "'COMPLETED_WITH_QUARANTINE') OR "
            "(reason IS NOT NULL AND char_length(btrim(reason)) BETWEEN 1 AND 1000)",
            name="reason_required",
        ),
        sa.Index(
            "ix_ingestion_events_tenant_batch_occurred",
            "tenant_id",
            "batch_id",
            "occurred_at",
            "event_id",
        ),
        {"schema": "ingestion"},
    )

    event_id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    batch_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    staging_record_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    correlation_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    event_sequence: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    event_type: Mapped[str] = mapped_column(sa.String(100), nullable=False)
    actor_kind: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    actor_principal_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    previous_state: Mapped[str | None] = mapped_column(sa.String(100))
    new_state: Mapped[str | None] = mapped_column(sa.String(100))
    changes: Mapped[dict[str, object]] = mapped_column(
        JSONB, server_default=sa.text("'{}'::jsonb"), nullable=False
    )
    reason: Mapped[str | None] = mapped_column(sa.String(1000))
    occurred_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )


class ParserRun(Base):
    """Ejecución tenant-aware de un contrato/parser, sin artifact raw ni traceback."""

    __tablename__ = "parser_runs"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_parser_runs"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_parser_runs_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "batch_id", "source_contract_id"],
            [
                "ingestion.import_batches.tenant_id",
                "ingestion.import_batches.id",
                "ingestion.import_batches.source_contract_id",
            ],
            name="fk_parser_runs_tenant_batch_contract",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["source_contract_id"],
            ["source.source_contracts.id"],
            name="fk_parser_runs_source_contract_id_source_contracts",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["mapping_version_id", "source_contract_id"],
            ["source.mapping_versions.id", "source.mapping_versions.source_contract_id"],
            name="fk_parser_runs_mapping_version_contract",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "tenant_mapping_version_id", "source_contract_id"],
            [
                "source.tenant_mapping_versions.tenant_id",
                "source.tenant_mapping_versions.id",
                "source.tenant_mapping_versions.source_contract_id",
            ],
            name="fk_parser_runs_tenant_mapping_contract",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["executor_principal_id"],
            ["iam.principals.id"],
            name="fk_parser_runs_executor_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_parser_runs_tenant_id_id"),
        sa.UniqueConstraint("tenant_id", "id", "batch_id", name="uq_parser_runs_tenant_id_batch"),
        sa.UniqueConstraint(
            "tenant_id", "batch_id", "run_sequence", name="uq_parser_runs_batch_sequence"
        ),
        sa.CheckConstraint("run_sequence >= 1", name="run_sequence_gte_1"),
        sa.CheckConstraint(
            "NOT (mapping_version_id IS NOT NULL AND tenant_mapping_version_id IS NOT NULL)",
            name="single_mapping_authority",
        ),
        sa.CheckConstraint(
            "((parser_key IS NULL AND parser_version IS NULL) OR "
            "(char_length(btrim(parser_key)) BETWEEN 1 AND 128 AND "
            "char_length(btrim(parser_version)) BETWEEN 1 AND 64))",
            name="parser_pair",
        ),
        sa.CheckConstraint(
            "normalized_schema_version >= 1", name="normalized_schema_version_gte_1"
        ),
        sa.CheckConstraint("octet_length(artifact_sha256)=32", name="artifact_sha256"),
        sa.CheckConstraint(f"state IN ({_quoted(ParserRunState)})", name="state"),
        sa.CheckConstraint(
            "total_records >= 0 AND valid_records >= 0 AND invalid_records >= 0 "
            "AND valid_records + invalid_records <= total_records",
            name="counters",
        ),
        sa.CheckConstraint(
            "(state='STARTED' AND finished_at IS NULL AND safe_error_code IS NULL) OR "
            "(state='SUCCEEDED' AND finished_at IS NOT NULL AND safe_error_code IS NULL "
            "AND valid_records + invalid_records = total_records) OR "
            "(state='FAILED' AND finished_at IS NOT NULL AND safe_error_code IS NOT NULL) OR "
            "(state='SUPERSEDED' AND finished_at IS NOT NULL)",
            name="lifecycle",
        ),
        sa.CheckConstraint(f"executor_kind IN ({_quoted(ExecutorKind)})", name="executor_kind"),
        sa.CheckConstraint(
            "((executor_kind='HUMAN') = (executor_principal_id IS NOT NULL))",
            name="executor_principal",
        ),
        sa.CheckConstraint(
            "finished_at IS NULL OR finished_at >= started_at",
            name="finished_not_before_started",
        ),
        sa.CheckConstraint("version_no >= 1", name="version_no_gte_1"),
        sa.Index(
            "ix_parser_runs_tenant_batch_state",
            "tenant_id",
            "batch_id",
            "state",
            "run_sequence",
        ),
        {"schema": "ingestion"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    batch_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    run_sequence: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    source_contract_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    mapping_version_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    tenant_mapping_version_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    parser_key: Mapped[str | None] = mapped_column(sa.String(128))
    parser_version: Mapped[str | None] = mapped_column(sa.String(64))
    normalized_schema_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    artifact_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    state: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'STARTED'"), nullable=False
    )
    total_records: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    valid_records: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    invalid_records: Mapped[int] = mapped_column(
        sa.Integer, server_default=sa.text("0"), nullable=False
    )
    safe_error_code: Mapped[str | None] = mapped_column(sa.String(100))
    started_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    finished_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    executor_kind: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    executor_principal_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )

    @validates("id", "tenant_id", "batch_id", "run_sequence", "source_contract_id")
    def validate_identity(self, key: str, value: UUID | int) -> UUID | int:
        current = getattr(self, key, None)
        if current is not None and current != value:
            raise ValueError("parser run identity is immutable")
        return value


class TechnicalSnapshot(Base):
    """Manifest técnico reproducible; no constituye aprobación del import."""

    __tablename__ = "technical_snapshots"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_technical_snapshots"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_technical_snapshots_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "batch_id"],
            ["ingestion.import_batches.tenant_id", "ingestion.import_batches.id"],
            name="fk_technical_snapshots_tenant_batch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "profile_run_id", "batch_id"],
            [
                "ingestion.profile_runs.tenant_id",
                "ingestion.profile_runs.id",
                "ingestion.profile_runs.batch_id",
            ],
            name="fk_technical_snapshots_tenant_profile_batch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "parser_run_id", "batch_id"],
            [
                "ingestion.parser_runs.tenant_id",
                "ingestion.parser_runs.id",
                "ingestion.parser_runs.batch_id",
            ],
            name="fk_technical_snapshots_tenant_parser_batch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["mapping_version_id"],
            ["source.mapping_versions.id"],
            name="fk_technical_snapshots_mapping_version_id",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "tenant_mapping_version_id"],
            ["source.tenant_mapping_versions.tenant_id", "source.tenant_mapping_versions.id"],
            name="fk_technical_snapshots_tenant_mapping_version_id",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_principal_id"],
            ["iam.principals.id"],
            name="fk_technical_snapshots_created_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_technical_snapshots_tenant_id_id"),
        sa.UniqueConstraint(
            "tenant_id", "batch_id", "parser_run_id", name="uq_technical_snapshots_parser_run"
        ),
        sa.CheckConstraint("octet_length(artifact_sha256)=32", name="artifact_sha256"),
        sa.CheckConstraint(
            "structural_signature_version>=1 AND octet_length(structural_signature_sha256)=32",
            name="structural_signature",
        ),
        sa.CheckConstraint(
            "num_nonnulls(mapping_version_id,tenant_mapping_version_id)=1",
            name="mapping_authority",
        ),
        sa.CheckConstraint(
            "octet_length(mapping_descriptor_sha256)=32", name="mapping_descriptor_sha256"
        ),
        sa.CheckConstraint(
            "char_length(btrim(normalization_key)) BETWEEN 1 AND 128",
            name="normalization_key",
        ),
        sa.CheckConstraint(
            "char_length(btrim(normalization_version)) BETWEEN 1 AND 64",
            name="normalization_version",
        ),
        sa.CheckConstraint(
            "octet_length(normalization_descriptor_sha256)=32",
            name="normalization_descriptor_sha256",
        ),
        sa.CheckConstraint("normalized_schema_version IN (1,2)", name="normalized_schema_version"),
        sa.CheckConstraint(
            "octet_length(staging_manifest_sha256)=32 AND octet_length(issue_manifest_sha256)=32 "
            "AND octet_length(snapshot_sha256)=32",
            name="manifest_hashes",
        ),
        sa.CheckConstraint(
            "total_records>=0 AND valid_records>=0 AND invalid_records>=0 "
            "AND warning_count>=0 AND error_count>=0 "
            "AND valid_records+invalid_records=total_records",
            name="counters",
        ),
        sa.CheckConstraint(f"state IN ({_quoted(TechnicalSnapshotState)})", name="state"),
        sa.CheckConstraint("version_no>=1", name="version_no"),
        sa.Index(
            "uq_technical_snapshots_current_batch",
            "tenant_id",
            "batch_id",
            unique=True,
            postgresql_where=sa.text("state='CURRENT'"),
        ),
        {"schema": "ingestion"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    batch_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    profile_run_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    parser_run_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    artifact_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    structural_signature_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    structural_signature_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    parser_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    parser_version: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    mapping_version_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    tenant_mapping_version_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    mapping_descriptor_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    normalization_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    normalization_version: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    normalization_descriptor_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    normalized_schema_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    staging_manifest_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    issue_manifest_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    total_records: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    valid_records: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    invalid_records: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    warning_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    error_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    snapshot_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    state: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'CURRENT'"), nullable=False
    )
    created_by_principal_id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    lifecycle_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )

    @validates(
        "id",
        "tenant_id",
        "batch_id",
        "profile_run_id",
        "parser_run_id",
        "snapshot_sha256",
    )
    def validate_snapshot_identity(self, key: str, value: UUID | bytes) -> UUID | bytes:
        current = getattr(self, key, None)
        if current is not None and current != value:
            raise ValueError("technical snapshot identity and digest are immutable")
        return value


class HistoricalComparison(Base):
    """Resultado inmutable de comparar un snapshot técnico con el histórico canónico."""

    __tablename__ = "historical_comparisons"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_historical_comparisons"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "batch_id"],
            ["ingestion.import_batches.tenant_id", "ingestion.import_batches.id"],
            name="fk_historical_comparisons_tenant_batch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "artifact_id"],
            ["ingestion.ingestion_artifacts.tenant_id", "ingestion.ingestion_artifacts.id"],
            name="fk_historical_comparisons_tenant_artifact",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "technical_snapshot_id"],
            ["ingestion.technical_snapshots.tenant_id", "ingestion.technical_snapshots.id"],
            name="fk_historical_comparisons_tenant_snapshot",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "technical_snapshot_v2_id"],
            ["ingestion.technical_snapshots_v2.tenant_id", "ingestion.technical_snapshots_v2.id"],
            name="fk_historical_comparison_snapshot_v2",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "source_instance_id"],
            ["source.source_instances.tenant_id", "source.source_instances.id"],
            name="fk_historical_comparisons_tenant_source_instance",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_principal_id"],
            ["iam.principals.id"],
            name="fk_historical_comparisons_created_by_principal",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_historical_comparisons_tenant_id"),
        sa.UniqueConstraint(
            "tenant_id", "id", "batch_id", name="uq_historical_comparisons_tenant_batch_id"
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "id",
            "batch_id",
            "artifact_id",
            "technical_snapshot_id",
            name="uq_historical_comparisons_approval_scope",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "id",
            "batch_id",
            "artifact_id",
            "technical_snapshot_v2_id",
            name="uq_historical_comparisons_approval_scope_v2",
        ),
        sa.UniqueConstraint("tenant_id", "batch_id", name="uq_historical_comparisons_batch"),
        sa.CheckConstraint(
            "octet_length(snapshot_sha256)=32 AND octet_length(history_basis_sha256)=32 "
            "AND octet_length(comparison_sha256)=32",
            name="hashes",
        ),
        sa.CheckConstraint(
            "total_records>=0 AND new_count>=0 AND reobserved_count>=0 "
            "AND evidence_variant_count>=0 AND duplicate_count>=0 "
            "AND rejected_count>=0 AND not_processable_count>=0 "
            "AND informational_count>=0 AND warning_count>=0 "
            "AND matched_assets_count>=0 AND unmatched_assets_count>=0",
            name="counts_nonnegative",
        ),
        sa.CheckConstraint(
            "total_records=new_count+reobserved_count+evidence_variant_count+"
            "duplicate_count+rejected_count+"
            "not_processable_count",
            name="accounting",
        ),
        sa.CheckConstraint("informational_count<=total_records", name="informational_count"),
        sa.CheckConstraint(
            "(comparison_contract_version IS NULL AND technical_snapshot_id IS NOT NULL "
            "AND technical_snapshot_v2_id IS NULL) OR "
            "(comparison_contract_version=2 AND technical_snapshot_id IS NULL "
            "AND technical_snapshot_v2_id IS NOT NULL)",
            name=sa.schema.conv("ck_historical_comparison_snapshot_shape"),
        ),
        sa.Index(
            "ix_historical_comparisons_tenant_created",
            "tenant_id",
            sa.desc("created_at"),
            "id",
        ),
        {"schema": "ingestion"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    batch_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    artifact_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    technical_snapshot_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    comparison_contract_version: Mapped[int | None] = mapped_column(sa.SmallInteger)
    technical_snapshot_v2_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    source_instance_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    snapshot_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    history_basis_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    comparison_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    total_records: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    new_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    reobserved_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    evidence_variant_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    duplicate_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    rejected_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    not_processable_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    informational_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    matched_assets_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    unmatched_assets_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    warning_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    created_by_principal_id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )


class HistoricalComparisonRecord(Base):
    """Clasificación histórica inmutable de una unidad fuente del snapshot."""

    __tablename__ = "historical_comparison_records"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_historical_comparison_records"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "comparison_id", "batch_id"],
            [
                "ingestion.historical_comparisons.tenant_id",
                "ingestion.historical_comparisons.id",
                "ingestion.historical_comparisons.batch_id",
            ],
            name="fk_historical_comparison_records_comparison",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "staging_record_id", "batch_id"],
            [
                "ingestion.staging_records.tenant_id",
                "ingestion.staging_records.id",
                "ingestion.staging_records.batch_id",
            ],
            name="fk_historical_comparison_records_staging",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "candidate_staging_record_id", "batch_id"],
            [
                "ingestion.staging_records.tenant_id",
                "ingestion.staging_records.id",
                "ingestion.staging_records.batch_id",
            ],
            name="fk_historical_comparison_records_candidate",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "duplicate_of_staging_record_id", "batch_id"],
            [
                "ingestion.staging_records.tenant_id",
                "ingestion.staging_records.id",
                "ingestion.staging_records.batch_id",
            ],
            name="fk_historical_comparison_records_duplicate",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "consolidated_into_staging_record_id", "batch_id"],
            [
                "ingestion.staging_records.tenant_id",
                "ingestion.staging_records.id",
                "ingestion.staging_records.batch_id",
            ],
            name="fk_historical_comparison_records_consolidated",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "planned_from_staging_record_id", "batch_id"],
            [
                "ingestion.staging_records.tenant_id",
                "ingestion.staging_records.id",
                "ingestion.staging_records.batch_id",
            ],
            name="fk_historical_comparison_records_planned_from",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "matched_finding_id"],
            ["finding.findings.tenant_id", "finding.findings.id"],
            name="fk_historical_comparison_records_finding",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "matched_observation_id"],
            ["detection.observations.tenant_id", "detection.observations.id"],
            name="fk_historical_comparison_records_observation",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "comparison_id",
            "staging_record_id",
            name="uq_historical_comparison_records_staging",
        ),
        sa.CheckConstraint(
            "result IN ('NEW','REOBSERVED','EVIDENCE_VARIANT','DUPLICATE',"
            "'CONFLICT','REJECTED','NOT_PROCESSABLE')",
            name="result",
        ),
        sa.CheckConstraint("record_sequence>=1", name="record_sequence"),
        sa.CheckConstraint(
            "historical_identity_key IS NULL OR octet_length(historical_identity_key)=32",
            name="identity_key",
        ),
        sa.CheckConstraint(
            "historical_identity_version IS NULL OR historical_identity_version>=1",
            name="identity_version",
        ),
        sa.CheckConstraint(
            "historical_identity_scheme IS NULL OR historical_identity_scheme='UNIVERSAL_FINDING'",
            name=sa.schema.conv("ck_historical_record_identity_scheme"),
        ),
        sa.CheckConstraint(
            "candidate_staging_record_id IS NULL OR candidate_staging_record_id=staging_record_id",
            name=sa.schema.conv("ck_historical_record_candidate_identity"),
        ),
        sa.CheckConstraint(
            "(result='NEW' AND historical_identity_key IS NOT NULL "
            "AND historical_identity_version IS NOT NULL AND matched_finding_id IS NULL "
            "AND matched_finding_version IS NULL AND matched_observation_id IS NULL "
            "AND duplicate_of_staging_record_id IS NULL "
            "AND consolidated_into_staging_record_id IS NULL "
            "AND planned_from_staging_record_id IS NULL) OR "
            "(result='REOBSERVED' AND historical_identity_key IS NOT NULL "
            "AND historical_identity_version IS NOT NULL AND matched_observation_id IS NULL "
            "AND duplicate_of_staging_record_id IS NULL "
            "AND consolidated_into_staging_record_id IS NULL "
            "AND ((matched_finding_id IS NOT NULL AND matched_finding_version>=1 "
            "AND planned_from_staging_record_id IS NULL) OR "
            "(matched_finding_id IS NULL AND matched_finding_version IS NULL "
            "AND planned_from_staging_record_id IS NOT NULL))) OR "
            "(result='DUPLICATE' AND historical_identity_key IS NOT NULL "
            "AND historical_identity_version IS NOT NULL "
            "AND num_nonnulls(matched_observation_id,duplicate_of_staging_record_id)=1 "
            "AND consolidated_into_staging_record_id IS NULL "
            "AND planned_from_staging_record_id IS NULL) OR "
            "(result='EVIDENCE_VARIANT' AND historical_identity_key IS NOT NULL "
            "AND historical_identity_version IS NOT NULL "
            "AND ((historical_identity_scheme IS NULL AND matched_observation_id IS NULL) OR "
            "(historical_identity_scheme='UNIVERSAL_FINDING' "
            "AND matched_observation_id IS NOT NULL)) "
            "AND duplicate_of_staging_record_id IS NULL "
            "AND consolidated_into_staging_record_id IS NOT NULL "
            "AND ((matched_finding_id IS NULL AND matched_finding_version IS NULL) OR "
            "(matched_finding_id IS NOT NULL AND matched_finding_version>=1)) "
            "AND planned_from_staging_record_id IS NULL) OR "
            "(result='CONFLICT' AND historical_identity_scheme='UNIVERSAL_FINDING' "
            "AND historical_identity_key IS NOT NULL "
            "AND historical_identity_version IS NOT NULL "
            "AND matched_observation_id IS NOT NULL "
            "AND duplicate_of_staging_record_id IS NULL "
            "AND consolidated_into_staging_record_id IS NULL "
            "AND planned_from_staging_record_id IS NULL "
            "AND ((matched_finding_id IS NULL AND matched_finding_version IS NULL) OR "
            "(matched_finding_id IS NOT NULL AND matched_finding_version>=1))) OR "
            "(result IN ('REJECTED','NOT_PROCESSABLE') "
            "AND historical_identity_key IS NULL AND historical_identity_version IS NULL "
            "AND matched_finding_id IS NULL AND matched_finding_version IS NULL "
            "AND matched_observation_id IS NULL AND duplicate_of_staging_record_id IS NULL "
            "AND consolidated_into_staging_record_id IS NULL "
            "AND planned_from_staging_record_id IS NULL)",
            name="result_shape",
        ),
        sa.CheckConstraint(
            "historical_identity_scheme IS DISTINCT FROM 'UNIVERSAL_FINDING' OR "
            "result NOT IN ('DUPLICATE','EVIDENCE_VARIANT','CONFLICT') OR "
            "(candidate_staging_record_id=staging_record_id "
            "AND matched_observation_id IS NOT NULL)",
            name=sa.schema.conv("ck_historical_record_v2_replay_lineage"),
        ),
        sa.Index(
            "ix_historical_comparison_records_result",
            "tenant_id",
            "comparison_id",
            "result",
            "record_sequence",
        ),
        {"schema": "ingestion"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    comparison_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    batch_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    staging_record_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    candidate_staging_record_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    record_sequence: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    result: Mapped[str] = mapped_column(sa.String(24), nullable=False)
    is_informational: Mapped[bool] = mapped_column(
        sa.Boolean, server_default=sa.false(), nullable=False
    )
    historical_identity_key: Mapped[bytes | None] = mapped_column(sa.LargeBinary)
    historical_identity_version: Mapped[int | None] = mapped_column(sa.SmallInteger)
    historical_identity_scheme: Mapped[str | None] = mapped_column(sa.String(32))
    matched_finding_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    matched_finding_version: Mapped[int | None] = mapped_column(sa.BigInteger)
    matched_observation_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    duplicate_of_staging_record_id: Mapped[UUID | None] = mapped_column(
        PostgreSQLUUID(as_uuid=True)
    )
    consolidated_into_staging_record_id: Mapped[UUID | None] = mapped_column(
        PostgreSQLUUID(as_uuid=True)
    )
    planned_from_staging_record_id: Mapped[UUID | None] = mapped_column(
        PostgreSQLUUID(as_uuid=True)
    )
    reason_code: Mapped[str | None] = mapped_column(sa.String(100))
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )


class ImportApproval(Base):
    """Aprobación humana append-only de snapshot y comparación exactos."""

    __tablename__ = "import_approvals"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_import_approvals"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "comparison_id", "batch_id", "artifact_id", "technical_snapshot_id"],
            [
                "ingestion.historical_comparisons.tenant_id",
                "ingestion.historical_comparisons.id",
                "ingestion.historical_comparisons.batch_id",
                "ingestion.historical_comparisons.artifact_id",
                "ingestion.historical_comparisons.technical_snapshot_id",
            ],
            name="fk_import_approvals_comparison_scope",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "comparison_id", "batch_id", "artifact_id", "technical_snapshot_v2_id"],
            [
                "ingestion.historical_comparisons.tenant_id",
                "ingestion.historical_comparisons.id",
                "ingestion.historical_comparisons.batch_id",
                "ingestion.historical_comparisons.artifact_id",
                "ingestion.historical_comparisons.technical_snapshot_v2_id",
            ],
            name="fk_import_approvals_comparison_scope_v2",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["approved_by_principal_id"],
            ["iam.principals.id"],
            name="fk_import_approvals_approved_by_principal",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_import_approvals_tenant_id"),
        sa.UniqueConstraint(
            "tenant_id",
            "id",
            "batch_id",
            "comparison_id",
            "technical_snapshot_id",
            name="uq_import_approvals_reconciliation_scope",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "id",
            "batch_id",
            "comparison_id",
            "technical_snapshot_v2_id",
            name="uq_import_approvals_reconciliation_scope_v2",
        ),
        sa.UniqueConstraint("tenant_id", "batch_id", name="uq_import_approvals_batch"),
        sa.CheckConstraint(
            "octet_length(snapshot_sha256)=32 AND octet_length(comparison_sha256)=32 "
            "AND octet_length(approval_sha256)=32",
            name="hashes",
        ),
        sa.CheckConstraint("warning_count>=0", name="warning_count"),
        sa.CheckConstraint("warning_count=0 OR warnings_accepted", name="warnings_accepted"),
        sa.CheckConstraint(
            "(approval_contract_version IS NULL AND technical_snapshot_id IS NOT NULL "
            "AND technical_snapshot_v2_id IS NULL) OR "
            "(approval_contract_version=2 AND technical_snapshot_id IS NULL "
            "AND technical_snapshot_v2_id IS NOT NULL)",
            name=sa.schema.conv("ck_import_approval_snapshot_shape"),
        ),
        {"schema": "ingestion"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    batch_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    artifact_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    technical_snapshot_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    approval_contract_version: Mapped[int | None] = mapped_column(sa.SmallInteger)
    technical_snapshot_v2_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    comparison_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    snapshot_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    comparison_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    approval_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    warning_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    warnings_accepted: Mapped[bool] = mapped_column(sa.Boolean, nullable=False)
    approved_by_principal_id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), nullable=False
    )
    approved_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )


class ImportReconciliation(Base):
    """Cierre append-only que demuestra la contabilidad completa de publicación."""

    __tablename__ = "import_reconciliations"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_import_reconciliations"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "approval_id", "batch_id", "comparison_id", "technical_snapshot_id"],
            [
                "ingestion.import_approvals.tenant_id",
                "ingestion.import_approvals.id",
                "ingestion.import_approvals.batch_id",
                "ingestion.import_approvals.comparison_id",
                "ingestion.import_approvals.technical_snapshot_id",
            ],
            name="fk_import_reconciliations_approval_scope",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "approval_id", "batch_id", "comparison_id", "technical_snapshot_v2_id"],
            [
                "ingestion.import_approvals.tenant_id",
                "ingestion.import_approvals.id",
                "ingestion.import_approvals.batch_id",
                "ingestion.import_approvals.comparison_id",
                "ingestion.import_approvals.technical_snapshot_v2_id",
            ],
            name="fk_import_reconciliations_approval_scope_v2",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_import_reconciliations_tenant_id"),
        sa.UniqueConstraint("tenant_id", "batch_id", name="uq_import_reconciliations_batch"),
        sa.CheckConstraint(
            "expected_records>=0 AND new_count>=0 AND reobserved_count>=0 "
            "AND evidence_variant_count>=0 AND duplicate_count>=0 "
            "AND rejected_count>=0 AND not_processable_count>=0 "
            "AND informational_count>=0 AND findings_created>=0 AND findings_reused>=0 "
            "AND observations_created>=0 AND matched_assets_count>=0 "
            "AND unmatched_assets_count>=0",
            name="counts_nonnegative",
        ),
        sa.CheckConstraint(
            "expected_records=new_count+reobserved_count+evidence_variant_count+"
            "duplicate_count+rejected_count+"
            "not_processable_count",
            name="source_accounting",
        ),
        sa.CheckConstraint(
            "findings_created=new_count AND findings_reused=reobserved_count "
            "AND observations_created=new_count+reobserved_count+evidence_variant_count",
            name="publication_accounting",
        ),
        sa.CheckConstraint("reconciled", name="reconciled"),
        sa.CheckConstraint("octet_length(reconciliation_sha256)=32", name="hash"),
        sa.CheckConstraint(
            "(reconciliation_contract_version IS NULL AND technical_snapshot_id IS NOT NULL "
            "AND technical_snapshot_v2_id IS NULL) OR "
            "(reconciliation_contract_version=2 AND technical_snapshot_id IS NULL "
            "AND technical_snapshot_v2_id IS NOT NULL)",
            name=sa.schema.conv("ck_import_reconciliation_snapshot_shape"),
        ),
        {"schema": "ingestion"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    batch_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    technical_snapshot_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    reconciliation_contract_version: Mapped[int | None] = mapped_column(sa.SmallInteger)
    technical_snapshot_v2_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    comparison_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    approval_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    expected_records: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    new_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    reobserved_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    evidence_variant_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    duplicate_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    rejected_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    not_processable_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    informational_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    findings_created: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    findings_reused: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    observations_created: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    matched_assets_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    unmatched_assets_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    reconciliation_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    reconciled: Mapped[bool] = mapped_column(sa.Boolean, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )


class ImportAct(Base):
    """Metadata append-only del Acta PDF v2 asociada al cierre exacto de un import."""

    __tablename__ = "import_acts"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_import_acts"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "batch_id"],
            ["ingestion.import_batches.tenant_id", "ingestion.import_batches.id"],
            name="fk_import_acts_tenant_batch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "artifact_id"],
            ["ingestion.ingestion_artifacts.tenant_id", "ingestion.ingestion_artifacts.id"],
            name="fk_import_acts_tenant_artifact",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "technical_snapshot_id"],
            ["ingestion.technical_snapshots.tenant_id", "ingestion.technical_snapshots.id"],
            name="fk_import_acts_tenant_snapshot",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "comparison_id"],
            ["ingestion.historical_comparisons.tenant_id", "ingestion.historical_comparisons.id"],
            name="fk_import_acts_tenant_comparison",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "approval_id"],
            ["ingestion.import_approvals.tenant_id", "ingestion.import_approvals.id"],
            name="fk_import_acts_tenant_approval",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "reconciliation_id"],
            ["ingestion.import_reconciliations.tenant_id", "ingestion.import_reconciliations.id"],
            name="fk_import_acts_tenant_reconciliation",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["generated_by_principal_id"],
            ["iam.principals.id"],
            name="fk_import_acts_generated_by_principal",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_import_acts_tenant_id"),
        sa.UniqueConstraint("tenant_id", "batch_id", name="uq_import_acts_batch"),
        sa.CheckConstraint("document_version=2", name="document_version"),
        sa.CheckConstraint(
            "char_length(storage_reference) BETWEEN 1 AND 512", name="storage_reference"
        ),
        sa.CheckConstraint(
            "octet_length(document_sha256)=32 AND octet_length(source_manifest_sha256)=32",
            name="hashes",
        ),
        sa.CheckConstraint("byte_size>0", name="byte_size"),
        sa.Index("ix_import_acts_tenant_generated", "tenant_id", sa.desc("generated_at"), "id"),
        {"schema": "ingestion"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    batch_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    artifact_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    technical_snapshot_id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), nullable=False
    )
    comparison_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    approval_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    reconciliation_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    storage_reference: Mapped[str] = mapped_column(sa.String(512), nullable=False)
    document_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    source_manifest_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    byte_size: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)
    document_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    generated_by_principal_id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), nullable=False
    )
    generated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
