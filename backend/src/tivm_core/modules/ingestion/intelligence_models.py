"""Modelos globales de adquisición, ejecución y auditoría de Inteligencia."""

from datetime import datetime
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PostgreSQLUUID
from sqlalchemy.orm import Mapped, mapped_column

from tivm_core.db.base import Base

PHASES = (
    "'IDENTIFICATION','PLANNING','ACQUISITION','VALIDATION',"
    "'NORMALIZATION','PUBLICATION','RECONCILIATION','FINALIZATION'"
)
COUNT_CHECK = (
    "total_count>=0 AND processed_count>=0 AND new_count>=0 AND updated_count>=0 "
    "AND unchanged_count>=0 AND rejected_count>=0 AND failed_count>=0 "
    "AND processed_count<=total_count AND "
    "new_count+updated_count+unchanged_count+rejected_count+failed_count<=processed_count"
)
CHECKPOINT_CHECK = (
    "checkpoint IS NULL OR (jsonb_typeof(checkpoint)='object' "
    "AND pg_column_size(checkpoint)<=65536)"
)


class IntelligenceExecution(Base):
    __tablename__ = "intelligence_executions"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_intelligence_executions"),
        sa.ForeignKeyConstraint(
            ["source_config_id"],
            ["source.intelligence_source_configs.id"],
            name="fk_intel_executions_source_config",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["job_id"],
            ["ops.intelligence_jobs.id"],
            name="fk_intelligence_executions_job",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["current_error_id"],
            ["ingestion.intelligence_errors.id"],
            name="fk_intel_executions_current_error",
            ondelete="RESTRICT",
            use_alter=True,
        ),
        sa.UniqueConstraint("correlation_id", name="uq_intelligence_executions_correlation"),
        sa.UniqueConstraint("job_id", "attempt_no", name="uq_intelligence_executions_job_attempt"),
        sa.CheckConstraint(
            "trigger_kind IN ('IMPORT','SCHEDULER','MANUAL','RECOVERY','RETRY')",
            name="trigger",
        ),
        sa.CheckConstraint(
            "state IN ('PENDING','RUNNING','COMPLETED','PARTIAL','FAILED','CANCELLED')",
            name="state",
        ),
        sa.CheckConstraint(f"phase IN ({PHASES})", name="phase"),
        sa.CheckConstraint(COUNT_CHECK, name="counts"),
        sa.CheckConstraint("attempt_no>=1", name="attempt"),
        sa.CheckConstraint(CHECKPOINT_CHECK, name="checkpoint"),
        sa.CheckConstraint(
            "(state='PENDING' AND started_at IS NULL AND finished_at IS NULL) OR "
            "(state='RUNNING' AND started_at IS NOT NULL AND finished_at IS NULL) OR "
            "(state IN ('COMPLETED','PARTIAL','FAILED','CANCELLED') AND "
            "started_at IS NOT NULL AND finished_at IS NOT NULL)",
            name="lifecycle",
        ),
        sa.CheckConstraint(
            "updated_at>=created_at AND (started_at IS NULL OR started_at>=created_at) AND "
            "(finished_at IS NULL OR finished_at>=started_at) AND "
            "(next_retry_at IS NULL OR next_retry_at>=created_at)",
            name="timestamps",
        ),
        sa.CheckConstraint(
            "char_length(btrim(parser_version)) BETWEEN 1 AND 64 AND "
            "char_length(btrim(rules_version)) BETWEEN 1 AND 64",
            name="versions",
        ),
        sa.CheckConstraint("version_no>=1", name="version"),
        sa.Index(
            "ix_intel_executions_source_started",
            "source_config_id",
            sa.desc("created_at"),
            "id",
        ),
        sa.Index("ix_intel_executions_state_created", "state", "created_at", "id"),
        {"schema": "ingestion"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    correlation_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    source_config_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    job_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    trigger_kind: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    state: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'PENDING'"), nullable=False
    )
    phase: Mapped[str] = mapped_column(
        sa.String(24), server_default=sa.text("'IDENTIFICATION'"), nullable=False
    )
    started_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    next_retry_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    total_count: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("0"), nullable=False
    )
    processed_count: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("0"), nullable=False
    )
    new_count: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("0"), nullable=False
    )
    updated_count: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("0"), nullable=False
    )
    unchanged_count: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("0"), nullable=False
    )
    rejected_count: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("0"), nullable=False
    )
    failed_count: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("0"), nullable=False
    )
    attempt_no: Mapped[int] = mapped_column(
        sa.SmallInteger, server_default=sa.text("1"), nullable=False
    )
    checkpoint: Mapped[dict[str, object] | None] = mapped_column(JSONB)
    parser_version: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    rules_version: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    current_error_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )


class IntelligenceBatch(Base):
    __tablename__ = "intelligence_batches"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_intelligence_batches"),
        sa.ForeignKeyConstraint(
            ["execution_id"],
            ["ingestion.intelligence_executions.id"],
            name="fk_intelligence_batches_execution",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["publication_id"],
            ["ingestion.intelligence_publications.id"],
            name="fk_intel_batches_publication",
            ondelete="RESTRICT",
            use_alter=True,
        ),
        sa.ForeignKeyConstraint(
            ["current_error_id"],
            ["ingestion.intelligence_errors.id"],
            name="fk_intel_batches_current_error",
            ondelete="RESTRICT",
            use_alter=True,
        ),
        sa.UniqueConstraint("execution_id", "sequence_no", name="uq_intelligence_batches_sequence"),
        sa.UniqueConstraint("execution_id", "scope_sha256", name="uq_intelligence_batches_scope"),
        sa.CheckConstraint("sequence_no>=1", name="sequence"),
        sa.CheckConstraint(
            "state IN ('PENDING','CLAIMED','ACQUIRING','VALIDATING','NORMALIZING',"
            "'PUBLISHING','COMPLETED','FAILED','RETRY_WAIT','CANCELLED')",
            name="state",
        ),
        sa.CheckConstraint(f"phase IN ({PHASES})", name="phase"),
        sa.CheckConstraint("octet_length(scope_sha256)=32", name="hash"),
        sa.CheckConstraint(COUNT_CHECK, name="counts"),
        sa.CheckConstraint(CHECKPOINT_CHECK, name="checkpoint"),
        sa.CheckConstraint("attempt_no>=1", name="attempt"),
        sa.CheckConstraint(
            "(state='PENDING' AND started_at IS NULL AND finished_at IS NULL) OR "
            "(state IN ('CLAIMED','ACQUIRING','VALIDATING','NORMALIZING','PUBLISHING',"
            "'RETRY_WAIT') AND started_at IS NOT NULL AND finished_at IS NULL) OR "
            "(state IN ('COMPLETED','FAILED','CANCELLED') AND started_at IS NOT NULL "
            "AND finished_at IS NOT NULL)",
            name="lifecycle",
        ),
        sa.CheckConstraint(
            "updated_at>=created_at AND (started_at IS NULL OR started_at>=created_at) "
            "AND (finished_at IS NULL OR finished_at>=started_at)",
            name="timestamps",
        ),
        sa.CheckConstraint("version_no>=1", name="version"),
        sa.Index("ix_intel_batches_execution_state", "execution_id", "state", "sequence_no"),
        {"schema": "ingestion"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    execution_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    sequence_no: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    state: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'PENDING'"), nullable=False
    )
    phase: Mapped[str] = mapped_column(
        sa.String(24), server_default=sa.text("'IDENTIFICATION'"), nullable=False
    )
    scope_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    total_count: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("0"), nullable=False
    )
    processed_count: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("0"), nullable=False
    )
    new_count: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("0"), nullable=False
    )
    updated_count: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("0"), nullable=False
    )
    unchanged_count: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("0"), nullable=False
    )
    rejected_count: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("0"), nullable=False
    )
    failed_count: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("0"), nullable=False
    )
    checkpoint: Mapped[dict[str, object] | None] = mapped_column(JSONB)
    attempt_no: Mapped[int] = mapped_column(
        sa.SmallInteger, server_default=sa.text("1"), nullable=False
    )
    publication_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    current_error_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    started_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )


class IntelligenceArtifactBlob(Base):
    __tablename__ = "intelligence_artifact_blobs"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_intelligence_artifact_blobs"),
        sa.UniqueConstraint("sha256", name="uq_intelligence_artifact_blobs_sha256"),
        sa.CheckConstraint("octet_length(sha256)=32", name="hash"),
        sa.CheckConstraint("compressed_bytes>=0 AND compressed_bytes<=104857600", name="size"),
        sa.CheckConstraint("char_length(btrim(media_type)) BETWEEN 1 AND 255", name="media"),
        sa.CheckConstraint("compression IN ('NONE','GZIP','ZIP')", name="compression"),
        sa.CheckConstraint("state IN ('PRESENT','PURGED')", name="state"),
        sa.CheckConstraint(
            "(state='PRESENT' AND storage_provider IS NOT NULL AND "
            "storage_reference IS NOT NULL AND purged_at IS NULL AND purge_reason IS NULL) OR "
            "(state='PURGED' AND storage_provider IS NULL AND storage_reference IS NULL "
            "AND purged_at IS NOT NULL AND char_length(btrim(purge_reason)) BETWEEN 1 AND 500)",
            name="storage_shape",
        ),
        sa.CheckConstraint(
            "updated_at>=created_at AND (purged_at IS NULL OR purged_at>=created_at)",
            name="timestamps",
        ),
        sa.CheckConstraint("version_no>=1", name="version"),
        sa.Index("ix_intel_artifact_blobs_state_created", "state", "created_at", "id"),
        {"schema": "ingestion"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    compressed_bytes: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)
    media_type: Mapped[str] = mapped_column(sa.String(255), nullable=False)
    compression: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    storage_provider: Mapped[str | None] = mapped_column(sa.String(64))
    storage_reference: Mapped[str | None] = mapped_column(sa.String(512))
    state: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'PRESENT'"), nullable=False
    )
    purged_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    purge_reason: Mapped[str | None] = mapped_column(sa.String(500))
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )


class IntelligenceArtifactManifest(Base):
    __tablename__ = "intelligence_artifact_manifests"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_intelligence_artifact_manifests"),
        sa.ForeignKeyConstraint(
            ["source_config_id"],
            ["source.intelligence_source_configs.id"],
            name="fk_intel_manifests_source_config",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["execution_id"],
            ["ingestion.intelligence_executions.id"],
            name="fk_intel_manifests_execution",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["batch_id"],
            ["ingestion.intelligence_batches.id"],
            name="fk_intel_manifests_batch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["blob_id"],
            ["ingestion.intelligence_artifact_blobs.id"],
            name="fk_intel_manifests_blob",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "execution_id", "manifest_sequence", name="uq_intel_manifests_execution_sequence"
        ),
        sa.UniqueConstraint(
            "source_config_id",
            "request_fingerprint",
            "result_fingerprint",
            name="uq_intel_manifests_request_result",
        ),
        sa.CheckConstraint("manifest_sequence>=1", name="sequence"),
        sa.CheckConstraint("endpoint_key ~ '^[A-Z][A-Z0-9_.:-]{0,127}$'", name="endpoint"),
        sa.CheckConstraint(
            "octet_length(request_fingerprint)=32 AND octet_length(result_fingerprint)=32",
            name="fingerprints",
        ),
        sa.CheckConstraint(
            "observed_sha256 IS NULL OR octet_length(observed_sha256)=32", name="observed_hash"
        ),
        sa.CheckConstraint(
            "(observed_compressed_bytes IS NULL OR observed_compressed_bytes>=0) AND "
            "(observed_uncompressed_bytes IS NULL OR observed_uncompressed_bytes>=0)",
            name="sizes",
        ),
        sa.CheckConstraint(
            "retention_class IN ('EPSS_CURRENT_PREVIOUS','KEV_CHANGED','NVD_MODIFIED_90D',"
            "'NVD_BOOTSTRAP','MANIFEST_ONLY') AND "
            "(retention_until IS NULL OR retention_until>=collected_at)",
            name="retention",
        ),
        sa.CheckConstraint(
            "char_length(btrim(parser_version)) BETWEEN 1 AND 64 AND "
            "char_length(btrim(rules_version)) BETWEEN 1 AND 64 AND "
            "char_length(btrim(validator_version)) BETWEEN 1 AND 64",
            name="versions",
        ),
        sa.CheckConstraint(
            "validation_status IN ('PENDING','VALID','INVALID','NO_CHANGE') AND "
            "((validation_status='INVALID')=(safe_error_code IS NOT NULL))",
            name="validation",
        ),
        sa.CheckConstraint(
            "(blob_id IS NULL AND observed_sha256 IS NULL) OR "
            "(blob_id IS NOT NULL AND observed_sha256 IS NOT NULL)",
            name="blob_shape",
        ),
        sa.CheckConstraint("created_at>=collected_at", name="created"),
        sa.Index(
            "ix_intel_manifests_source_collected", "source_config_id", sa.desc("collected_at"), "id"
        ),
        sa.Index(
            "ix_intel_manifests_retention",
            "retention_until",
            "id",
            postgresql_where=sa.text("blob_id IS NOT NULL"),
        ),
        {"schema": "ingestion"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    source_config_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    execution_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    batch_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    blob_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    manifest_sequence: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    endpoint_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    request_fingerprint: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    result_fingerprint: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    observed_sha256: Mapped[bytes | None] = mapped_column(sa.LargeBinary)
    observed_compressed_bytes: Mapped[int | None] = mapped_column(sa.BigInteger)
    observed_uncompressed_bytes: Mapped[int | None] = mapped_column(sa.BigInteger)
    media_type: Mapped[str | None] = mapped_column(sa.String(255))
    dataset_edition: Mapped[str | None] = mapped_column(sa.String(128))
    effective_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    collected_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    retention_class: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    retention_until: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    parser_version: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    rules_version: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    validator_version: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    validation_status: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    safe_error_code: Mapped[str | None] = mapped_column(sa.String(100))
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )


class IntelligenceError(Base):
    __tablename__ = "intelligence_errors"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_intelligence_errors"),
        sa.ForeignKeyConstraint(
            ["execution_id"],
            ["ingestion.intelligence_executions.id"],
            name="fk_intelligence_errors_execution",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["batch_id"],
            ["ingestion.intelligence_batches.id"],
            name="fk_intelligence_errors_batch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["source_config_id"],
            ["source.intelligence_source_configs.id"],
            name="fk_intelligence_errors_source_config",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(f"phase IN ({PHASES})", name="phase"),
        sa.CheckConstraint(
            "category IN ('DNS','CONNECTION','TIMEOUT','TLS','HTTP_AUTH','HTTP_NOT_FOUND',"
            "'HTTP_RATE_LIMIT','HTTP_SERVER','MEDIA_TYPE','ARTIFACT_SIZE','HASH','STRUCTURE',"
            "'PARSER','VALIDATION','STORAGE','PUBLICATION','CONFIGURATION','CREDENTIAL',"
            "'CANCELLATION','RECOVERY')",
            name="category",
        ),
        sa.CheckConstraint(
            "char_length(btrim(safe_code)) BETWEEN 1 AND 100 "
            "AND safe_code ~ '^[A-Z][A-Z0-9_.:-]*$'",
            name="code",
        ),
        sa.CheckConstraint("char_length(btrim(safe_message)) BETWEEN 1 AND 1000", name="message"),
        sa.CheckConstraint("affected_count>=0", name="affected"),
        sa.CheckConstraint(
            "(retriable AND next_retry_at IS NOT NULL) OR "
            "(NOT retriable AND next_retry_at IS NULL)",
            name="retry",
        ),
        sa.CheckConstraint(CHECKPOINT_CHECK, name="checkpoint"),
        sa.CheckConstraint("next_retry_at IS NULL OR next_retry_at>=occurred_at", name="timestamp"),
        sa.Index(
            "ix_intel_errors_execution_occurred", "execution_id", sa.desc("occurred_at"), "id"
        ),
        sa.Index("ix_intel_errors_code_occurred", "safe_code", sa.desc("occurred_at"), "id"),
        {"schema": "ingestion"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    execution_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    batch_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    source_config_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    phase: Mapped[str] = mapped_column(sa.String(24), nullable=False)
    category: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    safe_code: Mapped[str] = mapped_column(sa.String(100), nullable=False)
    safe_message: Mapped[str] = mapped_column(sa.String(1000), nullable=False)
    affected_count: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("0"), nullable=False
    )
    retriable: Mapped[bool] = mapped_column(sa.Boolean, nullable=False)
    next_retry_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    checkpoint: Mapped[dict[str, object] | None] = mapped_column(JSONB)
    occurred_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )


class IntelligencePublication(Base):
    __tablename__ = "intelligence_publications"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_intelligence_publications"),
        sa.ForeignKeyConstraint(
            ["execution_id"],
            ["ingestion.intelligence_executions.id"],
            name="fk_intel_publications_execution",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["batch_id"],
            ["ingestion.intelligence_batches.id"],
            name="fk_intelligence_publications_batch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["manifest_id"],
            ["ingestion.intelligence_artifact_manifests.id"],
            name="fk_intel_publications_manifest",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "batch_id", "revision_sha256", name="uq_intel_publications_batch_revision"
        ),
        sa.CheckConstraint("octet_length(revision_sha256)=32", name="hash"),
        sa.CheckConstraint(
            "new_count>=0 AND updated_count>=0 AND unchanged_count>=0 AND rejected_count>=0",
            name="counts",
        ),
        sa.Index("ix_intel_publications_execution_committed", "execution_id", "committed_at", "id"),
        {"schema": "ingestion"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    execution_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    batch_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    manifest_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    revision_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    new_count: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("0"), nullable=False
    )
    updated_count: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("0"), nullable=False
    )
    unchanged_count: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("0"), nullable=False
    )
    rejected_count: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("0"), nullable=False
    )
    committed_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )


class IntelligenceTechnicalEvent(Base):
    __tablename__ = "intelligence_technical_events"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_intelligence_technical_events"),
        sa.ForeignKeyConstraint(
            ["execution_id"],
            ["ingestion.intelligence_executions.id"],
            name="fk_intel_technical_events_execution",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["batch_id"],
            ["ingestion.intelligence_batches.id"],
            name="fk_intel_technical_events_batch",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "execution_id", "sequence_no", name="uq_intel_technical_events_sequence"
        ),
        sa.CheckConstraint("sequence_no>=1", name="sequence"),
        sa.CheckConstraint("level IN ('DEBUG','INFO','WARNING','ERROR')", name="level"),
        sa.CheckConstraint(
            "char_length(btrim(event_type)) BETWEEN 1 AND 100 "
            "AND event_type ~ '^[A-Z][A-Z0-9_.:-]*$'",
            name="type",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(safe_details)='object' AND pg_column_size(safe_details)<=65536",
            name="details",
        ),
        sa.CheckConstraint("retention_until>=occurred_at", name="retention"),
        sa.Index("ix_intel_technical_events_retention", "retention_until", "id"),
        sa.Index(
            "ix_intel_technical_events_execution", "execution_id", "occurred_at", "sequence_no"
        ),
        {"schema": "ingestion"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    execution_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    batch_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    sequence_no: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)
    level: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    event_type: Mapped[str] = mapped_column(sa.String(100), nullable=False)
    safe_details: Mapped[dict[str, object]] = mapped_column(
        JSONB, server_default=sa.text("'{}'::jsonb"), nullable=False
    )
    occurred_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    retention_until: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
