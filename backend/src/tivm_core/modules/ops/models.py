"""Modelos globales de la cola PostgreSQL de Inteligencia."""

from datetime import datetime
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PostgreSQLUUID
from sqlalchemy.orm import Mapped, mapped_column

from tivm_core.db.base import Base


class IntelligenceJob(Base):
    """Trabajo durable; el claim futuro será transaccional y con lease."""

    __tablename__ = "intelligence_jobs"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_intelligence_jobs"),
        sa.ForeignKeyConstraint(
            ["parent_job_id", "parent_job_type"],
            ["ops.intelligence_jobs.id", "ops.intelligence_jobs.job_type"],
            name="fk_intelligence_jobs_parent",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["parent_job_id", "root_correlation_id"],
            ["ops.intelligence_jobs.id", "ops.intelligence_jobs.root_correlation_id"],
            name="fk_intelligence_jobs_parent_root",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["source_config_id"],
            ["source.intelligence_source_configs.id"],
            name="fk_intelligence_jobs_source_config",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["execution_id"],
            ["ingestion.intelligence_executions.id"],
            name="fk_intelligence_jobs_execution",
            ondelete="RESTRICT",
            use_alter=True,
        ),
        sa.ForeignKeyConstraint(
            ["last_error_id"],
            ["ingestion.intelligence_errors.id"],
            name="fk_intelligence_jobs_last_error",
            ondelete="RESTRICT",
            use_alter=True,
        ),
        sa.UniqueConstraint("correlation_id", name="uq_intelligence_jobs_correlation"),
        sa.UniqueConstraint("id", "job_type", name="uq_intelligence_jobs_id_type"),
        sa.UniqueConstraint("id", "root_correlation_id", name="uq_intelligence_jobs_id_root"),
        sa.UniqueConstraint(
            "parent_job_id",
            "source_config_id",
            "job_type",
            name="uq_intelligence_jobs_child",
        ),
        sa.CheckConstraint(
            "job_type IN ('ENRICH_CVES','ENRICH_SOURCE_CVES','SYNC_SOURCE',"
            "'RECONCILE','RETRY_BATCH')",
            name="type",
        ),
        sa.CheckConstraint(
            "trigger_kind IN ('IMPORT','SCHEDULER','MANUAL','RECOVERY','RETRY')",
            name="trigger",
        ),
        sa.CheckConstraint(
            "state IN ('PENDING','CLAIMED','RUNNING','RETRY_WAIT','COMPLETED',"
            "'PARTIAL','FAILED','CANCELLED')",
            name="state",
        ),
        sa.CheckConstraint(
            "(job_type='ENRICH_CVES' AND parent_job_id IS NULL AND parent_job_type IS NULL "
            "AND source_config_id IS NULL) OR (job_type='ENRICH_SOURCE_CVES' AND "
            "parent_job_id IS NOT NULL AND parent_job_type='ENRICH_CVES' AND "
            "source_config_id IS NOT NULL) OR (job_type IN ('SYNC_SOURCE','RETRY_BATCH') "
            "AND parent_job_id IS NULL AND parent_job_type IS NULL "
            "AND source_config_id IS NOT NULL) "
            "OR (job_type='RECONCILE' AND parent_job_id IS NULL AND parent_job_type IS NULL)",
            name="parent_shape",
        ),
        sa.CheckConstraint(
            "attempt_no>=0 AND max_immediate_attempts>=1 AND attempt_no<=max_immediate_attempts",
            name="attempts",
        ),
        sa.CheckConstraint(
            "octet_length(scope_sha256)=32 AND octet_length(request_fingerprint)=32",
            name="hashes",
        ),
        sa.CheckConstraint(
            "(state IN ('CLAIMED','RUNNING') AND claimed_by IS NOT NULL AND claimed_at IS NOT NULL "
            "AND lease_expires_at IS NOT NULL AND heartbeat_at IS NOT NULL) OR "
            "(state NOT IN ('CLAIMED','RUNNING') AND claimed_by IS NULL AND claimed_at IS NULL "
            "AND lease_expires_at IS NULL AND heartbeat_at IS NULL)",
            name="claim_shape",
        ),
        sa.CheckConstraint("(state='RETRY_WAIT')=(next_retry_at IS NOT NULL)", name="retry_shape"),
        sa.CheckConstraint(
            "(state IN ('COMPLETED','PARTIAL','FAILED','CANCELLED'))=(completed_at IS NOT NULL)",
            name="completion_shape",
        ),
        sa.CheckConstraint(
            "checkpoint IS NULL OR (jsonb_typeof(checkpoint)='object' "
            "AND pg_column_size(checkpoint)<=65536)",
            name="checkpoint",
        ),
        sa.CheckConstraint(
            "updated_at>=created_at AND available_at>=created_at AND "
            "(claimed_at IS NULL OR claimed_at>=created_at) AND "
            "(heartbeat_at IS NULL OR heartbeat_at>=claimed_at) AND "
            "(lease_expires_at IS NULL OR lease_expires_at>=heartbeat_at) AND "
            "(next_retry_at IS NULL OR next_retry_at>=created_at) AND "
            "(cancel_requested_at IS NULL OR cancel_requested_at>=created_at) AND "
            "(completed_at IS NULL OR completed_at>=created_at)",
            name="timestamps",
        ),
        sa.CheckConstraint("version_no>=1", name="version"),
        sa.Index(
            "uq_intel_jobs_active_sync",
            "source_config_id",
            "scope_sha256",
            unique=True,
            postgresql_where=sa.text(
                "job_type='SYNC_SOURCE' AND state IN ('PENDING','CLAIMED','RUNNING','RETRY_WAIT')"
            ),
        ),
        sa.Index(
            "ix_intel_jobs_executable",
            "available_at",
            sa.desc("priority"),
            "id",
            postgresql_where=sa.text("state='PENDING'"),
        ),
        sa.Index(
            "ix_intel_jobs_retryable",
            "next_retry_at",
            "id",
            postgresql_where=sa.text("state='RETRY_WAIT'"),
        ),
        sa.Index(
            "ix_intel_jobs_expired_lease",
            "lease_expires_at",
            "id",
            postgresql_where=sa.text("state IN ('CLAIMED','RUNNING')"),
        ),
        sa.Index("ix_intel_jobs_parent_state", "parent_job_id", "state", "id"),
        sa.Index("ix_intel_jobs_source_created", "source_config_id", sa.desc("created_at"), "id"),
        {"schema": "ops"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    correlation_id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    root_correlation_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    parent_job_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    parent_job_type: Mapped[str | None] = mapped_column(sa.String(32))
    source_config_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    job_type: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    trigger_kind: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    state: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'PENDING'"), nullable=False
    )
    priority: Mapped[int] = mapped_column(
        sa.SmallInteger, server_default=sa.text("0"), nullable=False
    )
    available_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    attempt_no: Mapped[int] = mapped_column(
        sa.SmallInteger, server_default=sa.text("0"), nullable=False
    )
    max_immediate_attempts: Mapped[int] = mapped_column(
        sa.SmallInteger, server_default=sa.text("3"), nullable=False
    )
    next_retry_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    claimed_by: Mapped[str | None] = mapped_column(sa.String(128))
    claimed_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    lease_expires_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    heartbeat_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    scope_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    request_fingerprint: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    execution_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    last_error_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    checkpoint: Mapped[dict[str, object] | None] = mapped_column(JSONB)
    cancel_requested_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )


class IntelligenceJobTarget(Base):
    """Alcance CVE de un trabajo; no representa un hecho enriquecido."""

    __tablename__ = "intelligence_job_targets"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_intelligence_job_targets"),
        sa.ForeignKeyConstraint(
            ["job_id"],
            ["ops.intelligence_jobs.id"],
            name="fk_intelligence_job_targets_job",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["cve_identifier_id", "cve_identifier_type"],
            [
                "knowledge.vulnerability_identifiers.id",
                "knowledge.vulnerability_identifiers.identifier_type",
            ],
            name="fk_intel_job_targets_cve",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["last_execution_id"],
            ["ingestion.intelligence_executions.id"],
            name="fk_intel_job_targets_execution",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["last_error_id"],
            ["ingestion.intelligence_errors.id"],
            name="fk_intelligence_job_targets_error",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("job_id", "cve_identifier_id", name="uq_intel_job_targets_job_cve"),
        sa.CheckConstraint("cve_identifier_type='CVE'", name="cve_type"),
        sa.CheckConstraint(
            "state IN ('PENDING','LOCAL_HIT','ACQUIRING','PUBLISHED','NOT_FOUND',"
            "'NOT_APPLICABLE','FAILED')",
            name="state",
        ),
        sa.CheckConstraint(
            "reason_code IS NULL OR (char_length(reason_code) BETWEEN 1 AND 100 "
            "AND reason_code ~ '^[A-Z][A-Z0-9_.:-]*$')",
            name="reason",
        ),
        sa.CheckConstraint(
            "(state IN ('PUBLISHED','NOT_FOUND','NOT_APPLICABLE','FAILED'))="
            "(completed_at IS NOT NULL)",
            name="completion",
        ),
        sa.CheckConstraint(
            "updated_at>=created_at AND (completed_at IS NULL OR completed_at>=created_at)",
            name="timestamps",
        ),
        sa.CheckConstraint("version_no>=1", name="version"),
        sa.Index("ix_intel_job_targets_job_state", "job_id", "state", "id"),
        sa.Index(
            "ix_intel_job_targets_cve_updated",
            "cve_identifier_id",
            sa.desc("updated_at"),
            "id",
        ),
        {"schema": "ops"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    job_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    cve_identifier_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    cve_identifier_type: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'CVE'"), nullable=False
    )
    state: Mapped[str] = mapped_column(
        sa.String(24), server_default=sa.text("'PENDING'"), nullable=False
    )
    reason_code: Mapped[str | None] = mapped_column(sa.String(100))
    last_execution_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    last_error_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    completed_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )


class IntelligenceWorkerNode(Base):
    """Registro current mínimo de procesos worker futuros."""

    __tablename__ = "intelligence_worker_nodes"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_intelligence_worker_nodes"),
        sa.ForeignKeyConstraint(
            ["current_job_id"],
            ["ops.intelligence_jobs.id"],
            name="fk_intel_worker_nodes_current_job",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("worker_instance_id", name="uq_intel_worker_nodes_instance"),
        sa.CheckConstraint(
            "char_length(btrim(worker_instance_id)) BETWEEN 1 AND 128", name="instance"
        ),
        sa.CheckConstraint(
            "char_length(btrim(application_version)) BETWEEN 1 AND 64", name="app_version"
        ),
        sa.CheckConstraint("supported_contract_version>=1", name="contract_version"),
        sa.CheckConstraint("state IN ('STARTING','READY','DEGRADED','STOPPING')", name="state"),
        sa.CheckConstraint("safe_detail IS NULL OR char_length(safe_detail)<=1000", name="detail"),
        sa.CheckConstraint(
            "last_heartbeat_at>=started_at AND created_at<=started_at AND updated_at>=created_at",
            name="timestamps",
        ),
        sa.CheckConstraint("version_no>=1", name="version"),
        sa.Index("ix_intel_worker_nodes_state_heartbeat", "state", "last_heartbeat_at", "id"),
        {"schema": "ops"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    worker_instance_id: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    application_version: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    supported_contract_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    started_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    last_heartbeat_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    current_job_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    state: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    safe_detail: Mapped[str | None] = mapped_column(sa.String(1000))
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
