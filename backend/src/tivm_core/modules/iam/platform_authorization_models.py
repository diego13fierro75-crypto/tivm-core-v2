"""Persistencia global de capabilities explícitas de plataforma."""

from datetime import datetime
from enum import StrEnum
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import BYTEA
from sqlalchemy.dialects.postgresql import UUID as PostgreSQLUUID
from sqlalchemy.orm import Mapped, mapped_column

from tivm_core.db.base import Base


class PlatformCapabilityAssignmentStatus(StrEnum):
    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"


class PlatformAuthorizationActorKind(StrEnum):
    HUMAN = "HUMAN"
    SYSTEM = "SYSTEM"


class PlatformCommandType(StrEnum):
    GRANT = "GRANT_PLATFORM_CAPABILITY"
    REVOKE = "REVOKE_PLATFORM_CAPABILITY"


class PrincipalPlatformCapability(Base):
    __tablename__ = "principal_platform_capabilities"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_principal_platform_capabilities"),
        sa.ForeignKeyConstraint(
            ["principal_id"],
            ["iam.principals.id"],
            name="fk_platform_capability_principal",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["capability_id", "capability_scope"],
            ["iam.capabilities.id", "iam.capabilities.scope"],
            name="fk_platform_capability_catalog",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["granted_by_principal_id"],
            ["iam.principals.id"],
            name="fk_platform_capability_granted_by",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["revoked_by_principal_id"],
            ["iam.principals.id"],
            name="fk_platform_capability_revoked_by",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["grant_correlation_id"],
            ["iam.platform_command_receipts.correlation_id"],
            name="fk_platform_assignment_grant_receipt",
            deferrable=True,
            initially="DEFERRED",
            use_alter=True,
        ),
        sa.ForeignKeyConstraint(
            ["revoke_correlation_id"],
            ["iam.platform_command_receipts.correlation_id"],
            name="fk_platform_assignment_revoke_receipt",
            deferrable=True,
            initially="DEFERRED",
            use_alter=True,
        ),
        sa.CheckConstraint("capability_scope='PLATFORM'", name="scope"),
        sa.CheckConstraint("status IN ('ACTIVE','REVOKED')", name="status"),
        sa.CheckConstraint("version_no>=1", name="version"),
        sa.CheckConstraint(
            "(grant_actor_kind='HUMAN' AND granted_by_principal_id IS NOT NULL "
            "AND grant_system_authority IS NULL) OR "
            "(grant_actor_kind='SYSTEM' AND granted_by_principal_id IS NULL "
            "AND grant_system_authority='DEPLOYMENT_MIGRATOR')",
            name="grant_actor",
        ),
        sa.CheckConstraint(
            "(status='ACTIVE' AND revoke_actor_kind IS NULL "
            "AND revoked_by_principal_id IS NULL AND revoke_system_authority IS NULL "
            "AND revoked_at IS NULL AND revoke_reason IS NULL "
            "AND revoke_correlation_id IS NULL) OR "
            "(status='REVOKED' AND revoked_at IS NOT NULL "
            "AND revoke_reason IS NOT NULL AND revoke_correlation_id IS NOT NULL AND "
            "((revoke_actor_kind='HUMAN' AND revoked_by_principal_id IS NOT NULL "
            "AND revoke_system_authority IS NULL) OR "
            "(revoke_actor_kind='SYSTEM' AND revoked_by_principal_id IS NULL "
            "AND revoke_system_authority='DEPLOYMENT_MIGRATOR')))",
            name="revoke_state",
        ),
        sa.CheckConstraint(
            "char_length(btrim(grant_reason)) BETWEEN 1 AND 1000",
            name="grant_reason",
        ),
        sa.CheckConstraint(
            "revoke_reason IS NULL OR char_length(btrim(revoke_reason)) BETWEEN 1 AND 1000",
            name="revoke_reason",
        ),
        sa.CheckConstraint(
            "revoked_at IS NULL OR revoked_at>=granted_at",
            name="revoked_after_grant",
        ),
        sa.Index(
            "uq_platform_capability_active",
            "principal_id",
            "capability_id",
            unique=True,
            postgresql_where=sa.text("status='ACTIVE'"),
        ),
        sa.Index("ix_platform_capability_resolution", "principal_id", "capability_id", "status"),
        sa.Index("ix_platform_capability_grant_correlation", "grant_correlation_id"),
        sa.Index(
            "ix_platform_capability_revoke_correlation",
            "revoke_correlation_id",
            postgresql_where=sa.text("revoke_correlation_id IS NOT NULL"),
        ),
        {"schema": "iam"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    principal_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    capability_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    capability_scope: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'PLATFORM'"), nullable=False
    )
    status: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'ACTIVE'"), nullable=False
    )
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )
    grant_actor_kind: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    granted_by_principal_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    grant_system_authority: Mapped[str | None] = mapped_column(sa.String(32))
    granted_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True),
        server_default=sa.text("clock_timestamp()"),
        nullable=False,
    )
    grant_reason: Mapped[str] = mapped_column(sa.Text, nullable=False)
    grant_correlation_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    revoke_actor_kind: Mapped[str | None] = mapped_column(sa.String(16))
    revoked_by_principal_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    revoke_system_authority: Mapped[str | None] = mapped_column(sa.String(32))
    revoked_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    revoke_reason: Mapped[str | None] = mapped_column(sa.Text)
    revoke_correlation_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))


class PlatformCommandReceipt(Base):
    __tablename__ = "platform_command_receipts"
    __table_args__ = (
        sa.PrimaryKeyConstraint("correlation_id", name="pk_platform_command_receipts"),
        sa.ForeignKeyConstraint(
            ["actor_principal_id"],
            ["iam.principals.id"],
            name="fk_platform_receipt_actor",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["target_principal_id"],
            ["iam.principals.id"],
            name="fk_platform_receipt_target",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["capability_id", "capability_scope"],
            ["iam.capabilities.id", "iam.capabilities.scope"],
            name="fk_platform_receipt_capability",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["assignment_id"],
            ["iam.principal_platform_capabilities.id"],
            name="fk_platform_receipt_assignment",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "command_type IN ('GRANT_PLATFORM_CAPABILITY','REVOKE_PLATFORM_CAPABILITY')",
            name="command",
        ),
        sa.CheckConstraint("octet_length(payload_fingerprint)=32", name="fingerprint"),
        sa.CheckConstraint("capability_scope='PLATFORM'", name="scope"),
        sa.CheckConstraint("command_version=1", name="version"),
        sa.CheckConstraint("result IN ('APPLIED','NO_CHANGE')", name="result"),
        sa.CheckConstraint(
            "(actor_kind='HUMAN' AND actor_principal_id IS NOT NULL "
            "AND system_authority IS NULL) OR "
            "(actor_kind='SYSTEM' AND actor_principal_id IS NULL "
            "AND system_authority='DEPLOYMENT_MIGRATOR')",
            name="actor",
        ),
        {"schema": "iam"},
    )

    correlation_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    command_type: Mapped[str] = mapped_column(sa.String(48), nullable=False)
    command_version: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )
    payload_fingerprint: Mapped[bytes] = mapped_column(BYTEA, nullable=False)
    actor_kind: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    actor_principal_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    system_authority: Mapped[str | None] = mapped_column(sa.String(32))
    target_principal_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    capability_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    capability_scope: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'PLATFORM'"), nullable=False
    )
    result: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    assignment_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    completed_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True),
        server_default=sa.text("clock_timestamp()"),
        nullable=False,
    )
