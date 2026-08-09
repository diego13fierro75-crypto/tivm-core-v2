"""Ledger append-only de eventos globales de seguridad IAM."""

from datetime import datetime
from enum import StrEnum
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID as PostgreSQLUUID
from sqlalchemy.orm import Mapped, mapped_column, validates

from tivm_core.db.base import Base


class SecurityEventType(StrEnum):
    SESSION_ISSUED = "SESSION_ISSUED"
    SESSION_LOGOUT = "SESSION_LOGOUT"
    SESSION_REVOKED = "SESSION_REVOKED"
    SESSION_REVOKE_ALL = "SESSION_REVOKE_ALL"
    PASSWORD_CHANGED = "PASSWORD_CHANGED"
    CREDENTIAL_REMEDIATION_REQUIRED = "CREDENTIAL_REMEDIATION_REQUIRED"
    PRINCIPAL_DISABLED = "PRINCIPAL_DISABLED"
    PRINCIPAL_REENABLED = "PRINCIPAL_REENABLED"


class SecurityEventSource(StrEnum):
    HTTP = "HTTP"
    SYSTEM = "SYSTEM"
    MIGRATION = "MIGRATION"


class SecurityEvent(Base):
    """Evento sin secretos, inmutable por contrato de aplicación."""

    __tablename__ = "security_events"
    __table_args__ = (
        sa.PrimaryKeyConstraint("event_id", name="pk_security_events"),
        sa.ForeignKeyConstraint(
            ["actor_principal_id"],
            ["iam.principals.id"],
            name="fk_security_events_actor_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["target_principal_id"],
            ["iam.principals.id"],
            name="fk_security_events_target_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["target_session_id"],
            ["iam.auth_sessions.id"],
            name="fk_security_events_target_session_id_auth_sessions",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "target_principal_id",
            "correlation_id",
            "event_type",
            name="uq_security_events_target_correlation_type",
        ),
        sa.CheckConstraint(
            "event_type IN ('SESSION_ISSUED', 'SESSION_LOGOUT', 'SESSION_REVOKED', "
            "'SESSION_REVOKE_ALL', 'PASSWORD_CHANGED', "
            "'CREDENTIAL_REMEDIATION_REQUIRED', 'PRINCIPAL_DISABLED', "
            "'PRINCIPAL_REENABLED')",
            name="event_type",
        ),
        sa.CheckConstraint("source IN ('HTTP', 'SYSTEM', 'MIGRATION')", name="source"),
        sa.CheckConstraint(
            "(event_type = 'SESSION_ISSUED' AND reason IS NULL) OR "
            "(event_type <> 'SESSION_ISSUED' AND reason IS NOT NULL "
            "AND char_length(btrim(reason)) BETWEEN 1 AND 500)",
            name="reason",
        ),
        sa.Index(
            "ix_security_events_target_principal_occurred", "target_principal_id", "occurred_at"
        ),
        sa.Index("ix_security_events_target_session", "target_session_id"),
        sa.Index("ix_security_events_correlation", "correlation_id"),
        {"schema": "iam"},
    )

    event_id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    occurred_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    event_type: Mapped[str] = mapped_column(sa.String(48), nullable=False)
    actor_principal_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    target_principal_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    target_session_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    reason: Mapped[str | None] = mapped_column(sa.String(500))
    correlation_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    source: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    previous_security_epoch: Mapped[int | None] = mapped_column(sa.BigInteger)
    new_security_epoch: Mapped[int | None] = mapped_column(sa.BigInteger)
    previous_principal_version_no: Mapped[int | None] = mapped_column(sa.BigInteger)
    new_principal_version_no: Mapped[int | None] = mapped_column(sa.BigInteger)
    previous_credential_version_no: Mapped[int | None] = mapped_column(sa.BigInteger)
    new_credential_version_no: Mapped[int | None] = mapped_column(sa.BigInteger)
    previous_session_version_no: Mapped[int | None] = mapped_column(sa.BigInteger)
    new_session_version_no: Mapped[int | None] = mapped_column(sa.BigInteger)

    @validates("event_type")
    def validate_event_type(self, _key: str, value: str) -> str:
        if value not in SecurityEventType:
            raise ValueError("invalid security event type")
        return value

    @validates("source")
    def validate_source(self, _key: str, value: str) -> str:
        if value not in SecurityEventSource:
            raise ValueError("invalid security event source")
        return value

    @validates("reason")
    def validate_reason(self, _key: str, value: str | None) -> str | None:
        if value is not None and (not value.strip() or len(value) > 500):
            raise ValueError("invalid security event reason")
        return value
