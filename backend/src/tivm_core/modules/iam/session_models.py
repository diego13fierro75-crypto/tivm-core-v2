"""Modelo global de sesiones opacas autorizado en I1B.2A."""

from datetime import datetime
from enum import StrEnum
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import BYTEA
from sqlalchemy.dialects.postgresql import UUID as PostgreSQLUUID
from sqlalchemy.orm import Mapped, mapped_column, validates

from tivm_core.db.base import Base


class SessionRevokeReason(StrEnum):
    """Motivos irreversibles permitidos para revocar una sesión."""

    LOGOUT = "LOGOUT"
    REPLACED = "REPLACED"
    PASSWORD_CHANGE = "PASSWORD_CHANGE"
    ADMIN = "ADMIN"
    EXPIRED = "EXPIRED"
    PASSWORD_RESET = "PASSWORD_RESET"
    PRINCIPAL_DISABLED = "PRINCIPAL_DISABLED"
    CREDENTIAL_REMEDIATION = "CREDENTIAL_REMEDIATION"
    REVOKE_ONE = "REVOKE_ONE"
    REVOKE_ALL = "REVOKE_ALL"
    SECURITY_UPGRADE = "SECURITY_UPGRADE"


class SessionKind(StrEnum):
    """Modos de sesión mutuamente excluyentes."""

    NORMAL = "NORMAL"
    CREDENTIAL_REMEDIATION = "CREDENTIAL_REMEDIATION"


class AuthSession(Base):
    """Sesión global persistida exclusivamente mediante digests."""

    __tablename__ = "auth_sessions"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_auth_sessions"),
        sa.ForeignKeyConstraint(
            ["principal_id"],
            ["iam.principals.id"],
            name="fk_auth_sessions_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "session_token_digest",
            name="uq_auth_sessions_session_token_digest",
        ),
        sa.CheckConstraint(
            "octet_length(session_token_digest) = 32",
            name="session_token_digest_length",
        ),
        sa.CheckConstraint(
            "octet_length(csrf_token_digest) = 32",
            name="csrf_token_digest_length",
        ),
        sa.CheckConstraint(
            "last_seen_at >= created_at",
            name="last_seen_not_before_created",
        ),
        sa.CheckConstraint(
            "idle_expires_at > last_seen_at",
            name="idle_after_last_seen",
        ),
        sa.CheckConstraint(
            "absolute_expires_at > created_at",
            name="absolute_expires_after_created",
        ),
        sa.CheckConstraint(
            "idle_expires_at <= absolute_expires_at",
            name="idle_not_after_absolute",
        ),
        sa.CheckConstraint(
            "idle_expires_at <= last_seen_at + INTERVAL '30 minutes'",
            name="idle_within_maximum",
        ),
        sa.CheckConstraint(
            "absolute_expires_at <= created_at + INTERVAL '12 hours'",
            name="absolute_within_maximum",
        ),
        sa.CheckConstraint(
            "revoked_at IS NULL OR revoked_at >= created_at",
            name="revoked_not_before_created",
        ),
        sa.CheckConstraint(
            "(revoked_at IS NULL AND revoke_reason IS NULL) OR "
            "(revoked_at IS NOT NULL AND revoke_reason IS NOT NULL)",
            name="revocation_pair",
        ),
        sa.CheckConstraint(
            "revoke_reason IS NULL OR revoke_reason IN "
            "('LOGOUT', 'REPLACED', 'PASSWORD_CHANGE', 'ADMIN', 'EXPIRED', "
            "'PASSWORD_RESET', 'PRINCIPAL_DISABLED', 'CREDENTIAL_REMEDIATION', "
            "'REVOKE_ONE', 'REVOKE_ALL', 'SECURITY_UPGRADE')",
            name="revoke_reason",
        ),
        sa.CheckConstraint(
            "session_kind IN ('NORMAL', 'CREDENTIAL_REMEDIATION')",
            name="session_kind",
        ),
        sa.CheckConstraint("security_epoch_snapshot >= 1", name="security_epoch_snapshot_gte_1"),
        sa.CheckConstraint("version_no >= 1", name="version_no_gte_1"),
        sa.Index("ix_auth_sessions_principal_id", "principal_id"),
        sa.Index("ix_auth_sessions_principal_epoch", "principal_id", "security_epoch_snapshot"),
        sa.Index("ix_auth_sessions_idle_expires_at", "idle_expires_at"),
        sa.Index("ix_auth_sessions_absolute_expires_at", "absolute_expires_at"),
        sa.Index("ix_auth_sessions_revoked_at", "revoked_at"),
        {"schema": "iam"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True),
        server_default=sa.text("uuidv7()"),
        nullable=False,
    )
    principal_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    security_epoch_snapshot: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)
    session_kind: Mapped[str] = mapped_column(
        sa.String(32),
        default=SessionKind.NORMAL.value,
        nullable=False,
    )
    session_token_digest: Mapped[bytes] = mapped_column(BYTEA, nullable=False)
    csrf_token_digest: Mapped[bytes] = mapped_column(BYTEA, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True),
        server_default=sa.text("CURRENT_TIMESTAMP"),
        nullable=False,
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True),
        server_default=sa.text("CURRENT_TIMESTAMP"),
        nullable=False,
    )
    idle_expires_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    absolute_expires_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True), nullable=True)
    revoke_reason: Mapped[str | None] = mapped_column(sa.String(32), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True),
        server_default=sa.text("CURRENT_TIMESTAMP"),
        nullable=False,
    )
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger,
        default=1,
        server_default=sa.text("1"),
        nullable=False,
    )

    @validates("id", "principal_id")
    def validate_immutable_uuid(self, key: str, value: UUID) -> UUID:
        """Valida UUIDs y evita sustituirlos una vez asignados."""
        if not isinstance(value, UUID):
            raise ValueError("invalid session UUID")
        current_value = getattr(self, key, None)
        if current_value is not None and current_value != value:
            raise ValueError("session identity fields are immutable")
        return value

    @validates("session_token_digest", "csrf_token_digest")
    def validate_immutable_digest(self, key: str, value: bytes) -> bytes:
        """Exige digests SHA-256 binarios e inmutables."""
        if not isinstance(value, bytes) or len(value) != 32:
            raise ValueError("invalid session digest")
        current_value = getattr(self, key, None)
        if current_value is not None and current_value != value:
            raise ValueError("session digests are immutable")
        return value

    @validates("created_at", "absolute_expires_at")
    def validate_immutable_datetime(self, key: str, value: datetime) -> datetime:
        """Evita cambiar los límites temporales absolutos de la sesión."""
        if not isinstance(value, datetime) or value.tzinfo is None:
            raise ValueError("invalid session datetime")
        current_value = getattr(self, key, None)
        if current_value is not None and current_value != value:
            raise ValueError("session absolute timestamps are immutable")
        return value

    @validates("revoke_reason")
    def validate_revoke_reason(self, _key: str, value: str | None) -> str | None:
        """Acepta solo motivos explícitos de revocación."""
        if value is not None and value not in SessionRevokeReason:
            raise ValueError("invalid session revoke reason")
        return value

    @validates("session_kind")
    def validate_session_kind(self, _key: str, value: str) -> str:
        """Acepta únicamente clases cerradas de sesión."""
        if value not in SessionKind:
            raise ValueError("invalid session kind")
        return value

    @validates("security_epoch_snapshot")
    def validate_security_epoch_snapshot(self, _key: str, value: int) -> int:
        """Valida el snapshot inmutable del epoch del principal."""
        if value < 1:
            raise ValueError("session security epoch must be at least 1")
        current_value = getattr(self, "security_epoch_snapshot", None)
        if current_value is not None and current_value != value:
            raise ValueError("session security epoch is immutable")
        return value

    @validates("version_no")
    def validate_version_no(self, _key: str, value: int) -> int:
        """Mantiene una versión positiva."""
        if value < 1:
            raise ValueError("session version_no must be at least 1")
        return value
