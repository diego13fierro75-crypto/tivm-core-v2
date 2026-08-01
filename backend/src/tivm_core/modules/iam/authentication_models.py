"""Ledger global de intentos de autenticación para principals existentes."""

from datetime import datetime
from enum import StrEnum
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID as PostgreSQLUUID
from sqlalchemy.orm import Mapped, mapped_column, validates

from tivm_core.db.base import Base


class AuthenticationOutcome(StrEnum):
    """Resultados persistibles de un intento de autenticación."""

    PENDING = "PENDING"
    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"
    LOCKED = "LOCKED"
    DISABLED = "DISABLED"
    NO_CREDENTIAL = "NO_CREDENTIAL"
    STALE_CREDENTIAL = "STALE_CREDENTIAL"


class AuthenticationAttempt(Base):
    """Traza segura sin correo, hashes, contraseñas, tokens ni datos HTTP."""

    __tablename__ = "authentication_attempts"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_authentication_attempts"),
        sa.ForeignKeyConstraint(
            ["principal_id"],
            ["iam.principals.id"],
            name="fk_authentication_attempts_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "outcome IN ('PENDING', 'SUCCESS', 'FAILURE', 'LOCKED', "
            "'DISABLED', 'NO_CREDENTIAL', 'STALE_CREDENTIAL')",
            name="outcome",
        ),
        sa.CheckConstraint(
            "(outcome = 'PENDING' AND finished_at IS NULL) OR "
            "(outcome <> 'PENDING' AND finished_at IS NOT NULL)",
            name="finished_state",
        ),
        sa.CheckConstraint(
            "finished_at IS NULL OR finished_at >= started_at",
            name="finished_not_before_started",
        ),
        sa.CheckConstraint(
            "NOT rehashed OR outcome = 'SUCCESS'",
            name="rehash_requires_success",
        ),
        sa.CheckConstraint(
            "failed_attempts_after IS NULL OR failed_attempts_after >= 0",
            name="failed_attempts_after_nonnegative",
        ),
        sa.CheckConstraint(
            "credential_version_no IS NULL OR credential_version_no >= 1",
            name="credential_version_no_gte_1",
        ),
        sa.CheckConstraint(
            "credential_version_no_after IS NULL OR credential_version_no_after >= 1",
            name="credential_version_no_after_gte_1",
        ),
        sa.CheckConstraint(
            "(credential_present = true AND credential_version_no IS NOT NULL) OR "
            "(credential_present = false AND credential_version_no IS NULL)",
            name="credential_presence",
        ),
        sa.CheckConstraint(
            "outcome = 'SUCCESS' OR last_authenticated_at_after IS NULL",
            name="negative_has_no_last_auth",
        ),
        sa.CheckConstraint(
            "outcome <> 'FAILURE' OR "
            "(credential_present = true AND rehashed = false "
            "AND failed_attempts_after BETWEEN 1 AND 4 "
            "AND locked_until_after IS NULL "
            "AND last_authenticated_at_after IS NULL "
            "AND credential_version_no_after IS NOT NULL)",
            name="failure_state",
        ),
        sa.CheckConstraint(
            "outcome <> 'LOCKED' OR "
            "(credential_present = true AND rehashed = false "
            "AND failed_attempts_after = 5 "
            "AND locked_until_after IS NOT NULL "
            "AND last_authenticated_at_after IS NULL "
            "AND credential_version_no_after IS NOT NULL)",
            name="locked_state",
        ),
        sa.CheckConstraint(
            "outcome <> 'NO_CREDENTIAL' OR "
            "(credential_present = false AND credential_version_no IS NULL "
            "AND credential_version_no_after IS NULL "
            "AND failed_attempts_after IS NULL "
            "AND locked_until_after IS NULL "
            "AND last_authenticated_at_after IS NULL AND rehashed = false)",
            name="no_credential_state",
        ),
        sa.CheckConstraint(
            "outcome <> 'SUCCESS' OR "
            "(credential_present = true AND credential_version_no IS NOT NULL "
            "AND credential_version_no_after IS NOT NULL "
            "AND failed_attempts_after = 0 AND locked_until_after IS NULL "
            "AND last_authenticated_at_after IS NOT NULL)",
            name="success_state",
        ),
        sa.CheckConstraint(
            "outcome <> 'PENDING' OR "
            "(rehashed = false AND failed_attempts_after IS NULL "
            "AND locked_until_after IS NULL AND last_authenticated_at_after IS NULL "
            "AND credential_version_no_after IS NULL)",
            name="pending_has_no_result",
        ),
        sa.Index("ix_authentication_attempts_principal_id", "principal_id"),
        sa.Index("ix_authentication_attempts_started_at", "started_at"),
        sa.Index("ix_authentication_attempts_outcome", "outcome"),
        sa.Index(
            "ix_authentication_attempts_principal_id_started_at",
            "principal_id",
            "started_at",
        ),
        {"schema": "iam"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True),
        server_default=sa.text("uuidv7()"),
        nullable=False,
    )
    principal_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    started_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True),
        server_default=sa.text("CURRENT_TIMESTAMP"),
        nullable=False,
    )
    finished_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True), nullable=True)
    locked_at_start: Mapped[bool] = mapped_column(sa.Boolean, nullable=False)
    credential_present: Mapped[bool] = mapped_column(sa.Boolean, nullable=False)
    credential_version_no: Mapped[int | None] = mapped_column(sa.BigInteger, nullable=True)
    outcome: Mapped[str] = mapped_column(
        sa.String(32),
        default=AuthenticationOutcome.PENDING.value,
        server_default=sa.text("'PENDING'"),
        nullable=False,
    )
    rehashed: Mapped[bool] = mapped_column(
        sa.Boolean,
        default=False,
        server_default=sa.false(),
        nullable=False,
    )
    failed_attempts_after: Mapped[int | None] = mapped_column(sa.Integer, nullable=True)
    locked_until_after: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    last_authenticated_at_after: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    credential_version_no_after: Mapped[int | None] = mapped_column(sa.BigInteger, nullable=True)

    @validates("id", "principal_id")
    def validate_immutable_uuid(self, key: str, value: UUID) -> UUID:
        """Valida y mantiene inmutables las identidades del ledger."""
        if not isinstance(value, UUID):
            raise ValueError("invalid authentication attempt UUID")
        current_value = getattr(self, key, None)
        if current_value is not None and current_value != value:
            raise ValueError("authentication attempt identity fields are immutable")
        return value

    @validates("outcome")
    def validate_outcome(self, _key: str, value: str) -> str:
        """Acepta únicamente resultados explícitos."""
        if value not in AuthenticationOutcome:
            raise ValueError("invalid authentication outcome")
        return value

    @validates("credential_version_no", "credential_version_no_after")
    def validate_credential_version(self, _key: str, value: int | None) -> int | None:
        """Rechaza versiones no positivas cuando existen."""
        if value is not None and value < 1:
            raise ValueError("credential version must be at least 1")
        return value

    @validates("failed_attempts_after")
    def validate_failed_attempts(self, _key: str, value: int | None) -> int | None:
        """Rechaza resultados negativos del contador."""
        if value is not None and value < 0:
            raise ValueError("failed attempts must be nonnegative")
        return value
