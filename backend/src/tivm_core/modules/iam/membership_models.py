"""Memberships tenant y auditoría base de autorización."""

from datetime import datetime
from enum import StrEnum
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID as PostgreSQLUUID
from sqlalchemy.orm import Mapped, mapped_column, validates

from tivm_core.db.base import Base


class MembershipStatus(StrEnum):
    """Estados persistibles del ciclo de vida de una membership."""

    INVITED = "INVITED"
    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    REVOKED = "REVOKED"


class AuthorizationEventType(StrEnum):
    """Hechos funcionales persistibles en el ledger append-only."""

    MEMBERSHIP_INVITED = "MEMBERSHIP_INVITED"
    MEMBERSHIP_ACTIVATED = "MEMBERSHIP_ACTIVATED"
    MEMBERSHIP_SUSPENDED = "MEMBERSHIP_SUSPENDED"
    MEMBERSHIP_REACTIVATED = "MEMBERSHIP_REACTIVATED"
    MEMBERSHIP_REVOKED = "MEMBERSHIP_REVOKED"
    MEMBERSHIP_REINVITED = "MEMBERSHIP_REINVITED"


class AuthorizationEventSource(StrEnum):
    """Orígenes internos autorizados durante I1C.1."""

    BOOTSTRAP = "BOOTSTRAP"
    MIGRATION = "MIGRATION"
    SYSTEM = "SYSTEM"


class Membership(Base):
    """Relación durable y única entre una identidad global y un tenant."""

    __tablename__ = "memberships"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_memberships"),
        sa.ForeignKeyConstraint(
            ["principal_id"],
            ["iam.principals.id"],
            name="fk_memberships_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_memberships_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_principal_id"],
            ["iam.principals.id"],
            name="fk_memberships_created_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["updated_by_principal_id"],
            ["iam.principals.id"],
            name="fk_memberships_updated_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["revoked_by_principal_id"],
            ["iam.principals.id"],
            name="fk_memberships_revoked_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "principal_id",
            "tenant_id",
            name="uq_memberships_principal_id_tenant_id",
        ),
        sa.UniqueConstraint("id", "tenant_id", name="uq_memberships_id_tenant_id"),
        sa.CheckConstraint(
            "status IN ('INVITED', 'ACTIVE', 'SUSPENDED', 'REVOKED')",
            name="status",
        ),
        sa.CheckConstraint("version_no >= 1", name="version_no_gte_1"),
        sa.CheckConstraint(
            "authorization_version >= 1",
            name="authorization_version_gte_1",
        ),
        sa.CheckConstraint(
            "updated_at >= created_at",
            name="updated_not_before_created",
        ),
        sa.CheckConstraint(
            "revoke_reason IS NULL OR char_length(btrim(revoke_reason)) BETWEEN 1 AND 500",
            name="revoke_reason",
        ),
        sa.CheckConstraint(
            "status <> 'INVITED' OR "
            "(invited_at IS NOT NULL AND activated_at IS NULL "
            "AND suspended_at IS NULL AND revoked_at IS NULL "
            "AND revoked_by_principal_id IS NULL AND revoke_reason IS NULL)",
            name="invited_state",
        ),
        sa.CheckConstraint(
            "status <> 'ACTIVE' OR "
            "(invited_at IS NOT NULL AND activated_at IS NOT NULL "
            "AND suspended_at IS NULL AND revoked_at IS NULL "
            "AND revoked_by_principal_id IS NULL AND revoke_reason IS NULL)",
            name="active_state",
        ),
        sa.CheckConstraint(
            "status <> 'SUSPENDED' OR "
            "(invited_at IS NOT NULL AND activated_at IS NOT NULL "
            "AND suspended_at IS NOT NULL AND revoked_at IS NULL "
            "AND revoked_by_principal_id IS NULL AND revoke_reason IS NULL)",
            name="suspended_state",
        ),
        sa.CheckConstraint(
            "status <> 'REVOKED' OR "
            "(invited_at IS NOT NULL AND suspended_at IS NULL "
            "AND revoked_at IS NOT NULL AND revoke_reason IS NOT NULL "
            "AND char_length(btrim(revoke_reason)) BETWEEN 1 AND 500)",
            name="revoked_state",
        ),
        sa.CheckConstraint(
            "activated_at IS NULL OR activated_at >= invited_at",
            name="activated_not_before_invited",
        ),
        sa.CheckConstraint(
            "suspended_at IS NULL OR suspended_at >= activated_at",
            name="suspended_not_before_activated",
        ),
        sa.CheckConstraint(
            "revoked_at IS NULL OR revoked_at >= invited_at",
            name="revoked_not_before_invited",
        ),
        sa.CheckConstraint(
            "revoked_at IS NULL OR activated_at IS NULL OR revoked_at >= activated_at",
            name="revoked_not_before_activated",
        ),
        sa.CheckConstraint(
            "status = 'REVOKED' OR (revoked_by_principal_id IS NULL AND revoke_reason IS NULL)",
            name="non_revoked_has_no_revocation",
        ),
        sa.Index("ix_memberships_principal_id_status", "principal_id", "status"),
        sa.Index("ix_memberships_tenant_id_status", "tenant_id", "status"),
        {"schema": "iam"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True),
        server_default=sa.text("uuidv7()"),
        nullable=False,
    )
    principal_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    status: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    authorization_version: Mapped[int] = mapped_column(
        sa.BigInteger,
        default=1,
        server_default=sa.text("1"),
        nullable=False,
    )
    invited_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    activated_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True), nullable=True)
    suspended_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True),
        server_default=sa.text("CURRENT_TIMESTAMP"),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True),
        server_default=sa.text("CURRENT_TIMESTAMP"),
        nullable=False,
    )
    created_by_principal_id: Mapped[UUID | None] = mapped_column(
        PostgreSQLUUID(as_uuid=True), nullable=True
    )
    updated_by_principal_id: Mapped[UUID | None] = mapped_column(
        PostgreSQLUUID(as_uuid=True), nullable=True
    )
    revoked_by_principal_id: Mapped[UUID | None] = mapped_column(
        PostgreSQLUUID(as_uuid=True), nullable=True
    )
    revoke_reason: Mapped[str | None] = mapped_column(sa.String(500), nullable=True)
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger,
        default=1,
        server_default=sa.text("1"),
        nullable=False,
    )

    @validates(
        "id",
        "principal_id",
        "tenant_id",
        "created_by_principal_id",
        "updated_by_principal_id",
        "revoked_by_principal_id",
    )
    def validate_uuid(self, key: str, value: UUID | None) -> UUID | None:
        """Valida UUIDs y evita sustituir identidades ya asignadas."""
        if value is not None and not isinstance(value, UUID):
            raise ValueError("invalid membership UUID")
        current_value = getattr(self, key, None)
        if (
            current_value is not None
            and current_value != value
            and key
            in {
                "id",
                "principal_id",
                "tenant_id",
            }
        ):
            raise ValueError("membership identity fields are immutable")
        return value

    @validates("status")
    def validate_status(self, _key: str, value: str) -> str:
        if value not in MembershipStatus:
            raise ValueError("invalid membership status")
        return value

    @validates("version_no", "authorization_version")
    def validate_version(self, _key: str, value: int) -> int:
        if value < 1:
            raise ValueError("membership version must be at least 1")
        return value

    @validates("revoke_reason")
    def validate_revoke_reason(self, _key: str, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip()
        if not normalized or len(normalized) > 500:
            raise ValueError("invalid membership revoke reason")
        return normalized

    @validates(
        "invited_at",
        "activated_at",
        "suspended_at",
        "revoked_at",
        "created_at",
        "updated_at",
    )
    def validate_timestamp(self, _key: str, value: datetime | None) -> datetime | None:
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("membership timestamps must be timezone-aware")
        return value

    def __repr__(self) -> str:
        """Representación deliberadamente limitada y sin datos de auditoría."""
        return (
            f"Membership(id={self.id!r}, status={self.status!r}, "
            f"version_no={self.version_no!r}, "
            f"authorization_version={self.authorization_version!r})"
        )


class AuthorizationEvent(Base):
    """Hecho inmutable de lifecycle, sin metadata o datos HTTP."""

    __tablename__ = "authorization_events"
    __table_args__ = (
        sa.PrimaryKeyConstraint("event_id", name="pk_authorization_events"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_authorization_events_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["membership_id", "tenant_id"],
            ["iam.memberships.id", "iam.memberships.tenant_id"],
            name="fk_authorization_events_membership_id_tenant_id_memberships",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["actor_principal_id"],
            ["iam.principals.id"],
            name="fk_authorization_events_actor_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("correlation_id", name="uq_authorization_events_correlation_id"),
        sa.CheckConstraint(
            "event_type IN ('MEMBERSHIP_INVITED', 'MEMBERSHIP_ACTIVATED', "
            "'MEMBERSHIP_SUSPENDED', 'MEMBERSHIP_REACTIVATED', "
            "'MEMBERSHIP_REVOKED', 'MEMBERSHIP_REINVITED')",
            name="event_type",
        ),
        sa.CheckConstraint(
            "source IN ('BOOTSTRAP', 'MIGRATION', 'SYSTEM')",
            name="source",
        ),
        sa.CheckConstraint(
            "char_length(btrim(reason)) BETWEEN 1 AND 500",
            name="reason",
        ),
        sa.CheckConstraint(
            "previous_status IS NULL OR "
            "previous_status IN ('INVITED', 'ACTIVE', 'SUSPENDED', 'REVOKED')",
            name="previous_status",
        ),
        sa.CheckConstraint(
            "new_status IN ('INVITED', 'ACTIVE', 'SUSPENDED', 'REVOKED')",
            name="new_status",
        ),
        sa.CheckConstraint("new_version_no >= 1", name="new_version_no_gte_1"),
        sa.CheckConstraint(
            "new_authorization_version >= 1",
            name="new_authorization_version_gte_1",
        ),
        sa.CheckConstraint(
            "((previous_version_no IS NULL "
            "AND previous_authorization_version IS NULL) OR "
            "(previous_version_no IS NOT NULL AND previous_version_no >= 1 "
            "AND previous_authorization_version IS NOT NULL "
            "AND previous_authorization_version >= 1)) IS TRUE",
            name="previous_versions_pair",
        ),
        sa.CheckConstraint(
            "((event_type = 'MEMBERSHIP_INVITED' "
            "AND previous_version_no IS NULL "
            "AND previous_authorization_version IS NULL "
            "AND new_version_no = 1 AND new_authorization_version = 1) OR "
            "(event_type <> 'MEMBERSHIP_INVITED' "
            "AND previous_version_no IS NOT NULL "
            "AND previous_authorization_version IS NOT NULL "
            "AND new_version_no = previous_version_no + 1 "
            "AND new_authorization_version = previous_authorization_version + 1)) IS TRUE",
            name="version_progression",
        ),
        sa.CheckConstraint(
            "(CASE event_type "
            "WHEN 'MEMBERSHIP_INVITED' THEN "
            "previous_status IS NULL AND new_status = 'INVITED' "
            "WHEN 'MEMBERSHIP_ACTIVATED' THEN "
            "previous_status IS NOT NULL "
            "AND previous_status = 'INVITED' AND new_status = 'ACTIVE' "
            "WHEN 'MEMBERSHIP_SUSPENDED' THEN "
            "previous_status IS NOT NULL "
            "AND previous_status = 'ACTIVE' AND new_status = 'SUSPENDED' "
            "WHEN 'MEMBERSHIP_REACTIVATED' THEN "
            "previous_status IS NOT NULL "
            "AND previous_status = 'SUSPENDED' AND new_status = 'ACTIVE' "
            "WHEN 'MEMBERSHIP_REVOKED' THEN "
            "previous_status IS NOT NULL "
            "AND previous_status IN ('INVITED', 'ACTIVE', 'SUSPENDED') "
            "AND new_status = 'REVOKED' "
            "WHEN 'MEMBERSHIP_REINVITED' THEN "
            "previous_status IS NOT NULL "
            "AND previous_status = 'REVOKED' AND new_status = 'INVITED' "
            "ELSE FALSE END) IS TRUE",
            name="event_transition",
        ),
        sa.Index(
            "ix_authorization_events_membership_id_occurred_at",
            "membership_id",
            "occurred_at",
        ),
        sa.Index(
            "ix_authorization_events_tenant_id_occurred_at",
            "tenant_id",
            "occurred_at",
        ),
        sa.Index(
            "ix_authorization_events_actor_principal_id_occurred_at",
            "actor_principal_id",
            "occurred_at",
        ),
        {"schema": "iam"},
    )

    event_id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True),
        server_default=sa.text("uuidv7()"),
        nullable=False,
    )
    occurred_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True),
        server_default=sa.text("CURRENT_TIMESTAMP"),
        nullable=False,
    )
    actor_principal_id: Mapped[UUID | None] = mapped_column(
        PostgreSQLUUID(as_uuid=True), nullable=True
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    membership_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    event_type: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    reason: Mapped[str] = mapped_column(sa.String(500), nullable=False)
    previous_status: Mapped[str | None] = mapped_column(sa.String(16), nullable=True)
    new_status: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    previous_version_no: Mapped[int | None] = mapped_column(sa.BigInteger, nullable=True)
    new_version_no: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)
    previous_authorization_version: Mapped[int | None] = mapped_column(sa.BigInteger, nullable=True)
    new_authorization_version: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)
    correlation_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    source: Mapped[str] = mapped_column(sa.String(16), nullable=False)

    @validates(
        "event_id",
        "actor_principal_id",
        "tenant_id",
        "membership_id",
        "correlation_id",
    )
    def validate_uuid(self, key: str, value: UUID | None) -> UUID | None:
        if value is not None and not isinstance(value, UUID):
            raise ValueError("invalid authorization event UUID")
        current_value = getattr(self, key, None)
        if current_value is not None and current_value != value:
            raise ValueError("authorization event fields are immutable")
        return value

    @validates("event_type")
    def validate_event_type(self, _key: str, value: str) -> str:
        if value not in AuthorizationEventType:
            raise ValueError("invalid authorization event type")
        return value

    @validates("source")
    def validate_source(self, _key: str, value: str) -> str:
        if value not in AuthorizationEventSource:
            raise ValueError("invalid authorization event source")
        return value

    @validates("previous_status", "new_status")
    def validate_status(self, _key: str, value: str | None) -> str | None:
        if value is not None and value not in MembershipStatus:
            raise ValueError("invalid authorization event status")
        return value

    @validates("reason")
    def validate_reason(self, _key: str, value: str) -> str:
        normalized = value.strip()
        if not normalized or len(normalized) > 500:
            raise ValueError("invalid authorization event reason")
        return normalized

    @validates(
        "previous_version_no",
        "new_version_no",
        "previous_authorization_version",
        "new_authorization_version",
    )
    def validate_version(self, _key: str, value: int | None) -> int | None:
        if value is not None and value < 1:
            raise ValueError("authorization event version must be at least 1")
        return value

    @validates("occurred_at")
    def validate_occurred_at(self, _key: str, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("authorization event timestamp must be timezone-aware")
        current_value = getattr(self, "occurred_at", None)
        if current_value is not None and current_value != value:
            raise ValueError("authorization event fields are immutable")
        return value

    def __repr__(self) -> str:
        """Representación sin razón, correlación ni actor."""
        return (
            f"AuthorizationEvent(event_id={self.event_id!r}, "
            f"event_type={self.event_type!r}, new_status={self.new_status!r}, "
            f"new_version_no={self.new_version_no!r}, "
            f"new_authorization_version={self.new_authorization_version!r})"
        )
