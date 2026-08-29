"""Roles tenant, capabilities y auditoría interna de asignaciones."""

from datetime import datetime
from enum import StrEnum
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID as PostgreSQLUUID
from sqlalchemy.orm import Mapped, mapped_column, validates

from tivm_core.db.base import Base


class CapabilityScope(StrEnum):
    TENANT = "TENANT"
    PLATFORM = "PLATFORM"


class CapabilityStatus(StrEnum):
    ACTIVE = "ACTIVE"


class TenantRoleCode(StrEnum):
    OWNER = "OWNER"
    TENANT_ADMIN = "TENANT_ADMIN"
    AUDITOR = "AUDITOR"


class TenantRoleStatus(StrEnum):
    ACTIVE = "ACTIVE"


class MembershipRoleStatus(StrEnum):
    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"


class AuthorizationRoleEventType(StrEnum):
    SYSTEM_ROLES_PROVISIONED = "SYSTEM_ROLES_PROVISIONED"
    ROLE_ASSIGNED = "ROLE_ASSIGNED"
    ROLE_REVOKED = "ROLE_REVOKED"
    ROLE_REASSIGNED = "ROLE_REASSIGNED"


TENANT_CAPABILITY_CODES = (
    "tenant.memberships.read",
    "tenant.memberships.invite",
    "tenant.memberships.activate",
    "tenant.memberships.suspend",
    "tenant.memberships.revoke",
    "tenant.memberships.reinvite",
    "tenant.roles.read",
    "tenant.roles.assign",
    "tenant.roles.revoke",
    "tenant.authorization.audit.read",
    "tenant.owners.manage",
    "assets.read",
    "assets.manage",
    "assets.classify",
    "vulnerabilities.read",
    "vulnerabilities.evidence.read",
    "imports.read",
    "imports.upload",
    "imports.original.download",
    "imports.mapping.manage",
    "imports.publish",
    "imports.reconcile",
)

PLATFORM_CAPABILITY_CODES = (
    "platform.authorization.manage",
    "imports.classification_rules.manage",
)

# Compatibilidad: este nombre sigue representando exclusivamente capabilities tenant.
CAPABILITY_CODES = TENANT_CAPABILITY_CODES
ALL_CAPABILITY_CODES = TENANT_CAPABILITY_CODES + PLATFORM_CAPABILITY_CODES


def _quoted(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{value}'" for value in values)


class Capability(Base):
    __tablename__ = "capabilities"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_capabilities"),
        sa.UniqueConstraint("code", name="uq_capabilities_code"),
        sa.UniqueConstraint("id", "scope", name="uq_capabilities_id_scope"),
        sa.CheckConstraint(
            f"(code IN ({_quoted(ALL_CAPABILITY_CODES)})) IS TRUE",
            name="code_catalog",
        ),
        sa.CheckConstraint(
            "(char_length(code) BETWEEN 3 AND 128 AND code = lower(code) "
            "AND code ~ '^[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)+$') IS TRUE",
            name="code_format",
        ),
        sa.CheckConstraint(
            "(char_length(btrim(description)) BETWEEN 1 AND 500) IS TRUE",
            name="description",
        ),
        sa.CheckConstraint("(scope IN ('TENANT','PLATFORM')) IS TRUE", name="scope"),
        sa.CheckConstraint("(is_system IS TRUE) IS TRUE", name="is_system"),
        sa.CheckConstraint("(status = 'ACTIVE') IS TRUE", name="status"),
        sa.CheckConstraint("(version_no = 1) IS TRUE", name="version_no"),
        sa.CheckConstraint(
            "(updated_at >= created_at) IS TRUE",
            name="updated_not_before_created",
        ),
        {"schema": "iam"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    code: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    description: Mapped[str] = mapped_column(sa.String(500), nullable=False)
    scope: Mapped[str] = mapped_column(
        sa.String(16), default="TENANT", server_default=sa.text("'TENANT'"), nullable=False
    )
    is_system: Mapped[bool] = mapped_column(
        sa.Boolean, default=True, server_default=sa.true(), nullable=False
    )
    status: Mapped[str] = mapped_column(
        sa.String(16), default="ACTIVE", server_default=sa.text("'ACTIVE'"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, default=1, server_default=sa.text("1"), nullable=False
    )

    @validates("id")
    def validate_id(self, _key: str, value: UUID) -> UUID:
        if not isinstance(value, UUID):
            raise ValueError("invalid capability UUID")
        current = getattr(self, "id", None)
        if current is not None and current != value:
            raise ValueError("capability id is immutable")
        return value

    @validates("code")
    def validate_code(self, _key: str, value: str) -> str:
        if value not in ALL_CAPABILITY_CODES:
            raise ValueError("invalid capability code")
        current = getattr(self, "code", None)
        if current is not None and current != value:
            raise ValueError("capability code is immutable")
        return value

    @validates("description")
    def validate_description(self, _key: str, value: str) -> str:
        if not isinstance(value, str) or not value.strip() or len(value) > 500:
            raise ValueError("invalid capability description")
        return value

    @validates("scope")
    def validate_scope(self, _key: str, value: str) -> str:
        if value not in CapabilityScope:
            raise ValueError("invalid capability scope")
        return value

    @validates("status")
    def validate_status(self, _key: str, value: str) -> str:
        if value != CapabilityStatus.ACTIVE:
            raise ValueError("invalid capability status")
        return value

    @validates("version_no")
    def validate_version(self, _key: str, value: int) -> int:
        if value != 1:
            raise ValueError("system capability version must be one")
        return value

    def __repr__(self) -> str:
        return f"Capability(id={self.id!r}, code={self.code!r}, status={self.status!r})"


class TenantRole(Base):
    __tablename__ = "tenant_roles"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_tenant_roles"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_tenant_roles_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("tenant_id", "code", name="uq_tenant_roles_tenant_id_code"),
        sa.UniqueConstraint("id", "tenant_id", name="uq_tenant_roles_id_tenant_id"),
        sa.CheckConstraint(
            "(code IN ('OWNER','TENANT_ADMIN','AUDITOR')) IS TRUE",
            name="code",
        ),
        sa.CheckConstraint(
            "(char_length(btrim(display_name)) BETWEEN 1 AND 100) IS TRUE",
            name="display_name",
        ),
        sa.CheckConstraint(
            "(char_length(btrim(description)) BETWEEN 1 AND 500) IS TRUE",
            name="description",
        ),
        sa.CheckConstraint("(is_system IS TRUE) IS TRUE", name="is_system"),
        sa.CheckConstraint("(status = 'ACTIVE') IS TRUE", name="status"),
        sa.CheckConstraint("(version_no = 1) IS TRUE", name="version_no"),
        sa.CheckConstraint(
            "(updated_at >= created_at) IS TRUE",
            name="updated_not_before_created",
        ),
        sa.Index("ix_tenant_roles_tenant_id_status", "tenant_id", "status"),
        {"schema": "iam"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    code: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    display_name: Mapped[str] = mapped_column(sa.String(100), nullable=False)
    description: Mapped[str] = mapped_column(sa.String(500), nullable=False)
    is_system: Mapped[bool] = mapped_column(
        sa.Boolean, default=True, server_default=sa.true(), nullable=False
    )
    status: Mapped[str] = mapped_column(
        sa.String(16), default="ACTIVE", server_default=sa.text("'ACTIVE'"), nullable=False
    )
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, default=1, server_default=sa.text("1"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )

    @validates("id", "tenant_id")
    def validate_uuid(self, key: str, value: UUID) -> UUID:
        if not isinstance(value, UUID):
            raise ValueError("invalid tenant role UUID")
        current = getattr(self, key, None)
        if current is not None and current != value:
            raise ValueError("tenant role identity is immutable")
        return value

    @validates("code")
    def validate_code(self, _key: str, value: str) -> str:
        if value not in TenantRoleCode:
            raise ValueError("invalid tenant role code")
        current = getattr(self, "code", None)
        if current is not None and current != value:
            raise ValueError("tenant role code is immutable")
        return value

    @validates("display_name")
    def validate_display_name(self, _key: str, value: str) -> str:
        if not isinstance(value, str) or not value.strip() or len(value) > 100:
            raise ValueError("invalid tenant role display name")
        return value

    @validates("description")
    def validate_description(self, _key: str, value: str) -> str:
        if not isinstance(value, str) or not value.strip() or len(value) > 500:
            raise ValueError("invalid tenant role description")
        return value

    @validates("status")
    def validate_status(self, _key: str, value: str) -> str:
        if value != TenantRoleStatus.ACTIVE:
            raise ValueError("invalid tenant role status")
        return value

    @validates("version_no")
    def validate_version(self, _key: str, value: int) -> int:
        if value != 1:
            raise ValueError("system tenant role version must be one")
        return value

    def __repr__(self) -> str:
        return f"TenantRole(id={self.id!r}, code={self.code!r}, status={self.status!r})"


class TenantRoleCapability(Base):
    __tablename__ = "tenant_role_capabilities"
    __table_args__ = (
        sa.PrimaryKeyConstraint(
            "tenant_id", "role_id", "capability_id", name="pk_tenant_role_capabilities"
        ),
        sa.ForeignKeyConstraint(
            ["role_id", "tenant_id"],
            ["iam.tenant_roles.id", "iam.tenant_roles.tenant_id"],
            name="fk_tenant_role_caps_role_tenant_roles",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["capability_id", "capability_scope"],
            ["iam.capabilities.id", "iam.capabilities.scope"],
            name="fk_tenant_role_caps_capability_capabilities",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint("capability_scope = 'TENANT'", name="capability_scope"),
        sa.ForeignKeyConstraint(
            ["created_by_principal_id"],
            ["iam.principals.id"],
            name="fk_tenant_role_caps_created_by_principals",
            ondelete="RESTRICT",
        ),
        sa.Index("ix_tenant_role_caps_capability_id", "capability_id"),
        {"schema": "iam"},
    )

    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    role_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    capability_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    capability_scope: Mapped[str] = mapped_column(
        sa.String(16), default="TENANT", server_default=sa.text("'TENANT'"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    created_by_principal_id: Mapped[UUID | None] = mapped_column(
        PostgreSQLUUID(as_uuid=True), nullable=True
    )

    @validates("tenant_id", "role_id", "capability_id", "created_by_principal_id")
    def validate_uuid(self, _key: str, value: UUID | None) -> UUID | None:
        if value is not None and not isinstance(value, UUID):
            raise ValueError("invalid tenant role capability UUID")
        return value

    def __repr__(self) -> str:
        return (
            "TenantRoleCapability("
            f"tenant_id={self.tenant_id!r}, role_id={self.role_id!r}, "
            f"capability_id={self.capability_id!r})"
        )


class MembershipRole(Base):
    __tablename__ = "membership_roles"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_membership_roles"),
        sa.ForeignKeyConstraint(
            ["membership_id", "tenant_id"],
            ["iam.memberships.id", "iam.memberships.tenant_id"],
            name="fk_membership_roles_membership_tenant_memberships",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["role_id", "tenant_id"],
            ["iam.tenant_roles.id", "iam.tenant_roles.tenant_id"],
            name="fk_membership_roles_role_tenant_tenant_roles",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["assigned_by_principal_id"],
            ["iam.principals.id"],
            name="fk_membership_roles_assigned_by_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["revoked_by_principal_id"],
            ["iam.principals.id"],
            name="fk_membership_roles_revoked_by_principals",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "membership_id", "role_id", name="uq_membership_roles_membership_id_role_id"
        ),
        sa.UniqueConstraint(
            "id",
            "membership_id",
            "role_id",
            "tenant_id",
            name="uq_membership_roles_event_identity",
        ),
        sa.CheckConstraint("(status IN ('ACTIVE','REVOKED')) IS TRUE", name="status"),
        sa.CheckConstraint("(version_no >= 1) IS TRUE", name="version_no"),
        sa.CheckConstraint(
            "(revoke_reason IS NULL OR "
            "char_length(btrim(revoke_reason)) BETWEEN 1 AND 500) IS TRUE",
            name="revoke_reason",
        ),
        sa.CheckConstraint(
            "(assigned_at >= created_at) IS TRUE", name="assigned_not_before_created"
        ),
        sa.CheckConstraint("(updated_at >= created_at) IS TRUE", name="updated_not_before_created"),
        sa.CheckConstraint(
            "(revoked_at IS NULL OR revoked_at >= assigned_at) IS TRUE",
            name="revoked_not_before_assigned",
        ),
        sa.CheckConstraint(
            "(CASE status WHEN 'ACTIVE' THEN "
            "assigned_at IS NOT NULL AND revoked_at IS NULL "
            "AND revoked_by_principal_id IS NULL AND revoke_reason IS NULL "
            "WHEN 'REVOKED' THEN assigned_at IS NOT NULL AND revoked_at IS NOT NULL "
            "AND revoke_reason IS NOT NULL "
            "AND char_length(btrim(revoke_reason)) BETWEEN 1 AND 500 "
            "ELSE FALSE END) IS TRUE",
            name="state",
        ),
        sa.Index("ix_membership_roles_membership_id_status", "membership_id", "status"),
        sa.Index(
            "ix_membership_roles_tenant_id_role_id_status",
            "tenant_id",
            "role_id",
            "status",
        ),
        {"schema": "iam"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    membership_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    role_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    status: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    assigned_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True), nullable=True)
    assigned_by_principal_id: Mapped[UUID | None] = mapped_column(
        PostgreSQLUUID(as_uuid=True), nullable=True
    )
    revoked_by_principal_id: Mapped[UUID | None] = mapped_column(
        PostgreSQLUUID(as_uuid=True), nullable=True
    )
    revoke_reason: Mapped[str | None] = mapped_column(sa.String(500), nullable=True)
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, default=1, server_default=sa.text("1"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )

    @validates("status")
    def validate_status(self, _key: str, value: str) -> str:
        if value not in MembershipRoleStatus:
            raise ValueError("invalid membership role status")
        return value

    @validates(
        "id",
        "membership_id",
        "tenant_id",
        "role_id",
        "assigned_by_principal_id",
        "revoked_by_principal_id",
    )
    def validate_uuid(self, _key: str, value: UUID | None) -> UUID | None:
        if value is not None and not isinstance(value, UUID):
            raise ValueError("invalid membership role UUID")
        return value

    @validates("version_no")
    def validate_version(self, _key: str, value: int) -> int:
        if value < 1:
            raise ValueError("membership role version must be at least one")
        return value

    @validates("revoke_reason")
    def validate_reason(self, _key: str, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip()
        if not normalized or len(normalized) > 500:
            raise ValueError("invalid membership role reason")
        return normalized

    def validate_state(self) -> "MembershipRole":
        if self.status == MembershipRoleStatus.ACTIVE:
            if (
                self.assigned_at is None
                or self.revoked_at is not None
                or self.revoked_by_principal_id is not None
                or self.revoke_reason is not None
            ):
                raise ValueError("invalid active membership role state")
        elif self.status == MembershipRoleStatus.REVOKED:
            if self.assigned_at is None or self.revoked_at is None or not self.revoke_reason:
                raise ValueError("invalid revoked membership role state")
        else:
            raise ValueError("invalid membership role state")
        return self

    def __repr__(self) -> str:
        return (
            f"MembershipRole(id={self.id!r}, status={self.status!r}, "
            f"version_no={self.version_no!r})"
        )


class AuthorizationRoleEvent(Base):
    __tablename__ = "authorization_role_events"
    __table_args__ = (
        sa.PrimaryKeyConstraint("event_id", name="pk_authorization_role_events"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_auth_role_events_tenant_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["actor_principal_id"],
            ["iam.principals.id"],
            name="fk_auth_role_events_actor_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["assignment_id", "membership_id", "role_id", "tenant_id"],
            [
                "iam.membership_roles.id",
                "iam.membership_roles.membership_id",
                "iam.membership_roles.role_id",
                "iam.membership_roles.tenant_id",
            ],
            name="fk_auth_role_events_assignment_identity",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("correlation_id", name="uq_authorization_role_events_correlation_id"),
        sa.CheckConstraint(
            "(event_type IN ('SYSTEM_ROLES_PROVISIONED','ROLE_ASSIGNED',"
            "'ROLE_REVOKED','ROLE_REASSIGNED')) IS TRUE",
            name="event_type",
        ),
        sa.CheckConstraint("(source IN ('BOOTSTRAP','MIGRATION','SYSTEM')) IS TRUE", name="source"),
        sa.CheckConstraint("(char_length(btrim(reason)) BETWEEN 1 AND 500) IS TRUE", name="reason"),
        sa.CheckConstraint(
            "((previous_assignment_status IS NULL OR "
            "previous_assignment_status IN ('ACTIVE','REVOKED')) AND "
            "(new_assignment_status IS NULL OR "
            "new_assignment_status IN ('ACTIVE','REVOKED'))) IS TRUE",
            name="assignment_statuses",
        ),
        sa.CheckConstraint(
            "(((event_type = 'SYSTEM_ROLES_PROVISIONED') "
            "AND membership_id IS NULL AND role_id IS NULL AND assignment_id IS NULL) OR "
            "((event_type IN ('ROLE_ASSIGNED','ROLE_REVOKED','ROLE_REASSIGNED')) "
            "AND membership_id IS NOT NULL AND role_id IS NOT NULL "
            "AND assignment_id IS NOT NULL)) IS TRUE",
            name="event_family",
        ),
        sa.CheckConstraint(
            "(((event_type = 'SYSTEM_ROLES_PROVISIONED') "
            "AND previous_assignment_version IS NULL AND new_assignment_version IS NULL "
            "AND previous_membership_version IS NULL AND new_membership_version IS NULL "
            "AND previous_authorization_version IS NULL "
            "AND new_authorization_version IS NULL) OR "
            "((event_type = 'ROLE_ASSIGNED') "
            "AND previous_assignment_version IS NULL AND new_assignment_version = 1 "
            "AND previous_membership_version IS NOT NULL "
            "AND previous_membership_version >= 1 "
            "AND new_membership_version = previous_membership_version + 1 "
            "AND previous_authorization_version IS NOT NULL "
            "AND previous_authorization_version >= 1 "
            "AND new_authorization_version = previous_authorization_version + 1) OR "
            "((event_type IN ('ROLE_REVOKED','ROLE_REASSIGNED')) "
            "AND previous_assignment_version IS NOT NULL "
            "AND previous_assignment_version >= 1 "
            "AND new_assignment_version = previous_assignment_version + 1 "
            "AND previous_membership_version IS NOT NULL "
            "AND previous_membership_version >= 1 "
            "AND new_membership_version = previous_membership_version + 1 "
            "AND previous_authorization_version IS NOT NULL "
            "AND previous_authorization_version >= 1 "
            "AND new_authorization_version = previous_authorization_version + 1)) IS TRUE",
            name="version_values",
        ),
        sa.CheckConstraint(
            "(CASE event_type WHEN 'SYSTEM_ROLES_PROVISIONED' THEN "
            "previous_assignment_status IS NULL AND new_assignment_status IS NULL "
            "WHEN 'ROLE_ASSIGNED' THEN previous_assignment_status IS NULL "
            "AND new_assignment_status = 'ACTIVE' "
            "WHEN 'ROLE_REVOKED' THEN previous_assignment_status = 'ACTIVE' "
            "AND new_assignment_status = 'REVOKED' "
            "WHEN 'ROLE_REASSIGNED' THEN previous_assignment_status = 'REVOKED' "
            "AND new_assignment_status = 'ACTIVE' ELSE FALSE END) IS TRUE",
            name="event_transition",
        ),
        sa.Index("ix_auth_role_events_tenant_occurred", "tenant_id", "occurred_at"),
        sa.Index("ix_auth_role_events_membership_occurred", "membership_id", "occurred_at"),
        sa.Index("ix_auth_role_events_role_occurred", "role_id", "occurred_at"),
        sa.Index("ix_auth_role_events_assignment_occurred", "assignment_id", "occurred_at"),
        sa.Index("ix_auth_role_events_actor_occurred", "actor_principal_id", "occurred_at"),
        sa.Index(
            "uq_auth_role_events_system_provisioned_tenant",
            "tenant_id",
            unique=True,
            postgresql_where=sa.text("event_type = 'SYSTEM_ROLES_PROVISIONED'"),
        ),
        {"schema": "iam"},
    )

    event_id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    occurred_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    actor_principal_id: Mapped[UUID | None] = mapped_column(
        PostgreSQLUUID(as_uuid=True), nullable=True
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    membership_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=True)
    role_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=True)
    assignment_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=True)
    event_type: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    reason: Mapped[str] = mapped_column(sa.String(500), nullable=False)
    previous_assignment_status: Mapped[str | None] = mapped_column(sa.String(16), nullable=True)
    new_assignment_status: Mapped[str | None] = mapped_column(sa.String(16), nullable=True)
    previous_assignment_version: Mapped[int | None] = mapped_column(sa.BigInteger, nullable=True)
    new_assignment_version: Mapped[int | None] = mapped_column(sa.BigInteger, nullable=True)
    previous_membership_version: Mapped[int | None] = mapped_column(sa.BigInteger, nullable=True)
    new_membership_version: Mapped[int | None] = mapped_column(sa.BigInteger, nullable=True)
    previous_authorization_version: Mapped[int | None] = mapped_column(sa.BigInteger, nullable=True)
    new_authorization_version: Mapped[int | None] = mapped_column(sa.BigInteger, nullable=True)
    correlation_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    source: Mapped[str] = mapped_column(sa.String(16), nullable=False)

    @validates("event_type")
    def validate_event_type(self, _key: str, value: str) -> str:
        if value not in AuthorizationRoleEventType:
            raise ValueError("invalid authorization role event type")
        return value

    @validates("source")
    def validate_source(self, _key: str, value: str) -> str:
        if value not in {"BOOTSTRAP", "MIGRATION", "SYSTEM"}:
            raise ValueError("invalid authorization role event source")
        return value

    @validates("reason")
    def validate_reason(self, _key: str, value: str) -> str:
        normalized = value.strip()
        if not normalized or len(normalized) > 500:
            raise ValueError("invalid authorization role event reason")
        return normalized

    def __repr__(self) -> str:
        return (
            f"AuthorizationRoleEvent(event_id={self.event_id!r}, "
            f"event_type={self.event_type!r}, occurred_at={self.occurred_at!r})"
        )
