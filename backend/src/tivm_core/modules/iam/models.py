"""Modelos de identidad y acceso autorizados hasta I1B.1."""

import re
from datetime import datetime
from enum import StrEnum
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.dialects.postgresql import UUID as PostgreSQLUUID
from sqlalchemy.orm import Mapped, mapped_column, validates

from tivm_core.db.base import Base

SLUG_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]*[a-z0-9]$")


class TenantStatus(StrEnum):
    """Estados de ciclo de vida permitidos para un tenant."""

    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    ARCHIVED = "ARCHIVED"


class PrincipalStatus(StrEnum):
    """Estados permitidos para un principal humano global."""

    ACTIVE = "ACTIVE"
    DISABLED = "DISABLED"


class PlatformRole(StrEnum):
    NONE = "NONE"
    PLATFORM_ADMIN = "PLATFORM_ADMIN"


class Tenant(Base):
    """Cliente operativo canónico y raíz técnica de aislamiento de TIVM Core v2."""

    __tablename__ = "tenants"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_tenants"),
        sa.UniqueConstraint("slug", name="uq_tenants_slug"),
        sa.CheckConstraint(
            "char_length(slug) BETWEEN 3 AND 63 "
            "AND slug = lower(slug) "
            "AND slug ~ '^[a-z0-9][a-z0-9-]*[a-z0-9]$'",
            name="slug_format",
        ),
        sa.CheckConstraint(
            "char_length(btrim(display_name)) BETWEEN 1 AND 200",
            name="display_name_nonempty",
        ),
        sa.CheckConstraint(
            "status IN ('ACTIVE', 'SUSPENDED', 'ARCHIVED')",
            name="status",
        ),
        sa.CheckConstraint("version_no >= 1", name="version_no_gte_1"),
        {"schema": "iam"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True),
        server_default=sa.text("uuidv7()"),
        nullable=False,
    )
    slug: Mapped[str] = mapped_column(sa.String(63), nullable=False)
    display_name: Mapped[str] = mapped_column(sa.String(200), nullable=False)
    legal_name: Mapped[str | None] = mapped_column(sa.String(250), nullable=True)
    status: Mapped[str] = mapped_column(
        sa.String(16),
        default=TenantStatus.ACTIVE.value,
        server_default=sa.text("'ACTIVE'"),
        nullable=False,
    )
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
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger,
        default=1,
        server_default=sa.text("1"),
        nullable=False,
    )

    @validates("id")
    def validate_immutable_id(self, _key: str, value: UUID) -> UUID:
        """Impide sustituir un identificador ya asignado."""
        current_value = getattr(self, "id", None)
        if current_value is not None and current_value != value:
            raise ValueError("tenant id is immutable")
        return value

    @validates("slug")
    def validate_slug(self, _key: str, value: str) -> str:
        """Normaliza y valida el identificador legible."""
        normalized = value.lower()
        if not 3 <= len(normalized) <= 63 or SLUG_PATTERN.fullmatch(normalized) is None:
            raise ValueError("invalid tenant slug")
        return normalized

    @validates("display_name")
    def validate_display_name(self, _key: str, value: str) -> str:
        """Rechaza nombres visibles vacíos o demasiado largos."""
        if not value.strip() or len(value) > 200:
            raise ValueError("invalid tenant display name")
        return value

    @validates("legal_name")
    def validate_legal_name(self, _key: str, value: str | None) -> str | None:
        """Limita el nombre legal opcional."""
        if value is not None and len(value) > 250:
            raise ValueError("invalid tenant legal name")
        return value

    @validates("status")
    def validate_status(self, _key: str, value: str) -> str:
        """Acepta únicamente estados explícitos."""
        if value not in TenantStatus:
            raise ValueError("invalid tenant status")
        return value

    @validates("version_no")
    def validate_version_no(self, _key: str, value: int) -> int:
        """Mantiene una versión positiva."""
        if value < 1:
            raise ValueError("tenant version_no must be at least 1")
        return value


class Principal(Base):
    """Identidad humana global, independiente de membresías tenant."""

    __tablename__ = "principals"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_principals"),
        sa.UniqueConstraint("email_normalized", name="uq_principals_email_normalized"),
        sa.CheckConstraint(
            "email = btrim(email) AND char_length(email) BETWEEN 3 AND 320",
            name="email_trimmed",
        ),
        sa.CheckConstraint(
            "email !~ '[[:space:]]' "
            "AND char_length(email) - char_length(replace(email, '@', '')) = 1 "
            "AND split_part(email, '@', 1) <> '' "
            "AND split_part(email, '@', 2) <> '' "
            "AND left(split_part(email, '@', 2), 1) <> '.' "
            "AND right(split_part(email, '@', 2), 1) <> '.'",
            name="email_structure",
        ),
        sa.CheckConstraint(
            "char_length(btrim(display_name)) BETWEEN 1 AND 200",
            name="display_name_nonempty",
        ),
        sa.CheckConstraint("status IN ('ACTIVE', 'DISABLED')", name="status"),
        sa.CheckConstraint("platform_role IN ('NONE', 'PLATFORM_ADMIN')", name="platform_role"),
        sa.CheckConstraint("version_no >= 1", name="version_no_gte_1"),
        sa.CheckConstraint("security_epoch >= 1", name="security_epoch_gte_1"),
        {"schema": "iam"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True),
        server_default=sa.text("uuidv7()"),
        nullable=False,
    )
    email: Mapped[str] = mapped_column(sa.String(320), nullable=False)
    email_normalized: Mapped[str] = mapped_column(
        sa.String(320),
        sa.Computed("lower(email)", persisted=True),
        nullable=False,
    )
    display_name: Mapped[str] = mapped_column(sa.String(200), nullable=False)
    status: Mapped[str] = mapped_column(
        sa.String(16),
        default=PrincipalStatus.ACTIVE.value,
        server_default=sa.text("'ACTIVE'"),
        nullable=False,
    )
    platform_role: Mapped[str] = mapped_column(
        sa.String(32),
        default=PlatformRole.NONE.value,
        server_default=sa.text("'NONE'"),
        nullable=False,
    )
    last_authenticated_at: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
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
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger,
        default=1,
        server_default=sa.text("1"),
        nullable=False,
    )
    security_epoch: Mapped[int] = mapped_column(
        sa.BigInteger,
        default=1,
        server_default=sa.text("1"),
        nullable=False,
    )

    @validates("id")
    def validate_immutable_id(self, _key: str, value: UUID) -> UUID:
        """Impide sustituir un identificador ya asignado."""
        current_value = getattr(self, "id", None)
        if current_value is not None and current_value != value:
            raise ValueError("principal id is immutable")
        return value

    @validates("email")
    def validate_email(self, _key: str, value: str) -> str:
        """Normaliza bordes y aplica una validación deliberadamente mínima."""
        if not isinstance(value, str):
            raise ValueError("invalid principal email")
        normalized = value.strip()
        if not normalized or len(normalized) > 320 or any(char.isspace() for char in normalized):
            raise ValueError("invalid principal email")
        if normalized.count("@") != 1:
            raise ValueError("invalid principal email")
        local_part, domain = normalized.split("@")
        if not local_part or not domain or domain.startswith(".") or domain.endswith("."):
            raise ValueError("invalid principal email")
        return normalized

    @validates("email_normalized")
    def validate_generated_email(self, _key: str, _value: str) -> str:
        """Reserva la forma normalizada para la columna generada por PostgreSQL."""
        raise ValueError("email_normalized is generated by PostgreSQL")

    @validates("display_name")
    def validate_display_name(self, _key: str, value: str) -> str:
        """Rechaza nombres visibles vacíos o demasiado largos."""
        if not isinstance(value, str) or not value.strip() or len(value) > 200:
            raise ValueError("invalid principal display name")
        return value

    @validates("status")
    def validate_status(self, _key: str, value: str) -> str:
        """Acepta solamente estados explícitos."""
        if value not in PrincipalStatus:
            raise ValueError("invalid principal status")
        return value

    @validates("version_no")
    def validate_version_no(self, _key: str, value: int) -> int:
        """Mantiene una versión positiva."""
        if value < 1:
            raise ValueError("principal version_no must be at least 1")
        return value

    @validates("platform_role")
    def validate_platform_role(self, _key: str, value: str) -> str:
        if value not in PlatformRole:
            raise ValueError("invalid platform role")
        return value


class PlatformAuditEvent(Base):
    """Ledger global/tenant de acciones administrativas auditables."""

    __tablename__ = "platform_audit_events"
    __table_args__ = (
        sa.PrimaryKeyConstraint("event_id", name="pk_platform_audit_events"),
        sa.ForeignKeyConstraint(
            ["actor_principal_id"],
            ["iam.principals.id"],
            name="fk_platform_audit_events_actor_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_platform_audit_events_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["capability_id"],
            ["iam.capabilities.id"],
            name="fk_platform_audit_capability",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["assignment_id"],
            ["iam.principal_platform_capabilities.id"],
            name="fk_platform_audit_assignment",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("correlation_id", name="uq_platform_audit_events_correlation_id"),
        sa.CheckConstraint(
            "event_type IN ('PLATFORM_ADMIN_GRANTED','TENANT_ACCESSED','TENANT_CREATED',"
            "'TENANT_STATUS_CHANGED',"
            "'SOURCE_INSTANCE_CREATED','SOURCE_INSTANCE_STATUS_CHANGED','TENANT_DELETED',"
            "'PLATFORM_CAPABILITY_GRANTED','PLATFORM_CAPABILITY_REVOKED')",
            name="event_type",
        ),
        sa.CheckConstraint(
            "previous_status IS NULL OR char_length(btrim(previous_status)) BETWEEN 1 AND 32",
            name="previous_status",
        ),
        sa.CheckConstraint(
            "new_status IS NULL OR char_length(btrim(new_status)) BETWEEN 1 AND 32",
            name="new_status",
        ),
        sa.CheckConstraint(
            "(event_type IN ('PLATFORM_ADMIN_GRANTED','TENANT_DELETED',"
            "'PLATFORM_CAPABILITY_GRANTED','PLATFORM_CAPABILITY_REVOKED') "
            "AND tenant_id IS NULL) OR "
            "(event_type NOT IN ('PLATFORM_ADMIN_GRANTED','TENANT_DELETED',"
            "'PLATFORM_CAPABILITY_GRANTED','PLATFORM_CAPABILITY_REVOKED') "
            "AND tenant_id IS NOT NULL)",
            name="scope_matches_event_type",
        ),
        sa.CheckConstraint(
            "(event_type='TENANT_DELETED' AND subject_id IS NOT NULL "
            "AND previous_status IS NOT NULL AND new_status='DELETED' "
            "AND jsonb_typeof(details)='object' AND octet_length(details::text)<=65536) OR "
            "(event_type<>'TENANT_DELETED' AND details IS NULL)",
            name="details",
        ),
        sa.CheckConstraint(
            "(actor_kind='HUMAN' AND actor_principal_id IS NOT NULL "
            "AND system_authority IS NULL) OR "
            "(actor_kind='SYSTEM' AND actor_principal_id IS NULL "
            "AND system_authority='DEPLOYMENT_MIGRATOR')",
            name="actor",
        ),
        sa.CheckConstraint(
            "(event_type IN ('PLATFORM_CAPABILITY_GRANTED','PLATFORM_CAPABILITY_REVOKED') "
            "AND capability_id IS NOT NULL AND assignment_id IS NOT NULL "
            "AND reason IS NOT NULL AND subject_id IS NOT NULL) OR "
            "(event_type NOT IN ('PLATFORM_CAPABILITY_GRANTED','PLATFORM_CAPABILITY_REVOKED') "
            "AND capability_id IS NULL AND assignment_id IS NULL AND reason IS NULL)",
            name="capability_shape",
        ),
        sa.Index(
            "ix_platform_audit_events_actor_occurred",
            "actor_principal_id",
            "occurred_at",
        ),
        sa.Index("ix_platform_audit_events_tenant_occurred", "tenant_id", "occurred_at"),
        {"schema": "iam"},
    )

    event_id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    actor_principal_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    tenant_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=True)
    subject_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    event_type: Mapped[str] = mapped_column(sa.String(48), nullable=False)
    previous_status: Mapped[str | None] = mapped_column(sa.String(32))
    new_status: Mapped[str | None] = mapped_column(sa.String(32))
    details: Mapped[dict[str, object] | None] = mapped_column(JSONB)
    actor_kind: Mapped[str] = mapped_column(
        sa.String(16), default="HUMAN", server_default=sa.text("'HUMAN'"), nullable=False
    )
    system_authority: Mapped[str | None] = mapped_column(sa.String(32))
    capability_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    assignment_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    reason: Mapped[str | None] = mapped_column(sa.Text)
    correlation_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )

    @validates("security_epoch")
    def validate_security_epoch(self, _key: str, value: int) -> int:
        """Mantiene positivo el epoch global de seguridad."""
        if value < 1:
            raise ValueError("principal security_epoch must be at least 1")
        return value


class TenantDeletionOperation(Base):
    """Saga global durable para completar el borrado privado tras el commit SQL."""

    __tablename__ = "tenant_deletion_operations"
    __table_args__ = (
        sa.PrimaryKeyConstraint("correlation_id", name="pk_tenant_deletion_operations"),
        sa.ForeignKeyConstraint(
            ["actor_principal_id"],
            ["iam.principals.id"],
            name="fk_tenant_deletion_operations_actor_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "char_length(tenant_slug) BETWEEN 3 AND 63 "
            "AND char_length(btrim(tenant_display_name)) BETWEEN 1 AND 200 "
            "AND char_length(btrim(reason)) BETWEEN 3 AND 1000",
            name="text",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(counts)='object' AND octet_length(counts::text)<=65536",
            name="counts",
        ),
        sa.CheckConstraint(
            "status IN ('DELETING','DB_DELETED','COMPLETED')",
            name="status",
        ),
        sa.CheckConstraint(
            "(status='DELETING' AND database_deleted_at IS NULL AND completed_at IS NULL) OR "
            "(status='DB_DELETED' AND database_deleted_at IS NOT NULL "
            "AND completed_at IS NULL) OR "
            "(status='COMPLETED' AND database_deleted_at IS NOT NULL "
            "AND completed_at IS NOT NULL)",
            name="lifecycle",
        ),
        sa.Index("ix_tenant_deletion_operations_tenant", "tenant_id", "created_at"),
        {"schema": "iam"},
    )

    correlation_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    actor_principal_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    tenant_slug: Mapped[str] = mapped_column(sa.String(63), nullable=False)
    tenant_display_name: Mapped[str] = mapped_column(sa.String(200), nullable=False)
    reason: Mapped[str] = mapped_column(sa.String(1000), nullable=False)
    counts: Mapped[dict[str, int]] = mapped_column(JSONB, nullable=False)
    artifact_references: Mapped[list[str]] = mapped_column(ARRAY(sa.Text), nullable=False)
    import_act_references: Mapped[list[str]] = mapped_column(ARRAY(sa.Text), nullable=False)
    status: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    database_deleted_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))


class PasswordCredential(Base):
    """Material de verificación de contraseña separado del principal."""

    __tablename__ = "password_credentials"
    __table_args__ = (
        sa.PrimaryKeyConstraint("principal_id", name="pk_password_credentials"),
        sa.ForeignKeyConstraint(
            ["principal_id"],
            ["iam.principals.id"],
            name="fk_password_credentials_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "char_length(password_hash) BETWEEN 32 AND 1024 AND password_hash LIKE '$argon2id$%'",
            name="password_hash_argon2id",
        ),
        sa.CheckConstraint("failed_attempts >= 0", name="failed_attempts_nonnegative"),
        sa.CheckConstraint("version_no >= 1", name="version_no_gte_1"),
        {"schema": "iam"},
    )

    principal_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    password_hash: Mapped[str] = mapped_column(sa.Text, nullable=False)
    password_changed_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True),
        server_default=sa.text("CURRENT_TIMESTAMP"),
        nullable=False,
    )
    must_change_password: Mapped[bool] = mapped_column(
        sa.Boolean,
        default=False,
        server_default=sa.false(),
        nullable=False,
    )
    failed_attempts: Mapped[int] = mapped_column(
        sa.Integer,
        default=0,
        server_default=sa.text("0"),
        nullable=False,
    )
    locked_until: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True), nullable=True)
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
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger,
        default=1,
        server_default=sa.text("1"),
        nullable=False,
    )

    @validates("password_hash")
    def validate_password_hash(self, _key: str, value: str) -> str:
        """Acepta solamente hashes Argon2id codificados de tamaño razonable."""
        if (
            not isinstance(value, str)
            or not 32 <= len(value) <= 1024
            or not value.startswith("$argon2id$")
        ):
            raise ValueError("invalid password hash")
        return value

    @validates("failed_attempts")
    def validate_failed_attempts(self, _key: str, value: int) -> int:
        """Rechaza contadores negativos antes de persistir."""
        if value < 0:
            raise ValueError("failed_attempts must be nonnegative")
        return value

    @validates("version_no")
    def validate_version_no(self, _key: str, value: int) -> int:
        """Mantiene una versión positiva."""
        if value < 1:
            raise ValueError("credential version_no must be at least 1")
        return value
