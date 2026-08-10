"""Modelos de identidad y acceso autorizados hasta I1B.1."""

import re
from datetime import datetime
from enum import StrEnum
from uuid import UUID

import sqlalchemy as sa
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

    @validates("security_epoch")
    def validate_security_epoch(self, _key: str, value: int) -> int:
        """Mantiene positivo el epoch global de seguridad."""
        if value < 1:
            raise ValueError("principal security_epoch must be at least 1")
        return value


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
