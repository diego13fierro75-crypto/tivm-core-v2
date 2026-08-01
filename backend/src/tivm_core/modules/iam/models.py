"""Modelos de identidad y acceso autorizados en I1A."""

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


class Tenant(Base):
    """Raíz de aislamiento organizacional de VulnPlatform."""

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
