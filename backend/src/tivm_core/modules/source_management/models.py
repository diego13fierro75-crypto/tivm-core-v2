"""Modelos globales y tenant-aware del registro de fuentes I0."""

from datetime import datetime
from enum import StrEnum
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PostgreSQLUUID
from sqlalchemy.orm import Mapped, mapped_column, validates

from tivm_core.db.base import Base


class SourceKind(StrEnum):
    FILE = "FILE"


class SourceSystemStatus(StrEnum):
    ACTIVE = "ACTIVE"
    RETIRED = "RETIRED"


class SourceContractStatus(StrEnum):
    DRAFT = "DRAFT"
    ACTIVE = "ACTIVE"
    RETIRED = "RETIRED"


class SourceInstanceStatus(StrEnum):
    ACTIVE = "ACTIVE"
    DISABLED = "DISABLED"


class MappingVersionStatus(StrEnum):
    DRAFT = "DRAFT"
    ACTIVE = "ACTIVE"
    RETIRED = "RETIRED"


def _quoted(values: type[StrEnum]) -> str:
    return ",".join(f"'{item.value}'" for item in values)


class SourceSystem(Base):
    """Familia global de fuente, administrada fuera del rol de aplicación."""

    __tablename__ = "source_systems"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_source_systems"),
        sa.UniqueConstraint("code", name="uq_source_systems_code"),
        sa.CheckConstraint(
            "char_length(code) BETWEEN 1 AND 64 "
            "AND code=upper(code) AND code ~ '^[A-Z][A-Z0-9_]*$'",
            name="code",
        ),
        sa.CheckConstraint(
            "char_length(btrim(display_name)) BETWEEN 1 AND 200", name="display_name"
        ),
        sa.CheckConstraint(f"source_kind IN ({_quoted(SourceKind)})", name="source_kind"),
        sa.CheckConstraint(f"status IN ({_quoted(SourceSystemStatus)})", name="status"),
        sa.CheckConstraint("updated_at >= created_at", name="updated_not_before_created"),
        sa.CheckConstraint("version_no >= 1", name="version_no_gte_1"),
        sa.Index("ix_source_systems_status_code", "status", "code"),
        {"schema": "source"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    code: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    display_name: Mapped[str] = mapped_column(sa.String(200), nullable=False)
    source_kind: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    status: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'ACTIVE'"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )

    @validates("id", "code")
    def validate_identity(self, key: str, value: UUID | str) -> UUID | str:
        current = getattr(self, key, None)
        if current is not None and current != value:
            raise ValueError("source system identity is immutable")
        return value


class SourceContract(Base):
    """Versión global e inmutable del contrato declarado por una fuente."""

    __tablename__ = "source_contracts"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_source_contracts"),
        sa.ForeignKeyConstraint(
            ["source_system_id"],
            ["source.source_systems.id"],
            name="fk_source_contracts_source_system_id_source_systems",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "source_system_id",
            "contract_code",
            "contract_version",
            name="uq_source_contracts_system_code_version",
        ),
        sa.UniqueConstraint(
            "id", "source_system_id", name="uq_source_contracts_id_source_system_id"
        ),
        sa.CheckConstraint(
            "char_length(contract_code) BETWEEN 1 AND 64 "
            "AND contract_code=upper(contract_code) "
            "AND contract_code ~ '^[A-Z][A-Z0-9_]*$'",
            name="contract_code",
        ),
        sa.CheckConstraint("contract_version >= 1", name="contract_version_gte_1"),
        sa.CheckConstraint("char_length(btrim(format_kind)) BETWEEN 1 AND 64", name="format_kind"),
        sa.CheckConstraint(
            "normalized_schema_version >= 1", name="normalized_schema_version_gte_1"
        ),
        sa.CheckConstraint(
            "((parser_key IS NULL AND parser_version IS NULL) OR "
            "(char_length(btrim(parser_key)) BETWEEN 1 AND 128 "
            "AND char_length(btrim(parser_version)) BETWEEN 1 AND 64))",
            name="parser_pair",
        ),
        sa.CheckConstraint("octet_length(descriptor_hash)=32", name="descriptor_hash"),
        sa.CheckConstraint(f"status IN ({_quoted(SourceContractStatus)})", name="status"),
        sa.CheckConstraint("updated_at >= created_at", name="updated_not_before_created"),
        sa.CheckConstraint("version_no >= 1", name="version_no_gte_1"),
        sa.Index(
            "ix_source_contracts_system_status",
            "source_system_id",
            "status",
            "contract_code",
        ),
        {"schema": "source"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    source_system_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    contract_code: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    contract_version: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    format_kind: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    normalized_schema_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    parser_key: Mapped[str | None] = mapped_column(sa.String(128))
    parser_version: Mapped[str | None] = mapped_column(sa.String(64))
    supports_strong_source_asset_id: Mapped[bool] = mapped_column(
        sa.Boolean, server_default=sa.text("false"), nullable=False
    )
    descriptor_hash: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    status: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'DRAFT'"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )

    @validates("id", "source_system_id", "contract_code", "contract_version")
    def validate_identity(self, key: str, value: UUID | str | int) -> UUID | str | int:
        current = getattr(self, key, None)
        if current is not None and current != value:
            raise ValueError("source contract identity is immutable")
        return value


class SourceInstance(Base):
    """Procedencia tenant-aware concreta, sin credenciales ni conexión externa."""

    __tablename__ = "source_instances"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_source_instances"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_source_instances_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["source_system_id"],
            ["source.source_systems.id"],
            name="fk_source_instances_source_system_id_source_systems",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["source_contract_id", "source_system_id"],
            ["source.source_contracts.id", "source.source_contracts.source_system_id"],
            name="fk_source_instances_contract_system_source_contracts",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_principal_id"],
            ["iam.principals.id"],
            name="fk_source_instances_created_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_source_instances_tenant_id_id"),
        sa.UniqueConstraint("tenant_id", "namespace", name="uq_source_instances_tenant_namespace"),
        sa.UniqueConstraint(
            "tenant_id",
            "id",
            "source_contract_id",
            name="uq_source_instances_tenant_id_contract",
        ),
        sa.CheckConstraint(
            "char_length(namespace) BETWEEN 1 AND 64 "
            "AND namespace=lower(namespace) "
            "AND namespace ~ '^[a-z][a-z0-9._:-]*$'",
            name="namespace",
        ),
        sa.CheckConstraint(
            "char_length(btrim(display_name)) BETWEEN 1 AND 200", name="display_name"
        ),
        sa.CheckConstraint(f"status IN ({_quoted(SourceInstanceStatus)})", name="status"),
        sa.CheckConstraint("updated_at >= created_at", name="updated_not_before_created"),
        sa.CheckConstraint("version_no >= 1", name="version_no_gte_1"),
        sa.Index("ix_source_instances_tenant_status", "tenant_id", "status", "id"),
        sa.Index("ix_source_instances_tenant_system", "tenant_id", "source_system_id", "id"),
        {"schema": "source"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    source_system_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    source_contract_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    namespace: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    display_name: Mapped[str] = mapped_column(sa.String(200), nullable=False)
    status: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'ACTIVE'"), nullable=False
    )
    created_by_principal_id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )

    @validates("id", "tenant_id", "source_system_id", "namespace")
    def validate_identity(self, key: str, value: UUID | str) -> UUID | str:
        current = getattr(self, key, None)
        if current is not None and current != value:
            raise ValueError("source instance identity is immutable")
        return value


class MappingVersion(Base):
    """Descriptor global declarativo; nunca contiene código ejecutable."""

    __tablename__ = "mapping_versions"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_mapping_versions"),
        sa.ForeignKeyConstraint(
            ["source_contract_id"],
            ["source.source_contracts.id"],
            name="fk_mapping_versions_source_contract_id_source_contracts",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "source_contract_id", "version", name="uq_mapping_versions_contract_version"
        ),
        sa.UniqueConstraint("id", "source_contract_id", name="uq_mapping_versions_id_contract"),
        sa.CheckConstraint("version >= 1", name="version_gte_1"),
        sa.CheckConstraint(
            "normalized_schema_version >= 1", name="normalized_schema_version_gte_1"
        ),
        sa.CheckConstraint("jsonb_typeof(descriptor)='object'", name="descriptor_object"),
        sa.CheckConstraint("octet_length(descriptor_sha256)=32", name="descriptor_sha256"),
        sa.CheckConstraint(f"status IN ({_quoted(MappingVersionStatus)})", name="status"),
        sa.CheckConstraint("updated_at >= created_at", name="updated_not_before_created"),
        sa.CheckConstraint("version_no >= 1", name="version_no_gte_1"),
        sa.Index(
            "ix_mapping_versions_contract_status",
            "source_contract_id",
            "status",
            "version",
        ),
        {"schema": "source"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    source_contract_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    version: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    normalized_schema_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    descriptor: Mapped[dict[str, object]] = mapped_column(JSONB, nullable=False)
    descriptor_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    status: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'DRAFT'"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )

    @validates("id", "source_contract_id", "version")
    def validate_identity(self, key: str, value: UUID | int) -> UUID | int:
        current = getattr(self, key, None)
        if current is not None and current != value:
            raise ValueError("mapping version identity is immutable")
        return value


class TenantMappingVersion(Base):
    """Mapping declarativo versionado, aislado por tenant y firma estructural."""

    __tablename__ = "tenant_mapping_versions"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_tenant_mapping_versions"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_tenant_mapping_versions_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["source_contract_id"],
            ["source.source_contracts.id"],
            name="fk_tenant_mapping_versions_source_contract_id_source_contracts",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_principal_id"],
            ["iam.principals.id"],
            name="fk_tenant_mapping_versions_created_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["activated_by_principal_id"],
            ["iam.principals.id"],
            name="fk_tenant_mapping_versions_activated_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["retired_by_principal_id"],
            ["iam.principals.id"],
            name="fk_tenant_mapping_versions_retired_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_tenant_mapping_versions_tenant_id_id"),
        sa.UniqueConstraint(
            "tenant_id",
            "id",
            "source_contract_id",
            name="uq_tenant_mapping_versions_tenant_id_contract",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "source_contract_id",
            "mapping_key",
            "version",
            name="uq_tenant_mapping_versions_key_version",
        ),
        sa.CheckConstraint("format_kind IN ('CSV','JSON','XML')", name="format_kind"),
        sa.CheckConstraint(
            "structural_signature_version >= 1", name="structural_signature_version"
        ),
        sa.CheckConstraint(
            "octet_length(structural_signature_sha256)=32", name="structural_signature_sha256"
        ),
        sa.CheckConstraint(
            "char_length(mapping_key) BETWEEN 1 AND 100 "
            "AND mapping_key=upper(mapping_key) "
            "AND mapping_key ~ '^[A-Z][A-Z0-9_]*$'",
            name="mapping_key",
        ),
        sa.CheckConstraint("version >= 1", name="version"),
        sa.CheckConstraint("descriptor_schema_version >= 1", name="descriptor_schema_version"),
        sa.CheckConstraint("jsonb_typeof(descriptor)='object'", name="descriptor_object"),
        sa.CheckConstraint("octet_length(descriptor_sha256)=32", name="descriptor_sha256"),
        sa.CheckConstraint("normalized_schema_version IN (1,2)", name="normalized_schema_version"),
        sa.CheckConstraint(f"status IN ({_quoted(MappingVersionStatus)})", name="status"),
        sa.CheckConstraint(
            "(status='DRAFT' AND activated_by_principal_id IS NULL AND activated_at IS NULL "
            "AND retired_by_principal_id IS NULL AND retired_at IS NULL) OR "
            "(status='ACTIVE' AND activated_by_principal_id IS NOT NULL "
            "AND activated_at IS NOT NULL AND retired_by_principal_id IS NULL "
            "AND retired_at IS NULL) OR "
            "(status='RETIRED' AND activated_by_principal_id IS NOT NULL "
            "AND activated_at IS NOT NULL AND retired_by_principal_id IS NOT NULL "
            "AND retired_at IS NOT NULL)",
            name="lifecycle",
        ),
        sa.CheckConstraint(
            "updated_at >= created_at AND "
            "(activated_at IS NULL OR activated_at >= created_at) AND "
            "(retired_at IS NULL OR retired_at >= activated_at)",
            name="timestamps",
        ),
        sa.CheckConstraint("version_no >= 1", name="version_no"),
        sa.Index(
            "ix_tenant_mapping_versions_exact_signature",
            "tenant_id",
            "source_contract_id",
            "format_kind",
            "structural_signature_version",
            "structural_signature_sha256",
            "status",
        ),
        sa.Index(
            "uq_tenant_mapping_versions_active_scope",
            "tenant_id",
            "source_contract_id",
            "format_kind",
            "structural_signature_version",
            "structural_signature_sha256",
            unique=True,
            postgresql_where=sa.text("status='ACTIVE'"),
        ),
        {"schema": "source"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    source_contract_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    format_kind: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    structural_signature_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    structural_signature_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    mapping_key: Mapped[str] = mapped_column(sa.String(100), nullable=False)
    version: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    descriptor_schema_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    descriptor: Mapped[dict[str, object]] = mapped_column(JSONB, nullable=False)
    descriptor_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    normalized_schema_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    status: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'DRAFT'"), nullable=False
    )
    created_by_principal_id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), nullable=False
    )
    activated_by_principal_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    retired_by_principal_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    activated_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    retired_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )

    @validates(
        "id",
        "tenant_id",
        "source_contract_id",
        "format_kind",
        "structural_signature_version",
        "structural_signature_sha256",
        "mapping_key",
        "version",
    )
    def validate_tenant_mapping_identity(
        self, key: str, value: UUID | str | int | bytes
    ) -> UUID | str | int | bytes:
        current = getattr(self, key, None)
        if current is not None and current != value:
            raise ValueError("tenant mapping identity and scope are immutable")
        return value
