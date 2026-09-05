"""Modelos tenant-aware del fundamento inicial de activos."""

from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PostgreSQLUUID
from sqlalchemy.orm import Mapped, mapped_column, validates

from tivm_core.db.base import Base


class AssetType(StrEnum):
    HOST = "HOST"


class AssetStatus(StrEnum):
    ACTIVE = "ACTIVE"
    ARCHIVED = "ARCHIVED"


class AssetIdentifierType(StrEnum):
    SOURCE_ASSET_ID = "SOURCE_ASSET_ID"
    HOSTNAME = "HOSTNAME"
    FQDN = "FQDN"
    DNS_NAME = "DNS_NAME"
    NETBIOS = "NETBIOS"
    IP_ADDRESS = "IP_ADDRESS"
    OTHER = "OTHER"


class AssetIdentifierStatus(StrEnum):
    ACTIVE = "ACTIVE"
    RETIRED = "RETIRED"


class AssetEventType(StrEnum):
    ASSET_CREATED = "ASSET_CREATED"
    ASSET_IDENTIFIER_ATTACHED = "ASSET_IDENTIFIER_ATTACHED"
    ASSET_CONTEXT_UPDATED = "ASSET_CONTEXT_UPDATED"
    ASSET_CRITICALITY_UPDATED = "ASSET_CRITICALITY_UPDATED"
    ASSET_ARCHIVED = "ASSET_ARCHIVED"
    ASSET_RESTORED = "ASSET_RESTORED"


def _quoted(values: type[StrEnum]) -> str:
    return ",".join(f"'{item.value}'" for item in values)


class Asset(Base):
    """Activo HOST canónico cuya identidad no depende de atributos observados."""

    __tablename__ = "assets"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_assets"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_assets_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_principal_id"],
            ["iam.principals.id"],
            name="fk_assets_created_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["updated_by_principal_id"],
            ["iam.principals.id"],
            name="fk_assets_updated_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["archived_by_principal_id"],
            ["iam.principals.id"],
            name="fk_assets_archived_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_assets_tenant_id_id"),
        sa.CheckConstraint(f"asset_type IN ({_quoted(AssetType)})", name="asset_type"),
        sa.CheckConstraint(
            "char_length(btrim(display_name)) BETWEEN 1 AND 200", name="display_name"
        ),
        sa.CheckConstraint(
            "environment IS NULL OR char_length(btrim(environment)) BETWEEN 1 AND 100",
            name="environment",
        ),
        sa.CheckConstraint(
            "location IS NULL OR char_length(btrim(location)) BETWEEN 1 AND 200",
            name="location",
        ),
        sa.CheckConstraint(f"status IN ({_quoted(AssetStatus)})", name="status"),
        sa.CheckConstraint(
            "((confidentiality IS NULL AND integrity IS NULL AND availability IS NULL) OR "
            "(confidentiality BETWEEN 1 AND 4 AND integrity BETWEEN 1 AND 4 "
            "AND availability BETWEEN 1 AND 4)) IS TRUE",
            name="criticality_trio",
        ),
        sa.CheckConstraint("version_no >= 1", name="version_no_gte_1"),
        sa.CheckConstraint("updated_at >= created_at", name="updated_not_before_created"),
        sa.CheckConstraint(
            "archived_at IS NULL OR archived_at >= created_at", name="archived_not_before_created"
        ),
        sa.CheckConstraint(
            "((status='ACTIVE' AND archived_at IS NULL "
            "AND archived_by_principal_id IS NULL AND archive_reason IS NULL) OR "
            "(status='ARCHIVED' AND archived_at IS NOT NULL "
            "AND archived_by_principal_id IS NOT NULL "
            "AND char_length(btrim(archive_reason)) BETWEEN 1 AND 500)) IS TRUE",
            name="archive_state",
        ),
        sa.Index("ix_assets_tenant_status_id", "tenant_id", "status", "id"),
        sa.Index(
            "ix_assets_tenant_display_name_normalized",
            "tenant_id",
            "display_name_normalized",
        ),
        sa.Index("ix_assets_tenant_criticality_id", "tenant_id", "criticality_level", "id"),
        {"schema": "asset"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    asset_type: Mapped[str] = mapped_column(
        sa.String(16), default=AssetType.HOST, server_default=sa.text("'HOST'"), nullable=False
    )
    display_name: Mapped[str] = mapped_column(sa.String(200), nullable=False)
    display_name_normalized: Mapped[str] = mapped_column(
        sa.String(200), sa.Computed("lower(btrim(display_name))", persisted=True), nullable=False
    )
    environment: Mapped[str | None] = mapped_column(sa.String(100))
    location: Mapped[str | None] = mapped_column(sa.String(200))
    status: Mapped[str] = mapped_column(
        sa.String(16),
        default=AssetStatus.ACTIVE,
        server_default=sa.text("'ACTIVE'"),
        nullable=False,
    )
    confidentiality: Mapped[int | None] = mapped_column(sa.SmallInteger)
    integrity: Mapped[int | None] = mapped_column(sa.SmallInteger)
    availability: Mapped[int | None] = mapped_column(sa.SmallInteger)
    criticality_level: Mapped[int | None] = mapped_column(
        sa.SmallInteger,
        sa.Computed("greatest(confidentiality, integrity, availability)", persisted=True),
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    created_by_principal_id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), nullable=False
    )
    updated_by_principal_id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), nullable=False
    )
    archived_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    archived_by_principal_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    archive_reason: Mapped[str | None] = mapped_column(sa.String(500))
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, default=1, server_default=sa.text("1"), nullable=False
    )

    @validates("id", "tenant_id")
    def validate_identity(self, key: str, value: UUID) -> UUID:
        if not isinstance(value, UUID):
            raise ValueError("invalid asset identity")
        current = getattr(self, key, None)
        if current is not None and current != value:
            raise ValueError("asset identity is immutable")
        return value


class AssetIdentifier(Base):
    """Identificador observado; nunca sustituye al UUID del activo."""

    __tablename__ = "asset_identifiers"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_asset_identifiers"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["asset.assets.tenant_id", "asset.assets.id"],
            name="fk_asset_identifiers_tenant_id_asset_id_assets",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_principal_id"],
            ["iam.principals.id"],
            name="fk_asset_identifiers_created_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "source_instance_id"],
            ["source.source_instances.tenant_id", "source.source_instances.id"],
            name="fk_asset_ids_source_instance",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            f"identifier_type IN ({_quoted(AssetIdentifierType)})", name="identifier_type"
        ),
        sa.CheckConstraint(
            "char_length(btrim(source_system)) BETWEEN 1 AND 64", name="source_system"
        ),
        sa.CheckConstraint("char_length(btrim(raw_value)) BETWEEN 1 AND 1024", name="raw_value"),
        sa.CheckConstraint(
            "char_length(btrim(normalized_value)) BETWEEN 1 AND 1024", name="normalized_value"
        ),
        sa.CheckConstraint(f"status IN ({_quoted(AssetIdentifierStatus)})", name="status"),
        sa.CheckConstraint("first_observed_at <= last_observed_at", name="observed_chronology"),
        sa.CheckConstraint(
            "source_system <> 'MANUAL' OR created_by_principal_id IS NOT NULL",
            name="manual_actor",
        ),
        sa.CheckConstraint(
            "(normalizer_version IS NULL AND source_instance_id IS NULL "
            "AND identifier_namespace IS NULL AND normalizer_key IS NULL "
            "AND identity_strength IS NULL) OR "
            "(normalizer_version>=1 AND source_instance_id IS NOT NULL "
            "AND normalizer_key IS NOT NULL AND identity_strength IN "
            "('STRONG','CONTEXTUAL','WEAK') AND "
            "((identifier_type IN ('IP_ADDRESS','FQDN','DNS_NAME','HOSTNAME','NETBIOS') "
            "AND identifier_namespace IS NULL) OR "
            "(identifier_type IN ('SOURCE_ASSET_ID','OTHER') "
            "AND char_length(btrim(identifier_namespace)) BETWEEN 1 AND 128)) AND "
            "(identifier_type<>'IP_ADDRESS' OR identity_strength='CONTEXTUAL'))",
            name="v2_shape",
        ),
        sa.Index("ix_asset_identifiers_tenant_asset", "tenant_id", "asset_id"),
        sa.Index(
            "ix_asset_identifiers_tenant_normalized",
            "tenant_id",
            "normalized_value",
        ),
        sa.Index(
            "uq_asset_ids_exact_legacy",
            "tenant_id",
            "asset_id",
            "source_system",
            "identifier_type",
            "normalized_value",
            unique=True,
            postgresql_where=sa.text("normalizer_version IS NULL"),
        ),
        sa.Index(
            "uq_asset_ids_exact_v2",
            "tenant_id",
            "asset_id",
            "source_instance_id",
            "identifier_type",
            "identifier_namespace",
            "normalizer_version",
            "normalized_value",
            unique=True,
            postgresql_where=sa.text("normalizer_version IS NOT NULL"),
            postgresql_nulls_not_distinct=True,
        ),
        sa.Index(
            "uq_asset_ids_strong_legacy",
            "tenant_id",
            "source_system",
            "identifier_type",
            "normalized_value",
            unique=True,
            postgresql_where=sa.text(
                "identifier_type='SOURCE_ASSET_ID' AND normalizer_version IS NULL"
            ),
        ),
        sa.Index(
            "uq_asset_ids_strong_v2",
            "tenant_id",
            "source_instance_id",
            "identifier_namespace",
            "identifier_type",
            "normalizer_version",
            "normalized_value",
            unique=True,
            postgresql_where=sa.text(
                "normalizer_version IS NOT NULL AND identity_strength='STRONG' "
                "AND identifier_type IN ('SOURCE_ASSET_ID','OTHER')"
            ),
            postgresql_nulls_not_distinct=True,
        ),
        {"schema": "asset"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    asset_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    source_system: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    identifier_type: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    raw_value: Mapped[str] = mapped_column(sa.String(1024), nullable=False)
    normalized_value: Mapped[str] = mapped_column(sa.String(1024), nullable=False)
    first_observed_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    last_observed_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
    status: Mapped[str] = mapped_column(
        sa.String(16),
        default=AssetIdentifierStatus.ACTIVE,
        server_default=sa.text("'ACTIVE'"),
        nullable=False,
    )
    source_reference: Mapped[str | None] = mapped_column(sa.String(500))
    source_instance_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    identifier_namespace: Mapped[str | None] = mapped_column(sa.String(128))
    normalizer_key: Mapped[str | None] = mapped_column(sa.String(128))
    normalizer_version: Mapped[int | None] = mapped_column(sa.SmallInteger)
    identity_strength: Mapped[str | None] = mapped_column(sa.String(16))
    correlation_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    created_by_principal_id: Mapped[UUID | None] = mapped_column(PostgreSQLUUID(as_uuid=True))
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )


class AssetCommandReceipt(Base):
    """Recibo mínimo e inmutable para replay de comandos confirmados."""

    __tablename__ = "asset_command_receipts"
    __table_args__ = (
        sa.PrimaryKeyConstraint("tenant_id", "correlation_id", name="pk_asset_command_receipts"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_asset_command_receipts_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["asset.assets.tenant_id", "asset.assets.id"],
            name="fk_asset_command_receipts_tenant_id_asset_id_assets",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "char_length(btrim(command_type)) BETWEEN 1 AND 64", name="command_type"
        ),
        sa.CheckConstraint(
            "octet_length(request_fingerprint) = 32", name="request_fingerprint_length"
        ),
        sa.CheckConstraint("fingerprint_version >= 1", name="fingerprint_version_gte_1"),
        sa.CheckConstraint("result_version >= 1", name="result_version_gte_1"),
        sa.Index(
            "ix_asset_command_receipts_tenant_asset_completed",
            "tenant_id",
            "asset_id",
            "completed_at",
        ),
        {"schema": "asset"},
    )

    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    correlation_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    command_type: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    request_fingerprint: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    fingerprint_version: Mapped[int] = mapped_column(
        sa.SmallInteger, default=1, server_default=sa.text("1"), nullable=False
    )
    asset_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    result_version: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)
    completed_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )


class AssetEvent(Base):
    """Ledger append-only que admite varios eventos por comando."""

    __tablename__ = "asset_events"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_asset_events"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["asset.assets.tenant_id", "asset.assets.id"],
            name="fk_asset_events_tenant_id_asset_id_assets",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "correlation_id"],
            [
                "asset.asset_command_receipts.tenant_id",
                "asset.asset_command_receipts.correlation_id",
            ],
            name="fk_asset_events_tenant_id_correlation_id_receipts",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["actor_principal_id"],
            ["iam.principals.id"],
            name="fk_asset_events_actor_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "correlation_id",
            "event_sequence",
            name="uq_asset_events_tenant_correlation_sequence",
        ),
        sa.CheckConstraint("event_sequence >= 1", name="event_sequence_gte_1"),
        sa.CheckConstraint(f"event_type IN ({_quoted(AssetEventType)})", name="event_type"),
        sa.CheckConstraint(
            "jsonb_typeof(request_payload) = 'object'", name="request_payload_object"
        ),
        sa.CheckConstraint("jsonb_typeof(changes) = 'object'", name="changes_object"),
        sa.CheckConstraint(
            "((event_type='ASSET_CREATED' AND previous_version IS NULL AND new_version=1) OR "
            "(event_type='ASSET_IDENTIFIER_ATTACHED' AND previous_version=new_version "
            "AND new_version>=1) OR "
            "(event_type IN ('ASSET_CONTEXT_UPDATED','ASSET_CRITICALITY_UPDATED',"
            "'ASSET_ARCHIVED','ASSET_RESTORED') AND previous_version>=1 "
            "AND new_version=previous_version+1)) IS TRUE",
            name="version_transition",
        ),
        sa.CheckConstraint(
            "((event_type IN ('ASSET_ARCHIVED','ASSET_RESTORED') "
            "AND char_length(btrim(reason)) BETWEEN 1 AND 500) OR "
            "(event_type NOT IN ('ASSET_ARCHIVED','ASSET_RESTORED') AND reason IS NULL)) IS TRUE",
            name="reason",
        ),
        sa.Index("ix_asset_events_tenant_asset_occurred", "tenant_id", "asset_id", "occurred_at"),
        {"schema": "asset"},
    )

    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
    )
    tenant_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    asset_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    correlation_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    event_sequence: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    event_type: Mapped[str] = mapped_column(sa.String(40), nullable=False)
    actor_principal_id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), nullable=False)
    previous_version: Mapped[int | None] = mapped_column(sa.BigInteger)
    new_version: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)
    request_payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    changes: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    reason: Mapped[str | None] = mapped_column(sa.String(500))
    occurred_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
    )
