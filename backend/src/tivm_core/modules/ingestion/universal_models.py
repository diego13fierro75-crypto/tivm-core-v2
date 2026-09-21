"""Metadata ORM del fundamento universal de ingesta y Snapshot V2."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID as PostgreSQLUUID
from sqlalchemy.orm import Mapped, mapped_column

from tivm_core.db.base import Base

UUID_TYPE = PostgreSQLUUID(as_uuid=True)
HASH = sa.LargeBinary
NOW = sa.text("pg_catalog.clock_timestamp()")


class DefinitionAuthorityRegistry(Base):
    __tablename__ = "definition_authority_registry"
    __table_args__ = (
        sa.PrimaryKeyConstraint(
            "authority_key", "registry_version", name="pk_def_authority_registry"
        ),
        sa.CheckConstraint("authority_key ~ '^[A-Z][A-Z0-9_]{0,63}$'", name="def_authority_key"),
        sa.CheckConstraint("registry_version>=1", name="def_authority_version"),
        sa.CheckConstraint(
            "definition_kind=upper(definition_kind) "
            "AND char_length(definition_kind) BETWEEN 1 AND 64",
            name="def_authority_kind",
        ),
        sa.CheckConstraint(
            "char_length(id_normalizer_key) BETWEEN 1 AND 128 AND id_normalizer_version>=1",
            name="def_authority_normalizer",
        ),
        sa.CheckConstraint(
            "octet_length(descriptor_sha256)=32 AND uniqueness_guarantee='GLOBAL_STABLE_CATALOG'",
            name="def_authority_descriptor",
        ),
        sa.CheckConstraint("status IN ('ACTIVE','RETIRED')", name="def_authority_status"),
        sa.CheckConstraint(
            "(status='ACTIVE' AND retired_at IS NULL AND retire_reason IS NULL "
            "AND retire_correlation_id IS NULL) OR "
            "(status='RETIRED' AND retired_at IS NOT NULL "
            "AND char_length(btrim(retire_reason)) BETWEEN 1 AND 1000 "
            "AND retire_correlation_id IS NOT NULL)",
            name="def_authority_retire_shape",
        ),
        {"schema": "ingestion"},
    )
    authority_key: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    registry_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    definition_kind: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    id_normalizer_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    id_normalizer_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    uniqueness_guarantee: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    compatibility_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    descriptor_sha256: Mapped[bytes] = mapped_column(HASH, nullable=False)
    status: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'ACTIVE'"), nullable=False
    )
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=NOW, nullable=False
    )
    created_by_revision: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    retired_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    retire_reason: Mapped[str | None] = mapped_column(sa.String(1000))
    retire_correlation_id: Mapped[UUID | None] = mapped_column(UUID_TYPE)


class UniversalSourceManifest(Base):
    __tablename__ = "universal_source_manifests"
    __table_args__ = (
        sa.PrimaryKeyConstraint(
            "manifest_key", "manifest_version", name="pk_universal_source_manifests"
        ),
        sa.ForeignKeyConstraint(
            ["authority_key", "authority_registry_version"],
            [
                "ingestion.definition_authority_registry.authority_key",
                "ingestion.definition_authority_registry.registry_version",
            ],
            name="fk_univ_manifest_authority",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "source_tool_key",
            "source_contract_family",
            "source_contract_version",
            "manifest_version",
            name="uq_univ_manifest_source_contract",
        ),
        sa.CheckConstraint(
            "manifest_key=upper(manifest_key) AND char_length(manifest_key) BETWEEN 1 AND 128",
            name="univ_manifest_keys",
        ),
        sa.CheckConstraint(
            "manifest_version>=1 AND authority_registry_version>=1 "
            "AND source_contract_version>=1 AND mapping_version>=1 "
            "AND canonical_schema_version=1 AND raw_record_hash_version=1 "
            "AND validation_fingerprint_version>=1 "
            "AND source_record_fingerprint_version IS NULL "
            "AND source_asset_identity_version=1 AND definition_identity_version=1 "
            "AND exposure_identity_version=1 AND finding_identity_version=2 "
            "AND version_no>=1",
            name="univ_manifest_versions",
        ),
        sa.CheckConstraint(
            "octet_length(mapping_descriptor_sha256)=32 "
            "AND octet_length(source_asset_selector_sha256)=32 "
            "AND octet_length(descriptor_sha256)=32 "
            "AND octet_length(compatibility_sha256)=32",
            name="univ_manifest_hashes",
        ),
        sa.CheckConstraint("status IN ('APPROVED','RETIRED')", name="univ_manifest_status"),
        sa.CheckConstraint(
            "(status='APPROVED' AND retired_at IS NULL AND retire_reason IS NULL "
            "AND retire_correlation_id IS NULL) OR "
            "(status='RETIRED' AND retired_at IS NOT NULL "
            "AND char_length(btrim(retire_reason)) BETWEEN 1 AND 1000 "
            "AND retire_correlation_id IS NOT NULL)",
            name="univ_manifest_retire_shape",
        ),
        sa.CheckConstraint(
            "(occurrence_strategy='STRONG_ID' AND occurrence_identity_version>=1 "
            "AND occurrence_fingerprint_version IS NULL) OR "
            "(occurrence_strategy='FINGERPRINT' AND occurrence_identity_version IS NULL "
            "AND occurrence_fingerprint_version>=1)",
            name="univ_manifest_occurrence_strategy",
        ),
        {"schema": "ingestion"},
    )
    manifest_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    manifest_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    source_tool_key: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    source_contract_family: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    source_contract_version: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    authority_key: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    authority_registry_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    definition_kind: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    parser_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    parser_version: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    mapping_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    mapping_version: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    mapping_descriptor_sha256: Mapped[bytes] = mapped_column(HASH, nullable=False)
    canonical_schema_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    raw_record_hash_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    validation_fingerprint_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    source_record_fingerprint_version: Mapped[int | None] = mapped_column(sa.SmallInteger)
    source_asset_identity_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    source_asset_selector_sha256: Mapped[bytes] = mapped_column(HASH, nullable=False)
    occurrence_strategy: Mapped[str] = mapped_column(sa.String(24), nullable=False)
    occurrence_identity_version: Mapped[int | None] = mapped_column(sa.SmallInteger)
    occurrence_fingerprint_version: Mapped[int | None] = mapped_column(sa.SmallInteger)
    definition_identity_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    exposure_identity_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    finding_identity_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    descriptor_sha256: Mapped[bytes] = mapped_column(HASH, nullable=False)
    compatibility_sha256: Mapped[bytes] = mapped_column(HASH, nullable=False)
    status: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'APPROVED'"), nullable=False
    )
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=NOW, nullable=False
    )
    created_by_revision: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    retired_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    retire_reason: Mapped[str | None] = mapped_column(sa.String(1000))
    retire_correlation_id: Mapped[UUID | None] = mapped_column(UUID_TYPE)


class SourceContractUniversalBinding(Base):
    __tablename__ = "source_contract_universal_bindings"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_source_contract_univ_bindings"),
        sa.ForeignKeyConstraint(
            ["source_contract_id"],
            ["source.source_contracts.id"],
            name="fk_source_contract_univ_contract",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["manifest_key", "manifest_version"],
            [
                "ingestion.universal_source_manifests.manifest_key",
                "ingestion.universal_source_manifests.manifest_version",
            ],
            name="fk_source_contract_univ_manifest",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "source_contract_id", "binding_version", name="uq_source_contract_univ_binding"
        ),
        sa.UniqueConstraint(
            "id",
            "source_contract_id",
            "manifest_key",
            "manifest_version",
            "binding_descriptor_sha256",
            name="uq_source_contract_univ_binding_shape",
        ),
        sa.CheckConstraint(
            "octet_length(source_contract_descriptor_sha256)=32 "
            "AND octet_length(binding_descriptor_sha256)=32",
            name="source_contract_univ_hashes",
        ),
        sa.CheckConstraint(
            "binding_version>=1 AND version_no>=1 "
            "AND status IN ('ENABLED','DISABLED') "
            "AND ((status='ENABLED' AND disabled_at IS NULL "
            "AND disable_reason IS NULL AND disable_correlation_id IS NULL) OR "
            "(status='DISABLED' AND disabled_at IS NOT NULL "
            "AND char_length(btrim(disable_reason)) BETWEEN 1 AND 1000 "
            "AND disable_correlation_id IS NOT NULL))",
            name="source_contract_univ_state",
        ),
        sa.Index(
            "uq_source_contract_univ_enabled",
            "source_contract_id",
            unique=True,
            postgresql_where=sa.text("status='ENABLED'"),
        ),
        {"schema": "source"},
    )
    id: Mapped[UUID] = mapped_column(UUID_TYPE, server_default=sa.text("uuidv7()"), nullable=False)
    source_contract_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    binding_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    manifest_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    manifest_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    source_contract_family: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    source_contract_version: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    source_contract_descriptor_sha256: Mapped[bytes] = mapped_column(HASH, nullable=False)
    binding_descriptor_sha256: Mapped[bytes] = mapped_column(HASH, nullable=False)
    status: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'ENABLED'"), nullable=False
    )
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=NOW, nullable=False
    )
    created_by_revision: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    disabled_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    disable_reason: Mapped[str | None] = mapped_column(sa.String(1000))
    disable_correlation_id: Mapped[UUID | None] = mapped_column(UUID_TYPE)


class UniversalCatalogCommandReceipt(Base):
    __tablename__ = "universal_catalog_command_receipts"
    __table_args__ = (
        sa.PrimaryKeyConstraint("correlation_id", name="pk_universal_catalog_receipts"),
        sa.CheckConstraint(
            "command_type IN ('RETIRE_AUTHORITY','RETIRE_MANIFEST','DISABLE_BINDING') "
            "AND object_kind IN ('AUTHORITY','MANIFEST','BINDING') "
            "AND object_version>=1 "
            "AND actor_kind='SYSTEM' AND system_authority='DEPLOYMENT_MIGRATOR' "
            "AND result IN ('APPLIED','NO_CHANGE')",
            name="univ_catalog_receipt_shape",
        ),
        sa.CheckConstraint(
            "fingerprint_version=1 AND octet_length(request_fingerprint)=32",
            name="univ_catalog_receipt_fingerprint",
        ),
        {"schema": "ingestion"},
    )
    correlation_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    command_type: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    request_fingerprint: Mapped[bytes] = mapped_column(HASH, nullable=False)
    fingerprint_version: Mapped[int] = mapped_column(
        sa.SmallInteger, server_default=sa.text("1"), nullable=False
    )
    object_kind: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    object_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    object_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    actor_kind: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    system_authority: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    result: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    completed_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=NOW, nullable=False
    )


class UniversalCatalogEvent(Base):
    __tablename__ = "universal_catalog_events"
    __table_args__ = (
        sa.PrimaryKeyConstraint("event_id", name="pk_universal_catalog_events"),
        sa.ForeignKeyConstraint(
            ["correlation_id"],
            ["ingestion.universal_catalog_command_receipts.correlation_id"],
            name="fk_univ_catalog_event_receipt",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "correlation_id", "event_sequence", name="uq_univ_catalog_event_sequence"
        ),
        sa.CheckConstraint(
            "event_sequence>=1 AND object_version>=1 AND actor_kind='SYSTEM' "
            "AND system_authority='DEPLOYMENT_MIGRATOR' "
            "AND char_length(btrim(reason)) BETWEEN 1 AND 1000",
            name="univ_catalog_event_shape",
        ),
        {"schema": "ingestion"},
    )
    event_id: Mapped[UUID] = mapped_column(
        UUID_TYPE, server_default=sa.text("uuidv7()"), nullable=False
    )
    correlation_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    event_sequence: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    object_kind: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    object_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    object_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    previous_state: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    new_state: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    actor_kind: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    system_authority: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    reason: Mapped[str] = mapped_column(sa.String(1000), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=NOW, nullable=False
    )


class ImportBatchUniversalContract(Base):
    __tablename__ = "import_batch_universal_contracts"
    __table_args__ = (
        sa.PrimaryKeyConstraint("tenant_id", "batch_id", name="pk_import_batch_univ_contracts"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "batch_id"],
            ["ingestion.import_batches.tenant_id", "ingestion.import_batches.id"],
            name="fk_import_batch_univ_batch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            [
                "binding_id",
                "source_contract_id",
                "manifest_key",
                "manifest_version",
                "binding_descriptor_sha256",
            ],
            [
                "source.source_contract_universal_bindings.id",
                "source.source_contract_universal_bindings.source_contract_id",
                "source.source_contract_universal_bindings.manifest_key",
                "source.source_contract_universal_bindings.manifest_version",
                "source.source_contract_universal_bindings.binding_descriptor_sha256",
            ],
            name="fk_import_batch_univ_binding",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "expected_record_count BETWEEN 1 AND 10000000", name="import_batch_univ_count"
        ),
        sa.CheckConstraint(
            "version_no>=1 AND "
            "((canonical_set_state='OPEN' AND sealed_at IS NULL) OR "
            "(canonical_set_state='SEALED' AND sealed_at IS NOT NULL))",
            name="import_batch_univ_state",
        ),
        {"schema": "ingestion"},
    )
    tenant_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    batch_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    binding_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    source_contract_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    manifest_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    manifest_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    binding_descriptor_sha256: Mapped[bytes] = mapped_column(HASH, nullable=False)
    expected_record_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    canonical_set_state: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'OPEN'"), nullable=False
    )
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=NOW, nullable=False
    )
    sealed_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))


class StagingCanonicalObservation(Base):
    __tablename__ = "staging_canonical_observations"
    __table_args__ = (
        sa.PrimaryKeyConstraint(
            "tenant_id", "staging_record_id", name="pk_stg_canonical_observations"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "staging_record_id", "batch_id"],
            [
                "ingestion.staging_records.tenant_id",
                "ingestion.staging_records.id",
                "ingestion.staging_records.batch_id",
            ],
            name="fk_stg_canon_record_batch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "source_instance_id"],
            ["source.source_instances.tenant_id", "source.source_instances.id"],
            name="fk_stg_canon_source_instance",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["manifest_key", "manifest_version"],
            [
                "ingestion.universal_source_manifests.manifest_key",
                "ingestion.universal_source_manifests.manifest_version",
            ],
            name="fk_stg_canon_manifest",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["definition_authority_key", "authority_registry_version"],
            [
                "ingestion.definition_authority_registry.authority_key",
                "ingestion.definition_authority_registry.registry_version",
            ],
            name="fk_stg_canon_authority",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "schema_version=1 "
            "AND canonicalization_key IN "
            "('CANONICAL_SECURITY_OBSERVATION','TIVM_MULTISCANNER_CSV_CANONICAL_ROW') "
            "AND canonicalization_version=1 "
            "AND assessment_type IN ('VULNERABILITY_SCAN','WEB_APPLICATION_SCAN',"
            "'PENETRATION_TEST','CONFIGURATION_ASSESSMENT')",
            name="stg_canon_schema",
        ),
        sa.CheckConstraint(
            "octet_length(canonical_envelope_bytes) BETWEEN 1 AND 1048576",
            name="stg_canon_envelope_size",
        ),
        sa.CheckConstraint(
            "octet_length(canonical_envelope_sha256)=32 "
            "AND ((processability_state='PROCESSABLE' "
            "AND exposure_identity_version=1 "
            "AND octet_length(exposure_identity_sha256)=32) "
            "OR (processability_state='NOT_PROCESSABLE' "
            "AND (exposure_identity_version IS NULL OR exposure_identity_version=1) "
            "AND (exposure_identity_sha256 IS NULL "
            "OR octet_length(exposure_identity_sha256)=32))) "
            "AND validation_fingerprint_version>=1 "
            "AND octet_length(validation_fingerprint_sha256)=32 "
            "AND source_record_fingerprint_version IS NULL "
            "AND source_record_fingerprint_sha256 IS NULL",
            name="stg_canon_identity_pairs",
        ),
        sa.CheckConstraint(
            "(definition_identity_basis='STABLE_ID' "
            "AND normalized_source_definition_id IS NOT NULL "
            "AND definition_identity_version=1 "
            "AND octet_length(definition_identity_sha256)=32) OR "
            "(definition_identity_basis='UNAVAILABLE' "
            "AND normalized_source_definition_id IS NULL "
            "AND definition_identity_version IS NULL "
            "AND definition_identity_sha256 IS NULL "
            "AND processability_state='NOT_PROCESSABLE')",
            name="stg_canon_definition_shape",
        ),
        sa.CheckConstraint(
            "(processability_state='PROCESSABLE' "
            "AND source_asset_identity_version=1 "
            "AND octet_length(source_asset_identity_sha256)=32) OR "
            "(processability_state='NOT_PROCESSABLE' "
            "AND (source_asset_identity_version IS NULL "
            "OR source_asset_identity_version=1) "
            "AND (source_asset_identity_sha256 IS NULL "
            "OR octet_length(source_asset_identity_sha256)=32))",
            name="stg_canon_source_asset_identity",
        ),
        sa.CheckConstraint(
            "occurrence_strategy IN ('STRONG_ID','FINGERPRINT','NONE') AND "
            "((occurrence_strategy='STRONG_ID' "
            "AND source_occurrence_identity_version>=1 "
            "AND octet_length(source_occurrence_identity_sha256)=32 "
            "AND source_occurrence_fingerprint_version IS NULL "
            "AND source_occurrence_fingerprint_sha256 IS NULL) OR "
            "(occurrence_strategy='FINGERPRINT' "
            "AND source_occurrence_identity_version IS NULL "
            "AND source_occurrence_identity_sha256 IS NULL "
            "AND source_occurrence_fingerprint_version>=1 "
            "AND octet_length(source_occurrence_fingerprint_sha256)=32) OR "
            "(canonicalization_key='TIVM_MULTISCANNER_CSV_CANONICAL_ROW' "
            "AND processability_state='NOT_PROCESSABLE' "
            "AND occurrence_strategy='NONE' "
            "AND source_occurrence_identity_version IS NULL "
            "AND source_occurrence_identity_sha256 IS NULL "
            "AND source_occurrence_fingerprint_version IS NULL "
            "AND source_occurrence_fingerprint_sha256 IS NULL) OR "
            "(processability_state='NOT_PROCESSABLE' "
            "AND occurrence_strategy IN ('STRONG_ID','FINGERPRINT')))",
            name="stg_canon_occurrence_strategy",
        ),
        sa.CheckConstraint(
            "(canonicalization_key='CANONICAL_SECURITY_OBSERVATION' "
            "AND normalized_source_occurrence_id IS NULL "
            "AND source_finding_identity_version IS NULL "
            "AND source_finding_identity_sha256 IS NULL "
            "AND evidence_fingerprint_version IS NULL "
            "AND evidence_fingerprint_sha256 IS NULL "
            "AND material_fingerprint_version IS NULL "
            "AND material_fingerprint_sha256 IS NULL) OR "
            "(canonicalization_key='TIVM_MULTISCANNER_CSV_CANONICAL_ROW' "
            "AND material_fingerprint_version=1 "
            "AND octet_length(material_fingerprint_sha256)=32 "
            "AND ((source_finding_identity_version IS NULL "
            "AND source_finding_identity_sha256 IS NULL) OR "
            "(source_finding_identity_version=1 "
            "AND octet_length(source_finding_identity_sha256)=32)) "
            "AND ((evidence_fingerprint_version IS NULL "
            "AND evidence_fingerprint_sha256 IS NULL) OR "
            "(evidence_fingerprint_version=1 "
            "AND octet_length(evidence_fingerprint_sha256)=32)) "
            "AND ((source_occurrence_identity_version IS NULL "
            "AND normalized_source_occurrence_id IS NULL) OR "
            "(source_occurrence_identity_version=1 "
            "AND normalized_source_occurrence_id IS NOT NULL)))",
            name="stg_canon_multiscanner_shape",
        ),
        sa.CheckConstraint(
            "semantic_fingerprint_version IS NULL AND semantic_fingerprint_sha256 IS NULL",
            name="stg_canon_semantic_reserved",
        ),
        sa.CheckConstraint(
            "processability_state IN ('PROCESSABLE','NOT_PROCESSABLE') "
            "AND classification_projection_state IN ('EVALUABLE','NOT_EVALUABLE')",
            name="stg_canon_processability",
        ),
        sa.CheckConstraint(
            "(port_state='PRESENT')=(port_value IS NOT NULL) "
            "AND (port_value IS NULL OR port_value BETWEEN 0 AND 65535) "
            "AND (transport_protocol_state='PRESENT')=(transport_protocol_value IS NOT NULL) "
            "AND (application_service_state='PRESENT')=(application_service_value IS NOT NULL) "
            "AND (url_state='PRESENT')=(url_value IS NOT NULL) "
            "AND (transport_indicator_state='PRESENT')=(transport_indicator_value IS NOT NULL) "
            "AND (tls_enabled_state='PRESENT')=(tls_enabled_value IS NOT NULL) "
            "AND (tls_protocol_state='PRESENT')=(tls_protocol_value IS NOT NULL) "
            "AND (tls_version_state='PRESENT')=(tls_version_value IS NOT NULL) "
            "AND port_state IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE') "
            "AND transport_protocol_state IN "
            "('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE') "
            "AND application_service_state IN "
            "('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE') "
            "AND url_state IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE') "
            "AND transport_security_state IN "
            "('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE') "
            "AND transport_indicator_state IN "
            "('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE') "
            "AND tls_enabled_state IN "
            "('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE') "
            "AND tls_protocol_state IN "
            "('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE') "
            "AND tls_version_state IN "
            "('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE')",
            name="stg_canon_exposure_states",
        ),
        sa.Index("ix_stg_canon_batch_sequence", "tenant_id", "batch_id", "staging_record_id"),
        sa.Index(
            "ix_stg_canon_definition_identity",
            "tenant_id",
            "definition_identity_version",
            "definition_identity_sha256",
            postgresql_where=sa.text("definition_identity_sha256 IS NOT NULL"),
        ),
        sa.Index(
            "ix_stg_canon_occurrence_identity",
            "tenant_id",
            "source_occurrence_identity_version",
            "source_occurrence_identity_sha256",
            postgresql_where=sa.text("source_occurrence_identity_sha256 IS NOT NULL"),
        ),
        sa.Index(
            "ix_stg_canon_occurrence_fingerprint",
            "tenant_id",
            "source_occurrence_fingerprint_version",
            "source_occurrence_fingerprint_sha256",
            postgresql_where=sa.text("source_occurrence_fingerprint_sha256 IS NOT NULL"),
        ),
        sa.Index(
            "ix_stg_canon_source_finding_identity",
            "tenant_id",
            "source_instance_id",
            "source_namespace",
            "source_finding_identity_version",
            "source_finding_identity_sha256",
            postgresql_where=sa.text("source_finding_identity_sha256 IS NOT NULL"),
        ),
        sa.Index(
            "ix_stg_canon_material_identity",
            "tenant_id",
            "material_fingerprint_version",
            "material_fingerprint_sha256",
            postgresql_where=sa.text("material_fingerprint_sha256 IS NOT NULL"),
        ),
        sa.Index("ix_stg_canon_processability", "tenant_id", "batch_id", "processability_state"),
        {"schema": "ingestion"},
    )
    tenant_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    staging_record_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    batch_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    schema_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    manifest_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    manifest_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    canonicalization_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    canonicalization_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    canonical_envelope_bytes: Mapped[bytes] = mapped_column(HASH, nullable=False)
    canonical_envelope_sha256: Mapped[bytes] = mapped_column(
        HASH, sa.Computed("sha256(canonical_envelope_bytes)", persisted=True), nullable=False
    )
    assessment_type: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    source_instance_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    source_namespace: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    definition_authority_key: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    authority_registry_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    definition_kind: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    normalized_source_definition_id: Mapped[str | None] = mapped_column(sa.String(512))
    definition_identity_basis: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    definition_identity_version: Mapped[int | None] = mapped_column(sa.SmallInteger)
    definition_identity_sha256: Mapped[bytes | None] = mapped_column(HASH)
    exposure_identity_version: Mapped[int | None] = mapped_column(sa.SmallInteger)
    exposure_identity_sha256: Mapped[bytes | None] = mapped_column(HASH)
    source_asset_identity_version: Mapped[int | None] = mapped_column(sa.SmallInteger)
    source_asset_identity_sha256: Mapped[bytes | None] = mapped_column(HASH)
    occurrence_strategy: Mapped[str] = mapped_column(sa.String(24), nullable=False)
    source_occurrence_identity_version: Mapped[int | None] = mapped_column(sa.SmallInteger)
    source_occurrence_identity_sha256: Mapped[bytes | None] = mapped_column(HASH)
    source_occurrence_fingerprint_version: Mapped[int | None] = mapped_column(sa.SmallInteger)
    source_occurrence_fingerprint_sha256: Mapped[bytes | None] = mapped_column(HASH)
    normalized_source_occurrence_id: Mapped[str | None] = mapped_column(sa.String(512))
    source_finding_identity_version: Mapped[int | None] = mapped_column(sa.SmallInteger)
    source_finding_identity_sha256: Mapped[bytes | None] = mapped_column(HASH)
    evidence_fingerprint_version: Mapped[int | None] = mapped_column(sa.SmallInteger)
    evidence_fingerprint_sha256: Mapped[bytes | None] = mapped_column(HASH)
    material_fingerprint_version: Mapped[int | None] = mapped_column(sa.SmallInteger)
    material_fingerprint_sha256: Mapped[bytes | None] = mapped_column(HASH)
    source_record_fingerprint_version: Mapped[int | None] = mapped_column(sa.SmallInteger)
    source_record_fingerprint_sha256: Mapped[bytes | None] = mapped_column(HASH)
    validation_fingerprint_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    validation_fingerprint_sha256: Mapped[bytes] = mapped_column(HASH, nullable=False)
    semantic_fingerprint_version: Mapped[int | None] = mapped_column(sa.SmallInteger)
    semantic_fingerprint_sha256: Mapped[bytes | None] = mapped_column(HASH)
    processability_state: Mapped[str] = mapped_column(sa.String(24), nullable=False)
    classification_projection_state: Mapped[str] = mapped_column(sa.String(24), nullable=False)
    port_state: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    port_value: Mapped[int | None] = mapped_column(sa.Integer)
    transport_protocol_state: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    transport_protocol_value: Mapped[str | None] = mapped_column(sa.String(32))
    application_service_state: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    application_service_value: Mapped[str | None] = mapped_column(sa.String(128))
    url_state: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    url_value: Mapped[str | None] = mapped_column(sa.String(4096))
    transport_security_state: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    transport_indicator_state: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    transport_indicator_value: Mapped[str | None] = mapped_column(sa.String(128))
    tls_enabled_state: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    tls_enabled_value: Mapped[bool | None] = mapped_column(sa.Boolean)
    tls_protocol_state: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    tls_protocol_value: Mapped[str | None] = mapped_column(sa.String(32))
    tls_version_state: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    tls_version_value: Mapped[str | None] = mapped_column(sa.String(32))
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=NOW, nullable=False
    )


class CanonicalObservationAssetIdentifier(Base):
    __tablename__ = "canonical_observation_asset_identifiers"
    __table_args__ = (
        sa.PrimaryKeyConstraint(
            "tenant_id",
            "staging_record_id",
            "identifier_sequence",
            name="pk_canonical_asset_identifiers",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "staging_record_id"],
            [
                "ingestion.staging_canonical_observations.tenant_id",
                "ingestion.staging_canonical_observations.staging_record_id",
            ],
            name="fk_canonical_asset_ids_observation",
            ondelete="RESTRICT",
        ),
        sa.Index(
            "uq_canonical_asset_ids_exact",
            "tenant_id",
            "staging_record_id",
            "identifier_type",
            "identifier_namespace",
            "normalized_value",
            unique=True,
            postgresql_nulls_not_distinct=True,
            postgresql_where=sa.text("presence_state='PRESENT'"),
        ),
        sa.CheckConstraint(
            "identifier_sequence BETWEEN 1 AND 64", name="canonical_asset_ids_sequence"
        ),
        sa.CheckConstraint(
            "identifier_type IN "
            "('IP_ADDRESS','FQDN','DNS_NAME','HOSTNAME','NETBIOS',"
            "'SOURCE_ASSET_ID','OTHER')",
            name="canonical_asset_ids_type",
        ),
        sa.CheckConstraint(
            "presence_state IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE')",
            name="canonical_asset_ids_presence",
        ),
        sa.CheckConstraint(
            "(presence_state='PRESENT' AND normalized_value IS NOT NULL "
            "AND normalizer_key IS NOT NULL AND normalizer_version>=1) OR "
            "(presence_state<>'PRESENT' AND normalized_value IS NULL "
            "AND normalizer_key IS NULL AND normalizer_version IS NULL)",
            name="canonical_asset_ids_value_shape",
        ),
        sa.CheckConstraint(
            "identity_strength IN ('STRONG','CONTEXTUAL','WEAK') "
            "AND (identifier_type<>'IP_ADDRESS' OR identity_strength='CONTEXTUAL')",
            name="canonical_asset_ids_strength",
        ),
        {"schema": "ingestion"},
    )
    tenant_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    staging_record_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    identifier_sequence: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    identifier_type: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    identifier_namespace: Mapped[str | None] = mapped_column(sa.String(128))
    presence_state: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    raw_value: Mapped[str | None] = mapped_column(sa.String(2048))
    normalized_value: Mapped[str | None] = mapped_column(sa.String(2048))
    normalizer_key: Mapped[str | None] = mapped_column(sa.String(128))
    normalizer_version: Mapped[int | None] = mapped_column(sa.SmallInteger)
    identity_strength: Mapped[str] = mapped_column(sa.String(16), nullable=False)


class CanonicalObservationSourceTimestamp(Base):
    __tablename__ = "canonical_observation_source_timestamps"
    __table_args__ = (
        sa.PrimaryKeyConstraint(
            "tenant_id",
            "staging_record_id",
            "timestamp_kind",
            name="pk_canonical_source_timestamps",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "staging_record_id"],
            [
                "ingestion.staging_canonical_observations.tenant_id",
                "ingestion.staging_canonical_observations.staging_record_id",
            ],
            name="fk_canonical_timestamps_observation",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "timestamp_kind IN ('OBSERVED_AT','FIRST_SEEN_AT','LAST_SEEN_AT','LAST_FIXED_AT')",
            name="canonical_timestamp_kind",
        ),
        sa.CheckConstraint(
            "presence_state IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE')",
            name="canonical_timestamp_presence",
        ),
        sa.CheckConstraint(
            "utc_offset_seconds IS NULL OR utc_offset_seconds BETWEEN -64800 AND 64800",
            name="canonical_timestamp_offset",
        ),
        sa.CheckConstraint(
            "zone_basis IS NULL OR zone_basis IN "
            "('UNSPECIFIED','EXPLICIT_ZONE','EXPLICIT_OFFSET','CONTRACT_DECLARED')",
            name="canonical_timestamp_zone",
        ),
        sa.CheckConstraint(
            "(presence_state='PRESENT' AND raw_value IS NOT NULL "
            "AND local_datetime IS NOT NULL AND zone_basis IS NOT NULL "
            "AND precision IN ('DATE','MINUTE','SECOND','MICROSECOND') "
            "AND parser_key IS NOT NULL "
            "AND parser_version IS NOT NULL) OR "
            "(presence_state<>'PRESENT' AND local_datetime IS NULL "
            "AND instant_utc IS NULL)) "
            "AND (zone_basis IS DISTINCT FROM 'UNSPECIFIED' OR "
            "(zone_name IS NULL AND utc_offset_seconds IS NULL AND instant_utc IS NULL))",
            name="canonical_timestamp_shape",
        ),
        {"schema": "ingestion"},
    )
    tenant_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    staging_record_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    timestamp_kind: Mapped[str] = mapped_column(sa.String(24), nullable=False)
    presence_state: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    raw_value: Mapped[str | None] = mapped_column(sa.String(256))
    local_datetime: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=False))
    zone_basis: Mapped[str | None] = mapped_column(sa.String(24))
    zone_name: Mapped[str | None] = mapped_column(sa.String(64))
    utc_offset_seconds: Mapped[int | None] = mapped_column(sa.Integer)
    instant_utc: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    precision: Mapped[str | None] = mapped_column(sa.String(16))
    parser_key: Mapped[str | None] = mapped_column(sa.String(128))
    parser_version: Mapped[str | None] = mapped_column(sa.String(64))


class MultiscannerCsvSourceTimestamp(Base):
    __tablename__ = "multiscanner_csv_source_timestamps"
    __table_args__ = (
        sa.PrimaryKeyConstraint(
            "tenant_id",
            "staging_record_id",
            "timestamp_key",
            name="pk_multiscanner_csv_timestamps",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "staging_record_id"],
            [
                "ingestion.staging_canonical_observations.tenant_id",
                "ingestion.staging_canonical_observations.staging_record_id",
            ],
            name="fk_multiscanner_csv_timestamp_row",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "char_length(btrim(timestamp_key)) BETWEEN 1 AND 128",
            name="multiscanner_csv_timestamp_key",
        ),
        sa.CheckConstraint(
            "presence_state IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE')",
            name="multiscanner_csv_timestamp_presence",
        ),
        sa.CheckConstraint(
            "zone_basis IS NULL OR zone_basis IN "
            "('UNSPECIFIED','EXPLICIT_ZONE','EXPLICIT_OFFSET','CONTRACT_DECLARED')",
            name="multiscanner_csv_timestamp_zone",
        ),
        sa.CheckConstraint(
            "offset_text IS NULL OR offset_text ~ '^[+-][0-9]{2}:[0-9]{2}$'",
            name="multiscanner_csv_timestamp_offset",
        ),
        sa.CheckConstraint(
            "source_text_sha256 IS NULL OR octet_length(source_text_sha256)=32",
            name="multiscanner_csv_timestamp_hash",
        ),
        sa.CheckConstraint(
            "((presence_state='PRESENT' AND local_datetime IS NOT NULL "
            "AND zone_basis IS NOT NULL "
            "AND precision IN ('DATE','MINUTE','SECOND','MICROSECOND') "
            "AND octet_length(source_text_sha256)=32) OR "
            "(presence_state<>'PRESENT' AND local_datetime IS NULL "
            "AND zone_basis IS NULL AND offset_text IS NULL AND zone_name IS NULL "
            "AND instant_utc IS NULL AND precision IS NULL "
            "AND source_text_sha256 IS NULL))",
            name="multiscanner_csv_timestamp_shape",
        ),
        sa.CheckConstraint(
            "zone_basis IS DISTINCT FROM 'UNSPECIFIED' OR "
            "(offset_text IS NULL AND zone_name IS NULL AND instant_utc IS NULL)",
            name="multiscanner_csv_timestamp_unspecified",
        ),
        sa.Index(
            "ix_multiscanner_csv_timestamp_row",
            "tenant_id",
            "staging_record_id",
        ),
        {"schema": "ingestion"},
    )
    tenant_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    staging_record_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    timestamp_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    presence_state: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    local_datetime: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=False))
    zone_basis: Mapped[str | None] = mapped_column(sa.String(24))
    offset_text: Mapped[str | None] = mapped_column(sa.String(16))
    zone_name: Mapped[str | None] = mapped_column(sa.String(64))
    instant_utc: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    precision: Mapped[str | None] = mapped_column(sa.String(16))
    source_text_sha256: Mapped[bytes | None] = mapped_column(HASH)
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=NOW, nullable=False
    )


class StagingClassificationMaterialization(Base):
    __tablename__ = "staging_classification_materializations"
    __table_args__ = (
        sa.PrimaryKeyConstraint(
            "tenant_id", "staging_record_id", name="pk_stg_class_materializations"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "staging_record_id"],
            [
                "ingestion.staging_canonical_observations.tenant_id",
                "ingestion.staging_canonical_observations.staging_record_id",
            ],
            name="fk_stg_class_materialization_record",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "projection_state IN ('EVALUABLE','NOT_EVALUABLE')", name="stg_class_projection"
        ),
        sa.CheckConstraint(
            "evaluation_result='NOT_EVALUATED' AND result_contract_version=1",
            name="stg_class_result_0032",
        ),
        sa.CheckConstraint(
            "octet_length(result_manifest_bytes) BETWEEN 1 AND 65536",
            name="stg_class_manifest_size",
        ),
        sa.CheckConstraint(
            "materialization_fingerprint_version=1 "
            "AND octet_length(materialization_fingerprint_sha256)=32",
            name="stg_class_materialization_fingerprint",
        ),
        {"schema": "ingestion"},
    )
    tenant_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    staging_record_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    batch_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    projection_state: Mapped[str] = mapped_column(sa.String(24), nullable=False)
    evaluation_result: Mapped[str] = mapped_column(sa.String(24), nullable=False)
    result_contract_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    result_manifest_bytes: Mapped[bytes] = mapped_column(HASH, nullable=False)
    result_manifest_sha256: Mapped[bytes] = mapped_column(
        HASH, sa.Computed("sha256(result_manifest_bytes)", persisted=True), nullable=False
    )
    materialization_fingerprint_version: Mapped[int] = mapped_column(
        sa.SmallInteger, nullable=False
    )
    materialization_fingerprint_sha256: Mapped[bytes] = mapped_column(HASH, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=NOW, nullable=False
    )


class StagingUniversalResolution(Base):
    __tablename__ = "staging_universal_resolutions"
    __table_args__ = (
        sa.PrimaryKeyConstraint(
            "tenant_id", "staging_record_id", name="pk_stg_universal_resolutions"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "staging_record_id", "batch_id"],
            [
                "ingestion.staging_records.tenant_id",
                "ingestion.staging_records.id",
                "ingestion.staging_records.batch_id",
            ],
            name="fk_stg_univ_resolution_record",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "technical_snapshot_v2_id"],
            ["ingestion.technical_snapshots_v2.tenant_id", "ingestion.technical_snapshots_v2.id"],
            name="fk_stg_univ_resolution_snapshot",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "resolved_asset_id"],
            ["asset.assets.tenant_id", "asset.assets.id"],
            name="fk_stg_univ_resolution_asset",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "resolution_state IN ('PENDING','MATCHED','NOT_PROCESSABLE')",
            name="stg_univ_resolution_state",
        ),
        sa.CheckConstraint(
            "(resolution_state='MATCHED' AND resolved_asset_id IS NOT NULL "
            "AND finding_identity_scheme='UNIVERSAL_FINDING' "
            "AND finding_identity_version=2 "
            "AND octet_length(finding_identity_sha256)=32) OR "
            "(resolution_state<>'MATCHED' AND resolved_asset_id IS NULL "
            "AND finding_identity_scheme IS NULL "
            "AND finding_identity_version IS NULL "
            "AND finding_identity_sha256 IS NULL)",
            name="stg_univ_resolution_identity",
        ),
        sa.CheckConstraint(
            "(state='PENDING' AND version_no=1 AND materialized_at IS NULL "
            "AND materialization_fingerprint_version IS NULL "
            "AND materialization_fingerprint_sha256 IS NULL) OR "
            "(state='MATERIALIZED' AND version_no=2 "
            "AND materialized_at IS NOT NULL "
            "AND ((resolution_state='MATCHED' "
            "AND materialization_fingerprint_version=1 "
            "AND octet_length(materialization_fingerprint_sha256)=32) OR "
            "(resolution_state='NOT_PROCESSABLE' "
            "AND materialization_fingerprint_version IS NULL "
            "AND materialization_fingerprint_sha256 IS NULL)))",
            name="stg_univ_resolution_lifecycle",
        ),
        {"schema": "ingestion"},
    )
    tenant_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    staging_record_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    batch_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    technical_snapshot_v2_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    resolved_asset_id: Mapped[UUID | None] = mapped_column(UUID_TYPE)
    resolution_state: Mapped[str] = mapped_column(sa.String(24), nullable=False)
    finding_identity_scheme: Mapped[str | None] = mapped_column(sa.String(32))
    finding_identity_version: Mapped[int | None] = mapped_column(sa.SmallInteger)
    finding_identity_sha256: Mapped[bytes | None] = mapped_column(HASH)
    materialization_fingerprint_version: Mapped[int | None] = mapped_column(sa.SmallInteger)
    materialization_fingerprint_sha256: Mapped[bytes | None] = mapped_column(HASH)
    state: Mapped[str] = mapped_column(
        sa.String(16), server_default=sa.text("'PENDING'"), nullable=False
    )
    version_no: Mapped[int] = mapped_column(
        sa.BigInteger, server_default=sa.text("1"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=NOW, nullable=False
    )
    materialized_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))


class TechnicalSnapshotV2(Base):
    __tablename__ = "technical_snapshots_v2"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_technical_snapshots_v2"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_technical_snapshots_v2_tenant_id"),
        sa.UniqueConstraint("tenant_id", "batch_id", name="uq_technical_snapshots_v2_batch"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "batch_id"],
            ["ingestion.import_batches.tenant_id", "ingestion.import_batches.id"],
            name="fk_tech_snapshot_v2_batch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "profile_run_id", "batch_id"],
            [
                "ingestion.profile_runs.tenant_id",
                "ingestion.profile_runs.id",
                "ingestion.profile_runs.batch_id",
            ],
            name="fk_tech_snapshot_v2_profile",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "parser_run_id", "batch_id"],
            [
                "ingestion.parser_runs.tenant_id",
                "ingestion.parser_runs.id",
                "ingestion.parser_runs.batch_id",
            ],
            name="fk_tech_snapshot_v2_parser",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["manifest_key", "manifest_version"],
            [
                "ingestion.universal_source_manifests.manifest_key",
                "ingestion.universal_source_manifests.manifest_version",
            ],
            name="fk_tech_snapshot_v2_manifest",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_principal_id"],
            ["iam.principals.id"],
            name="fk_tech_snapshot_v2_actor",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "snapshot_schema_version=2 AND membership_chain_version=1 "
            "AND canonical_schema_version=1 AND canonicalization_version=1 "
            "AND canonical_manifest_version=1 AND classification_manifest_version=1 "
            "AND issue_manifest_version=1 AND snapshot_manifest_version=1",
            name="tech_snapshot_v2_versions",
        ),
        sa.CheckConstraint(
            "octet_length(canonical_manifest_bytes) BETWEEN 1 AND 65536 "
            "AND octet_length(classification_manifest_bytes) BETWEEN 1 AND 65536 "
            "AND octet_length(issue_manifest_bytes) BETWEEN 1 AND 65536 "
            "AND octet_length(snapshot_manifest_bytes) BETWEEN 1 AND 65536",
            name="tech_snapshot_v2_manifest_sizes",
        ),
        sa.CheckConstraint(
            "octet_length(artifact_sha256)=32 "
            "AND octet_length(source_contract_descriptor_sha256)=32 "
            "AND octet_length(parser_descriptor_sha256)=32 "
            "AND octet_length(mapping_descriptor_sha256)=32 "
            "AND octet_length(normalizer_manifest_sha256)=32 "
            "AND octet_length(canonical_membership_root_sha256)=32 "
            "AND octet_length(classification_membership_root_sha256)=32 "
            "AND octet_length(issue_membership_root_sha256)=32 "
            "AND octet_length(snapshot_sha256)=32",
            name="tech_snapshot_v2_roots",
        ),
        sa.CheckConstraint(
            "total_records BETWEEN 1 AND 10000000 "
            "AND canonical_records=total_records "
            "AND processable_records>=0 "
            "AND not_processable_records>=0 "
            "AND processable_records+not_processable_records=canonical_records "
            "AND not_evaluable_records>=0 "
            "AND not_evaluable_records<=canonical_records "
            "AND classification_not_evaluated_records=canonical_records "
            "AND warning_count>=0 AND error_count>=0",
            name="tech_snapshot_v2_counters",
        ),
        sa.CheckConstraint(
            "(state='BUILDING' AND version_no=1 AND finalized_at IS NULL) OR "
            "(state='FINALIZED' AND version_no=2 AND finalized_at IS NOT NULL)",
            name="tech_snapshot_v2_state",
        ),
        sa.Index("ix_tech_snapshot_v2_parser", "tenant_id", "parser_run_id"),
        sa.Index("ix_tech_snapshot_v2_state", "tenant_id", "state", "id"),
        {"schema": "ingestion"},
    )
    id: Mapped[UUID] = mapped_column(UUID_TYPE, server_default=sa.text("uuidv7()"), nullable=False)
    tenant_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    batch_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    profile_run_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    parser_run_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    manifest_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    manifest_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    artifact_sha256: Mapped[bytes] = mapped_column(HASH, nullable=False)
    source_contract_descriptor_sha256: Mapped[bytes] = mapped_column(HASH, nullable=False)
    authority_registry_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    canonical_schema_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    canonicalization_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    parser_descriptor_sha256: Mapped[bytes] = mapped_column(HASH, nullable=False)
    mapping_descriptor_sha256: Mapped[bytes] = mapped_column(HASH, nullable=False)
    normalizer_manifest_sha256: Mapped[bytes] = mapped_column(HASH, nullable=False)
    snapshot_schema_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    membership_chain_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    canonical_manifest_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    canonical_manifest_bytes: Mapped[bytes] = mapped_column(HASH, nullable=False)
    canonical_manifest_sha256: Mapped[bytes] = mapped_column(
        HASH, sa.Computed("sha256(canonical_manifest_bytes)", persisted=True), nullable=False
    )
    canonical_membership_root_sha256: Mapped[bytes] = mapped_column(HASH, nullable=False)
    classification_manifest_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    classification_manifest_bytes: Mapped[bytes] = mapped_column(HASH, nullable=False)
    classification_manifest_sha256: Mapped[bytes] = mapped_column(
        HASH, sa.Computed("sha256(classification_manifest_bytes)", persisted=True), nullable=False
    )
    classification_membership_root_sha256: Mapped[bytes] = mapped_column(HASH, nullable=False)
    issue_manifest_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    issue_manifest_bytes: Mapped[bytes] = mapped_column(HASH, nullable=False)
    issue_manifest_sha256: Mapped[bytes] = mapped_column(
        HASH, sa.Computed("sha256(issue_manifest_bytes)", persisted=True), nullable=False
    )
    issue_membership_root_sha256: Mapped[bytes] = mapped_column(HASH, nullable=False)
    snapshot_manifest_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    snapshot_manifest_bytes: Mapped[bytes] = mapped_column(HASH, nullable=False)
    snapshot_sha256: Mapped[bytes] = mapped_column(
        HASH, sa.Computed("sha256(snapshot_manifest_bytes)", persisted=True), nullable=False
    )
    total_records: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    canonical_records: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    processable_records: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    not_processable_records: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    not_evaluable_records: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    classification_not_evaluated_records: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    warning_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    error_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    state: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    created_by_principal_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=NOW, nullable=False
    )
    finalized_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    version_no: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)


class TechnicalSnapshotV2RecordMember(Base):
    __tablename__ = "technical_snapshot_v2_record_members"
    __table_args__ = (
        sa.PrimaryKeyConstraint(
            "tenant_id", "snapshot_id", "member_sequence", name="pk_tech_snapshot_v2_record_members"
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "snapshot_id",
            "staging_record_id",
            name="uq_tech_snapshot_v2_record_staging",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["ingestion.technical_snapshots_v2.tenant_id", "ingestion.technical_snapshots_v2.id"],
            name="fk_tech_snapshot_v2_record_snapshot",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "staging_record_id"],
            [
                "ingestion.staging_canonical_observations.tenant_id",
                "ingestion.staging_canonical_observations.staging_record_id",
            ],
            name="fk_tech_snapshot_v2_record_canonical",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "member_sequence BETWEEN 1 AND 10000000", name="tech_snapshot_v2_record_sequence"
        ),
        sa.CheckConstraint(
            "octet_length(canonical_member_bytes) BETWEEN 1 AND 2048 "
            "AND octet_length(classification_member_bytes) BETWEEN 1 AND 2048",
            name="tech_snapshot_v2_record_sizes",
        ),
        {"schema": "ingestion"},
    )
    tenant_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    snapshot_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    member_sequence: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    staging_record_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    canonical_member_bytes: Mapped[bytes] = mapped_column(HASH, nullable=False)
    canonical_member_sha256: Mapped[bytes] = mapped_column(
        HASH, sa.Computed("sha256(canonical_member_bytes)", persisted=True), nullable=False
    )
    classification_member_bytes: Mapped[bytes] = mapped_column(HASH, nullable=False)
    classification_member_sha256: Mapped[bytes] = mapped_column(
        HASH, sa.Computed("sha256(classification_member_bytes)", persisted=True), nullable=False
    )


class TechnicalSnapshotV2IssueMember(Base):
    __tablename__ = "technical_snapshot_v2_issue_members"
    __table_args__ = (
        sa.PrimaryKeyConstraint(
            "tenant_id", "snapshot_id", "issue_sequence", name="pk_tech_snapshot_v2_issue_members"
        ),
        sa.UniqueConstraint(
            "tenant_id", "snapshot_id", "staging_issue_id", name="uq_tech_snapshot_v2_issue_id"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["ingestion.technical_snapshots_v2.tenant_id", "ingestion.technical_snapshots_v2.id"],
            name="fk_tech_snapshot_v2_issue_snapshot",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "staging_issue_id"],
            ["ingestion.staging_issues.tenant_id", "ingestion.staging_issues.id"],
            name="fk_tech_snapshot_v2_issue_source",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "issue_sequence BETWEEN 1 AND 50000000", name="tech_snapshot_v2_issue_sequence"
        ),
        sa.CheckConstraint(
            "octet_length(issue_member_bytes) BETWEEN 1 AND 4096",
            name="tech_snapshot_v2_issue_size",
        ),
        {"schema": "ingestion"},
    )
    tenant_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    snapshot_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    issue_sequence: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)
    staging_issue_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    issue_member_bytes: Mapped[bytes] = mapped_column(HASH, nullable=False)
    issue_member_sha256: Mapped[bytes] = mapped_column(
        HASH, sa.Computed("sha256(issue_member_bytes)", persisted=True), nullable=False
    )


class ObservationReference(Base):
    __tablename__ = "observation_references"
    __table_args__ = (
        sa.PrimaryKeyConstraint("id", name="pk_observation_references"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_observation_references_tenant_id"),
        sa.UniqueConstraint(
            "tenant_id",
            "observation_id",
            "reference_sequence",
            name="uq_observation_references_sequence",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "observation_id",
            "reference_type",
            "reference_authority",
            "namespace",
            "normalized_value",
            name="uq_observation_references_exact",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "observation_id"],
            ["detection.observations.tenant_id", "detection.observations.id"],
            name="fk_observation_refs_observation",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"],
            ["knowledge.vulnerabilities.id"],
            name="fk_observation_refs_vulnerability",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["manifest_key", "manifest_version"],
            [
                "ingestion.universal_source_manifests.manifest_key",
                "ingestion.universal_source_manifests.manifest_version",
            ],
            name="fk_observation_refs_manifest",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint("reference_sequence BETWEEN 1 AND 64", name="observation_refs_sequence"),
        sa.CheckConstraint(
            "reference_type='CVE' AND reference_authority='CVE' "
            "AND namespace='CVE' "
            "AND normalized_value ~ '^CVE-[0-9]{4}-[0-9]{4,}$'",
            name="observation_refs_cve",
        ),
        sa.CheckConstraint(
            "(match_status='MATCHED' AND vulnerability_id IS NOT NULL) OR "
            "(match_status IN ('UNMATCHED','AMBIGUOUS') "
            "AND vulnerability_id IS NULL)",
            name="observation_refs_match",
        ),
        sa.Index("ix_observation_refs_observation", "tenant_id", "observation_id"),
        sa.Index("ix_observation_refs_identifier", "tenant_id", "normalized_value"),
        sa.Index(
            "ix_observation_refs_vulnerability",
            "tenant_id",
            "vulnerability_id",
            postgresql_where=sa.text("vulnerability_id IS NOT NULL"),
        ),
        {"schema": "detection"},
    )
    id: Mapped[UUID] = mapped_column(UUID_TYPE, server_default=sa.text("uuidv7()"), nullable=False)
    tenant_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    observation_id: Mapped[UUID] = mapped_column(UUID_TYPE, nullable=False)
    reference_sequence: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    reference_type: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    reference_authority: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    namespace: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    raw_value: Mapped[str] = mapped_column(sa.String(512), nullable=False)
    normalized_value: Mapped[str] = mapped_column(sa.String(512), nullable=False)
    normalizer_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    match_status: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    vulnerability_id: Mapped[UUID | None] = mapped_column(UUID_TYPE)
    manifest_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    manifest_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=NOW, nullable=False
    )


# The repository naming convention normally prefixes check suffixes with the table name.
# The approved 0032 design fixes shorter physical names, so mark those complete names as
# already converted after declarative construction.
for _table in (
    DefinitionAuthorityRegistry.__table__,
    UniversalSourceManifest.__table__,
    SourceContractUniversalBinding.__table__,
    UniversalCatalogCommandReceipt.__table__,
    UniversalCatalogEvent.__table__,
    ImportBatchUniversalContract.__table__,
    StagingCanonicalObservation.__table__,
    CanonicalObservationAssetIdentifier.__table__,
    CanonicalObservationSourceTimestamp.__table__,
    MultiscannerCsvSourceTimestamp.__table__,
    StagingClassificationMaterialization.__table__,
    StagingUniversalResolution.__table__,
    TechnicalSnapshotV2.__table__,
    TechnicalSnapshotV2RecordMember.__table__,
    TechnicalSnapshotV2IssueMember.__table__,
    ObservationReference.__table__,
):
    _prefix = f"ck_{_table.name}_"
    for _constraint in _table.constraints:
        if isinstance(_constraint, sa.CheckConstraint) and str(_constraint.name).startswith(
            _prefix
        ):
            _constraint.name = sa.schema.conv(f"ck_{str(_constraint.name)[len(_prefix) :]}")
