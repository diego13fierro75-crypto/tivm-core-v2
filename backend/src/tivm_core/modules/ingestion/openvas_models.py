"""Proyecciones físicas exclusivas de la publicación OpenVAS CSV 4E."""

from datetime import datetime
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from tivm_core.db.base import Base


class OpenvasContextualBinding(Base):
    __tablename__ = "openvas_contextual_bindings"
    __table_args__ = (
        sa.PrimaryKeyConstraint(
            "tenant_id", "identity_sha256", name="pk_openvas_contextual_bindings"
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "source_instance_id",
            "source_namespace",
            "canonical_ip",
            name="uq_openvas_contextual_scope",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "source_instance_id"],
            ["source.source_instances.tenant_id", "source.source_instances.id"],
            name="fk_openvas_binding_source",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["asset.assets.tenant_id", "asset.assets.id"],
            name="fk_openvas_binding_asset",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "identity_version=1 AND resolution_basis='OPENVAS_CONTEXTUAL_IP_V1' "
            "AND octet_length(identity_sha256)=32",
            name=sa.schema.conv("ck_openvas_binding_basis"),
        ),
        sa.CheckConstraint(
            "canonical_ip=host(canonical_ip::inet) AND "
            "char_length(btrim(source_namespace)) BETWEEN 1 AND 128",
            name=sa.schema.conv("ck_openvas_binding_ip"),
        ),
        sa.Index("ix_openvas_binding_asset", "tenant_id", "asset_id"),
        {"schema": "asset"},
    )
    tenant_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    source_instance_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    source_namespace: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    canonical_ip: Mapped[str] = mapped_column(sa.String(45), nullable=False)
    identity_version: Mapped[int] = mapped_column(sa.SmallInteger, nullable=False)
    identity_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    asset_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    resolution_basis: Mapped[str] = mapped_column(sa.String(48), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("clock_timestamp()"), nullable=False
    )


class OpenvasDefinition(Base):
    __tablename__ = "openvas_definitions"
    __table_args__ = (
        sa.PrimaryKeyConstraint(
            "tenant_id", "definition_identity_sha256", name="pk_openvas_definitions"
        ),
        sa.UniqueConstraint("tenant_id", "nvt_oid", name="uq_openvas_definitions_oid"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_openvas_definition_tenant",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "first_staging_record_id"],
            [
                "ingestion.staging_canonical_observations.tenant_id",
                "ingestion.staging_canonical_observations.staging_record_id",
            ],
            name="fk_openvas_definition_canonical",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "octet_length(definition_identity_sha256)=32 AND "
            "nvt_oid ~ '^1[.]3[.]6[.]1[.]4[.]1[.]25623[.]1[.]0[.][0-9]+$'",
            name=sa.schema.conv("ck_openvas_definition_identity"),
        ),
        {"schema": "knowledge"},
    )
    tenant_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    definition_identity_sha256: Mapped[bytes] = mapped_column(sa.LargeBinary, nullable=False)
    nvt_oid: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    title: Mapped[str | None] = mapped_column(sa.String(500))
    description: Mapped[str | None] = mapped_column(sa.Text)
    impact: Mapped[str | None] = mapped_column(sa.Text)
    recommendation: Mapped[str | None] = mapped_column(sa.Text)
    family: Mapped[str | None] = mapped_column(sa.String(256))
    reported_severity: Mapped[str | None] = mapped_column(sa.String(64))
    first_staging_record_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("clock_timestamp()"), nullable=False
    )


class OpenvasPublication(Base):
    __tablename__ = "openvas_publications"
    __table_args__ = (
        sa.PrimaryKeyConstraint("tenant_id", "snapshot_id", name="pk_openvas_publications"),
        sa.UniqueConstraint("tenant_id", "batch_id", name="uq_openvas_publications_batch"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["ingestion.technical_snapshots_v2.tenant_id", "ingestion.technical_snapshots_v2.id"],
            name="fk_openvas_publication_snapshot",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "batch_id"],
            ["ingestion.import_batches.tenant_id", "ingestion.import_batches.id"],
            name="fk_openvas_publication_batch",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_principal_id"],
            ["iam.principals.id"],
            name="fk_openvas_publication_actor",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "state='PUBLISHED'", name=sa.schema.conv("ck_openvas_publication_state")
        ),
        sa.CheckConstraint(
            "actionable_count>=0 AND informational_count>=0 AND assets_created>=0 "
            "AND assets_reused>=0 AND definitions_created>=0 AND definitions_reused>=0 "
            "AND findings_created>=0 AND findings_reused>=0 AND observations_created>=0 "
            "AND observations_reused>=0 AND duplicate_count>=0 AND not_published_count>=0",
            name=sa.schema.conv("ck_openvas_publication_counts"),
        ),
        {"schema": "ingestion"},
    )
    tenant_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    snapshot_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    batch_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    state: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    created_by_principal_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    actionable_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    informational_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    assets_created: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    assets_reused: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    definitions_created: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    definitions_reused: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    findings_created: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    findings_reused: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    observations_created: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    observations_reused: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    duplicate_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    not_published_count: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    committed_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("clock_timestamp()"), nullable=False
    )


class OpenvasObservationLineage(Base):
    __tablename__ = "openvas_observation_lineage"
    __table_args__ = (
        sa.PrimaryKeyConstraint(
            "tenant_id", "staging_record_id", name="pk_openvas_observation_lineage"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "snapshot_id", "staging_record_id"],
            [
                "ingestion.technical_snapshot_v2_record_members.tenant_id",
                "ingestion.technical_snapshot_v2_record_members.snapshot_id",
                "ingestion.technical_snapshot_v2_record_members.staging_record_id",
            ],
            name="fk_openvas_lineage_member",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "observation_id"],
            ["detection.observations.tenant_id", "detection.observations.id"],
            name="fk_openvas_lineage_observation",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "published_classification IN ('ACTIONABLE','INFORMATIONAL')",
            name=sa.schema.conv("ck_openvas_lineage_classification"),
        ),
        sa.CheckConstraint(
            "replay_state IN ('NEW','DUPLICATE','EVIDENCE_VARIANT')",
            name=sa.schema.conv("ck_openvas_lineage_replay"),
        ),
        sa.Index("ix_openvas_lineage_observation", "tenant_id", "observation_id"),
        sa.Index("ix_openvas_lineage_snapshot", "tenant_id", "snapshot_id"),
        {"schema": "ingestion"},
    )
    tenant_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    snapshot_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    staging_record_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    observation_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    published_classification: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    replay_state: Mapped[str] = mapped_column(sa.String(24), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.text("clock_timestamp()"), nullable=False
    )
