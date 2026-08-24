# ruff: noqa: E501
"""Añade metadata inmutable para el Acta de importación PDF v2.

Revision ID: 20260823_0024
Revises: 20260823_0023
Create Date: 2026-08-23 21:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import context, op

revision: str = "20260823_0024"
down_revision: str | Sequence[str] | None = "20260823_0023"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
APP_ROLE = "tivm_core_app"


def _require(expected: str, operation: str) -> None:
    if context.is_offline_mode():
        return
    user, current = (
        op.get_bind()
        .execute(sa.text("SELECT current_user,(SELECT version_num FROM alembic_version)"))
        .one()
    )
    if user != MIGRATOR_ROLE or current != expected:
        raise RuntimeError(f"Import act {operation} precondition failed")


def upgrade() -> None:
    _require(str(down_revision), "upgrade")
    op.execute("LOCK TABLE ingestion.import_batches IN SHARE ROW EXCLUSIVE MODE")
    op.execute(
        """
CREATE TABLE ingestion.import_acts (
 id uuid DEFAULT uuidv7() NOT NULL,
 tenant_id uuid NOT NULL,
 batch_id uuid NOT NULL,
 artifact_id uuid NOT NULL,
 technical_snapshot_id uuid NOT NULL,
 comparison_id uuid NOT NULL,
 approval_id uuid NOT NULL,
 reconciliation_id uuid NOT NULL,
 storage_reference varchar(512) NOT NULL,
 document_sha256 bytea NOT NULL,
 source_manifest_sha256 bytea NOT NULL,
 byte_size bigint NOT NULL,
 document_version smallint NOT NULL,
 generated_by_principal_id uuid NOT NULL,
 generated_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 CONSTRAINT pk_import_acts PRIMARY KEY(id),
 CONSTRAINT fk_import_acts_tenant_batch FOREIGN KEY(tenant_id,batch_id) REFERENCES ingestion.import_batches(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_import_acts_tenant_artifact FOREIGN KEY(tenant_id,artifact_id) REFERENCES ingestion.ingestion_artifacts(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_import_acts_tenant_snapshot FOREIGN KEY(tenant_id,technical_snapshot_id) REFERENCES ingestion.technical_snapshots(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_import_acts_tenant_comparison FOREIGN KEY(tenant_id,comparison_id) REFERENCES ingestion.historical_comparisons(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_import_acts_tenant_approval FOREIGN KEY(tenant_id,approval_id) REFERENCES ingestion.import_approvals(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_import_acts_tenant_reconciliation FOREIGN KEY(tenant_id,reconciliation_id) REFERENCES ingestion.import_reconciliations(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_import_acts_generated_by_principal FOREIGN KEY(generated_by_principal_id) REFERENCES iam.principals(id) ON DELETE RESTRICT,
 CONSTRAINT uq_import_acts_tenant_id UNIQUE(tenant_id,id),
 CONSTRAINT uq_import_acts_batch UNIQUE(tenant_id,batch_id),
 CONSTRAINT ck_import_acts_document_version CHECK(document_version=2),
 CONSTRAINT ck_import_acts_storage_reference CHECK(char_length(storage_reference) BETWEEN 1 AND 512),
 CONSTRAINT ck_import_acts_hashes CHECK(octet_length(document_sha256)=32 AND octet_length(source_manifest_sha256)=32),
 CONSTRAINT ck_import_acts_byte_size CHECK(byte_size>0)
);
CREATE INDEX ix_import_acts_tenant_generated ON ingestion.import_acts(tenant_id,generated_at DESC,id);
ALTER TABLE ingestion.import_acts OWNER TO tivm_core_migrator;
ALTER TABLE ingestion.import_acts ENABLE ROW LEVEL SECURITY;
ALTER TABLE ingestion.import_acts FORCE ROW LEVEL SECURITY;
CREATE POLICY import_acts_tenant_isolation ON ingestion.import_acts TO tivm_core_app
 USING (tenant_id=iam.current_tenant_id()) WITH CHECK (tenant_id=iam.current_tenant_id());
CREATE POLICY import_acts_migrator_maintenance ON ingestion.import_acts TO tivm_core_migrator
 USING (true) WITH CHECK (true);
REVOKE ALL ON TABLE ingestion.import_acts FROM PUBLIC,tivm_core_app;
GRANT SELECT,INSERT ON TABLE ingestion.import_acts TO tivm_core_app;
CREATE TRIGGER trg_import_acts_append_only BEFORE UPDATE OR DELETE ON ingestion.import_acts
 FOR EACH ROW EXECUTE FUNCTION ingestion.reject_append_only_mutation();
"""
    )


def downgrade() -> None:
    _require(revision, "downgrade")
    op.execute("LOCK TABLE ingestion.import_acts IN ACCESS EXCLUSIVE MODE")
    count = (
        op.get_bind().execute(sa.text("SELECT count(*) FROM ingestion.import_acts")).scalar_one()
    )
    if count:
        raise RuntimeError("Import act downgrade refused: final evidence exists")
    op.drop_table("import_acts", schema="ingestion")
