# ruff: noqa: E501
"""Crea mappings tenant-aware, contratos genéricos y snapshot técnico.

Revision ID: 20260817_0022
Revises: 20260817_0021
Create Date: 2026-08-17 12:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import context, op

revision: str = "20260817_0022"
down_revision: str | Sequence[str] | None = "20260817_0021"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
APP_ROLE = "tivm_core_app"
GENERIC_SYSTEM_ID = "61285389-3c86-5cd1-8acd-84448eacee13"
GENERIC_CONTRACTS = (
    (
        "9989f7d2-99c0-55bc-9ede-876ed8818be2",
        "GENERIC_CSV",
        "CSV",
        "0ffe5f4f274dac3b19ecceaab1a8b1d26b80578e3e86b1504e7c63093ed225d1",
    ),
    (
        "ce536dd9-700a-5568-b783-23db6e39c8cf",
        "GENERIC_JSON",
        "JSON",
        "462a0b1befb4b2238da34bf0fb57130d5e66599d6d68625efb6e73f8185f7ae3",
    ),
    (
        "9bc557fe-c618-5d85-ba9a-64202f5bf521",
        "GENERIC_XML",
        "XML",
        "9ccfeb5bc49d58d47ada0a0fceaf74e201600e9d5e44364851509ef39e923fcf",
    ),
)


def _require(expected: str, operation: str) -> None:
    if context.is_offline_mode():
        return
    user, current = (
        op.get_bind()
        .execute(sa.text("SELECT current_user,(SELECT version_num FROM alembic_version)"))
        .one()
    )
    if user != MIGRATOR_ROLE or current != expected:
        raise RuntimeError(f"Tenant mapping {operation} precondition failed")


def upgrade() -> None:
    _require(str(down_revision), "upgrade")
    op.execute(
        "LOCK TABLE source.source_systems,source.source_contracts,source.source_instances,"
        "ingestion.import_batches,ingestion.parser_runs IN ACCESS EXCLUSIVE MODE"
    )
    contract_ids = ",".join(f"'{item[0]}'::uuid" for item in GENERIC_CONTRACTS)
    contract_codes = ",".join(repr(item[1]) for item in GENERIC_CONTRACTS)
    op.execute(
        f"""
DO $mapping$
BEGIN
 IF EXISTS (SELECT 1 FROM source.source_systems
             WHERE id='{GENERIC_SYSTEM_ID}'::uuid OR code='GENERIC_FILE')
 OR EXISTS (SELECT 1 FROM source.source_contracts
             WHERE id IN ({contract_ids}) OR contract_code IN ({contract_codes}))
 THEN RAISE EXCEPTION 'Tenant mapping upgrade refused: generic catalog identity already exists';
 END IF;
END $mapping$;
"""
    )
    op.execute(
        f"""
INSERT INTO source.source_systems
 (id,code,display_name,source_kind,status,version_no)
VALUES
 ('{GENERIC_SYSTEM_ID}'::uuid,'GENERIC_FILE','Generic file import','FILE','ACTIVE',1);
"""
    )
    for contract_id, contract_code, format_kind, digest in GENERIC_CONTRACTS:
        op.execute(
            f"""
INSERT INTO source.source_contracts
 (id,source_system_id,contract_code,contract_version,format_kind,
  normalized_schema_version,parser_key,parser_version,
  supports_strong_source_asset_id,descriptor_hash,status,version_no)
VALUES
 ('{contract_id}'::uuid,'{GENERIC_SYSTEM_ID}'::uuid,'{contract_code}',1,'{format_kind}',
  2,'generic-declarative','1.0.0',false,decode('{digest}','hex'),'ACTIVE',1);
"""
        )
    op.execute(
        """
CREATE TABLE source.tenant_mapping_versions (
 id uuid DEFAULT uuidv7() NOT NULL,
 tenant_id uuid NOT NULL,
 source_contract_id uuid NOT NULL,
 format_kind varchar(16) NOT NULL,
 structural_signature_version smallint NOT NULL,
 structural_signature_sha256 bytea NOT NULL,
 mapping_key varchar(100) NOT NULL,
 version integer NOT NULL,
 descriptor_schema_version smallint NOT NULL,
 descriptor jsonb NOT NULL,
 descriptor_sha256 bytea NOT NULL,
 normalized_schema_version smallint NOT NULL,
 status varchar(16) DEFAULT 'DRAFT' NOT NULL,
 created_by_principal_id uuid NOT NULL,
 activated_by_principal_id uuid,
 retired_by_principal_id uuid,
 created_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 updated_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 activated_at timestamptz,
 retired_at timestamptz,
 version_no bigint DEFAULT 1 NOT NULL,
 CONSTRAINT pk_tenant_mapping_versions PRIMARY KEY(id),
 CONSTRAINT fk_tenant_mapping_versions_tenant_id_tenants FOREIGN KEY(tenant_id) REFERENCES iam.tenants(id) ON DELETE RESTRICT,
 CONSTRAINT fk_tenant_mapping_versions_source_contract_id_source_contracts FOREIGN KEY(source_contract_id) REFERENCES source.source_contracts(id) ON DELETE RESTRICT,
 CONSTRAINT fk_tenant_mapping_versions_created_by_principal_id_principals FOREIGN KEY(created_by_principal_id) REFERENCES iam.principals(id) ON DELETE RESTRICT,
 CONSTRAINT fk_tenant_mapping_versions_activated_by_principal_id_principals FOREIGN KEY(activated_by_principal_id) REFERENCES iam.principals(id) ON DELETE RESTRICT,
 CONSTRAINT fk_tenant_mapping_versions_retired_by_principal_id_principals FOREIGN KEY(retired_by_principal_id) REFERENCES iam.principals(id) ON DELETE RESTRICT,
 CONSTRAINT uq_tenant_mapping_versions_tenant_id_id UNIQUE(tenant_id,id),
 CONSTRAINT uq_tenant_mapping_versions_tenant_id_contract UNIQUE(tenant_id,id,source_contract_id),
 CONSTRAINT uq_tenant_mapping_versions_key_version UNIQUE(tenant_id,source_contract_id,mapping_key,version),
 CONSTRAINT ck_tenant_mapping_versions_format_kind CHECK(format_kind IN ('CSV','JSON','XML')),
 CONSTRAINT ck_tenant_mapping_versions_structural_signature_version CHECK(structural_signature_version>=1),
 CONSTRAINT ck_tenant_mapping_versions_structural_signature_sha256 CHECK(octet_length(structural_signature_sha256)=32),
 CONSTRAINT ck_tenant_mapping_versions_mapping_key CHECK(char_length(mapping_key) BETWEEN 1 AND 100 AND mapping_key=upper(mapping_key) AND mapping_key ~ '^[A-Z][A-Z0-9_]*$'),
 CONSTRAINT ck_tenant_mapping_versions_version CHECK(version>=1),
 CONSTRAINT ck_tenant_mapping_versions_descriptor_schema_version CHECK(descriptor_schema_version>=1),
 CONSTRAINT ck_tenant_mapping_versions_descriptor_object CHECK(jsonb_typeof(descriptor)='object'),
 CONSTRAINT ck_tenant_mapping_versions_descriptor_sha256 CHECK(octet_length(descriptor_sha256)=32),
 CONSTRAINT ck_tenant_mapping_versions_normalized_schema_version CHECK(normalized_schema_version IN (1,2)),
 CONSTRAINT ck_tenant_mapping_versions_status CHECK(status IN ('DRAFT','ACTIVE','RETIRED')),
 CONSTRAINT ck_tenant_mapping_versions_lifecycle CHECK(
   (status='DRAFT' AND activated_by_principal_id IS NULL AND activated_at IS NULL AND retired_by_principal_id IS NULL AND retired_at IS NULL)
   OR (status='ACTIVE' AND activated_by_principal_id IS NOT NULL AND activated_at IS NOT NULL AND retired_by_principal_id IS NULL AND retired_at IS NULL)
   OR (status='RETIRED' AND activated_by_principal_id IS NOT NULL AND activated_at IS NOT NULL AND retired_by_principal_id IS NOT NULL AND retired_at IS NOT NULL)),
 CONSTRAINT ck_tenant_mapping_versions_timestamps CHECK(updated_at>=created_at AND (activated_at IS NULL OR activated_at>=created_at) AND (retired_at IS NULL OR retired_at>=activated_at)),
 CONSTRAINT ck_tenant_mapping_versions_version_no CHECK(version_no>=1));
CREATE INDEX ix_tenant_mapping_versions_exact_signature
 ON source.tenant_mapping_versions(tenant_id,source_contract_id,format_kind,structural_signature_version,structural_signature_sha256,status);
CREATE UNIQUE INDEX uq_tenant_mapping_versions_active_scope
 ON source.tenant_mapping_versions(tenant_id,source_contract_id,format_kind,structural_signature_version,structural_signature_sha256)
 WHERE status='ACTIVE';
"""
    )
    op.add_column(
        "import_batches",
        sa.Column("tenant_mapping_version_id", sa.UUID(), nullable=True),
        schema="ingestion",
    )
    op.create_foreign_key(
        "fk_import_batches_tenant_mapping_contract",
        "import_batches",
        "tenant_mapping_versions",
        ["tenant_id", "tenant_mapping_version_id", "source_contract_id"],
        ["tenant_id", "id", "source_contract_id"],
        source_schema="ingestion",
        referent_schema="source",
        ondelete="RESTRICT",
    )
    op.add_column(
        "parser_runs",
        sa.Column("tenant_mapping_version_id", sa.UUID(), nullable=True),
        schema="ingestion",
    )
    op.create_foreign_key(
        "fk_parser_runs_tenant_mapping_contract",
        "parser_runs",
        "tenant_mapping_versions",
        ["tenant_id", "tenant_mapping_version_id", "source_contract_id"],
        ["tenant_id", "id", "source_contract_id"],
        source_schema="ingestion",
        referent_schema="source",
        ondelete="RESTRICT",
    )
    op.create_check_constraint(
        "single_mapping_authority",
        "parser_runs",
        "NOT (mapping_version_id IS NOT NULL AND tenant_mapping_version_id IS NOT NULL)",
        schema="ingestion",
    )
    op.create_unique_constraint(
        "uq_parser_runs_tenant_id_batch",
        "parser_runs",
        ["tenant_id", "id", "batch_id"],
        schema="ingestion",
    )
    op.execute(
        """
CREATE TABLE ingestion.technical_snapshots (
 id uuid DEFAULT uuidv7() NOT NULL,
 tenant_id uuid NOT NULL,
 batch_id uuid NOT NULL,
 profile_run_id uuid NOT NULL,
 parser_run_id uuid NOT NULL,
 artifact_sha256 bytea NOT NULL,
 structural_signature_version smallint NOT NULL,
 structural_signature_sha256 bytea NOT NULL,
 parser_key varchar(128) NOT NULL,
 parser_version varchar(64) NOT NULL,
 mapping_version_id uuid,
 tenant_mapping_version_id uuid,
 mapping_descriptor_sha256 bytea NOT NULL,
 normalization_key varchar(128) NOT NULL,
 normalization_version varchar(64) NOT NULL,
 normalization_descriptor_sha256 bytea NOT NULL,
 normalized_schema_version smallint NOT NULL,
 staging_manifest_sha256 bytea NOT NULL,
 issue_manifest_sha256 bytea NOT NULL,
 total_records integer NOT NULL,
 valid_records integer NOT NULL,
 invalid_records integer NOT NULL,
 warning_count integer NOT NULL,
 error_count integer NOT NULL,
 snapshot_sha256 bytea NOT NULL,
 state varchar(16) DEFAULT 'CURRENT' NOT NULL,
 created_by_principal_id uuid NOT NULL,
 created_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 lifecycle_at timestamptz,
 version_no bigint DEFAULT 1 NOT NULL,
 CONSTRAINT pk_technical_snapshots PRIMARY KEY(id),
 CONSTRAINT fk_technical_snapshots_tenant_id_tenants FOREIGN KEY(tenant_id) REFERENCES iam.tenants(id) ON DELETE RESTRICT,
 CONSTRAINT fk_technical_snapshots_tenant_batch FOREIGN KEY(tenant_id,batch_id) REFERENCES ingestion.import_batches(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_technical_snapshots_tenant_profile_batch FOREIGN KEY(tenant_id,profile_run_id,batch_id) REFERENCES ingestion.profile_runs(tenant_id,id,batch_id) ON DELETE RESTRICT,
 CONSTRAINT fk_technical_snapshots_tenant_parser_batch FOREIGN KEY(tenant_id,parser_run_id,batch_id) REFERENCES ingestion.parser_runs(tenant_id,id,batch_id) ON DELETE RESTRICT,
 CONSTRAINT fk_technical_snapshots_mapping_version_id FOREIGN KEY(mapping_version_id) REFERENCES source.mapping_versions(id) ON DELETE RESTRICT,
 CONSTRAINT fk_technical_snapshots_tenant_mapping_version_id FOREIGN KEY(tenant_id,tenant_mapping_version_id) REFERENCES source.tenant_mapping_versions(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_technical_snapshots_created_by_principal_id_principals FOREIGN KEY(created_by_principal_id) REFERENCES iam.principals(id) ON DELETE RESTRICT,
 CONSTRAINT uq_technical_snapshots_tenant_id_id UNIQUE(tenant_id,id),
 CONSTRAINT uq_technical_snapshots_parser_run UNIQUE(tenant_id,batch_id,parser_run_id),
 CONSTRAINT ck_technical_snapshots_artifact_sha256 CHECK(octet_length(artifact_sha256)=32),
 CONSTRAINT ck_technical_snapshots_structural_signature CHECK(structural_signature_version>=1 AND octet_length(structural_signature_sha256)=32),
 CONSTRAINT ck_technical_snapshots_mapping_authority CHECK(num_nonnulls(mapping_version_id,tenant_mapping_version_id)=1),
 CONSTRAINT ck_technical_snapshots_mapping_descriptor_sha256 CHECK(octet_length(mapping_descriptor_sha256)=32),
 CONSTRAINT ck_technical_snapshots_normalization_key CHECK(char_length(btrim(normalization_key)) BETWEEN 1 AND 128),
 CONSTRAINT ck_technical_snapshots_normalization_version CHECK(char_length(btrim(normalization_version)) BETWEEN 1 AND 64),
 CONSTRAINT ck_technical_snapshots_normalization_descriptor_sha256 CHECK(octet_length(normalization_descriptor_sha256)=32),
 CONSTRAINT ck_technical_snapshots_normalized_schema_version CHECK(normalized_schema_version IN (1,2)),
 CONSTRAINT ck_technical_snapshots_manifest_hashes CHECK(octet_length(staging_manifest_sha256)=32 AND octet_length(issue_manifest_sha256)=32 AND octet_length(snapshot_sha256)=32),
 CONSTRAINT ck_technical_snapshots_counters CHECK(total_records>=0 AND valid_records>=0 AND invalid_records>=0 AND warning_count>=0 AND error_count>=0 AND valid_records+invalid_records=total_records),
 CONSTRAINT ck_technical_snapshots_state CHECK(state IN ('CURRENT','SUPERSEDED','INVALIDATED')),
 CONSTRAINT ck_technical_snapshots_version_no CHECK(version_no>=1));
CREATE UNIQUE INDEX uq_technical_snapshots_current_batch
 ON ingestion.technical_snapshots(tenant_id,batch_id) WHERE state='CURRENT';
"""
    )
    op.execute(
        """
CREATE FUNCTION source.guard_tenant_mapping_version() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
 OR NEW.source_contract_id IS DISTINCT FROM OLD.source_contract_id OR NEW.format_kind IS DISTINCT FROM OLD.format_kind
 OR NEW.structural_signature_version IS DISTINCT FROM OLD.structural_signature_version
 OR NEW.structural_signature_sha256 IS DISTINCT FROM OLD.structural_signature_sha256
 OR NEW.mapping_key IS DISTINCT FROM OLD.mapping_key OR NEW.version IS DISTINCT FROM OLD.version
 OR NEW.created_by_principal_id IS DISTINCT FROM OLD.created_by_principal_id OR NEW.created_at IS DISTINCT FROM OLD.created_at
 THEN RAISE EXCEPTION 'tenant mapping identity and scope are immutable' USING ERRCODE='23000'; END IF;
 IF OLD.status='DRAFT' AND NEW.status NOT IN ('DRAFT','ACTIVE') THEN
   RAISE EXCEPTION 'invalid tenant mapping transition' USING ERRCODE='23000';
 ELSIF OLD.status='DRAFT' AND NEW.status='ACTIVE' AND (
   NEW.descriptor_schema_version IS DISTINCT FROM OLD.descriptor_schema_version
   OR NEW.descriptor IS DISTINCT FROM OLD.descriptor
   OR NEW.descriptor_sha256 IS DISTINCT FROM OLD.descriptor_sha256
   OR NEW.normalized_schema_version IS DISTINCT FROM OLD.normalized_schema_version) THEN
   RAISE EXCEPTION 'tenant mapping content must be saved before activation' USING ERRCODE='23000';
 ELSIF OLD.status='ACTIVE' AND NOT (
   NEW.status='RETIRED' AND NEW.descriptor_schema_version=OLD.descriptor_schema_version
   AND NEW.descriptor=OLD.descriptor AND NEW.descriptor_sha256=OLD.descriptor_sha256
   AND NEW.normalized_schema_version=OLD.normalized_schema_version
   AND NEW.activated_by_principal_id=OLD.activated_by_principal_id
   AND NEW.activated_at=OLD.activated_at AND NEW.retired_by_principal_id IS NOT NULL
   AND NEW.retired_at IS NOT NULL) THEN
   RAISE EXCEPTION 'active tenant mapping is immutable' USING ERRCODE='23000';
 ELSIF OLD.status='RETIRED' THEN
   RAISE EXCEPTION 'retired tenant mapping is immutable' USING ERRCODE='23000';
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER trg_tenant_mapping_versions_lifecycle BEFORE UPDATE ON source.tenant_mapping_versions
 FOR EACH ROW EXECUTE FUNCTION source.guard_tenant_mapping_version();

CREATE OR REPLACE FUNCTION ingestion.guard_batch_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
 OR NEW.artifact_id IS DISTINCT FROM OLD.artifact_id
 OR (OLD.source_instance_id IS NOT NULL AND NEW.source_instance_id IS DISTINCT FROM OLD.source_instance_id)
 OR (OLD.source_contract_id IS NOT NULL AND NEW.source_contract_id IS DISTINCT FROM OLD.source_contract_id)
 OR NEW.processing_generation IS DISTINCT FROM OLD.processing_generation
 OR (OLD.tenant_mapping_version_id IS NOT NULL AND NEW.tenant_mapping_version_id IS DISTINCT FROM OLD.tenant_mapping_version_id
     AND (OLD.state NOT IN ('AWAITING_MAPPING','PROFILED') OR EXISTS (
       SELECT 1 FROM ingestion.parser_runs r WHERE r.tenant_id=OLD.tenant_id AND r.batch_id=OLD.id)))
 OR (OLD.source_selection_method IS NOT NULL AND (
      NEW.source_selection_method IS DISTINCT FROM OLD.source_selection_method
      OR NEW.source_selected_at IS DISTINCT FROM OLD.source_selected_at
      OR NEW.source_selected_by_principal_id IS DISTINCT FROM OLD.source_selected_by_principal_id))
 THEN RAISE EXCEPTION 'import batch identity is immutable' USING ERRCODE='23000'; END IF;
 RETURN NEW;
END $f$;

CREATE OR REPLACE FUNCTION ingestion.guard_parser_run() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.batch_id IS DISTINCT FROM OLD.batch_id
 OR NEW.run_sequence IS DISTINCT FROM OLD.run_sequence OR NEW.source_contract_id IS DISTINCT FROM OLD.source_contract_id
 OR NEW.mapping_version_id IS DISTINCT FROM OLD.mapping_version_id OR NEW.tenant_mapping_version_id IS DISTINCT FROM OLD.tenant_mapping_version_id
 OR NEW.parser_key IS DISTINCT FROM OLD.parser_key OR NEW.parser_version IS DISTINCT FROM OLD.parser_version
 OR NEW.normalized_schema_version IS DISTINCT FROM OLD.normalized_schema_version OR NEW.artifact_sha256 IS DISTINCT FROM OLD.artifact_sha256
 OR NEW.started_at IS DISTINCT FROM OLD.started_at OR NEW.executor_kind IS DISTINCT FROM OLD.executor_kind
 OR NEW.executor_principal_id IS DISTINCT FROM OLD.executor_principal_id
 THEN RAISE EXCEPTION 'parser run identity is immutable' USING ERRCODE='23000'; END IF;
 IF OLD.state<>'STARTED' THEN RAISE EXCEPTION 'terminal parser run is immutable' USING ERRCODE='23000'; END IF;
 IF NEW.state NOT IN ('STARTED','SUCCEEDED','FAILED','SUPERSEDED') THEN RAISE EXCEPTION 'invalid parser run transition' USING ERRCODE='23000'; END IF;
 RETURN NEW;
END $f$;

CREATE FUNCTION ingestion.guard_technical_snapshot() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.batch_id IS DISTINCT FROM OLD.batch_id
 OR NEW.profile_run_id IS DISTINCT FROM OLD.profile_run_id OR NEW.parser_run_id IS DISTINCT FROM OLD.parser_run_id
 OR NEW.artifact_sha256 IS DISTINCT FROM OLD.artifact_sha256 OR NEW.structural_signature_version IS DISTINCT FROM OLD.structural_signature_version
 OR NEW.structural_signature_sha256 IS DISTINCT FROM OLD.structural_signature_sha256 OR NEW.parser_key IS DISTINCT FROM OLD.parser_key
 OR NEW.parser_version IS DISTINCT FROM OLD.parser_version OR NEW.mapping_version_id IS DISTINCT FROM OLD.mapping_version_id
 OR NEW.tenant_mapping_version_id IS DISTINCT FROM OLD.tenant_mapping_version_id OR NEW.mapping_descriptor_sha256 IS DISTINCT FROM OLD.mapping_descriptor_sha256
 OR NEW.normalization_key IS DISTINCT FROM OLD.normalization_key OR NEW.normalization_version IS DISTINCT FROM OLD.normalization_version
 OR NEW.normalization_descriptor_sha256 IS DISTINCT FROM OLD.normalization_descriptor_sha256 OR NEW.normalized_schema_version IS DISTINCT FROM OLD.normalized_schema_version
 OR NEW.staging_manifest_sha256 IS DISTINCT FROM OLD.staging_manifest_sha256 OR NEW.issue_manifest_sha256 IS DISTINCT FROM OLD.issue_manifest_sha256
 OR NEW.total_records IS DISTINCT FROM OLD.total_records OR NEW.valid_records IS DISTINCT FROM OLD.valid_records OR NEW.invalid_records IS DISTINCT FROM OLD.invalid_records
 OR NEW.warning_count IS DISTINCT FROM OLD.warning_count OR NEW.error_count IS DISTINCT FROM OLD.error_count
 OR NEW.snapshot_sha256 IS DISTINCT FROM OLD.snapshot_sha256 OR NEW.created_by_principal_id IS DISTINCT FROM OLD.created_by_principal_id
 OR NEW.created_at IS DISTINCT FROM OLD.created_at
 THEN RAISE EXCEPTION 'technical snapshot content is immutable' USING ERRCODE='23000'; END IF;
 IF OLD.state<>'CURRENT' OR NEW.state NOT IN ('SUPERSEDED','INVALIDATED') OR NEW.lifecycle_at IS NULL THEN
   RAISE EXCEPTION 'invalid technical snapshot transition' USING ERRCODE='23000'; END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER trg_technical_snapshots_lifecycle BEFORE UPDATE ON ingestion.technical_snapshots
 FOR EACH ROW EXECUTE FUNCTION ingestion.guard_technical_snapshot();

ALTER TABLE source.tenant_mapping_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE source.tenant_mapping_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE ingestion.technical_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE ingestion.technical_snapshots FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_mapping_versions_tenant_isolation ON source.tenant_mapping_versions TO tivm_core_app
 USING (tenant_id=iam.current_tenant_id()) WITH CHECK (tenant_id=iam.current_tenant_id());
CREATE POLICY tenant_mapping_versions_migrator_maintenance ON source.tenant_mapping_versions TO tivm_core_migrator USING (true) WITH CHECK (true);
CREATE POLICY technical_snapshots_tenant_isolation ON ingestion.technical_snapshots TO tivm_core_app
 USING (tenant_id=iam.current_tenant_id()) WITH CHECK (tenant_id=iam.current_tenant_id());
CREATE POLICY technical_snapshots_migrator_maintenance ON ingestion.technical_snapshots TO tivm_core_migrator USING (true) WITH CHECK (true);

ALTER TABLE source.tenant_mapping_versions OWNER TO tivm_core_migrator;
ALTER TABLE ingestion.technical_snapshots OWNER TO tivm_core_migrator;
REVOKE ALL ON TABLE source.tenant_mapping_versions,ingestion.technical_snapshots FROM PUBLIC,tivm_core_app;
GRANT SELECT,INSERT,UPDATE ON source.tenant_mapping_versions TO tivm_core_app;
GRANT SELECT,INSERT,UPDATE ON ingestion.technical_snapshots TO tivm_core_app;
REVOKE ALL ON FUNCTION source.guard_tenant_mapping_version() FROM PUBLIC,tivm_core_app;
REVOKE ALL ON FUNCTION ingestion.guard_technical_snapshot() FROM PUBLIC,tivm_core_app;
"""
    )


def downgrade() -> None:
    _require(revision, "downgrade")
    op.execute(
        "LOCK TABLE ingestion.technical_snapshots,ingestion.parser_runs,"
        "ingestion.import_batches,source.tenant_mapping_versions,source.source_instances,"
        "source.source_contracts,source.source_systems IN ACCESS EXCLUSIVE MODE"
    )
    contract_ids = ",".join(f"'{item[0]}'::uuid" for item in GENERIC_CONTRACTS)
    op.execute(
        f"""
DO $mapping$
BEGIN
 IF EXISTS (SELECT 1 FROM source.tenant_mapping_versions)
 OR EXISTS (SELECT 1 FROM ingestion.technical_snapshots)
 OR EXISTS (SELECT 1 FROM ingestion.import_batches WHERE tenant_mapping_version_id IS NOT NULL)
 OR EXISTS (SELECT 1 FROM ingestion.parser_runs WHERE tenant_mapping_version_id IS NOT NULL)
 OR EXISTS (SELECT 1 FROM source.source_instances WHERE source_contract_id IN ({contract_ids}))
 THEN RAISE EXCEPTION 'Tenant mapping downgrade refused: mapping or snapshot evidence exists';
 END IF;
END $mapping$;
"""
    )
    op.drop_table("technical_snapshots", schema="ingestion")
    op.drop_constraint(
        "uq_parser_runs_tenant_id_batch", "parser_runs", schema="ingestion", type_="unique"
    )
    op.drop_constraint(
        "ck_parser_runs_single_mapping_authority",
        "parser_runs",
        schema="ingestion",
        type_="check",
    )
    op.drop_constraint(
        "fk_parser_runs_tenant_mapping_contract",
        "parser_runs",
        schema="ingestion",
        type_="foreignkey",
    )
    op.drop_column("parser_runs", "tenant_mapping_version_id", schema="ingestion")
    op.drop_constraint(
        "fk_import_batches_tenant_mapping_contract",
        "import_batches",
        schema="ingestion",
        type_="foreignkey",
    )
    op.drop_column("import_batches", "tenant_mapping_version_id", schema="ingestion")
    op.drop_table("tenant_mapping_versions", schema="source")
    op.execute(
        "DROP FUNCTION ingestion.guard_technical_snapshot() RESTRICT; "
        "DROP FUNCTION source.guard_tenant_mapping_version() RESTRICT"
    )
    for contract_id, _, _, _ in GENERIC_CONTRACTS:
        op.execute(f"DELETE FROM source.source_contracts WHERE id='{contract_id}'::uuid")
    op.execute(f"DELETE FROM source.source_systems WHERE id='{GENERIC_SYSTEM_ID}'::uuid")
    op.execute(
        """
CREATE OR REPLACE FUNCTION ingestion.guard_batch_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
 OR NEW.artifact_id IS DISTINCT FROM OLD.artifact_id
 OR (OLD.source_instance_id IS NOT NULL AND NEW.source_instance_id IS DISTINCT FROM OLD.source_instance_id)
 OR (OLD.source_contract_id IS NOT NULL AND NEW.source_contract_id IS DISTINCT FROM OLD.source_contract_id)
 OR NEW.processing_generation IS DISTINCT FROM OLD.processing_generation
 OR (OLD.source_selection_method IS NOT NULL AND (NEW.source_selection_method IS DISTINCT FROM OLD.source_selection_method
 OR NEW.source_selected_at IS DISTINCT FROM OLD.source_selected_at OR NEW.source_selected_by_principal_id IS DISTINCT FROM OLD.source_selected_by_principal_id))
 THEN RAISE EXCEPTION 'import batch identity is immutable' USING ERRCODE='23000'; END IF; RETURN NEW; END $f$;
CREATE OR REPLACE FUNCTION ingestion.guard_parser_run() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.batch_id IS DISTINCT FROM OLD.batch_id
 OR NEW.run_sequence IS DISTINCT FROM OLD.run_sequence OR NEW.source_contract_id IS DISTINCT FROM OLD.source_contract_id
 OR NEW.mapping_version_id IS DISTINCT FROM OLD.mapping_version_id OR NEW.parser_key IS DISTINCT FROM OLD.parser_key
 OR NEW.parser_version IS DISTINCT FROM OLD.parser_version OR NEW.normalized_schema_version IS DISTINCT FROM OLD.normalized_schema_version
 OR NEW.artifact_sha256 IS DISTINCT FROM OLD.artifact_sha256 OR NEW.started_at IS DISTINCT FROM OLD.started_at
 OR NEW.executor_kind IS DISTINCT FROM OLD.executor_kind OR NEW.executor_principal_id IS DISTINCT FROM OLD.executor_principal_id
 THEN RAISE EXCEPTION 'parser run identity is immutable' USING ERRCODE='23000'; END IF;
 IF OLD.state<>'STARTED' THEN RAISE EXCEPTION 'terminal parser run is immutable' USING ERRCODE='23000'; END IF;
 IF NEW.state NOT IN ('STARTED','SUCCEEDED','FAILED','SUPERSEDED') THEN RAISE EXCEPTION 'invalid parser run transition' USING ERRCODE='23000'; END IF; RETURN NEW; END $f$;
"""
    )
