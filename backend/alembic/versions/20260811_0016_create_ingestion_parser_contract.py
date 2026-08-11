# ruff: noqa: E501
"""Crea mapping versions y parser runs para el contrato normalizado I1.

Revision ID: 20260811_0016
Revises: 20260811_0015
Create Date: 2026-08-11 00:00:02
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import context, op

revision: str = "20260811_0016"
down_revision: str | Sequence[str] | None = "20260811_0015"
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
        raise RuntimeError(f"I1 parser contract {operation} precondition failed")


def upgrade() -> None:
    _require(str(down_revision), "upgrade")
    op.execute("""
CREATE TABLE source.mapping_versions (
 id uuid DEFAULT uuidv7() NOT NULL, source_contract_id uuid NOT NULL, version integer NOT NULL,
 normalized_schema_version smallint NOT NULL, descriptor jsonb NOT NULL, descriptor_sha256 bytea NOT NULL,
 status varchar(16) DEFAULT 'DRAFT' NOT NULL, created_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 updated_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL, version_no bigint DEFAULT 1 NOT NULL,
 CONSTRAINT pk_mapping_versions PRIMARY KEY(id),
 CONSTRAINT fk_mapping_versions_source_contract_id_source_contracts FOREIGN KEY(source_contract_id) REFERENCES source.source_contracts(id) ON DELETE RESTRICT,
 CONSTRAINT uq_mapping_versions_contract_version UNIQUE(source_contract_id,version),
 CONSTRAINT uq_mapping_versions_id_contract UNIQUE(id,source_contract_id),
 CONSTRAINT ck_mapping_versions_version_gte_1 CHECK(version>=1),
 CONSTRAINT ck_mapping_versions_normalized_schema_version_gte_1 CHECK(normalized_schema_version>=1),
 CONSTRAINT ck_mapping_versions_descriptor_object CHECK(jsonb_typeof(descriptor)='object'),
 CONSTRAINT ck_mapping_versions_descriptor_sha256 CHECK(octet_length(descriptor_sha256)=32),
 CONSTRAINT ck_mapping_versions_status CHECK(status IN ('DRAFT','ACTIVE','RETIRED')),
 CONSTRAINT ck_mapping_versions_updated_not_before_created CHECK(updated_at>=created_at),
 CONSTRAINT ck_mapping_versions_version_no_gte_1 CHECK(version_no>=1));
CREATE INDEX ix_mapping_versions_contract_status ON source.mapping_versions(source_contract_id,status,version);

ALTER TABLE ingestion.import_batches ADD CONSTRAINT uq_import_batches_tenant_id_contract UNIQUE(tenant_id,id,source_contract_id);

CREATE TABLE ingestion.parser_runs (
 id uuid DEFAULT uuidv7() NOT NULL, tenant_id uuid NOT NULL, batch_id uuid NOT NULL,
 run_sequence integer NOT NULL, source_contract_id uuid NOT NULL, mapping_version_id uuid,
 parser_key varchar(128), parser_version varchar(64), normalized_schema_version smallint NOT NULL,
 artifact_sha256 bytea NOT NULL, state varchar(16) DEFAULT 'STARTED' NOT NULL,
 total_records integer DEFAULT 0 NOT NULL, valid_records integer DEFAULT 0 NOT NULL,
 invalid_records integer DEFAULT 0 NOT NULL, safe_error_code varchar(100),
 started_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL, finished_at timestamptz,
 executor_kind varchar(16) NOT NULL, executor_principal_id uuid, version_no bigint DEFAULT 1 NOT NULL,
 CONSTRAINT pk_parser_runs PRIMARY KEY(id),
 CONSTRAINT fk_parser_runs_tenant_id_tenants FOREIGN KEY(tenant_id) REFERENCES iam.tenants(id) ON DELETE RESTRICT,
 CONSTRAINT fk_parser_runs_tenant_batch_contract FOREIGN KEY(tenant_id,batch_id,source_contract_id) REFERENCES ingestion.import_batches(tenant_id,id,source_contract_id) ON DELETE RESTRICT,
 CONSTRAINT fk_parser_runs_source_contract_id_source_contracts FOREIGN KEY(source_contract_id) REFERENCES source.source_contracts(id) ON DELETE RESTRICT,
 CONSTRAINT fk_parser_runs_mapping_version_contract FOREIGN KEY(mapping_version_id,source_contract_id) REFERENCES source.mapping_versions(id,source_contract_id) ON DELETE RESTRICT,
 CONSTRAINT fk_parser_runs_executor_principal_id_principals FOREIGN KEY(executor_principal_id) REFERENCES iam.principals(id) ON DELETE RESTRICT,
 CONSTRAINT uq_parser_runs_tenant_id_id UNIQUE(tenant_id,id),
 CONSTRAINT uq_parser_runs_batch_sequence UNIQUE(tenant_id,batch_id,run_sequence),
 CONSTRAINT ck_parser_runs_run_sequence_gte_1 CHECK(run_sequence>=1),
 CONSTRAINT ck_parser_runs_parser_pair CHECK((parser_key IS NULL AND parser_version IS NULL) OR (char_length(btrim(parser_key)) BETWEEN 1 AND 128 AND char_length(btrim(parser_version)) BETWEEN 1 AND 64)),
 CONSTRAINT ck_parser_runs_normalized_schema_version_gte_1 CHECK(normalized_schema_version>=1),
 CONSTRAINT ck_parser_runs_artifact_sha256 CHECK(octet_length(artifact_sha256)=32),
 CONSTRAINT ck_parser_runs_state CHECK(state IN ('STARTED','SUCCEEDED','FAILED','SUPERSEDED')),
 CONSTRAINT ck_parser_runs_counters CHECK(total_records>=0 AND valid_records>=0 AND invalid_records>=0 AND valid_records+invalid_records<=total_records),
 CONSTRAINT ck_parser_runs_lifecycle CHECK((state='STARTED' AND finished_at IS NULL AND safe_error_code IS NULL) OR (state='SUCCEEDED' AND finished_at IS NOT NULL AND safe_error_code IS NULL AND valid_records+invalid_records=total_records) OR (state='FAILED' AND finished_at IS NOT NULL AND safe_error_code IS NOT NULL) OR (state='SUPERSEDED' AND finished_at IS NOT NULL)),
 CONSTRAINT ck_parser_runs_executor_kind CHECK(executor_kind IN ('HUMAN','SYSTEM')),
 CONSTRAINT ck_parser_runs_executor_principal CHECK((executor_kind='HUMAN')=(executor_principal_id IS NOT NULL)),
 CONSTRAINT ck_parser_runs_finished_not_before_started CHECK(finished_at IS NULL OR finished_at>=started_at),
 CONSTRAINT ck_parser_runs_version_no_gte_1 CHECK(version_no>=1));
CREATE INDEX ix_parser_runs_tenant_batch_state ON ingestion.parser_runs(tenant_id,batch_id,state,run_sequence);

CREATE FUNCTION source.guard_mapping_version() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $f$ BEGIN
 IF NEW.id IS DISTINCT FROM OLD.id OR NEW.source_contract_id IS DISTINCT FROM OLD.source_contract_id OR NEW.version IS DISTINCT FROM OLD.version THEN RAISE EXCEPTION 'mapping version identity is immutable' USING ERRCODE='23000'; END IF;
 IF OLD.status='ACTIVE' AND NEW IS DISTINCT FROM OLD THEN RAISE EXCEPTION 'active mapping version is immutable' USING ERRCODE='23000'; END IF;
 RETURN NEW; END $f$;
CREATE FUNCTION ingestion.guard_parser_run() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $f$ BEGIN
 IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.batch_id IS DISTINCT FROM OLD.batch_id OR NEW.run_sequence IS DISTINCT FROM OLD.run_sequence OR NEW.source_contract_id IS DISTINCT FROM OLD.source_contract_id OR NEW.mapping_version_id IS DISTINCT FROM OLD.mapping_version_id OR NEW.parser_key IS DISTINCT FROM OLD.parser_key OR NEW.parser_version IS DISTINCT FROM OLD.parser_version OR NEW.normalized_schema_version IS DISTINCT FROM OLD.normalized_schema_version OR NEW.artifact_sha256 IS DISTINCT FROM OLD.artifact_sha256 OR NEW.started_at IS DISTINCT FROM OLD.started_at OR NEW.executor_kind IS DISTINCT FROM OLD.executor_kind OR NEW.executor_principal_id IS DISTINCT FROM OLD.executor_principal_id THEN RAISE EXCEPTION 'parser run identity is immutable' USING ERRCODE='23000'; END IF;
 IF OLD.state<>'STARTED' THEN RAISE EXCEPTION 'terminal parser run is immutable' USING ERRCODE='23000'; END IF;
 IF NEW.state NOT IN ('STARTED','SUCCEEDED','FAILED','SUPERSEDED') THEN RAISE EXCEPTION 'invalid parser run transition' USING ERRCODE='23000'; END IF;
 RETURN NEW; END $f$;
CREATE TRIGGER trg_mapping_versions_immutable BEFORE UPDATE ON source.mapping_versions FOR EACH ROW EXECUTE FUNCTION source.guard_mapping_version();
CREATE TRIGGER trg_parser_runs_lifecycle BEFORE UPDATE ON ingestion.parser_runs FOR EACH ROW EXECUTE FUNCTION ingestion.guard_parser_run();

ALTER TABLE ingestion.parser_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE ingestion.parser_runs FORCE ROW LEVEL SECURITY;
CREATE POLICY parser_runs_tenant_isolation ON ingestion.parser_runs TO tivm_core_app USING (tenant_id=iam.current_tenant_id()) WITH CHECK (tenant_id=iam.current_tenant_id());
CREATE POLICY parser_runs_migrator_maintenance ON ingestion.parser_runs TO tivm_core_migrator USING (true) WITH CHECK (true);

ALTER TABLE source.mapping_versions OWNER TO tivm_core_migrator;
ALTER TABLE ingestion.parser_runs OWNER TO tivm_core_migrator;
REVOKE ALL ON TABLE source.mapping_versions,ingestion.parser_runs FROM PUBLIC,tivm_core_app;
GRANT SELECT ON source.mapping_versions TO tivm_core_app;
GRANT SELECT,INSERT,UPDATE ON ingestion.parser_runs TO tivm_core_app;
REVOKE ALL ON FUNCTION source.guard_mapping_version() FROM PUBLIC,tivm_core_app;
REVOKE ALL ON FUNCTION ingestion.guard_parser_run() FROM PUBLIC,tivm_core_app;
""")


def downgrade() -> None:
    _require(revision, "downgrade")
    op.execute("LOCK TABLE ingestion.parser_runs,source.mapping_versions IN ACCESS EXCLUSIVE MODE")
    op.execute("""
DO $g$ BEGIN
 IF EXISTS(SELECT 1 FROM ingestion.parser_runs) OR EXISTS(SELECT 1 FROM source.mapping_versions)
 THEN RAISE EXCEPTION 'I1 parser contract downgrade refused: parser contract tables contain data';
 END IF;
END $g$;
""")
    op.drop_table("parser_runs", schema="ingestion")
    op.drop_table("mapping_versions", schema="source")
    op.drop_constraint(
        "uq_import_batches_tenant_id_contract",
        "import_batches",
        schema="ingestion",
        type_="unique",
    )
    op.execute(
        "DROP FUNCTION ingestion.guard_parser_run() RESTRICT; "
        "DROP FUNCTION source.guard_mapping_version() RESTRICT"
    )
