# ruff: noqa: E501
"""Crea la persistencia tenant-aware de profiling técnico de imports.

Revision ID: 20260817_0021
Revises: 20260816_0020
Create Date: 2026-08-17 00:00:01
"""

from __future__ import annotations

import importlib.util
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType

import sqlalchemy as sa

from alembic import context, op

revision: str = "20260817_0021"
down_revision: str | Sequence[str] | None = "20260816_0020"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
APP_ROLE = "tivm_core_app"
CAPABILITY_ID = "e9ab5a3a-902d-528a-978d-279c646cc0a0"
CAPABILITY_CODE = "imports.mapping.manage"
CAPABILITY_DESCRIPTION = "Create and activate versioned tenant import mappings."


def _intake_revision() -> ModuleType:
    path = Path(__file__).with_name("20260816_0020_import_intake_and_original_download.py")
    spec = importlib.util.spec_from_file_location("tivm_core_alembic_0020_for_0021", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("Import profiling migration cannot load the 0020 authorization contract")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _capability_rows_sql(seed: tuple[tuple[str, str, str], ...]) -> str:
    return ",\n".join(
        f"('{identifier}','{code}','{description}','TENANT',true,'ACTIVE',1)"
        for identifier, code, description in seed
    )


def _role_function_sql(definition: str) -> str:
    intake = _intake_revision()
    ingestion = intake._ingestion_revision()
    vulnerability = ingestion._vulnerability_revision()
    asset = vulnerability._asset_revision()
    base = asset._previous_roles_revision()
    seed = (
        tuple(base.CAPABILITY_SEED)
        + tuple(asset.NEW_CAPABILITIES)
        + tuple(vulnerability.NEW_CAPABILITIES)
        + tuple(ingestion.NEW_CAPABILITIES)
        + ((intake.CAPABILITY_ID, intake.CAPABILITY_CODE, intake.CAPABILITY_DESCRIPTION),)
        + ((CAPABILITY_ID, CAPABILITY_CODE, CAPABILITY_DESCRIPTION),)
    )
    capability_drift = f"""
    (SELECT pg_catalog.count(*) FROM iam.capabilities AS counted_capability) <> 22
    OR EXISTS (
        SELECT 1 FROM iam.capabilities AS stored_capability
         WHERE (
             stored_capability.id::text, stored_capability.code,
             stored_capability.description, stored_capability.scope,
             stored_capability.is_system, stored_capability.status,
             stored_capability.version_no
         ) NOT IN ({_capability_rows_sql(seed)})
    )"""
    tenant_drift = f"""
    ({capability_drift})
    OR (SELECT pg_catalog.count(*) FROM iam.tenant_roles AS counted_role
         WHERE counted_role.tenant_id=p_tenant_id) <> 3
    OR EXISTS (
        SELECT 1 FROM iam.tenant_roles AS stored_role
         WHERE stored_role.tenant_id=p_tenant_id
           AND (
               stored_role.code, stored_role.display_name, stored_role.description,
               stored_role.is_system, stored_role.status, stored_role.version_no
           ) NOT IN (
               ('OWNER','Owner','Full tenant authorization, including OWNER management.',true,'ACTIVE',1),
               ('TENANT_ADMIN','Tenant administrator','Manages memberships and non-OWNER role assignments.',true,'ACTIVE',1),
               ('AUDITOR','Auditor','Read-only access to memberships, roles, and authorization audit.',true,'ACTIVE',1)
           )
    )
    OR (SELECT pg_catalog.count(*) FROM iam.tenant_role_capabilities AS counted_mapping
         WHERE counted_mapping.tenant_id=p_tenant_id) <> 50
    OR (SELECT pg_catalog.count(*) FROM iam.tenant_role_capabilities AS owner_mapping
          JOIN iam.tenant_roles AS owner_role ON owner_role.id=owner_mapping.role_id AND owner_role.tenant_id=owner_mapping.tenant_id
         WHERE owner_mapping.tenant_id=p_tenant_id AND owner_role.code='OWNER') <> 22
    OR (SELECT pg_catalog.count(*) FROM iam.tenant_role_capabilities AS admin_mapping
          JOIN iam.tenant_roles AS admin_role ON admin_role.id=admin_mapping.role_id AND admin_role.tenant_id=admin_mapping.tenant_id
         WHERE admin_mapping.tenant_id=p_tenant_id AND admin_role.code='TENANT_ADMIN') <> 21
    OR (SELECT pg_catalog.count(*) FROM iam.tenant_role_capabilities AS auditor_mapping
          JOIN iam.tenant_roles AS auditor_role ON auditor_role.id=auditor_mapping.role_id AND auditor_role.tenant_id=auditor_mapping.tenant_id
         WHERE auditor_mapping.tenant_id=p_tenant_id AND auditor_role.code='AUDITOR') <> 7
    OR EXISTS (
        SELECT 1 FROM iam.tenant_role_capabilities AS stored_mapping
        LEFT JOIN iam.tenant_roles AS mapped_role ON mapped_role.id=stored_mapping.role_id AND mapped_role.tenant_id=stored_mapping.tenant_id
        LEFT JOIN iam.capabilities AS mapped_capability ON mapped_capability.id=stored_mapping.capability_id
        WHERE stored_mapping.tenant_id=p_tenant_id AND (
            mapped_role.code='OWNER'
            OR (mapped_role.code='TENANT_ADMIN' AND mapped_capability.code<>'tenant.owners.manage')
            OR (mapped_role.code='AUDITOR' AND mapped_capability.code IN (
                'tenant.memberships.read','tenant.roles.read','tenant.authorization.audit.read',
                'assets.read','vulnerabilities.read','vulnerabilities.evidence.read','imports.read'
            ))
        ) IS NOT TRUE
    )
    OR (SELECT pg_catalog.count(*) FROM iam.authorization_role_events AS provision_event
         WHERE provision_event.tenant_id=p_tenant_id AND provision_event.event_type='SYSTEM_ROLES_PROVISIONED') <> 1
    OR EXISTS (
        SELECT 1 FROM iam.tenant_role_capabilities AS stored_mapping
        JOIN iam.authorization_role_events AS provision_event
          ON provision_event.tenant_id=stored_mapping.tenant_id AND provision_event.event_type='SYSTEM_ROLES_PROVISIONED'
        WHERE stored_mapping.tenant_id=p_tenant_id
          AND stored_mapping.created_by_principal_id IS DISTINCT FROM provision_event.actor_principal_id
    )"""
    upgraded = definition.replace(
        base.CANONICAL_TENANT_PROVISIONING_DRIFT_SQL, tenant_drift
    ).replace(base.CANONICAL_CAPABILITY_DRIFT_SQL, capability_drift)
    upgraded = upgraded.replace(
        "'tenant.authorization.audit.read')",
        "'tenant.authorization.audit.read','assets.read','vulnerabilities.read','vulnerabilities.evidence.read','imports.read')",
    ).replace("v_rows <> 24", "v_rows <> 50")
    return upgraded.replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1)


def _affected_functions(*, upgraded: bool) -> tuple[tuple[str, str], ...]:
    intake = _intake_revision()
    if not upgraded:
        return intake._affected_functions(upgraded=True)
    ingestion = intake._ingestion_revision()
    vulnerability = ingestion._vulnerability_revision()
    asset = vulnerability._asset_revision()
    base = asset._previous_roles_revision()
    return tuple(
        (signature, _role_function_sql(definition))
        for signature, definition in base.NEW_FUNCTIONS
        if base.CANONICAL_TENANT_PROVISIONING_DRIFT_SQL in definition
        or base.CANONICAL_CAPABILITY_DRIFT_SQL in definition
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
        raise RuntimeError(f"Import profiling {operation} precondition failed")


def _all_capability_codes() -> tuple[str, ...]:
    intake = _intake_revision()
    ingestion = intake._ingestion_revision()
    vulnerability = ingestion._vulnerability_revision()
    asset = vulnerability._asset_revision()
    base = asset._previous_roles_revision()
    return (
        tuple(base.CAPABILITY_CODES)
        + tuple(item[1] for item in asset.NEW_CAPABILITIES)
        + tuple(item[1] for item in vulnerability.NEW_CAPABILITIES)
        + tuple(item[1] for item in ingestion.NEW_CAPABILITIES)
        + (intake.CAPABILITY_CODE, CAPABILITY_CODE)
    )


def _upgrade_capability() -> None:
    op.drop_constraint(
        op.f("ck_capabilities_code_catalog"), "capabilities", schema="iam", type_="check"
    )
    op.create_check_constraint(
        "code_catalog",
        "capabilities",
        f"code IN ({','.join(repr(code) for code in _all_capability_codes())})",
        schema="iam",
    )
    op.execute(
        sa.text(
            "INSERT INTO iam.capabilities(id,code,description,scope,is_system,status,version_no) "
            "VALUES(CAST(:id AS uuid),:code,:description,'TENANT',true,'ACTIVE',1)"
        ).bindparams(id=CAPABILITY_ID, code=CAPABILITY_CODE, description=CAPABILITY_DESCRIPTION)
    )
    op.execute(
        sa.text(
            "INSERT INTO iam.tenant_role_capabilities"
            "(tenant_id,role_id,capability_id,created_at,created_by_principal_id) "
            "SELECT r.tenant_id,r.id,c.id,CURRENT_TIMESTAMP,NULL::uuid "
            "FROM iam.tenant_roles r JOIN iam.capabilities c ON c.code=:code "
            "WHERE r.status='ACTIVE' AND r.code IN ('OWNER','TENANT_ADMIN')"
        ).bindparams(code=CAPABILITY_CODE)
    )
    op.execute(
        "UPDATE iam.memberships m SET authorization_version=m.authorization_version+1,"
        "updated_at=CURRENT_TIMESTAMP WHERE m.status='ACTIVE' AND EXISTS(SELECT 1 FROM "
        "iam.membership_roles a JOIN iam.tenant_roles r ON r.id=a.role_id AND "
        "r.tenant_id=a.tenant_id WHERE a.membership_id=m.id AND a.tenant_id=m.tenant_id "
        "AND a.status='ACTIVE' AND r.code IN ('OWNER','TENANT_ADMIN'))"
    )
    for signature, definition in _affected_functions(upgraded=True):
        op.execute(definition)
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC,{APP_ROLE}")


def upgrade() -> None:
    _require(str(down_revision), "upgrade")
    op.execute(
        "LOCK TABLE ingestion.import_batches,ingestion.staging_issues,"
        "iam.capabilities,iam.tenant_role_capabilities,iam.memberships IN ACCESS EXCLUSIVE MODE"
    )
    op.execute(
        f"""
DO $profile$
BEGIN
 IF EXISTS (SELECT 1 FROM iam.capabilities
   WHERE id='{CAPABILITY_ID}'::uuid OR code='{CAPABILITY_CODE}') THEN
   RAISE EXCEPTION 'Import profiling upgrade refused: capability identity already exists';
 END IF;
END $profile$;
"""
    )
    op.execute(
        """
CREATE TABLE ingestion.profile_runs (
 id uuid DEFAULT uuidv7() NOT NULL, tenant_id uuid NOT NULL, batch_id uuid NOT NULL,
 run_sequence integer NOT NULL, artifact_sha256 bytea NOT NULL,
 profiler_key varchar(128) NOT NULL, profiler_version varchar(64) NOT NULL,
 format_kind varchar(16) NOT NULL, structure_kind varchar(16) NOT NULL,
 state varchar(16) DEFAULT 'STARTED' NOT NULL,
 structural_signature_version smallint DEFAULT 1 NOT NULL,
 structural_signature_sha256 bytea,
 record_count integer DEFAULT 0 NOT NULL, field_count integer DEFAULT 0 NOT NULL,
 value_count bigint DEFAULT 0 NOT NULL, warning_count integer DEFAULT 0 NOT NULL,
 error_count integer DEFAULT 0 NOT NULL, summary jsonb DEFAULT '{}'::jsonb NOT NULL,
 safe_error_code varchar(100), requested_by_principal_id uuid NOT NULL,
 started_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL, finished_at timestamptz,
 version_no bigint DEFAULT 1 NOT NULL,
 CONSTRAINT pk_profile_runs PRIMARY KEY(id),
 CONSTRAINT fk_profile_runs_tenant_id_tenants FOREIGN KEY(tenant_id) REFERENCES iam.tenants(id) ON DELETE RESTRICT,
 CONSTRAINT fk_profile_runs_tenant_batch FOREIGN KEY(tenant_id,batch_id) REFERENCES ingestion.import_batches(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_profile_runs_requested_by_principal_id_principals FOREIGN KEY(requested_by_principal_id) REFERENCES iam.principals(id) ON DELETE RESTRICT,
 CONSTRAINT uq_profile_runs_tenant_id_id UNIQUE(tenant_id,id),
 CONSTRAINT uq_profile_runs_tenant_id_batch UNIQUE(tenant_id,id,batch_id),
 CONSTRAINT uq_profile_runs_batch_sequence UNIQUE(tenant_id,batch_id,run_sequence),
 CONSTRAINT ck_profile_runs_run_sequence CHECK(run_sequence>=1),
 CONSTRAINT ck_profile_runs_artifact_sha256 CHECK(octet_length(artifact_sha256)=32),
 CONSTRAINT ck_profile_runs_profiler_key CHECK(char_length(btrim(profiler_key)) BETWEEN 1 AND 128),
 CONSTRAINT ck_profile_runs_profiler_version CHECK(char_length(btrim(profiler_version)) BETWEEN 1 AND 64),
 CONSTRAINT ck_profile_runs_format_kind CHECK(format_kind IN ('CSV','JSON','XML','XLSX')),
 CONSTRAINT ck_profile_runs_structure_kind CHECK(structure_kind IN ('TABULAR','STRUCTURAL','CONTAINER')),
 CONSTRAINT ck_profile_runs_state CHECK(state IN ('STARTED','SUCCEEDED','FAILED','SUPERSEDED')),
 CONSTRAINT ck_profile_runs_signature_version CHECK(structural_signature_version>=1),
 CONSTRAINT ck_profile_runs_signature_sha256 CHECK(structural_signature_sha256 IS NULL OR octet_length(structural_signature_sha256)=32),
 CONSTRAINT ck_profile_runs_counters CHECK(record_count>=0 AND field_count>=0 AND value_count>=0 AND warning_count>=0 AND error_count>=0),
 CONSTRAINT ck_profile_runs_summary CHECK(jsonb_typeof(summary)='object'),
 CONSTRAINT ck_profile_runs_lifecycle CHECK(
   (state='STARTED' AND finished_at IS NULL AND safe_error_code IS NULL AND structural_signature_sha256 IS NULL)
   OR (state='SUCCEEDED' AND finished_at IS NOT NULL AND safe_error_code IS NULL AND structural_signature_sha256 IS NOT NULL)
   OR (state='FAILED' AND finished_at IS NOT NULL AND safe_error_code IS NOT NULL)
   OR (state='SUPERSEDED' AND finished_at IS NOT NULL)),
 CONSTRAINT ck_profile_runs_finished_not_before_started CHECK(finished_at IS NULL OR finished_at>=started_at),
 CONSTRAINT ck_profile_runs_version_no CHECK(version_no>=1));
CREATE INDEX ix_profile_runs_tenant_batch_state ON ingestion.profile_runs(tenant_id,batch_id,state,run_sequence);

CREATE TABLE ingestion.profile_fields (
 id uuid DEFAULT uuidv7() NOT NULL, tenant_id uuid NOT NULL, batch_id uuid NOT NULL,
 profile_run_id uuid NOT NULL, field_sequence integer NOT NULL,
 scope varchar(200) NOT NULL, field_path varchar(2000) NOT NULL,
 source_name varchar(32768), ordinal integer, field_kind varchar(16) NOT NULL,
 inferred_type varchar(32) NOT NULL, requiredness varchar(16) DEFAULT 'UNKNOWN' NOT NULL,
 total_count integer DEFAULT 0 NOT NULL, present_count integer DEFAULT 0 NOT NULL,
 null_count integer DEFAULT 0 NOT NULL, empty_count integer DEFAULT 0 NOT NULL,
 whitespace_count integer DEFAULT 0 NOT NULL, not_applicable_count integer DEFAULT 0 NOT NULL,
 na_count integer DEFAULT 0 NOT NULL, none_count integer DEFAULT 0 NOT NULL,
 textual_null_count integer DEFAULT 0 NOT NULL, missing_count integer DEFAULT 0 NOT NULL,
 unknown_count integer DEFAULT 0 NOT NULL, invalid_count integer DEFAULT 0 NOT NULL,
 distinct_count integer DEFAULT 0 NOT NULL, distinct_count_is_exact boolean DEFAULT true NOT NULL,
 min_cardinality integer, max_cardinality integer, type_counts jsonb DEFAULT '{}'::jsonb NOT NULL,
 safe_examples jsonb DEFAULT '[]'::jsonb NOT NULL,
 CONSTRAINT pk_profile_fields PRIMARY KEY(id),
 CONSTRAINT fk_profile_fields_tenant_id_tenants FOREIGN KEY(tenant_id) REFERENCES iam.tenants(id) ON DELETE RESTRICT,
 CONSTRAINT fk_profile_fields_tenant_run_batch FOREIGN KEY(tenant_id,profile_run_id,batch_id) REFERENCES ingestion.profile_runs(tenant_id,id,batch_id) ON DELETE RESTRICT,
 CONSTRAINT uq_profile_fields_tenant_id_id UNIQUE(tenant_id,id),
 CONSTRAINT uq_profile_fields_run_sequence UNIQUE(tenant_id,profile_run_id,field_sequence),
 CONSTRAINT ck_profile_fields_field_sequence CHECK(field_sequence>=1),
 CONSTRAINT ck_profile_fields_scope CHECK(char_length(btrim(scope)) BETWEEN 1 AND 200),
 CONSTRAINT ck_profile_fields_field_path CHECK(char_length(btrim(field_path)) BETWEEN 1 AND 2000),
 CONSTRAINT ck_profile_fields_source_name CHECK(source_name IS NULL OR char_length(source_name)<=32768),
 CONSTRAINT ck_profile_fields_ordinal CHECK(ordinal IS NULL OR ordinal>=1),
 CONSTRAINT ck_profile_fields_field_kind CHECK(field_kind IN ('COLUMN','PATH','ATTRIBUTE','TEXT')),
 CONSTRAINT ck_profile_fields_inferred_type CHECK(inferred_type IN ('UNKNOWN','NULL','BOOLEAN','INTEGER','DECIMAL','DATETIME','IP_ADDRESS','CVE','STRING','OBJECT','ARRAY','MIXED')),
 CONSTRAINT ck_profile_fields_requiredness CHECK(requiredness IN ('REQUIRED','OPTIONAL','UNKNOWN')),
 CONSTRAINT ck_profile_fields_counters_nonnegative CHECK(total_count>=0 AND present_count>=0 AND null_count>=0 AND empty_count>=0 AND whitespace_count>=0 AND not_applicable_count>=0 AND na_count>=0 AND none_count>=0 AND textual_null_count>=0 AND missing_count>=0 AND unknown_count>=0 AND invalid_count>=0 AND distinct_count>=0),
 CONSTRAINT ck_profile_fields_counters_bounded CHECK(present_count<=total_count AND null_count+empty_count+whitespace_count+not_applicable_count+na_count+none_count+textual_null_count+missing_count+unknown_count<=total_count AND invalid_count<=present_count),
 CONSTRAINT ck_profile_fields_cardinality CHECK((min_cardinality IS NULL AND max_cardinality IS NULL) OR (min_cardinality>=0 AND max_cardinality>=min_cardinality)),
 CONSTRAINT ck_profile_fields_type_counts CHECK(jsonb_typeof(type_counts)='object'),
 CONSTRAINT ck_profile_fields_safe_examples CHECK(jsonb_typeof(safe_examples)='array'));
CREATE INDEX ix_profile_fields_tenant_run_sequence ON ingestion.profile_fields(tenant_id,profile_run_id,field_sequence);
"""
    )
    op.add_column("staging_issues", sa.Column("profile_run_id", sa.UUID()), schema="ingestion")
    op.create_foreign_key(
        "fk_staging_issues_tenant_profile_run_batch",
        "staging_issues",
        "profile_runs",
        ["tenant_id", "profile_run_id", "batch_id"],
        ["tenant_id", "id", "batch_id"],
        source_schema="ingestion",
        referent_schema="ingestion",
        ondelete="RESTRICT",
    )
    op.create_check_constraint(
        "profile_scope",
        "staging_issues",
        "(phase='PROFILE')=(profile_run_id IS NOT NULL)",
        schema="ingestion",
    )
    op.drop_constraint(
        op.f("ck_staging_issues_phase"), "staging_issues", schema="ingestion", type_="check"
    )
    op.create_check_constraint(
        "phase",
        "staging_issues",
        "phase IN ('STORE','PROFILE','PARSE','MAP','NORMALIZE','VALIDATE','RESOLVE_ASSET','CLASSIFY','PREVIEW','PUBLISH','RECONCILE')",
        schema="ingestion",
    )
    op.drop_constraint(
        op.f("ck_import_batches_state"), "import_batches", schema="ingestion", type_="check"
    )
    op.create_check_constraint(
        "state",
        "import_batches",
        "state IN ('RECEIVED','AWAITING_SOURCE_SELECTION','STORED','PROFILING','PROFILED','AWAITING_MAPPING','PARSING','PARSED','VALIDATING','VALIDATED','TECHNICAL_PREVIEW_READY','RESOLVING_ASSETS','ASSET_RESOLUTION_COMPLETED','READY_TO_PUBLISH','PUBLISHING','COMPLETED','COMPLETED_WITH_QUARANTINE','PUBLICATION_INTERRUPTED','FAILED_BEFORE_PUBLISH','CANCELLED_BEFORE_PUBLISH')",
        schema="ingestion",
    )
    op.execute(
        """
CREATE FUNCTION ingestion.guard_profile_run() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
 OR NEW.batch_id IS DISTINCT FROM OLD.batch_id OR NEW.run_sequence IS DISTINCT FROM OLD.run_sequence
 OR NEW.artifact_sha256 IS DISTINCT FROM OLD.artifact_sha256 OR NEW.profiler_key IS DISTINCT FROM OLD.profiler_key
 OR NEW.profiler_version IS DISTINCT FROM OLD.profiler_version OR NEW.format_kind IS DISTINCT FROM OLD.format_kind
 OR NEW.structure_kind IS DISTINCT FROM OLD.structure_kind OR NEW.started_at IS DISTINCT FROM OLD.started_at
 OR NEW.requested_by_principal_id IS DISTINCT FROM OLD.requested_by_principal_id
 THEN RAISE EXCEPTION 'profile run identity is immutable' USING ERRCODE='23000'; END IF;
 IF OLD.state<>'STARTED' THEN RAISE EXCEPTION 'terminal profile run is immutable' USING ERRCODE='23000'; END IF;
 RETURN NEW;
END $f$;
CREATE FUNCTION ingestion.guard_profile_field() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN RAISE EXCEPTION 'profile field is immutable' USING ERRCODE='23000'; END $f$;
CREATE TRIGGER trg_profile_runs_lifecycle BEFORE UPDATE ON ingestion.profile_runs FOR EACH ROW EXECUTE FUNCTION ingestion.guard_profile_run();
CREATE TRIGGER trg_profile_fields_immutable BEFORE UPDATE ON ingestion.profile_fields FOR EACH ROW EXECUTE FUNCTION ingestion.guard_profile_field();

ALTER TABLE ingestion.profile_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE ingestion.profile_runs FORCE ROW LEVEL SECURITY;
ALTER TABLE ingestion.profile_fields ENABLE ROW LEVEL SECURITY;
ALTER TABLE ingestion.profile_fields FORCE ROW LEVEL SECURITY;
CREATE POLICY profile_runs_tenant_isolation ON ingestion.profile_runs TO tivm_core_app USING (tenant_id=iam.current_tenant_id()) WITH CHECK (tenant_id=iam.current_tenant_id());
CREATE POLICY profile_runs_migrator_maintenance ON ingestion.profile_runs TO tivm_core_migrator USING (true) WITH CHECK (true);
CREATE POLICY profile_fields_tenant_isolation ON ingestion.profile_fields TO tivm_core_app USING (tenant_id=iam.current_tenant_id()) WITH CHECK (tenant_id=iam.current_tenant_id());
CREATE POLICY profile_fields_migrator_maintenance ON ingestion.profile_fields TO tivm_core_migrator USING (true) WITH CHECK (true);

ALTER TABLE ingestion.profile_runs OWNER TO tivm_core_migrator;
ALTER TABLE ingestion.profile_fields OWNER TO tivm_core_migrator;
REVOKE ALL ON TABLE ingestion.profile_runs,ingestion.profile_fields FROM PUBLIC,tivm_core_app;
GRANT SELECT,INSERT,UPDATE ON ingestion.profile_runs TO tivm_core_app;
GRANT SELECT,INSERT ON ingestion.profile_fields TO tivm_core_app;
REVOKE ALL ON FUNCTION ingestion.guard_profile_run() FROM PUBLIC,tivm_core_app;
REVOKE ALL ON FUNCTION ingestion.guard_profile_field() FROM PUBLIC,tivm_core_app;
"""
    )
    _upgrade_capability()


def downgrade() -> None:
    _require(revision, "downgrade")
    op.execute(
        "LOCK TABLE ingestion.profile_fields,ingestion.profile_runs,ingestion.staging_issues,"
        "ingestion.import_batches,iam.capabilities,iam.tenant_role_capabilities,"
        "iam.memberships IN ACCESS EXCLUSIVE MODE"
    )
    op.execute(
        f"""
DO $profile$
BEGIN
 IF EXISTS (SELECT 1 FROM ingestion.profile_runs)
 OR EXISTS (SELECT 1 FROM ingestion.profile_fields)
 OR EXISTS (SELECT 1 FROM ingestion.staging_issues WHERE profile_run_id IS NOT NULL)
 OR EXISTS (SELECT 1 FROM ingestion.import_batches WHERE state IN ('PROFILING','PROFILED','AWAITING_MAPPING','TECHNICAL_PREVIEW_READY'))
 THEN RAISE EXCEPTION 'Import profiling downgrade refused: profiling evidence exists';
 END IF;
 IF (SELECT count(*) FROM iam.capabilities WHERE id='{CAPABILITY_ID}'::uuid AND code='{CAPABILITY_CODE}')<>1 THEN
   RAISE EXCEPTION 'Import profiling downgrade refused: capability drift';
 END IF;
END $profile$;
"""
    )
    op.execute(
        f"DELETE FROM iam.tenant_role_capabilities WHERE capability_id='{CAPABILITY_ID}'::uuid"
    )
    op.execute(f"DELETE FROM iam.capabilities WHERE id='{CAPABILITY_ID}'::uuid")
    op.execute(
        "UPDATE iam.memberships m SET authorization_version=m.authorization_version+1,"
        "updated_at=CURRENT_TIMESTAMP WHERE m.status='ACTIVE' AND EXISTS(SELECT 1 FROM "
        "iam.membership_roles a JOIN iam.tenant_roles r ON r.id=a.role_id AND "
        "r.tenant_id=a.tenant_id WHERE a.membership_id=m.id AND a.tenant_id=m.tenant_id "
        "AND a.status='ACTIVE' AND r.code IN ('OWNER','TENANT_ADMIN'))"
    )
    old_codes = _all_capability_codes()[:-1]
    op.drop_constraint(
        op.f("ck_capabilities_code_catalog"), "capabilities", schema="iam", type_="check"
    )
    op.create_check_constraint(
        "code_catalog",
        "capabilities",
        f"code IN ({','.join(repr(code) for code in old_codes)})",
        schema="iam",
    )
    for signature, definition in _affected_functions(upgraded=False):
        op.execute(definition)
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC,{APP_ROLE}")
    op.drop_constraint(
        op.f("ck_import_batches_state"), "import_batches", schema="ingestion", type_="check"
    )
    op.create_check_constraint(
        "state",
        "import_batches",
        "state IN ('RECEIVED','AWAITING_SOURCE_SELECTION','STORED','PARSING','PARSED','VALIDATING','VALIDATED','RESOLVING_ASSETS','ASSET_RESOLUTION_COMPLETED','READY_TO_PUBLISH','PUBLISHING','COMPLETED','COMPLETED_WITH_QUARANTINE','PUBLICATION_INTERRUPTED','FAILED_BEFORE_PUBLISH','CANCELLED_BEFORE_PUBLISH')",
        schema="ingestion",
    )
    op.drop_constraint(
        op.f("ck_staging_issues_phase"), "staging_issues", schema="ingestion", type_="check"
    )
    op.drop_constraint(
        op.f("ck_staging_issues_profile_scope"),
        "staging_issues",
        schema="ingestion",
        type_="check",
    )
    op.create_check_constraint(
        "phase",
        "staging_issues",
        "phase IN ('STORE','PARSE','MAP','VALIDATE','RESOLVE_ASSET','CLASSIFY','PUBLISH','RECONCILE')",
        schema="ingestion",
    )
    op.drop_constraint(
        op.f("fk_staging_issues_tenant_profile_run_batch"),
        "staging_issues",
        schema="ingestion",
        type_="foreignkey",
    )
    op.drop_column("staging_issues", "profile_run_id", schema="ingestion")
    op.drop_table("profile_fields", schema="ingestion")
    op.drop_table("profile_runs", schema="ingestion")
    op.execute(
        "DROP FUNCTION ingestion.guard_profile_field() RESTRICT; "
        "DROP FUNCTION ingestion.guard_profile_run() RESTRICT"
    )
