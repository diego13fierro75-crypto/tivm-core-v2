# ruff: noqa: E501
"""Separa custodia de source y habilita intake/descarga original auditada.

Revision ID: 20260816_0020
Revises: 20260816_0019
Create Date: 2026-08-16 00:00:01
"""

from __future__ import annotations

import importlib.util
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType

import sqlalchemy as sa

from alembic import context, op

revision: str = "20260816_0020"
down_revision: str | Sequence[str] | None = "20260816_0019"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
APP_ROLE = "tivm_core_app"
CAPABILITY_ID = "995a631b-a430-5d9a-8af4-85865945c103"
CAPABILITY_CODE = "imports.original.download"
CAPABILITY_DESCRIPTION = "Download an authorized tenant import original artifact."


def _ingestion_revision() -> ModuleType:
    path = Path(__file__).with_name("20260811_0015_create_ingestion_foundation.py")
    spec = importlib.util.spec_from_file_location("tivm_core_alembic_0015_for_0020", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("Import intake migration cannot load the 0015 authorization contract")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _capability_rows_sql(seed: tuple[tuple[str, str, str], ...]) -> str:
    return ",\n".join(
        f"('{identifier}','{code}','{description}','TENANT',true,'ACTIVE',1)"
        for identifier, code, description in seed
    )


def _role_function_sql(definition: str) -> str:
    ingestion = _ingestion_revision()
    vulnerability = ingestion._vulnerability_revision()
    asset = vulnerability._asset_revision()
    base = asset._previous_roles_revision()
    seed = (
        tuple(base.CAPABILITY_SEED)
        + tuple(asset.NEW_CAPABILITIES)
        + tuple(vulnerability.NEW_CAPABILITIES)
        + tuple(ingestion.NEW_CAPABILITIES)
        + ((CAPABILITY_ID, CAPABILITY_CODE, CAPABILITY_DESCRIPTION),)
    )
    capability_drift = f"""
    (SELECT pg_catalog.count(*) FROM iam.capabilities AS counted_capability) <> 21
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
         WHERE counted_mapping.tenant_id=p_tenant_id) <> 48
    OR (SELECT pg_catalog.count(*) FROM iam.tenant_role_capabilities AS owner_mapping
          JOIN iam.tenant_roles AS owner_role ON owner_role.id=owner_mapping.role_id AND owner_role.tenant_id=owner_mapping.tenant_id
         WHERE owner_mapping.tenant_id=p_tenant_id AND owner_role.code='OWNER') <> 21
    OR (SELECT pg_catalog.count(*) FROM iam.tenant_role_capabilities AS admin_mapping
          JOIN iam.tenant_roles AS admin_role ON admin_role.id=admin_mapping.role_id AND admin_role.tenant_id=admin_mapping.tenant_id
         WHERE admin_mapping.tenant_id=p_tenant_id AND admin_role.code='TENANT_ADMIN') <> 20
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
    ).replace("v_rows <> 24", "v_rows <> 48")
    return upgraded.replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1)


def _affected_functions(*, upgraded: bool) -> tuple[tuple[str, str], ...]:
    ingestion = _ingestion_revision()
    if not upgraded:
        return ingestion._affected_functions(upgraded=True)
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
        raise RuntimeError(f"Import intake {operation} precondition failed")


def _upgrade_capability() -> None:
    ingestion = _ingestion_revision()
    vulnerability = ingestion._vulnerability_revision()
    asset = vulnerability._asset_revision()
    base = asset._previous_roles_revision()
    all_codes = (
        tuple(base.CAPABILITY_CODES)
        + tuple(item[1] for item in asset.NEW_CAPABILITIES)
        + tuple(item[1] for item in vulnerability.NEW_CAPABILITIES)
        + tuple(item[1] for item in ingestion.NEW_CAPABILITIES)
        + (CAPABILITY_CODE,)
    )
    op.drop_constraint(
        op.f("ck_capabilities_code_catalog"), "capabilities", schema="iam", type_="check"
    )
    op.create_check_constraint(
        "code_catalog",
        "capabilities",
        f"code IN ({','.join(repr(code) for code in all_codes)})",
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
        "LOCK TABLE ingestion.ingestion_artifacts,ingestion.import_batches,ingestion.events,"
        "iam.capabilities,iam.tenant_role_capabilities,iam.memberships IN ACCESS EXCLUSIVE MODE"
    )
    op.execute(
        """
DO $intake$
BEGIN
 IF EXISTS (SELECT 1 FROM ingestion.ingestion_artifacts a WHERE NOT EXISTS (
   SELECT 1 FROM ingestion.import_batches b
   WHERE b.tenant_id=a.tenant_id AND b.artifact_id=a.id))
 OR EXISTS (SELECT 1 FROM ingestion.import_batches b JOIN ingestion.ingestion_artifacts a
   ON a.tenant_id=b.tenant_id AND a.id=b.artifact_id
   WHERE b.source_instance_id IS DISTINCT FROM a.source_instance_id)
 OR EXISTS (SELECT 1 FROM ingestion.ingestion_artifacts a
   JOIN source.source_instances i ON i.tenant_id=a.tenant_id AND i.id=a.source_instance_id
   JOIN source.source_contracts c ON c.id=i.source_contract_id
   WHERE c.format_kind NOT IN ('JSON','XML'))
 OR EXISTS (SELECT 1 FROM (
   SELECT tenant_id,artifact_id,processing_generation,count(*) AS amount
   FROM ingestion.import_batches GROUP BY tenant_id,artifact_id,processing_generation
   HAVING count(*)<>1) AS duplicate_generation)
 THEN
   RAISE EXCEPTION 'Import intake upgrade refused: existing artifact/batch/source data is inconsistent';
 END IF;
 IF EXISTS (SELECT 1 FROM iam.capabilities WHERE id='995a631b-a430-5d9a-8af4-85865945c103'::uuid OR code='imports.original.download') THEN
   RAISE EXCEPTION 'Import intake upgrade refused: capability identity already exists';
 END IF;
END $intake$;
"""
    )
    op.add_column(
        "ingestion_artifacts", sa.Column("detected_format_kind", sa.String(32)), schema="ingestion"
    )
    op.add_column(
        "ingestion_artifacts", sa.Column("detection_outcome", sa.String(32)), schema="ingestion"
    )
    op.add_column(
        "ingestion_artifacts", sa.Column("detector_key", sa.String(128)), schema="ingestion"
    )
    op.add_column(
        "ingestion_artifacts", sa.Column("detector_version", sa.String(64)), schema="ingestion"
    )
    op.add_column(
        "ingestion_artifacts", sa.Column("detected_profile_key", sa.String(128)), schema="ingestion"
    )
    op.add_column(
        "ingestion_artifacts",
        sa.Column("detected_profile_version", sa.String(64)),
        schema="ingestion",
    )
    op.add_column(
        "import_batches", sa.Column("source_selection_method", sa.String(24)), schema="ingestion"
    )
    op.add_column(
        "import_batches",
        sa.Column("source_selected_at", sa.DateTime(timezone=True)),
        schema="ingestion",
    )
    op.add_column(
        "import_batches",
        sa.Column("source_selected_by_principal_id", sa.UUID()),
        schema="ingestion",
    )
    op.execute(
        """
UPDATE ingestion.ingestion_artifacts AS a
SET detected_format_kind=CASE WHEN c.format_kind='XML' THEN 'XML' ELSE 'JSON' END,
    detection_outcome='KNOWN_CONTRACT', detector_key='legacy-upload-selection',
    detector_version='1', detected_profile_key=s.code,
    detected_profile_version=c.contract_version::text
FROM source.source_instances AS i
JOIN source.source_contracts AS c ON c.id=i.source_contract_id
JOIN source.source_systems AS s ON s.id=i.source_system_id
WHERE i.tenant_id=a.tenant_id AND i.id=a.source_instance_id;

UPDATE ingestion.import_batches
SET source_selection_method='LEGACY_UPLOAD', source_selected_at=created_at,
    source_selected_by_principal_id=requested_by_principal_id;
"""
    )
    for column in (
        "detected_format_kind",
        "detection_outcome",
        "detector_key",
        "detector_version",
    ):
        op.alter_column("ingestion_artifacts", column, nullable=False, schema="ingestion")
    op.alter_column("ingestion_artifacts", "source_instance_id", nullable=True, schema="ingestion")
    op.drop_constraint(
        op.f("fk_import_batches_tenant_artifact_source_instance"),
        "import_batches",
        schema="ingestion",
        type_="foreignkey",
    )
    op.create_foreign_key(
        "fk_import_batches_tenant_artifact",
        "import_batches",
        "ingestion_artifacts",
        ["tenant_id", "artifact_id"],
        ["tenant_id", "id"],
        source_schema="ingestion",
        referent_schema="ingestion",
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_import_batches_source_contract",
        "import_batches",
        "source_contracts",
        ["source_contract_id"],
        ["id"],
        source_schema="ingestion",
        referent_schema="source",
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_import_batches_source_selected_by_principal_id_principals",
        "import_batches",
        "principals",
        ["source_selected_by_principal_id"],
        ["id"],
        source_schema="ingestion",
        referent_schema="iam",
        ondelete="RESTRICT",
    )
    op.alter_column("import_batches", "source_instance_id", nullable=True, schema="ingestion")
    op.alter_column("import_batches", "source_contract_id", nullable=True, schema="ingestion")
    op.drop_constraint(
        op.f("uq_import_batches_execution_identity"),
        "import_batches",
        schema="ingestion",
        type_="unique",
    )
    op.create_unique_constraint(
        "uq_import_batches_execution_identity",
        "import_batches",
        ["tenant_id", "artifact_id", "processing_generation"],
        schema="ingestion",
    )
    checks = (
        ("detected_format_kind", "detected_format_kind IN ('JSON','XML','CSV','XLSX')"),
        (
            "detection_outcome",
            "detection_outcome IN ('KNOWN_CONTRACT','PROFILING_ONLY','QUARANTINED')",
        ),
        ("detector_key", "char_length(btrim(detector_key)) BETWEEN 1 AND 128"),
        ("detector_version", "char_length(btrim(detector_version)) BETWEEN 1 AND 64"),
        (
            "detected_profile_pair",
            "((detected_profile_key IS NULL AND detected_profile_version IS NULL) OR "
            "(char_length(btrim(detected_profile_key)) BETWEEN 1 AND 128 AND "
            "char_length(btrim(detected_profile_version)) BETWEEN 1 AND 64))",
        ),
    )
    for name, condition in checks:
        op.create_check_constraint(name, "ingestion_artifacts", condition, schema="ingestion")
    op.create_check_constraint(
        "source_instance_requires_contract",
        "import_batches",
        "source_instance_id IS NULL OR source_contract_id IS NOT NULL",
        schema="ingestion",
    )
    op.create_check_constraint(
        "source_selection_audit",
        "import_batches",
        "(source_selection_method IS NULL AND source_selected_at IS NULL "
        "AND source_selected_by_principal_id IS NULL AND source_instance_id IS NULL) OR "
        "(source_selection_method IN ('AUTO_UNIQUE','HUMAN','LEGACY_UPLOAD') "
        "AND source_selected_at IS NOT NULL AND source_instance_id IS NOT NULL "
        "AND ((source_selection_method='AUTO_UNIQUE') = "
        "(source_selected_by_principal_id IS NULL)))",
        schema="ingestion",
    )
    op.drop_constraint(
        op.f("ck_import_batches_state"),
        "import_batches",
        schema="ingestion",
        type_="check",
    )
    op.create_check_constraint(
        "state",
        "import_batches",
        "state IN ('RECEIVED','AWAITING_SOURCE_SELECTION','STORED','PARSING','PARSED',"
        "'VALIDATING','VALIDATED','RESOLVING_ASSETS','ASSET_RESOLUTION_COMPLETED',"
        "'READY_TO_PUBLISH','PUBLISHING','COMPLETED','COMPLETED_WITH_QUARANTINE',"
        "'PUBLICATION_INTERRUPTED','FAILED_BEFORE_PUBLISH','CANCELLED_BEFORE_PUBLISH')",
        schema="ingestion",
    )
    op.drop_constraint(
        op.f("ck_ingestion_events_event_type"),
        "events",
        schema="ingestion",
        type_="check",
    )
    op.create_check_constraint(
        "event_type",
        "events",
        "event_type IN ('BATCH_CREATED','BATCH_STATE_CHANGED','ARTIFACT_STORED',"
        "'DETECTION_COMPLETED','SOURCE_SELECTED','ORIGINAL_DOWNLOAD_ISSUED',"
        "'ARTIFACT_INTEGRITY_FAILED','STAGING_RECORD_ADDED','STAGING_ISSUE_ADDED',"
        "'STAGING_RECORD_RESOLVED')",
        schema="ingestion",
    )
    op.drop_constraint(
        op.f("ck_ingestion_events_state_transition_shape"),
        "events",
        schema="ingestion",
        type_="check",
    )
    op.create_check_constraint(
        "state_transition_shape",
        "events",
        "(event_type='BATCH_CREATED' AND previous_state IS NULL AND new_state='RECEIVED') OR "
        "(event_type='BATCH_STATE_CHANGED' AND previous_state IS NOT NULL AND new_state IS NOT NULL "
        "AND previous_state<>new_state) OR (event_type='STAGING_RECORD_RESOLVED' "
        "AND staging_record_id IS NOT NULL AND previous_state='NOT_ATTEMPTED' AND new_state IN "
        "('MATCHED','UNRESOLVED','AMBIGUOUS','CONFLICT','QUARANTINED')) OR event_type IN "
        "('ARTIFACT_STORED','DETECTION_COMPLETED','SOURCE_SELECTED','ORIGINAL_DOWNLOAD_ISSUED',"
        "'ARTIFACT_INTEGRITY_FAILED','STAGING_RECORD_ADDED','STAGING_ISSUE_ADDED')",
        schema="ingestion",
    )
    op.execute(
        """
CREATE OR REPLACE FUNCTION ingestion.guard_artifact_identity() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
 OR NEW.source_instance_id IS DISTINCT FROM OLD.source_instance_id
 OR NEW.original_filename IS DISTINCT FROM OLD.original_filename
 OR NEW.byte_size IS DISTINCT FROM OLD.byte_size
 OR NEW.declared_media_type IS DISTINCT FROM OLD.declared_media_type
 OR NEW.detected_media_type IS DISTINCT FROM OLD.detected_media_type
 OR NEW.sha256 IS DISTINCT FROM OLD.sha256
 OR NEW.storage_provider IS DISTINCT FROM OLD.storage_provider
 OR NEW.storage_reference IS DISTINCT FROM OLD.storage_reference
 OR NEW.detected_format_kind IS DISTINCT FROM OLD.detected_format_kind
 OR NEW.detection_outcome IS DISTINCT FROM OLD.detection_outcome
 OR NEW.detector_key IS DISTINCT FROM OLD.detector_key
 OR NEW.detector_version IS DISTINCT FROM OLD.detector_version
 OR NEW.detected_profile_key IS DISTINCT FROM OLD.detected_profile_key
 OR NEW.detected_profile_version IS DISTINCT FROM OLD.detected_profile_version
 OR NEW.received_at IS DISTINCT FROM OLD.received_at
 OR NEW.received_by_principal_id IS DISTINCT FROM OLD.received_by_principal_id
 THEN RAISE EXCEPTION 'ingestion artifact evidence identity is immutable' USING ERRCODE='23000';
 END IF;
 RETURN NEW;
END $f$;

CREATE OR REPLACE FUNCTION ingestion.guard_batch_identity() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
 OR NEW.artifact_id IS DISTINCT FROM OLD.artifact_id
 OR (OLD.source_instance_id IS NOT NULL AND NEW.source_instance_id IS DISTINCT FROM OLD.source_instance_id)
 OR (OLD.source_contract_id IS NOT NULL AND NEW.source_contract_id IS DISTINCT FROM OLD.source_contract_id)
 OR NEW.processing_generation IS DISTINCT FROM OLD.processing_generation
 OR (OLD.source_selection_method IS NOT NULL AND (
      NEW.source_selection_method IS DISTINCT FROM OLD.source_selection_method
      OR NEW.source_selected_at IS DISTINCT FROM OLD.source_selected_at
      OR NEW.source_selected_by_principal_id IS DISTINCT FROM OLD.source_selected_by_principal_id))
 THEN RAISE EXCEPTION 'import batch identity is immutable' USING ERRCODE='23000';
 END IF;
 RETURN NEW;
END $f$;
"""
    )
    _upgrade_capability()


def downgrade() -> None:
    _require(revision, "downgrade")
    op.execute(
        "LOCK TABLE ingestion.ingestion_artifacts,ingestion.import_batches,ingestion.events,"
        "iam.capabilities,iam.tenant_role_capabilities,iam.memberships IN ACCESS EXCLUSIVE MODE"
    )
    op.execute(
        """
DO $intake$
BEGIN
 IF EXISTS (SELECT 1 FROM ingestion.import_batches
   WHERE source_instance_id IS NULL OR source_contract_id IS NULL
      OR state='AWAITING_SOURCE_SELECTION' OR source_selection_method<>'LEGACY_UPLOAD')
 OR EXISTS (SELECT 1 FROM ingestion.events WHERE event_type IN (
   'ARTIFACT_STORED','DETECTION_COMPLETED','SOURCE_SELECTED',
   'ORIGINAL_DOWNLOAD_ISSUED','ARTIFACT_INTEGRITY_FAILED'))
 OR EXISTS (SELECT 1 FROM ingestion.ingestion_artifacts
   WHERE detector_key<>'legacy-upload-selection')
 THEN
   RAISE EXCEPTION 'Import intake downgrade refused: intake or download evidence exists';
 END IF;
 IF (SELECT count(*) FROM iam.capabilities WHERE id='995a631b-a430-5d9a-8af4-85865945c103'::uuid AND code='imports.original.download')<>1 THEN
   RAISE EXCEPTION 'Import intake downgrade refused: capability drift';
 END IF;
END $intake$;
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
    ingestion = _ingestion_revision()
    vulnerability = ingestion._vulnerability_revision()
    asset = vulnerability._asset_revision()
    base = asset._previous_roles_revision()
    old_codes = (
        tuple(base.CAPABILITY_CODES)
        + tuple(item[1] for item in asset.NEW_CAPABILITIES)
        + tuple(item[1] for item in vulnerability.NEW_CAPABILITIES)
        + tuple(item[1] for item in ingestion.NEW_CAPABILITIES)
    )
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
        op.f("ck_events_event_type"),
        "events",
        schema="ingestion",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_events_state_transition_shape"),
        "events",
        schema="ingestion",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_ingestion_events_state_transition_shape"),
        "events",
        "(event_type='BATCH_CREATED' AND previous_state IS NULL AND new_state='RECEIVED') OR "
        "(event_type='BATCH_STATE_CHANGED' AND previous_state IS NOT NULL AND new_state IS NOT NULL "
        "AND previous_state<>new_state) OR (event_type='STAGING_RECORD_RESOLVED' "
        "AND staging_record_id IS NOT NULL AND previous_state='NOT_ATTEMPTED' AND new_state IN "
        "('MATCHED','UNRESOLVED','AMBIGUOUS','CONFLICT','QUARANTINED')) OR event_type IN "
        "('STAGING_RECORD_ADDED','STAGING_ISSUE_ADDED')",
        schema="ingestion",
    )
    op.create_check_constraint(
        op.f("ck_ingestion_events_event_type"),
        "events",
        "event_type IN ('BATCH_CREATED','BATCH_STATE_CHANGED','STAGING_RECORD_ADDED',"
        "'STAGING_ISSUE_ADDED','STAGING_RECORD_RESOLVED')",
        schema="ingestion",
    )
    op.drop_constraint(
        op.f("ck_import_batches_state"),
        "import_batches",
        schema="ingestion",
        type_="check",
    )
    op.create_check_constraint(
        "state",
        "import_batches",
        "state IN ('RECEIVED','STORED','PARSING','PARSED','VALIDATING','VALIDATED',"
        "'RESOLVING_ASSETS','ASSET_RESOLUTION_COMPLETED','READY_TO_PUBLISH','PUBLISHING',"
        "'COMPLETED','COMPLETED_WITH_QUARANTINE','PUBLICATION_INTERRUPTED',"
        "'FAILED_BEFORE_PUBLISH','CANCELLED_BEFORE_PUBLISH')",
        schema="ingestion",
    )
    op.drop_constraint(
        op.f("ck_import_batches_source_selection_audit"),
        "import_batches",
        schema="ingestion",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_import_batches_source_instance_requires_contract"),
        "import_batches",
        schema="ingestion",
        type_="check",
    )
    op.drop_constraint(
        op.f("uq_import_batches_execution_identity"),
        "import_batches",
        schema="ingestion",
        type_="unique",
    )
    op.create_unique_constraint(
        "uq_import_batches_execution_identity",
        "import_batches",
        ["tenant_id", "artifact_id", "source_contract_id", "processing_generation"],
        schema="ingestion",
    )
    op.alter_column("import_batches", "source_instance_id", nullable=False, schema="ingestion")
    op.alter_column("import_batches", "source_contract_id", nullable=False, schema="ingestion")
    op.drop_constraint(
        op.f("fk_import_batches_source_selected_by_principal_id_principals"),
        "import_batches",
        schema="ingestion",
        type_="foreignkey",
    )
    op.drop_constraint(
        op.f("fk_import_batches_source_contract"),
        "import_batches",
        schema="ingestion",
        type_="foreignkey",
    )
    op.drop_constraint(
        op.f("fk_import_batches_tenant_artifact"),
        "import_batches",
        schema="ingestion",
        type_="foreignkey",
    )
    op.create_foreign_key(
        "fk_import_batches_tenant_artifact_source_instance",
        "import_batches",
        "ingestion_artifacts",
        ["tenant_id", "artifact_id", "source_instance_id"],
        ["tenant_id", "id", "source_instance_id"],
        source_schema="ingestion",
        referent_schema="ingestion",
        ondelete="RESTRICT",
    )
    for column in (
        "source_selected_by_principal_id",
        "source_selected_at",
        "source_selection_method",
    ):
        op.drop_column("import_batches", column, schema="ingestion")
    op.alter_column("ingestion_artifacts", "source_instance_id", nullable=False, schema="ingestion")
    for constraint in (
        "detected_profile_pair",
        "detector_version",
        "detector_key",
        "detection_outcome",
        "detected_format_kind",
    ):
        op.drop_constraint(
            op.f(f"ck_ingestion_artifacts_{constraint}"),
            "ingestion_artifacts",
            schema="ingestion",
            type_="check",
        )
    for column in (
        "detected_profile_version",
        "detected_profile_key",
        "detector_version",
        "detector_key",
        "detection_outcome",
        "detected_format_kind",
    ):
        op.drop_column("ingestion_artifacts", column, schema="ingestion")
    op.execute(
        """
CREATE OR REPLACE FUNCTION ingestion.guard_artifact_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $f$ BEGIN IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.source_instance_id IS DISTINCT FROM OLD.source_instance_id OR NEW.sha256 IS DISTINCT FROM OLD.sha256 OR NEW.storage_reference IS DISTINCT FROM OLD.storage_reference THEN RAISE EXCEPTION 'ingestion artifact evidence identity is immutable' USING ERRCODE='23000'; END IF; RETURN NEW; END $f$;
CREATE OR REPLACE FUNCTION ingestion.guard_batch_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $f$ BEGIN IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.artifact_id IS DISTINCT FROM OLD.artifact_id OR NEW.source_instance_id IS DISTINCT FROM OLD.source_instance_id OR NEW.source_contract_id IS DISTINCT FROM OLD.source_contract_id OR NEW.processing_generation IS DISTINCT FROM OLD.processing_generation THEN RAISE EXCEPTION 'import batch identity is immutable' USING ERRCODE='23000'; END IF; RETURN NEW; END $f$;
"""
    )
