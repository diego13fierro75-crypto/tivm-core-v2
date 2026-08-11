# ruff: noqa: E501
"""Crea Source/Ingestion I0 sin upload, parser ni publicación canónica.

Revision ID: 20260811_0015
Revises: 20260810_0014
Create Date: 2026-08-11 00:00:01
"""

from __future__ import annotations

import importlib.util
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType

import sqlalchemy as sa

from alembic import context, op

revision: str = "20260811_0015"
down_revision: str | Sequence[str] | None = "20260810_0014"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
APP_ROLE = "tivm_core_app"
GLOBAL_TABLES = (
    ("source", "source_systems"),
    ("source", "source_contracts"),
)
TENANT_TABLES = (
    ("source", "source_instances"),
    ("ingestion", "ingestion_artifacts"),
    ("ingestion", "import_batches"),
    ("ingestion", "staging_records"),
    ("ingestion", "staging_issues"),
    ("ingestion", "command_receipts"),
    ("ingestion", "events"),
)
ALL_TABLES = (*GLOBAL_TABLES, *TENANT_TABLES)
NEW_CAPABILITIES = (
    (
        "05676d28-4684-58a2-9c69-3d52f9f7603a",
        "imports.read",
        "Read tenant import metadata and staging results.",
    ),
    (
        "cb81d1fa-d00b-515f-925d-1ac3353aa87e",
        "imports.upload",
        "Register tenant import artifacts and batches.",
    ),
    (
        "24ff015a-ed1a-5fc7-9fdd-fd1c99ca80bb",
        "imports.publish",
        "Publish validated tenant import batches.",
    ),
    (
        "e21be146-c421-52c6-9441-3ef52b025864",
        "imports.reconcile",
        "Reconcile unresolved tenant import records.",
    ),
)


def _vulnerability_revision() -> ModuleType:
    path = Path(__file__).with_name("20260810_0014_create_vulnerability_foundation.py")
    spec = importlib.util.spec_from_file_location("tivm_core_alembic_0014", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("I0 ingestion migration cannot load the 0014 contract")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _capability_rows_sql(seed: tuple[tuple[str, str, str], ...]) -> str:
    return ",\n".join(
        f"('{identifier}','{code}','{description}','TENANT',true,'ACTIVE',1)"
        for identifier, code, description in seed
    )


def _role_function_sql(definition: str) -> str:
    vulnerability = _vulnerability_revision()
    asset = vulnerability._asset_revision()
    base = asset._previous_roles_revision()
    seed = (
        tuple(base.CAPABILITY_SEED)
        + tuple(asset.NEW_CAPABILITIES)
        + tuple(vulnerability.NEW_CAPABILITIES)
        + NEW_CAPABILITIES
    )
    capability_drift = f"""
    (SELECT pg_catalog.count(*) FROM iam.capabilities AS counted_capability) <> 20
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
         WHERE counted_mapping.tenant_id=p_tenant_id) <> 46
    OR (SELECT pg_catalog.count(*) FROM iam.tenant_role_capabilities AS owner_mapping
          JOIN iam.tenant_roles AS owner_role ON owner_role.id=owner_mapping.role_id AND owner_role.tenant_id=owner_mapping.tenant_id
         WHERE owner_mapping.tenant_id=p_tenant_id AND owner_role.code='OWNER') <> 20
    OR (SELECT pg_catalog.count(*) FROM iam.tenant_role_capabilities AS admin_mapping
          JOIN iam.tenant_roles AS admin_role ON admin_role.id=admin_mapping.role_id AND admin_role.tenant_id=admin_mapping.tenant_id
         WHERE admin_mapping.tenant_id=p_tenant_id AND admin_role.code='TENANT_ADMIN') <> 19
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
    ).replace("v_rows <> 24", "v_rows <> 46")
    return upgraded.replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1)


def _affected_functions(*, upgraded: bool) -> tuple[tuple[str, str], ...]:
    vulnerability = _vulnerability_revision()
    asset = vulnerability._asset_revision()
    base = asset._previous_roles_revision()
    if not upgraded:
        return vulnerability._affected_functions(upgraded=True)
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
        raise RuntimeError(f"I0 ingestion {operation} precondition failed")


def _create_source_tables() -> None:
    op.execute("""
CREATE TABLE source.source_systems (
 id uuid DEFAULT uuidv7() NOT NULL, code varchar(64) NOT NULL, display_name varchar(200) NOT NULL,
 source_kind varchar(16) NOT NULL, status varchar(16) DEFAULT 'ACTIVE' NOT NULL,
 created_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL, updated_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 version_no bigint DEFAULT 1 NOT NULL,
 CONSTRAINT pk_source_systems PRIMARY KEY(id), CONSTRAINT uq_source_systems_code UNIQUE(code),
 CONSTRAINT ck_source_systems_code CHECK(char_length(code) BETWEEN 1 AND 64 AND code=upper(code) AND code ~ '^[A-Z][A-Z0-9_]*$'),
 CONSTRAINT ck_source_systems_display_name CHECK(char_length(btrim(display_name)) BETWEEN 1 AND 200),
 CONSTRAINT ck_source_systems_source_kind CHECK(source_kind IN ('FILE')),
 CONSTRAINT ck_source_systems_status CHECK(status IN ('ACTIVE','RETIRED')),
 CONSTRAINT ck_source_systems_updated_not_before_created CHECK(updated_at>=created_at),
 CONSTRAINT ck_source_systems_version_no_gte_1 CHECK(version_no>=1));
CREATE INDEX ix_source_systems_status_code ON source.source_systems(status,code);

CREATE TABLE source.source_contracts (
 id uuid DEFAULT uuidv7() NOT NULL, source_system_id uuid NOT NULL, contract_code varchar(64) NOT NULL,
 contract_version integer NOT NULL, format_kind varchar(64) NOT NULL, normalized_schema_version smallint NOT NULL,
 parser_key varchar(128), parser_version varchar(64), supports_strong_source_asset_id boolean DEFAULT false NOT NULL,
 descriptor_hash bytea NOT NULL, status varchar(16) DEFAULT 'DRAFT' NOT NULL,
 created_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL, updated_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 version_no bigint DEFAULT 1 NOT NULL,
 CONSTRAINT pk_source_contracts PRIMARY KEY(id),
 CONSTRAINT fk_source_contracts_source_system_id_source_systems FOREIGN KEY(source_system_id) REFERENCES source.source_systems(id) ON DELETE RESTRICT,
 CONSTRAINT uq_source_contracts_system_code_version UNIQUE(source_system_id,contract_code,contract_version),
 CONSTRAINT uq_source_contracts_id_source_system_id UNIQUE(id,source_system_id),
 CONSTRAINT ck_source_contracts_contract_code CHECK(char_length(contract_code) BETWEEN 1 AND 64 AND contract_code=upper(contract_code) AND contract_code ~ '^[A-Z][A-Z0-9_]*$'),
 CONSTRAINT ck_source_contracts_contract_version_gte_1 CHECK(contract_version>=1),
 CONSTRAINT ck_source_contracts_format_kind CHECK(char_length(btrim(format_kind)) BETWEEN 1 AND 64),
 CONSTRAINT ck_source_contracts_normalized_schema_version_gte_1 CHECK(normalized_schema_version>=1),
 CONSTRAINT ck_source_contracts_parser_pair CHECK((parser_key IS NULL AND parser_version IS NULL) OR (char_length(btrim(parser_key)) BETWEEN 1 AND 128 AND char_length(btrim(parser_version)) BETWEEN 1 AND 64)),
 CONSTRAINT ck_source_contracts_descriptor_hash CHECK(octet_length(descriptor_hash)=32),
 CONSTRAINT ck_source_contracts_status CHECK(status IN ('DRAFT','ACTIVE','RETIRED')),
 CONSTRAINT ck_source_contracts_updated_not_before_created CHECK(updated_at>=created_at),
 CONSTRAINT ck_source_contracts_version_no_gte_1 CHECK(version_no>=1));
CREATE INDEX ix_source_contracts_system_status ON source.source_contracts(source_system_id,status,contract_code);

CREATE TABLE source.source_instances (
 id uuid DEFAULT uuidv7() NOT NULL, tenant_id uuid NOT NULL, source_system_id uuid NOT NULL,
 source_contract_id uuid NOT NULL, namespace varchar(64) NOT NULL, display_name varchar(200) NOT NULL,
 status varchar(16) DEFAULT 'ACTIVE' NOT NULL, created_by_principal_id uuid NOT NULL,
 created_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL, updated_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 version_no bigint DEFAULT 1 NOT NULL,
 CONSTRAINT pk_source_instances PRIMARY KEY(id),
 CONSTRAINT fk_source_instances_tenant_id_tenants FOREIGN KEY(tenant_id) REFERENCES iam.tenants(id) ON DELETE RESTRICT,
 CONSTRAINT fk_source_instances_source_system_id_source_systems FOREIGN KEY(source_system_id) REFERENCES source.source_systems(id) ON DELETE RESTRICT,
 CONSTRAINT fk_source_instances_contract_system_source_contracts FOREIGN KEY(source_contract_id,source_system_id) REFERENCES source.source_contracts(id,source_system_id) ON DELETE RESTRICT,
 CONSTRAINT fk_source_instances_created_by_principal_id_principals FOREIGN KEY(created_by_principal_id) REFERENCES iam.principals(id) ON DELETE RESTRICT,
 CONSTRAINT uq_source_instances_tenant_id_id UNIQUE(tenant_id,id),
 CONSTRAINT uq_source_instances_tenant_namespace UNIQUE(tenant_id,namespace),
 CONSTRAINT uq_source_instances_tenant_id_contract UNIQUE(tenant_id,id,source_contract_id),
 CONSTRAINT ck_source_instances_namespace CHECK(char_length(namespace) BETWEEN 1 AND 64 AND namespace=lower(namespace) AND namespace ~ '^[a-z][a-z0-9._:-]*$'),
 CONSTRAINT ck_source_instances_display_name CHECK(char_length(btrim(display_name)) BETWEEN 1 AND 200),
 CONSTRAINT ck_source_instances_status CHECK(status IN ('ACTIVE','DISABLED')),
 CONSTRAINT ck_source_instances_updated_not_before_created CHECK(updated_at>=created_at),
 CONSTRAINT ck_source_instances_version_no_gte_1 CHECK(version_no>=1));
CREATE INDEX ix_source_instances_tenant_status ON source.source_instances(tenant_id,status,id);
CREATE INDEX ix_source_instances_tenant_system ON source.source_instances(tenant_id,source_system_id,id);
""")


def _create_ingestion_tables() -> None:
    op.execute("""
CREATE TABLE ingestion.ingestion_artifacts (
 id uuid DEFAULT uuidv7() NOT NULL, tenant_id uuid NOT NULL, source_instance_id uuid NOT NULL,
 original_filename varchar(255) NOT NULL, byte_size bigint NOT NULL, declared_media_type varchar(255), detected_media_type varchar(255),
 sha256 bytea NOT NULL, storage_provider varchar(64) NOT NULL, storage_reference varchar(512) NOT NULL,
 status varchar(24) DEFAULT 'RECEIVED' NOT NULL, quarantine_reason varchar(500),
 received_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL, stored_at timestamptz,
 received_by_principal_id uuid NOT NULL, retention_until timestamptz, version_no bigint DEFAULT 1 NOT NULL,
 CONSTRAINT pk_ingestion_artifacts PRIMARY KEY(id),
 CONSTRAINT fk_ingestion_artifacts_tenant_id_tenants FOREIGN KEY(tenant_id) REFERENCES iam.tenants(id) ON DELETE RESTRICT,
 CONSTRAINT fk_ingestion_artifacts_tenant_source_instance FOREIGN KEY(tenant_id,source_instance_id) REFERENCES source.source_instances(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_ingestion_artifacts_received_by_principal_id_principals FOREIGN KEY(received_by_principal_id) REFERENCES iam.principals(id) ON DELETE RESTRICT,
 CONSTRAINT uq_ingestion_artifacts_tenant_id_id UNIQUE(tenant_id,id),
 CONSTRAINT uq_ingestion_artifacts_tenant_id_source_instance UNIQUE(tenant_id,id,source_instance_id),
 CONSTRAINT ck_ingestion_artifacts_original_filename CHECK(char_length(original_filename) BETWEEN 1 AND 255),
 CONSTRAINT ck_ingestion_artifacts_byte_size_nonnegative CHECK(byte_size>=0),
 CONSTRAINT ck_ingestion_artifacts_sha256 CHECK(octet_length(sha256)=32),
 CONSTRAINT ck_ingestion_artifacts_storage_provider CHECK(char_length(storage_provider) BETWEEN 1 AND 64),
 CONSTRAINT ck_ingestion_artifacts_storage_reference CHECK(char_length(storage_reference) BETWEEN 1 AND 512),
 CONSTRAINT ck_ingestion_artifacts_status CHECK(status IN ('RECEIVED','STORED','QUARANTINED')),
 CONSTRAINT ck_ingestion_artifacts_quarantine_reason CHECK((status='QUARANTINED')=(quarantine_reason IS NOT NULL)),
 CONSTRAINT ck_ingestion_artifacts_quarantine_reason_length CHECK(quarantine_reason IS NULL OR char_length(btrim(quarantine_reason)) BETWEEN 1 AND 500),
 CONSTRAINT ck_ingestion_artifacts_stored_not_before_received CHECK(stored_at IS NULL OR stored_at>=received_at),
 CONSTRAINT ck_ingestion_artifacts_retention_not_before_received CHECK(retention_until IS NULL OR retention_until>=received_at),
 CONSTRAINT ck_ingestion_artifacts_version_no_gte_1 CHECK(version_no>=1));
CREATE INDEX ix_ingestion_artifacts_tenant_status_received ON ingestion.ingestion_artifacts(tenant_id,status,received_at DESC,id);
CREATE INDEX ix_ingestion_artifacts_tenant_sha256 ON ingestion.ingestion_artifacts(tenant_id,sha256);

CREATE TABLE ingestion.import_batches (
 id uuid DEFAULT uuidv7() NOT NULL, tenant_id uuid NOT NULL, artifact_id uuid NOT NULL,
 source_instance_id uuid NOT NULL, source_contract_id uuid NOT NULL, processing_generation integer NOT NULL,
 state varchar(40) DEFAULT 'RECEIVED' NOT NULL, requested_by_principal_id uuid NOT NULL,
 created_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL, updated_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 parsed_at timestamptz, validated_at timestamptz, publication_started_at timestamptz, completed_at timestamptz,
 total_records integer DEFAULT 0 NOT NULL, parsed_records integer DEFAULT 0 NOT NULL,
 valid_records integer DEFAULT 0 NOT NULL, invalid_records integer DEFAULT 0 NOT NULL,
 unresolved_records integer DEFAULT 0 NOT NULL, ambiguous_records integer DEFAULT 0 NOT NULL,
 conflict_records integer DEFAULT 0 NOT NULL, quarantined_records integer DEFAULT 0 NOT NULL,
 ready_records integer DEFAULT 0 NOT NULL, published_records integer DEFAULT 0 NOT NULL,
 cancelled_records integer DEFAULT 0 NOT NULL, last_error_code varchar(100), version_no bigint DEFAULT 1 NOT NULL,
 CONSTRAINT pk_import_batches PRIMARY KEY(id),
 CONSTRAINT fk_import_batches_tenant_id_tenants FOREIGN KEY(tenant_id) REFERENCES iam.tenants(id) ON DELETE RESTRICT,
 CONSTRAINT fk_import_batches_tenant_artifact_source_instance FOREIGN KEY(tenant_id,artifact_id,source_instance_id) REFERENCES ingestion.ingestion_artifacts(tenant_id,id,source_instance_id) ON DELETE RESTRICT,
 CONSTRAINT fk_import_batches_tenant_source_instance_contract FOREIGN KEY(tenant_id,source_instance_id,source_contract_id) REFERENCES source.source_instances(tenant_id,id,source_contract_id) ON DELETE RESTRICT,
 CONSTRAINT fk_import_batches_requested_by_principal_id_principals FOREIGN KEY(requested_by_principal_id) REFERENCES iam.principals(id) ON DELETE RESTRICT,
 CONSTRAINT uq_import_batches_tenant_id_id UNIQUE(tenant_id,id),
 CONSTRAINT uq_import_batches_execution_identity UNIQUE(tenant_id,artifact_id,source_contract_id,processing_generation),
 CONSTRAINT ck_import_batches_processing_generation_gte_1 CHECK(processing_generation>=1),
 CONSTRAINT ck_import_batches_state CHECK(state IN ('RECEIVED','STORED','PARSING','PARSED','VALIDATING','VALIDATED','READY_TO_PUBLISH','PUBLISHING','COMPLETED','COMPLETED_WITH_QUARANTINE','PUBLICATION_INTERRUPTED','FAILED_BEFORE_PUBLISH','CANCELLED_BEFORE_PUBLISH')),
 CONSTRAINT ck_import_batches_counters_nonnegative CHECK(total_records>=0 AND parsed_records>=0 AND valid_records>=0 AND invalid_records>=0 AND unresolved_records>=0 AND ambiguous_records>=0 AND conflict_records>=0 AND quarantined_records>=0 AND ready_records>=0 AND published_records>=0 AND cancelled_records>=0),
 CONSTRAINT ck_import_batches_counters_not_above_total CHECK(parsed_records<=total_records AND valid_records<=total_records AND invalid_records<=total_records AND unresolved_records<=total_records AND ambiguous_records<=total_records AND conflict_records<=total_records AND quarantined_records<=total_records AND ready_records<=total_records AND published_records<=total_records AND cancelled_records<=total_records),
 CONSTRAINT ck_import_batches_terminal_dispositions_complete CHECK(state NOT IN ('COMPLETED','COMPLETED_WITH_QUARANTINE','FAILED_BEFORE_PUBLISH','CANCELLED_BEFORE_PUBLISH') OR total_records=invalid_records+unresolved_records+ambiguous_records+conflict_records+quarantined_records+published_records+cancelled_records),
 CONSTRAINT ck_import_batches_completed_all_published CHECK(state<>'COMPLETED' OR (published_records=total_records AND total_records>0)),
 CONSTRAINT ck_import_batches_updated_not_before_created CHECK(updated_at>=created_at),
 CONSTRAINT ck_import_batches_completed_not_before_created CHECK(completed_at IS NULL OR completed_at>=created_at),
 CONSTRAINT ck_import_batches_version_no_gte_1 CHECK(version_no>=1));
CREATE INDEX ix_import_batches_tenant_state_created ON ingestion.import_batches(tenant_id,state,created_at DESC,id);
CREATE INDEX ix_import_batches_tenant_artifact ON ingestion.import_batches(tenant_id,artifact_id,id);

CREATE TABLE ingestion.staging_records (
 id uuid DEFAULT uuidv7() NOT NULL, tenant_id uuid NOT NULL, batch_id uuid NOT NULL, record_sequence integer NOT NULL,
 raw_locator jsonb NOT NULL, raw_record_sha256 bytea NOT NULL, source_record_id varchar(500), source_occurrence_id varchar(500),
 source_record_fingerprint bytea, normalized_contract_version smallint NOT NULL, normalized_payload jsonb NOT NULL,
 validation_state varchar(16) DEFAULT 'PENDING' NOT NULL, resolution_state varchar(24) DEFAULT 'NOT_ATTEMPTED' NOT NULL,
 resolved_asset_id uuid, publication_state varchar(24) DEFAULT 'NOT_READY' NOT NULL, final_disposition varchar(32),
 validation_fingerprint bytea, resolution_fingerprint bytea, publication_fingerprint bytea,
 created_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL, updated_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 disposed_at timestamptz, version_no bigint DEFAULT 1 NOT NULL,
 CONSTRAINT pk_staging_records PRIMARY KEY(id),
 CONSTRAINT fk_staging_records_tenant_id_tenants FOREIGN KEY(tenant_id) REFERENCES iam.tenants(id) ON DELETE RESTRICT,
 CONSTRAINT fk_staging_records_tenant_batch FOREIGN KEY(tenant_id,batch_id) REFERENCES ingestion.import_batches(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_staging_records_tenant_resolved_asset FOREIGN KEY(tenant_id,resolved_asset_id) REFERENCES asset.assets(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT uq_staging_records_tenant_id_id UNIQUE(tenant_id,id),
 CONSTRAINT uq_staging_records_batch_sequence UNIQUE(tenant_id,batch_id,record_sequence),
 CONSTRAINT uq_staging_records_tenant_id_batch UNIQUE(tenant_id,id,batch_id),
 CONSTRAINT ck_staging_records_record_sequence_gte_1 CHECK(record_sequence>=1),
 CONSTRAINT ck_staging_records_raw_locator_object CHECK(jsonb_typeof(raw_locator)='object'),
 CONSTRAINT ck_staging_records_raw_record_sha256 CHECK(octet_length(raw_record_sha256)=32),
 CONSTRAINT ck_staging_records_source_record_fingerprint CHECK(source_record_fingerprint IS NULL OR octet_length(source_record_fingerprint)=32),
 CONSTRAINT ck_staging_records_normalized_contract_version_gte_1 CHECK(normalized_contract_version>=1),
 CONSTRAINT ck_staging_records_normalized_payload_object CHECK(jsonb_typeof(normalized_payload)='object'),
 CONSTRAINT ck_staging_records_validation_state CHECK(validation_state IN ('PENDING','VALID','INVALID')),
 CONSTRAINT ck_staging_records_resolution_state CHECK(resolution_state IN ('NOT_ATTEMPTED','MATCHED','UNRESOLVED','AMBIGUOUS','CONFLICT','QUARANTINED')),
 CONSTRAINT ck_staging_records_resolved_asset_matches_state CHECK((resolution_state='MATCHED')=(resolved_asset_id IS NOT NULL)),
 CONSTRAINT ck_staging_records_publication_state CHECK(publication_state IN ('NOT_READY','READY','PUBLISHING','PUBLISHED','NOT_PUBLISHABLE')),
 CONSTRAINT ck_staging_records_final_disposition CHECK(final_disposition IS NULL OR final_disposition IN ('PUBLISHED','REJECTED','UNRESOLVED_ASSET','AMBIGUOUS_ASSET','CONFLICT','QUARANTINED','CANCELLED')),
 CONSTRAINT ck_staging_records_disposition_timestamp_pair CHECK((final_disposition IS NULL)=(disposed_at IS NULL)),
 CONSTRAINT ck_staging_records_validation_fingerprint CHECK(validation_fingerprint IS NULL OR octet_length(validation_fingerprint)=32),
 CONSTRAINT ck_staging_records_resolution_fingerprint CHECK(resolution_fingerprint IS NULL OR octet_length(resolution_fingerprint)=32),
 CONSTRAINT ck_staging_records_publication_fingerprint CHECK(publication_fingerprint IS NULL OR octet_length(publication_fingerprint)=32),
 CONSTRAINT ck_staging_records_updated_not_before_created CHECK(updated_at>=created_at),
 CONSTRAINT ck_staging_records_version_no_gte_1 CHECK(version_no>=1));
CREATE INDEX ix_staging_records_tenant_batch_state ON ingestion.staging_records(tenant_id,batch_id,final_disposition,record_sequence);
CREATE INDEX ix_staging_records_tenant_source_record ON ingestion.staging_records(tenant_id,source_record_id);
CREATE INDEX ix_staging_records_tenant_resolved_asset ON ingestion.staging_records(tenant_id,resolved_asset_id);
""")

    op.execute("""
CREATE TABLE ingestion.staging_issues (
 id uuid DEFAULT uuidv7() NOT NULL, tenant_id uuid NOT NULL, batch_id uuid NOT NULL, staging_record_id uuid,
 phase varchar(24) NOT NULL, issue_code varchar(100) NOT NULL, severity varchar(16) NOT NULL,
 field_path varchar(500), safe_message varchar(1000) NOT NULL, disposition_effect varchar(32),
 details jsonb DEFAULT '{}'::jsonb NOT NULL, occurred_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 CONSTRAINT pk_staging_issues PRIMARY KEY(id),
 CONSTRAINT fk_staging_issues_tenant_id_tenants FOREIGN KEY(tenant_id) REFERENCES iam.tenants(id) ON DELETE RESTRICT,
 CONSTRAINT fk_staging_issues_tenant_batch FOREIGN KEY(tenant_id,batch_id) REFERENCES ingestion.import_batches(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_staging_issues_tenant_record_batch FOREIGN KEY(tenant_id,staging_record_id,batch_id) REFERENCES ingestion.staging_records(tenant_id,id,batch_id) ON DELETE RESTRICT,
 CONSTRAINT uq_staging_issues_tenant_id_id UNIQUE(tenant_id,id),
 CONSTRAINT ck_staging_issues_phase CHECK(phase IN ('STORE','PARSE','MAP','VALIDATE','RESOLVE_ASSET','CLASSIFY','PUBLISH','RECONCILE')),
 CONSTRAINT ck_staging_issues_severity CHECK(severity IN ('INFO','WARNING','ERROR')),
 CONSTRAINT ck_staging_issues_issue_code CHECK(char_length(issue_code) BETWEEN 1 AND 100),
 CONSTRAINT ck_staging_issues_safe_message CHECK(char_length(safe_message) BETWEEN 1 AND 1000),
 CONSTRAINT ck_staging_issues_details_object CHECK(jsonb_typeof(details)='object'));
CREATE INDEX ix_staging_issues_tenant_batch_record ON ingestion.staging_issues(tenant_id,batch_id,staging_record_id,occurred_at);

CREATE TABLE ingestion.command_receipts (
 tenant_id uuid NOT NULL, correlation_id uuid NOT NULL, command_type varchar(100) NOT NULL,
 request_fingerprint bytea NOT NULL, fingerprint_version smallint DEFAULT 1 NOT NULL,
 batch_id uuid, record_id uuid, result_type varchar(100) NOT NULL, result_status varchar(100) NOT NULL,
 result_id uuid NOT NULL, completed_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 CONSTRAINT pk_ingestion_command_receipts PRIMARY KEY(tenant_id,correlation_id),
 CONSTRAINT fk_ingestion_command_receipts_tenant_id_tenants FOREIGN KEY(tenant_id) REFERENCES iam.tenants(id) ON DELETE RESTRICT,
 CONSTRAINT fk_ingestion_command_receipts_tenant_batch FOREIGN KEY(tenant_id,batch_id) REFERENCES ingestion.import_batches(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_ingestion_command_receipts_tenant_record_batch FOREIGN KEY(tenant_id,record_id,batch_id) REFERENCES ingestion.staging_records(tenant_id,id,batch_id) ON DELETE RESTRICT,
 CONSTRAINT ck_ingestion_command_receipts_command_type CHECK(char_length(command_type) BETWEEN 1 AND 100),
 CONSTRAINT ck_ingestion_command_receipts_request_fingerprint CHECK(octet_length(request_fingerprint)=32),
 CONSTRAINT ck_ingestion_command_receipts_fingerprint_version_gte_1 CHECK(fingerprint_version>=1),
 CONSTRAINT ck_ingestion_command_receipts_result_type CHECK(char_length(result_type) BETWEEN 1 AND 100),
 CONSTRAINT ck_ingestion_command_receipts_result_status CHECK(char_length(result_status) BETWEEN 1 AND 100),
 CONSTRAINT ck_ingestion_command_receipts_record_requires_batch CHECK(NOT(record_id IS NOT NULL AND batch_id IS NULL)));
CREATE INDEX ix_ingestion_command_receipts_tenant_completed ON ingestion.command_receipts(tenant_id,completed_at DESC);

CREATE TABLE ingestion.events (
 event_id uuid DEFAULT uuidv7() NOT NULL, tenant_id uuid NOT NULL, batch_id uuid NOT NULL,
 staging_record_id uuid, correlation_id uuid NOT NULL, event_sequence integer NOT NULL,
 event_type varchar(100) NOT NULL, actor_kind varchar(16) NOT NULL, actor_principal_id uuid,
 previous_state varchar(100), new_state varchar(100), changes jsonb DEFAULT '{}'::jsonb NOT NULL,
 reason varchar(1000), occurred_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 CONSTRAINT pk_ingestion_events PRIMARY KEY(event_id),
 CONSTRAINT fk_ingestion_events_tenant_id_tenants FOREIGN KEY(tenant_id) REFERENCES iam.tenants(id) ON DELETE RESTRICT,
 CONSTRAINT fk_ingestion_events_tenant_batch FOREIGN KEY(tenant_id,batch_id) REFERENCES ingestion.import_batches(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_ingestion_events_tenant_record_batch FOREIGN KEY(tenant_id,staging_record_id,batch_id) REFERENCES ingestion.staging_records(tenant_id,id,batch_id) ON DELETE RESTRICT,
 CONSTRAINT fk_ingestion_events_actor_principal_id_principals FOREIGN KEY(actor_principal_id) REFERENCES iam.principals(id) ON DELETE RESTRICT,
 CONSTRAINT fk_ingestion_events_tenant_correlation_receipt FOREIGN KEY(tenant_id,correlation_id) REFERENCES ingestion.command_receipts(tenant_id,correlation_id) ON DELETE RESTRICT,
 CONSTRAINT uq_ingestion_events_correlation_sequence UNIQUE(tenant_id,correlation_id,event_sequence),
 CONSTRAINT ck_ingestion_events_event_sequence_gte_1 CHECK(event_sequence>=1),
 CONSTRAINT ck_ingestion_events_event_type CHECK(event_type IN ('BATCH_CREATED','BATCH_STATE_CHANGED','STAGING_RECORD_ADDED','STAGING_ISSUE_ADDED')),
 CONSTRAINT ck_ingestion_events_actor_kind CHECK(actor_kind IN ('HUMAN','SYSTEM')),
 CONSTRAINT ck_ingestion_events_actor_principal CHECK((actor_kind='HUMAN')=(actor_principal_id IS NOT NULL)),
 CONSTRAINT ck_ingestion_events_changes_object CHECK(jsonb_typeof(changes)='object'),
 CONSTRAINT ck_ingestion_events_state_transition_shape CHECK((event_type='BATCH_CREATED' AND previous_state IS NULL AND new_state='RECEIVED') OR (event_type='BATCH_STATE_CHANGED' AND previous_state IS NOT NULL AND new_state IS NOT NULL AND previous_state<>new_state) OR event_type IN ('STAGING_RECORD_ADDED','STAGING_ISSUE_ADDED')),
 CONSTRAINT ck_ingestion_events_reason_required CHECK(new_state NOT IN ('CANCELLED_BEFORE_PUBLISH','COMPLETED_WITH_QUARANTINE') OR (reason IS NOT NULL AND char_length(btrim(reason)) BETWEEN 1 AND 1000)));
CREATE INDEX ix_ingestion_events_tenant_batch_occurred ON ingestion.events(tenant_id,batch_id,occurred_at,event_id);
""")


def _security() -> None:
    op.execute("""
CREATE FUNCTION source.guard_source_catalog_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $f$ BEGIN IF NEW.id IS DISTINCT FROM OLD.id THEN RAISE EXCEPTION 'source catalog identity is immutable' USING ERRCODE='23000'; END IF; RETURN NEW; END $f$;
CREATE FUNCTION source.guard_source_instance_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $f$ BEGIN IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.source_system_id IS DISTINCT FROM OLD.source_system_id OR NEW.source_contract_id IS DISTINCT FROM OLD.source_contract_id OR NEW.namespace IS DISTINCT FROM OLD.namespace THEN RAISE EXCEPTION 'source instance identity is immutable' USING ERRCODE='23000'; END IF; RETURN NEW; END $f$;
CREATE FUNCTION ingestion.guard_artifact_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $f$ BEGIN IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.source_instance_id IS DISTINCT FROM OLD.source_instance_id OR NEW.sha256 IS DISTINCT FROM OLD.sha256 OR NEW.storage_reference IS DISTINCT FROM OLD.storage_reference THEN RAISE EXCEPTION 'ingestion artifact evidence identity is immutable' USING ERRCODE='23000'; END IF; RETURN NEW; END $f$;
CREATE FUNCTION ingestion.guard_batch_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $f$ BEGIN IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.artifact_id IS DISTINCT FROM OLD.artifact_id OR NEW.source_instance_id IS DISTINCT FROM OLD.source_instance_id OR NEW.source_contract_id IS DISTINCT FROM OLD.source_contract_id OR NEW.processing_generation IS DISTINCT FROM OLD.processing_generation THEN RAISE EXCEPTION 'import batch identity is immutable' USING ERRCODE='23000'; END IF; RETURN NEW; END $f$;
CREATE FUNCTION ingestion.guard_staging_record_evidence() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $f$ BEGIN IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.batch_id IS DISTINCT FROM OLD.batch_id OR NEW.record_sequence IS DISTINCT FROM OLD.record_sequence OR NEW.raw_locator IS DISTINCT FROM OLD.raw_locator OR NEW.raw_record_sha256 IS DISTINCT FROM OLD.raw_record_sha256 OR NEW.normalized_contract_version IS DISTINCT FROM OLD.normalized_contract_version OR NEW.normalized_payload IS DISTINCT FROM OLD.normalized_payload THEN RAISE EXCEPTION 'staging record source evidence is immutable' USING ERRCODE='23000'; END IF; RETURN NEW; END $f$;
CREATE FUNCTION ingestion.reject_append_only_mutation() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $f$ BEGIN RAISE EXCEPTION 'ingestion ledger is append-only' USING ERRCODE='23000'; END $f$;
CREATE TRIGGER trg_source_systems_immutable BEFORE UPDATE ON source.source_systems FOR EACH ROW EXECUTE FUNCTION source.guard_source_catalog_identity();
CREATE TRIGGER trg_source_contracts_immutable BEFORE UPDATE ON source.source_contracts FOR EACH ROW EXECUTE FUNCTION source.guard_source_catalog_identity();
CREATE TRIGGER trg_source_instances_immutable BEFORE UPDATE ON source.source_instances FOR EACH ROW EXECUTE FUNCTION source.guard_source_instance_identity();
CREATE TRIGGER trg_ingestion_artifacts_immutable BEFORE UPDATE ON ingestion.ingestion_artifacts FOR EACH ROW EXECUTE FUNCTION ingestion.guard_artifact_identity();
CREATE TRIGGER trg_import_batches_immutable BEFORE UPDATE ON ingestion.import_batches FOR EACH ROW EXECUTE FUNCTION ingestion.guard_batch_identity();
CREATE TRIGGER trg_staging_records_evidence_immutable BEFORE UPDATE ON ingestion.staging_records FOR EACH ROW EXECUTE FUNCTION ingestion.guard_staging_record_evidence();
CREATE TRIGGER trg_staging_issues_append_only BEFORE UPDATE OR DELETE ON ingestion.staging_issues FOR EACH ROW EXECUTE FUNCTION ingestion.reject_append_only_mutation();
CREATE TRIGGER trg_ingestion_command_receipts_append_only BEFORE UPDATE OR DELETE ON ingestion.command_receipts FOR EACH ROW EXECUTE FUNCTION ingestion.reject_append_only_mutation();
CREATE TRIGGER trg_ingestion_events_append_only BEFORE UPDATE OR DELETE ON ingestion.events FOR EACH ROW EXECUTE FUNCTION ingestion.reject_append_only_mutation();
""")
    for schema, table in TENANT_TABLES:
        op.execute(f"ALTER TABLE {schema}.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {schema}.{table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY {table}_tenant_isolation ON {schema}.{table} TO {APP_ROLE} USING (tenant_id=iam.current_tenant_id()) WITH CHECK (tenant_id=iam.current_tenant_id())"
        )
        op.execute(
            f"CREATE POLICY {table}_migrator_maintenance ON {schema}.{table} TO {MIGRATOR_ROLE} USING (true) WITH CHECK (true)"
        )
    for schema, table in ALL_TABLES:
        op.execute(f"ALTER TABLE {schema}.{table} OWNER TO {MIGRATOR_ROLE}")
        op.execute(f"REVOKE ALL ON TABLE {schema}.{table} FROM PUBLIC, {APP_ROLE}")
    op.execute(f"GRANT SELECT ON source.source_systems,source.source_contracts TO {APP_ROLE}")
    op.execute(
        f"GRANT SELECT,INSERT,UPDATE ON source.source_instances,ingestion.ingestion_artifacts,ingestion.import_batches,ingestion.staging_records TO {APP_ROLE}"
    )
    op.execute(
        f"GRANT SELECT,INSERT ON ingestion.staging_issues,ingestion.command_receipts,ingestion.events TO {APP_ROLE}"
    )
    op.execute(
        "REVOKE ALL ON FUNCTION source.guard_source_catalog_identity() FROM PUBLIC,tivm_core_app; REVOKE ALL ON FUNCTION source.guard_source_instance_identity() FROM PUBLIC,tivm_core_app; REVOKE ALL ON FUNCTION ingestion.guard_artifact_identity() FROM PUBLIC,tivm_core_app; REVOKE ALL ON FUNCTION ingestion.guard_batch_identity() FROM PUBLIC,tivm_core_app; REVOKE ALL ON FUNCTION ingestion.guard_staging_record_evidence() FROM PUBLIC,tivm_core_app; REVOKE ALL ON FUNCTION ingestion.reject_append_only_mutation() FROM PUBLIC,tivm_core_app"
    )


def _capabilities() -> None:
    vulnerability = _vulnerability_revision()
    asset = vulnerability._asset_revision()
    base = asset._previous_roles_revision()
    all_codes = (
        tuple(base.CAPABILITY_CODES)
        + tuple(item[1] for item in asset.NEW_CAPABILITIES)
        + tuple(item[1] for item in vulnerability.NEW_CAPABILITIES)
        + tuple(item[1] for item in NEW_CAPABILITIES)
    )
    op.drop_constraint(
        op.f("ck_capabilities_code_catalog"), "capabilities", schema="iam", type_="check"
    )
    op.create_check_constraint(
        "code_catalog",
        "capabilities",
        f"code IN ({','.join(repr(c) for c in all_codes)})",
        schema="iam",
    )
    for identifier, code, description in NEW_CAPABILITIES:
        op.execute(
            sa.text(
                "INSERT INTO iam.capabilities(id,code,description,scope,is_system,status,version_no) VALUES(CAST(:id AS uuid),:code,:description,'TENANT',true,'ACTIVE',1)"
            ).bindparams(id=identifier, code=code, description=description)
        )
    op.execute("""INSERT INTO iam.tenant_role_capabilities(tenant_id,role_id,capability_id,created_at,created_by_principal_id)
SELECT r.tenant_id,r.id,c.id,CURRENT_TIMESTAMP,NULL::uuid FROM iam.tenant_roles r JOIN iam.capabilities c ON c.code IN ('imports.read','imports.upload','imports.publish','imports.reconcile') WHERE r.status='ACTIVE' AND r.code IN ('OWNER','TENANT_ADMIN')
UNION ALL
SELECT r.tenant_id,r.id,c.id,CURRENT_TIMESTAMP,NULL::uuid FROM iam.tenant_roles r JOIN iam.capabilities c ON c.code='imports.read' WHERE r.status='ACTIVE' AND r.code='AUDITOR'""")
    op.execute(
        """UPDATE iam.memberships m SET authorization_version=m.authorization_version+1,updated_at=CURRENT_TIMESTAMP WHERE m.status='ACTIVE' AND EXISTS(SELECT 1 FROM iam.membership_roles a JOIN iam.tenant_roles r ON r.id=a.role_id AND r.tenant_id=a.tenant_id WHERE a.membership_id=m.id AND a.tenant_id=m.tenant_id AND a.status='ACTIVE' AND r.code IN ('OWNER','TENANT_ADMIN','AUDITOR'))"""
    )
    for signature, definition in _affected_functions(upgraded=True):
        op.execute(definition)
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC,{APP_ROLE}")


def upgrade() -> None:
    _require(str(down_revision), "upgrade")
    _create_source_tables()
    _create_ingestion_tables()
    _security()
    _capabilities()


def downgrade() -> None:
    _require(revision, "downgrade")
    lock_tables = ",".join(f"{schema}.{table}" for schema, table in reversed(ALL_TABLES))
    op.execute(
        f"LOCK TABLE {lock_tables},iam.capabilities,iam.tenant_role_capabilities,iam.memberships IN ACCESS EXCLUSIVE MODE"
    )
    conditions = " OR ".join(
        f"EXISTS(SELECT 1 FROM {schema}.{table})" for schema, table in ALL_TABLES
    )
    op.execute(
        f"DO $g$ BEGIN IF {conditions} THEN RAISE EXCEPTION 'I0 ingestion downgrade refused: ingestion tables contain data'; END IF; IF (SELECT count(*) FROM iam.capabilities WHERE code IN ('imports.read','imports.upload','imports.publish','imports.reconcile'))<>4 THEN RAISE EXCEPTION 'I0 ingestion downgrade refused: capability drift'; END IF; END $g$"
    )
    for schema, table in reversed(ALL_TABLES):
        op.drop_table(table, schema=schema)
    op.execute(
        "DROP FUNCTION ingestion.reject_append_only_mutation() RESTRICT; DROP FUNCTION ingestion.guard_staging_record_evidence() RESTRICT; DROP FUNCTION ingestion.guard_batch_identity() RESTRICT; DROP FUNCTION ingestion.guard_artifact_identity() RESTRICT; DROP FUNCTION source.guard_source_instance_identity() RESTRICT; DROP FUNCTION source.guard_source_catalog_identity() RESTRICT"
    )
    op.execute(
        """UPDATE iam.memberships m SET authorization_version=m.authorization_version+1,updated_at=CURRENT_TIMESTAMP WHERE m.status='ACTIVE' AND EXISTS(SELECT 1 FROM iam.membership_roles a JOIN iam.tenant_roles r ON r.id=a.role_id AND r.tenant_id=a.tenant_id WHERE a.membership_id=m.id AND a.tenant_id=m.tenant_id AND a.status='ACTIVE' AND r.code IN ('OWNER','TENANT_ADMIN','AUDITOR'))"""
    )
    op.execute(
        "DELETE FROM iam.tenant_role_capabilities WHERE capability_id IN (SELECT id FROM iam.capabilities WHERE code IN ('imports.read','imports.upload','imports.publish','imports.reconcile'))"
    )
    op.execute(
        "DELETE FROM iam.capabilities WHERE code IN ('imports.read','imports.upload','imports.publish','imports.reconcile')"
    )
    vulnerability = _vulnerability_revision()
    asset = vulnerability._asset_revision()
    base = asset._previous_roles_revision()
    old_codes = (
        tuple(base.CAPABILITY_CODES)
        + tuple(item[1] for item in asset.NEW_CAPABILITIES)
        + tuple(item[1] for item in vulnerability.NEW_CAPABILITIES)
    )
    op.drop_constraint(
        op.f("ck_capabilities_code_catalog"), "capabilities", schema="iam", type_="check"
    )
    op.create_check_constraint(
        "code_catalog",
        "capabilities",
        f"code IN ({','.join(repr(c) for c in old_codes)})",
        schema="iam",
    )
    for signature, definition in _affected_functions(upgraded=False):
        op.execute(definition)
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC,{APP_ROLE}")
