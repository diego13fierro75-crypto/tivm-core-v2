# ruff: noqa: E501
"""Materializa el fundamento universal de ingesta y Snapshot V2.

Revision ID: 20260829_0032
Revises: 20260828_0031
Create Date: 2026-08-30 00:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import context, op

revision: str = "20260829_0032"
down_revision: str | Sequence[str] | None = "20260828_0031"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "tivm_core_app"
MIGRATOR_ROLE = "tivm_core_migrator"
AUTHORITY_HASH = "0fe92041fb88882d5ae705bac1acada838ddbaf70faae8b27d250a92afbd3548"

TENANT_TABLES = (
    "import_batch_universal_contracts",
    "staging_canonical_observations",
    "canonical_observation_asset_identifiers",
    "canonical_observation_source_timestamps",
    "staging_classification_materializations",
    "staging_universal_resolutions",
    "technical_snapshots_v2",
    "technical_snapshot_v2_record_members",
    "technical_snapshot_v2_issue_members",
)


def _require(expected: str, operation: str) -> None:
    if context.is_offline_mode():
        return
    bind = op.get_bind()
    bind.execute(
        sa.text("SELECT pg_advisory_xact_lock(hashtextextended('TIVM/ALEMBIC/20260829_0032',0))")
    )
    user, current, has_uuidv7, has_sha256 = bind.execute(
        sa.text(
            "SELECT current_user,(SELECT version_num FROM alembic_version),"
            "to_regprocedure('uuidv7()') IS NOT NULL,"
            "to_regprocedure('pg_catalog.sha256(bytea)') IS NOT NULL"
        )
    ).one()
    schemas = set(
        bind.execute(
            sa.text(
                "SELECT nspname FROM pg_namespace WHERE nspname IN ('iam','source','ingestion','asset','knowledge','detection','finding')"
            )
        ).scalars()
    )
    roles = set(
        bind.execute(
            sa.text(
                "SELECT rolname FROM pg_roles WHERE rolname IN ('tivm_core_app','tivm_core_migrator')"
            )
        ).scalars()
    )
    if user != MIGRATOR_ROLE or current != expected or not has_uuidv7 or not has_sha256:
        raise RuntimeError(f"0032 {operation} preflight failed")
    if schemas != {"iam", "source", "ingestion", "asset", "knowledge", "detection", "finding"}:
        raise RuntimeError("0032 canonical schemas are incomplete")
    if roles != {APP_ROLE, MIGRATOR_ROLE}:
        raise RuntimeError("0032 dedicated roles are incomplete")


def _global_tables() -> None:
    op.execute(r"""
CREATE TABLE ingestion.definition_authority_registry(
 authority_key varchar(64) NOT NULL, registry_version smallint NOT NULL,
 definition_kind varchar(64) NOT NULL, id_normalizer_key varchar(128) NOT NULL,
 id_normalizer_version smallint NOT NULL, uniqueness_guarantee varchar(64) NOT NULL,
 compatibility_key varchar(128) NOT NULL, descriptor_sha256 bytea NOT NULL,
 status varchar(16) DEFAULT 'ACTIVE' NOT NULL, version_no bigint DEFAULT 1 NOT NULL,
 created_at timestamptz DEFAULT pg_catalog.clock_timestamp() NOT NULL,
 created_by_revision varchar(32) NOT NULL, retired_at timestamptz, retire_reason varchar(1000),
 retire_correlation_id uuid,
 CONSTRAINT pk_def_authority_registry PRIMARY KEY(authority_key,registry_version),
 CONSTRAINT ck_def_authority_key CHECK(authority_key ~ '^[A-Z][A-Z0-9_]{0,63}$'),
 CONSTRAINT ck_def_authority_version CHECK(registry_version>=1 AND version_no>=1),
 CONSTRAINT ck_def_authority_kind CHECK(definition_kind=upper(definition_kind) AND char_length(definition_kind) BETWEEN 1 AND 64),
 CONSTRAINT ck_def_authority_normalizer CHECK(char_length(id_normalizer_key) BETWEEN 1 AND 128 AND id_normalizer_version>=1),
 CONSTRAINT ck_def_authority_descriptor CHECK(octet_length(descriptor_sha256)=32 AND uniqueness_guarantee='GLOBAL_STABLE_CATALOG'),
 CONSTRAINT ck_def_authority_status CHECK(status IN ('ACTIVE','RETIRED')),
 CONSTRAINT ck_def_authority_retire_shape CHECK((status='ACTIVE' AND retired_at IS NULL AND retire_reason IS NULL AND retire_correlation_id IS NULL) OR (status='RETIRED' AND retired_at IS NOT NULL AND char_length(btrim(retire_reason)) BETWEEN 1 AND 1000 AND retire_correlation_id IS NOT NULL)));

CREATE TABLE ingestion.universal_source_manifests(
 manifest_key varchar(128) NOT NULL, manifest_version smallint NOT NULL,
 source_tool_key varchar(64) NOT NULL, source_contract_family varchar(128) NOT NULL,
 source_contract_version integer NOT NULL, authority_key varchar(64) NOT NULL,
 authority_registry_version smallint NOT NULL, definition_kind varchar(64) NOT NULL,
 parser_key varchar(128) NOT NULL, parser_version varchar(64) NOT NULL,
 mapping_key varchar(128) NOT NULL, mapping_version integer NOT NULL,
 mapping_descriptor_sha256 bytea NOT NULL, canonical_schema_version smallint NOT NULL,
 raw_record_hash_version smallint NOT NULL, validation_fingerprint_version smallint NOT NULL,
 source_record_fingerprint_version smallint, source_asset_identity_version smallint NOT NULL,
 source_asset_selector_sha256 bytea NOT NULL, occurrence_strategy varchar(24) NOT NULL,
 occurrence_identity_version smallint, occurrence_fingerprint_version smallint,
 definition_identity_version smallint NOT NULL, exposure_identity_version smallint NOT NULL,
 finding_identity_version smallint NOT NULL, descriptor_sha256 bytea NOT NULL,
 compatibility_sha256 bytea NOT NULL, status varchar(16) DEFAULT 'APPROVED' NOT NULL,
 version_no bigint DEFAULT 1 NOT NULL, created_at timestamptz DEFAULT pg_catalog.clock_timestamp() NOT NULL,
 created_by_revision varchar(32) NOT NULL, retired_at timestamptz, retire_reason varchar(1000),
 retire_correlation_id uuid,
 CONSTRAINT pk_universal_source_manifests PRIMARY KEY(manifest_key,manifest_version),
 CONSTRAINT fk_univ_manifest_authority FOREIGN KEY(authority_key,authority_registry_version) REFERENCES ingestion.definition_authority_registry(authority_key,registry_version) ON DELETE RESTRICT,
 CONSTRAINT uq_univ_manifest_source_contract UNIQUE(source_tool_key,source_contract_family,source_contract_version,manifest_version),
 CONSTRAINT ck_univ_manifest_keys CHECK(manifest_key=upper(manifest_key) AND char_length(manifest_key) BETWEEN 1 AND 128),
 CONSTRAINT ck_univ_manifest_versions CHECK(manifest_version>=1 AND authority_registry_version>=1 AND source_contract_version>=1 AND mapping_version>=1 AND canonical_schema_version=1 AND raw_record_hash_version=1 AND validation_fingerprint_version>=1 AND source_record_fingerprint_version IS NULL AND source_asset_identity_version=1 AND definition_identity_version=1 AND exposure_identity_version=1 AND finding_identity_version=2 AND version_no>=1),
 CONSTRAINT ck_univ_manifest_hashes CHECK(octet_length(mapping_descriptor_sha256)=32 AND octet_length(source_asset_selector_sha256)=32 AND octet_length(descriptor_sha256)=32 AND octet_length(compatibility_sha256)=32),
 CONSTRAINT ck_univ_manifest_status CHECK(status IN ('APPROVED','RETIRED')),
 CONSTRAINT ck_univ_manifest_retire_shape CHECK((status='APPROVED' AND retired_at IS NULL AND retire_reason IS NULL AND retire_correlation_id IS NULL) OR (status='RETIRED' AND retired_at IS NOT NULL AND char_length(btrim(retire_reason)) BETWEEN 1 AND 1000 AND retire_correlation_id IS NOT NULL)),
 CONSTRAINT ck_univ_manifest_occurrence_strategy CHECK((occurrence_strategy='STRONG_ID' AND occurrence_identity_version>=1 AND occurrence_fingerprint_version IS NULL) OR (occurrence_strategy='FINGERPRINT' AND occurrence_identity_version IS NULL AND occurrence_fingerprint_version>=1)));

CREATE TABLE source.source_contract_universal_bindings(
 id uuid DEFAULT uuidv7() NOT NULL, source_contract_id uuid NOT NULL,
 binding_version smallint NOT NULL, manifest_key varchar(128) NOT NULL,
 manifest_version smallint NOT NULL, source_contract_family varchar(128) NOT NULL,
 source_contract_version integer NOT NULL, source_contract_descriptor_sha256 bytea NOT NULL,
 binding_descriptor_sha256 bytea NOT NULL, status varchar(16) DEFAULT 'ENABLED' NOT NULL,
 version_no bigint DEFAULT 1 NOT NULL, created_at timestamptz DEFAULT pg_catalog.clock_timestamp() NOT NULL,
 created_by_revision varchar(32) NOT NULL, disabled_at timestamptz, disable_reason varchar(1000),
 disable_correlation_id uuid,
 CONSTRAINT pk_source_contract_univ_bindings PRIMARY KEY(id),
 CONSTRAINT fk_source_contract_univ_contract FOREIGN KEY(source_contract_id) REFERENCES source.source_contracts(id) ON DELETE RESTRICT,
 CONSTRAINT fk_source_contract_univ_manifest FOREIGN KEY(manifest_key,manifest_version) REFERENCES ingestion.universal_source_manifests(manifest_key,manifest_version) ON DELETE RESTRICT,
 CONSTRAINT uq_source_contract_univ_binding UNIQUE(source_contract_id,binding_version),
 CONSTRAINT uq_source_contract_univ_binding_shape UNIQUE(id,source_contract_id,manifest_key,manifest_version,binding_descriptor_sha256),
 CONSTRAINT ck_source_contract_univ_hashes CHECK(octet_length(source_contract_descriptor_sha256)=32 AND octet_length(binding_descriptor_sha256)=32),
 CONSTRAINT ck_source_contract_univ_state CHECK(binding_version>=1 AND source_contract_version>=1 AND version_no>=1 AND status IN ('ENABLED','DISABLED') AND ((status='ENABLED' AND disabled_at IS NULL AND disable_reason IS NULL AND disable_correlation_id IS NULL) OR (status='DISABLED' AND disabled_at IS NOT NULL AND char_length(btrim(disable_reason)) BETWEEN 1 AND 1000 AND disable_correlation_id IS NOT NULL))));
CREATE UNIQUE INDEX uq_source_contract_univ_enabled ON source.source_contract_universal_bindings(source_contract_id) WHERE status='ENABLED';

CREATE TABLE ingestion.universal_catalog_command_receipts(
 correlation_id uuid NOT NULL, command_type varchar(32) NOT NULL,
 request_fingerprint bytea NOT NULL, fingerprint_version smallint DEFAULT 1 NOT NULL,
 object_kind varchar(32) NOT NULL, object_key varchar(128) NOT NULL,
 object_version smallint NOT NULL, actor_kind varchar(16) NOT NULL,
 system_authority varchar(32) NOT NULL, result varchar(16) NOT NULL,
 completed_at timestamptz DEFAULT pg_catalog.clock_timestamp() NOT NULL,
 CONSTRAINT pk_universal_catalog_receipts PRIMARY KEY(correlation_id),
 CONSTRAINT ck_univ_catalog_receipt_shape CHECK(command_type IN ('RETIRE_AUTHORITY','RETIRE_MANIFEST','DISABLE_BINDING') AND object_kind IN ('AUTHORITY','MANIFEST','BINDING') AND object_version>=1 AND actor_kind='SYSTEM' AND system_authority='DEPLOYMENT_MIGRATOR' AND result IN ('APPLIED','NO_CHANGE')),
 CONSTRAINT ck_univ_catalog_receipt_fingerprint CHECK(fingerprint_version=1 AND octet_length(request_fingerprint)=32));

CREATE TABLE ingestion.universal_catalog_events(
 event_id uuid DEFAULT uuidv7() NOT NULL, correlation_id uuid NOT NULL,
 event_sequence integer NOT NULL, object_kind varchar(32) NOT NULL,
 object_key varchar(128) NOT NULL, object_version smallint NOT NULL,
 previous_state varchar(16) NOT NULL, new_state varchar(16) NOT NULL,
 actor_kind varchar(16) NOT NULL, system_authority varchar(32) NOT NULL,
 reason varchar(1000) NOT NULL, occurred_at timestamptz DEFAULT pg_catalog.clock_timestamp() NOT NULL,
 CONSTRAINT pk_universal_catalog_events PRIMARY KEY(event_id),
 CONSTRAINT fk_univ_catalog_event_receipt FOREIGN KEY(correlation_id) REFERENCES ingestion.universal_catalog_command_receipts(correlation_id) ON DELETE RESTRICT,
 CONSTRAINT uq_univ_catalog_event_sequence UNIQUE(correlation_id,event_sequence),
 CONSTRAINT ck_univ_catalog_event_shape CHECK(event_sequence>=1 AND object_version>=1 AND actor_kind='SYSTEM' AND system_authority='DEPLOYMENT_MIGRATOR' AND char_length(btrim(reason)) BETWEEN 1 AND 1000));
""")

    op.execute(f"""
INSERT INTO ingestion.definition_authority_registry(authority_key,registry_version,definition_kind,id_normalizer_key,id_normalizer_version,uniqueness_guarantee,compatibility_key,descriptor_sha256,status,version_no,created_by_revision)
VALUES('QUALYS_QID_CATALOG',1,'SCANNER_VULNERABILITY_DEFINITION','QUALYS_QID_V1',1,'GLOBAL_STABLE_CATALOG','QUALYS_QID_CATALOG_V1',decode('{AUTHORITY_HASH}','hex'),'ACTIVE',1,'20260829_0032');
""")


def _tenant_tables() -> None:
    op.execute(r"""
CREATE TABLE ingestion.import_batch_universal_contracts(
 tenant_id uuid NOT NULL,batch_id uuid NOT NULL,binding_id uuid NOT NULL,source_contract_id uuid NOT NULL,
 manifest_key varchar(128) NOT NULL,manifest_version smallint NOT NULL,binding_descriptor_sha256 bytea NOT NULL,
 expected_record_count integer NOT NULL,canonical_set_state varchar(16) DEFAULT 'OPEN' NOT NULL,
 version_no bigint DEFAULT 1 NOT NULL,created_at timestamptz DEFAULT pg_catalog.clock_timestamp() NOT NULL,sealed_at timestamptz,
 CONSTRAINT pk_import_batch_univ_contracts PRIMARY KEY(tenant_id,batch_id),
 CONSTRAINT fk_import_batch_univ_batch FOREIGN KEY(tenant_id,batch_id) REFERENCES ingestion.import_batches(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_import_batch_univ_binding FOREIGN KEY(binding_id,source_contract_id,manifest_key,manifest_version,binding_descriptor_sha256) REFERENCES source.source_contract_universal_bindings(id,source_contract_id,manifest_key,manifest_version,binding_descriptor_sha256) ON DELETE RESTRICT,
 CONSTRAINT ck_import_batch_univ_count CHECK(expected_record_count BETWEEN 1 AND 10000000),
 CONSTRAINT ck_import_batch_univ_state CHECK(version_no>=1 AND ((canonical_set_state='OPEN' AND sealed_at IS NULL) OR (canonical_set_state='SEALED' AND sealed_at IS NOT NULL))));

CREATE TABLE ingestion.staging_canonical_observations(
 tenant_id uuid NOT NULL,staging_record_id uuid NOT NULL,batch_id uuid NOT NULL,schema_version smallint NOT NULL,
 manifest_key varchar(128) NOT NULL,manifest_version smallint NOT NULL,canonicalization_key varchar(128) NOT NULL,
 canonicalization_version smallint NOT NULL,canonical_envelope_bytes bytea NOT NULL,
 canonical_envelope_sha256 bytea GENERATED ALWAYS AS (pg_catalog.sha256(canonical_envelope_bytes)) STORED NOT NULL,
 assessment_type varchar(32) NOT NULL,source_instance_id uuid NOT NULL,source_namespace varchar(128) NOT NULL,
 definition_authority_key varchar(64) NOT NULL,authority_registry_version smallint NOT NULL,definition_kind varchar(64) NOT NULL,
 normalized_source_definition_id varchar(512),definition_identity_basis varchar(16) NOT NULL,definition_identity_version smallint,definition_identity_sha256 bytea,
 exposure_identity_version smallint,exposure_identity_sha256 bytea,source_asset_identity_version smallint,source_asset_identity_sha256 bytea,
 occurrence_strategy varchar(24) NOT NULL,source_occurrence_identity_version smallint,source_occurrence_identity_sha256 bytea,
 source_occurrence_fingerprint_version smallint,source_occurrence_fingerprint_sha256 bytea,source_record_fingerprint_version smallint,source_record_fingerprint_sha256 bytea,
 validation_fingerprint_version smallint NOT NULL,validation_fingerprint_sha256 bytea NOT NULL,semantic_fingerprint_version smallint,semantic_fingerprint_sha256 bytea,
 processability_state varchar(24) NOT NULL,classification_projection_state varchar(24) NOT NULL,
 port_state varchar(16) NOT NULL,port_value integer,transport_protocol_state varchar(16) NOT NULL,transport_protocol_value varchar(32),
 application_service_state varchar(16) NOT NULL,application_service_value varchar(128),url_state varchar(16) NOT NULL,url_value varchar(4096),
 transport_security_state varchar(16) NOT NULL,transport_indicator_state varchar(16) NOT NULL,transport_indicator_value varchar(128),
 tls_enabled_state varchar(16) NOT NULL,tls_enabled_value boolean,tls_protocol_state varchar(16) NOT NULL,tls_protocol_value varchar(32),tls_version_state varchar(16) NOT NULL,tls_version_value varchar(32),
 created_at timestamptz DEFAULT pg_catalog.clock_timestamp() NOT NULL,
 CONSTRAINT pk_stg_canonical_observations PRIMARY KEY(tenant_id,staging_record_id),
 CONSTRAINT fk_stg_canon_record_batch FOREIGN KEY(tenant_id,staging_record_id,batch_id) REFERENCES ingestion.staging_records(tenant_id,id,batch_id) ON DELETE RESTRICT,
 CONSTRAINT fk_stg_canon_source_instance FOREIGN KEY(tenant_id,source_instance_id) REFERENCES source.source_instances(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_stg_canon_manifest FOREIGN KEY(manifest_key,manifest_version) REFERENCES ingestion.universal_source_manifests(manifest_key,manifest_version) ON DELETE RESTRICT,
 CONSTRAINT fk_stg_canon_authority FOREIGN KEY(definition_authority_key,authority_registry_version) REFERENCES ingestion.definition_authority_registry(authority_key,registry_version) ON DELETE RESTRICT,
 CONSTRAINT ck_stg_canon_schema CHECK(schema_version=1 AND canonicalization_key='CANONICAL_SECURITY_OBSERVATION' AND canonicalization_version=1 AND assessment_type IN ('VULNERABILITY_SCAN','WEB_APPLICATION_SCAN','PENETRATION_TEST','CONFIGURATION_ASSESSMENT')),
 CONSTRAINT ck_stg_canon_envelope_size CHECK(octet_length(canonical_envelope_bytes) BETWEEN 1 AND 1048576),
 CONSTRAINT ck_stg_canon_identity_pairs CHECK(octet_length(canonical_envelope_sha256)=32 AND ((processability_state='PROCESSABLE' AND exposure_identity_version=1 AND octet_length(exposure_identity_sha256)=32) OR (processability_state='NOT_PROCESSABLE' AND (exposure_identity_version IS NULL OR exposure_identity_version=1) AND (exposure_identity_sha256 IS NULL OR octet_length(exposure_identity_sha256)=32))) AND validation_fingerprint_version>=1 AND octet_length(validation_fingerprint_sha256)=32 AND source_record_fingerprint_version IS NULL AND source_record_fingerprint_sha256 IS NULL),
 CONSTRAINT ck_stg_canon_definition_shape CHECK((definition_identity_basis='STABLE_ID' AND normalized_source_definition_id IS NOT NULL AND definition_identity_version=1 AND octet_length(definition_identity_sha256)=32) OR (definition_identity_basis='UNAVAILABLE' AND normalized_source_definition_id IS NULL AND definition_identity_version IS NULL AND definition_identity_sha256 IS NULL AND processability_state='NOT_PROCESSABLE')),
 CONSTRAINT ck_stg_canon_source_asset_identity CHECK((processability_state='PROCESSABLE' AND source_asset_identity_version=1 AND octet_length(source_asset_identity_sha256)=32) OR (processability_state='NOT_PROCESSABLE' AND (source_asset_identity_version IS NULL OR source_asset_identity_version=1) AND (source_asset_identity_sha256 IS NULL OR octet_length(source_asset_identity_sha256)=32))),
 CONSTRAINT ck_stg_canon_occurrence_strategy CHECK(occurrence_strategy IN ('STRONG_ID','FINGERPRINT') AND ((occurrence_strategy='STRONG_ID' AND source_occurrence_identity_version>=1 AND octet_length(source_occurrence_identity_sha256)=32 AND source_occurrence_fingerprint_version IS NULL AND source_occurrence_fingerprint_sha256 IS NULL) OR (occurrence_strategy='FINGERPRINT' AND source_occurrence_identity_version IS NULL AND source_occurrence_identity_sha256 IS NULL AND source_occurrence_fingerprint_version>=1 AND octet_length(source_occurrence_fingerprint_sha256)=32) OR processability_state='NOT_PROCESSABLE')),
 CONSTRAINT ck_stg_canon_semantic_reserved CHECK(semantic_fingerprint_version IS NULL AND semantic_fingerprint_sha256 IS NULL),
 CONSTRAINT ck_stg_canon_processability CHECK(processability_state IN ('PROCESSABLE','NOT_PROCESSABLE') AND classification_projection_state IN ('EVALUABLE','NOT_EVALUABLE')),
 CONSTRAINT ck_stg_canon_exposure_states CHECK((port_state='PRESENT')=(port_value IS NOT NULL) AND (port_value IS NULL OR port_value BETWEEN 0 AND 65535) AND (transport_protocol_state='PRESENT')=(transport_protocol_value IS NOT NULL) AND (application_service_state='PRESENT')=(application_service_value IS NOT NULL) AND (url_state='PRESENT')=(url_value IS NOT NULL) AND (transport_indicator_state='PRESENT')=(transport_indicator_value IS NOT NULL) AND (tls_enabled_state='PRESENT')=(tls_enabled_value IS NOT NULL) AND (tls_protocol_state='PRESENT')=(tls_protocol_value IS NOT NULL) AND (tls_version_state='PRESENT')=(tls_version_value IS NOT NULL) AND port_state IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE') AND transport_protocol_state IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE') AND application_service_state IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE') AND url_state IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE') AND transport_security_state IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE') AND transport_indicator_state IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE') AND tls_enabled_state IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE') AND tls_protocol_state IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE') AND tls_version_state IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE')));
CREATE INDEX ix_stg_canon_batch_sequence ON ingestion.staging_canonical_observations(tenant_id,batch_id,staging_record_id);
CREATE INDEX ix_stg_canon_definition_identity ON ingestion.staging_canonical_observations(tenant_id,definition_identity_version,definition_identity_sha256) WHERE definition_identity_sha256 IS NOT NULL;
CREATE INDEX ix_stg_canon_occurrence_identity ON ingestion.staging_canonical_observations(tenant_id,source_occurrence_identity_version,source_occurrence_identity_sha256) WHERE source_occurrence_identity_sha256 IS NOT NULL;
CREATE INDEX ix_stg_canon_occurrence_fingerprint ON ingestion.staging_canonical_observations(tenant_id,source_occurrence_fingerprint_version,source_occurrence_fingerprint_sha256) WHERE source_occurrence_fingerprint_sha256 IS NOT NULL;
CREATE INDEX ix_stg_canon_processability ON ingestion.staging_canonical_observations(tenant_id,batch_id,processability_state);

CREATE TABLE ingestion.canonical_observation_asset_identifiers(
 tenant_id uuid NOT NULL,staging_record_id uuid NOT NULL,identifier_sequence smallint NOT NULL,identifier_type varchar(32) NOT NULL,
 identifier_namespace varchar(128),presence_state varchar(16) NOT NULL,raw_value varchar(2048),normalized_value varchar(2048),normalizer_key varchar(128),normalizer_version smallint,identity_strength varchar(16) NOT NULL,
 CONSTRAINT pk_canonical_asset_identifiers PRIMARY KEY(tenant_id,staging_record_id,identifier_sequence),
 CONSTRAINT fk_canonical_asset_ids_observation FOREIGN KEY(tenant_id,staging_record_id) REFERENCES ingestion.staging_canonical_observations(tenant_id,staging_record_id) ON DELETE RESTRICT,
 CONSTRAINT ck_canonical_asset_ids_sequence CHECK(identifier_sequence BETWEEN 1 AND 64),
 CONSTRAINT ck_canonical_asset_ids_type CHECK(identifier_type IN ('IP_ADDRESS','FQDN','DNS_NAME','HOSTNAME','NETBIOS','SOURCE_ASSET_ID','OTHER')),
 CONSTRAINT ck_canonical_asset_ids_presence CHECK(presence_state IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE')),
 CONSTRAINT ck_canonical_asset_ids_value_shape CHECK((presence_state='PRESENT' AND normalized_value IS NOT NULL AND normalizer_key IS NOT NULL AND normalizer_version>=1) OR (presence_state<>'PRESENT' AND normalized_value IS NULL AND normalizer_key IS NULL AND normalizer_version IS NULL)),
 CONSTRAINT ck_canonical_asset_ids_strength CHECK(identity_strength IN ('STRONG','CONTEXTUAL','WEAK') AND (identifier_type<>'IP_ADDRESS' OR identity_strength='CONTEXTUAL')));
CREATE UNIQUE INDEX uq_canonical_asset_ids_exact ON ingestion.canonical_observation_asset_identifiers(tenant_id,staging_record_id,identifier_type,identifier_namespace,normalized_value) NULLS NOT DISTINCT WHERE presence_state='PRESENT';

CREATE TABLE ingestion.canonical_observation_source_timestamps(
 tenant_id uuid NOT NULL,staging_record_id uuid NOT NULL,timestamp_kind varchar(24) NOT NULL,presence_state varchar(16) NOT NULL,
 raw_value varchar(256),local_datetime timestamp(6) without time zone,zone_basis varchar(24),zone_name varchar(64),utc_offset_seconds integer,instant_utc timestamptz(6),precision varchar(16),parser_key varchar(128),parser_version varchar(64),
 CONSTRAINT pk_canonical_source_timestamps PRIMARY KEY(tenant_id,staging_record_id,timestamp_kind),
 CONSTRAINT fk_canonical_timestamps_observation FOREIGN KEY(tenant_id,staging_record_id) REFERENCES ingestion.staging_canonical_observations(tenant_id,staging_record_id) ON DELETE RESTRICT,
 CONSTRAINT ck_canonical_timestamp_kind CHECK(timestamp_kind IN ('OBSERVED_AT','FIRST_SEEN_AT','LAST_SEEN_AT','LAST_FIXED_AT')),
 CONSTRAINT ck_canonical_timestamp_presence CHECK(presence_state IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE')),
 CONSTRAINT ck_canonical_timestamp_offset CHECK(utc_offset_seconds IS NULL OR utc_offset_seconds BETWEEN -64800 AND 64800),
 CONSTRAINT ck_canonical_timestamp_zone CHECK(zone_basis IS NULL OR zone_basis IN ('UNSPECIFIED','EXPLICIT_ZONE','EXPLICIT_OFFSET','CONTRACT_DECLARED')),
 CONSTRAINT ck_canonical_timestamp_shape CHECK(((presence_state='PRESENT' AND raw_value IS NOT NULL AND local_datetime IS NOT NULL AND zone_basis IS NOT NULL AND precision IN ('DATE','MINUTE','SECOND','MICROSECOND') AND parser_key IS NOT NULL AND parser_version IS NOT NULL) OR (presence_state<>'PRESENT' AND local_datetime IS NULL AND instant_utc IS NULL)) AND (zone_basis IS DISTINCT FROM 'UNSPECIFIED' OR (zone_name IS NULL AND utc_offset_seconds IS NULL AND instant_utc IS NULL))));

CREATE TABLE ingestion.staging_classification_materializations(
 tenant_id uuid NOT NULL,staging_record_id uuid NOT NULL,batch_id uuid NOT NULL,projection_state varchar(24) NOT NULL,evaluation_result varchar(24) NOT NULL,result_contract_version smallint NOT NULL,result_manifest_bytes bytea NOT NULL,result_manifest_sha256 bytea GENERATED ALWAYS AS (pg_catalog.sha256(result_manifest_bytes)) STORED NOT NULL,materialization_fingerprint_version smallint NOT NULL,materialization_fingerprint_sha256 bytea NOT NULL,created_at timestamptz DEFAULT pg_catalog.clock_timestamp() NOT NULL,
 CONSTRAINT pk_stg_class_materializations PRIMARY KEY(tenant_id,staging_record_id),
 CONSTRAINT fk_stg_class_materialization_record FOREIGN KEY(tenant_id,staging_record_id) REFERENCES ingestion.staging_canonical_observations(tenant_id,staging_record_id) ON DELETE RESTRICT,
 CONSTRAINT ck_stg_class_projection CHECK(projection_state IN ('EVALUABLE','NOT_EVALUABLE')),
 CONSTRAINT ck_stg_class_result_0032 CHECK(evaluation_result='NOT_EVALUATED' AND result_contract_version=1),
 CONSTRAINT ck_stg_class_manifest_size CHECK(octet_length(result_manifest_bytes) BETWEEN 1 AND 65536),
 CONSTRAINT ck_stg_class_materialization_fingerprint CHECK(materialization_fingerprint_version=1 AND octet_length(materialization_fingerprint_sha256)=32));

CREATE TABLE ingestion.staging_universal_resolutions(
 tenant_id uuid NOT NULL,staging_record_id uuid NOT NULL,batch_id uuid NOT NULL,technical_snapshot_v2_id uuid NOT NULL,
 resolved_asset_id uuid,resolution_state varchar(24) DEFAULT 'PENDING' NOT NULL,finding_identity_scheme varchar(32),finding_identity_version smallint,finding_identity_sha256 bytea,
 materialization_fingerprint_version smallint,materialization_fingerprint_sha256 bytea,state varchar(16) DEFAULT 'PENDING' NOT NULL,version_no bigint DEFAULT 1 NOT NULL,
 created_at timestamptz DEFAULT pg_catalog.clock_timestamp() NOT NULL,materialized_at timestamptz,
 CONSTRAINT pk_stg_universal_resolutions PRIMARY KEY(tenant_id,staging_record_id),
 CONSTRAINT fk_stg_univ_resolution_record FOREIGN KEY(tenant_id,staging_record_id,batch_id) REFERENCES ingestion.staging_records(tenant_id,id,batch_id) ON DELETE RESTRICT,
 CONSTRAINT fk_stg_univ_resolution_asset FOREIGN KEY(tenant_id,resolved_asset_id) REFERENCES asset.assets(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT ck_stg_univ_resolution_state CHECK(resolution_state IN ('PENDING','MATCHED','NOT_PROCESSABLE')),
 CONSTRAINT ck_stg_univ_resolution_identity CHECK((resolution_state='MATCHED' AND resolved_asset_id IS NOT NULL AND finding_identity_scheme='UNIVERSAL_FINDING' AND finding_identity_version=2 AND octet_length(finding_identity_sha256)=32) OR (resolution_state<>'MATCHED' AND resolved_asset_id IS NULL AND finding_identity_scheme IS NULL AND finding_identity_version IS NULL AND finding_identity_sha256 IS NULL)),
 CONSTRAINT ck_stg_univ_resolution_lifecycle CHECK(version_no IN (1,2) AND ((state='PENDING' AND version_no=1 AND materialized_at IS NULL AND materialization_fingerprint_version IS NULL AND materialization_fingerprint_sha256 IS NULL) OR (state='MATERIALIZED' AND version_no=2 AND materialized_at IS NOT NULL AND ((resolution_state='MATCHED' AND materialization_fingerprint_version=1 AND octet_length(materialization_fingerprint_sha256)=32) OR (resolution_state='NOT_PROCESSABLE' AND materialization_fingerprint_version IS NULL AND materialization_fingerprint_sha256 IS NULL)))))
);

CREATE TABLE ingestion.technical_snapshots_v2(
 id uuid DEFAULT pg_catalog.uuidv7() NOT NULL,tenant_id uuid NOT NULL,batch_id uuid NOT NULL,profile_run_id uuid NOT NULL,parser_run_id uuid NOT NULL,
 manifest_key varchar(128) NOT NULL,manifest_version smallint NOT NULL,artifact_sha256 bytea NOT NULL,source_contract_descriptor_sha256 bytea NOT NULL,authority_registry_version smallint NOT NULL,
 canonical_schema_version smallint NOT NULL,canonicalization_version smallint NOT NULL,parser_descriptor_sha256 bytea NOT NULL,mapping_descriptor_sha256 bytea NOT NULL,normalizer_manifest_sha256 bytea NOT NULL,
 snapshot_schema_version smallint NOT NULL,membership_chain_version smallint NOT NULL,
 canonical_manifest_version smallint NOT NULL,canonical_manifest_bytes bytea NOT NULL,canonical_manifest_sha256 bytea GENERATED ALWAYS AS (pg_catalog.sha256(canonical_manifest_bytes)) STORED NOT NULL,canonical_membership_root_sha256 bytea NOT NULL,
 classification_manifest_version smallint NOT NULL,classification_manifest_bytes bytea NOT NULL,classification_manifest_sha256 bytea GENERATED ALWAYS AS (pg_catalog.sha256(classification_manifest_bytes)) STORED NOT NULL,classification_membership_root_sha256 bytea NOT NULL,
 issue_manifest_version smallint NOT NULL,issue_manifest_bytes bytea NOT NULL,issue_manifest_sha256 bytea GENERATED ALWAYS AS (pg_catalog.sha256(issue_manifest_bytes)) STORED NOT NULL,issue_membership_root_sha256 bytea NOT NULL,
 snapshot_manifest_version smallint NOT NULL,snapshot_manifest_bytes bytea NOT NULL,snapshot_sha256 bytea GENERATED ALWAYS AS (pg_catalog.sha256(snapshot_manifest_bytes)) STORED NOT NULL,
 total_records integer NOT NULL,canonical_records integer NOT NULL,processable_records integer NOT NULL,not_processable_records integer NOT NULL,not_evaluable_records integer NOT NULL,classification_not_evaluated_records integer NOT NULL,warning_count integer NOT NULL,error_count integer NOT NULL,
 state varchar(16) DEFAULT 'BUILDING' NOT NULL,created_by_principal_id uuid NOT NULL,created_at timestamptz DEFAULT pg_catalog.clock_timestamp() NOT NULL,finalized_at timestamptz,version_no bigint DEFAULT 1 NOT NULL,
 CONSTRAINT pk_technical_snapshots_v2 PRIMARY KEY(id),CONSTRAINT uq_technical_snapshots_v2_tenant_id UNIQUE(tenant_id,id),CONSTRAINT uq_technical_snapshots_v2_batch UNIQUE(tenant_id,batch_id),
 CONSTRAINT fk_tech_snapshot_v2_batch FOREIGN KEY(tenant_id,batch_id) REFERENCES ingestion.import_batches(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_tech_snapshot_v2_profile FOREIGN KEY(tenant_id,profile_run_id,batch_id) REFERENCES ingestion.profile_runs(tenant_id,id,batch_id) ON DELETE RESTRICT,
 CONSTRAINT fk_tech_snapshot_v2_parser FOREIGN KEY(tenant_id,parser_run_id,batch_id) REFERENCES ingestion.parser_runs(tenant_id,id,batch_id) ON DELETE RESTRICT,
 CONSTRAINT fk_tech_snapshot_v2_manifest FOREIGN KEY(manifest_key,manifest_version) REFERENCES ingestion.universal_source_manifests(manifest_key,manifest_version) ON DELETE RESTRICT,
 CONSTRAINT fk_tech_snapshot_v2_actor FOREIGN KEY(created_by_principal_id) REFERENCES iam.principals(id) ON DELETE RESTRICT,
 CONSTRAINT ck_tech_snapshot_v2_versions CHECK(snapshot_schema_version=2 AND membership_chain_version=1 AND canonical_schema_version=1 AND canonicalization_version=1 AND canonical_manifest_version=1 AND classification_manifest_version=1 AND issue_manifest_version=1 AND snapshot_manifest_version=1),
 CONSTRAINT ck_tech_snapshot_v2_manifest_sizes CHECK(octet_length(canonical_manifest_bytes) BETWEEN 1 AND 65536 AND octet_length(classification_manifest_bytes) BETWEEN 1 AND 65536 AND octet_length(issue_manifest_bytes) BETWEEN 1 AND 65536 AND octet_length(snapshot_manifest_bytes) BETWEEN 1 AND 65536),
 CONSTRAINT ck_tech_snapshot_v2_roots CHECK(octet_length(artifact_sha256)=32 AND octet_length(source_contract_descriptor_sha256)=32 AND octet_length(parser_descriptor_sha256)=32 AND octet_length(mapping_descriptor_sha256)=32 AND octet_length(normalizer_manifest_sha256)=32 AND octet_length(canonical_membership_root_sha256)=32 AND octet_length(classification_membership_root_sha256)=32 AND octet_length(issue_membership_root_sha256)=32 AND octet_length(snapshot_sha256)=32),
 CONSTRAINT ck_tech_snapshot_v2_counters CHECK(total_records BETWEEN 1 AND 10000000 AND canonical_records=total_records AND processable_records>=0 AND not_processable_records>=0 AND processable_records+not_processable_records=canonical_records AND not_evaluable_records BETWEEN 0 AND canonical_records AND classification_not_evaluated_records=canonical_records AND warning_count>=0 AND error_count>=0),
 CONSTRAINT ck_tech_snapshot_v2_state CHECK((state='BUILDING' AND version_no=1 AND finalized_at IS NULL) OR (state='FINALIZED' AND version_no=2 AND finalized_at IS NOT NULL)));
ALTER TABLE ingestion.staging_universal_resolutions ADD CONSTRAINT fk_stg_univ_resolution_snapshot FOREIGN KEY(tenant_id,technical_snapshot_v2_id) REFERENCES ingestion.technical_snapshots_v2(tenant_id,id) ON DELETE RESTRICT;
CREATE INDEX ix_tech_snapshot_v2_parser ON ingestion.technical_snapshots_v2(tenant_id,parser_run_id);
CREATE INDEX ix_tech_snapshot_v2_state ON ingestion.technical_snapshots_v2(tenant_id,state,id);

CREATE TABLE ingestion.technical_snapshot_v2_record_members(
 tenant_id uuid NOT NULL,snapshot_id uuid NOT NULL,member_sequence integer NOT NULL,staging_record_id uuid NOT NULL,
 canonical_member_bytes bytea NOT NULL,canonical_member_sha256 bytea GENERATED ALWAYS AS (pg_catalog.sha256(canonical_member_bytes)) STORED NOT NULL,
 classification_member_bytes bytea NOT NULL,classification_member_sha256 bytea GENERATED ALWAYS AS (pg_catalog.sha256(classification_member_bytes)) STORED NOT NULL,
 CONSTRAINT pk_tech_snapshot_v2_record_members PRIMARY KEY(tenant_id,snapshot_id,member_sequence),CONSTRAINT uq_tech_snapshot_v2_record_staging UNIQUE(tenant_id,snapshot_id,staging_record_id),
 CONSTRAINT fk_tech_snapshot_v2_record_snapshot FOREIGN KEY(tenant_id,snapshot_id) REFERENCES ingestion.technical_snapshots_v2(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_tech_snapshot_v2_record_canonical FOREIGN KEY(tenant_id,staging_record_id) REFERENCES ingestion.staging_canonical_observations(tenant_id,staging_record_id) ON DELETE RESTRICT,
 CONSTRAINT ck_tech_snapshot_v2_record_sequence CHECK(member_sequence BETWEEN 1 AND 10000000),CONSTRAINT ck_tech_snapshot_v2_record_sizes CHECK(octet_length(canonical_member_bytes) BETWEEN 1 AND 2048 AND octet_length(classification_member_bytes) BETWEEN 1 AND 2048));

CREATE TABLE ingestion.technical_snapshot_v2_issue_members(
 tenant_id uuid NOT NULL,snapshot_id uuid NOT NULL,issue_sequence bigint NOT NULL,staging_issue_id uuid NOT NULL,issue_member_bytes bytea NOT NULL,issue_member_sha256 bytea GENERATED ALWAYS AS (pg_catalog.sha256(issue_member_bytes)) STORED NOT NULL,
 CONSTRAINT pk_tech_snapshot_v2_issue_members PRIMARY KEY(tenant_id,snapshot_id,issue_sequence),CONSTRAINT uq_tech_snapshot_v2_issue_id UNIQUE(tenant_id,snapshot_id,staging_issue_id),
 CONSTRAINT fk_tech_snapshot_v2_issue_snapshot FOREIGN KEY(tenant_id,snapshot_id) REFERENCES ingestion.technical_snapshots_v2(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_tech_snapshot_v2_issue_source FOREIGN KEY(tenant_id,staging_issue_id) REFERENCES ingestion.staging_issues(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT ck_tech_snapshot_v2_issue_sequence CHECK(issue_sequence BETWEEN 1 AND 50000000),CONSTRAINT ck_tech_snapshot_v2_issue_size CHECK(octet_length(issue_member_bytes) BETWEEN 1 AND 4096));

CREATE TABLE detection.observation_references(
 id uuid DEFAULT pg_catalog.uuidv7() NOT NULL,tenant_id uuid NOT NULL,observation_id uuid NOT NULL,reference_sequence smallint NOT NULL,reference_type varchar(16) NOT NULL,reference_authority varchar(64) NOT NULL,namespace varchar(128) NOT NULL,raw_value varchar(512) NOT NULL,normalized_value varchar(512) NOT NULL,normalizer_version smallint NOT NULL,match_status varchar(16) NOT NULL,vulnerability_id uuid,manifest_key varchar(128) NOT NULL,manifest_version smallint NOT NULL,created_at timestamptz DEFAULT pg_catalog.clock_timestamp() NOT NULL,
 CONSTRAINT pk_observation_references PRIMARY KEY(id),CONSTRAINT uq_observation_references_tenant_id UNIQUE(tenant_id,id),CONSTRAINT uq_observation_references_sequence UNIQUE(tenant_id,observation_id,reference_sequence),CONSTRAINT uq_observation_references_exact UNIQUE(tenant_id,observation_id,reference_type,reference_authority,namespace,normalized_value),
 CONSTRAINT fk_observation_refs_observation FOREIGN KEY(tenant_id,observation_id) REFERENCES detection.observations(tenant_id,id) ON DELETE RESTRICT,
 CONSTRAINT fk_observation_refs_vulnerability FOREIGN KEY(vulnerability_id) REFERENCES knowledge.vulnerabilities(id) ON DELETE RESTRICT,
 CONSTRAINT fk_observation_refs_manifest FOREIGN KEY(manifest_key,manifest_version) REFERENCES ingestion.universal_source_manifests(manifest_key,manifest_version) ON DELETE RESTRICT,
 CONSTRAINT ck_observation_refs_sequence CHECK(reference_sequence BETWEEN 1 AND 64),CONSTRAINT ck_observation_refs_cve CHECK(reference_type='CVE' AND reference_authority='CVE' AND namespace='CVE' AND normalized_value ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),CONSTRAINT ck_observation_refs_match CHECK((match_status='MATCHED' AND vulnerability_id IS NOT NULL) OR (match_status IN ('UNMATCHED','AMBIGUOUS') AND vulnerability_id IS NULL)));
CREATE INDEX ix_observation_refs_observation ON detection.observation_references(tenant_id,observation_id);
CREATE INDEX ix_observation_refs_identifier ON detection.observation_references(tenant_id,normalized_value);
CREATE INDEX ix_observation_refs_vulnerability ON detection.observation_references(tenant_id,vulnerability_id) WHERE vulnerability_id IS NOT NULL;
""")


def _extend_legacy() -> None:
    op.execute(r"""
LOCK TABLE asset.asset_identifiers,finding.findings,detection.observations,ingestion.historical_comparisons,ingestion.historical_comparison_records,ingestion.import_approvals,ingestion.import_reconciliations,ingestion.staging_issues IN SHARE ROW EXCLUSIVE MODE;
ALTER TABLE asset.asset_identifiers ADD COLUMN source_instance_id uuid,ADD COLUMN identifier_namespace varchar(128),ADD COLUMN normalizer_key varchar(128),ADD COLUMN normalizer_version smallint,ADD COLUMN identity_strength varchar(16);
ALTER TABLE asset.asset_identifiers DROP CONSTRAINT ck_asset_identifiers_identifier_type;
ALTER TABLE asset.asset_identifiers ADD CONSTRAINT ck_asset_identifiers_type CHECK(identifier_type IN ('IP_ADDRESS','FQDN','DNS_NAME','HOSTNAME','NETBIOS','SOURCE_ASSET_ID','OTHER'));
ALTER TABLE asset.asset_identifiers ADD CONSTRAINT fk_asset_ids_source_instance FOREIGN KEY(tenant_id,source_instance_id) REFERENCES source.source_instances(tenant_id,id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE asset.asset_identifiers ADD CONSTRAINT ck_asset_identifiers_v2_shape CHECK((source_instance_id IS NULL AND identifier_namespace IS NULL AND normalizer_key IS NULL AND normalizer_version IS NULL AND identity_strength IS NULL) OR (source_instance_id IS NOT NULL AND normalizer_key IS NOT NULL AND normalizer_version>=1 AND identity_strength IN ('STRONG','CONTEXTUAL','WEAK') AND ((identifier_type IN ('IP_ADDRESS','FQDN','DNS_NAME','HOSTNAME','NETBIOS') AND identifier_namespace IS NULL) OR (identifier_type IN ('SOURCE_ASSET_ID','OTHER') AND char_length(btrim(identifier_namespace)) BETWEEN 1 AND 128)) AND (identifier_type<>'IP_ADDRESS' OR identity_strength='CONTEXTUAL'))) NOT VALID;
ALTER TABLE asset.asset_identifiers DROP CONSTRAINT uq_asset_identifiers_exact_per_asset;
DROP INDEX asset.uq_asset_identifiers_strong_source;
CREATE UNIQUE INDEX uq_asset_ids_exact_legacy ON asset.asset_identifiers(tenant_id,asset_id,source_system,identifier_type,normalized_value) WHERE normalizer_version IS NULL;
CREATE UNIQUE INDEX uq_asset_ids_exact_v2 ON asset.asset_identifiers(tenant_id,asset_id,source_instance_id,identifier_type,identifier_namespace,normalizer_version,normalized_value) NULLS NOT DISTINCT WHERE normalizer_version IS NOT NULL;
CREATE UNIQUE INDEX uq_asset_ids_strong_legacy ON asset.asset_identifiers(tenant_id,source_system,identifier_type,normalized_value) WHERE identifier_type='SOURCE_ASSET_ID' AND normalizer_version IS NULL;
CREATE UNIQUE INDEX uq_asset_ids_strong_v2 ON asset.asset_identifiers(tenant_id,source_instance_id,identifier_namespace,identifier_type,normalizer_version,normalized_value) NULLS NOT DISTINCT WHERE normalizer_version IS NOT NULL AND identity_strength='STRONG' AND identifier_type IN ('SOURCE_ASSET_ID','OTHER');

ALTER TABLE finding.findings ADD COLUMN definition_identity_version smallint,ADD COLUMN definition_identity_sha256 bytea,ADD COLUMN exposure_identity_version smallint,ADD COLUMN exposure_identity_sha256 bytea,ADD COLUMN finding_identity_scheme varchar(32),ADD COLUMN finding_identity_version smallint,ADD COLUMN finding_identity_sha256 bytea;
ALTER TABLE finding.findings DROP CONSTRAINT ck_findings_identity; ALTER TABLE finding.findings DROP CONSTRAINT ck_findings_dedup_version; ALTER TABLE finding.findings ALTER COLUMN deduplication_version DROP DEFAULT; ALTER TABLE finding.findings ALTER COLUMN deduplication_version DROP NOT NULL;
ALTER TABLE finding.findings ADD CONSTRAINT ck_findings_identity_shape CHECK(((finding_identity_scheme IS NULL AND identity_status='CONFIRMED' AND deduplication_key IS NOT NULL AND octet_length(deduplication_key)=32 AND deduplication_version>=1 AND identity_basis<>'PROVISIONAL') OR (finding_identity_scheme IS NULL AND identity_status='PROVISIONAL' AND deduplication_key IS NULL AND deduplication_version>=1 AND identity_basis='PROVISIONAL') OR (finding_identity_scheme='UNIVERSAL_FINDING' AND identity_status='CONFIRMED' AND identity_basis<>'PROVISIONAL' AND deduplication_key IS NULL AND deduplication_version IS NULL))) NOT VALID;
ALTER TABLE finding.findings ADD CONSTRAINT ck_findings_universal_identity CHECK((finding_identity_scheme IS NULL AND finding_identity_version IS NULL AND finding_identity_sha256 IS NULL AND definition_identity_version IS NULL AND definition_identity_sha256 IS NULL AND exposure_identity_version IS NULL AND exposure_identity_sha256 IS NULL) OR (finding_identity_scheme='UNIVERSAL_FINDING' AND finding_identity_version=2 AND octet_length(finding_identity_sha256)=32 AND definition_identity_version=1 AND octet_length(definition_identity_sha256)=32 AND exposure_identity_version=1 AND octet_length(exposure_identity_sha256)=32)) NOT VALID;
CREATE OR REPLACE FUNCTION finding.guard_finding_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$ BEGIN IF ROW(NEW.id,NEW.tenant_id,NEW.asset_id,NEW.finding_type,NEW.identity_status,NEW.identity_basis,NEW.deduplication_key,NEW.deduplication_version,NEW.definition_identity_version,NEW.definition_identity_sha256,NEW.exposure_identity_version,NEW.exposure_identity_sha256,NEW.finding_identity_scheme,NEW.finding_identity_version,NEW.finding_identity_sha256) IS DISTINCT FROM ROW(OLD.id,OLD.tenant_id,OLD.asset_id,OLD.finding_type,OLD.identity_status,OLD.identity_basis,OLD.deduplication_key,OLD.deduplication_version,OLD.definition_identity_version,OLD.definition_identity_sha256,OLD.exposure_identity_version,OLD.exposure_identity_sha256,OLD.finding_identity_scheme,OLD.finding_identity_version,OLD.finding_identity_sha256) THEN RAISE EXCEPTION 'finding identity is immutable' USING ERRCODE='23000'; END IF; RETURN NEW; END $$;
CREATE UNIQUE INDEX uq_findings_identity_v2 ON finding.findings(tenant_id,asset_id,finding_identity_scheme,finding_identity_version,finding_identity_sha256) WHERE finding_identity_scheme='UNIVERSAL_FINDING';

ALTER TABLE detection.observations ADD COLUMN provenance_v2_snapshot_id uuid,ADD COLUMN canonical_staging_record_id uuid,ADD COLUMN definition_identity_version smallint,ADD COLUMN definition_identity_sha256 bytea,ADD COLUMN exposure_identity_version smallint,ADD COLUMN exposure_identity_sha256 bytea,ADD COLUMN occurrence_strategy varchar(24),ADD COLUMN source_occurrence_identity_version smallint,ADD COLUMN source_occurrence_identity_sha256 bytea,ADD COLUMN source_occurrence_fingerprint_version smallint,ADD COLUMN source_occurrence_fingerprint_sha256 bytea,ADD COLUMN source_asset_identity_version smallint,ADD COLUMN source_asset_identity_sha256 bytea,ADD COLUMN finding_identity_scheme varchar(32),ADD COLUMN finding_identity_version smallint,ADD COLUMN finding_identity_sha256 bytea,ADD COLUMN source_timestamp_manifest_sha256 bytea;
ALTER TABLE detection.observations DROP CONSTRAINT ck_observations_provenance;
ALTER TABLE detection.observations ADD CONSTRAINT ck_observations_provenance CHECK((provenance_version IS NULL AND import_batch_id IS NULL AND artifact_id IS NULL AND source_instance_id IS NULL AND technical_snapshot_id IS NULL AND provenance_v2_snapshot_id IS NULL AND staging_record_id IS NULL) OR (provenance_version=1 AND import_batch_id IS NOT NULL AND artifact_id IS NOT NULL AND source_instance_id IS NOT NULL AND technical_snapshot_id IS NOT NULL AND provenance_v2_snapshot_id IS NULL AND staging_record_id IS NOT NULL) OR (provenance_version=2 AND import_batch_id IS NOT NULL AND artifact_id IS NOT NULL AND source_instance_id IS NOT NULL AND technical_snapshot_id IS NULL AND provenance_v2_snapshot_id IS NOT NULL AND staging_record_id IS NOT NULL));
ALTER TABLE detection.observations ADD CONSTRAINT fk_observations_snapshot_v2 FOREIGN KEY(tenant_id,provenance_v2_snapshot_id) REFERENCES ingestion.technical_snapshots_v2(tenant_id,id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE detection.observations ADD CONSTRAINT fk_observations_canonical_v2 FOREIGN KEY(tenant_id,canonical_staging_record_id) REFERENCES ingestion.staging_canonical_observations(tenant_id,staging_record_id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE detection.observations ADD CONSTRAINT ck_observations_canonical_lineage_v2 CHECK((provenance_version=2 AND canonical_staging_record_id=staging_record_id) OR (provenance_version IS DISTINCT FROM 2 AND canonical_staging_record_id IS NULL)) NOT VALID;
ALTER TABLE detection.observations ADD CONSTRAINT ck_observations_provenance_shape_v2 CHECK((provenance_version IS DISTINCT FROM 2 AND definition_identity_version IS NULL AND definition_identity_sha256 IS NULL AND exposure_identity_version IS NULL AND exposure_identity_sha256 IS NULL AND source_asset_identity_version IS NULL AND source_asset_identity_sha256 IS NULL AND finding_identity_scheme IS NULL AND finding_identity_version IS NULL AND finding_identity_sha256 IS NULL AND occurrence_strategy IS NULL AND source_occurrence_identity_version IS NULL AND source_occurrence_identity_sha256 IS NULL AND source_occurrence_fingerprint_version IS NULL AND source_occurrence_fingerprint_sha256 IS NULL AND source_timestamp_manifest_sha256 IS NULL) OR (provenance_version=2 AND definition_identity_version=1 AND octet_length(definition_identity_sha256)=32 AND exposure_identity_version=1 AND octet_length(exposure_identity_sha256)=32 AND source_asset_identity_version=1 AND octet_length(source_asset_identity_sha256)=32 AND finding_identity_scheme='UNIVERSAL_FINDING' AND finding_identity_version=2 AND octet_length(finding_identity_sha256)=32 AND octet_length(source_timestamp_manifest_sha256)=32 AND ((occurrence_strategy='STRONG_ID' AND source_occurrence_identity_version IS NOT NULL AND octet_length(source_occurrence_identity_sha256)=32 AND source_occurrence_fingerprint_version IS NULL AND source_occurrence_fingerprint_sha256 IS NULL) OR (occurrence_strategy='FINGERPRINT' AND source_occurrence_identity_version IS NULL AND source_occurrence_identity_sha256 IS NULL AND source_occurrence_fingerprint_version IS NOT NULL AND octet_length(source_occurrence_fingerprint_sha256)=32)))) NOT VALID;
CREATE UNIQUE INDEX uq_obs_occ_identity_v2 ON detection.observations(tenant_id,source_instance_id,source_namespace,source_occurrence_identity_version,source_occurrence_identity_sha256) WHERE provenance_version=2 AND occurrence_strategy='STRONG_ID';
CREATE UNIQUE INDEX uq_obs_occ_fingerprint_v2 ON detection.observations(tenant_id,source_instance_id,source_namespace,source_occurrence_fingerprint_version,source_occurrence_fingerprint_sha256) WHERE provenance_version=2 AND occurrence_strategy='FINGERPRINT';

ALTER TABLE ingestion.historical_comparisons ADD COLUMN comparison_contract_version smallint,ADD COLUMN technical_snapshot_v2_id uuid;
ALTER TABLE ingestion.historical_comparisons ALTER COLUMN technical_snapshot_id DROP NOT NULL;
ALTER TABLE ingestion.historical_comparisons ADD CONSTRAINT fk_historical_comparison_snapshot_v2 FOREIGN KEY(tenant_id,technical_snapshot_v2_id) REFERENCES ingestion.technical_snapshots_v2(tenant_id,id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ingestion.historical_comparisons ADD CONSTRAINT uq_historical_comparisons_approval_scope_v2 UNIQUE(tenant_id,id,batch_id,artifact_id,technical_snapshot_v2_id);
ALTER TABLE ingestion.historical_comparisons ADD CONSTRAINT ck_historical_comparison_snapshot_shape CHECK((comparison_contract_version IS NULL AND technical_snapshot_id IS NOT NULL AND technical_snapshot_v2_id IS NULL) OR (comparison_contract_version=2 AND technical_snapshot_id IS NULL AND technical_snapshot_v2_id IS NOT NULL)) NOT VALID;
ALTER TABLE ingestion.historical_comparison_records DROP CONSTRAINT ck_historical_comparison_records_result;
ALTER TABLE ingestion.historical_comparison_records DROP CONSTRAINT ck_historical_comparison_records_result_shape;
ALTER TABLE ingestion.historical_comparison_records ADD COLUMN historical_identity_scheme varchar(32),ADD COLUMN candidate_staging_record_id uuid;
ALTER TABLE ingestion.historical_comparison_records ADD CONSTRAINT fk_historical_comparison_records_candidate FOREIGN KEY(tenant_id,candidate_staging_record_id,batch_id) REFERENCES ingestion.staging_records(tenant_id,id,batch_id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ingestion.historical_comparison_records ADD CONSTRAINT ck_historical_record_identity_scheme CHECK(historical_identity_scheme IS NULL OR historical_identity_scheme='UNIVERSAL_FINDING') NOT VALID;
ALTER TABLE ingestion.historical_comparison_records ADD CONSTRAINT ck_historical_record_candidate_identity CHECK(candidate_staging_record_id IS NULL OR candidate_staging_record_id=staging_record_id) NOT VALID;
ALTER TABLE ingestion.historical_comparison_records ADD CONSTRAINT ck_historical_record_v2_replay_lineage CHECK(historical_identity_scheme IS DISTINCT FROM 'UNIVERSAL_FINDING' OR result NOT IN ('DUPLICATE','EVIDENCE_VARIANT','CONFLICT') OR (candidate_staging_record_id=staging_record_id AND matched_observation_id IS NOT NULL)) NOT VALID;
ALTER TABLE ingestion.historical_comparison_records ADD CONSTRAINT ck_historical_comparison_records_result CHECK(result IN ('NEW','REOBSERVED','EVIDENCE_VARIANT','DUPLICATE','CONFLICT','REJECTED','NOT_PROCESSABLE')) NOT VALID;
ALTER TABLE ingestion.historical_comparison_records ADD CONSTRAINT ck_historical_comparison_records_result_shape CHECK(
 (result='NEW' AND historical_identity_key IS NOT NULL AND historical_identity_version IS NOT NULL AND matched_finding_id IS NULL AND matched_finding_version IS NULL AND matched_observation_id IS NULL AND duplicate_of_staging_record_id IS NULL AND consolidated_into_staging_record_id IS NULL AND planned_from_staging_record_id IS NULL)
 OR (result='REOBSERVED' AND historical_identity_key IS NOT NULL AND historical_identity_version IS NOT NULL AND matched_observation_id IS NULL AND duplicate_of_staging_record_id IS NULL AND consolidated_into_staging_record_id IS NULL AND ((matched_finding_id IS NOT NULL AND matched_finding_version>=1 AND planned_from_staging_record_id IS NULL) OR (matched_finding_id IS NULL AND matched_finding_version IS NULL AND planned_from_staging_record_id IS NOT NULL)))
 OR (result='DUPLICATE' AND historical_identity_key IS NOT NULL AND historical_identity_version IS NOT NULL AND num_nonnulls(matched_observation_id,duplicate_of_staging_record_id)=1 AND consolidated_into_staging_record_id IS NULL AND planned_from_staging_record_id IS NULL)
 OR (result='EVIDENCE_VARIANT' AND historical_identity_key IS NOT NULL AND historical_identity_version IS NOT NULL AND ((historical_identity_scheme IS NULL AND matched_observation_id IS NULL) OR (historical_identity_scheme='UNIVERSAL_FINDING' AND matched_observation_id IS NOT NULL)) AND duplicate_of_staging_record_id IS NULL AND consolidated_into_staging_record_id IS NOT NULL AND ((matched_finding_id IS NULL AND matched_finding_version IS NULL) OR (matched_finding_id IS NOT NULL AND matched_finding_version>=1)) AND planned_from_staging_record_id IS NULL)
 OR (result='CONFLICT' AND historical_identity_scheme='UNIVERSAL_FINDING' AND historical_identity_key IS NOT NULL AND historical_identity_version IS NOT NULL AND matched_observation_id IS NOT NULL AND duplicate_of_staging_record_id IS NULL AND consolidated_into_staging_record_id IS NULL AND planned_from_staging_record_id IS NULL AND ((matched_finding_id IS NULL AND matched_finding_version IS NULL) OR (matched_finding_id IS NOT NULL AND matched_finding_version>=1)))
 OR (result IN ('REJECTED','NOT_PROCESSABLE') AND historical_identity_key IS NULL AND historical_identity_version IS NULL AND matched_finding_id IS NULL AND matched_finding_version IS NULL AND matched_observation_id IS NULL AND duplicate_of_staging_record_id IS NULL AND consolidated_into_staging_record_id IS NULL AND planned_from_staging_record_id IS NULL)) NOT VALID;
ALTER TABLE ingestion.import_approvals ADD COLUMN approval_contract_version smallint,ADD COLUMN technical_snapshot_v2_id uuid;
ALTER TABLE ingestion.import_approvals ALTER COLUMN technical_snapshot_id DROP NOT NULL;
ALTER TABLE ingestion.import_approvals ADD CONSTRAINT fk_import_approvals_comparison_scope_v2 FOREIGN KEY(tenant_id,comparison_id,batch_id,artifact_id,technical_snapshot_v2_id) REFERENCES ingestion.historical_comparisons(tenant_id,id,batch_id,artifact_id,technical_snapshot_v2_id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ingestion.import_approvals ADD CONSTRAINT uq_import_approvals_reconciliation_scope_v2 UNIQUE(tenant_id,id,batch_id,comparison_id,technical_snapshot_v2_id);
ALTER TABLE ingestion.import_approvals ADD CONSTRAINT ck_import_approval_snapshot_shape CHECK((approval_contract_version IS NULL AND technical_snapshot_id IS NOT NULL AND technical_snapshot_v2_id IS NULL) OR (approval_contract_version=2 AND technical_snapshot_id IS NULL AND technical_snapshot_v2_id IS NOT NULL)) NOT VALID;
ALTER TABLE ingestion.import_reconciliations ADD COLUMN reconciliation_contract_version smallint,ADD COLUMN technical_snapshot_v2_id uuid;
ALTER TABLE ingestion.import_reconciliations ALTER COLUMN technical_snapshot_id DROP NOT NULL;
ALTER TABLE ingestion.import_reconciliations ADD CONSTRAINT fk_import_reconciliations_approval_scope_v2 FOREIGN KEY(tenant_id,approval_id,batch_id,comparison_id,technical_snapshot_v2_id) REFERENCES ingestion.import_approvals(tenant_id,id,batch_id,comparison_id,technical_snapshot_v2_id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ingestion.import_reconciliations ADD CONSTRAINT ck_import_reconciliation_snapshot_shape CHECK((reconciliation_contract_version IS NULL AND technical_snapshot_id IS NOT NULL AND technical_snapshot_v2_id IS NULL) OR (reconciliation_contract_version=2 AND technical_snapshot_id IS NULL AND technical_snapshot_v2_id IS NOT NULL)) NOT VALID;
ALTER TABLE ingestion.staging_issues DROP CONSTRAINT ck_staging_issues_phase;
ALTER TABLE ingestion.staging_issues ADD CONSTRAINT ck_staging_issues_phase CHECK(phase IN ('STORE','PROFILE','PARSE','MAP','NORMALIZE','CANONICALIZE','VALIDATE','RESOLVE_ASSET','CLASSIFY','PREVIEW','PUBLISH','RECONCILE'));
ALTER TABLE ingestion.staging_issues ADD COLUMN issue_sequence bigint;
ALTER TABLE ingestion.staging_issues ADD CONSTRAINT ck_staging_issues_universal_code CHECK(issue_sequence IS NULL OR issue_code IN ('UNSUPPORTED_SOURCE_CONTRACT','SOURCE_CONTRACT_VERSION_INCOMPATIBLE','AUTHORITY_NOT_AUTHORIZED','REQUIRED_FIELD_INVALID','IDENTITY_VERSION_UNSUPPORTED','DEFINITION_IDENTITY_UNAVAILABLE','SOURCE_ASSET_IDENTITY_UNAVAILABLE','OCCURRENCE_REPLAY_IDENTITY_UNAVAILABLE','CLASSIFICATION_PROJECTION_NOT_EVALUABLE','SOURCE_TIMEZONE_UNSPECIFIED','SOURCE_TIMESTAMP_INCONSISTENT','EVIDENCE_EXTERNALIZED','MULTIPLE_CVE_ASSOCIATIONS')) NOT VALID;
CREATE UNIQUE INDEX uq_staging_issues_universal_sequence ON ingestion.staging_issues(tenant_id,batch_id,issue_sequence) WHERE issue_sequence IS NOT NULL;
""")


def _security_objects() -> None:
    op.execute(r"""
CREATE FUNCTION ingestion.reject_append_only_v2() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$ BEGIN RAISE EXCEPTION 'append-only object'; END $$;
CREATE FUNCTION ingestion.enforce_catalog_lifecycle_v2() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$ BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'catalog descriptors cannot be deleted'; END IF;
 IF TG_TABLE_NAME='definition_authority_registry' THEN IF OLD.status='ACTIVE' AND NEW.status='RETIRED' AND NEW.version_no=OLD.version_no+1 AND ROW(NEW.authority_key,NEW.registry_version,NEW.definition_kind,NEW.id_normalizer_key,NEW.id_normalizer_version,NEW.uniqueness_guarantee,NEW.compatibility_key,NEW.descriptor_sha256,NEW.created_at,NEW.created_by_revision) IS NOT DISTINCT FROM ROW(OLD.authority_key,OLD.registry_version,OLD.definition_kind,OLD.id_normalizer_key,OLD.id_normalizer_version,OLD.uniqueness_guarantee,OLD.compatibility_key,OLD.descriptor_sha256,OLD.created_at,OLD.created_by_revision) THEN RETURN NEW; END IF;
 ELSIF TG_TABLE_NAME='universal_source_manifests' THEN IF OLD.status='APPROVED' AND NEW.status='RETIRED' AND NEW.version_no=OLD.version_no+1 AND (pg_catalog.to_jsonb(NEW)-ARRAY['status','version_no','retired_at','retire_reason','retire_correlation_id'])=(pg_catalog.to_jsonb(OLD)-ARRAY['status','version_no','retired_at','retire_reason','retire_correlation_id']) THEN RETURN NEW; END IF;
 ELSE IF OLD.status='ENABLED' AND NEW.status='DISABLED' AND NEW.version_no=OLD.version_no+1 AND (pg_catalog.to_jsonb(NEW)-ARRAY['status','version_no','disabled_at','disable_reason','disable_correlation_id'])=(pg_catalog.to_jsonb(OLD)-ARRAY['status','version_no','disabled_at','disable_reason','disable_correlation_id']) THEN RETURN NEW; END IF; END IF;
 RAISE EXCEPTION 'invalid terminal lifecycle transition'; END $$;
CREATE FUNCTION ingestion.enforce_snapshot_v2_lifecycle() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$ BEGIN IF TG_OP='INSERT' THEN IF NEW.state='BUILDING' AND NEW.version_no=1 AND NEW.finalized_at IS NULL THEN RETURN NEW; END IF; RAISE EXCEPTION 'snapshot insert must be BUILDING version 1'; END IF; IF TG_OP='DELETE' THEN RAISE EXCEPTION 'snapshot is immutable'; END IF; IF OLD.state='BUILDING' AND NEW.state='FINALIZED' AND OLD.version_no=1 AND NEW.version_no=2 AND (pg_catalog.to_jsonb(NEW)-ARRAY['state','version_no','finalized_at','canonical_manifest_sha256','classification_manifest_sha256','issue_manifest_sha256','snapshot_sha256'])=(pg_catalog.to_jsonb(OLD)-ARRAY['state','version_no','finalized_at','canonical_manifest_sha256','classification_manifest_sha256','issue_manifest_sha256','snapshot_sha256']) THEN RETURN NEW; END IF; RAISE EXCEPTION 'invalid snapshot lifecycle'; END $$;
CREATE FUNCTION ingestion.enforce_resolution_v2_lifecycle() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$ BEGIN IF TG_OP='DELETE' THEN RAISE EXCEPTION 'resolution is immutable'; END IF; IF OLD.state='PENDING' AND NEW.state='MATERIALIZED' AND OLD.version_no=1 AND NEW.version_no=2 AND (pg_catalog.to_jsonb(NEW)-ARRAY['state','version_no','resolution_state','resolved_asset_id','finding_identity_scheme','finding_identity_version','finding_identity_sha256','materialization_fingerprint_version','materialization_fingerprint_sha256','materialized_at'])=(pg_catalog.to_jsonb(OLD)-ARRAY['state','version_no','resolution_state','resolved_asset_id','finding_identity_scheme','finding_identity_version','finding_identity_sha256','materialization_fingerprint_version','materialization_fingerprint_sha256','materialized_at']) THEN RETURN NEW; END IF; RAISE EXCEPTION 'invalid resolution lifecycle'; END $$;
CREATE FUNCTION ingestion.enforce_batch_universal_lifecycle_v2() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$ BEGIN IF TG_OP='DELETE' THEN RAISE EXCEPTION 'batch contract is immutable'; END IF; IF OLD.canonical_set_state='OPEN' AND NEW.canonical_set_state='SEALED' AND OLD.version_no=1 AND NEW.version_no=2 AND ROW(NEW.tenant_id,NEW.batch_id,NEW.binding_id,NEW.source_contract_id,NEW.manifest_key,NEW.manifest_version,NEW.binding_descriptor_sha256,NEW.expected_record_count,NEW.created_at) IS NOT DISTINCT FROM ROW(OLD.tenant_id,OLD.batch_id,OLD.binding_id,OLD.source_contract_id,OLD.manifest_key,OLD.manifest_version,OLD.binding_descriptor_sha256,OLD.expected_record_count,OLD.created_at) THEN RETURN NEW; END IF; RAISE EXCEPTION 'invalid batch contract lifecycle'; END $$;
CREATE FUNCTION ingestion.enforce_snapshot_v2_atomic_commit() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$ BEGIN IF NEW.canonical_set_state='SEALED' AND NOT EXISTS(SELECT 1 FROM ingestion.technical_snapshots_v2 s WHERE s.tenant_id=NEW.tenant_id AND s.batch_id=NEW.batch_id AND s.state='FINALIZED' AND s.version_no=2) THEN RAISE EXCEPTION 'sealed universal batch requires finalized Snapshot V2 in the same transaction'; END IF; RETURN NEW; END $$;

CREATE TRIGGER trg_def_authority_lifecycle BEFORE UPDATE OR DELETE ON ingestion.definition_authority_registry FOR EACH ROW EXECUTE FUNCTION ingestion.enforce_catalog_lifecycle_v2();
CREATE TRIGGER trg_univ_source_manifest_lifecycle BEFORE UPDATE OR DELETE ON ingestion.universal_source_manifests FOR EACH ROW EXECUTE FUNCTION ingestion.enforce_catalog_lifecycle_v2();
CREATE TRIGGER trg_source_contract_univ_lifecycle BEFORE UPDATE OR DELETE ON source.source_contract_universal_bindings FOR EACH ROW EXECUTE FUNCTION ingestion.enforce_catalog_lifecycle_v2();
CREATE TRIGGER trg_technical_snapshot_v2_lifecycle BEFORE INSERT OR UPDATE OR DELETE ON ingestion.technical_snapshots_v2 FOR EACH ROW EXECUTE FUNCTION ingestion.enforce_snapshot_v2_lifecycle();
CREATE TRIGGER trg_stg_universal_resolution_lifecycle BEFORE UPDATE OR DELETE ON ingestion.staging_universal_resolutions FOR EACH ROW EXECUTE FUNCTION ingestion.enforce_resolution_v2_lifecycle();
CREATE TRIGGER trg_import_batch_univ_lifecycle BEFORE UPDATE OR DELETE ON ingestion.import_batch_universal_contracts FOR EACH ROW EXECUTE FUNCTION ingestion.enforce_batch_universal_lifecycle_v2();
CREATE CONSTRAINT TRIGGER trg_snapshot_v2_atomic_commit AFTER INSERT OR UPDATE ON ingestion.import_batch_universal_contracts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION ingestion.enforce_snapshot_v2_atomic_commit();
""")
    append_only = (
        (
            "ingestion",
            "universal_catalog_command_receipts",
            "trg_univ_catalog_receipts_append_only",
        ),
        ("ingestion", "universal_catalog_events", "trg_univ_catalog_events_append_only"),
        ("ingestion", "staging_canonical_observations", "trg_stg_canon_append_only"),
        (
            "ingestion",
            "canonical_observation_asset_identifiers",
            "trg_canonical_asset_ids_append_only",
        ),
        (
            "ingestion",
            "canonical_observation_source_timestamps",
            "trg_canonical_timestamps_append_only",
        ),
        (
            "ingestion",
            "staging_classification_materializations",
            "trg_stg_class_materialization_append_only",
        ),
        (
            "ingestion",
            "technical_snapshot_v2_record_members",
            "trg_tech_snapshot_record_members_append_only",
        ),
        (
            "ingestion",
            "technical_snapshot_v2_issue_members",
            "trg_tech_snapshot_issue_members_append_only",
        ),
        ("detection", "observation_references", "trg_observation_references_append_only"),
    )
    for schema, table, trigger in append_only:
        op.execute(
            f"CREATE TRIGGER {trigger} BEFORE UPDATE OR DELETE ON {schema}.{table} FOR EACH ROW EXECUTE FUNCTION ingestion.reject_append_only_v2()"
        )

    op.execute(r"""
CREATE FUNCTION ingestion.universal_batch_lock_key_v1(p_tenant uuid,p_batch uuid) RETURNS bigint LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path=pg_catalog AS $$ SELECT hashtextextended('TIVM/CANONICAL_BATCH_BARRIER/V1/'||p_tenant::text||'/'||p_batch::text,0) $$;
CREATE FUNCTION ingestion.universal_catalog_lock_key_v1(p_kind text,p_key text,p_version bigint) RETURNS bigint LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path=pg_catalog AS $$ SELECT hashtextextended('TIVM/UNIVERSAL_CATALOG_LOCK/V1/'||p_kind||'/'||p_key||'/'||p_version::text,0) $$;
CREATE FUNCTION ingestion.lock_canonical_batch_shared_v1(p_tenant uuid,p_batch uuid) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$ BEGIN IF p_tenant IS DISTINCT FROM iam.current_tenant_id() THEN RAISE EXCEPTION 'tenant mismatch'; END IF; PERFORM pg_advisory_xact_lock_shared(ingestion.universal_batch_lock_key_v1(p_tenant,p_batch)); IF NOT EXISTS(SELECT 1 FROM ingestion.import_batch_universal_contracts WHERE tenant_id=p_tenant AND batch_id=p_batch AND canonical_set_state='OPEN') THEN RAISE EXCEPTION 'canonical set is not open'; END IF; END $$;
CREATE FUNCTION ingestion.lookup_universal_manifest(p_key varchar,p_version smallint) RETURNS SETOF ingestion.universal_source_manifests LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$ DECLARE authority_key varchar; authority_version smallint; BEGIN SELECT m.authority_key,m.authority_registry_version INTO authority_key,authority_version FROM ingestion.universal_source_manifests m WHERE m.manifest_key=p_key AND m.manifest_version=p_version; IF NOT FOUND THEN RETURN; END IF; PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('AUTHORITY',authority_key,authority_version)); PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('MANIFEST',p_key,p_version)); RETURN QUERY SELECT m.* FROM ingestion.universal_source_manifests m JOIN ingestion.definition_authority_registry a ON (a.authority_key,a.registry_version)=(m.authority_key,m.authority_registry_version) WHERE m.manifest_key=p_key AND m.manifest_version=p_version AND m.status='APPROVED' AND a.status='ACTIVE'; END $$;
CREATE FUNCTION ingestion.retire_definition_authority(p_key varchar,p_registry_version smallint,p_expected_version bigint,p_correlation uuid,p_request_sha256 bytea,p_reason varchar) RETURNS varchar LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$ DECLARE prior ingestion.universal_catalog_command_receipts; BEGIN
 IF current_user<>'tivm_core_migrator' OR octet_length(p_request_sha256)<>32 OR char_length(btrim(p_reason)) NOT BETWEEN 1 AND 1000 THEN RAISE EXCEPTION 'invalid catalog command'; END IF; PERFORM pg_advisory_xact_lock(ingestion.universal_catalog_lock_key_v1('AUTHORITY',p_key,p_registry_version)); SELECT * INTO prior FROM ingestion.universal_catalog_command_receipts WHERE correlation_id=p_correlation; IF FOUND THEN IF prior.command_type<>'RETIRE_AUTHORITY' OR prior.object_key<>p_key OR prior.object_version<>p_registry_version OR prior.request_fingerprint<>p_request_sha256 THEN RAISE EXCEPTION 'correlation conflict'; END IF; RETURN prior.result; END IF;
 UPDATE ingestion.definition_authority_registry SET status='RETIRED',version_no=version_no+1,retired_at=clock_timestamp(),retire_reason=p_reason,retire_correlation_id=p_correlation WHERE authority_key=p_key AND registry_version=p_registry_version AND status='ACTIVE' AND version_no=p_expected_version; IF NOT FOUND THEN RAISE EXCEPTION 'authority lifecycle/version conflict'; END IF;
 INSERT INTO ingestion.universal_catalog_command_receipts VALUES(p_correlation,'RETIRE_AUTHORITY',p_request_sha256,1,'AUTHORITY',p_key,p_registry_version,'SYSTEM','DEPLOYMENT_MIGRATOR','APPLIED',clock_timestamp()); INSERT INTO ingestion.universal_catalog_events(correlation_id,event_sequence,object_kind,object_key,object_version,previous_state,new_state,actor_kind,system_authority,reason) VALUES(p_correlation,1,'AUTHORITY',p_key,p_registry_version,'ACTIVE','RETIRED','SYSTEM','DEPLOYMENT_MIGRATOR',p_reason); RETURN 'APPLIED'; END $$;
CREATE FUNCTION ingestion.retire_universal_source_manifest(p_key varchar,p_manifest_version smallint,p_expected_version bigint,p_correlation uuid,p_request_sha256 bytea,p_reason varchar) RETURNS varchar LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$ DECLARE prior ingestion.universal_catalog_command_receipts; authority_key varchar; authority_version smallint; BEGIN
 IF current_user<>'tivm_core_migrator' OR octet_length(p_request_sha256)<>32 OR char_length(btrim(p_reason)) NOT BETWEEN 1 AND 1000 THEN RAISE EXCEPTION 'invalid catalog command'; END IF; SELECT m.authority_key,m.authority_registry_version INTO authority_key,authority_version FROM ingestion.universal_source_manifests m WHERE m.manifest_key=p_key AND m.manifest_version=p_manifest_version; IF NOT FOUND THEN RAISE EXCEPTION 'manifest lifecycle/version conflict'; END IF; PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('AUTHORITY',authority_key,authority_version)); PERFORM pg_advisory_xact_lock(ingestion.universal_catalog_lock_key_v1('MANIFEST',p_key,p_manifest_version)); SELECT * INTO prior FROM ingestion.universal_catalog_command_receipts WHERE correlation_id=p_correlation; IF FOUND THEN IF prior.command_type<>'RETIRE_MANIFEST' OR prior.object_key<>p_key OR prior.object_version<>p_manifest_version OR prior.request_fingerprint<>p_request_sha256 THEN RAISE EXCEPTION 'correlation conflict'; END IF; RETURN prior.result; END IF;
 UPDATE ingestion.universal_source_manifests SET status='RETIRED',version_no=version_no+1,retired_at=clock_timestamp(),retire_reason=p_reason,retire_correlation_id=p_correlation WHERE manifest_key=p_key AND manifest_version=p_manifest_version AND status='APPROVED' AND version_no=p_expected_version; IF NOT FOUND THEN RAISE EXCEPTION 'manifest lifecycle/version conflict'; END IF;
 INSERT INTO ingestion.universal_catalog_command_receipts VALUES(p_correlation,'RETIRE_MANIFEST',p_request_sha256,1,'MANIFEST',p_key,p_manifest_version,'SYSTEM','DEPLOYMENT_MIGRATOR','APPLIED',clock_timestamp()); INSERT INTO ingestion.universal_catalog_events(correlation_id,event_sequence,object_kind,object_key,object_version,previous_state,new_state,actor_kind,system_authority,reason) VALUES(p_correlation,1,'MANIFEST',p_key,p_manifest_version,'APPROVED','RETIRED','SYSTEM','DEPLOYMENT_MIGRATOR',p_reason); RETURN 'APPLIED'; END $$;
CREATE FUNCTION source.disable_source_contract_universal_binding(p_id uuid,p_expected_version bigint,p_correlation uuid,p_request_sha256 bytea,p_reason varchar) RETURNS varchar LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$ DECLARE prior ingestion.universal_catalog_command_receipts; key_text text:=p_id::text; binding_version smallint; manifest_key varchar; manifest_version smallint; authority_key varchar; authority_version smallint; BEGIN
 IF current_user<>'tivm_core_migrator' OR octet_length(p_request_sha256)<>32 OR char_length(btrim(p_reason)) NOT BETWEEN 1 AND 1000 THEN RAISE EXCEPTION 'invalid catalog command'; END IF; SELECT b.manifest_key,b.manifest_version,b.binding_version,m.authority_key,m.authority_registry_version INTO manifest_key,manifest_version,binding_version,authority_key,authority_version FROM source.source_contract_universal_bindings b JOIN ingestion.universal_source_manifests m ON (m.manifest_key,m.manifest_version)=(b.manifest_key,b.manifest_version) WHERE b.id=p_id; IF NOT FOUND THEN RAISE EXCEPTION 'binding lifecycle/version conflict'; END IF; PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('AUTHORITY',authority_key,authority_version)); PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('MANIFEST',manifest_key,manifest_version)); PERFORM pg_advisory_xact_lock(ingestion.universal_catalog_lock_key_v1('BINDING',key_text,binding_version)); SELECT * INTO prior FROM ingestion.universal_catalog_command_receipts WHERE correlation_id=p_correlation; IF FOUND THEN IF prior.command_type<>'DISABLE_BINDING' OR prior.object_key<>key_text OR prior.object_version<>binding_version OR prior.request_fingerprint<>p_request_sha256 THEN RAISE EXCEPTION 'correlation conflict'; END IF; RETURN prior.result; END IF;
 UPDATE source.source_contract_universal_bindings SET status='DISABLED',version_no=version_no+1,disabled_at=clock_timestamp(),disable_reason=p_reason,disable_correlation_id=p_correlation WHERE id=p_id AND status='ENABLED' AND version_no=p_expected_version RETURNING source_contract_universal_bindings.binding_version INTO binding_version; IF NOT FOUND THEN RAISE EXCEPTION 'binding lifecycle/version conflict'; END IF;
 INSERT INTO ingestion.universal_catalog_command_receipts VALUES(p_correlation,'DISABLE_BINDING',p_request_sha256,1,'BINDING',key_text,binding_version,'SYSTEM','DEPLOYMENT_MIGRATOR','APPLIED',clock_timestamp()); INSERT INTO ingestion.universal_catalog_events(correlation_id,event_sequence,object_kind,object_key,object_version,previous_state,new_state,actor_kind,system_authority,reason) VALUES(p_correlation,1,'BINDING',key_text,binding_version,'ENABLED','DISABLED','SYSTEM','DEPLOYMENT_MIGRATOR',p_reason); RETURN 'APPLIED'; END $$;
CREATE FUNCTION ingestion.initialize_import_batch_universal_v2(p_tenant uuid,p_batch uuid,p_expected_records integer) RETURNS varchar LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$ DECLARE b record; BEGIN
 IF p_tenant IS DISTINCT FROM iam.current_tenant_id() OR p_expected_records NOT BETWEEN 1 AND 10000000 THEN RAISE EXCEPTION 'invalid universal batch context'; END IF; SELECT x.source_contract_id,u.id binding_id,u.binding_version,u.manifest_key,u.manifest_version,u.binding_descriptor_sha256,m.authority_key,m.authority_registry_version INTO b FROM ingestion.import_batches x JOIN source.source_contract_universal_bindings u ON u.source_contract_id=x.source_contract_id JOIN ingestion.universal_source_manifests m ON (m.manifest_key,m.manifest_version)=(u.manifest_key,u.manifest_version) WHERE x.tenant_id=p_tenant AND x.id=p_batch AND x.state='VALIDATING'; IF NOT FOUND THEN RETURN 'UNSUPPORTED_SOURCE_CONTRACT'; END IF; PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('AUTHORITY',b.authority_key,b.authority_registry_version)); PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('MANIFEST',b.manifest_key,b.manifest_version)); PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('BINDING',b.binding_id::text,b.binding_version)); IF NOT EXISTS(SELECT 1 FROM source.source_contract_universal_bindings u JOIN ingestion.universal_source_manifests m ON (m.manifest_key,m.manifest_version)=(u.manifest_key,u.manifest_version) JOIN ingestion.definition_authority_registry a ON (a.authority_key,a.registry_version)=(m.authority_key,m.authority_registry_version) WHERE u.id=b.binding_id AND u.status='ENABLED' AND m.status='APPROVED' AND a.status='ACTIVE') THEN RETURN 'UNSUPPORTED_SOURCE_CONTRACT'; END IF;
 IF (SELECT count(*) FROM ingestion.staging_records WHERE tenant_id=p_tenant AND batch_id=p_batch)<>p_expected_records THEN RAISE EXCEPTION 'staging cardinality mismatch'; END IF; INSERT INTO ingestion.import_batch_universal_contracts(tenant_id,batch_id,binding_id,source_contract_id,manifest_key,manifest_version,binding_descriptor_sha256,expected_record_count) VALUES(p_tenant,p_batch,b.binding_id,b.source_contract_id,b.manifest_key,b.manifest_version,b.binding_descriptor_sha256,p_expected_records); RETURN 'INITIALIZED'; END $$;
CREATE FUNCTION ingestion.internal_insert_fixed_json_v2(p_table regclass,p_payload jsonb) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$ DECLARE columns text; BEGIN
 SELECT string_agg(quote_ident(a.attname),',' ORDER BY a.attnum) FILTER(WHERE a.attgenerated='' AND p_payload ? a.attname) INTO columns FROM pg_attribute a WHERE a.attrelid=p_table AND a.attnum>0 AND NOT a.attisdropped;
 IF EXISTS(SELECT 1 FROM pg_attribute a WHERE a.attrelid=p_table AND a.attnum>0 AND NOT a.attisdropped AND a.attgenerated<>'' AND p_payload ? a.attname) THEN RAISE EXCEPTION 'generated columns are server-owned'; END IF;
 IF EXISTS(SELECT 1 FROM jsonb_object_keys(p_payload) k WHERE NOT EXISTS(SELECT 1 FROM pg_attribute a WHERE a.attrelid=p_table AND a.attnum>0 AND NOT a.attisdropped AND a.attname=k)) THEN RAISE EXCEPTION 'unknown payload column'; END IF;
 IF columns IS NULL THEN RAISE EXCEPTION 'empty fixed payload'; END IF;
 EXECUTE format('INSERT INTO %s(%s) SELECT %s FROM jsonb_populate_record(NULL::%s,$1)',p_table,columns,columns,p_table) USING p_payload; END $$;
CREATE FUNCTION ingestion.lp_utf8_v1(p_value text) RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$ SELECT pg_catalog.int4send(pg_catalog.octet_length(pg_catalog.convert_to(p_value,'UTF8')))||pg_catalog.convert_to(p_value,'UTF8') $$;
CREATE FUNCTION ingestion.identity_field_bytes_v1(p_state text,p_value jsonb) RETURNS bytea LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog AS $$ BEGIN
 IF p_state='INVALID' OR p_state NOT IN ('ABSENT','EMPTY','PRESENT','NOT_APPLICABLE') THEN RAISE EXCEPTION 'invalid identity presence state'; END IF;
 IF p_state<>'PRESENT' THEN IF p_value IS NOT NULL AND p_value<>'null'::jsonb THEN RAISE EXCEPTION 'non-present identity field has value'; END IF; RETURN ingestion.lp_utf8_v1(p_state); END IF;
 IF p_value IS NULL OR p_value='null'::jsonb THEN RAISE EXCEPTION 'present identity field lacks value'; END IF;
 IF jsonb_typeof(p_value)='boolean' THEN RETURN ingestion.lp_utf8_v1(p_state)||pg_catalog.convert_to('B','UTF8')||CASE WHEN (p_value#>>'{}')::boolean THEN pg_catalog.decode('01','hex') ELSE pg_catalog.decode('00','hex') END; ELSIF jsonb_typeof(p_value)='number' THEN RETURN ingestion.lp_utf8_v1(p_state)||pg_catalog.convert_to('I','UTF8')||pg_catalog.int8send((p_value#>>'{}')::bigint); ELSIF jsonb_typeof(p_value)='string' THEN RETURN ingestion.lp_utf8_v1(p_state)||pg_catalog.convert_to('S','UTF8')||ingestion.lp_utf8_v1(p_value#>>'{}'); END IF; RAISE EXCEPTION 'unsupported identity value'; END $$;
CREATE FUNCTION ingestion.definition_identity_v1(p_authority text,p_definition text) RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$ SELECT pg_catalog.sha256(pg_catalog.convert_to('TIVM/DEFINITION_IDENTITY','UTF8')||pg_catalog.decode('00','hex')||pg_catalog.int2send(1::smallint)||ingestion.lp_utf8_v1(p_authority)||ingestion.lp_utf8_v1(p_definition)) $$;
CREATE FUNCTION ingestion.exposure_identity_v1(p_canonical jsonb) RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$ SELECT pg_catalog.sha256(pg_catalog.convert_to('TIVM/EXPOSURE_IDENTITY','UTF8')||pg_catalog.decode('00','hex')||pg_catalog.int2send(1::smallint)||ingestion.identity_field_bytes_v1(p_canonical->>'port_state',p_canonical->'port_value')||ingestion.identity_field_bytes_v1(p_canonical->>'transport_protocol_state',p_canonical->'transport_protocol_value')||ingestion.identity_field_bytes_v1(p_canonical->>'application_service_state',p_canonical->'application_service_value')||ingestion.identity_field_bytes_v1(p_canonical->>'url_state',p_canonical->'url_value')||ingestion.identity_field_bytes_v1(p_canonical->>'tls_enabled_state',p_canonical->'tls_enabled_value')||ingestion.identity_field_bytes_v1(p_canonical->>'tls_protocol_state',p_canonical->'tls_protocol_value')||ingestion.identity_field_bytes_v1(p_canonical->>'tls_version_state',p_canonical->'tls_version_value')) $$;
CREATE FUNCTION ingestion.qualys_source_asset_identity_v1(p_identifiers jsonb) RETURNS bytea LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog AS $$ DECLARE result bytea; item jsonb; amount integer; BEGIN
 IF jsonb_typeof(p_identifiers)<>'array' THEN RAISE EXCEPTION 'asset identifiers must be an array'; END IF;
 SELECT count(*) INTO amount FROM jsonb_array_elements(p_identifiers) x WHERE x->>'identifier_type'='IP_ADDRESS' AND x->>'presence_state'='PRESENT';
 IF amount NOT BETWEEN 1 AND 16 OR EXISTS(SELECT 1 FROM jsonb_array_elements(p_identifiers) x WHERE x->>'identifier_type'='IP_ADDRESS' AND (x->>'presence_state'<>'PRESENT' OR x->>'identifier_namespace' IS NOT NULL OR x->>'normalizer_key'<>'IP_CANONICAL_V1' OR (x->>'normalizer_version')::smallint<>1 OR x->>'identity_strength'<>'CONTEXTUAL' OR x->>'normalized_value' IS NULL OR x->>'normalized_value'<>host((x->>'normalized_value')::inet))) THEN RAISE EXCEPTION 'Qualys IP selector mismatch'; END IF;
 result:=pg_catalog.convert_to('TIVM/SOURCE_ASSET_IDENTITY','UTF8')||pg_catalog.decode('00','hex')||pg_catalog.int2send(1::smallint)||pg_catalog.int2send(1::smallint)||ingestion.lp_utf8_v1('IP_ADDRESS')||ingestion.lp_utf8_v1('PRESENT')||pg_catalog.int2send(amount::smallint);
 FOR item IN SELECT value FROM jsonb_array_elements(p_identifiers) WHERE value->>'identifier_type'='IP_ADDRESS' AND value->>'presence_state'='PRESENT' ORDER BY value->>'normalized_value' LOOP result:=result||pg_catalog.decode('00','hex')||ingestion.lp_utf8_v1('IP_CANONICAL_V1')||pg_catalog.int2send(1::smallint)||ingestion.lp_utf8_v1(item->>'normalized_value'); END LOOP;
 RETURN pg_catalog.sha256(result); END $$;
CREATE FUNCTION ingestion.qualys_occurrence_fingerprint_v1(p_source_instance uuid,p_namespace text,p_definition bytea,p_asset bytea,p_exposure bytea,p_timestamps jsonb) RETURNS bytea LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog AS $$ DECLARE seen jsonb; local_value text; occurrence bytea; BEGIN
 SELECT value INTO seen FROM jsonb_array_elements(p_timestamps) WHERE value->>'timestamp_kind'='LAST_SEEN_AT';
 IF seen IS NULL OR seen->>'presence_state'<>'PRESENT' OR seen->>'zone_basis'<>'UNSPECIFIED' OR seen->>'local_datetime' IS NULL OR seen->>'instant_utc' IS NOT NULL OR seen->>'zone_name' IS NOT NULL OR seen->>'utc_offset_seconds' IS NOT NULL OR seen->>'parser_key'<>'QUALYS_LOCAL_DATETIME_V1' OR seen->>'parser_version'<>'1' THEN RAISE EXCEPTION 'Qualys Last Detected contract mismatch'; END IF;
 local_value:=pg_catalog.to_char((seen->>'local_datetime')::timestamp,'YYYY-MM-DD"T"HH24:MI:SS');
 occurrence:=pg_catalog.uuid_send(p_source_instance)||ingestion.lp_utf8_v1(p_namespace)||p_definition||p_asset||p_exposure||ingestion.lp_utf8_v1('PRESENT')||pg_catalog.convert_to(local_value,'UTF8')||pg_catalog.convert_to('UNSPECIFIED','UTF8');
 RETURN pg_catalog.sha256(pg_catalog.convert_to('TIVM/SOURCE_OCCURRENCE_FINGERPRINT','UTF8')||pg_catalog.decode('00','hex')||pg_catalog.int2send(1::smallint)||ingestion.lp_utf8_v1('QUALYS_SCAN_REPORT_CSV_V1')||pg_catalog.int2send(1::smallint)||occurrence); END $$;
CREATE FUNCTION ingestion.validation_fingerprint_v1(p_envelope bytea,p_manifest_descriptor bytea) RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$ SELECT pg_catalog.sha256(pg_catalog.convert_to('TIVM/VALIDATION_FINGERPRINT','UTF8')||pg_catalog.decode('00','hex')||pg_catalog.int2send(1::smallint)||p_manifest_descriptor||pg_catalog.int4send(pg_catalog.octet_length(p_envelope))||p_envelope) $$;
CREATE FUNCTION ingestion.insert_canonical_observation_v1(p_tenant uuid,p_batch uuid,p_payload jsonb) RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$ DECLARE canonical jsonb:=p_payload->'canonical'; classification jsonb:=p_payload->'classification'; envelope jsonb; envelope_canonical jsonb; item jsonb; staging uuid; batch_manifest record; existing record; supplied_keys text[]; BEGIN
 IF p_tenant IS DISTINCT FROM iam.current_tenant_id() OR jsonb_typeof(p_payload)<>'object' OR (SELECT array_agg(k ORDER BY k) FROM jsonb_object_keys(p_payload) k)<>ARRAY['asset_identifiers','canonical','classification','timestamps'] OR jsonb_typeof(canonical)<>'object' OR jsonb_typeof(classification)<>'object' OR jsonb_typeof(p_payload->'asset_identifiers')<>'array' OR jsonb_typeof(p_payload->'timestamps')<>'array' THEN RAISE EXCEPTION 'invalid canonical command'; END IF; IF canonical ?| ARRAY['canonical_envelope_sha256','semantic_fingerprint_version','semantic_fingerprint_sha256','source_record_fingerprint_version','source_record_fingerprint_sha256','created_at'] THEN RAISE EXCEPTION 'reserved canonical projection'; END IF; envelope:=pg_catalog.convert_from(pg_catalog.decode(pg_catalog.substr(canonical->>'canonical_envelope_bytes',3),'hex'),'UTF8')::jsonb; envelope_canonical:=envelope->'canonical'; IF jsonb_typeof(envelope_canonical)<>'object' OR jsonb_typeof(envelope->'asset_identifiers')<>'array' OR jsonb_typeof(envelope->'timestamps')<>'array' OR jsonb_typeof(envelope->'classification')<>'object' THEN RAISE EXCEPTION 'canonical envelope/projection mismatch'; END IF; PERFORM ingestion.lock_canonical_batch_shared_v1(p_tenant,p_batch); SELECT c.manifest_key,c.manifest_version,c.expected_record_count,c.binding_id,b.source_instance_id,si.namespace,u.binding_version,u.source_contract_id,u.source_contract_family,u.source_contract_version,m.authority_key,m.authority_registry_version,m.definition_kind,m.validation_fingerprint_version,m.source_asset_identity_version,m.occurrence_strategy,m.occurrence_identity_version,m.occurrence_fingerprint_version,m.definition_identity_version,m.exposure_identity_version INTO batch_manifest FROM ingestion.import_batch_universal_contracts c JOIN ingestion.import_batches b ON (b.tenant_id,b.id)=(c.tenant_id,c.batch_id) AND b.state='VALIDATING' JOIN source.source_instances si ON (si.tenant_id,si.id)=(b.tenant_id,b.source_instance_id) AND si.source_contract_id=c.source_contract_id JOIN source.source_contract_universal_bindings u ON u.id=c.binding_id AND u.source_contract_id=c.source_contract_id JOIN ingestion.universal_source_manifests m ON (m.manifest_key,m.manifest_version)=(c.manifest_key,c.manifest_version) JOIN ingestion.definition_authority_registry a ON (a.authority_key,a.registry_version)=(m.authority_key,m.authority_registry_version) WHERE c.tenant_id=p_tenant AND c.batch_id=p_batch AND c.canonical_set_state='OPEN' FOR KEY SHARE OF c,b; IF NOT FOUND THEN RAISE EXCEPTION 'universal batch is not canonicalizable'; END IF; PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('AUTHORITY',batch_manifest.authority_key,batch_manifest.authority_registry_version)); PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('MANIFEST',batch_manifest.manifest_key,batch_manifest.manifest_version)); PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('BINDING',batch_manifest.binding_id::text,batch_manifest.binding_version)); IF NOT EXISTS(SELECT 1 FROM source.source_contract_universal_bindings u JOIN ingestion.universal_source_manifests m ON (m.manifest_key,m.manifest_version)=(u.manifest_key,u.manifest_version) JOIN ingestion.definition_authority_registry a ON (a.authority_key,a.registry_version)=(m.authority_key,m.authority_registry_version) WHERE u.id=batch_manifest.binding_id AND u.status='ENABLED' AND m.status='APPROVED' AND a.status='ACTIVE') THEN RAISE EXCEPTION 'universal batch is not canonicalizable'; END IF; staging:=(canonical->>'staging_record_id')::uuid;
 IF (canonical->>'tenant_id')::uuid<>p_tenant OR (canonical->>'batch_id')::uuid<>p_batch OR canonical->>'manifest_key'<>batch_manifest.manifest_key OR (canonical->>'manifest_version')::smallint<>batch_manifest.manifest_version OR (canonical->>'source_instance_id')::uuid<>batch_manifest.source_instance_id OR canonical->>'source_namespace'<>batch_manifest.namespace OR canonical->>'definition_authority_key'<>batch_manifest.authority_key OR (canonical->>'authority_registry_version')::smallint<>batch_manifest.authority_registry_version OR canonical->>'definition_kind'<>batch_manifest.definition_kind OR (canonical->>'definition_identity_version')::smallint IS DISTINCT FROM batch_manifest.definition_identity_version OR (canonical->>'exposure_identity_version')::smallint<>batch_manifest.exposure_identity_version OR (canonical->>'source_asset_identity_version')::smallint IS DISTINCT FROM batch_manifest.source_asset_identity_version OR canonical->>'occurrence_strategy'<>batch_manifest.occurrence_strategy OR (canonical->>'source_occurrence_identity_version')::smallint IS DISTINCT FROM batch_manifest.occurrence_identity_version OR (canonical->>'source_occurrence_fingerprint_version')::smallint IS DISTINCT FROM batch_manifest.occurrence_fingerprint_version OR (canonical->>'validation_fingerprint_version')::smallint<>batch_manifest.validation_fingerprint_version OR (classification->>'tenant_id')::uuid<>p_tenant OR (classification->>'batch_id')::uuid<>p_batch OR (classification->>'staging_record_id')::uuid<>staging OR classification->>'projection_state'<>canonical->>'classification_projection_state' OR classification->>'evaluation_result'<>'NOT_EVALUATED' OR NOT EXISTS(SELECT 1 FROM ingestion.staging_records s WHERE s.tenant_id=p_tenant AND s.batch_id=p_batch AND s.id=staging AND s.validation_state IN ('VALID','INVALID') FOR UPDATE) THEN RAISE EXCEPTION 'canonical scope mismatch'; END IF;
 IF envelope_canonical->>'normalized_source_definition_id' IS DISTINCT FROM canonical->>'normalized_source_definition_id' OR envelope_canonical->>'source_instance_id' IS DISTINCT FROM canonical->>'source_instance_id' OR envelope_canonical->>'source_namespace' IS DISTINCT FROM canonical->>'source_namespace' OR envelope_canonical->>'definition_authority_key' IS DISTINCT FROM canonical->>'definition_authority_key' OR envelope_canonical->>'authority_registry_version' IS DISTINCT FROM canonical->>'authority_registry_version' OR envelope_canonical->>'definition_kind' IS DISTINCT FROM canonical->>'definition_kind' OR envelope_canonical->>'manifest_key' IS DISTINCT FROM canonical->>'manifest_key' OR envelope_canonical->>'manifest_version' IS DISTINCT FROM canonical->>'manifest_version' OR envelope_canonical->>'definition_identity_sha256' IS DISTINCT FROM pg_catalog.substr(canonical->>'definition_identity_sha256',3) OR envelope_canonical->>'exposure_identity_sha256' IS DISTINCT FROM pg_catalog.substr(canonical->>'exposure_identity_sha256',3) OR envelope_canonical->>'source_asset_identity_sha256' IS DISTINCT FROM pg_catalog.substr(canonical->>'source_asset_identity_sha256',3) OR envelope_canonical->>'occurrence_strategy' IS DISTINCT FROM canonical->>'occurrence_strategy' OR envelope_canonical->>'source_occurrence_fingerprint_sha256' IS DISTINCT FROM pg_catalog.substr(canonical->>'source_occurrence_fingerprint_sha256',3) OR envelope_canonical->>'processability_state' IS DISTINCT FROM canonical->>'processability_state' OR envelope_canonical->>'classification_projection_state' IS DISTINCT FROM canonical->>'classification_projection_state' OR envelope->'classification'->>'projection_state' IS DISTINCT FROM classification->>'projection_state' OR envelope->'classification'->>'evaluation_result' IS DISTINCT FROM classification->>'evaluation_result' OR envelope->'classification'->>'result_contract_version' IS DISTINCT FROM classification->>'result_contract_version' OR envelope->'classification'->>'result_manifest_bytes' IS DISTINCT FROM pg_catalog.substr(classification->>'result_manifest_bytes',3) OR (canonical->>'definition_identity_basis'='STABLE_ID' AND pg_catalog.decode(pg_catalog.substr(canonical->>'definition_identity_sha256',3),'hex')<>pg_catalog.sha256(pg_catalog.convert_to('TIVM/DEFINITION_IDENTITY','UTF8')||pg_catalog.decode('00','hex')||pg_catalog.int2send(1::smallint)||ingestion.lp_utf8_v1(canonical->>'definition_authority_key')||ingestion.lp_utf8_v1(canonical->>'normalized_source_definition_id'))) THEN RAISE EXCEPTION 'canonical envelope/projection mismatch'; END IF;
 IF batch_manifest.manifest_key='QUALYS_SCAN_REPORT_CSV_V1' AND (jsonb_array_length(p_payload->'asset_identifiers') NOT BETWEEN 1 AND 16 OR EXISTS(SELECT 1 FROM jsonb_array_elements(p_payload->'asset_identifiers') x WHERE x->>'identifier_type'<>'IP_ADDRESS' OR x->>'presence_state'<>'PRESENT' OR x->>'normalizer_key'<>'IP_CANONICAL_V1' OR (x->>'normalizer_version')::smallint<>1 OR x->>'identity_strength'<>'CONTEXTUAL')) THEN RAISE EXCEPTION 'asset selector contract mismatch'; END IF;
 SELECT c.canonical_envelope_bytes,m.result_manifest_bytes INTO existing FROM ingestion.staging_canonical_observations c JOIN ingestion.staging_classification_materializations m USING(tenant_id,staging_record_id) WHERE c.tenant_id=p_tenant AND c.staging_record_id=staging; IF FOUND THEN IF existing.canonical_envelope_bytes=pg_catalog.decode(pg_catalog.substr(canonical->>'canonical_envelope_bytes',3),'hex') AND existing.result_manifest_bytes=pg_catalog.decode(pg_catalog.substr(classification->>'result_manifest_bytes',3),'hex') THEN RETURN staging; END IF; RAISE EXCEPTION 'canonical replay conflict'; END IF;
 IF (SELECT count(*) FROM ingestion.staging_canonical_observations WHERE tenant_id=p_tenant AND batch_id=p_batch)>=batch_manifest.expected_record_count THEN RAISE EXCEPTION 'canonical cardinality exceeded'; END IF;
 PERFORM ingestion.internal_insert_fixed_json_v2('ingestion.staging_canonical_observations'::regclass,canonical); FOR item IN SELECT value FROM jsonb_array_elements(p_payload->'asset_identifiers') LOOP IF (item->>'tenant_id')::uuid<>p_tenant OR (item->>'staging_record_id')::uuid<>staging THEN RAISE EXCEPTION 'asset identifier scope mismatch'; END IF; PERFORM ingestion.internal_insert_fixed_json_v2('ingestion.canonical_observation_asset_identifiers'::regclass,item); END LOOP; FOR item IN SELECT value FROM jsonb_array_elements(p_payload->'timestamps') LOOP IF (item->>'tenant_id')::uuid<>p_tenant OR (item->>'staging_record_id')::uuid<>staging THEN RAISE EXCEPTION 'timestamp scope mismatch'; END IF; PERFORM ingestion.internal_insert_fixed_json_v2('ingestion.canonical_observation_source_timestamps'::regclass,item); END LOOP; PERFORM ingestion.internal_insert_fixed_json_v2('ingestion.staging_classification_materializations'::regclass,classification); RETURN staging; END $$;
CREATE FUNCTION ingestion.begin_technical_snapshot_v2(p_tenant uuid,p_batch uuid,p_session_digest bytea,p_payload jsonb) RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$ DECLARE snapshot uuid:=pg_catalog.uuidv7(); expected integer; actor uuid; batch_context record; canonical_count integer; processable_count integer; not_processable_count integer; not_evaluable_count integer; warning_count integer; error_count integer; BEGIN
 IF p_tenant IS DISTINCT FROM iam.current_tenant_id() OR jsonb_typeof(p_payload)<>'object' OR (SELECT array_agg(k ORDER BY k) FROM jsonb_object_keys(p_payload) k)<>ARRAY['canonical_manifest_bytes','canonical_manifest_version','canonical_membership_root_sha256','classification_manifest_bytes','classification_manifest_version','classification_membership_root_sha256','issue_manifest_bytes','issue_manifest_version','issue_membership_root_sha256','normalizer_manifest_sha256','parser_descriptor_sha256','parser_run_id','profile_run_id','snapshot_manifest_bytes','snapshot_manifest_version'] THEN RAISE EXCEPTION 'snapshot begin payload shape mismatch'; END IF; SELECT resolved.principal_id INTO actor FROM iam.resolve_auth_session(p_session_digest) AS resolved; IF actor IS NULL OR NOT EXISTS(SELECT 1 FROM iam.memberships m WHERE m.tenant_id=p_tenant AND m.principal_id=actor AND m.status='ACTIVE') THEN RAISE EXCEPTION 'invalid snapshot actor session'; END IF; PERFORM pg_advisory_xact_lock(ingestion.universal_batch_lock_key_v1(p_tenant,p_batch)); SELECT c.expected_record_count,c.manifest_key,c.manifest_version,c.binding_id,u.binding_version,u.source_contract_descriptor_sha256,m.authority_key,m.authority_registry_version,m.mapping_descriptor_sha256,art.sha256 artifact_sha256 INTO batch_context FROM ingestion.import_batch_universal_contracts c JOIN ingestion.import_batches b ON (b.tenant_id,b.id)=(c.tenant_id,c.batch_id) AND b.state='VALIDATED' JOIN ingestion.ingestion_artifacts art ON (art.tenant_id,art.id)=(b.tenant_id,b.artifact_id) JOIN source.source_contract_universal_bindings u ON u.id=c.binding_id JOIN ingestion.universal_source_manifests m ON (m.manifest_key,m.manifest_version)=(c.manifest_key,c.manifest_version) JOIN ingestion.definition_authority_registry a ON (a.authority_key,a.registry_version)=(m.authority_key,m.authority_registry_version) WHERE c.tenant_id=p_tenant AND c.batch_id=p_batch AND c.canonical_set_state='OPEN' AND c.version_no=1 FOR UPDATE OF c,b; IF NOT FOUND THEN RAISE EXCEPTION 'canonical set not finalizable'; END IF; PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('AUTHORITY',batch_context.authority_key,batch_context.authority_registry_version)); PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('MANIFEST',batch_context.manifest_key,batch_context.manifest_version)); PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('BINDING',batch_context.binding_id::text,batch_context.binding_version)); IF NOT EXISTS(SELECT 1 FROM source.source_contract_universal_bindings u JOIN ingestion.universal_source_manifests m ON (m.manifest_key,m.manifest_version)=(u.manifest_key,u.manifest_version) JOIN ingestion.definition_authority_registry a ON (a.authority_key,a.registry_version)=(m.authority_key,m.authority_registry_version) WHERE u.id=batch_context.binding_id AND u.status='ENABLED' AND m.status='APPROVED' AND a.status='ACTIVE') THEN RAISE EXCEPTION 'catalog is no longer effective'; END IF; expected:=batch_context.expected_record_count;
 IF NOT EXISTS(SELECT 1 FROM ingestion.profile_runs p WHERE p.tenant_id=p_tenant AND p.batch_id=p_batch AND p.id=(p_payload->>'profile_run_id')::uuid AND p.state='SUCCEEDED' AND p.artifact_sha256=batch_context.artifact_sha256) OR NOT EXISTS(SELECT 1 FROM ingestion.parser_runs r WHERE r.tenant_id=p_tenant AND r.batch_id=p_batch AND r.id=(p_payload->>'parser_run_id')::uuid AND r.state='SUCCEEDED' AND r.artifact_sha256=batch_context.artifact_sha256 AND r.total_records=expected) THEN RAISE EXCEPTION 'snapshot compatibility mismatch'; END IF;
 SELECT count(*),count(*) FILTER(WHERE processability_state='PROCESSABLE'),count(*) FILTER(WHERE processability_state='NOT_PROCESSABLE'),count(*) FILTER(WHERE classification_projection_state='NOT_EVALUABLE') INTO canonical_count,processable_count,not_processable_count,not_evaluable_count FROM ingestion.staging_canonical_observations WHERE tenant_id=p_tenant AND batch_id=p_batch; SELECT count(*) FILTER(WHERE severity='WARNING'),count(*) FILTER(WHERE severity='ERROR') INTO warning_count,error_count FROM ingestion.staging_issues WHERE tenant_id=p_tenant AND batch_id=p_batch; IF (SELECT count(*) FROM ingestion.staging_records WHERE tenant_id=p_tenant AND batch_id=p_batch)<>expected OR EXISTS(SELECT 1 FROM ingestion.staging_records WHERE tenant_id=p_tenant AND batch_id=p_batch AND validation_state='PENDING') OR canonical_count<>expected OR (SELECT count(*) FROM ingestion.staging_classification_materializations m JOIN ingestion.staging_canonical_observations c USING(tenant_id,staging_record_id) WHERE c.tenant_id=p_tenant AND c.batch_id=p_batch AND m.evaluation_result='NOT_EVALUATED')<>expected OR EXISTS(SELECT 1 FROM ingestion.staging_canonical_observations c JOIN ingestion.import_batch_universal_contracts b ON (b.tenant_id,b.batch_id)=(c.tenant_id,c.batch_id) WHERE c.tenant_id=p_tenant AND c.batch_id=p_batch AND (c.manifest_key,c.manifest_version) IS DISTINCT FROM (b.manifest_key,b.manifest_version)) THEN RAISE EXCEPTION 'canonical coverage incomplete'; END IF; UPDATE ingestion.import_batch_universal_contracts SET canonical_set_state='SEALED',sealed_at=clock_timestamp(),version_no=2 WHERE tenant_id=p_tenant AND batch_id=p_batch AND version_no=1; IF NOT FOUND THEN RAISE EXCEPTION 'canonical seal conflict'; END IF;
 INSERT INTO ingestion.technical_snapshots_v2(id,tenant_id,batch_id,profile_run_id,parser_run_id,manifest_key,manifest_version,artifact_sha256,source_contract_descriptor_sha256,authority_registry_version,canonical_schema_version,canonicalization_version,parser_descriptor_sha256,mapping_descriptor_sha256,normalizer_manifest_sha256,snapshot_schema_version,membership_chain_version,canonical_manifest_version,canonical_manifest_bytes,canonical_membership_root_sha256,classification_manifest_version,classification_manifest_bytes,classification_membership_root_sha256,issue_manifest_version,issue_manifest_bytes,issue_membership_root_sha256,snapshot_manifest_version,snapshot_manifest_bytes,total_records,canonical_records,processable_records,not_processable_records,not_evaluable_records,classification_not_evaluated_records,warning_count,error_count,state,created_by_principal_id,finalized_at,version_no) VALUES(snapshot,p_tenant,p_batch,(p_payload->>'profile_run_id')::uuid,(p_payload->>'parser_run_id')::uuid,batch_context.manifest_key,batch_context.manifest_version,batch_context.artifact_sha256,batch_context.source_contract_descriptor_sha256,batch_context.authority_registry_version,1,1,pg_catalog.decode(pg_catalog.substr(p_payload->>'parser_descriptor_sha256',3),'hex'),batch_context.mapping_descriptor_sha256,pg_catalog.decode(pg_catalog.substr(p_payload->>'normalizer_manifest_sha256',3),'hex'),2,1,(p_payload->>'canonical_manifest_version')::smallint,pg_catalog.decode(pg_catalog.substr(p_payload->>'canonical_manifest_bytes',3),'hex'),pg_catalog.decode(pg_catalog.substr(p_payload->>'canonical_membership_root_sha256',3),'hex'),(p_payload->>'classification_manifest_version')::smallint,pg_catalog.decode(pg_catalog.substr(p_payload->>'classification_manifest_bytes',3),'hex'),pg_catalog.decode(pg_catalog.substr(p_payload->>'classification_membership_root_sha256',3),'hex'),(p_payload->>'issue_manifest_version')::smallint,pg_catalog.decode(pg_catalog.substr(p_payload->>'issue_manifest_bytes',3),'hex'),pg_catalog.decode(pg_catalog.substr(p_payload->>'issue_membership_root_sha256',3),'hex'),(p_payload->>'snapshot_manifest_version')::smallint,pg_catalog.decode(pg_catalog.substr(p_payload->>'snapshot_manifest_bytes',3),'hex'),expected,canonical_count,processable_count,not_processable_count,not_evaluable_count,canonical_count,warning_count,error_count,'BUILDING',actor,NULL,1); RETURN snapshot; END $$;
CREATE FUNCTION ingestion.canonical_member_bytes_v1(p_tenant uuid,p_staging uuid,p_sequence bigint) RETURNS bytea LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT pg_catalog.decode('5449564d2f534e415053484f545f56322f43414e4f4e4943414c5f4d454d42455200','hex')||pg_catalog.int2send(1::smallint)||pg_catalog.int8send(p_sequence)||pg_catalog.uuid_send(c.staging_record_id)||c.canonical_envelope_sha256||ingestion.lp_utf8_v1(c.processability_state)||CASE WHEN c.definition_identity_sha256 IS NULL THEN pg_catalog.decode('00','hex') ELSE pg_catalog.decode('01','hex')||c.definition_identity_sha256 END||c.exposure_identity_sha256||CASE WHEN c.source_asset_identity_sha256 IS NULL THEN pg_catalog.decode('00','hex') ELSE pg_catalog.decode('01','hex')||c.source_asset_identity_sha256 END||ingestion.lp_utf8_v1(c.occurrence_strategy)||CASE WHEN COALESCE(c.source_occurrence_identity_version,c.source_occurrence_fingerprint_version) IS NULL THEN pg_catalog.decode('00','hex') ELSE pg_catalog.decode('01','hex')||pg_catalog.int2send(COALESCE(c.source_occurrence_identity_version,c.source_occurrence_fingerprint_version)) END||CASE WHEN COALESCE(c.source_occurrence_identity_sha256,c.source_occurrence_fingerprint_sha256) IS NULL THEN pg_catalog.decode('00','hex') ELSE pg_catalog.decode('01','hex')||COALESCE(c.source_occurrence_identity_sha256,c.source_occurrence_fingerprint_sha256) END FROM ingestion.staging_canonical_observations c WHERE c.tenant_id=p_tenant AND c.staging_record_id=p_staging
$$;
CREATE FUNCTION ingestion.classification_member_bytes_v1(p_tenant uuid,p_staging uuid,p_sequence bigint) RETURNS bytea LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT pg_catalog.decode('5449564d2f534e415053484f545f56322f434c415353494649434154494f4e5f4d454d42455200','hex')||pg_catalog.int2send(1::smallint)||pg_catalog.int8send(p_sequence)||pg_catalog.uuid_send(m.staging_record_id)||ingestion.lp_utf8_v1(m.projection_state)||ingestion.lp_utf8_v1(m.evaluation_result)||pg_catalog.int2send(m.result_contract_version)||m.result_manifest_sha256 FROM ingestion.staging_classification_materializations m WHERE m.tenant_id=p_tenant AND m.staging_record_id=p_staging
$$;
CREATE FUNCTION ingestion.issue_member_bytes_v1(p_tenant uuid,p_issue uuid,p_sequence bigint) RETURNS bytea LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT pg_catalog.decode('5449564d2f534e415053484f545f56322f49535355455f4d454d42455200','hex')||pg_catalog.int2send(1::smallint)||pg_catalog.int8send(p_sequence)||pg_catalog.uuid_send(i.id)||ingestion.lp_utf8_v1(i.phase)||ingestion.lp_utf8_v1(i.severity)||ingestion.lp_utf8_v1(i.issue_code)||CASE WHEN i.field_path IS NULL THEN pg_catalog.decode('00','hex') ELSE pg_catalog.decode('01','hex')||ingestion.lp_utf8_v1(i.field_path) END||CASE WHEN i.disposition_effect IS NULL THEN pg_catalog.decode('00','hex') ELSE pg_catalog.decode('01','hex')||ingestion.lp_utf8_v1(i.disposition_effect) END||pg_catalog.sha256(pg_catalog.convert_to(normalize(i.safe_message,NFKC),'UTF8'))||pg_catalog.sha256(pg_catalog.convert_to(i.details::text,'UTF8')) FROM ingestion.staging_issues i WHERE i.tenant_id=p_tenant AND i.id=p_issue
$$;
CREATE FUNCTION ingestion.append_snapshot_v2_record_members(p_tenant uuid,p_snapshot uuid,p_members jsonb) RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$ DECLARE item jsonb; amount integer:=jsonb_array_length(p_members); staging uuid; sequence bigint; BEGIN IF p_tenant IS DISTINCT FROM iam.current_tenant_id() OR jsonb_typeof(p_members)<>'array' OR amount NOT BETWEEN 1 AND 1000 OR NOT EXISTS(SELECT 1 FROM ingestion.technical_snapshots_v2 WHERE tenant_id=p_tenant AND id=p_snapshot AND state='BUILDING') THEN RAISE EXCEPTION 'invalid record member chunk'; END IF; FOR item IN SELECT value FROM jsonb_array_elements(p_members) LOOP IF (SELECT array_agg(k ORDER BY k) FROM jsonb_object_keys(item) k)<>ARRAY['member_sequence','staging_record_id'] THEN RAISE EXCEPTION 'record member payload shape mismatch'; END IF; staging:=(item->>'staging_record_id')::uuid; sequence:=(item->>'member_sequence')::bigint; INSERT INTO ingestion.technical_snapshot_v2_record_members(tenant_id,snapshot_id,member_sequence,staging_record_id,canonical_member_bytes,classification_member_bytes) SELECT p_tenant,p_snapshot,sequence,staging,ingestion.canonical_member_bytes_v1(p_tenant,staging,sequence),ingestion.classification_member_bytes_v1(p_tenant,staging,sequence) FROM ingestion.technical_snapshots_v2 s JOIN ingestion.staging_canonical_observations c ON c.tenant_id=s.tenant_id AND c.batch_id=s.batch_id AND c.staging_record_id=staging JOIN ingestion.staging_records r ON (r.tenant_id,r.id,r.batch_id)=(c.tenant_id,c.staging_record_id,c.batch_id) AND r.record_sequence=sequence JOIN ingestion.staging_classification_materializations m ON (m.tenant_id,m.staging_record_id,m.batch_id)=(c.tenant_id,c.staging_record_id,c.batch_id) WHERE s.tenant_id=p_tenant AND s.id=p_snapshot AND s.state='BUILDING'; IF NOT FOUND THEN RAISE EXCEPTION 'record member scope mismatch'; END IF; END LOOP; RETURN amount; END $$;
CREATE FUNCTION ingestion.append_snapshot_v2_issue_members(p_tenant uuid,p_snapshot uuid,p_members jsonb) RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$ DECLARE item jsonb; amount integer:=jsonb_array_length(p_members); issue uuid; sequence bigint; BEGIN IF p_tenant IS DISTINCT FROM iam.current_tenant_id() OR jsonb_typeof(p_members)<>'array' OR amount NOT BETWEEN 1 AND 1000 OR NOT EXISTS(SELECT 1 FROM ingestion.technical_snapshots_v2 WHERE tenant_id=p_tenant AND id=p_snapshot AND state='BUILDING') THEN RAISE EXCEPTION 'invalid issue member chunk'; END IF; FOR item IN SELECT value FROM jsonb_array_elements(p_members) LOOP IF (SELECT array_agg(k ORDER BY k) FROM jsonb_object_keys(item) k)<>ARRAY['issue_sequence','staging_issue_id'] THEN RAISE EXCEPTION 'issue member payload shape mismatch'; END IF; issue:=(item->>'staging_issue_id')::uuid; sequence:=(item->>'issue_sequence')::bigint; INSERT INTO ingestion.technical_snapshot_v2_issue_members(tenant_id,snapshot_id,issue_sequence,staging_issue_id,issue_member_bytes) SELECT p_tenant,p_snapshot,sequence,issue,ingestion.issue_member_bytes_v1(p_tenant,issue,sequence) FROM ingestion.technical_snapshots_v2 s JOIN ingestion.staging_issues i ON i.tenant_id=s.tenant_id AND i.batch_id=s.batch_id AND i.id=issue WHERE s.tenant_id=p_tenant AND s.id=p_snapshot AND s.state='BUILDING'; IF NOT FOUND THEN RAISE EXCEPTION 'issue member scope mismatch'; END IF; END LOOP; RETURN amount; END $$;
CREATE FUNCTION detection.insert_observation_references_v1(p_tenant uuid,p_observation uuid,p_references jsonb) RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$ DECLARE item jsonb; amount integer:=jsonb_array_length(p_references); BEGIN IF p_tenant IS DISTINCT FROM iam.current_tenant_id() OR jsonb_typeof(p_references)<>'array' OR amount NOT BETWEEN 0 AND 64 OR NOT EXISTS(SELECT 1 FROM detection.observations WHERE tenant_id=p_tenant AND id=p_observation AND provenance_version=2) THEN RAISE EXCEPTION 'invalid observation references'; END IF; FOR item IN SELECT value FROM jsonb_array_elements(p_references) LOOP IF (item->>'tenant_id')::uuid<>p_tenant OR (item->>'observation_id')::uuid<>p_observation THEN RAISE EXCEPTION 'reference scope mismatch'; END IF; PERFORM ingestion.internal_insert_fixed_json_v2('detection.observation_references'::regclass,item); END LOOP; RETURN amount; END $$;
CREATE FUNCTION ingestion.membership_chain_v1(p_domain text,p_snapshot uuid,p_kind text,p_count bigint) RETURNS bytea LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$ DECLARE s bytea; r record; n bigint:=0; b bytea; BEGIN
 IF p_count<0 OR p_count>10000000 OR p_kind NOT IN ('canonical','classification','issues') THEN RAISE EXCEPTION 'invalid chain input'; END IF;
 s:=pg_catalog.sha256(pg_catalog.int4send(pg_catalog.octet_length(pg_catalog.convert_to(p_domain,'UTF8')))||pg_catalog.convert_to(p_domain,'UTF8')||pg_catalog.int2send(1::smallint)||pg_catalog.int8send(p_count));
 IF p_kind IN ('canonical','classification') THEN FOR r IN SELECT member_sequence,canonical_member_bytes,classification_member_bytes FROM ingestion.technical_snapshot_v2_record_members WHERE snapshot_id=p_snapshot ORDER BY member_sequence LOOP n:=n+1; IF r.member_sequence<>n THEN RAISE EXCEPTION 'non-contiguous member sequence'; END IF; b:=CASE WHEN p_kind='canonical' THEN r.canonical_member_bytes ELSE r.classification_member_bytes END; s:=pg_catalog.sha256(s||pg_catalog.int8send(n)||pg_catalog.int4send(pg_catalog.octet_length(b))||pg_catalog.sha256(b)); END LOOP;
 ELSE FOR r IN SELECT issue_sequence,issue_member_bytes FROM ingestion.technical_snapshot_v2_issue_members WHERE snapshot_id=p_snapshot ORDER BY issue_sequence LOOP n:=n+1; IF r.issue_sequence<>n THEN RAISE EXCEPTION 'non-contiguous issue sequence'; END IF; b:=r.issue_member_bytes; s:=pg_catalog.sha256(s||pg_catalog.int8send(n)||pg_catalog.int4send(pg_catalog.octet_length(b))||pg_catalog.sha256(b)); END LOOP; END IF;
 IF n<>p_count THEN RAISE EXCEPTION 'member cardinality mismatch'; END IF; RETURN s; END $$;
CREATE FUNCTION ingestion.complete_technical_snapshot_v2(p_tenant uuid,p_snapshot uuid,p_correlation uuid,p_request_fingerprint_version smallint,p_request_fingerprint bytea,p_expected_batch_contract_version bigint,p_expected_snapshot_version bigint,p_expected_canonical bytea,p_expected_classification bytea,p_expected_issues bytea) RETURNS bytea LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$ DECLARE x ingestion.technical_snapshots_v2; prior ingestion.command_receipts; c bytea; k bytea; i bytea; hc jsonb; hk jsonb; hi jsonb; hs jsonb; issue_count bigint; compatibility bytea; expected bigint; actual_total bigint; actual_processable bigint; actual_not_processable bigint; actual_not_evaluable bigint; actual_warning bigint; actual_error bigint; catalog record; BEGIN
 IF p_tenant IS DISTINCT FROM iam.current_tenant_id() OR p_request_fingerprint_version<>1 OR octet_length(p_request_fingerprint)<>32 THEN RAISE EXCEPTION 'invalid snapshot completion command'; END IF; PERFORM pg_advisory_xact_lock(hashtextextended('TIVM/FINALIZE_TECHNICAL_SNAPSHOT_V2/V1/'||p_tenant::text||'/'||p_correlation::text,0)); SELECT * INTO prior FROM ingestion.command_receipts WHERE tenant_id=p_tenant AND correlation_id=p_correlation; IF FOUND THEN IF prior.command_type<>'FINALIZE_TECHNICAL_SNAPSHOT_V2' OR prior.request_fingerprint<>p_request_fingerprint OR prior.fingerprint_version<>p_request_fingerprint_version OR prior.result_id<>p_snapshot THEN RAISE EXCEPTION 'correlation conflict'; END IF; RETURN (SELECT snapshot_sha256 FROM ingestion.technical_snapshots_v2 WHERE tenant_id=p_tenant AND id=prior.result_id AND state='FINALIZED'); END IF;
 SELECT * INTO x FROM ingestion.technical_snapshots_v2 WHERE tenant_id=p_tenant AND id=p_snapshot FOR UPDATE; IF x.state<>'BUILDING' OR x.version_no<>p_expected_snapshot_version THEN RAISE EXCEPTION 'snapshot lifecycle/version conflict'; END IF; PERFORM pg_advisory_xact_lock(ingestion.universal_batch_lock_key_v1(p_tenant,x.batch_id)); SELECT c.expected_record_count,c.binding_id,u.binding_version,m.authority_key,m.authority_registry_version,m.compatibility_sha256 INTO catalog FROM ingestion.import_batch_universal_contracts c JOIN source.source_contract_universal_bindings u ON u.id=c.binding_id JOIN ingestion.universal_source_manifests m ON (m.manifest_key,m.manifest_version)=(c.manifest_key,c.manifest_version) JOIN ingestion.definition_authority_registry a ON (a.authority_key,a.registry_version)=(m.authority_key,m.authority_registry_version) WHERE c.tenant_id=p_tenant AND c.batch_id=x.batch_id AND c.canonical_set_state='SEALED' AND c.version_no=p_expected_batch_contract_version AND u.status='ENABLED' AND m.status='APPROVED' AND a.status='ACTIVE'; IF NOT FOUND THEN RAISE EXCEPTION 'catalog or batch contract is no longer effective'; END IF; PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('AUTHORITY',catalog.authority_key,catalog.authority_registry_version)); PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('MANIFEST',x.manifest_key,x.manifest_version)); PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('BINDING',catalog.binding_id::text,catalog.binding_version)); IF NOT EXISTS(SELECT 1 FROM source.source_contract_universal_bindings u JOIN ingestion.universal_source_manifests m ON (m.manifest_key,m.manifest_version)=(u.manifest_key,u.manifest_version) JOIN ingestion.definition_authority_registry a ON (a.authority_key,a.registry_version)=(m.authority_key,m.authority_registry_version) WHERE u.id=catalog.binding_id AND u.status='ENABLED' AND m.status='APPROVED' AND a.status='ACTIVE') THEN RAISE EXCEPTION 'catalog or batch contract is no longer effective'; END IF; expected:=catalog.expected_record_count;
 SELECT count(*),count(*) FILTER(WHERE c.processability_state='PROCESSABLE'),count(*) FILTER(WHERE c.processability_state='NOT_PROCESSABLE'),count(*) FILTER(WHERE c.classification_projection_state='NOT_EVALUABLE') INTO actual_total,actual_processable,actual_not_processable,actual_not_evaluable FROM ingestion.staging_canonical_observations c WHERE c.tenant_id=p_tenant AND c.batch_id=x.batch_id; SELECT count(*) FILTER(WHERE severity='WARNING'),count(*) FILTER(WHERE severity='ERROR'),count(*) INTO actual_warning,actual_error,issue_count FROM ingestion.staging_issues WHERE tenant_id=p_tenant AND batch_id=x.batch_id;
 IF actual_total<>expected OR ROW(x.total_records,x.canonical_records,x.processable_records,x.not_processable_records,x.not_evaluable_records,x.classification_not_evaluated_records,x.warning_count,x.error_count) IS DISTINCT FROM ROW(expected::integer,expected::integer,actual_processable::integer,actual_not_processable::integer,actual_not_evaluable::integer,expected::integer,actual_warning::integer,actual_error::integer) THEN RAISE EXCEPTION 'snapshot derived counters mismatch'; END IF;
 IF EXISTS(SELECT 1 FROM ingestion.staging_records s LEFT JOIN ingestion.staging_canonical_observations ca ON (ca.tenant_id,ca.staging_record_id,ca.batch_id)=(s.tenant_id,s.id,s.batch_id) LEFT JOIN ingestion.staging_classification_materializations cl ON (cl.tenant_id,cl.staging_record_id,cl.batch_id)=(s.tenant_id,s.id,s.batch_id) LEFT JOIN ingestion.technical_snapshot_v2_record_members rm ON (rm.tenant_id,rm.snapshot_id,rm.staging_record_id)=(s.tenant_id,p_snapshot,s.id) WHERE s.tenant_id=p_tenant AND s.batch_id=x.batch_id AND (ca.staging_record_id IS NULL OR cl.staging_record_id IS NULL OR rm.staging_record_id IS NULL OR rm.member_sequence<>s.record_sequence)) OR EXISTS(SELECT 1 FROM ingestion.technical_snapshot_v2_record_members rm LEFT JOIN ingestion.staging_canonical_observations ca ON (ca.tenant_id,ca.staging_record_id)=(rm.tenant_id,rm.staging_record_id) LEFT JOIN ingestion.staging_classification_materializations cl ON (cl.tenant_id,cl.staging_record_id)=(rm.tenant_id,rm.staging_record_id) LEFT JOIN ingestion.staging_records s ON (s.tenant_id,s.id)=(rm.tenant_id,rm.staging_record_id) WHERE rm.tenant_id=p_tenant AND rm.snapshot_id=p_snapshot AND (ca.batch_id IS DISTINCT FROM x.batch_id OR cl.batch_id IS DISTINCT FROM x.batch_id OR s.batch_id IS DISTINCT FROM x.batch_id OR rm.member_sequence IS DISTINCT FROM s.record_sequence)) OR (SELECT count(*) FROM ingestion.technical_snapshot_v2_record_members WHERE tenant_id=p_tenant AND snapshot_id=p_snapshot)<>expected THEN RAISE EXCEPTION 'snapshot record coverage mismatch'; END IF;
 IF EXISTS(SELECT 1 FROM ingestion.staging_issues si LEFT JOIN ingestion.technical_snapshot_v2_issue_members im ON (im.tenant_id,im.snapshot_id,im.staging_issue_id)=(si.tenant_id,p_snapshot,si.id) WHERE si.tenant_id=p_tenant AND si.batch_id=x.batch_id AND im.staging_issue_id IS NULL) OR EXISTS(SELECT 1 FROM ingestion.technical_snapshot_v2_issue_members im LEFT JOIN ingestion.staging_issues si ON (si.tenant_id,si.id)=(im.tenant_id,im.staging_issue_id) WHERE im.tenant_id=p_tenant AND im.snapshot_id=p_snapshot AND si.batch_id IS DISTINCT FROM x.batch_id) OR (SELECT count(*) FROM ingestion.technical_snapshot_v2_issue_members WHERE tenant_id=p_tenant AND snapshot_id=p_snapshot)<>issue_count THEN RAISE EXCEPTION 'snapshot issue coverage mismatch'; END IF;
 c:=ingestion.membership_chain_v1('TIVM/SNAPSHOT_V2/CANONICAL_MEMBERS',p_snapshot,'canonical',expected); k:=ingestion.membership_chain_v1('TIVM/SNAPSHOT_V2/CLASSIFICATION_MEMBERS',p_snapshot,'classification',expected); i:=ingestion.membership_chain_v1('TIVM/SNAPSHOT_V2/ISSUE_MEMBERS',p_snapshot,'issues',issue_count); hc:=pg_catalog.convert_from(x.canonical_manifest_bytes,'UTF8')::jsonb; hk:=pg_catalog.convert_from(x.classification_manifest_bytes,'UTF8')::jsonb; hi:=pg_catalog.convert_from(x.issue_manifest_bytes,'UTF8')::jsonb; hs:=pg_catalog.convert_from(x.snapshot_manifest_bytes,'UTF8')::jsonb; compatibility:=catalog.compatibility_sha256;
 IF NOT (hc ?& ARRAY['domain','algorithm','chain_version','member_count','membership_root_sha256','compatibility_sha256']) OR NOT (hk ?& ARRAY['domain','algorithm','chain_version','member_count','membership_root_sha256','compatibility_sha256']) OR NOT (hi ?& ARRAY['domain','algorithm','chain_version','member_count','membership_root_sha256','compatibility_sha256']) OR NOT (hs ?& ARRAY['snapshot_schema_version','canonical_manifest_sha256','classification_manifest_sha256','issue_manifest_sha256','compatibility_sha256']) OR c<>p_expected_canonical OR k<>p_expected_classification OR i<>p_expected_issues OR c<>x.canonical_membership_root_sha256 OR k<>x.classification_membership_root_sha256 OR i<>x.issue_membership_root_sha256 OR hc->>'domain'<>'TIVM/SNAPSHOT_V2/CANONICAL_MEMBERS' OR hk->>'domain'<>'TIVM/SNAPSHOT_V2/CLASSIFICATION_MEMBERS' OR hi->>'domain'<>'TIVM/SNAPSHOT_V2/ISSUE_MEMBERS' OR hc->>'algorithm'<>'SHA-256' OR hk->>'algorithm'<>'SHA-256' OR hi->>'algorithm'<>'SHA-256' OR (hc->>'chain_version')::integer<>1 OR (hk->>'chain_version')::integer<>1 OR (hi->>'chain_version')::integer<>1 OR (hc->>'member_count')::bigint<>expected OR (hk->>'member_count')::bigint<>expected OR (hi->>'member_count')::bigint<>issue_count OR hc->>'membership_root_sha256'<>pg_catalog.encode(c,'hex') OR hk->>'membership_root_sha256'<>pg_catalog.encode(k,'hex') OR hi->>'membership_root_sha256'<>pg_catalog.encode(i,'hex') OR hc->>'compatibility_sha256'<>pg_catalog.encode(compatibility,'hex') OR hk->>'compatibility_sha256'<>pg_catalog.encode(compatibility,'hex') OR hi->>'compatibility_sha256'<>pg_catalog.encode(compatibility,'hex') OR hs->>'compatibility_sha256'<>pg_catalog.encode(compatibility,'hex') OR hs->>'canonical_manifest_sha256'<>pg_catalog.encode(x.canonical_manifest_sha256,'hex') OR hs->>'classification_manifest_sha256'<>pg_catalog.encode(x.classification_manifest_sha256,'hex') OR hs->>'issue_manifest_sha256'<>pg_catalog.encode(x.issue_manifest_sha256,'hex') OR (hs->>'snapshot_schema_version')::integer<>2 THEN RAISE EXCEPTION 'snapshot root/header mismatch'; END IF;
 INSERT INTO ingestion.staging_universal_resolutions(tenant_id,staging_record_id,batch_id,technical_snapshot_v2_id) SELECT ca.tenant_id,ca.staging_record_id,ca.batch_id,p_snapshot FROM ingestion.staging_canonical_observations ca WHERE ca.tenant_id=p_tenant AND ca.batch_id=x.batch_id ORDER BY ca.staging_record_id; UPDATE ingestion.technical_snapshots_v2 SET state='FINALIZED',finalized_at=pg_catalog.clock_timestamp(),version_no=2 WHERE tenant_id=p_tenant AND id=p_snapshot AND state='BUILDING' AND version_no=p_expected_snapshot_version; INSERT INTO ingestion.command_receipts(tenant_id,correlation_id,command_type,request_fingerprint,fingerprint_version,batch_id,result_type,result_status,result_id) VALUES(p_tenant,p_correlation,'FINALIZE_TECHNICAL_SNAPSHOT_V2',p_request_fingerprint,p_request_fingerprint_version,x.batch_id,'TECHNICAL_SNAPSHOT_V2','APPLIED',p_snapshot); RETURN x.snapshot_sha256; END $$;
""")

    tenant_objects = [("ingestion", table) for table in TENANT_TABLES] + [
        ("detection", "observation_references")
    ]
    for schema, table in tenant_objects:
        policy_base = {
            "import_batch_universal_contracts": "batch_univ_contract",
            "staging_canonical_observations": "stg_canon",
            "canonical_observation_asset_identifiers": "canonical_asset_ids",
            "canonical_observation_source_timestamps": "canonical_timestamps",
            "staging_classification_materializations": "stg_class_materialization",
            "staging_universal_resolutions": "stg_univ_resolution",
            "technical_snapshots_v2": "technical_snapshot_v2",
            "technical_snapshot_v2_record_members": "tech_snapshot_record_members",
            "technical_snapshot_v2_issue_members": "tech_snapshot_issue_members",
            "observation_references": "observation_references",
        }[table]
        op.execute(f"ALTER TABLE {schema}.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {schema}.{table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY p_{policy_base}_app ON {schema}.{table} FOR SELECT TO {APP_ROLE} USING(tenant_id=iam.current_tenant_id())"
        )
        op.execute(
            f"CREATE POLICY p_{policy_base}_migrator ON {schema}.{table} TO {MIGRATOR_ROLE} USING(true) WITH CHECK(true)"
        )
        op.execute(f"ALTER TABLE {schema}.{table} OWNER TO {MIGRATOR_ROLE}")
        op.execute(f"REVOKE ALL ON {schema}.{table} FROM PUBLIC,{APP_ROLE}")
        op.execute(f"GRANT SELECT ON {schema}.{table} TO {APP_ROLE}")
    for schema, table in (
        ("ingestion", "definition_authority_registry"),
        ("ingestion", "universal_source_manifests"),
        ("source", "source_contract_universal_bindings"),
        ("ingestion", "universal_catalog_command_receipts"),
        ("ingestion", "universal_catalog_events"),
    ):
        op.execute(f"ALTER TABLE {schema}.{table} OWNER TO {MIGRATOR_ROLE}")
        op.execute(f"REVOKE ALL ON {schema}.{table} FROM PUBLIC,{APP_ROLE}")
    op.execute(
        f"GRANT EXECUTE ON FUNCTION ingestion.lookup_universal_manifest(varchar,smallint),ingestion.initialize_import_batch_universal_v2(uuid,uuid,integer),ingestion.lock_canonical_batch_shared_v1(uuid,uuid),ingestion.insert_canonical_observation_v1(uuid,uuid,jsonb),ingestion.begin_technical_snapshot_v2(uuid,uuid,bytea,jsonb),ingestion.append_snapshot_v2_record_members(uuid,uuid,jsonb),ingestion.append_snapshot_v2_issue_members(uuid,uuid,jsonb),ingestion.complete_technical_snapshot_v2(uuid,uuid,uuid,smallint,bytea,bigint,bigint,bytea,bytea,bytea) TO {APP_ROLE}"
    )
    op.execute(
        "REVOKE ALL ON FUNCTION ingestion.lookup_universal_manifest(varchar,smallint),ingestion.initialize_import_batch_universal_v2(uuid,uuid,integer),ingestion.lock_canonical_batch_shared_v1(uuid,uuid),ingestion.insert_canonical_observation_v1(uuid,uuid,jsonb),ingestion.begin_technical_snapshot_v2(uuid,uuid,bytea,jsonb),ingestion.append_snapshot_v2_record_members(uuid,uuid,jsonb),ingestion.append_snapshot_v2_issue_members(uuid,uuid,jsonb),ingestion.complete_technical_snapshot_v2(uuid,uuid,uuid,smallint,bytea,bigint,bigint,bytea,bytea,bytea),detection.insert_observation_references_v1(uuid,uuid,jsonb),ingestion.internal_insert_fixed_json_v2(regclass,jsonb),ingestion.retire_definition_authority(varchar,smallint,bigint,uuid,bytea,varchar),ingestion.retire_universal_source_manifest(varchar,smallint,bigint,uuid,bytea,varchar),source.disable_source_contract_universal_binding(uuid,bigint,uuid,bytea,varchar),ingestion.reject_append_only_v2(),ingestion.enforce_catalog_lifecycle_v2(),ingestion.enforce_snapshot_v2_lifecycle(),ingestion.enforce_snapshot_v2_atomic_commit(),ingestion.enforce_resolution_v2_lifecycle(),ingestion.enforce_batch_universal_lifecycle_v2(),ingestion.membership_chain_v1(text,uuid,text,bigint),ingestion.canonical_member_bytes_v1(uuid,uuid,bigint),ingestion.classification_member_bytes_v1(uuid,uuid,bigint),ingestion.issue_member_bytes_v1(uuid,uuid,bigint),ingestion.lp_utf8_v1(text),ingestion.universal_catalog_lock_key_v1(text,text,bigint),ingestion.universal_batch_lock_key_v1(uuid,uuid) FROM PUBLIC"
    )


def _trusted_security_patch() -> None:
    op.execute(r"""
CREATE FUNCTION ingestion.canonical_json_text_v1(p_value jsonb) RETURNS text
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT p_value::text
$$;
CREATE FUNCTION ingestion.canonical_json_bytes_v1(p_value jsonb) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT pg_catalog.convert_to(ingestion.canonical_json_text_v1(p_value),'UTF8')
$$;
CREATE OR REPLACE FUNCTION ingestion.insert_canonical_observation_v1(p_tenant uuid,p_batch uuid,p_payload jsonb) RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$ DECLARE
 canonical jsonb:=p_payload->'canonical'; classification jsonb:=p_payload->'classification'; envelope jsonb; envelope_canonical jsonb; canonical_compare jsonb; item jsonb; kv record; expected_value jsonb; staging uuid; batch_manifest record; existing record; definition_hash bytea; exposure_hash bytea; asset_hash bytea; occurrence_hash bytea; validation_hash bytea; BEGIN
 IF p_tenant IS DISTINCT FROM iam.current_tenant_id() OR jsonb_typeof(p_payload)<>'object' OR (SELECT array_agg(k ORDER BY k) FROM jsonb_object_keys(p_payload) k)<>ARRAY['asset_identifiers','canonical','classification','references','timestamps'] OR jsonb_typeof(canonical)<>'object' OR jsonb_typeof(classification)<>'object' OR jsonb_typeof(p_payload->'asset_identifiers')<>'array' OR jsonb_typeof(p_payload->'timestamps')<>'array' OR jsonb_typeof(p_payload->'references')<>'array' THEN RAISE EXCEPTION 'invalid canonical command'; END IF;
 IF canonical ?| ARRAY['canonical_envelope_sha256','semantic_fingerprint_version','semantic_fingerprint_sha256','source_record_fingerprint_version','source_record_fingerprint_sha256','created_at'] THEN RAISE EXCEPTION 'reserved canonical projection'; END IF;
 envelope:=pg_catalog.convert_from(pg_catalog.decode(pg_catalog.substr(canonical->>'canonical_envelope_bytes',3),'hex'),'UTF8')::jsonb; envelope_canonical:=envelope->'canonical';
 IF jsonb_typeof(envelope_canonical)<>'object' OR envelope->'asset_identifiers' IS DISTINCT FROM p_payload->'asset_identifiers' OR envelope->'timestamps' IS DISTINCT FROM p_payload->'timestamps' OR envelope->'classification' IS DISTINCT FROM jsonb_set(classification,'{result_manifest_bytes}',to_jsonb(pg_catalog.substr(classification->>'result_manifest_bytes',3))) OR envelope->'references' IS DISTINCT FROM p_payload->'references' THEN RAISE EXCEPTION 'canonical envelope/projection mismatch'; END IF;
 canonical_compare:=canonical-ARRAY['canonical_envelope_bytes','validation_fingerprint_version','validation_fingerprint_sha256'];
 FOR kv IN SELECT key,value FROM jsonb_each(canonical_compare) LOOP expected_value:=CASE WHEN kv.key IN ('definition_identity_sha256','exposure_identity_sha256','source_asset_identity_sha256','source_occurrence_identity_sha256','source_occurrence_fingerprint_sha256') AND kv.value IS NOT NULL AND kv.value<>'null'::jsonb THEN to_jsonb(pg_catalog.substr(kv.value#>>'{}',3)) ELSE kv.value END; IF envelope_canonical->kv.key IS DISTINCT FROM expected_value THEN RAISE EXCEPTION 'canonical envelope/projection mismatch'; END IF; END LOOP;
 IF (SELECT count(*) FROM jsonb_object_keys(canonical_compare))<>(SELECT count(*) FROM jsonb_object_keys(envelope->'canonical')) THEN RAISE EXCEPTION 'canonical envelope/projection mismatch'; END IF;
 PERFORM ingestion.lock_canonical_batch_shared_v1(p_tenant,p_batch);
 SELECT c.manifest_key,c.manifest_version,c.expected_record_count,c.binding_id,b.source_instance_id,si.namespace,u.binding_version,u.source_contract_id,u.source_contract_family,u.source_contract_version,m.authority_key,m.authority_registry_version,m.definition_kind,m.validation_fingerprint_version,m.source_asset_identity_version,m.occurrence_strategy,m.occurrence_identity_version,m.occurrence_fingerprint_version,m.definition_identity_version,m.exposure_identity_version,m.descriptor_sha256 INTO batch_manifest FROM ingestion.import_batch_universal_contracts c JOIN ingestion.import_batches b ON (b.tenant_id,b.id)=(c.tenant_id,c.batch_id) AND b.state='VALIDATING' JOIN source.source_instances si ON (si.tenant_id,si.id)=(b.tenant_id,b.source_instance_id) AND si.source_contract_id=c.source_contract_id JOIN source.source_contract_universal_bindings u ON u.id=c.binding_id AND u.source_contract_id=c.source_contract_id JOIN ingestion.universal_source_manifests m ON (m.manifest_key,m.manifest_version)=(c.manifest_key,c.manifest_version) JOIN ingestion.definition_authority_registry a ON (a.authority_key,a.registry_version)=(m.authority_key,m.authority_registry_version) WHERE c.tenant_id=p_tenant AND c.batch_id=p_batch AND c.canonical_set_state='OPEN' FOR KEY SHARE OF c,b;
 IF NOT FOUND THEN RAISE EXCEPTION 'universal batch is not canonicalizable'; END IF;
 PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('AUTHORITY',batch_manifest.authority_key,batch_manifest.authority_registry_version)); PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('MANIFEST',batch_manifest.manifest_key,batch_manifest.manifest_version)); PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('BINDING',batch_manifest.binding_id::text,batch_manifest.binding_version));
 IF NOT EXISTS(SELECT 1 FROM source.source_contract_universal_bindings u JOIN ingestion.universal_source_manifests m ON (m.manifest_key,m.manifest_version)=(u.manifest_key,u.manifest_version) JOIN ingestion.definition_authority_registry a ON (a.authority_key,a.registry_version)=(m.authority_key,m.authority_registry_version) WHERE u.id=batch_manifest.binding_id AND u.status='ENABLED' AND m.status='APPROVED' AND a.status='ACTIVE') THEN RAISE EXCEPTION 'universal batch is not canonicalizable'; END IF;
 staging:=(canonical->>'staging_record_id')::uuid;
 IF (canonical->>'tenant_id')::uuid<>p_tenant OR (canonical->>'batch_id')::uuid<>p_batch OR canonical->>'manifest_key'<>batch_manifest.manifest_key OR (canonical->>'manifest_version')::smallint<>batch_manifest.manifest_version OR (canonical->>'source_instance_id')::uuid<>batch_manifest.source_instance_id OR canonical->>'source_namespace'<>batch_manifest.namespace OR canonical->>'definition_authority_key'<>batch_manifest.authority_key OR (canonical->>'authority_registry_version')::smallint<>batch_manifest.authority_registry_version OR canonical->>'definition_kind'<>batch_manifest.definition_kind OR canonical->>'definition_identity_basis'<>'STABLE_ID' OR canonical->>'occurrence_strategy'<>'FINGERPRINT' OR (classification->>'tenant_id')::uuid<>p_tenant OR (classification->>'batch_id')::uuid<>p_batch OR (classification->>'staging_record_id')::uuid<>staging OR classification->>'projection_state'<>canonical->>'classification_projection_state' OR classification->>'evaluation_result'<>'NOT_EVALUATED' OR (classification->>'result_contract_version')::smallint<>1 OR pg_catalog.decode(pg_catalog.substr(classification->>'result_manifest_bytes',3),'hex')<>pg_catalog.convert_to('{"evaluation_result":"NOT_EVALUATED"}','UTF8') OR NOT EXISTS(SELECT 1 FROM ingestion.staging_records s WHERE s.tenant_id=p_tenant AND s.batch_id=p_batch AND s.id=staging AND s.validation_state IN ('VALID','INVALID') FOR UPDATE) THEN RAISE EXCEPTION 'canonical scope mismatch'; END IF;
 IF batch_manifest.manifest_key<>'QUALYS_SCAN_REPORT_CSV_V1' OR batch_manifest.manifest_version<>1 OR jsonb_array_length(p_payload->'asset_identifiers') NOT BETWEEN 1 AND 64 OR EXISTS(SELECT 1 FROM jsonb_array_elements(p_payload->'asset_identifiers') x WHERE x->>'identifier_type' NOT IN ('IP_ADDRESS','FQDN','DNS_NAME','HOSTNAME','NETBIOS') OR (x->>'identifier_type'='IP_ADDRESS' AND (x->>'normalizer_key'<>'IP_CANONICAL_V1' OR x->>'identity_strength'<>'CONTEXTUAL')) OR (x->>'identifier_type'='FQDN' AND (x->>'normalizer_key'<>'DNS_FQDN_V1' OR x->>'identity_strength'<>'CONTEXTUAL')) OR (x->>'identifier_type'='DNS_NAME' AND (x->>'normalizer_key'<>'DNS_NAME_V1' OR x->>'identity_strength'<>'WEAK')) OR (x->>'identifier_type'='HOSTNAME' AND (x->>'normalizer_key'<>'HOSTNAME_V1' OR x->>'identity_strength'<>'WEAK')) OR (x->>'identifier_type'='NETBIOS' AND (x->>'normalizer_key'<>'NETBIOS_CASEFOLD_V1' OR x->>'identity_strength'<>'WEAK')) OR x->>'identifier_namespace' IS NOT NULL) THEN RAISE EXCEPTION 'asset selector contract mismatch'; END IF;
 IF jsonb_array_length(p_payload->'references')>64 OR EXISTS(SELECT 1 FROM jsonb_array_elements(p_payload->'references') r WHERE r->>'reference_type'<>'CVE' OR r->>'normalized_value' !~ '^CVE-[0-9]{4}-[0-9]{4,}$') THEN RAISE EXCEPTION 'reference contract mismatch'; END IF;
 definition_hash:=ingestion.definition_identity_v1(batch_manifest.authority_key,canonical->>'normalized_source_definition_id'); exposure_hash:=ingestion.exposure_identity_v1(canonical); asset_hash:=ingestion.qualys_source_asset_identity_v1(p_payload->'asset_identifiers'); occurrence_hash:=ingestion.qualys_occurrence_fingerprint_v1(batch_manifest.source_instance_id,batch_manifest.namespace,definition_hash,asset_hash,exposure_hash,p_payload->'timestamps'); validation_hash:=ingestion.validation_fingerprint_v1(pg_catalog.decode(pg_catalog.substr(canonical->>'canonical_envelope_bytes',3),'hex'),batch_manifest.descriptor_sha256);
 IF (canonical->>'definition_identity_version')::smallint<>1 OR pg_catalog.decode(pg_catalog.substr(canonical->>'definition_identity_sha256',3),'hex')<>definition_hash OR (canonical->>'exposure_identity_version')::smallint<>1 OR pg_catalog.decode(pg_catalog.substr(canonical->>'exposure_identity_sha256',3),'hex')<>exposure_hash OR (canonical->>'source_asset_identity_version')::smallint<>1 OR pg_catalog.decode(pg_catalog.substr(canonical->>'source_asset_identity_sha256',3),'hex')<>asset_hash OR (canonical->>'source_occurrence_fingerprint_version')::smallint<>1 OR pg_catalog.decode(pg_catalog.substr(canonical->>'source_occurrence_fingerprint_sha256',3),'hex')<>occurrence_hash OR (canonical->>'validation_fingerprint_version')::smallint<>1 OR pg_catalog.decode(pg_catalog.substr(canonical->>'validation_fingerprint_sha256',3),'hex')<>validation_hash THEN RAISE EXCEPTION 'derived canonical identity mismatch'; END IF;
 SELECT c.canonical_envelope_bytes,m.result_manifest_bytes INTO existing FROM ingestion.staging_canonical_observations c JOIN ingestion.staging_classification_materializations m USING(tenant_id,staging_record_id) WHERE c.tenant_id=p_tenant AND c.staging_record_id=staging;
 IF FOUND THEN IF existing.canonical_envelope_bytes=pg_catalog.decode(pg_catalog.substr(canonical->>'canonical_envelope_bytes',3),'hex') AND existing.result_manifest_bytes=pg_catalog.decode(pg_catalog.substr(classification->>'result_manifest_bytes',3),'hex') THEN RETURN staging; END IF; RAISE EXCEPTION 'canonical replay conflict'; END IF;
 IF (SELECT count(*) FROM ingestion.staging_canonical_observations WHERE tenant_id=p_tenant AND batch_id=p_batch)>=batch_manifest.expected_record_count THEN RAISE EXCEPTION 'canonical cardinality exceeded'; END IF;
 PERFORM ingestion.internal_insert_fixed_json_v2('ingestion.staging_canonical_observations'::regclass,canonical);
 FOR item IN SELECT value FROM jsonb_array_elements(p_payload->'asset_identifiers') LOOP IF (item->>'tenant_id')::uuid<>p_tenant OR (item->>'staging_record_id')::uuid<>staging THEN RAISE EXCEPTION 'asset identifier scope mismatch'; END IF; PERFORM ingestion.internal_insert_fixed_json_v2('ingestion.canonical_observation_asset_identifiers'::regclass,item); END LOOP;
 FOR item IN SELECT value FROM jsonb_array_elements(p_payload->'timestamps') LOOP IF (item->>'tenant_id')::uuid<>p_tenant OR (item->>'staging_record_id')::uuid<>staging THEN RAISE EXCEPTION 'timestamp scope mismatch'; END IF; PERFORM ingestion.internal_insert_fixed_json_v2('ingestion.canonical_observation_source_timestamps'::regclass,item); END LOOP;
 PERFORM ingestion.internal_insert_fixed_json_v2('ingestion.staging_classification_materializations'::regclass,classification); RETURN staging; END $$;

CREATE FUNCTION ingestion.finalize_technical_snapshot_v2(p_tenant uuid,p_batch uuid,p_session_digest bytea,p_correlation uuid) RETURNS TABLE(snapshot_id uuid,snapshot_sha256 bytea,replayed boolean) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$ DECLARE
 context record; prior ingestion.command_receipts; actor uuid; profile_id uuid; parser_id uuid; snapshot uuid; canonical_root bytea; classification_root bytea; issue_root bytea; canonical_header bytea; classification_header bytea; issue_header bytea; snapshot_header bytea; request_hash bytea; result_hash bytea; record_count bigint; issue_count bigint; row_item record; member bytea; seq bigint:=0; compatibility bytea; BEGIN
 IF p_tenant IS DISTINCT FROM iam.current_tenant_id() OR octet_length(p_session_digest)<>32 THEN RAISE EXCEPTION 'invalid Snapshot V2 context'; END IF;
 SELECT c.*,b.version_no batch_version,b.state batch_state,u.binding_version,u.source_contract_descriptor_sha256,m.authority_key,m.authority_registry_version,m.descriptor_sha256,m.mapping_descriptor_sha256,m.source_asset_selector_sha256,m.compatibility_sha256,art.sha256 artifact_sha256 INTO context FROM ingestion.import_batch_universal_contracts c JOIN ingestion.import_batches b ON (b.tenant_id,b.id)=(c.tenant_id,c.batch_id) JOIN ingestion.ingestion_artifacts art ON (art.tenant_id,art.id)=(b.tenant_id,b.artifact_id) JOIN source.source_contract_universal_bindings u ON u.id=c.binding_id JOIN ingestion.universal_source_manifests m ON (m.manifest_key,m.manifest_version)=(c.manifest_key,c.manifest_version) WHERE c.tenant_id=p_tenant AND c.batch_id=p_batch;
 IF NOT FOUND THEN RAISE EXCEPTION 'universal batch contract not found'; END IF;
 PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('AUTHORITY',context.authority_key,context.authority_registry_version)); PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('MANIFEST',context.manifest_key,context.manifest_version)); PERFORM pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('BINDING',context.binding_id::text,context.binding_version)); PERFORM pg_advisory_xact_lock(ingestion.universal_batch_lock_key_v1(p_tenant,p_batch));
 PERFORM 1 FROM ingestion.import_batch_universal_contracts c JOIN ingestion.import_batches b ON (b.tenant_id,b.id)=(c.tenant_id,c.batch_id) WHERE c.tenant_id=p_tenant AND c.batch_id=p_batch AND b.state='VALIDATED' AND b.version_no=context.batch_version FOR UPDATE OF c,b; IF NOT FOUND THEN RAISE EXCEPTION 'Snapshot V2 requires VALIDATED batch'; END IF;
 IF NOT EXISTS(SELECT 1 FROM source.source_contract_universal_bindings u JOIN ingestion.universal_source_manifests m ON (m.manifest_key,m.manifest_version)=(u.manifest_key,u.manifest_version) JOIN ingestion.definition_authority_registry a ON (a.authority_key,a.registry_version)=(m.authority_key,m.authority_registry_version) WHERE u.id=context.binding_id AND u.status='ENABLED' AND m.status='APPROVED' AND a.status='ACTIVE') THEN RAISE EXCEPTION 'catalog is no longer effective'; END IF;
 SELECT resolved.principal_id INTO actor FROM iam.resolve_auth_session(p_session_digest) resolved; IF actor IS NULL OR NOT EXISTS(SELECT 1 FROM iam.memberships WHERE tenant_id=p_tenant AND principal_id=actor AND status='ACTIVE') THEN RAISE EXCEPTION 'invalid Snapshot V2 actor'; END IF;
 SELECT id INTO profile_id FROM ingestion.profile_runs WHERE tenant_id=p_tenant AND batch_id=p_batch AND state='SUCCEEDED' AND artifact_sha256=context.artifact_sha256 ORDER BY run_sequence DESC LIMIT 1; SELECT id INTO parser_id FROM ingestion.parser_runs WHERE tenant_id=p_tenant AND batch_id=p_batch AND state='SUCCEEDED' AND artifact_sha256=context.artifact_sha256 AND total_records=context.expected_record_count ORDER BY run_sequence DESC LIMIT 1; IF profile_id IS NULL OR parser_id IS NULL THEN RAISE EXCEPTION 'Snapshot V2 run compatibility mismatch'; END IF;
 SELECT count(*) INTO record_count FROM ingestion.staging_records WHERE tenant_id=p_tenant AND batch_id=p_batch; IF record_count<>context.expected_record_count OR EXISTS(SELECT 1 FROM ingestion.staging_records s LEFT JOIN ingestion.staging_canonical_observations c ON (c.tenant_id,c.staging_record_id,c.batch_id)=(s.tenant_id,s.id,s.batch_id) LEFT JOIN ingestion.staging_classification_materializations k ON (k.tenant_id,k.staging_record_id,k.batch_id)=(s.tenant_id,s.id,s.batch_id) WHERE s.tenant_id=p_tenant AND s.batch_id=p_batch AND (s.validation_state='PENDING' OR c.staging_record_id IS NULL OR k.staging_record_id IS NULL)) OR (SELECT count(*) FROM ingestion.staging_canonical_observations WHERE tenant_id=p_tenant AND batch_id=p_batch)<>record_count OR (SELECT count(*) FROM ingestion.staging_classification_materializations WHERE tenant_id=p_tenant AND batch_id=p_batch)<>record_count OR EXISTS(SELECT 1 FROM ingestion.staging_canonical_observations c FULL JOIN ingestion.staging_classification_materializations k USING(tenant_id,staging_record_id,batch_id) WHERE COALESCE(c.tenant_id,k.tenant_id)=p_tenant AND COALESCE(c.batch_id,k.batch_id)=p_batch AND (c.staging_record_id IS NULL OR k.staging_record_id IS NULL)) THEN RAISE EXCEPTION 'Snapshot V2 canonical coverage mismatch'; END IF;
 canonical_root:=pg_catalog.sha256(ingestion.lp_utf8_v1('TIVM/SNAPSHOT_V2/CANONICAL_MEMBERS')||pg_catalog.int2send(1::smallint)||pg_catalog.int8send(record_count)); classification_root:=pg_catalog.sha256(ingestion.lp_utf8_v1('TIVM/SNAPSHOT_V2/CLASSIFICATION_MEMBERS')||pg_catalog.int2send(1::smallint)||pg_catalog.int8send(record_count));
 FOR row_item IN SELECT s.id,s.record_sequence FROM ingestion.staging_records s WHERE s.tenant_id=p_tenant AND s.batch_id=p_batch ORDER BY s.record_sequence LOOP seq:=seq+1; IF row_item.record_sequence<>seq THEN RAISE EXCEPTION 'Snapshot V2 record sequence gap'; END IF; member:=ingestion.canonical_member_bytes_v1(p_tenant,row_item.id,seq); canonical_root:=pg_catalog.sha256(canonical_root||pg_catalog.int8send(seq)||pg_catalog.int4send(pg_catalog.octet_length(member))||pg_catalog.sha256(member)); member:=ingestion.classification_member_bytes_v1(p_tenant,row_item.id,seq); classification_root:=pg_catalog.sha256(classification_root||pg_catalog.int8send(seq)||pg_catalog.int4send(pg_catalog.octet_length(member))||pg_catalog.sha256(member)); END LOOP;
 SELECT count(*) INTO issue_count FROM ingestion.staging_issues WHERE tenant_id=p_tenant AND batch_id=p_batch; issue_root:=pg_catalog.sha256(ingestion.lp_utf8_v1('TIVM/SNAPSHOT_V2/ISSUE_MEMBERS')||pg_catalog.int2send(1::smallint)||pg_catalog.int8send(issue_count)); seq:=0; FOR row_item IN SELECT id FROM ingestion.staging_issues WHERE tenant_id=p_tenant AND batch_id=p_batch ORDER BY occurred_at,id LOOP seq:=seq+1; member:=ingestion.issue_member_bytes_v1(p_tenant,row_item.id,seq); issue_root:=pg_catalog.sha256(issue_root||pg_catalog.int8send(seq)||pg_catalog.int4send(pg_catalog.octet_length(member))||pg_catalog.sha256(member)); END LOOP;
 compatibility:=context.compatibility_sha256; canonical_header:=ingestion.canonical_json_bytes_v1(jsonb_build_object('algorithm','SHA-256','chain_version',1,'compatibility_sha256',encode(compatibility,'hex'),'domain','TIVM/SNAPSHOT_V2/CANONICAL_MEMBERS','member_count',record_count,'membership_root_sha256',encode(canonical_root,'hex'))); classification_header:=ingestion.canonical_json_bytes_v1(jsonb_build_object('algorithm','SHA-256','chain_version',1,'compatibility_sha256',encode(compatibility,'hex'),'domain','TIVM/SNAPSHOT_V2/CLASSIFICATION_MEMBERS','member_count',record_count,'membership_root_sha256',encode(classification_root,'hex'))); issue_header:=ingestion.canonical_json_bytes_v1(jsonb_build_object('algorithm','SHA-256','chain_version',1,'compatibility_sha256',encode(compatibility,'hex'),'domain','TIVM/SNAPSHOT_V2/ISSUE_MEMBERS','member_count',issue_count,'membership_root_sha256',encode(issue_root,'hex'))); snapshot_header:=ingestion.canonical_json_bytes_v1(jsonb_build_object('canonical_manifest_sha256',encode(sha256(canonical_header),'hex'),'classification_manifest_sha256',encode(sha256(classification_header),'hex'),'compatibility_sha256',encode(compatibility,'hex'),'issue_manifest_sha256',encode(sha256(issue_header),'hex'),'snapshot_schema_version',2));
 request_hash:=pg_catalog.sha256(ingestion.canonical_json_bytes_v1(jsonb_build_object('authority',context.authority_key,'authority_version',context.authority_registry_version,'batch',p_batch,'binding',context.binding_id,'binding_version',context.binding_version,'canonical_root',encode(canonical_root,'hex'),'classification_root',encode(classification_root,'hex'),'command','FINALIZE_TECHNICAL_SNAPSHOT_V2','command_version',1,'correlation',p_correlation,'expected_batch_version',context.batch_version,'expected_batch_contract_version',1,'issue_root',encode(issue_root,'hex'),'manifest',context.manifest_key,'manifest_version',context.manifest_version,'record_count',record_count,'issue_count',issue_count,'source_contract',context.source_contract_id,'tenant',p_tenant,'canonical_header',encode(sha256(canonical_header),'hex'),'classification_header',encode(sha256(classification_header),'hex'),'issue_header',encode(sha256(issue_header),'hex'))));
 PERFORM pg_advisory_xact_lock(hashtextextended('TIVM/FINALIZE_TECHNICAL_SNAPSHOT_V2/V1/'||p_tenant::text||'/'||p_correlation::text,0)); SELECT * INTO prior FROM ingestion.command_receipts WHERE tenant_id=p_tenant AND correlation_id=p_correlation; IF FOUND THEN IF prior.command_type<>'FINALIZE_TECHNICAL_SNAPSHOT_V2' OR prior.request_fingerprint<>request_hash OR prior.fingerprint_version<>1 OR prior.batch_id<>p_batch THEN RAISE EXCEPTION 'snapshot finalization correlation conflict'; END IF; RETURN QUERY SELECT prior.result_id,s.snapshot_sha256,true FROM ingestion.technical_snapshots_v2 s WHERE s.tenant_id=p_tenant AND s.id=prior.result_id AND s.state='FINALIZED'; RETURN; END IF;
 IF context.canonical_set_state<>'OPEN' OR context.version_no<>1 THEN RAISE EXCEPTION 'Snapshot V2 batch lifecycle conflict'; END IF;
 snapshot:=pg_catalog.uuidv7(); INSERT INTO ingestion.technical_snapshots_v2(id,tenant_id,batch_id,profile_run_id,parser_run_id,manifest_key,manifest_version,artifact_sha256,source_contract_descriptor_sha256,authority_registry_version,canonical_schema_version,canonicalization_version,parser_descriptor_sha256,mapping_descriptor_sha256,normalizer_manifest_sha256,snapshot_schema_version,membership_chain_version,canonical_manifest_version,canonical_manifest_bytes,canonical_membership_root_sha256,classification_manifest_version,classification_manifest_bytes,classification_membership_root_sha256,issue_manifest_version,issue_manifest_bytes,issue_membership_root_sha256,snapshot_manifest_version,snapshot_manifest_bytes,total_records,canonical_records,processable_records,not_processable_records,not_evaluable_records,classification_not_evaluated_records,warning_count,error_count,state,created_by_principal_id,version_no) SELECT snapshot,p_tenant,p_batch,profile_id,parser_id,context.manifest_key,context.manifest_version,context.artifact_sha256,context.source_contract_descriptor_sha256,context.authority_registry_version,1,1,context.descriptor_sha256,context.mapping_descriptor_sha256,context.source_asset_selector_sha256,2,1,1,canonical_header,canonical_root,1,classification_header,classification_root,1,issue_header,issue_root,1,snapshot_header,record_count,record_count,count(*) FILTER(WHERE processability_state='PROCESSABLE'),count(*) FILTER(WHERE processability_state='NOT_PROCESSABLE'),count(*) FILTER(WHERE classification_projection_state='NOT_EVALUABLE'),record_count,(SELECT count(*) FROM ingestion.staging_issues WHERE tenant_id=p_tenant AND batch_id=p_batch AND severity='WARNING'),(SELECT count(*) FROM ingestion.staging_issues WHERE tenant_id=p_tenant AND batch_id=p_batch AND severity='ERROR'),'BUILDING',actor,1 FROM ingestion.staging_canonical_observations WHERE tenant_id=p_tenant AND batch_id=p_batch;
 INSERT INTO ingestion.technical_snapshot_v2_record_members(tenant_id,snapshot_id,member_sequence,staging_record_id,canonical_member_bytes,classification_member_bytes) SELECT p_tenant,snapshot,s.record_sequence,s.id,ingestion.canonical_member_bytes_v1(p_tenant,s.id,s.record_sequence),ingestion.classification_member_bytes_v1(p_tenant,s.id,s.record_sequence) FROM ingestion.staging_records s WHERE s.tenant_id=p_tenant AND s.batch_id=p_batch ORDER BY s.record_sequence;
 INSERT INTO ingestion.technical_snapshot_v2_issue_members(tenant_id,snapshot_id,issue_sequence,staging_issue_id,issue_member_bytes) SELECT p_tenant,snapshot,q.issue_sequence,q.id,ingestion.issue_member_bytes_v1(p_tenant,q.id,q.issue_sequence) FROM (SELECT id,row_number() OVER(ORDER BY occurred_at,id) issue_sequence FROM ingestion.staging_issues WHERE tenant_id=p_tenant AND batch_id=p_batch) q;
 UPDATE ingestion.import_batch_universal_contracts SET canonical_set_state='SEALED',sealed_at=clock_timestamp(),version_no=2 WHERE tenant_id=p_tenant AND batch_id=p_batch AND canonical_set_state='OPEN' AND version_no=1;
 INSERT INTO ingestion.staging_universal_resolutions(tenant_id,staging_record_id,batch_id,technical_snapshot_v2_id) SELECT tenant_id,staging_record_id,batch_id,snapshot FROM ingestion.staging_canonical_observations WHERE tenant_id=p_tenant AND batch_id=p_batch;
 UPDATE ingestion.technical_snapshots_v2 SET state='FINALIZED',finalized_at=clock_timestamp(),version_no=2 WHERE tenant_id=p_tenant AND id=snapshot AND state='BUILDING'; result_hash:=pg_catalog.sha256(snapshot_header);
 INSERT INTO ingestion.command_receipts(tenant_id,correlation_id,command_type,request_fingerprint,fingerprint_version,batch_id,result_type,result_status,result_id) VALUES(p_tenant,p_correlation,'FINALIZE_TECHNICAL_SNAPSHOT_V2',request_hash,1,p_batch,'TECHNICAL_SNAPSHOT_V2','APPLIED',snapshot); RETURN QUERY SELECT snapshot,result_hash,false; END $$;
""")
    op.execute(
        f"REVOKE ALL ON FUNCTION ingestion.begin_technical_snapshot_v2(uuid,uuid,bytea,jsonb),ingestion.append_snapshot_v2_record_members(uuid,uuid,jsonb),ingestion.append_snapshot_v2_issue_members(uuid,uuid,jsonb),ingestion.complete_technical_snapshot_v2(uuid,uuid,uuid,smallint,bytea,bigint,bigint,bytea,bytea,bytea) FROM {APP_ROLE}; REVOKE ALL ON FUNCTION ingestion.finalize_technical_snapshot_v2(uuid,uuid,bytea,uuid),ingestion.identity_field_bytes_v1(text,jsonb),ingestion.definition_identity_v1(text,text),ingestion.exposure_identity_v1(jsonb),ingestion.qualys_source_asset_identity_v1(jsonb),ingestion.qualys_occurrence_fingerprint_v1(uuid,text,bytea,bytea,bytea,jsonb),ingestion.validation_fingerprint_v1(bytea,bytea) FROM PUBLIC; GRANT EXECUTE ON FUNCTION ingestion.finalize_technical_snapshot_v2(uuid,uuid,bytea,uuid) TO {APP_ROLE}"
    )


def _final_integrity_patch() -> None:
    op.execute(r"""
CREATE FUNCTION ingestion.jsonb_exact_keys_v1(p_value jsonb,p_keys text[]) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
 SELECT pg_catalog.jsonb_typeof(p_value)='object'
 AND COALESCE((SELECT pg_catalog.array_agg(k ORDER BY k) FROM pg_catalog.jsonb_object_keys(p_value) k),ARRAY[]::text[])
     = (SELECT pg_catalog.array_agg(k ORDER BY k) FROM pg_catalog.unnest(p_keys) k)
$$;

CREATE OR REPLACE FUNCTION ingestion.canonical_json_text_v1(p_value jsonb) RETURNS text
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
DECLARE kind text:=pg_catalog.jsonb_typeof(p_value); result text; item record; first_item boolean:=true; prior_key text;
BEGIN
 IF kind='object' THEN
  result:='{';
  FOR item IN
   SELECT normalize(key,NFKC) normalized_key,value
   FROM pg_catalog.jsonb_each(p_value)
   ORDER BY normalize(key,NFKC) COLLATE "C"
  LOOP
   IF item.normalized_key IS NOT DISTINCT FROM prior_key THEN RAISE EXCEPTION 'duplicate NFKC JSON key'; END IF;
   IF NOT first_item THEN result:=result||','; END IF;
   result:=result||pg_catalog.to_jsonb(item.normalized_key)::text||':'||ingestion.canonical_json_text_v1(item.value);
   first_item:=false; prior_key:=item.normalized_key;
  END LOOP;
  RETURN result||'}';
 ELSIF kind='array' THEN
  result:='[';
  FOR item IN SELECT value FROM pg_catalog.jsonb_array_elements(p_value) WITH ORDINALITY a(value,ordinality) ORDER BY ordinality LOOP
   IF NOT first_item THEN result:=result||','; END IF;
   result:=result||ingestion.canonical_json_text_v1(item.value); first_item:=false;
  END LOOP;
  RETURN result||']';
 ELSIF kind='string' THEN
  RETURN pg_catalog.to_jsonb(normalize(p_value#>>'{}',NFKC))::text;
 ELSIF kind IN ('number','boolean','null') THEN RETURN p_value::text;
 END IF;
 RAISE EXCEPTION 'unsupported canonical JSON kind';
END $$;

CREATE OR REPLACE FUNCTION ingestion.canonical_json_bytes_v1(p_value jsonb) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT pg_catalog.convert_to(ingestion.canonical_json_text_v1(p_value),'UTF8')
$$;

CREATE FUNCTION ingestion.presence_value_shape_v1(p_value jsonb,p_kind text) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
DECLARE state text; value jsonb; numeric_text text;
BEGIN
 IF NOT ingestion.jsonb_exact_keys_v1(p_value,ARRAY['state','value']) THEN RETURN false; END IF;
 state:=p_value->>'state'; value:=p_value->'value';
 IF state NOT IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE') THEN RETURN false; END IF;
 IF state<>'PRESENT' THEN RETURN value='null'::jsonb; END IF;
 IF value='null'::jsonb THEN RETURN false; END IF;
 IF p_kind='text' THEN RETURN pg_catalog.jsonb_typeof(value)='string'; END IF;
 IF p_kind='boolean' THEN RETURN pg_catalog.jsonb_typeof(value)='boolean'; END IF;
 IF p_kind='integer' THEN
  numeric_text:=value::text;
  RETURN pg_catalog.jsonb_typeof(value)='number' AND numeric_text~'^-?[0-9]+$';
 END IF;
 IF p_kind='port' THEN
  numeric_text:=value::text;
  RETURN pg_catalog.jsonb_typeof(value)='number' AND numeric_text~'^[0-9]+$'
   AND numeric_text::numeric BETWEEN 0 AND 65535;
 END IF;
 IF p_kind='object' THEN RETURN pg_catalog.jsonb_typeof(value)='object'; END IF;
 IF p_kind='array' THEN RETURN pg_catalog.jsonb_typeof(value)='array'; END IF;
 IF p_kind='severity' THEN RETURN pg_catalog.jsonb_typeof(value) IN ('string','number')
  AND (pg_catalog.jsonb_typeof(value)<>'number' OR value::text~'^-?[0-9]+$'); END IF;
 RETURN false;
END $$;

CREATE FUNCTION ingestion.source_timestamp_shape_v1(p_value jsonb) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
DECLARE state text; item jsonb;
BEGIN
 IF NOT ingestion.presence_value_shape_v1(p_value,'object') THEN RETURN false; END IF;
 state:=p_value->>'state'; item:=p_value->'value';
 IF state<>'PRESENT' THEN RETURN item='null'::jsonb; END IF;
 IF NOT ingestion.jsonb_exact_keys_v1(item,ARRAY['instant_utc','local_datetime','parser_key','parser_version','precision','raw_value','utc_offset_seconds','zone_basis','zone_name'])
    OR pg_catalog.jsonb_typeof(item->'raw_value')<>'string'
    OR pg_catalog.jsonb_typeof(item->'local_datetime')<>'string'
    OR pg_catalog.jsonb_typeof(item->'zone_basis')<>'string'
    OR pg_catalog.jsonb_typeof(item->'precision')<>'string'
    OR pg_catalog.jsonb_typeof(item->'parser_key')<>'string'
    OR pg_catalog.jsonb_typeof(item->'parser_version')<>'string'
    OR item->>'precision' NOT IN ('DATE','MINUTE','SECOND','MICROSECOND')
    OR item->>'zone_basis' NOT IN ('UNSPECIFIED','EXPLICIT_ZONE','EXPLICIT_OFFSET','CONTRACT_DECLARED')
    OR (item->>'local_datetime')::timestamp IS NULL THEN RETURN false; END IF;
 IF item->>'zone_basis'='UNSPECIFIED' THEN
  RETURN item->'zone_name'='null'::jsonb AND item->'utc_offset_seconds'='null'::jsonb
   AND item->'instant_utc'='null'::jsonb;
 END IF;
 RETURN (item->'zone_name'='null'::jsonb OR pg_catalog.jsonb_typeof(item->'zone_name')='string')
  AND (item->'utc_offset_seconds'='null'::jsonb OR
       (pg_catalog.jsonb_typeof(item->'utc_offset_seconds')='number'
        AND (item->'utc_offset_seconds')::text~'^-?[0-9]+$'))
  AND (item->'instant_utc'='null'::jsonb OR pg_catalog.jsonb_typeof(item->'instant_utc')='string');
EXCEPTION WHEN others THEN RETURN false;
END $$;

CREATE OR REPLACE FUNCTION ingestion.exposure_identity_v1(p_canonical jsonb) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT pg_catalog.sha256(
  pg_catalog.convert_to('TIVM/EXPOSURE_IDENTITY','UTF8')||pg_catalog.decode('00','hex')||pg_catalog.int2send(1::smallint)
  ||ingestion.identity_field_bytes_v1(p_canonical->'port'->>'state',p_canonical->'port'->'value')
  ||ingestion.identity_field_bytes_v1(p_canonical->'transport_protocol'->>'state',p_canonical->'transport_protocol'->'value')
  ||ingestion.identity_field_bytes_v1(p_canonical->'application_service'->>'state',p_canonical->'application_service'->'value')
  ||ingestion.identity_field_bytes_v1(p_canonical->'url'->>'state',p_canonical->'url'->'value')
  ||ingestion.identity_field_bytes_v1(COALESCE(p_canonical->'transport_security'->'value'->'tls_enabled'->>'state','ABSENT'),p_canonical->'transport_security'->'value'->'tls_enabled'->'value')
  ||ingestion.identity_field_bytes_v1(COALESCE(p_canonical->'transport_security'->'value'->'tls_protocol'->>'state','ABSENT'),p_canonical->'transport_security'->'value'->'tls_protocol'->'value')
  ||ingestion.identity_field_bytes_v1(COALESCE(p_canonical->'transport_security'->'value'->'tls_version'->>'state','ABSENT'),p_canonical->'transport_security'->'value'->'tls_version'->'value'))
$$;

CREATE OR REPLACE FUNCTION ingestion.qualys_source_asset_identity_v1(p_identifiers jsonb) RETURNS bytea
LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog AS $$
DECLARE result bytea; item jsonb; amount integer;
BEGIN
 SELECT count(*) INTO amount FROM pg_catalog.jsonb_array_elements(p_identifiers) x
 WHERE x->>'identifier_type'='IP_ADDRESS' AND x->>'presence_state'='PRESENT';
 IF amount NOT BETWEEN 1 AND 16 OR
    (SELECT count(DISTINCT x->>'normalized_value') FROM pg_catalog.jsonb_array_elements(p_identifiers) x
     WHERE x->>'identifier_type'='IP_ADDRESS' AND x->>'presence_state'='PRESENT')<>amount OR
    EXISTS(SELECT 1 FROM pg_catalog.jsonb_array_elements(p_identifiers) x
     WHERE x->>'identifier_type'='IP_ADDRESS' AND
      (x->>'presence_state'<>'PRESENT' OR x->>'namespace' IS NOT NULL
       OR x->>'normalizer_key'<>'IP_CANONICAL_V1' OR (x->>'normalizer_version')::smallint<>1
       OR x->>'identity_strength'<>'CONTEXTUAL' OR x->>'normalized_value' IS NULL
       OR x->>'normalized_value'<>pg_catalog.host((x->>'normalized_value')::inet))) THEN
  RAISE EXCEPTION 'Qualys IP selector mismatch';
 END IF;
 result:=pg_catalog.convert_to('TIVM/SOURCE_ASSET_IDENTITY','UTF8')||pg_catalog.decode('00','hex')
  ||pg_catalog.int2send(1::smallint)||pg_catalog.int2send(1::smallint)
  ||ingestion.lp_utf8_v1('IP_ADDRESS')||ingestion.lp_utf8_v1('PRESENT')||pg_catalog.int2send(amount::smallint);
 FOR item IN SELECT value FROM pg_catalog.jsonb_array_elements(p_identifiers)
  WHERE value->>'identifier_type'='IP_ADDRESS' AND value->>'presence_state'='PRESENT'
  ORDER BY value->>'normalized_value'
 LOOP
  result:=result||pg_catalog.decode('00','hex')||ingestion.lp_utf8_v1('IP_CANONICAL_V1')
   ||pg_catalog.int2send(1::smallint)||ingestion.lp_utf8_v1(item->>'normalized_value');
 END LOOP;
 RETURN pg_catalog.sha256(result);
END $$;

CREATE OR REPLACE FUNCTION ingestion.qualys_occurrence_fingerprint_v1(
 p_source_instance uuid,p_namespace text,p_definition bytea,p_asset bytea,p_exposure bytea,p_timestamps jsonb
) RETURNS bytea LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog AS $$
DECLARE seen jsonb:=p_timestamps->'last_seen_at'; value jsonb; local_value text; occurrence bytea;
BEGIN
 value:=seen->'value';
 IF seen->>'state'<>'PRESENT' OR value IS NULL OR value='null'::jsonb
    OR value->>'zone_basis'<>'UNSPECIFIED' OR value->>'local_datetime' IS NULL
    OR value->>'instant_utc' IS NOT NULL OR value->>'zone_name' IS NOT NULL
    OR value->>'utc_offset_seconds' IS NOT NULL
    OR value->>'parser_key'<>'QUALYS_LOCAL_DATETIME_V1' OR value->>'parser_version'<>'1' THEN
  RAISE EXCEPTION 'Qualys Last Detected contract mismatch';
 END IF;
 local_value:=pg_catalog.to_char((value->>'local_datetime')::timestamp,'YYYY-MM-DD"T"HH24:MI:SS');
 occurrence:=pg_catalog.uuid_send(p_source_instance)||ingestion.lp_utf8_v1(p_namespace)
  ||p_definition||p_asset||p_exposure||ingestion.lp_utf8_v1('PRESENT')
  ||pg_catalog.convert_to(local_value,'UTF8')||pg_catalog.convert_to('UNSPECIFIED','UTF8');
 RETURN pg_catalog.sha256(pg_catalog.convert_to('TIVM/SOURCE_OCCURRENCE_FINGERPRINT','UTF8')
  ||pg_catalog.decode('00','hex')||pg_catalog.int2send(1::smallint)
  ||ingestion.lp_utf8_v1('QUALYS_SCAN_REPORT_CSV_V1')||pg_catalog.int2send(1::smallint)||occurrence);
END $$;

CREATE OR REPLACE FUNCTION ingestion.insert_canonical_observation_v1(
 p_tenant uuid,p_batch uuid,p_payload jsonb
) RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE envelope_bytes bytea; envelope jsonb; provenance jsonb; definition jsonb; exposure jsonb;
 occurrence jsonb; classification jsonb; processability text; staging uuid; context record; locked record;
 staging_row record; existing bytea; definition_hash bytea; exposure_hash bytea; asset_hash bytea;
 occurrence_hash bytea; validation_hash bytea; item jsonb; ts jsonb; ts_value jsonb; ts_pair record;
 ip_count integer; seq integer:=0; definition_id text;
BEGIN
 IF p_tenant IS DISTINCT FROM iam.current_tenant_id()
    OR NOT ingestion.jsonb_exact_keys_v1(p_payload,ARRAY['canonical_envelope_bytes','staging_record_id']) THEN
  RAISE EXCEPTION 'invalid canonical command';
 END IF;
 staging:=(p_payload->>'staging_record_id')::uuid;
 envelope_bytes:=pg_catalog.decode(pg_catalog.substr(p_payload->>'canonical_envelope_bytes',3),'hex');
 IF pg_catalog.octet_length(envelope_bytes) NOT BETWEEN 1 AND 1048576 THEN RAISE EXCEPTION 'canonical envelope size mismatch'; END IF;
 envelope:=pg_catalog.convert_from(envelope_bytes,'UTF8')::jsonb;
 IF envelope_bytes<>ingestion.canonical_json_bytes_v1(envelope)
    OR NOT ingestion.jsonb_exact_keys_v1(envelope,ARRAY['assessment_type','asset_identifiers','classification','definition','evidence','exposure','occurrence','processability','provenance','schema_version'])
    OR (envelope->>'schema_version')::smallint<>1 THEN RAISE EXCEPTION 'noncanonical or invalid envelope'; END IF;
 provenance:=envelope->'provenance'; definition:=envelope->'definition'; exposure:=envelope->'exposure';
 occurrence:=envelope->'occurrence'; classification:=envelope->'classification';
 IF NOT ingestion.jsonb_exact_keys_v1(provenance,ARRAY['artifact_sha256','definition_authority_registry_version','locator','mapping_descriptor_sha256','mapping_version','normalized_schema_version','parser_key','parser_version','raw_record_sha256','record_sequence','source_contract_descriptor_sha256','source_contract_family','source_contract_version','source_instance_id','source_namespace','source_record_fingerprint_sha256','source_record_fingerprint_version','source_tool_key','source_tool_version'])
    OR NOT ingestion.jsonb_exact_keys_v1(definition,ARRAY['cve_ids','definition_authority_key','definition_kind','normalized_technical_severity','reported_severity','source_category','source_definition_id','source_description','source_impact','source_recommendation','source_subcategory','source_type','title'])
    OR NOT ingestion.jsonb_exact_keys_v1(exposure,ARRAY['application_service','port','transport_protocol','transport_security','url'])
    OR NOT ingestion.jsonb_exact_keys_v1(occurrence,ARRAY['first_seen_at','last_fixed_at','last_seen_at','observed_at','source_occurrence_id','source_status','times_detected'])
    OR NOT ingestion.jsonb_exact_keys_v1(classification,ARRAY['evaluation_result','projection_state'])
    OR NOT ingestion.jsonb_exact_keys_v1(envelope->'processability',ARRAY['state']) THEN
  RAISE EXCEPTION 'canonical envelope shape mismatch';
 END IF;
 processability:=envelope->'processability'->>'state';
 IF processability NOT IN ('PROCESSABLE','NOT_PROCESSABLE')
    OR classification->>'evaluation_result'<>'NOT_EVALUATED'
    OR classification->>'projection_state' NOT IN ('EVALUABLE','NOT_EVALUABLE') THEN
  RAISE EXCEPTION 'canonical classification/processability mismatch';
 END IF;
 IF envelope->>'assessment_type' NOT IN ('VULNERABILITY_SCAN','WEB_APPLICATION_SCAN','PENETRATION_TEST','CONFIGURATION_ASSESSMENT')
    OR NOT ingestion.presence_value_shape_v1(provenance->'source_tool_version','text')
    OR NOT ingestion.jsonb_exact_keys_v1(provenance->'locator',ARRAY['entries'])
    OR pg_catalog.jsonb_typeof(provenance->'locator'->'entries')<>'array'
    OR pg_catalog.jsonb_array_length(provenance->'locator'->'entries')>32
    OR EXISTS(SELECT 1 FROM pg_catalog.jsonb_array_elements(provenance->'locator'->'entries') x
      WHERE NOT ingestion.jsonb_exact_keys_v1(x,ARRAY['key','value'])
         OR pg_catalog.jsonb_typeof(x->'key')<>'string'
         OR NOT ingestion.presence_value_shape_v1(x->'value','text'))
    OR NOT ingestion.presence_value_shape_v1(definition->'source_definition_id','text')
    OR NOT ingestion.presence_value_shape_v1(definition->'title','text')
    OR NOT ingestion.presence_value_shape_v1(definition->'source_description','text')
    OR NOT ingestion.presence_value_shape_v1(definition->'source_impact','text')
    OR NOT ingestion.presence_value_shape_v1(definition->'source_recommendation','text')
    OR NOT ingestion.presence_value_shape_v1(definition->'source_category','text')
    OR NOT ingestion.presence_value_shape_v1(definition->'source_subcategory','text')
    OR NOT ingestion.presence_value_shape_v1(definition->'source_type','text')
    OR NOT ingestion.presence_value_shape_v1(definition->'reported_severity','severity')
    OR NOT ingestion.presence_value_shape_v1(definition->'normalized_technical_severity','text')
    OR NOT ingestion.presence_value_shape_v1(definition->'cve_ids','array')
    OR NOT ingestion.presence_value_shape_v1(exposure->'port','port')
    OR NOT ingestion.presence_value_shape_v1(exposure->'transport_protocol','text')
    OR NOT ingestion.presence_value_shape_v1(exposure->'application_service','text')
    OR NOT ingestion.presence_value_shape_v1(exposure->'url','text')
    OR NOT ingestion.presence_value_shape_v1(exposure->'transport_security','object')
    OR NOT ingestion.source_timestamp_shape_v1(occurrence->'observed_at')
    OR NOT ingestion.source_timestamp_shape_v1(occurrence->'first_seen_at')
    OR NOT ingestion.source_timestamp_shape_v1(occurrence->'last_seen_at')
    OR NOT ingestion.source_timestamp_shape_v1(occurrence->'last_fixed_at')
    OR NOT ingestion.presence_value_shape_v1(occurrence->'times_detected','integer')
    OR NOT ingestion.presence_value_shape_v1(occurrence->'source_status','text')
    OR NOT ingestion.presence_value_shape_v1(occurrence->'source_occurrence_id','text')
    OR NOT ingestion.jsonb_exact_keys_v1(envelope->'evidence',ARRAY['evidence_sha256','payload_sanitized','reference','sensitivity_flags','summary_sanitized'])
    OR NOT ingestion.presence_value_shape_v1(envelope->'evidence'->'summary_sanitized','text')
    OR NOT ingestion.presence_value_shape_v1(envelope->'evidence'->'reference','text')
    OR NOT ingestion.jsonb_exact_keys_v1(envelope->'evidence'->'payload_sanitized',ARRAY['entries'])
    OR pg_catalog.jsonb_typeof(envelope->'evidence'->'payload_sanitized'->'entries')<>'array'
    OR pg_catalog.jsonb_array_length(envelope->'evidence'->'payload_sanitized'->'entries')>64
    OR NOT ingestion.jsonb_exact_keys_v1(envelope->'evidence'->'sensitivity_flags',ARRAY['entries'])
    OR pg_catalog.jsonb_typeof(envelope->'evidence'->'sensitivity_flags'->'entries')<>'array'
    OR pg_catalog.jsonb_array_length(envelope->'evidence'->'sensitivity_flags'->'entries')>32
    OR envelope->'evidence'->>'evidence_sha256' !~ '^[0-9a-f]{64}$'
    OR EXISTS(SELECT 1 FROM pg_catalog.jsonb_array_elements(envelope->'evidence'->'payload_sanitized'->'entries') x
      WHERE NOT ingestion.jsonb_exact_keys_v1(x,ARRAY['key','value'])
         OR pg_catalog.jsonb_typeof(x->'key')<>'string'
         OR NOT ingestion.presence_value_shape_v1(x->'value','text'))
    OR EXISTS(SELECT 1 FROM pg_catalog.jsonb_array_elements(envelope->'evidence'->'sensitivity_flags'->'entries') x
      WHERE NOT ingestion.jsonb_exact_keys_v1(x,ARRAY['key','value'])
         OR pg_catalog.jsonb_typeof(x->'key')<>'string'
         OR pg_catalog.jsonb_typeof(x->'value')<>'boolean') THEN
  RAISE EXCEPTION 'canonical typed value shape mismatch';
 END IF;
 IF exposure->'transport_security'->>'state'='PRESENT' THEN
  IF NOT ingestion.jsonb_exact_keys_v1(exposure->'transport_security'->'value',ARRAY['source_indicator','tls_enabled','tls_protocol','tls_version'])
     OR NOT ingestion.presence_value_shape_v1(exposure->'transport_security'->'value'->'source_indicator','text')
     OR NOT ingestion.presence_value_shape_v1(exposure->'transport_security'->'value'->'tls_enabled','boolean')
     OR NOT ingestion.presence_value_shape_v1(exposure->'transport_security'->'value'->'tls_protocol','text')
     OR NOT ingestion.presence_value_shape_v1(exposure->'transport_security'->'value'->'tls_version','text') THEN
   RAISE EXCEPTION 'transport security shape mismatch';
  END IF;
 END IF;
 IF (SELECT pg_catalog.array_agg(x->>'key' ORDER BY ordinality)
       FROM pg_catalog.jsonb_array_elements(provenance->'locator'->'entries') WITH ORDINALITY a(x,ordinality))
       IS DISTINCT FROM
      (SELECT pg_catalog.array_agg(DISTINCT x->>'key' ORDER BY x->>'key')
       FROM pg_catalog.jsonb_array_elements(provenance->'locator'->'entries') x)
    OR (SELECT pg_catalog.array_agg(x->>'key' ORDER BY ordinality)
       FROM pg_catalog.jsonb_array_elements(envelope->'evidence'->'payload_sanitized'->'entries') WITH ORDINALITY a(x,ordinality))
       IS DISTINCT FROM
      (SELECT pg_catalog.array_agg(DISTINCT x->>'key' ORDER BY x->>'key')
       FROM pg_catalog.jsonb_array_elements(envelope->'evidence'->'payload_sanitized'->'entries') x)
    OR (SELECT pg_catalog.array_agg(x->>'key' ORDER BY ordinality)
       FROM pg_catalog.jsonb_array_elements(envelope->'evidence'->'sensitivity_flags'->'entries') WITH ORDINALITY a(x,ordinality))
       IS DISTINCT FROM
      (SELECT pg_catalog.array_agg(DISTINCT x->>'key' ORDER BY x->>'key')
       FROM pg_catalog.jsonb_array_elements(envelope->'evidence'->'sensitivity_flags'->'entries') x) THEN
  RAISE EXCEPTION 'canonical keyed collection order mismatch';
 END IF;
 IF definition->'cve_ids'->>'state'='PRESENT' THEN
  IF pg_catalog.jsonb_array_length(definition->'cve_ids'->'value') NOT BETWEEN 1 AND 64
     OR EXISTS(SELECT 1 FROM pg_catalog.jsonb_array_elements_text(definition->'cve_ids'->'value') c
       WHERE c !~ '^CVE-[0-9]{4}-[0-9]{4,}$')
     OR (SELECT pg_catalog.array_agg(c ORDER BY ordinality) FROM pg_catalog.jsonb_array_elements_text(definition->'cve_ids'->'value') WITH ORDINALITY a(c,ordinality))
        IS DISTINCT FROM
        (SELECT pg_catalog.array_agg(DISTINCT c ORDER BY c) FROM pg_catalog.jsonb_array_elements_text(definition->'cve_ids'->'value') c) THEN
   RAISE EXCEPTION 'CVE collection is not canonical';
  END IF;
 END IF;

 SELECT c.*,b.source_instance_id,si.namespace,u.binding_version,u.source_contract_family,u.source_contract_version,
  u.source_contract_descriptor_sha256,m.authority_key,m.authority_registry_version,m.definition_kind,
  m.source_tool_key,m.parser_key,m.parser_version,m.mapping_version,m.mapping_descriptor_sha256,
  m.descriptor_sha256,m.status manifest_status,a.status authority_status,u.status binding_status,
  art.sha256 artifact_sha256
 INTO context
 FROM ingestion.import_batch_universal_contracts c
 JOIN ingestion.import_batches b ON (b.tenant_id,b.id)=(c.tenant_id,c.batch_id)
 JOIN ingestion.ingestion_artifacts art ON (art.tenant_id,art.id)=(b.tenant_id,b.artifact_id)
 JOIN source.source_instances si ON (si.tenant_id,si.id)=(b.tenant_id,b.source_instance_id)
 JOIN source.source_contract_universal_bindings u ON u.id=c.binding_id
 JOIN ingestion.universal_source_manifests m ON (m.manifest_key,m.manifest_version)=(c.manifest_key,c.manifest_version)
 JOIN ingestion.definition_authority_registry a ON (a.authority_key,a.registry_version)=(m.authority_key,m.authority_registry_version)
 WHERE c.tenant_id=p_tenant AND c.batch_id=p_batch;
 IF NOT FOUND THEN RAISE EXCEPTION 'universal batch is not canonicalizable'; END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('AUTHORITY',context.authority_key,context.authority_registry_version));
 PERFORM pg_catalog.pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('MANIFEST',context.manifest_key,context.manifest_version));
 PERFORM pg_catalog.pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('BINDING',context.binding_id::text,context.binding_version));
 PERFORM pg_catalog.pg_advisory_xact_lock_shared(ingestion.universal_batch_lock_key_v1(p_tenant,p_batch));
 SELECT c.canonical_set_state,c.version_no,b.state INTO locked
 FROM ingestion.import_batch_universal_contracts c JOIN ingestion.import_batches b
  ON (b.tenant_id,b.id)=(c.tenant_id,c.batch_id)
 WHERE c.tenant_id=p_tenant AND c.batch_id=p_batch FOR KEY SHARE OF c,b;
 IF NOT FOUND OR locked.canonical_set_state<>'OPEN' OR locked.state<>'VALIDATING'
    OR NOT EXISTS(SELECT 1 FROM source.source_contract_universal_bindings u
      JOIN ingestion.universal_source_manifests m ON (m.manifest_key,m.manifest_version)=(u.manifest_key,u.manifest_version)
      JOIN ingestion.definition_authority_registry a ON (a.authority_key,a.registry_version)=(m.authority_key,m.authority_registry_version)
      WHERE u.id=context.binding_id AND u.status='ENABLED' AND m.status='APPROVED' AND a.status='ACTIVE') THEN
  RAISE EXCEPTION 'universal batch is not canonicalizable';
 END IF;
 SELECT s.record_sequence,s.raw_record_sha256 INTO staging_row FROM ingestion.staging_records s
 WHERE s.tenant_id=p_tenant AND s.batch_id=p_batch AND s.id=staging
 AND s.validation_state IN ('VALID','INVALID') FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'canonical staging scope mismatch'; END IF;
 IF provenance->>'source_contract_descriptor_sha256' !~ '^[0-9a-f]{64}$'
    OR provenance->>'mapping_descriptor_sha256' !~ '^[0-9a-f]{64}$'
    OR provenance->>'artifact_sha256' !~ '^[0-9a-f]{64}$'
    OR provenance->>'raw_record_sha256' !~ '^[0-9a-f]{64}$'
    OR pg_catalog.jsonb_typeof(provenance->'source_tool_key')<>'string'
    OR pg_catalog.jsonb_typeof(provenance->'source_contract_family')<>'string'
    OR pg_catalog.jsonb_typeof(provenance->'source_contract_version')<>'number'
    OR (provenance->'source_contract_version')::text!~'^[0-9]+$'
    OR pg_catalog.jsonb_typeof(provenance->'mapping_version')<>'number'
    OR (provenance->'mapping_version')::text!~'^[0-9]+$'
    OR pg_catalog.jsonb_typeof(provenance->'normalized_schema_version')<>'number'
    OR (provenance->'normalized_schema_version')::text!~'^[0-9]+$'
    OR pg_catalog.jsonb_typeof(provenance->'definition_authority_registry_version')<>'number'
    OR (provenance->'definition_authority_registry_version')::text!~'^[0-9]+$'
    OR pg_catalog.jsonb_typeof(provenance->'record_sequence')<>'number'
    OR (provenance->'record_sequence')::text!~'^[0-9]+$'
    OR provenance->>'source_tool_key'<>context.source_tool_key
    OR provenance->>'source_contract_family'<>context.source_contract_family
    OR (provenance->>'source_contract_version')::integer<>context.source_contract_version
    OR pg_catalog.decode(provenance->>'source_contract_descriptor_sha256','hex')<>context.source_contract_descriptor_sha256
    OR provenance->>'parser_key'<>context.parser_key OR provenance->>'parser_version'<>context.parser_version
    OR (provenance->>'mapping_version')::integer<>context.mapping_version
    OR pg_catalog.decode(provenance->>'mapping_descriptor_sha256','hex')<>context.mapping_descriptor_sha256
    OR (provenance->>'normalized_schema_version')::smallint<>1
    OR (provenance->>'definition_authority_registry_version')::smallint<>context.authority_registry_version
    OR (provenance->>'source_instance_id')::uuid<>context.source_instance_id
    OR provenance->>'source_namespace'<>context.namespace
    OR pg_catalog.decode(provenance->>'artifact_sha256','hex')<>context.artifact_sha256
    OR pg_catalog.decode(provenance->>'raw_record_sha256','hex')<>staging_row.raw_record_sha256
    OR (provenance->>'record_sequence')::integer<>staging_row.record_sequence
    OR provenance->'source_record_fingerprint_version'<>'null'::jsonb
    OR provenance->'source_record_fingerprint_sha256'<>'null'::jsonb
    OR definition->>'definition_authority_key'<>context.authority_key
    OR definition->>'definition_kind'<>context.definition_kind
    OR (definition->'source_definition_id'->>'state'='PRESENT'
       AND definition->'source_definition_id'->>'value' !~ '^[0-9]+$')
    OR (processability='PROCESSABLE' AND
       (definition->'source_definition_id'->>'state'<>'PRESENT'
        OR definition->'title'->>'state'<>'PRESENT'))
    OR pg_catalog.length(definition->'title'->>'value')>500
    OR pg_catalog.length(COALESCE(definition->'source_description'->>'value',''))>16384
    OR pg_catalog.length(COALESCE(definition->'source_impact'->>'value',''))>16384
    OR pg_catalog.length(COALESCE(definition->'source_recommendation'->>'value',''))>16384
    OR pg_catalog.length(COALESCE(definition->'source_category'->>'value',''))>16384
    OR pg_catalog.length(COALESCE(definition->'source_subcategory'->>'value',''))>16384
    OR pg_catalog.length(COALESCE(definition->'source_type'->>'value',''))>16384
    OR (definition->'reported_severity'->>'state'='PRESENT' AND
       (pg_catalog.jsonb_typeof(definition->'reported_severity'->'value')<>'number'
        OR (definition->'reported_severity'->'value')::text!~'^[1-5]$'))
    OR (definition->'normalized_technical_severity'->>'state'='PRESENT' AND
       definition->'normalized_technical_severity'->>'value' NOT IN ('INFORMATIONAL','LOW','MEDIUM','HIGH','CRITICAL'))
    OR pg_catalog.length(COALESCE(envelope->'evidence'->'summary_sanitized'->>'value',''))>4096
 THEN RAISE EXCEPTION 'canonical provenance mismatch'; END IF;

 IF pg_catalog.jsonb_typeof(envelope->'asset_identifiers')<>'array'
    OR pg_catalog.jsonb_array_length(envelope->'asset_identifiers') NOT BETWEEN 1 AND 64 THEN RAISE EXCEPTION 'asset identifiers mismatch'; END IF;
 FOR item IN SELECT value FROM pg_catalog.jsonb_array_elements(envelope->'asset_identifiers') LOOP
  seq:=seq+1;
  IF NOT ingestion.jsonb_exact_keys_v1(item,ARRAY['identifier_type','identity_strength','namespace','normalized_value','normalizer_key','normalizer_version','presence_state','raw_value','sequence'])
     OR pg_catalog.jsonb_typeof(item->'sequence')<>'number' OR (item->'sequence')::text!~'^[0-9]+$'
     OR (item->>'sequence')::integer<>seq OR item->>'identifier_type' NOT IN ('IP_ADDRESS','FQDN','DNS_NAME','HOSTNAME','NETBIOS')
     OR item->'namespace'<>'null'::jsonb
     OR (item->>'identifier_type'='IP_ADDRESS' AND item->>'identity_strength'<>'CONTEXTUAL')
     OR (item->>'identifier_type'='FQDN' AND item->>'identity_strength'<>'CONTEXTUAL')
     OR (item->>'identifier_type' IN ('DNS_NAME','HOSTNAME','NETBIOS') AND item->>'identity_strength'<>'WEAK')
     OR (item->>'presence_state'='PRESENT' AND
       (pg_catalog.jsonb_typeof(item->'raw_value')<>'string'
       OR pg_catalog.jsonb_typeof(item->'normalized_value')<>'string'
       OR pg_catalog.jsonb_typeof(item->'normalizer_key')<>'string'
       OR pg_catalog.jsonb_typeof(item->'normalizer_version')<>'number'
       OR (item->'normalizer_version')::text!~'^[0-9]+$'
       OR pg_catalog.jsonb_typeof(item->'identity_strength')<>'string'
       OR (item->>'identifier_type'='IP_ADDRESS' AND (item->>'normalizer_key',(item->>'normalizer_version')::integer,item->>'identity_strength') IS DISTINCT FROM ('IP_CANONICAL_V1',1,'CONTEXTUAL'))
       OR (item->>'identifier_type'='FQDN' AND (item->>'normalizer_key',(item->>'normalizer_version')::integer,item->>'identity_strength') IS DISTINCT FROM ('DNS_FQDN_V1',1,'CONTEXTUAL'))
       OR (item->>'identifier_type'='DNS_NAME' AND (item->>'normalizer_key',(item->>'normalizer_version')::integer,item->>'identity_strength') IS DISTINCT FROM ('DNS_NAME_V1',1,'WEAK'))
       OR (item->>'identifier_type'='HOSTNAME' AND (item->>'normalizer_key',(item->>'normalizer_version')::integer,item->>'identity_strength') IS DISTINCT FROM ('HOSTNAME_V1',1,'WEAK'))
       OR (item->>'identifier_type'='NETBIOS' AND (item->>'normalizer_key',(item->>'normalizer_version')::integer,item->>'identity_strength') IS DISTINCT FROM ('NETBIOS_CASEFOLD_V1',1,'WEAK'))))
     OR (item->>'presence_state'<>'PRESENT' AND
       (item->'raw_value'<>'null'::jsonb OR item->'normalized_value'<>'null'::jsonb
        OR item->'normalizer_key'<>'null'::jsonb OR item->'normalizer_version'<>'null'::jsonb))
     OR item->>'presence_state' NOT IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE') THEN RAISE EXCEPTION 'asset identifier descriptor mismatch'; END IF;
 END LOOP;
 IF (SELECT pg_catalog.array_agg(ingestion.canonical_json_text_v1(
        pg_catalog.jsonb_build_array(x->'identifier_type',x->'namespace',x->'normalized_value',x->'raw_value'))
        ORDER BY ordinality)
       FROM pg_catalog.jsonb_array_elements(envelope->'asset_identifiers') WITH ORDINALITY a(x,ordinality))
       IS DISTINCT FROM
      (SELECT pg_catalog.array_agg(DISTINCT ingestion.canonical_json_text_v1(
        pg_catalog.jsonb_build_array(x->'identifier_type',x->'namespace',x->'normalized_value',x->'raw_value'))
        ORDER BY ingestion.canonical_json_text_v1(
        pg_catalog.jsonb_build_array(x->'identifier_type',x->'namespace',x->'normalized_value',x->'raw_value')))
       FROM pg_catalog.jsonb_array_elements(envelope->'asset_identifiers') x) THEN
  RAISE EXCEPTION 'asset identifiers are not unique and canonically ordered';
 END IF;
 SELECT count(*) INTO ip_count FROM pg_catalog.jsonb_array_elements(envelope->'asset_identifiers') x
 WHERE x->>'identifier_type'='IP_ADDRESS' AND x->>'presence_state'='PRESENT';
 definition_id:=CASE WHEN definition->'source_definition_id'->>'state'='PRESENT' THEN definition->'source_definition_id'->>'value' END;
 BEGIN definition_hash:=ingestion.definition_identity_v1(context.authority_key,definition_id); EXCEPTION WHEN others THEN IF processability='PROCESSABLE' THEN RAISE; END IF; END;
 BEGIN exposure_hash:=ingestion.exposure_identity_v1(exposure); EXCEPTION WHEN others THEN IF processability='PROCESSABLE' THEN RAISE; END IF; END;
 BEGIN asset_hash:=ingestion.qualys_source_asset_identity_v1(envelope->'asset_identifiers'); EXCEPTION WHEN others THEN IF processability='PROCESSABLE' THEN RAISE; END IF; END;
 IF processability='PROCESSABLE' THEN
  IF definition_hash IS NULL OR exposure_hash IS NULL OR asset_hash IS NULL THEN RAISE EXCEPTION 'processable identity incomplete'; END IF;
  occurrence_hash:=ingestion.qualys_occurrence_fingerprint_v1(context.source_instance_id,context.namespace,definition_hash,asset_hash,exposure_hash,occurrence);
 ELSIF definition_hash IS NOT NULL AND exposure_hash IS NOT NULL AND asset_hash IS NOT NULL
       AND occurrence->'last_seen_at'->>'state'='PRESENT' THEN
  BEGIN occurrence_hash:=ingestion.qualys_occurrence_fingerprint_v1(context.source_instance_id,context.namespace,definition_hash,asset_hash,exposure_hash,occurrence); EXCEPTION WHEN others THEN occurrence_hash:=NULL; END;
 END IF;
 validation_hash:=ingestion.validation_fingerprint_v1(envelope_bytes,context.descriptor_sha256);
 SELECT canonical_envelope_bytes INTO existing FROM ingestion.staging_canonical_observations
 WHERE tenant_id=p_tenant AND staging_record_id=staging;
 IF FOUND THEN IF existing=envelope_bytes THEN RETURN staging; END IF; RAISE EXCEPTION 'canonical replay conflict'; END IF;
 IF (SELECT count(*) FROM ingestion.staging_canonical_observations WHERE tenant_id=p_tenant AND batch_id=p_batch)>=context.expected_record_count THEN RAISE EXCEPTION 'canonical cardinality exceeded'; END IF;
 INSERT INTO ingestion.staging_canonical_observations(
  tenant_id,staging_record_id,batch_id,schema_version,manifest_key,manifest_version,canonicalization_key,canonicalization_version,
  canonical_envelope_bytes,assessment_type,source_instance_id,source_namespace,definition_authority_key,authority_registry_version,
  definition_kind,normalized_source_definition_id,definition_identity_basis,definition_identity_version,definition_identity_sha256,
  exposure_identity_version,exposure_identity_sha256,source_asset_identity_version,source_asset_identity_sha256,occurrence_strategy,
  source_occurrence_fingerprint_version,source_occurrence_fingerprint_sha256,validation_fingerprint_version,validation_fingerprint_sha256,
  processability_state,classification_projection_state,port_state,port_value,transport_protocol_state,transport_protocol_value,
  application_service_state,application_service_value,url_state,url_value,transport_security_state,transport_indicator_state,
  transport_indicator_value,tls_enabled_state,tls_enabled_value,tls_protocol_state,tls_protocol_value,tls_version_state,tls_version_value)
 VALUES(p_tenant,staging,p_batch,1,context.manifest_key,context.manifest_version,'CANONICAL_SECURITY_OBSERVATION',1,
  envelope_bytes,envelope->>'assessment_type',context.source_instance_id,context.namespace,context.authority_key,context.authority_registry_version,
  context.definition_kind,definition_id,CASE WHEN definition_hash IS NULL THEN 'UNAVAILABLE' ELSE 'STABLE_ID' END,
  CASE WHEN definition_hash IS NULL THEN NULL ELSE 1 END,definition_hash,
  CASE WHEN exposure_hash IS NULL THEN NULL ELSE 1 END,exposure_hash,CASE WHEN asset_hash IS NULL THEN NULL ELSE 1 END,asset_hash,'FINGERPRINT',
  CASE WHEN occurrence_hash IS NULL THEN NULL ELSE 1 END,occurrence_hash,1,validation_hash,processability,classification->>'projection_state',
  exposure->'port'->>'state',CASE WHEN exposure->'port'->>'state'='PRESENT' THEN (exposure->'port'->>'value')::integer END,
  exposure->'transport_protocol'->>'state',CASE WHEN exposure->'transport_protocol'->>'state'='PRESENT' THEN exposure->'transport_protocol'->>'value' END,
  exposure->'application_service'->>'state',CASE WHEN exposure->'application_service'->>'state'='PRESENT' THEN exposure->'application_service'->>'value' END,
  exposure->'url'->>'state',CASE WHEN exposure->'url'->>'state'='PRESENT' THEN exposure->'url'->>'value' END,
  exposure->'transport_security'->>'state',
  COALESCE(exposure->'transport_security'->'value'->'source_indicator'->>'state','ABSENT'),
  CASE WHEN exposure->'transport_security'->'value'->'source_indicator'->>'state'='PRESENT' THEN exposure->'transport_security'->'value'->'source_indicator'->>'value' END,
  COALESCE(exposure->'transport_security'->'value'->'tls_enabled'->>'state','ABSENT'),
  CASE WHEN exposure->'transport_security'->'value'->'tls_enabled'->>'state'='PRESENT' THEN (exposure->'transport_security'->'value'->'tls_enabled'->>'value')::boolean END,
  COALESCE(exposure->'transport_security'->'value'->'tls_protocol'->>'state','ABSENT'),
  CASE WHEN exposure->'transport_security'->'value'->'tls_protocol'->>'state'='PRESENT' THEN exposure->'transport_security'->'value'->'tls_protocol'->>'value' END,
  COALESCE(exposure->'transport_security'->'value'->'tls_version'->>'state','ABSENT'),
  CASE WHEN exposure->'transport_security'->'value'->'tls_version'->>'state'='PRESENT' THEN exposure->'transport_security'->'value'->'tls_version'->>'value' END);
 seq:=0;
 FOR item IN SELECT value FROM pg_catalog.jsonb_array_elements(envelope->'asset_identifiers') LOOP
  seq:=seq+1;
  INSERT INTO ingestion.canonical_observation_asset_identifiers(
   tenant_id,staging_record_id,identifier_sequence,identifier_type,identifier_namespace,presence_state,
   raw_value,normalized_value,normalizer_key,normalizer_version,identity_strength)
  VALUES(p_tenant,staging,seq,item->>'identifier_type',item->>'namespace',item->>'presence_state',
   item->>'raw_value',item->>'normalized_value',item->>'normalizer_key',(item->>'normalizer_version')::smallint,item->>'identity_strength');
 END LOOP;
 FOR ts_pair IN SELECT * FROM (VALUES
  ('OBSERVED_AT','observed_at'),('FIRST_SEEN_AT','first_seen_at'),
  ('LAST_SEEN_AT','last_seen_at'),('LAST_FIXED_AT','last_fixed_at')) v(kind,key_name)
 LOOP
  ts:=occurrence->ts_pair.key_name; ts_value:=ts->'value';
  INSERT INTO ingestion.canonical_observation_source_timestamps(
   tenant_id,staging_record_id,timestamp_kind,presence_state,raw_value,local_datetime,zone_basis,
   zone_name,utc_offset_seconds,instant_utc,precision,parser_key,parser_version)
  VALUES(p_tenant,staging,ts_pair.kind,ts->>'state',ts_value->>'raw_value',
   (ts_value->>'local_datetime')::timestamp,ts_value->>'zone_basis',ts_value->>'zone_name',
   (ts_value->>'utc_offset_seconds')::integer,(ts_value->>'instant_utc')::timestamptz,
   ts_value->>'precision',ts_value->>'parser_key',ts_value->>'parser_version');
 END LOOP;
 INSERT INTO ingestion.staging_classification_materializations(
  tenant_id,staging_record_id,batch_id,projection_state,evaluation_result,result_contract_version,result_manifest_bytes)
 VALUES(p_tenant,staging,p_batch,classification->>'projection_state','NOT_EVALUATED',1,
  pg_catalog.convert_to('{"evaluation_result":"NOT_EVALUATED"}','UTF8'));
 RETURN staging;
END $$;
""")
    op.execute(r"""
CREATE OR REPLACE FUNCTION ingestion.canonical_member_bytes_v1(p_tenant uuid,p_staging uuid,p_sequence bigint)
RETURNS bytea LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT pg_catalog.decode('5449564d2f534e415053484f545f56322f43414e4f4e4943414c5f4d454d42455200','hex')
 ||pg_catalog.int2send(1::smallint)||pg_catalog.int8send(p_sequence)||pg_catalog.uuid_send(c.staging_record_id)
 ||c.canonical_envelope_sha256||ingestion.lp_utf8_v1(c.processability_state)
 ||CASE WHEN c.definition_identity_sha256 IS NULL THEN pg_catalog.decode('00','hex') ELSE pg_catalog.decode('01','hex')||c.definition_identity_sha256 END
 ||CASE WHEN c.exposure_identity_sha256 IS NULL THEN pg_catalog.decode('00','hex') ELSE pg_catalog.decode('01','hex')||c.exposure_identity_sha256 END
 ||CASE WHEN c.source_asset_identity_sha256 IS NULL THEN pg_catalog.decode('00','hex') ELSE pg_catalog.decode('01','hex')||c.source_asset_identity_sha256 END
 ||ingestion.lp_utf8_v1(c.occurrence_strategy)
 ||CASE WHEN COALESCE(c.source_occurrence_identity_version,c.source_occurrence_fingerprint_version) IS NULL THEN pg_catalog.decode('00','hex') ELSE pg_catalog.decode('01','hex')||pg_catalog.int2send(COALESCE(c.source_occurrence_identity_version,c.source_occurrence_fingerprint_version)) END
 ||CASE WHEN COALESCE(c.source_occurrence_identity_sha256,c.source_occurrence_fingerprint_sha256) IS NULL THEN pg_catalog.decode('00','hex') ELSE pg_catalog.decode('01','hex')||COALESCE(c.source_occurrence_identity_sha256,c.source_occurrence_fingerprint_sha256) END
 FROM ingestion.staging_canonical_observations c WHERE c.tenant_id=p_tenant AND c.staging_record_id=p_staging
$$;

CREATE OR REPLACE FUNCTION ingestion.begin_technical_snapshot_v2(p_tenant uuid,p_batch uuid,p_session_digest bytea,p_payload jsonb)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN RAISE EXCEPTION 'disabled internal primitive; use finalize_technical_snapshot_v2'; END $$;

CREATE OR REPLACE FUNCTION ingestion.append_snapshot_v2_record_members(p_tenant uuid,p_snapshot uuid,p_members jsonb)
RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN RAISE EXCEPTION 'disabled internal primitive; use finalize_technical_snapshot_v2'; END $$;

CREATE OR REPLACE FUNCTION ingestion.append_snapshot_v2_issue_members(p_tenant uuid,p_snapshot uuid,p_members jsonb)
RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN RAISE EXCEPTION 'disabled internal primitive; use finalize_technical_snapshot_v2'; END $$;

CREATE OR REPLACE FUNCTION ingestion.complete_technical_snapshot_v2(p_tenant uuid,p_snapshot uuid,p_correlation uuid,p_request_fingerprint_version smallint,p_request_fingerprint bytea,p_expected_batch_contract_version bigint,p_expected_snapshot_version bigint,p_expected_canonical bytea,p_expected_classification bytea,p_expected_issues bytea)
RETURNS bytea LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN RAISE EXCEPTION 'disabled internal primitive; use finalize_technical_snapshot_v2'; END $$;
""")
    op.execute(
        f"REVOKE ALL ON FUNCTION ingestion.lock_canonical_batch_shared_v1(uuid,uuid) FROM {APP_ROLE}; "
        "REVOKE ALL ON FUNCTION ingestion.jsonb_exact_keys_v1(jsonb,text[]),"
        "ingestion.canonical_json_text_v1(jsonb),ingestion.canonical_json_bytes_v1(jsonb),"
        "ingestion.presence_value_shape_v1(jsonb,text),ingestion.source_timestamp_shape_v1(jsonb) "
        "FROM PUBLIC"
    )


def _validate_legacy_extensions() -> None:
    constraints = (
        ("asset.asset_identifiers", "fk_asset_ids_source_instance"),
        ("asset.asset_identifiers", "ck_asset_identifiers_v2_shape"),
        ("finding.findings", "ck_findings_identity_shape"),
        ("finding.findings", "ck_findings_universal_identity"),
        ("detection.observations", "fk_observations_snapshot_v2"),
        ("detection.observations", "fk_observations_canonical_v2"),
        ("detection.observations", "ck_observations_canonical_lineage_v2"),
        ("detection.observations", "ck_observations_provenance_shape_v2"),
        ("ingestion.historical_comparisons", "fk_historical_comparison_snapshot_v2"),
        ("ingestion.historical_comparisons", "ck_historical_comparison_snapshot_shape"),
        (
            "ingestion.historical_comparison_records",
            "ck_historical_record_identity_scheme",
        ),
        (
            "ingestion.historical_comparison_records",
            "fk_historical_comparison_records_candidate",
        ),
        (
            "ingestion.historical_comparison_records",
            "ck_historical_record_candidate_identity",
        ),
        (
            "ingestion.historical_comparison_records",
            "ck_historical_record_v2_replay_lineage",
        ),
        (
            "ingestion.historical_comparison_records",
            "ck_historical_comparison_records_result",
        ),
        (
            "ingestion.historical_comparison_records",
            "ck_historical_comparison_records_result_shape",
        ),
        ("ingestion.staging_issues", "ck_staging_issues_universal_code"),
        ("ingestion.import_approvals", "fk_import_approvals_comparison_scope_v2"),
        ("ingestion.import_approvals", "ck_import_approval_snapshot_shape"),
        (
            "ingestion.import_reconciliations",
            "fk_import_reconciliations_approval_scope_v2",
        ),
        (
            "ingestion.import_reconciliations",
            "ck_import_reconciliation_snapshot_shape",
        ),
    )
    for table, constraint in constraints:
        op.execute(f"ALTER TABLE {table} VALIDATE CONSTRAINT {constraint}")


def _normative_primitives_patch() -> None:
    """Replace the effective 0032 primitives with the frozen D2/D3 contracts."""
    op.execute(r"""
CREATE FUNCTION ingestion.uint16_be_v1(p_value integer) RETURNS bytea
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
BEGIN
 IF p_value NOT BETWEEN 0 AND 65535 THEN RAISE EXCEPTION 'uint16 out of range'; END IF;
 RETURN pg_catalog.decode(pg_catalog.lpad(pg_catalog.to_hex(p_value),4,'0'),'hex');
END $$;

CREATE FUNCTION ingestion.utf16_sort_key_v1(p_value text) RETURNS bytea
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
DECLARE result bytea:=''::bytea; character text; codepoint integer; scalar integer;
BEGIN
 IF pg_catalog.octet_length(pg_catalog.convert_to(p_value,'UTF8'))>16384 THEN
  RAISE EXCEPTION 'canonical JSON string limit exceeded';
 END IF;
 FOR character IN SELECT part FROM pg_catalog.regexp_split_to_table(p_value,'') AS split(part) LOOP
  codepoint:=pg_catalog.ascii(character);
  IF codepoint<=65535 THEN
   result:=result||ingestion.uint16_be_v1(codepoint);
  ELSE
   scalar:=codepoint-65536;
   result:=result||ingestion.uint16_be_v1(55296+(scalar>>10))
    ||ingestion.uint16_be_v1(56320+(scalar&1023));
  END IF;
 END LOOP;
 RETURN result;
END $$;

CREATE FUNCTION ingestion.canonical_json_text_internal_v1(p_value jsonb,p_depth integer)
RETURNS text LANGUAGE plpgsql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
DECLARE kind text:=pg_catalog.jsonb_typeof(p_value); result text; item record; first_item boolean:=true;
BEGIN
 IF p_depth>16 THEN RAISE EXCEPTION 'canonical JSON depth limit exceeded'; END IF;
 IF kind='object' THEN
  IF (SELECT pg_catalog.count(*) FROM pg_catalog.jsonb_object_keys(p_value))>256 THEN RAISE EXCEPTION 'canonical JSON key limit exceeded'; END IF;
  result:='{';
  FOR item IN SELECT key,value FROM pg_catalog.jsonb_each(p_value)
              ORDER BY ingestion.utf16_sort_key_v1(key) LOOP
   IF pg_catalog.octet_length(pg_catalog.convert_to(item.key,'UTF8'))>16384 THEN
    RAISE EXCEPTION 'canonical JSON key limit exceeded';
   END IF;
   IF NOT first_item THEN result:=result||','; END IF;
   result:=result||pg_catalog.to_jsonb(item.key)::text||':'
    ||ingestion.canonical_json_text_internal_v1(item.value,p_depth+1);
   first_item:=false;
  END LOOP;
  RETURN result||'}';
 ELSIF kind='array' THEN
  IF pg_catalog.jsonb_array_length(p_value)>64 THEN RAISE EXCEPTION 'canonical JSON array limit exceeded'; END IF;
  result:='[';
  FOR item IN SELECT value FROM pg_catalog.jsonb_array_elements(p_value) WITH ORDINALITY a(value,ordinality)
              ORDER BY ordinality LOOP
   IF NOT first_item THEN result:=result||','; END IF;
   result:=result||ingestion.canonical_json_text_internal_v1(item.value,p_depth+1);
   first_item:=false;
  END LOOP;
  RETURN result||']';
 ELSIF kind='string' THEN
  IF pg_catalog.octet_length(pg_catalog.convert_to(p_value#>>'{}','UTF8'))>16384 THEN
   RAISE EXCEPTION 'canonical JSON string limit exceeded';
  END IF;
  RETURN pg_catalog.to_jsonb(p_value#>>'{}')::text;
 ELSIF kind='number' THEN
  IF p_value::text!~'^-?(0|[1-9][0-9]*)$' OR (p_value#>>'{}')::numeric NOT BETWEEN -9007199254740991 AND 9007199254740991 THEN
   RAISE EXCEPTION 'canonical JSON admits only normative integers';
  END IF;
  RETURN p_value::text;
 ELSIF kind='boolean' THEN RETURN p_value::text;
 ELSIF kind='null' THEN RAISE EXCEPTION 'generic JSON null is forbidden';
 END IF;
 RAISE EXCEPTION 'unsupported canonical JSON kind';
END $$;

CREATE OR REPLACE FUNCTION ingestion.canonical_json_text_v1(p_value jsonb) RETURNS text
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT ingestion.canonical_json_text_internal_v1(p_value,0)
$$;

CREATE OR REPLACE FUNCTION ingestion.canonical_json_bytes_v1(p_value jsonb) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT pg_catalog.convert_to(ingestion.canonical_json_text_internal_v1(p_value,0),'UTF8')
$$;

CREATE OR REPLACE FUNCTION ingestion.presence_value_shape_v1(p_value jsonb,p_kind text) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
DECLARE state text; value jsonb; number_text text;
BEGIN
 IF pg_catalog.jsonb_typeof(p_value)<>'object' THEN RETURN false; END IF;
 state:=p_value->>'state';
 IF state NOT IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE') THEN RETURN false; END IF;
 IF state<>'PRESENT' THEN RETURN ingestion.jsonb_exact_keys_v1(p_value,ARRAY['state']); END IF;
 IF NOT ingestion.jsonb_exact_keys_v1(p_value,ARRAY['state','value']) THEN RETURN false; END IF;
 value:=p_value->'value';
 IF p_kind='text' THEN RETURN pg_catalog.jsonb_typeof(value)='string'; END IF;
 IF p_kind='boolean' THEN RETURN pg_catalog.jsonb_typeof(value)='boolean'; END IF;
 IF p_kind IN ('integer','port') THEN
  number_text:=value::text;
  RETURN pg_catalog.jsonb_typeof(value)='number' AND number_text~'^-?(0|[1-9][0-9]*)$'
   AND (p_kind<>'port' OR number_text::numeric BETWEEN 0 AND 65535);
 END IF;
 IF p_kind='object' THEN RETURN pg_catalog.jsonb_typeof(value)='object'; END IF;
 IF p_kind='array' THEN RETURN pg_catalog.jsonb_typeof(value)='array'; END IF;
 RETURN false;
END $$;

CREATE FUNCTION ingestion.normative_timestamp_shape_v1(p_value jsonb) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
DECLARE item jsonb; basis text;
BEGIN
 IF NOT ingestion.presence_value_shape_v1(p_value,'object') THEN RETURN false; END IF;
 IF p_value->>'state'<>'PRESENT' THEN RETURN true; END IF;
 item:=p_value->'value'; basis:=item->>'zone_basis';
 RETURN ingestion.jsonb_exact_keys_v1(item,ARRAY['instant_utc','local_datetime','offset','precision','source_text_sha256','zone_basis','zone_name'])
  AND pg_catalog.jsonb_typeof(item->'local_datetime')='string'
  AND item->>'precision' IN ('DATE','MINUTE','SECOND','MICROSECOND')
  AND basis IN ('UNSPECIFIED','EXPLICIT_ZONE','EXPLICIT_OFFSET','CONTRACT_DECLARED')
  AND ingestion.presence_value_shape_v1(item->'offset','text')
  AND ingestion.presence_value_shape_v1(item->'zone_name','text')
  AND ingestion.presence_value_shape_v1(item->'instant_utc','text')
  AND ingestion.presence_value_shape_v1(item->'source_text_sha256','text')
  AND (item->'source_text_sha256'->>'state'<>'PRESENT' OR item->'source_text_sha256'->>'value'~'^[0-9a-f]{64}$')
  AND ((item->>'precision'='DATE' AND item->>'local_datetime'~'^[0-9]{4}-[0-9]{2}-[0-9]{2}$')
    OR (item->>'precision'='MINUTE' AND item->>'local_datetime'~'^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}$')
    OR (item->>'precision'='SECOND' AND item->>'local_datetime'~'^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}$')
    OR (item->>'precision'='MICROSECOND' AND item->>'local_datetime'~'^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{1,6}$'))
  AND ((basis='UNSPECIFIED' AND (item->'offset'->>'state',item->'zone_name'->>'state',item->'instant_utc'->>'state')=('ABSENT','ABSENT','ABSENT'))
    OR (basis='EXPLICIT_OFFSET' AND (item->'offset'->>'state',item->'zone_name'->>'state',item->'instant_utc'->>'state')=('PRESENT','ABSENT','PRESENT'))
    OR (basis='EXPLICIT_ZONE' AND item->'zone_name'->>'state'='PRESENT' AND item->'instant_utc'->>'state'='PRESENT')
    OR (basis='CONTRACT_DECLARED' AND item->'instant_utc'->>'state'='PRESENT' AND (item->'offset'->>'state'='PRESENT' OR item->'zone_name'->>'state'='PRESENT')));
END $$;

CREATE FUNCTION ingestion.identity_field_bytes_v1(
 p_field_name text,p_state text,p_value jsonb,p_codec text,p_empty_equals_absent boolean DEFAULT false
) RETURNS bytea LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog AS $$
DECLARE token bytea; value_bytes bytea:=''::bytea; number_value integer;
BEGIN
 IF p_state='INVALID' OR p_state NOT IN ('ABSENT','EMPTY','PRESENT','NOT_APPLICABLE') THEN
  RAISE EXCEPTION 'INVALID never participates in identity';
 END IF;
 token:=CASE WHEN p_empty_equals_absent AND p_state IN ('ABSENT','EMPTY') THEN pg_catalog.decode('06','hex')
             WHEN p_state='PRESENT' THEN pg_catalog.decode('01','hex')
             WHEN p_state='EMPTY' THEN pg_catalog.decode('02','hex')
             WHEN p_state='ABSENT' THEN pg_catalog.decode('03','hex')
             ELSE pg_catalog.decode('05','hex') END;
 IF p_state='PRESENT' THEN
  IF p_value IS NULL OR p_value='null'::jsonb THEN RAISE EXCEPTION 'PRESENT identity field lacks value'; END IF;
  IF p_codec='UTF8_STRING' THEN
   IF pg_catalog.jsonb_typeof(p_value)<>'string' THEN RAISE EXCEPTION 'invalid UTF8_STRING identity value'; END IF;
   value_bytes:=pg_catalog.convert_to(p_value#>>'{}','UTF8');
  ELSIF p_codec='ENUM' THEN
   IF pg_catalog.jsonb_typeof(p_value)<>'string' OR (p_value#>>'{}')!~'^[[:ascii:]]+$' THEN RAISE EXCEPTION 'invalid ENUM identity value'; END IF;
   value_bytes:=pg_catalog.convert_to(p_value#>>'{}','UTF8');
  ELSIF p_codec='BOOLEAN' THEN
   IF pg_catalog.jsonb_typeof(p_value)<>'boolean' THEN RAISE EXCEPTION 'invalid BOOLEAN identity value'; END IF;
   value_bytes:=CASE WHEN (p_value#>>'{}')::boolean THEN pg_catalog.decode('01','hex') ELSE pg_catalog.decode('00','hex') END;
  ELSIF p_codec='UINT16' THEN
   IF pg_catalog.jsonb_typeof(p_value)<>'number' OR p_value::text!~'^[0-9]+$' THEN RAISE EXCEPTION 'invalid UINT16 identity value'; END IF;
   number_value:=(p_value#>>'{}')::integer; value_bytes:=ingestion.uint16_be_v1(number_value);
  ELSE RAISE EXCEPTION 'unsupported identity codec'; END IF;
 ELSE
  IF p_value IS NOT NULL AND p_value<>'null'::jsonb THEN RAISE EXCEPTION 'non-PRESENT identity field has value'; END IF;
 END IF;
 RETURN ingestion.lp_utf8_v1(p_field_name)||token||pg_catalog.int4send(pg_catalog.octet_length(value_bytes))||value_bytes;
END $$;

CREATE OR REPLACE FUNCTION ingestion.exposure_identity_v1(p_canonical jsonb) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT pg_catalog.sha256(pg_catalog.convert_to('TIVM/EXPOSURE_IDENTITY','UTF8')||pg_catalog.decode('00','hex')||ingestion.uint16_be_v1(1)
  ||ingestion.identity_field_bytes_v1('port',p_canonical->'port'->>'state',p_canonical->'port'->'value','UINT16',true)
  ||ingestion.identity_field_bytes_v1('transport_protocol',p_canonical->'transport_protocol'->>'state',p_canonical->'transport_protocol'->'value','UTF8_STRING',true)
  ||ingestion.identity_field_bytes_v1('application_service',p_canonical->'application_service'->>'state',p_canonical->'application_service'->'value','UTF8_STRING',true)
  ||ingestion.identity_field_bytes_v1('url',p_canonical->'url'->>'state',p_canonical->'url'->'value','UTF8_STRING',true)
  ||ingestion.identity_field_bytes_v1('tls_enabled',p_canonical->'transport_security'->'tls_enabled'->>'state',p_canonical->'transport_security'->'tls_enabled'->'value','BOOLEAN',true)
  ||ingestion.identity_field_bytes_v1('protocol_name',p_canonical->'transport_security'->'protocol_name'->>'state',p_canonical->'transport_security'->'protocol_name'->'value','UTF8_STRING',true)
  ||ingestion.identity_field_bytes_v1('protocol_version',p_canonical->'transport_security'->'protocol_version'->>'state',p_canonical->'transport_security'->'protocol_version'->'value','UTF8_STRING',true))
$$;

CREATE OR REPLACE FUNCTION ingestion.qualys_source_asset_identity_v1(p_identifiers jsonb) RETURNS bytea
LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog AS $$
DECLARE result bytea; selector jsonb; selected text; value_entry bytea; amount integer;
BEGIN
 IF pg_catalog.jsonb_typeof(p_identifiers)<>'array' OR pg_catalog.jsonb_array_length(p_identifiers)<>1 THEN
  RAISE EXCEPTION 'source asset selectors do not match manifest';
 END IF;
 selector:=p_identifiers->0; amount:=pg_catalog.jsonb_array_length(selector->'selected_values');
 IF selector->>'identifier_type'<>'IP_ADDRESS' OR selector->>'identity_presence_state'<>'PRESENT'
    OR selector->>'selector_key'<>'QUALYS_IP' OR (selector->>'selector_sequence')::integer<>1
    OR amount NOT BETWEEN 1 AND 16
    OR (SELECT count(DISTINCT value) FROM pg_catalog.jsonb_array_elements_text(selector->'selected_values') value)<>amount THEN
  RAISE EXCEPTION 'Qualys IP selector mismatch';
 END IF;
 result:=pg_catalog.convert_to('TIVM/SOURCE_ASSET_IDENTITY','UTF8')||pg_catalog.decode('00','hex')
  ||ingestion.uint16_be_v1(1)||ingestion.uint16_be_v1(1)||ingestion.lp_utf8_v1('IP_ADDRESS')
  ||pg_catalog.decode('01','hex')||ingestion.uint16_be_v1(amount);
 FOR selected IN SELECT value FROM pg_catalog.jsonb_array_elements_text(selector->'selected_values') value
 LOOP
  IF selected<>pg_catalog.host(selected::inet) THEN RAISE EXCEPTION 'noncanonical IP selector'; END IF;
 END LOOP;
 FOR value_entry IN
  SELECT encoded.entry_bytes FROM (
   SELECT pg_catalog.decode('00','hex')||ingestion.lp_utf8_v1('IP_CANONICAL_V1')
    ||ingestion.uint16_be_v1(1)||ingestion.lp_utf8_v1(value) entry_bytes
   FROM pg_catalog.jsonb_array_elements_text(selector->'selected_values') value
  ) encoded ORDER BY encoded.entry_bytes
 LOOP
  result:=result||value_entry;
 END LOOP;
 RETURN pg_catalog.sha256(result);
END $$;

CREATE OR REPLACE FUNCTION ingestion.qualys_occurrence_fingerprint_v1(
 p_source_instance uuid,p_namespace text,p_definition bytea,p_asset bytea,p_exposure bytea,p_timestamps jsonb
) RETURNS bytea LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog AS $$
DECLARE seen jsonb:=p_timestamps->'last_seen_at'; value jsonb; local_value text; occurrence_bytes bytea;
BEGIN
 value:=seen->'value';
 IF seen->>'state'<>'PRESENT' OR value->>'zone_basis'<>'UNSPECIFIED'
    OR value->'instant_utc'->>'state'<>'ABSENT' OR value->'zone_name'->>'state'<>'ABSENT'
    OR value->'offset'->>'state'<>'ABSENT' THEN RAISE EXCEPTION 'Qualys Last Detected contract mismatch'; END IF;
 local_value:=value->>'local_datetime';
 occurrence_bytes:=pg_catalog.uuid_send(p_source_instance)||ingestion.lp_utf8_v1(p_namespace)
  ||p_definition||p_asset||p_exposure||pg_catalog.decode('01','hex')
  ||ingestion.lp_utf8_v1(local_value)||ingestion.lp_utf8_v1('UNSPECIFIED');
 RETURN pg_catalog.sha256(pg_catalog.convert_to('TIVM/SOURCE_OCCURRENCE_FINGERPRINT','UTF8')
  ||pg_catalog.decode('00','hex')||ingestion.uint16_be_v1(1)
  ||ingestion.lp_utf8_v1('QUALYS_SCAN_REPORT_CSV_V1')||ingestion.uint16_be_v1(1)||occurrence_bytes);
END $$;

CREATE FUNCTION ingestion.strong_occurrence_identity_v1(
 p_source_instance uuid,p_namespace text,p_manifest_key text,p_manifest_version integer,p_occurrence_id text
) RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT pg_catalog.sha256(pg_catalog.convert_to('TIVM/SOURCE_OCCURRENCE_IDENTITY','UTF8')
  ||pg_catalog.decode('00','hex')||ingestion.uint16_be_v1(1)||pg_catalog.uuid_send(p_source_instance)
  ||ingestion.lp_utf8_v1(p_namespace)||ingestion.lp_utf8_v1(p_manifest_key)
  ||ingestion.uint16_be_v1(p_manifest_version)||ingestion.lp_utf8_v1(p_occurrence_id))
$$;

CREATE FUNCTION ingestion.finding_identity_v2(
 p_tenant uuid,p_asset uuid,p_definition bytea,p_exposure bytea
) RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT pg_catalog.sha256(pg_catalog.convert_to('TIVM/FINDING_IDENTITY','UTF8')
  ||pg_catalog.decode('00','hex')||ingestion.uint16_be_v1(2)||pg_catalog.uuid_send(p_tenant)
  ||pg_catalog.uuid_send(p_asset)||p_definition||p_exposure)
$$;

CREATE FUNCTION ingestion.classification_materialization_fingerprint_v1(
 p_tenant uuid,p_batch uuid,p_staging uuid,p_envelope_hash bytea,p_manifest_key text,p_manifest_version integer
) RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT pg_catalog.sha256(pg_catalog.convert_to('TIVM/CLASSIFICATION_MATERIALIZATION','UTF8')
  ||pg_catalog.decode('00','hex')||ingestion.uint16_be_v1(1)||pg_catalog.uuid_send(p_tenant)
  ||pg_catalog.uuid_send(p_batch)||pg_catalog.uuid_send(p_staging)||p_envelope_hash
  ||ingestion.lp_utf8_v1(p_manifest_key)||ingestion.uint16_be_v1(p_manifest_version)
  ||ingestion.lp_utf8_v1('NOT_EVALUATED'))
$$;

CREATE FUNCTION ingestion.resolution_materialization_fingerprint_v1(
 p_tenant uuid,p_staging uuid,p_snapshot uuid,p_asset uuid,p_resolution_state text,
 p_finding_scheme text,p_finding_version integer,p_finding_hash bytea
) RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT pg_catalog.sha256(pg_catalog.convert_to('TIVM/UNIVERSAL_RESOLUTION_MATERIALIZATION','UTF8')
  ||pg_catalog.decode('00','hex')||ingestion.uint16_be_v1(1)||pg_catalog.uuid_send(p_tenant)
  ||pg_catalog.uuid_send(p_staging)||pg_catalog.uuid_send(p_snapshot)||pg_catalog.uuid_send(p_asset)
  ||ingestion.lp_utf8_v1(p_resolution_state)||ingestion.lp_utf8_v1(p_finding_scheme)
  ||ingestion.uint16_be_v1(p_finding_version)||p_finding_hash)
$$;

CREATE FUNCTION ingestion.canonical_header_bytes_v1(
 p_compatibility bytea,p_root bytea,p_total bigint,p_canonical bigint,p_processable bigint,p_not_processable bigint
) RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT ingestion.canonical_json_bytes_v1(pg_catalog.jsonb_build_object(
  'algorithm','SHA-256','canonical_manifest_version',1,'canonical_records',p_canonical,
  'canonical_schema_version',1,'canonicalization','TIVM_CANONICAL_JSON_V1','chain_version',1,
  'compatibility_sha256',pg_catalog.encode(p_compatibility,'hex'),'domain','TIVM/SNAPSHOT_V2/CANONICAL_HEADER',
  'member_count',p_canonical,'membership_root_sha256',pg_catalog.encode(p_root,'hex'),
  'not_processable_records',p_not_processable,'processable_records',p_processable,'total_records',p_total))
$$;

CREATE FUNCTION ingestion.classification_header_bytes_v1(
 p_compatibility bytea,p_root bytea,p_count bigint,p_evaluable bigint,p_not_evaluable bigint
) RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT ingestion.canonical_json_bytes_v1(pg_catalog.jsonb_build_object(
  'algorithm','SHA-256','chain_version',1,'classification_manifest_version',1,
  'compatibility_sha256',pg_catalog.encode(p_compatibility,'hex'),'domain','TIVM/SNAPSHOT_V2/CLASSIFICATION_HEADER',
  'evaluation_result','NOT_EVALUATED','member_count',p_count,'membership_root_sha256',pg_catalog.encode(p_root,'hex'),
  'not_evaluable_records',p_not_evaluable,'not_evaluated_records',p_count,
  'projection_evaluable_records',p_evaluable,'result_contract_version',1))
$$;

CREATE FUNCTION ingestion.issue_header_bytes_v1(
 p_compatibility bytea,p_root bytea,p_count bigint,p_warning bigint,p_error bigint
) RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT ingestion.canonical_json_bytes_v1(pg_catalog.jsonb_build_object(
  'algorithm','SHA-256','batch_seal_version',2,'chain_version',1,
  'compatibility_sha256',pg_catalog.encode(p_compatibility,'hex'),'domain','TIVM/SNAPSHOT_V2/ISSUE_HEADER',
  'error_count',p_error,'issue_manifest_version',1,'member_count',p_count,
  'membership_root_sha256',pg_catalog.encode(p_root,'hex'),'warning_count',p_warning))
$$;

CREATE FUNCTION ingestion.snapshot_header_bytes_v2(
 p_tenant uuid,p_batch uuid,p_artifact bytea,p_manifest_key text,p_manifest_version integer,
 p_canonical_header bytea,p_classification_header bytea,p_issue_header bytea,p_total bigint
) RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT ingestion.canonical_json_bytes_v1(pg_catalog.jsonb_build_object(
  'algorithm','SHA-256','artifact_sha256',pg_catalog.encode(p_artifact,'hex'),'batch_id',p_batch::text,
  'canonical_header_sha256',pg_catalog.encode(pg_catalog.sha256(p_canonical_header),'hex'),
  'classification_header_sha256',pg_catalog.encode(pg_catalog.sha256(p_classification_header),'hex'),
  'domain','TIVM/SNAPSHOT_V2/SNAPSHOT_HEADER','issue_header_sha256',pg_catalog.encode(pg_catalog.sha256(p_issue_header),'hex'),
  'manifest_key',p_manifest_key,'manifest_version',p_manifest_version,'snapshot_manifest_version',1,
  'snapshot_schema_version',2,'tenant_id',p_tenant::text,'total_records',p_total))
$$;
""")

    op.execute(r"""
CREATE FUNCTION ingestion.optional_identity_json_v1(p_version smallint,p_hash bytea) RETURNS jsonb
LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog AS $$
BEGIN
 IF p_version IS NULL AND p_hash IS NULL THEN RETURN pg_catalog.jsonb_build_object('state','ABSENT'); END IF;
 IF p_version IS NULL OR pg_catalog.octet_length(p_hash)<>32 THEN RAISE EXCEPTION 'incomplete optional identity'; END IF;
 RETURN pg_catalog.jsonb_build_object('sha256',pg_catalog.encode(p_hash,'hex'),'state','PRESENT','version',p_version);
END $$;

CREATE OR REPLACE FUNCTION ingestion.insert_canonical_observation_v1(
 p_tenant uuid,p_batch uuid,p_payload jsonb
) RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE envelope_bytes bytea; envelope jsonb; context record; locked record; staging_row record;
 provenance jsonb; integrity jsonb; definition jsonb; exposure jsonb; asset_projection jsonb;
 occurrence jsonb; classification jsonb; processability jsonb; stored_issues jsonb; item jsonb;
 private_projection jsonb; raw_item jsonb; raw_timestamp jsonb;
 staging uuid; definition_id text; definition_hash bytea; exposure_hash bytea; asset_hash bytea;
 occurrence_hash bytea; occurrence_identity_hash bytea; validation_hash bytea; classification_hash bytea;
 existing bytea; sequence integer:=0; ts_pair record; ts jsonb; ts_value jsonb;
BEGIN
 IF p_tenant IS DISTINCT FROM iam.current_tenant_id()
    OR NOT ingestion.jsonb_exact_keys_v1(p_payload,ARRAY['canonical_envelope_bytes','private_materialization','staging_record_id']) THEN
  RAISE EXCEPTION 'invalid canonical command';
 END IF;
 staging:=(p_payload->>'staging_record_id')::uuid;
 envelope_bytes:=pg_catalog.decode(pg_catalog.substr(p_payload->>'canonical_envelope_bytes',3),'hex');
 IF pg_catalog.octet_length(envelope_bytes) NOT BETWEEN 1 AND 1048576 THEN RAISE EXCEPTION 'canonical envelope size mismatch'; END IF;
 BEGIN envelope:=pg_catalog.convert_from(envelope_bytes,'UTF8')::jsonb;
 EXCEPTION WHEN others THEN RAISE EXCEPTION 'canonical envelope is not strict UTF-8 JSON'; END;
 IF envelope_bytes<>ingestion.canonical_json_bytes_v1(envelope)
    OR NOT ingestion.jsonb_exact_keys_v1(envelope,ARRAY['assessment_type','asset','classification','definition','evidence','exposure','integrity','issues','occurrence','processability','provenance','schema','tenant_scope']) THEN
  RAISE EXCEPTION 'noncanonical or invalid envelope';
 END IF;
 provenance:=envelope->'provenance'; integrity:=envelope->'integrity'; definition:=envelope->'definition';
 exposure:=envelope->'exposure'; asset_projection:=envelope->'asset'; occurrence:=envelope->'occurrence';
 classification:=envelope->'classification'; processability:=envelope->'processability';
 private_projection:=p_payload->'private_materialization';
 IF envelope->'schema'<>pg_catalog.jsonb_build_object('canonicalization','TIVM_CANONICAL_JSON_V1','name','CanonicalSecurityObservationV1','version',1)
    OR envelope->'tenant_scope'<>pg_catalog.jsonb_build_object('tenant_id',p_tenant::text)
    OR envelope->>'assessment_type' NOT IN ('VULNERABILITY_SCAN','WEB_APPLICATION_SCAN','PENETRATION_TEST','CONFIGURATION_ASSESSMENT')
    OR NOT ingestion.jsonb_exact_keys_v1(integrity,ARRAY['artifact_sha256','locator','raw_record_sha256','record_sequence'])
    OR NOT ingestion.jsonb_exact_keys_v1(integrity->'locator',ARRAY['kind','value'])
    OR pg_catalog.jsonb_typeof(integrity->'locator'->'kind')<>'string' OR pg_catalog.jsonb_typeof(integrity->'locator'->'value')<>'string'
    OR integrity->>'artifact_sha256'!~'^[0-9a-f]{64}$' OR integrity->>'raw_record_sha256'!~'^[0-9a-f]{64}$'
    OR NOT ingestion.jsonb_exact_keys_v1(provenance,ARRAY['definition_authority_registry_version','mapping','normalized_schema_version','parser','source_contract','source_instance_id','source_namespace','source_tool_key','source_tool_version'])
    OR NOT ingestion.jsonb_exact_keys_v1(provenance->'source_contract',ARRAY['descriptor_sha256','family','version'])
    OR NOT ingestion.jsonb_exact_keys_v1(provenance->'parser',ARRAY['key','version'])
    OR NOT ingestion.jsonb_exact_keys_v1(provenance->'mapping',ARRAY['descriptor_sha256','key','version'])
    OR NOT ingestion.presence_value_shape_v1(provenance->'source_tool_version','text')
    OR NOT ingestion.jsonb_exact_keys_v1(definition,ARRAY['authority_registry_version','cve_ids','definition_authority_key','definition_kind','normalized_technical_severity','reported_severity','source_category','source_definition_id','source_description','source_impact','source_recommendation','source_subcategory','source_type','title'])
    OR NOT ingestion.presence_value_shape_v1(definition->'source_definition_id','text')
    OR NOT ingestion.presence_value_shape_v1(definition->'title','text')
    OR NOT ingestion.presence_value_shape_v1(definition->'source_description','text')
    OR NOT ingestion.presence_value_shape_v1(definition->'source_impact','text')
    OR NOT ingestion.presence_value_shape_v1(definition->'source_recommendation','text')
    OR NOT ingestion.presence_value_shape_v1(definition->'source_category','text')
    OR NOT ingestion.presence_value_shape_v1(definition->'source_subcategory','text')
    OR NOT ingestion.presence_value_shape_v1(definition->'source_type','text')
    OR NOT ingestion.presence_value_shape_v1(definition->'reported_severity','text')
    OR NOT ingestion.presence_value_shape_v1(definition->'normalized_technical_severity','text')
    OR NOT ingestion.presence_value_shape_v1(definition->'cve_ids','array')
    OR NOT ingestion.jsonb_exact_keys_v1(asset_projection,ARRAY['identifiers','source_asset_selectors'])
    OR pg_catalog.jsonb_typeof(asset_projection->'identifiers')<>'array' OR pg_catalog.jsonb_array_length(asset_projection->'identifiers') NOT BETWEEN 1 AND 64
    OR pg_catalog.jsonb_typeof(asset_projection->'source_asset_selectors')<>'array' OR pg_catalog.jsonb_array_length(asset_projection->'source_asset_selectors') NOT BETWEEN 1 AND 64
    OR NOT ingestion.jsonb_exact_keys_v1(exposure,ARRAY['application_service','port','transport_protocol','transport_security','url'])
    OR NOT ingestion.presence_value_shape_v1(exposure->'port','port')
    OR NOT ingestion.presence_value_shape_v1(exposure->'transport_protocol','text')
    OR NOT ingestion.presence_value_shape_v1(exposure->'application_service','text')
    OR NOT ingestion.presence_value_shape_v1(exposure->'url','text')
    OR NOT ingestion.jsonb_exact_keys_v1(exposure->'transport_security',ARRAY['protocol_name','protocol_version','source_indicator','tls_enabled'])
    OR NOT ingestion.presence_value_shape_v1(exposure->'transport_security'->'source_indicator','text')
    OR NOT ingestion.presence_value_shape_v1(exposure->'transport_security'->'tls_enabled','boolean')
    OR NOT ingestion.presence_value_shape_v1(exposure->'transport_security'->'protocol_name','text')
    OR NOT ingestion.presence_value_shape_v1(exposure->'transport_security'->'protocol_version','text')
    OR NOT ingestion.jsonb_exact_keys_v1(occurrence,ARRAY['first_seen_at','last_fixed_at','last_seen_at','observed_at','source_occurrence_id','source_status','times_detected'])
    OR NOT ingestion.presence_value_shape_v1(occurrence->'source_occurrence_id','text')
    OR NOT ingestion.normative_timestamp_shape_v1(occurrence->'observed_at')
    OR NOT ingestion.normative_timestamp_shape_v1(occurrence->'first_seen_at')
    OR NOT ingestion.normative_timestamp_shape_v1(occurrence->'last_seen_at')
    OR NOT ingestion.normative_timestamp_shape_v1(occurrence->'last_fixed_at')
    OR NOT ingestion.presence_value_shape_v1(occurrence->'times_detected','integer')
    OR NOT ingestion.presence_value_shape_v1(occurrence->'source_status','text')
    OR NOT ingestion.jsonb_exact_keys_v1(envelope->'evidence',ARRAY['evidence_sha256','payload_sanitized','private_reference','sensitivity_flags','size_bytes','summary_sanitized'])
    OR NOT ingestion.presence_value_shape_v1(envelope->'evidence'->'summary_sanitized','text')
    OR NOT ingestion.presence_value_shape_v1(envelope->'evidence'->'payload_sanitized','object')
    OR NOT ingestion.presence_value_shape_v1(envelope->'evidence'->'private_reference','text')
    OR NOT ingestion.presence_value_shape_v1(envelope->'evidence'->'size_bytes','integer')
    OR NOT ingestion.presence_value_shape_v1(envelope->'evidence'->'evidence_sha256','text')
    OR pg_catalog.jsonb_typeof(envelope->'evidence'->'sensitivity_flags')<>'array'
    OR NOT ingestion.jsonb_exact_keys_v1(classification,ARRAY['evaluation_result','projection_state','result_contract_version'])
    OR classification->>'evaluation_result'<>'NOT_EVALUATED' OR (classification->>'result_contract_version')::integer<>1
    OR classification->>'projection_state' NOT IN ('EVALUABLE','NOT_EVALUABLE')
    OR NOT ingestion.jsonb_exact_keys_v1(processability,ARRAY['basis_codes','state'])
    OR processability->>'state' NOT IN ('PROCESSABLE','NOT_PROCESSABLE')
    OR pg_catalog.jsonb_typeof(envelope->'issues')<>'array' OR pg_catalog.jsonb_array_length(envelope->'issues')>64
    OR NOT ingestion.jsonb_exact_keys_v1(private_projection,ARRAY['first_seen_at','identifier_raw_values','last_fixed_at','last_seen_at','observed_at'])
    OR pg_catalog.jsonb_typeof(private_projection->'identifier_raw_values')<>'array'
    OR pg_catalog.jsonb_array_length(private_projection->'identifier_raw_values')<>pg_catalog.jsonb_array_length(asset_projection->'identifiers') THEN
  RAISE EXCEPTION 'canonical envelope shape mismatch';
 END IF;
 IF (definition->'source_definition_id'->>'state'='PRESENT' AND definition->'source_definition_id'->>'value'!~'^[0-9]+$')
    OR (definition->'reported_severity'->>'state'='PRESENT' AND definition->'reported_severity'->>'value' NOT IN ('1','2','3','4','5'))
    OR (definition->'normalized_technical_severity'->>'state'='PRESENT' AND definition->'normalized_technical_severity'->>'value' NOT IN ('INFORMATIONAL','LOW','MEDIUM','HIGH','CRITICAL'))
    OR (SELECT pg_catalog.sum(pg_catalog.octet_length(pg_catalog.convert_to(field_value,'UTF8'))) FROM (VALUES
      (definition->'title'->>'value'),(definition->'source_description'->>'value'),(definition->'source_impact'->>'value'),
      (definition->'source_recommendation'->>'value'),(definition->'source_category'->>'value'),(definition->'source_subcategory'->>'value'),
      (definition->'source_type'->>'value'),(definition->'reported_severity'->>'value'),(definition->'normalized_technical_severity'->>'value')) semantic(field_value)
      WHERE field_value IS NOT NULL)>196608
    OR (envelope->'evidence'->'payload_sanitized'->>'state'='PRESENT'
      AND (NOT ingestion.jsonb_exact_keys_v1(envelope->'evidence'->'payload_sanitized'->'value',ARRAY['text'])
       OR pg_catalog.jsonb_typeof(envelope->'evidence'->'payload_sanitized'->'value'->'text')<>'string'))
    OR (envelope->'evidence'->'private_reference'->>'state',envelope->'evidence'->'size_bytes'->>'state',envelope->'evidence'->'evidence_sha256'->>'state')
       NOT IN (('ABSENT','ABSENT','ABSENT'),('PRESENT','PRESENT','PRESENT'))
    OR (envelope->'evidence'->'size_bytes'->>'state'='PRESENT' AND (envelope->'evidence'->'size_bytes'->>'value')::numeric NOT BETWEEN 0 AND 67108864)
    OR (envelope->'evidence'->'evidence_sha256'->>'state'='PRESENT' AND envelope->'evidence'->'evidence_sha256'->>'value'!~'^[0-9a-f]{64}$')
    OR COALESCE(pg_catalog.octet_length(pg_catalog.convert_to(envelope->'evidence'->'summary_sanitized'->>'value','UTF8')),0)
       +(CASE WHEN envelope->'evidence'->'payload_sanitized'->>'state'='PRESENT' THEN pg_catalog.octet_length(ingestion.canonical_json_bytes_v1(envelope->'evidence'->'payload_sanitized'->'value')) ELSE 0 END)>4096
    OR EXISTS(SELECT 1 FROM pg_catalog.jsonb_array_elements_text(envelope->'evidence'->'sensitivity_flags') flag WHERE flag<>'NETWORK_DATA')
    OR (SELECT pg_catalog.array_agg(flag ORDER BY ordinality) FROM pg_catalog.jsonb_array_elements_text(envelope->'evidence'->'sensitivity_flags') WITH ORDINALITY f(flag,ordinality))
       IS DISTINCT FROM (SELECT pg_catalog.array_agg(DISTINCT flag ORDER BY flag) FROM pg_catalog.jsonb_array_elements_text(envelope->'evidence'->'sensitivity_flags') flag) THEN
  RAISE EXCEPTION 'canonical semantic/evidence contract mismatch';
 END IF;
 IF definition->'cve_ids'->>'state'='PRESENT' AND (pg_catalog.jsonb_array_length(definition->'cve_ids'->'value') NOT BETWEEN 1 AND 64
    OR EXISTS(SELECT 1 FROM pg_catalog.jsonb_array_elements_text(definition->'cve_ids'->'value') c WHERE c!~'^CVE-[0-9]{4}-[0-9]+$')
    OR (SELECT pg_catalog.array_agg(c ORDER BY ordinality) FROM pg_catalog.jsonb_array_elements_text(definition->'cve_ids'->'value') WITH ORDINALITY a(c,ordinality))
       IS DISTINCT FROM (SELECT pg_catalog.array_agg(c ORDER BY sort_bytes) FROM (
         SELECT DISTINCT c,pg_catalog.convert_to(c,'UTF8') sort_bytes
         FROM pg_catalog.jsonb_array_elements_text(definition->'cve_ids'->'value') AS distinct_cves(c)
       ) canonical_cves)) THEN
  RAISE EXCEPTION 'canonical CVE set mismatch';
 END IF;
 FOR item IN SELECT value FROM pg_catalog.jsonb_array_elements(asset_projection->'identifiers') LOOP
  IF NOT ingestion.jsonb_exact_keys_v1(item,CASE WHEN item->>'presence_state'='PRESENT'
      THEN ARRAY['identifier_namespace','identifier_type','identity_strength','normalized_value','normalizer_key','normalizer_version','presence_state']
      ELSE ARRAY['identifier_namespace','identifier_type','identity_strength','presence_state'] END)
     OR item->>'presence_state' NOT IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE')
     OR NOT ingestion.presence_value_shape_v1(item->'identifier_namespace','text')
     OR item->>'identifier_type' NOT IN ('IP_ADDRESS','FQDN','DNS_NAME','HOSTNAME','NETBIOS')
     OR item->>'identity_strength' NOT IN ('STRONG','CONTEXTUAL','WEAK')
     OR (item->>'identifier_type'='IP_ADDRESS' AND item->>'identity_strength'<>'CONTEXTUAL')
     OR (item->>'identifier_type'='FQDN' AND item->>'identity_strength'<>'CONTEXTUAL')
     OR (item->>'identifier_type' IN ('DNS_NAME','HOSTNAME','NETBIOS') AND item->>'identity_strength'<>'WEAK')
     OR (item->>'presence_state'='PRESENT' AND (pg_catalog.jsonb_typeof(item->'normalized_value')<>'string'
       OR pg_catalog.jsonb_typeof(item->'normalizer_key')<>'string' OR pg_catalog.jsonb_typeof(item->'normalizer_version')<>'number'
       OR (item->>'identifier_type'='IP_ADDRESS' AND (item->>'normalizer_key',(item->>'normalizer_version')::integer) IS DISTINCT FROM ('IP_CANONICAL_V1',1))
       OR (item->>'identifier_type'='FQDN' AND (item->>'normalizer_key',(item->>'normalizer_version')::integer) IS DISTINCT FROM ('DNS_FQDN_V1',1))
       OR (item->>'identifier_type'='DNS_NAME' AND (item->>'normalizer_key',(item->>'normalizer_version')::integer) IS DISTINCT FROM ('DNS_NAME_V1',1))
       OR (item->>'identifier_type'='HOSTNAME' AND (item->>'normalizer_key',(item->>'normalizer_version')::integer) IS DISTINCT FROM ('HOSTNAME_V1',1))
       OR (item->>'identifier_type'='NETBIOS' AND (item->>'normalizer_key',(item->>'normalizer_version')::integer) IS DISTINCT FROM ('NETBIOS_CASEFOLD_V1',1)))) THEN
   RAISE EXCEPTION 'canonical asset identifier mismatch';
  END IF;
 END LOOP;
 IF (SELECT pg_catalog.array_agg(ingestion.canonical_json_bytes_v1(pg_catalog.jsonb_build_array(
       identifier_item->'identifier_type',identifier_item->'identifier_namespace',CASE WHEN identifier_item->>'presence_state'='PRESENT'
       THEN pg_catalog.jsonb_build_object('state','PRESENT','value',identifier_item->'normalized_value')
       ELSE pg_catalog.jsonb_build_object('state',identifier_item->>'presence_state') END)) ORDER BY ordinality)
      FROM pg_catalog.jsonb_array_elements(asset_projection->'identifiers') WITH ORDINALITY identifier_elements(identifier_item,ordinality))
    IS DISTINCT FROM
    (SELECT pg_catalog.array_agg(DISTINCT ingestion.canonical_json_bytes_v1(pg_catalog.jsonb_build_array(
       identifier_item->'identifier_type',identifier_item->'identifier_namespace',CASE WHEN identifier_item->>'presence_state'='PRESENT'
       THEN pg_catalog.jsonb_build_object('state','PRESENT','value',identifier_item->'normalized_value')
       ELSE pg_catalog.jsonb_build_object('state',identifier_item->>'presence_state') END))
       ORDER BY ingestion.canonical_json_bytes_v1(pg_catalog.jsonb_build_array(
       identifier_item->'identifier_type',identifier_item->'identifier_namespace',CASE WHEN identifier_item->>'presence_state'='PRESENT'
       THEN pg_catalog.jsonb_build_object('state','PRESENT','value',identifier_item->'normalized_value')
       ELSE pg_catalog.jsonb_build_object('state',identifier_item->>'presence_state') END)))
      FROM pg_catalog.jsonb_array_elements(asset_projection->'identifiers') identifier_elements(identifier_item)) THEN
  RAISE EXCEPTION 'canonical asset identifier order mismatch';
 END IF;
 FOR item IN SELECT value FROM pg_catalog.jsonb_array_elements(asset_projection->'source_asset_selectors') LOOP
  IF NOT ingestion.jsonb_exact_keys_v1(item,ARRAY['identifier_type','identity_presence_state','selected_values','selector_key','selector_sequence'])
     OR item->>'identifier_type'<>'IP_ADDRESS' OR item->>'selector_key'<>'QUALYS_IP' OR (item->>'selector_sequence')::integer<>1
     OR item->>'identity_presence_state' NOT IN ('ABSENT','EMPTY','PRESENT','INVALID','NOT_APPLICABLE')
     OR pg_catalog.jsonb_typeof(item->'selected_values')<>'array'
     OR ((item->>'identity_presence_state'='PRESENT') IS DISTINCT FROM (pg_catalog.jsonb_array_length(item->'selected_values')>0))
     OR (SELECT pg_catalog.array_agg(value ORDER BY ordinality) FROM pg_catalog.jsonb_array_elements_text(item->'selected_values') WITH ORDINALITY a(value,ordinality))
        IS DISTINCT FROM (SELECT pg_catalog.array_agg(value ORDER BY sort_bytes) FROM (
          SELECT DISTINCT value,pg_catalog.convert_to(value,'UTF8') sort_bytes
          FROM pg_catalog.jsonb_array_elements_text(item->'selected_values') AS distinct_values(value)
        ) canonical_values) THEN
   RAISE EXCEPTION 'canonical source asset selector mismatch';
  END IF;
 END LOOP;
 FOR item IN SELECT value FROM pg_catalog.jsonb_array_elements(envelope->'issues') LOOP
  IF NOT ingestion.jsonb_exact_keys_v1(item,ARRAY['code','disposition_effect','field_path','issue_sequence','phase','severity'])
     OR NOT ingestion.presence_value_shape_v1(item->'field_path','text')
     OR item->>'phase' NOT IN ('CANONICALIZE','CLASSIFY','VALIDATE') OR item->>'severity' NOT IN ('INFO','WARNING','ERROR')
     OR item->>'disposition_effect' NOT IN ('OBSERVATION_NOT_PROCESSABLE','PROJECTION_NOT_EVALUABLE','NONE')
     OR item->>'code' NOT IN ('UNSUPPORTED_SOURCE_CONTRACT','SOURCE_CONTRACT_VERSION_INCOMPATIBLE','AUTHORITY_NOT_AUTHORIZED','REQUIRED_FIELD_INVALID','IDENTITY_VERSION_UNSUPPORTED','DEFINITION_IDENTITY_UNAVAILABLE','SOURCE_ASSET_IDENTITY_UNAVAILABLE','OCCURRENCE_REPLAY_IDENTITY_UNAVAILABLE','CLASSIFICATION_PROJECTION_NOT_EVALUABLE','SOURCE_TIMEZONE_UNSPECIFIED','SOURCE_TIMESTAMP_INCONSISTENT','EVIDENCE_EXTERNALIZED','MULTIPLE_CVE_ASSOCIATIONS') THEN
   RAISE EXCEPTION 'canonical issue mismatch';
  END IF;
 END LOOP;
 IF (processability->>'state'='PROCESSABLE' AND processability->'basis_codes'<>'[]'::jsonb)
    OR (processability->>'state'='NOT_PROCESSABLE' AND pg_catalog.jsonb_array_length(processability->'basis_codes')=0)
    OR (SELECT pg_catalog.array_agg(code ORDER BY ordinality)
        FROM pg_catalog.jsonb_array_elements_text(processability->'basis_codes') WITH ORDINALITY supplied(code,ordinality))
       IS DISTINCT FROM
       (SELECT pg_catalog.array_agg(code ORDER BY sort_bytes) FROM (
         SELECT DISTINCT code,pg_catalog.convert_to(code,'UTF8') sort_bytes
         FROM pg_catalog.jsonb_array_elements_text(processability->'basis_codes') AS distinct_basis(code)
       ) canonical_basis_codes)
    OR EXISTS(SELECT 1 FROM pg_catalog.jsonb_array_elements_text(processability->'basis_codes') code
      WHERE code NOT IN ('DEFINITION_IDENTITY_UNAVAILABLE','IDENTITY_VERSION_UNSUPPORTED','OCCURRENCE_REPLAY_IDENTITY_UNAVAILABLE','REQUIRED_FIELD_INVALID','SOURCE_ASSET_IDENTITY_UNAVAILABLE','SOURCE_TIMESTAMP_INCONSISTENT'))
    OR EXISTS(SELECT 1 FROM pg_catalog.jsonb_array_elements_text(processability->'basis_codes') code
      WHERE (SELECT count(*) FROM pg_catalog.jsonb_array_elements(envelope->'issues') issue WHERE issue->>'code'=code)<>1)
    OR EXISTS(SELECT 1 FROM pg_catalog.jsonb_array_elements(envelope->'issues') issue
      WHERE issue->>'code' IN ('DEFINITION_IDENTITY_UNAVAILABLE','IDENTITY_VERSION_UNSUPPORTED','OCCURRENCE_REPLAY_IDENTITY_UNAVAILABLE','REQUIRED_FIELD_INVALID','SOURCE_ASSET_IDENTITY_UNAVAILABLE','SOURCE_TIMESTAMP_INCONSISTENT')
      AND NOT processability->'basis_codes' ? (issue->>'code')) THEN
  RAISE EXCEPTION 'processability basis/issue mismatch';
 END IF;
 SELECT c.*,b.source_instance_id,si.namespace,u.binding_version,u.source_contract_family,u.source_contract_version,
  u.source_contract_descriptor_sha256,m.authority_key,m.authority_registry_version,m.definition_kind,
  m.source_tool_key,m.parser_key,m.parser_version,m.mapping_key,m.mapping_version,m.mapping_descriptor_sha256,
  m.descriptor_sha256,m.occurrence_strategy,m.occurrence_identity_version,m.occurrence_fingerprint_version,
  art.sha256 artifact_sha256
 INTO context FROM ingestion.import_batch_universal_contracts c
 JOIN ingestion.import_batches b ON (b.tenant_id,b.id)=(c.tenant_id,c.batch_id)
 JOIN ingestion.ingestion_artifacts art ON (art.tenant_id,art.id)=(b.tenant_id,b.artifact_id)
 JOIN source.source_instances si ON (si.tenant_id,si.id)=(b.tenant_id,b.source_instance_id)
 JOIN source.source_contract_universal_bindings u ON u.id=c.binding_id
 JOIN ingestion.universal_source_manifests m ON (m.manifest_key,m.manifest_version)=(c.manifest_key,c.manifest_version)
 WHERE c.tenant_id=p_tenant AND c.batch_id=p_batch;
 IF NOT FOUND THEN RAISE EXCEPTION 'universal batch is not canonicalizable'; END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('AUTHORITY',context.authority_key,context.authority_registry_version));
 PERFORM pg_catalog.pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('MANIFEST',context.manifest_key,context.manifest_version));
 PERFORM pg_catalog.pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('BINDING',context.binding_id::text,context.binding_version));
 PERFORM pg_catalog.pg_advisory_xact_lock_shared(ingestion.universal_batch_lock_key_v1(p_tenant,p_batch));
 SELECT c.canonical_set_state,c.version_no,b.state INTO locked FROM ingestion.import_batch_universal_contracts c
 JOIN ingestion.import_batches b ON (b.tenant_id,b.id)=(c.tenant_id,c.batch_id)
 WHERE c.tenant_id=p_tenant AND c.batch_id=p_batch FOR KEY SHARE OF c,b;
 IF locked.canonical_set_state<>'OPEN' OR locked.state<>'VALIDATING'
    OR NOT EXISTS(SELECT 1 FROM source.source_contract_universal_bindings u
      JOIN ingestion.universal_source_manifests m ON (m.manifest_key,m.manifest_version)=(u.manifest_key,u.manifest_version)
      JOIN ingestion.definition_authority_registry a ON (a.authority_key,a.registry_version)=(m.authority_key,m.authority_registry_version)
      WHERE u.id=context.binding_id AND u.status='ENABLED' AND m.status='APPROVED' AND a.status='ACTIVE') THEN
  RAISE EXCEPTION 'universal batch is not canonicalizable';
 END IF;
 SELECT record_sequence,raw_record_sha256 INTO staging_row FROM ingestion.staging_records
 WHERE tenant_id=p_tenant AND batch_id=p_batch AND id=staging AND validation_state IN ('VALID','INVALID') FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'canonical staging scope mismatch'; END IF;
 IF (integrity->>'record_sequence')::integer<>staging_row.record_sequence
    OR pg_catalog.decode(integrity->>'artifact_sha256','hex')<>context.artifact_sha256
    OR pg_catalog.decode(integrity->>'raw_record_sha256','hex')<>staging_row.raw_record_sha256
    OR provenance->>'source_instance_id'<>context.source_instance_id::text
    OR provenance->>'source_namespace'<>context.namespace
    OR provenance->>'source_tool_key'<>context.source_tool_key
    OR provenance->'source_contract'->>'family'<>context.source_contract_family
    OR (provenance->'source_contract'->>'version')::integer<>context.source_contract_version
    OR pg_catalog.decode(provenance->'source_contract'->>'descriptor_sha256','hex')<>context.source_contract_descriptor_sha256
    OR provenance->'parser'->>'key'<>context.parser_key OR provenance->'parser'->>'version'<>context.parser_version
    OR provenance->'mapping'->>'key'<>context.mapping_key OR (provenance->'mapping'->>'version')::integer<>context.mapping_version
    OR pg_catalog.decode(provenance->'mapping'->>'descriptor_sha256','hex')<>context.mapping_descriptor_sha256
    OR (provenance->>'definition_authority_registry_version')::integer<>context.authority_registry_version
    OR provenance ?| ARRAY['source_record_fingerprint_version','source_record_fingerprint_sha256'] THEN
  RAISE EXCEPTION 'canonical provenance mismatch';
 END IF;
 SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
   'code',i.issue_code,'disposition_effect',i.disposition_effect,
   'field_path',CASE WHEN i.field_path IS NULL THEN pg_catalog.jsonb_build_object('state','ABSENT') ELSE pg_catalog.jsonb_build_object('state','PRESENT','value',i.field_path) END,
   'issue_sequence',i.issue_sequence,'phase',i.phase,'severity',i.severity) ORDER BY i.issue_sequence),'[]'::jsonb)
 INTO stored_issues FROM ingestion.staging_issues i
 WHERE i.tenant_id=p_tenant AND i.batch_id=p_batch AND i.staging_record_id=staging;
 IF stored_issues<>envelope->'issues' THEN RAISE EXCEPTION 'canonical envelope issue set mismatch'; END IF;
 definition_id:=CASE WHEN definition->'source_definition_id'->>'state'='PRESENT' THEN definition->'source_definition_id'->>'value' END;
 IF definition->>'definition_authority_key'<>context.authority_key OR definition->>'definition_kind'<>context.definition_kind THEN
  RAISE EXCEPTION 'definition authority mismatch';
 END IF;
 BEGIN definition_hash:=ingestion.definition_identity_v1(context.authority_key,definition_id); EXCEPTION WHEN others THEN definition_hash:=NULL; END;
 BEGIN exposure_hash:=ingestion.exposure_identity_v1(exposure); EXCEPTION WHEN others THEN exposure_hash:=NULL; END;
 BEGIN asset_hash:=ingestion.qualys_source_asset_identity_v1(asset_projection->'source_asset_selectors'); EXCEPTION WHEN others THEN asset_hash:=NULL; END;
 IF context.occurrence_strategy='STRONG_ID' AND occurrence->'source_occurrence_id'->>'state'='PRESENT' THEN
  occurrence_identity_hash:=ingestion.strong_occurrence_identity_v1(context.source_instance_id,context.namespace,context.manifest_key,context.manifest_version,occurrence->'source_occurrence_id'->>'value');
 ELSIF context.occurrence_strategy='FINGERPRINT' AND context.manifest_key='QUALYS_SCAN_REPORT_CSV_V1'
       AND definition_hash IS NOT NULL AND exposure_hash IS NOT NULL AND asset_hash IS NOT NULL THEN
  BEGIN occurrence_hash:=ingestion.qualys_occurrence_fingerprint_v1(context.source_instance_id,context.namespace,definition_hash,asset_hash,exposure_hash,occurrence); EXCEPTION WHEN others THEN occurrence_hash:=NULL; END;
 END IF;
 IF processability->>'state'='PROCESSABLE' AND (definition_hash IS NULL OR exposure_hash IS NULL OR asset_hash IS NULL
    OR (context.occurrence_strategy='STRONG_ID' AND occurrence_identity_hash IS NULL)
    OR (context.occurrence_strategy='FINGERPRINT' AND occurrence_hash IS NULL)) THEN
  RAISE EXCEPTION 'processable identity incomplete';
 END IF;
 validation_hash:=ingestion.validation_fingerprint_v1(envelope_bytes,context.descriptor_sha256);
 SELECT canonical_envelope_bytes INTO existing FROM ingestion.staging_canonical_observations
 WHERE tenant_id=p_tenant AND staging_record_id=staging;
 IF FOUND THEN IF existing=envelope_bytes THEN RETURN staging; END IF; RAISE EXCEPTION 'canonical replay conflict'; END IF;
 IF (SELECT count(*) FROM ingestion.staging_canonical_observations WHERE tenant_id=p_tenant AND batch_id=p_batch)>=context.expected_record_count THEN
  RAISE EXCEPTION 'canonical cardinality exceeded';
 END IF;
 INSERT INTO ingestion.staging_canonical_observations(
  tenant_id,staging_record_id,batch_id,schema_version,manifest_key,manifest_version,canonicalization_key,canonicalization_version,
  canonical_envelope_bytes,assessment_type,source_instance_id,source_namespace,definition_authority_key,authority_registry_version,
  definition_kind,normalized_source_definition_id,definition_identity_basis,definition_identity_version,definition_identity_sha256,
  exposure_identity_version,exposure_identity_sha256,source_asset_identity_version,source_asset_identity_sha256,occurrence_strategy,
  source_occurrence_identity_version,source_occurrence_identity_sha256,source_occurrence_fingerprint_version,source_occurrence_fingerprint_sha256,
  source_record_fingerprint_version,source_record_fingerprint_sha256,validation_fingerprint_version,validation_fingerprint_sha256,
  processability_state,classification_projection_state,port_state,port_value,transport_protocol_state,transport_protocol_value,
  application_service_state,application_service_value,url_state,url_value,transport_security_state,transport_indicator_state,
  transport_indicator_value,tls_enabled_state,tls_enabled_value,tls_protocol_state,tls_protocol_value,tls_version_state,tls_version_value)
 VALUES(p_tenant,staging,p_batch,1,context.manifest_key,context.manifest_version,'CANONICAL_SECURITY_OBSERVATION',1,
  envelope_bytes,envelope->>'assessment_type',context.source_instance_id,context.namespace,context.authority_key,context.authority_registry_version,
  context.definition_kind,definition_id,CASE WHEN definition_hash IS NULL THEN 'UNAVAILABLE' ELSE 'STABLE_ID' END,
  CASE WHEN definition_hash IS NULL THEN NULL ELSE 1 END,definition_hash,CASE WHEN exposure_hash IS NULL THEN NULL ELSE 1 END,exposure_hash,
  CASE WHEN asset_hash IS NULL THEN NULL ELSE 1 END,asset_hash,context.occurrence_strategy,
  CASE WHEN occurrence_identity_hash IS NULL THEN NULL ELSE context.occurrence_identity_version END,occurrence_identity_hash,
  CASE WHEN occurrence_hash IS NULL THEN NULL ELSE context.occurrence_fingerprint_version END,occurrence_hash,NULL,NULL,1,validation_hash,
  processability->>'state',classification->>'projection_state',exposure->'port'->>'state',CASE WHEN exposure->'port'->>'state'='PRESENT' THEN (exposure->'port'->>'value')::integer END,
  exposure->'transport_protocol'->>'state',CASE WHEN exposure->'transport_protocol'->>'state'='PRESENT' THEN exposure->'transport_protocol'->>'value' END,
  exposure->'application_service'->>'state',CASE WHEN exposure->'application_service'->>'state'='PRESENT' THEN exposure->'application_service'->>'value' END,
  exposure->'url'->>'state',CASE WHEN exposure->'url'->>'state'='PRESENT' THEN exposure->'url'->>'value' END,
  'PRESENT',exposure->'transport_security'->'source_indicator'->>'state',CASE WHEN exposure->'transport_security'->'source_indicator'->>'state'='PRESENT' THEN exposure->'transport_security'->'source_indicator'->>'value' END,
  exposure->'transport_security'->'tls_enabled'->>'state',CASE WHEN exposure->'transport_security'->'tls_enabled'->>'state'='PRESENT' THEN (exposure->'transport_security'->'tls_enabled'->>'value')::boolean END,
  exposure->'transport_security'->'protocol_name'->>'state',CASE WHEN exposure->'transport_security'->'protocol_name'->>'state'='PRESENT' THEN exposure->'transport_security'->'protocol_name'->>'value' END,
  exposure->'transport_security'->'protocol_version'->>'state',CASE WHEN exposure->'transport_security'->'protocol_version'->>'state'='PRESENT' THEN exposure->'transport_security'->'protocol_version'->>'value' END);
 FOR item IN SELECT value FROM pg_catalog.jsonb_array_elements(asset_projection->'identifiers') LOOP
  sequence:=sequence+1;
  raw_item:=private_projection->'identifier_raw_values'->(sequence-1);
  IF pg_catalog.jsonb_typeof(raw_item)<>'object' OR raw_item->>'state'<>item->>'presence_state'
     OR ((raw_item->>'state'='PRESENT' AND (NOT ingestion.jsonb_exact_keys_v1(raw_item,ARRAY['state','value']) OR pg_catalog.jsonb_typeof(raw_item->'value')<>'string'))
       OR (raw_item->>'state'<>'PRESENT' AND NOT ingestion.jsonb_exact_keys_v1(raw_item,ARRAY['state'])))
     OR (raw_item->>'value' IS NOT NULL AND pg_catalog.octet_length(pg_catalog.convert_to(raw_item->>'value','UTF8'))>2048) THEN
   RAISE EXCEPTION 'private identifier projection mismatch';
  END IF;
  INSERT INTO ingestion.canonical_observation_asset_identifiers(tenant_id,staging_record_id,identifier_sequence,identifier_type,identifier_namespace,presence_state,raw_value,normalized_value,normalizer_key,normalizer_version,identity_strength)
  VALUES(p_tenant,staging,sequence,item->>'identifier_type',CASE WHEN item->'identifier_namespace'->>'state'='PRESENT' THEN item->'identifier_namespace'->>'value' END,item->>'presence_state',raw_item->>'value',
   CASE WHEN item->>'presence_state'='PRESENT' THEN item->>'normalized_value' END,CASE WHEN item->>'presence_state'='PRESENT' THEN item->>'normalizer_key' END,
   CASE WHEN item->>'presence_state'='PRESENT' THEN (item->>'normalizer_version')::smallint END,item->>'identity_strength');
 END LOOP;
 FOR ts_pair IN SELECT * FROM (VALUES('OBSERVED_AT','observed_at'),('FIRST_SEEN_AT','first_seen_at'),('LAST_SEEN_AT','last_seen_at'),('LAST_FIXED_AT','last_fixed_at')) v(kind,key_name) LOOP
  ts:=occurrence->ts_pair.key_name; ts_value:=ts->'value'; raw_timestamp:=private_projection->ts_pair.key_name;
  IF pg_catalog.jsonb_typeof(raw_timestamp)<>'object' OR raw_timestamp->>'state'<>ts->>'state'
     OR ((raw_timestamp->>'state'='PRESENT' AND (NOT ingestion.jsonb_exact_keys_v1(raw_timestamp,ARRAY['state','value']) OR pg_catalog.jsonb_typeof(raw_timestamp->'value')<>'string'))
       OR (raw_timestamp->>'state'<>'PRESENT' AND NOT ingestion.jsonb_exact_keys_v1(raw_timestamp,ARRAY['state'])))
     OR (raw_timestamp->>'value' IS NOT NULL AND pg_catalog.octet_length(pg_catalog.convert_to(raw_timestamp->>'value','UTF8'))>256)
     OR (ts->>'state'='PRESENT' AND ts_value->'source_text_sha256'->>'state'='PRESENT'
       AND pg_catalog.sha256(pg_catalog.convert_to(raw_timestamp->>'value','UTF8'))<>pg_catalog.decode(ts_value->'source_text_sha256'->>'value','hex')) THEN
   RAISE EXCEPTION 'private timestamp projection mismatch';
  END IF;
  INSERT INTO ingestion.canonical_observation_source_timestamps(tenant_id,staging_record_id,timestamp_kind,presence_state,raw_value,local_datetime,zone_basis,zone_name,utc_offset_seconds,instant_utc,precision,parser_key,parser_version)
  VALUES(p_tenant,staging,ts_pair.kind,ts->>'state',raw_timestamp->>'value',(ts_value->>'local_datetime')::timestamp,ts_value->>'zone_basis',
   CASE WHEN ts_value->'zone_name'->>'state'='PRESENT' THEN ts_value->'zone_name'->>'value' END,
   CASE WHEN ts_value->'offset'->>'state'='PRESENT' THEN (ts_value->'offset'->>'value')::integer END,
   CASE WHEN ts_value->'instant_utc'->>'state'='PRESENT' THEN (ts_value->'instant_utc'->>'value')::timestamptz END,
   ts_value->>'precision',context.parser_key,context.parser_version);
 END LOOP;
 classification_hash:=ingestion.classification_materialization_fingerprint_v1(p_tenant,p_batch,staging,pg_catalog.sha256(envelope_bytes),context.manifest_key,context.manifest_version);
 INSERT INTO ingestion.staging_classification_materializations(tenant_id,staging_record_id,batch_id,projection_state,evaluation_result,result_contract_version,result_manifest_bytes,materialization_fingerprint_version,materialization_fingerprint_sha256)
 VALUES(p_tenant,staging,p_batch,classification->>'projection_state','NOT_EVALUATED',1,
  ingestion.canonical_json_bytes_v1(pg_catalog.jsonb_build_object('evaluation_result','NOT_EVALUATED')),1,classification_hash);
 RETURN staging;
END $$;

CREATE OR REPLACE FUNCTION ingestion.canonical_member_bytes_v1(p_tenant uuid,p_staging uuid,p_sequence bigint)
RETURNS bytea LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT ingestion.canonical_json_bytes_v1(pg_catalog.jsonb_build_object(
  'canonical_envelope_sha256',pg_catalog.encode(c.canonical_envelope_sha256,'hex'),
  'canonical_member_version',1,'definition_identity',ingestion.optional_identity_json_v1(c.definition_identity_version,c.definition_identity_sha256),
  'domain','TIVM/SNAPSHOT_V2/CANONICAL_MEMBER','exposure_identity',ingestion.optional_identity_json_v1(c.exposure_identity_version,c.exposure_identity_sha256),
  'occurrence_strategy',c.occurrence_strategy,'processability_state',c.processability_state,'record_sequence',p_sequence,
  'source_asset_identity',ingestion.optional_identity_json_v1(c.source_asset_identity_version,c.source_asset_identity_sha256),
  'source_occurrence_fingerprint',ingestion.optional_identity_json_v1(c.source_occurrence_fingerprint_version,c.source_occurrence_fingerprint_sha256),
  'source_occurrence_identity',ingestion.optional_identity_json_v1(c.source_occurrence_identity_version,c.source_occurrence_identity_sha256),
  'source_record_fingerprint',pg_catalog.jsonb_build_object('state','ABSENT'),'staging_record_id',c.staging_record_id::text))
 FROM ingestion.staging_canonical_observations c
 WHERE c.tenant_id=p_tenant AND c.staging_record_id=p_staging
$$;

CREATE OR REPLACE FUNCTION ingestion.classification_member_bytes_v1(p_tenant uuid,p_staging uuid,p_sequence bigint)
RETURNS bytea LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT ingestion.canonical_json_bytes_v1(pg_catalog.jsonb_build_object(
  'classification_member_version',1,'domain','TIVM/SNAPSHOT_V2/CLASSIFICATION_MEMBER',
  'evaluation_result',m.evaluation_result,'materialization_fingerprint_sha256',pg_catalog.encode(m.materialization_fingerprint_sha256,'hex'),
  'materialization_fingerprint_version',m.materialization_fingerprint_version,'projection_state',m.projection_state,
  'record_sequence',p_sequence,'result_contract_version',m.result_contract_version,
  'result_manifest_sha256',pg_catalog.encode(m.result_manifest_sha256,'hex'),'staging_record_id',m.staging_record_id::text))
 FROM ingestion.staging_classification_materializations m
 WHERE m.tenant_id=p_tenant AND m.staging_record_id=p_staging
$$;

CREATE OR REPLACE FUNCTION ingestion.issue_member_bytes_v1(p_tenant uuid,p_issue uuid,p_sequence bigint)
RETURNS bytea LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT ingestion.canonical_json_bytes_v1(pg_catalog.jsonb_build_object(
  'code',i.issue_code,'disposition_effect',i.disposition_effect,'domain','TIVM/SNAPSHOT_V2/ISSUE_MEMBER',
  'field_path',CASE WHEN i.field_path IS NULL THEN pg_catalog.jsonb_build_object('state','ABSENT') ELSE pg_catalog.jsonb_build_object('state','PRESENT','value',i.field_path) END,
  'issue_member_version',1,'issue_sequence',p_sequence,'phase',i.phase,
  'record_sequence',CASE WHEN s.record_sequence IS NULL THEN pg_catalog.jsonb_build_object('state','ABSENT') ELSE pg_catalog.jsonb_build_object('state','PRESENT','value',s.record_sequence) END,
  'safe_details_sha256',CASE WHEN i.details='{}'::jsonb THEN pg_catalog.jsonb_build_object('state','ABSENT') ELSE pg_catalog.jsonb_build_object('sha256',pg_catalog.encode(pg_catalog.sha256(ingestion.canonical_json_bytes_v1(i.details)),'hex'),'state','PRESENT') END,
  'safe_message_sha256',pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(i.safe_message,'UTF8')),'hex'),
  'severity',i.severity,'staging_issue_id',i.id::text))
 FROM ingestion.staging_issues i LEFT JOIN ingestion.staging_records s
  ON (s.tenant_id,s.id,s.batch_id)=(i.tenant_id,i.staging_record_id,i.batch_id)
 WHERE i.tenant_id=p_tenant AND i.id=p_issue AND i.issue_sequence=p_sequence
$$;

CREATE OR REPLACE FUNCTION ingestion.membership_chain_v1(
 p_domain text,p_snapshot uuid,p_kind text,p_count bigint
) RETURNS bytea LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE state bytea; row_item record; seen bigint:=0; member bytea;
BEGIN
 IF p_kind NOT IN ('canonical','classification','issues') OR p_count<0
    OR (p_kind IN ('canonical','classification') AND p_count>10000000)
    OR (p_kind='issues' AND p_count>50000000) THEN RAISE EXCEPTION 'invalid chain input'; END IF;
 state:=pg_catalog.sha256(ingestion.lp_utf8_v1(p_domain)||ingestion.uint16_be_v1(1)||pg_catalog.int8send(p_count));
 IF p_kind IN ('canonical','classification') THEN
  FOR row_item IN SELECT m.member_sequence,m.canonical_member_bytes,m.classification_member_bytes
   FROM ingestion.technical_snapshot_v2_record_members m JOIN ingestion.technical_snapshots_v2 s
   ON (s.tenant_id,s.id)=(m.tenant_id,m.snapshot_id) WHERE m.snapshot_id=p_snapshot ORDER BY m.member_sequence LOOP
   seen:=seen+1; IF row_item.member_sequence<>seen THEN RAISE EXCEPTION 'non-contiguous member sequence'; END IF;
   member:=CASE WHEN p_kind='canonical' THEN row_item.canonical_member_bytes ELSE row_item.classification_member_bytes END;
   state:=pg_catalog.sha256(state||pg_catalog.int8send(seen)||pg_catalog.int4send(pg_catalog.octet_length(member))||pg_catalog.sha256(member));
  END LOOP;
 ELSE
  FOR row_item IN SELECT m.issue_sequence,m.issue_member_bytes
   FROM ingestion.technical_snapshot_v2_issue_members m JOIN ingestion.technical_snapshots_v2 s
   ON (s.tenant_id,s.id)=(m.tenant_id,m.snapshot_id) WHERE m.snapshot_id=p_snapshot ORDER BY m.issue_sequence LOOP
   seen:=seen+1; IF row_item.issue_sequence<>seen THEN RAISE EXCEPTION 'non-contiguous issue sequence'; END IF;
   member:=row_item.issue_member_bytes;
   state:=pg_catalog.sha256(state||pg_catalog.int8send(seen)||pg_catalog.int4send(pg_catalog.octet_length(member))||pg_catalog.sha256(member));
  END LOOP;
 END IF;
 IF seen<>p_count THEN RAISE EXCEPTION 'member cardinality mismatch'; END IF;
 RETURN state;
END $$;

CREATE FUNCTION ingestion.enforce_universal_issue_barrier_v1() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE row_value ingestion.staging_issues; contract_state text; next_sequence bigint; record_sequence integer;
 prior_record_sequence integer; prior_occurred_at timestamptz; prior_id uuid; context_tenant uuid;
BEGIN
 IF TG_OP='INSERT' THEN
  row_value:=NEW;
 ELSIF TG_OP='DELETE' THEN
  row_value:=OLD;
 ELSE
  IF OLD.tenant_id IS DISTINCT FROM NEW.tenant_id THEN RAISE EXCEPTION 'tenant mismatch'; END IF;
  row_value:=NEW;
 END IF;
 IF session_user<>'tivm_core_migrator' THEN
  context_tenant:=iam.current_tenant_id();
  IF row_value.tenant_id IS DISTINCT FROM context_tenant THEN RAISE EXCEPTION 'tenant mismatch'; END IF;
 END IF;
 IF NOT EXISTS(SELECT 1 FROM ingestion.import_batch_universal_contracts c
               WHERE c.tenant_id=row_value.tenant_id AND c.batch_id=row_value.batch_id) THEN
  RETURN CASE WHEN TG_OP='DELETE' THEN OLD ELSE NEW END;
 END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock_shared(ingestion.universal_batch_lock_key_v1(row_value.tenant_id,row_value.batch_id));
 SELECT canonical_set_state INTO contract_state FROM ingestion.import_batch_universal_contracts
 WHERE tenant_id=row_value.tenant_id AND batch_id=row_value.batch_id FOR UPDATE;
 IF contract_state<>'OPEN' THEN RAISE EXCEPTION 'universal issue set is sealed'; END IF;
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'universal issues are append-only'; END IF;
 IF NEW.issue_sequence IS NOT NULL THEN RAISE EXCEPTION 'issue_sequence is server-owned'; END IF;
 IF NEW.staging_record_id IS NOT NULL AND EXISTS(SELECT 1 FROM ingestion.staging_canonical_observations c
   WHERE c.tenant_id=NEW.tenant_id AND c.staging_record_id=NEW.staging_record_id) THEN
  RAISE EXCEPTION 'observation issue set is closed';
 END IF;
 SELECT s.record_sequence INTO record_sequence FROM ingestion.staging_records s
 WHERE s.tenant_id=NEW.tenant_id AND s.id=NEW.staging_record_id AND s.batch_id=NEW.batch_id FOR UPDATE;
 SELECT COALESCE(pg_catalog.max(issue_sequence),0)+1 INTO next_sequence FROM ingestion.staging_issues
 WHERE tenant_id=NEW.tenant_id AND batch_id=NEW.batch_id;
 SELECT s.record_sequence,i.occurred_at,i.id INTO prior_record_sequence,prior_occurred_at,prior_id
 FROM ingestion.staging_issues i LEFT JOIN ingestion.staging_records s
  ON (s.tenant_id,s.id,s.batch_id)=(i.tenant_id,i.staging_record_id,i.batch_id)
 WHERE i.tenant_id=NEW.tenant_id AND i.batch_id=NEW.batch_id AND i.issue_sequence=next_sequence-1;
 IF prior_id IS NOT NULL AND ROW(CASE WHEN record_sequence IS NULL THEN 0 ELSE 1 END,COALESCE(record_sequence,0),NEW.occurred_at,NEW.id)
    < ROW(CASE WHEN prior_record_sequence IS NULL THEN 0 ELSE 1 END,COALESCE(prior_record_sequence,0),prior_occurred_at,prior_id) THEN
  RAISE EXCEPTION 'universal issue total order regression';
 END IF;
 NEW.issue_sequence:=next_sequence; RETURN NEW;
END $$;

CREATE TRIGGER trg_staging_issues_universal_barrier BEFORE INSERT OR UPDATE OR DELETE
ON ingestion.staging_issues FOR EACH ROW EXECUTE FUNCTION ingestion.enforce_universal_issue_barrier_v1();

CREATE FUNCTION ingestion.validate_classification_projection_v1() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE tenant uuid:=COALESCE(NEW.tenant_id,OLD.tenant_id); staging uuid:=COALESCE(NEW.staging_record_id,OLD.staging_record_id);
BEGIN
 IF EXISTS(SELECT 1 FROM ingestion.staging_canonical_observations c
  JOIN ingestion.staging_classification_materializations m USING(tenant_id,staging_record_id)
  WHERE c.tenant_id=tenant AND c.staging_record_id=staging
    AND (c.batch_id,c.classification_projection_state) IS DISTINCT FROM (m.batch_id,m.projection_state)) THEN
  RAISE EXCEPTION 'classification projection materialization mismatch';
 END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER trg_stg_canonical_classification_match AFTER INSERT OR UPDATE
ON ingestion.staging_canonical_observations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
EXECUTE FUNCTION ingestion.validate_classification_projection_v1();
CREATE CONSTRAINT TRIGGER trg_stg_classification_canonical_match AFTER INSERT OR UPDATE
ON ingestion.staging_classification_materializations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
EXECUTE FUNCTION ingestion.validate_classification_projection_v1();
""")

    op.execute(r"""
CREATE FUNCTION ingestion.materialize_universal_resolution_v1(
 p_tenant uuid,p_staging uuid,p_expected_version bigint,p_resolution_state varchar,p_asset uuid
) RETURNS varchar LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE resolution record; staging_asset uuid; finding_hash bytea; materialization_hash bytea;
BEGIN
 IF p_tenant IS DISTINCT FROM iam.current_tenant_id() OR p_resolution_state NOT IN ('MATCHED','NOT_PROCESSABLE') THEN
  RAISE EXCEPTION 'invalid materialization command';
 END IF;
 SELECT r.batch_id,r.technical_snapshot_v2_id INTO resolution
 FROM ingestion.staging_universal_resolutions r WHERE r.tenant_id=p_tenant AND r.staging_record_id=p_staging
 AND r.state='PENDING' AND r.version_no=p_expected_version;
 IF NOT FOUND THEN RAISE EXCEPTION 'resolution lifecycle/version conflict'; END IF;
 PERFORM 1 FROM ingestion.import_batches WHERE tenant_id=p_tenant AND id=resolution.batch_id FOR UPDATE;
 PERFORM 1 FROM ingestion.technical_snapshots_v2 WHERE tenant_id=p_tenant
 AND id=resolution.technical_snapshot_v2_id AND batch_id=resolution.batch_id AND state='FINALIZED' FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'resolution requires finalized snapshot'; END IF;
 SELECT resolved_asset_id INTO staging_asset FROM ingestion.staging_records
 WHERE tenant_id=p_tenant AND id=p_staging AND batch_id=resolution.batch_id FOR UPDATE;
 SELECT r.batch_id,r.technical_snapshot_v2_id,c.definition_identity_sha256,c.exposure_identity_sha256,c.processability_state
 INTO resolution FROM ingestion.staging_universal_resolutions r
 JOIN ingestion.staging_canonical_observations c USING(tenant_id,staging_record_id,batch_id)
 WHERE r.tenant_id=p_tenant AND r.staging_record_id=p_staging AND r.state='PENDING'
 AND r.version_no=p_expected_version FOR UPDATE OF r;
 IF NOT FOUND THEN RAISE EXCEPTION 'resolution lifecycle/version conflict'; END IF;
 IF p_resolution_state='MATCHED' THEN
  IF p_asset IS NULL OR p_asset IS DISTINCT FROM staging_asset OR resolution.processability_state<>'PROCESSABLE' THEN
   RAISE EXCEPTION 'resolved asset mismatch';
  END IF;
  PERFORM 1 FROM asset.assets WHERE tenant_id=p_tenant AND id=p_asset FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'resolved asset is unavailable'; END IF;
  finding_hash:=ingestion.finding_identity_v2(p_tenant,p_asset,resolution.definition_identity_sha256,resolution.exposure_identity_sha256);
  materialization_hash:=ingestion.resolution_materialization_fingerprint_v1(
   p_tenant,p_staging,resolution.technical_snapshot_v2_id,p_asset,'MATCHED','UNIVERSAL_FINDING',2,finding_hash);
 ELSE
  IF p_asset IS NOT NULL OR resolution.processability_state<>'NOT_PROCESSABLE' THEN RAISE EXCEPTION 'not-processable resolution mismatch'; END IF;
 END IF;
 UPDATE ingestion.staging_universal_resolutions SET resolution_state=p_resolution_state,
  resolved_asset_id=p_asset,finding_identity_scheme=CASE WHEN p_resolution_state='MATCHED' THEN 'UNIVERSAL_FINDING' END,
  finding_identity_version=CASE WHEN p_resolution_state='MATCHED' THEN 2 END,
  finding_identity_sha256=finding_hash,materialization_fingerprint_version=CASE WHEN p_resolution_state='MATCHED' THEN 1 END,
  materialization_fingerprint_sha256=materialization_hash,state='MATERIALIZED',version_no=2,
  materialized_at=pg_catalog.clock_timestamp()
 WHERE tenant_id=p_tenant AND staging_record_id=p_staging AND state='PENDING' AND version_no=p_expected_version;
 IF NOT FOUND THEN RAISE EXCEPTION 'resolution lifecycle/version conflict'; END IF;
 RETURN 'MATERIALIZED';
END $$;
""")

    op.execute(r"""
CREATE OR REPLACE FUNCTION ingestion.finalize_technical_snapshot_v2(
 p_tenant uuid,p_batch uuid,p_session_digest bytea,p_correlation uuid
) RETURNS TABLE(snapshot_id uuid,snapshot_sha256 bytea,replayed boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE context record; locked record; prior ingestion.command_receipts; actor uuid; profile_id uuid; parser_id uuid;
 snapshot uuid; canonical_root bytea; classification_root bytea; issue_root bytea;
 persisted_canonical_root bytea; persisted_classification_root bytea; persisted_issue_root bytea;
 canonical_header bytea; classification_header bytea; issue_header bytea; snapshot_header bytea;
 request_hash bytea; result_hash bytea; member bytea; row_item record; sequence bigint:=0;
 record_count bigint; issue_count bigint; processable_count bigint; not_processable_count bigint;
 evaluable_count bigint; not_evaluable_count bigint; warning_count bigint; error_count bigint; affected bigint;
BEGIN
 IF p_tenant IS DISTINCT FROM iam.current_tenant_id() OR pg_catalog.octet_length(p_session_digest)<>32 THEN
  RAISE EXCEPTION 'invalid Snapshot V2 context';
 END IF;
 SELECT c.*,u.binding_version,u.source_contract_descriptor_sha256,m.authority_key,m.authority_registry_version,
  m.descriptor_sha256,m.mapping_descriptor_sha256,m.source_asset_selector_sha256,m.compatibility_sha256,
  art.sha256 artifact_sha256
 INTO context FROM ingestion.import_batch_universal_contracts c
 JOIN ingestion.import_batches b ON (b.tenant_id,b.id)=(c.tenant_id,c.batch_id)
 JOIN ingestion.ingestion_artifacts art ON (art.tenant_id,art.id)=(b.tenant_id,b.artifact_id)
 JOIN source.source_contract_universal_bindings u ON u.id=c.binding_id
 JOIN ingestion.universal_source_manifests m ON (m.manifest_key,m.manifest_version)=(c.manifest_key,c.manifest_version)
 WHERE c.tenant_id=p_tenant AND c.batch_id=p_batch;
 IF NOT FOUND THEN RAISE EXCEPTION 'universal batch contract not found'; END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('AUTHORITY',context.authority_key,context.authority_registry_version));
 PERFORM pg_catalog.pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('MANIFEST',context.manifest_key,context.manifest_version));
 PERFORM pg_catalog.pg_advisory_xact_lock_shared(ingestion.universal_catalog_lock_key_v1('BINDING',context.binding_id::text,context.binding_version));
 PERFORM pg_catalog.pg_advisory_xact_lock(ingestion.universal_batch_lock_key_v1(p_tenant,p_batch));
 PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('TIVM/FINALIZE_TECHNICAL_SNAPSHOT_V2/V1/'||p_tenant::text||'/'||p_correlation::text,0));
 SELECT * INTO prior FROM ingestion.command_receipts WHERE tenant_id=p_tenant AND correlation_id=p_correlation;
 IF FOUND THEN
  IF prior.command_type<>'FINALIZE_TECHNICAL_SNAPSHOT_V2' OR prior.batch_id<>p_batch THEN RAISE EXCEPTION 'snapshot finalization correlation conflict'; END IF;
  RETURN QUERY SELECT prior.result_id,s.snapshot_sha256,true FROM ingestion.technical_snapshots_v2 s
   WHERE s.tenant_id=p_tenant AND s.id=prior.result_id AND s.state='FINALIZED';
  RETURN;
 END IF;
 SELECT c.canonical_set_state,c.version_no contract_version,b.state,b.version_no batch_version
 INTO locked FROM ingestion.import_batch_universal_contracts c JOIN ingestion.import_batches b
 ON (b.tenant_id,b.id)=(c.tenant_id,c.batch_id) WHERE c.tenant_id=p_tenant AND c.batch_id=p_batch
 FOR UPDATE OF c,b;
 IF locked.canonical_set_state<>'OPEN' OR locked.contract_version<>1 OR locked.state<>'VALIDATED' THEN
  RAISE EXCEPTION 'Snapshot V2 requires OPEN contract and VALIDATED batch';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM source.source_contract_universal_bindings u
  JOIN ingestion.universal_source_manifests m ON (m.manifest_key,m.manifest_version)=(u.manifest_key,u.manifest_version)
  JOIN ingestion.definition_authority_registry a ON (a.authority_key,a.registry_version)=(m.authority_key,m.authority_registry_version)
  WHERE u.id=context.binding_id AND u.status='ENABLED' AND m.status='APPROVED' AND a.status='ACTIVE') THEN
  RAISE EXCEPTION 'catalog is no longer effective';
 END IF;
 SELECT resolved.principal_id INTO actor FROM iam.resolve_auth_session(p_session_digest) resolved;
 IF actor IS NULL OR NOT EXISTS(SELECT 1 FROM iam.memberships WHERE tenant_id=p_tenant AND principal_id=actor AND status='ACTIVE') THEN
  RAISE EXCEPTION 'invalid Snapshot V2 actor';
 END IF;
 SELECT id INTO profile_id FROM ingestion.profile_runs WHERE tenant_id=p_tenant AND batch_id=p_batch
 AND state='SUCCEEDED' AND artifact_sha256=context.artifact_sha256 ORDER BY run_sequence DESC LIMIT 1;
 SELECT id INTO parser_id FROM ingestion.parser_runs WHERE tenant_id=p_tenant AND batch_id=p_batch
 AND state='SUCCEEDED' AND artifact_sha256=context.artifact_sha256 AND total_records=context.expected_record_count
 ORDER BY run_sequence DESC LIMIT 1;
 IF profile_id IS NULL OR parser_id IS NULL THEN RAISE EXCEPTION 'Snapshot V2 run compatibility mismatch'; END IF;
 SELECT count(*) INTO record_count FROM ingestion.staging_records WHERE tenant_id=p_tenant AND batch_id=p_batch;
 IF record_count<>context.expected_record_count OR EXISTS(SELECT 1 FROM ingestion.staging_records s
  LEFT JOIN ingestion.staging_canonical_observations c ON (c.tenant_id,c.staging_record_id,c.batch_id)=(s.tenant_id,s.id,s.batch_id)
  LEFT JOIN ingestion.staging_classification_materializations m ON (m.tenant_id,m.staging_record_id,m.batch_id)=(s.tenant_id,s.id,s.batch_id)
  WHERE s.tenant_id=p_tenant AND s.batch_id=p_batch AND (s.validation_state='PENDING' OR c.staging_record_id IS NULL OR m.staging_record_id IS NULL
   OR m.evaluation_result<>'NOT_EVALUATED' OR m.result_contract_version<>1 OR c.classification_projection_state<>m.projection_state))
  OR (SELECT count(*) FROM ingestion.staging_canonical_observations WHERE tenant_id=p_tenant AND batch_id=p_batch)<>record_count
  OR (SELECT count(*) FROM ingestion.staging_classification_materializations WHERE tenant_id=p_tenant AND batch_id=p_batch)<>record_count THEN
  RAISE EXCEPTION 'Snapshot V2 canonical coverage mismatch';
 END IF;
 IF EXISTS(SELECT 1 FROM (SELECT i.issue_sequence,
   pg_catalog.row_number() OVER(ORDER BY s.record_sequence NULLS FIRST,i.occurred_at,i.id) expected_sequence
   FROM ingestion.staging_issues i LEFT JOIN ingestion.staging_records s
   ON (s.tenant_id,s.id,s.batch_id)=(i.tenant_id,i.staging_record_id,i.batch_id)
   WHERE i.tenant_id=p_tenant AND i.batch_id=p_batch) ordered
  WHERE issue_sequence IS DISTINCT FROM expected_sequence) THEN RAISE EXCEPTION 'Snapshot V2 issue order mismatch'; END IF;
 IF EXISTS(SELECT 1 FROM ingestion.staging_canonical_observations c
  WHERE c.tenant_id=p_tenant AND c.batch_id=p_batch AND c.canonical_envelope_bytes IS DISTINCT FROM ingestion.canonical_json_bytes_v1(pg_catalog.convert_from(c.canonical_envelope_bytes,'UTF8')::jsonb)) THEN
  RAISE EXCEPTION 'canonical envelope bytes diverged';
 END IF;
 SELECT count(*) FILTER(WHERE processability_state='PROCESSABLE'),count(*) FILTER(WHERE processability_state='NOT_PROCESSABLE'),
  count(*) FILTER(WHERE classification_projection_state='EVALUABLE'),count(*) FILTER(WHERE classification_projection_state='NOT_EVALUABLE')
 INTO processable_count,not_processable_count,evaluable_count,not_evaluable_count
 FROM ingestion.staging_canonical_observations WHERE tenant_id=p_tenant AND batch_id=p_batch;
 SELECT count(*),count(*) FILTER(WHERE severity='WARNING'),count(*) FILTER(WHERE severity='ERROR')
 INTO issue_count,warning_count,error_count FROM ingestion.staging_issues WHERE tenant_id=p_tenant AND batch_id=p_batch;
 canonical_root:=pg_catalog.sha256(ingestion.lp_utf8_v1('TIVM/SNAPSHOT_V2/CANONICAL_MEMBERS')||ingestion.uint16_be_v1(1)||pg_catalog.int8send(record_count));
 classification_root:=pg_catalog.sha256(ingestion.lp_utf8_v1('TIVM/SNAPSHOT_V2/CLASSIFICATION_MEMBERS')||ingestion.uint16_be_v1(1)||pg_catalog.int8send(record_count));
 FOR row_item IN SELECT id,record_sequence FROM ingestion.staging_records WHERE tenant_id=p_tenant AND batch_id=p_batch ORDER BY record_sequence LOOP
  sequence:=sequence+1; IF row_item.record_sequence<>sequence THEN RAISE EXCEPTION 'Snapshot V2 record sequence gap'; END IF;
  member:=ingestion.canonical_member_bytes_v1(p_tenant,row_item.id,sequence);
  canonical_root:=pg_catalog.sha256(canonical_root||pg_catalog.int8send(sequence)||pg_catalog.int4send(pg_catalog.octet_length(member))||pg_catalog.sha256(member));
  member:=ingestion.classification_member_bytes_v1(p_tenant,row_item.id,sequence);
  classification_root:=pg_catalog.sha256(classification_root||pg_catalog.int8send(sequence)||pg_catalog.int4send(pg_catalog.octet_length(member))||pg_catalog.sha256(member));
 END LOOP;
 issue_root:=pg_catalog.sha256(ingestion.lp_utf8_v1('TIVM/SNAPSHOT_V2/ISSUE_MEMBERS')||ingestion.uint16_be_v1(1)||pg_catalog.int8send(issue_count));
 FOR row_item IN SELECT id,issue_sequence FROM ingestion.staging_issues WHERE tenant_id=p_tenant AND batch_id=p_batch ORDER BY issue_sequence LOOP
  member:=ingestion.issue_member_bytes_v1(p_tenant,row_item.id,row_item.issue_sequence);
  issue_root:=pg_catalog.sha256(issue_root||pg_catalog.int8send(row_item.issue_sequence)||pg_catalog.int4send(pg_catalog.octet_length(member))||pg_catalog.sha256(member));
 END LOOP;
 canonical_header:=ingestion.canonical_header_bytes_v1(context.compatibility_sha256,canonical_root,record_count,record_count,processable_count,not_processable_count);
 classification_header:=ingestion.classification_header_bytes_v1(context.compatibility_sha256,classification_root,record_count,evaluable_count,not_evaluable_count);
 issue_header:=ingestion.issue_header_bytes_v1(context.compatibility_sha256,issue_root,issue_count,warning_count,error_count);
 snapshot_header:=ingestion.snapshot_header_bytes_v2(p_tenant,p_batch,context.artifact_sha256,context.manifest_key,context.manifest_version,canonical_header,classification_header,issue_header,record_count);
 request_hash:=pg_catalog.sha256(ingestion.canonical_json_bytes_v1(pg_catalog.jsonb_build_object(
  'batch_id',p_batch::text,'canonical_header_sha256',pg_catalog.encode(pg_catalog.sha256(canonical_header),'hex'),
  'command','FINALIZE_TECHNICAL_SNAPSHOT_V2','command_version',1,'correlation_id',p_correlation::text,
  'issue_header_sha256',pg_catalog.encode(pg_catalog.sha256(issue_header),'hex'),
  'classification_header_sha256',pg_catalog.encode(pg_catalog.sha256(classification_header),'hex'),'tenant_id',p_tenant::text)));
 snapshot:=pg_catalog.uuidv7();
 INSERT INTO ingestion.technical_snapshots_v2(id,tenant_id,batch_id,profile_run_id,parser_run_id,manifest_key,manifest_version,
  artifact_sha256,source_contract_descriptor_sha256,authority_registry_version,canonical_schema_version,canonicalization_version,
  parser_descriptor_sha256,mapping_descriptor_sha256,normalizer_manifest_sha256,snapshot_schema_version,membership_chain_version,
  canonical_manifest_version,canonical_manifest_bytes,canonical_membership_root_sha256,classification_manifest_version,
  classification_manifest_bytes,classification_membership_root_sha256,issue_manifest_version,issue_manifest_bytes,
  issue_membership_root_sha256,snapshot_manifest_version,snapshot_manifest_bytes,total_records,canonical_records,processable_records,
  not_processable_records,not_evaluable_records,classification_not_evaluated_records,warning_count,error_count,state,created_by_principal_id,version_no)
 VALUES(snapshot,p_tenant,p_batch,profile_id,parser_id,context.manifest_key,context.manifest_version,context.artifact_sha256,
  context.source_contract_descriptor_sha256,context.authority_registry_version,1,1,context.descriptor_sha256,
  context.mapping_descriptor_sha256,context.source_asset_selector_sha256,2,1,1,canonical_header,canonical_root,1,
  classification_header,classification_root,1,issue_header,issue_root,1,snapshot_header,record_count,record_count,processable_count,
  not_processable_count,not_evaluable_count,record_count,warning_count,error_count,'BUILDING',actor,1);
 INSERT INTO ingestion.technical_snapshot_v2_record_members(tenant_id,snapshot_id,member_sequence,staging_record_id,canonical_member_bytes,classification_member_bytes)
 SELECT p_tenant,snapshot,s.record_sequence,s.id,ingestion.canonical_member_bytes_v1(p_tenant,s.id,s.record_sequence),
  ingestion.classification_member_bytes_v1(p_tenant,s.id,s.record_sequence)
 FROM ingestion.staging_records s WHERE s.tenant_id=p_tenant AND s.batch_id=p_batch ORDER BY s.record_sequence;
 INSERT INTO ingestion.technical_snapshot_v2_issue_members(tenant_id,snapshot_id,issue_sequence,staging_issue_id,issue_member_bytes)
 SELECT p_tenant,snapshot,i.issue_sequence,i.id,ingestion.issue_member_bytes_v1(p_tenant,i.id,i.issue_sequence)
 FROM ingestion.staging_issues i WHERE i.tenant_id=p_tenant AND i.batch_id=p_batch ORDER BY i.issue_sequence;
 persisted_canonical_root:=ingestion.membership_chain_v1('TIVM/SNAPSHOT_V2/CANONICAL_MEMBERS',snapshot,'canonical',record_count);
 persisted_classification_root:=ingestion.membership_chain_v1('TIVM/SNAPSHOT_V2/CLASSIFICATION_MEMBERS',snapshot,'classification',record_count);
 persisted_issue_root:=ingestion.membership_chain_v1('TIVM/SNAPSHOT_V2/ISSUE_MEMBERS',snapshot,'issues',issue_count);
 IF ROW(persisted_canonical_root,persisted_classification_root,persisted_issue_root)
    IS DISTINCT FROM ROW(canonical_root,classification_root,issue_root)
    OR EXISTS(SELECT 1 FROM ingestion.technical_snapshot_v2_record_members m WHERE m.tenant_id=p_tenant AND m.snapshot_id=snapshot
      AND (m.canonical_member_bytes<>ingestion.canonical_member_bytes_v1(p_tenant,m.staging_record_id,m.member_sequence)
       OR m.classification_member_bytes<>ingestion.classification_member_bytes_v1(p_tenant,m.staging_record_id,m.member_sequence)))
    OR EXISTS(SELECT 1 FROM ingestion.technical_snapshot_v2_issue_members m WHERE m.tenant_id=p_tenant AND m.snapshot_id=snapshot
      AND m.issue_member_bytes<>ingestion.issue_member_bytes_v1(p_tenant,m.staging_issue_id,m.issue_sequence))
    OR canonical_header<>ingestion.canonical_header_bytes_v1(context.compatibility_sha256,persisted_canonical_root,record_count,record_count,processable_count,not_processable_count)
    OR classification_header<>ingestion.classification_header_bytes_v1(context.compatibility_sha256,persisted_classification_root,record_count,evaluable_count,not_evaluable_count)
    OR issue_header<>ingestion.issue_header_bytes_v1(context.compatibility_sha256,persisted_issue_root,issue_count,warning_count,error_count)
    OR snapshot_header<>ingestion.snapshot_header_bytes_v2(p_tenant,p_batch,context.artifact_sha256,context.manifest_key,context.manifest_version,canonical_header,classification_header,issue_header,record_count) THEN
  RAISE EXCEPTION 'Snapshot V2 member/root/header divergence';
 END IF;
 UPDATE ingestion.import_batch_universal_contracts SET canonical_set_state='SEALED',sealed_at=pg_catalog.clock_timestamp(),version_no=2
 WHERE tenant_id=p_tenant AND batch_id=p_batch AND canonical_set_state='OPEN' AND version_no=1;
 GET DIAGNOSTICS affected=ROW_COUNT; IF affected<>1 THEN RAISE EXCEPTION 'canonical seal conflict'; END IF;
 INSERT INTO ingestion.staging_universal_resolutions(tenant_id,staging_record_id,batch_id,technical_snapshot_v2_id)
 SELECT tenant_id,staging_record_id,batch_id,snapshot FROM ingestion.staging_canonical_observations
 WHERE tenant_id=p_tenant AND batch_id=p_batch ORDER BY staging_record_id;
 UPDATE ingestion.technical_snapshots_v2 SET state='FINALIZED',finalized_at=pg_catalog.clock_timestamp(),version_no=2
 WHERE tenant_id=p_tenant AND id=snapshot AND state='BUILDING' AND version_no=1;
 GET DIAGNOSTICS affected=ROW_COUNT; IF affected<>1 THEN RAISE EXCEPTION 'Snapshot V2 finalization conflict'; END IF;
 SELECT s.snapshot_sha256 INTO result_hash FROM ingestion.technical_snapshots_v2 s WHERE s.tenant_id=p_tenant AND s.id=snapshot;
 INSERT INTO ingestion.command_receipts(tenant_id,correlation_id,command_type,request_fingerprint,fingerprint_version,batch_id,result_type,result_status,result_id)
 VALUES(p_tenant,p_correlation,'FINALIZE_TECHNICAL_SNAPSHOT_V2',request_hash,1,p_batch,'TECHNICAL_SNAPSHOT_V2','APPLIED',snapshot);
 RETURN QUERY SELECT snapshot,result_hash,false;
END $$;
""")

    op.execute(
        "REVOKE ALL ON FUNCTION ingestion.uint16_be_v1(integer),"
        "ingestion.utf16_sort_key_v1(text),ingestion.canonical_json_text_internal_v1(jsonb,integer),"
        "ingestion.identity_field_bytes_v1(text,text,jsonb,text,boolean),"
        "ingestion.strong_occurrence_identity_v1(uuid,text,text,integer,text),"
        "ingestion.finding_identity_v2(uuid,uuid,bytea,bytea),"
        "ingestion.classification_materialization_fingerprint_v1(uuid,uuid,uuid,bytea,text,integer),"
        "ingestion.resolution_materialization_fingerprint_v1(uuid,uuid,uuid,uuid,text,text,integer,bytea),"
        "ingestion.canonical_header_bytes_v1(bytea,bytea,bigint,bigint,bigint,bigint),"
        "ingestion.classification_header_bytes_v1(bytea,bytea,bigint,bigint,bigint),"
        "ingestion.issue_header_bytes_v1(bytea,bytea,bigint,bigint,bigint),"
        "ingestion.snapshot_header_bytes_v2(uuid,uuid,bytea,text,integer,bytea,bytea,bytea,bigint),"
        "ingestion.optional_identity_json_v1(smallint,bytea),"
        "ingestion.enforce_universal_issue_barrier_v1(),ingestion.validate_classification_projection_v1() "
        "FROM PUBLIC; REVOKE ALL ON FUNCTION "
        "ingestion.materialize_universal_resolution_v1(uuid,uuid,bigint,varchar,uuid) FROM PUBLIC; "
        f"GRANT EXECUTE ON FUNCTION ingestion.materialize_universal_resolution_v1(uuid,uuid,bigint,varchar,uuid) TO {APP_ROLE}"
    )


def upgrade() -> None:
    _require("20260828_0031", "upgrade")
    _global_tables()
    _tenant_tables()
    _extend_legacy()
    _validate_legacy_extensions()
    _security_objects()
    _trusted_security_patch()
    _final_integrity_patch()
    _normative_primitives_patch()


def downgrade() -> None:
    _require("20260829_0032", "downgrade")
    bind = op.get_bind()
    op.execute(
        "LOCK TABLE ingestion.import_batch_universal_contracts,"
        "ingestion.staging_canonical_observations,ingestion.staging_classification_materializations,"
        "ingestion.staging_universal_resolutions,ingestion.technical_snapshots_v2,"
        "ingestion.technical_snapshot_v2_record_members,ingestion.technical_snapshot_v2_issue_members,"
        "source.source_contract_universal_bindings,"
        "ingestion.universal_source_manifests,ingestion.staging_issues,"
        "ingestion.universal_catalog_command_receipts,"
        "ingestion.universal_catalog_events,detection.observation_references "
        "IN ACCESS EXCLUSIVE MODE"
    )
    evidence_queries = (
        "SELECT EXISTS(SELECT 1 FROM ingestion.staging_canonical_observations)",
        "SELECT EXISTS(SELECT 1 FROM ingestion.staging_classification_materializations)",
        "SELECT EXISTS(SELECT 1 FROM ingestion.staging_universal_resolutions)",
        "SELECT EXISTS(SELECT 1 FROM ingestion.technical_snapshots_v2)",
        "SELECT EXISTS(SELECT 1 FROM ingestion.technical_snapshot_v2_record_members)",
        "SELECT EXISTS(SELECT 1 FROM ingestion.technical_snapshot_v2_issue_members)",
        "SELECT EXISTS(SELECT 1 FROM detection.observation_references)",
        "SELECT EXISTS(SELECT 1 FROM ingestion.import_batch_universal_contracts)",
        "SELECT EXISTS(SELECT 1 FROM ingestion.universal_source_manifests)",
        "SELECT EXISTS(SELECT 1 FROM source.source_contract_universal_bindings)",
        "SELECT EXISTS(SELECT 1 FROM ingestion.universal_catalog_command_receipts)",
        "SELECT EXISTS(SELECT 1 FROM ingestion.universal_catalog_events)",
        "SELECT EXISTS(SELECT 1 FROM asset.asset_identifiers WHERE normalizer_version IS NOT NULL)",
        "SELECT EXISTS(SELECT 1 FROM finding.findings WHERE finding_identity_scheme IS NOT NULL OR finding_identity_version IS NOT NULL OR finding_identity_sha256 IS NOT NULL OR definition_identity_version IS NOT NULL OR definition_identity_sha256 IS NOT NULL OR exposure_identity_version IS NOT NULL OR exposure_identity_sha256 IS NOT NULL OR deduplication_version IS NULL)",
        "SELECT EXISTS(SELECT 1 FROM detection.observations WHERE provenance_version=2 OR provenance_v2_snapshot_id IS NOT NULL OR canonical_staging_record_id IS NOT NULL)",
        "SELECT EXISTS(SELECT 1 FROM ingestion.historical_comparisons WHERE technical_snapshot_v2_id IS NOT NULL)",
        "SELECT EXISTS(SELECT 1 FROM ingestion.historical_comparison_records WHERE historical_identity_scheme IS NOT NULL OR candidate_staging_record_id IS NOT NULL)",
        "SELECT EXISTS(SELECT 1 FROM ingestion.staging_issues WHERE issue_sequence IS NOT NULL)",
        "SELECT EXISTS(SELECT 1 FROM ingestion.import_approvals WHERE technical_snapshot_v2_id IS NOT NULL)",
        "SELECT EXISTS(SELECT 1 FROM ingestion.import_reconciliations WHERE technical_snapshot_v2_id IS NOT NULL)",
    )
    if any(bind.execute(sa.text(query)).scalar_one() for query in evidence_queries):
        raise RuntimeError("0032 downgrade refused: V2 evidence exists")
    authority = bind.execute(
        sa.text(
            "SELECT status,encode(descriptor_sha256,'hex') FROM ingestion.definition_authority_registry WHERE authority_key='QUALYS_QID_CATALOG' AND registry_version=1"
        )
    ).one_or_none()
    catalog_shape = bind.execute(
        sa.text(
            "SELECT (SELECT count(*) FROM ingestion.definition_authority_registry),"
            "(SELECT count(*) FROM ingestion.universal_source_manifests)"
        )
    ).one()
    if authority != ("ACTIVE", AUTHORITY_HASH) or catalog_shape != (1, 0):
        raise RuntimeError("0032 downgrade refused: canonical seeds changed")
    op.execute(
        "DROP TRIGGER trg_def_authority_lifecycle ON ingestion.definition_authority_registry; DROP TRIGGER trg_univ_source_manifest_lifecycle ON ingestion.universal_source_manifests; DROP TRIGGER trg_source_contract_univ_lifecycle ON source.source_contract_universal_bindings; DROP TRIGGER trg_technical_snapshot_v2_lifecycle ON ingestion.technical_snapshots_v2; DROP TRIGGER trg_stg_universal_resolution_lifecycle ON ingestion.staging_universal_resolutions; DROP TRIGGER trg_import_batch_univ_lifecycle ON ingestion.import_batch_universal_contracts; DROP TRIGGER trg_snapshot_v2_atomic_commit ON ingestion.import_batch_universal_contracts"
    )
    op.execute(
        "DROP TRIGGER trg_staging_issues_universal_barrier ON ingestion.staging_issues; "
        "DROP TRIGGER trg_stg_canonical_classification_match ON ingestion.staging_canonical_observations; "
        "DROP TRIGGER trg_stg_classification_canonical_match ON ingestion.staging_classification_materializations"
    )
    for schema, table, trigger in (
        (
            "ingestion",
            "universal_catalog_command_receipts",
            "trg_univ_catalog_receipts_append_only",
        ),
        ("ingestion", "universal_catalog_events", "trg_univ_catalog_events_append_only"),
        ("ingestion", "staging_canonical_observations", "trg_stg_canon_append_only"),
        (
            "ingestion",
            "canonical_observation_asset_identifiers",
            "trg_canonical_asset_ids_append_only",
        ),
        (
            "ingestion",
            "canonical_observation_source_timestamps",
            "trg_canonical_timestamps_append_only",
        ),
        (
            "ingestion",
            "staging_classification_materializations",
            "trg_stg_class_materialization_append_only",
        ),
        (
            "ingestion",
            "technical_snapshot_v2_record_members",
            "trg_tech_snapshot_record_members_append_only",
        ),
        (
            "ingestion",
            "technical_snapshot_v2_issue_members",
            "trg_tech_snapshot_issue_members_append_only",
        ),
        ("detection", "observation_references", "trg_observation_references_append_only"),
    ):
        op.execute(f"DROP TRIGGER {trigger} ON {schema}.{table}")
    op.execute(
        "DROP FUNCTION ingestion.finalize_technical_snapshot_v2(uuid,uuid,bytea,uuid) RESTRICT; DROP FUNCTION ingestion.validation_fingerprint_v1(bytea,bytea) RESTRICT; DROP FUNCTION ingestion.qualys_occurrence_fingerprint_v1(uuid,text,bytea,bytea,bytea,jsonb) RESTRICT; DROP FUNCTION ingestion.qualys_source_asset_identity_v1(jsonb) RESTRICT; DROP FUNCTION ingestion.exposure_identity_v1(jsonb) RESTRICT; DROP FUNCTION ingestion.definition_identity_v1(text,text) RESTRICT; DROP FUNCTION ingestion.identity_field_bytes_v1(text,jsonb) RESTRICT; DROP FUNCTION ingestion.identity_field_bytes_v1(text,text,jsonb,text,boolean) RESTRICT; DROP FUNCTION ingestion.complete_technical_snapshot_v2(uuid,uuid,uuid,smallint,bytea,bigint,bigint,bytea,bytea,bytea) RESTRICT; DROP FUNCTION ingestion.materialize_universal_resolution_v1(uuid,uuid,bigint,varchar,uuid) RESTRICT; DROP FUNCTION detection.insert_observation_references_v1(uuid,uuid,jsonb) RESTRICT; DROP FUNCTION ingestion.append_snapshot_v2_issue_members(uuid,uuid,jsonb) RESTRICT; DROP FUNCTION ingestion.append_snapshot_v2_record_members(uuid,uuid,jsonb) RESTRICT; DROP FUNCTION ingestion.begin_technical_snapshot_v2(uuid,uuid,bytea,jsonb) RESTRICT; DROP FUNCTION ingestion.insert_canonical_observation_v1(uuid,uuid,jsonb) RESTRICT; DROP FUNCTION ingestion.internal_insert_fixed_json_v2(regclass,jsonb) RESTRICT; DROP FUNCTION ingestion.membership_chain_v1(text,uuid,text,bigint) RESTRICT; DROP FUNCTION ingestion.issue_member_bytes_v1(uuid,uuid,bigint) RESTRICT; DROP FUNCTION ingestion.classification_member_bytes_v1(uuid,uuid,bigint) RESTRICT; DROP FUNCTION ingestion.canonical_member_bytes_v1(uuid,uuid,bigint) RESTRICT; DROP FUNCTION ingestion.optional_identity_json_v1(smallint,bytea) RESTRICT; DROP FUNCTION ingestion.snapshot_header_bytes_v2(uuid,uuid,bytea,text,integer,bytea,bytea,bytea,bigint) RESTRICT; DROP FUNCTION ingestion.issue_header_bytes_v1(bytea,bytea,bigint,bigint,bigint) RESTRICT; DROP FUNCTION ingestion.classification_header_bytes_v1(bytea,bytea,bigint,bigint,bigint) RESTRICT; DROP FUNCTION ingestion.canonical_header_bytes_v1(bytea,bytea,bigint,bigint,bigint,bigint) RESTRICT; DROP FUNCTION ingestion.resolution_materialization_fingerprint_v1(uuid,uuid,uuid,uuid,text,text,integer,bytea) RESTRICT; DROP FUNCTION ingestion.classification_materialization_fingerprint_v1(uuid,uuid,uuid,bytea,text,integer) RESTRICT; DROP FUNCTION ingestion.finding_identity_v2(uuid,uuid,bytea,bytea) RESTRICT; DROP FUNCTION ingestion.strong_occurrence_identity_v1(uuid,text,text,integer,text) RESTRICT; DROP FUNCTION ingestion.validate_classification_projection_v1() RESTRICT; DROP FUNCTION ingestion.enforce_universal_issue_barrier_v1() RESTRICT; DROP FUNCTION ingestion.lp_utf8_v1(text) RESTRICT; DROP FUNCTION ingestion.initialize_import_batch_universal_v2(uuid,uuid,integer) RESTRICT; DROP FUNCTION ingestion.lookup_universal_manifest(varchar,smallint) RESTRICT; DROP FUNCTION ingestion.retire_definition_authority(varchar,smallint,bigint,uuid,bytea,varchar) RESTRICT; DROP FUNCTION ingestion.retire_universal_source_manifest(varchar,smallint,bigint,uuid,bytea,varchar) RESTRICT; DROP FUNCTION source.disable_source_contract_universal_binding(uuid,bigint,uuid,bytea,varchar) RESTRICT; DROP FUNCTION ingestion.lock_canonical_batch_shared_v1(uuid,uuid) RESTRICT; DROP FUNCTION ingestion.universal_catalog_lock_key_v1(text,text,bigint) RESTRICT; DROP FUNCTION ingestion.universal_batch_lock_key_v1(uuid,uuid) RESTRICT; DROP FUNCTION ingestion.enforce_snapshot_v2_atomic_commit() RESTRICT; DROP FUNCTION ingestion.enforce_batch_universal_lifecycle_v2() RESTRICT; DROP FUNCTION ingestion.enforce_resolution_v2_lifecycle() RESTRICT; DROP FUNCTION ingestion.enforce_snapshot_v2_lifecycle() RESTRICT; DROP FUNCTION ingestion.enforce_catalog_lifecycle_v2() RESTRICT; DROP FUNCTION ingestion.reject_append_only_v2() RESTRICT"
    )
    op.execute(
        "DROP FUNCTION ingestion.normative_timestamp_shape_v1(jsonb) RESTRICT; "
        "DROP FUNCTION ingestion.source_timestamp_shape_v1(jsonb) RESTRICT; "
        "DROP FUNCTION ingestion.presence_value_shape_v1(jsonb,text) RESTRICT; "
        "DROP FUNCTION ingestion.canonical_json_bytes_v1(jsonb) RESTRICT; "
        "DROP FUNCTION ingestion.canonical_json_text_v1(jsonb) RESTRICT; "
        "DROP FUNCTION ingestion.canonical_json_text_internal_v1(jsonb,integer) RESTRICT; "
        "DROP FUNCTION ingestion.utf16_sort_key_v1(text) RESTRICT; "
        "DROP FUNCTION ingestion.uint16_be_v1(integer) RESTRICT; "
        "DROP FUNCTION ingestion.jsonb_exact_keys_v1(jsonb,text[]) RESTRICT"
    )
    op.execute(
        "DELETE FROM ingestion.definition_authority_registry WHERE authority_key='QUALYS_QID_CATALOG' AND registry_version=1"
    )
    # Object removal is intentionally explicit and RESTRICT-only after the complete preflight.
    op.execute(
        "ALTER TABLE ingestion.import_reconciliations DROP CONSTRAINT fk_import_reconciliations_approval_scope_v2; ALTER TABLE ingestion.import_reconciliations DROP CONSTRAINT ck_import_reconciliation_snapshot_shape; ALTER TABLE ingestion.import_approvals DROP CONSTRAINT fk_import_approvals_comparison_scope_v2; ALTER TABLE ingestion.import_approvals DROP CONSTRAINT uq_import_approvals_reconciliation_scope_v2; ALTER TABLE ingestion.import_approvals DROP CONSTRAINT ck_import_approval_snapshot_shape; ALTER TABLE ingestion.historical_comparisons DROP CONSTRAINT fk_historical_comparison_snapshot_v2; ALTER TABLE ingestion.historical_comparisons DROP CONSTRAINT uq_historical_comparisons_approval_scope_v2; ALTER TABLE ingestion.historical_comparisons DROP CONSTRAINT ck_historical_comparison_snapshot_shape; ALTER TABLE ingestion.historical_comparison_records DROP CONSTRAINT fk_historical_comparison_records_candidate; ALTER TABLE ingestion.historical_comparison_records DROP CONSTRAINT ck_historical_record_v2_replay_lineage; ALTER TABLE ingestion.historical_comparison_records DROP CONSTRAINT ck_historical_record_candidate_identity; ALTER TABLE ingestion.historical_comparison_records DROP CONSTRAINT ck_historical_record_identity_scheme; ALTER TABLE ingestion.historical_comparison_records DROP CONSTRAINT ck_historical_comparison_records_result_shape; ALTER TABLE ingestion.historical_comparison_records DROP CONSTRAINT ck_historical_comparison_records_result"
    )
    for table in ("import_reconciliations", "import_approvals", "historical_comparisons"):
        op.execute(f"ALTER TABLE ingestion.{table} ALTER COLUMN technical_snapshot_id SET NOT NULL")
        op.execute(f"ALTER TABLE ingestion.{table} DROP COLUMN technical_snapshot_v2_id RESTRICT")
    op.execute(
        "ALTER TABLE ingestion.import_reconciliations DROP COLUMN reconciliation_contract_version RESTRICT; ALTER TABLE ingestion.import_approvals DROP COLUMN approval_contract_version RESTRICT; ALTER TABLE ingestion.historical_comparisons DROP COLUMN comparison_contract_version RESTRICT; ALTER TABLE ingestion.historical_comparison_records DROP COLUMN candidate_staging_record_id RESTRICT; ALTER TABLE ingestion.historical_comparison_records DROP COLUMN historical_identity_scheme RESTRICT"
    )
    op.execute(
        "ALTER TABLE ingestion.historical_comparison_records ADD CONSTRAINT ck_historical_comparison_records_result CHECK(result IN ('NEW','REOBSERVED','EVIDENCE_VARIANT','DUPLICATE','REJECTED','NOT_PROCESSABLE')); "
        "ALTER TABLE ingestion.historical_comparison_records ADD CONSTRAINT ck_historical_comparison_records_result_shape CHECK((result='NEW' AND historical_identity_key IS NOT NULL AND historical_identity_version IS NOT NULL AND matched_finding_id IS NULL AND matched_finding_version IS NULL AND matched_observation_id IS NULL AND duplicate_of_staging_record_id IS NULL AND consolidated_into_staging_record_id IS NULL AND planned_from_staging_record_id IS NULL) OR (result='REOBSERVED' AND historical_identity_key IS NOT NULL AND historical_identity_version IS NOT NULL AND matched_observation_id IS NULL AND duplicate_of_staging_record_id IS NULL AND consolidated_into_staging_record_id IS NULL AND ((matched_finding_id IS NOT NULL AND matched_finding_version>=1 AND planned_from_staging_record_id IS NULL) OR (matched_finding_id IS NULL AND matched_finding_version IS NULL AND planned_from_staging_record_id IS NOT NULL))) OR (result='DUPLICATE' AND historical_identity_key IS NOT NULL AND historical_identity_version IS NOT NULL AND num_nonnulls(matched_observation_id,duplicate_of_staging_record_id)=1 AND consolidated_into_staging_record_id IS NULL AND planned_from_staging_record_id IS NULL) OR (result='EVIDENCE_VARIANT' AND historical_identity_key IS NOT NULL AND historical_identity_version IS NOT NULL AND matched_observation_id IS NULL AND duplicate_of_staging_record_id IS NULL AND consolidated_into_staging_record_id IS NOT NULL AND ((matched_finding_id IS NULL AND matched_finding_version IS NULL) OR (matched_finding_id IS NOT NULL AND matched_finding_version>=1)) AND planned_from_staging_record_id IS NULL) OR (result IN ('REJECTED','NOT_PROCESSABLE') AND historical_identity_key IS NULL AND historical_identity_version IS NULL AND matched_finding_id IS NULL AND matched_finding_version IS NULL AND matched_observation_id IS NULL AND duplicate_of_staging_record_id IS NULL AND consolidated_into_staging_record_id IS NULL AND planned_from_staging_record_id IS NULL))"
    )
    op.execute(
        "DROP INDEX finding.uq_findings_identity_v2; ALTER TABLE finding.findings DROP CONSTRAINT ck_findings_identity_shape; ALTER TABLE finding.findings DROP CONSTRAINT ck_findings_universal_identity; "
        "ALTER TABLE finding.findings ALTER COLUMN deduplication_version SET DEFAULT 1; ALTER TABLE finding.findings ALTER COLUMN deduplication_version SET NOT NULL; ALTER TABLE finding.findings ADD CONSTRAINT ck_findings_identity CHECK((identity_status='CONFIRMED' AND deduplication_key IS NOT NULL AND octet_length(deduplication_key)=32 AND identity_basis<>'PROVISIONAL') OR (identity_status='PROVISIONAL' AND deduplication_key IS NULL AND identity_basis='PROVISIONAL')); ALTER TABLE finding.findings ADD CONSTRAINT ck_findings_dedup_version CHECK(deduplication_version>=1); "
        "CREATE OR REPLACE FUNCTION finding.guard_finding_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$ BEGIN IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.asset_id IS DISTINCT FROM OLD.asset_id OR NEW.finding_type IS DISTINCT FROM OLD.finding_type THEN RAISE EXCEPTION 'finding identity is immutable' USING ERRCODE='23000'; END IF; RETURN NEW; END $$; "
        "ALTER TABLE finding.findings DROP COLUMN finding_identity_sha256 RESTRICT; ALTER TABLE finding.findings DROP COLUMN finding_identity_version RESTRICT; ALTER TABLE finding.findings DROP COLUMN finding_identity_scheme RESTRICT; ALTER TABLE finding.findings DROP COLUMN exposure_identity_sha256 RESTRICT; ALTER TABLE finding.findings DROP COLUMN exposure_identity_version RESTRICT; ALTER TABLE finding.findings DROP COLUMN definition_identity_sha256 RESTRICT; ALTER TABLE finding.findings DROP COLUMN definition_identity_version RESTRICT"
    )
    op.execute(
        "DROP INDEX detection.uq_obs_occ_identity_v2; DROP INDEX detection.uq_obs_occ_fingerprint_v2; ALTER TABLE detection.observations DROP CONSTRAINT ck_observations_provenance_shape_v2; ALTER TABLE detection.observations DROP CONSTRAINT ck_observations_canonical_lineage_v2; ALTER TABLE detection.observations DROP CONSTRAINT ck_observations_provenance; ALTER TABLE detection.observations DROP CONSTRAINT fk_observations_canonical_v2; ALTER TABLE detection.observations DROP CONSTRAINT fk_observations_snapshot_v2; "
        "ALTER TABLE detection.observations DROP COLUMN source_timestamp_manifest_sha256 RESTRICT; ALTER TABLE detection.observations DROP COLUMN finding_identity_sha256 RESTRICT; ALTER TABLE detection.observations DROP COLUMN finding_identity_version RESTRICT; ALTER TABLE detection.observations DROP COLUMN finding_identity_scheme RESTRICT; ALTER TABLE detection.observations DROP COLUMN source_asset_identity_sha256 RESTRICT; ALTER TABLE detection.observations DROP COLUMN source_asset_identity_version RESTRICT; ALTER TABLE detection.observations DROP COLUMN source_occurrence_fingerprint_sha256 RESTRICT; ALTER TABLE detection.observations DROP COLUMN source_occurrence_fingerprint_version RESTRICT; ALTER TABLE detection.observations DROP COLUMN source_occurrence_identity_sha256 RESTRICT; ALTER TABLE detection.observations DROP COLUMN source_occurrence_identity_version RESTRICT; ALTER TABLE detection.observations DROP COLUMN occurrence_strategy RESTRICT; ALTER TABLE detection.observations DROP COLUMN exposure_identity_sha256 RESTRICT; ALTER TABLE detection.observations DROP COLUMN exposure_identity_version RESTRICT; ALTER TABLE detection.observations DROP COLUMN definition_identity_sha256 RESTRICT; ALTER TABLE detection.observations DROP COLUMN definition_identity_version RESTRICT; ALTER TABLE detection.observations DROP COLUMN canonical_staging_record_id RESTRICT; ALTER TABLE detection.observations DROP COLUMN provenance_v2_snapshot_id RESTRICT; ALTER TABLE detection.observations ADD CONSTRAINT ck_observations_provenance CHECK((provenance_version IS NULL AND import_batch_id IS NULL AND artifact_id IS NULL AND source_instance_id IS NULL AND technical_snapshot_id IS NULL AND staging_record_id IS NULL) OR (provenance_version=1 AND import_batch_id IS NOT NULL AND artifact_id IS NOT NULL AND source_instance_id IS NOT NULL AND technical_snapshot_id IS NOT NULL AND staging_record_id IS NOT NULL))"
    )
    op.execute(
        "DROP INDEX asset.uq_asset_ids_strong_v2; DROP INDEX asset.uq_asset_ids_strong_legacy; DROP INDEX asset.uq_asset_ids_exact_v2; DROP INDEX asset.uq_asset_ids_exact_legacy; ALTER TABLE asset.asset_identifiers DROP CONSTRAINT fk_asset_ids_source_instance; ALTER TABLE asset.asset_identifiers DROP CONSTRAINT ck_asset_identifiers_v2_shape; ALTER TABLE asset.asset_identifiers DROP CONSTRAINT ck_asset_identifiers_type; ALTER TABLE asset.asset_identifiers DROP COLUMN identity_strength RESTRICT; ALTER TABLE asset.asset_identifiers DROP COLUMN normalizer_version RESTRICT; ALTER TABLE asset.asset_identifiers DROP COLUMN normalizer_key RESTRICT; ALTER TABLE asset.asset_identifiers DROP COLUMN identifier_namespace RESTRICT; ALTER TABLE asset.asset_identifiers DROP COLUMN source_instance_id RESTRICT; ALTER TABLE asset.asset_identifiers ADD CONSTRAINT ck_asset_identifiers_identifier_type CHECK(identifier_type IN ('IP_ADDRESS','FQDN','HOSTNAME','SOURCE_ASSET_ID'))"
    )
    op.execute(
        "ALTER TABLE asset.asset_identifiers ADD CONSTRAINT uq_asset_identifiers_exact_per_asset UNIQUE(tenant_id,asset_id,source_system,identifier_type,normalized_value); CREATE UNIQUE INDEX uq_asset_identifiers_strong_source ON asset.asset_identifiers(tenant_id,source_system,identifier_type,normalized_value) WHERE identifier_type='SOURCE_ASSET_ID'"
    )
    op.execute(
        "DROP INDEX ingestion.uq_staging_issues_universal_sequence; ALTER TABLE ingestion.staging_issues DROP CONSTRAINT ck_staging_issues_universal_code; ALTER TABLE ingestion.staging_issues DROP COLUMN issue_sequence RESTRICT; ALTER TABLE ingestion.staging_issues DROP CONSTRAINT ck_staging_issues_phase; ALTER TABLE ingestion.staging_issues ADD CONSTRAINT ck_staging_issues_phase CHECK(phase IN ('STORE','PROFILE','PARSE','MAP','NORMALIZE','VALIDATE','RESOLVE_ASSET','CLASSIFY','PREVIEW','PUBLISH','RECONCILE'))"
    )
    for schema, table in (
        ("detection", "observation_references"),
        ("ingestion", "technical_snapshot_v2_issue_members"),
        ("ingestion", "technical_snapshot_v2_record_members"),
        ("ingestion", "staging_universal_resolutions"),
        ("ingestion", "technical_snapshots_v2"),
        ("ingestion", "staging_classification_materializations"),
        ("ingestion", "canonical_observation_source_timestamps"),
        ("ingestion", "canonical_observation_asset_identifiers"),
        ("ingestion", "staging_canonical_observations"),
        ("ingestion", "import_batch_universal_contracts"),
    ):
        op.execute(f"DROP TABLE {schema}.{table} RESTRICT")
    for table in ("universal_catalog_events", "universal_catalog_command_receipts"):
        op.execute(f"DROP TABLE ingestion.{table} RESTRICT")
    op.execute(
        "DROP TABLE source.source_contract_universal_bindings RESTRICT; DROP TABLE ingestion.universal_source_manifests RESTRICT; DROP TABLE ingestion.definition_authority_registry RESTRICT"
    )
