# ruff: noqa: E501
"""Crea la infraestructura persistente inactiva de Inteligencia.

Revision ID: 20260828_0030
Revises: 20260824_0029
Create Date: 2026-08-28 00:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import context, op

revision: str = "20260828_0030"
down_revision: str | Sequence[str] | None = "20260824_0029"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
APP_ROLE = "tivm_core_app"

TABLES = (
    ("source", "intelligence_source_configs"),
    ("ingestion", "intelligence_artifact_blobs"),
    ("ingestion", "intelligence_artifact_manifests"),
    ("ingestion", "intelligence_executions"),
    ("ingestion", "intelligence_batches"),
    ("ingestion", "intelligence_publications"),
    ("ingestion", "intelligence_errors"),
    ("ingestion", "intelligence_technical_events"),
    ("ops", "intelligence_jobs"),
    ("ops", "intelligence_job_targets"),
    ("ops", "intelligence_worker_nodes"),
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
        raise RuntimeError(f"Intelligence runtime {operation} precondition failed")


def _create_tables() -> None:
    op.execute("""
ALTER TABLE source.source_systems DROP CONSTRAINT ck_source_systems_source_kind;
ALTER TABLE source.source_systems ADD CONSTRAINT ck_source_systems_source_kind
 CHECK(source_kind IN ('FILE','HTTP_DATASET','HTTP_API','HYBRID'));
ALTER TABLE knowledge.vulnerability_identifiers
 ADD CONSTRAINT uq_vulnerability_identifiers_id_type UNIQUE(id,identifier_type);

CREATE TABLE source.intelligence_source_configs (
 id uuid DEFAULT uuidv7() NOT NULL,
 source_system_id uuid NOT NULL,
 active_contract_id uuid NOT NULL,
 connector_code varchar(64) NOT NULL,
 mode varchar(16) NOT NULL,
 enabled boolean DEFAULT false NOT NULL,
 schedule_interval interval NOT NULL,
 schedule_anchor_at timestamptz NOT NULL,
 next_due_at timestamptz NOT NULL,
 last_checked_at timestamptz,
 last_success_at timestamptz,
 health_status varchar(16) DEFAULT 'DISABLED' NOT NULL,
 current_error_id uuid,
 credential_ref varchar(255),
 credential_status varchar(32) DEFAULT 'NOT_CONFIGURED' NOT NULL,
 credential_validated_at timestamptz,
 allowlist_policy_code varchar(64) NOT NULL,
 limits_policy_code varchar(64) NOT NULL,
 freshness_policy_code varchar(64) NOT NULL,
 checkpoint_schema_version smallint DEFAULT 1 NOT NULL,
 checkpoint jsonb,
 version_no bigint DEFAULT 1 NOT NULL,
 created_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 updated_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 CONSTRAINT pk_intelligence_source_configs PRIMARY KEY(id),
 CONSTRAINT fk_intel_source_configs_source_system FOREIGN KEY(source_system_id) REFERENCES source.source_systems(id) ON DELETE RESTRICT,
 CONSTRAINT fk_intel_source_configs_contract_system FOREIGN KEY(active_contract_id,source_system_id) REFERENCES source.source_contracts(id,source_system_id) ON DELETE RESTRICT,
 CONSTRAINT uq_intelligence_source_configs_connector UNIQUE(connector_code),
 CONSTRAINT ck_intelligence_source_configs_connector CHECK(char_length(connector_code) BETWEEN 1 AND 64 AND connector_code=upper(connector_code) AND connector_code ~ '^[A-Z][A-Z0-9_]*$'),
 CONSTRAINT ck_intelligence_source_configs_mode CHECK(mode IN ('DATASET','API','HYBRID')),
 CONSTRAINT ck_intelligence_source_configs_schedule CHECK(schedule_interval>interval '0 seconds' AND next_due_at>=schedule_anchor_at),
 CONSTRAINT ck_intelligence_source_configs_health CHECK(health_status IN ('UNKNOWN','HEALTHY','DEGRADED','FAILED','DISABLED')),
 CONSTRAINT ck_intelligence_source_configs_enabled_health CHECK(enabled OR health_status='DISABLED'),
 CONSTRAINT ck_intelligence_source_configs_credential_ref CHECK(credential_ref IS NULL OR (char_length(credential_ref) BETWEEN 3 AND 255 AND credential_ref ~ '^[A-Z][A-Z0-9_.:-]*$')),
 CONSTRAINT ck_intelligence_source_configs_credential_status CHECK(credential_status IN ('NOT_REQUIRED','NOT_CONFIGURED','CONFIGURED_UNVERIFIED','VALID','INVALID')),
 CONSTRAINT ck_intelligence_source_configs_credential_shape CHECK((credential_ref IS NULL AND credential_status IN ('NOT_REQUIRED','NOT_CONFIGURED') AND credential_validated_at IS NULL) OR (credential_ref IS NOT NULL AND credential_status='CONFIGURED_UNVERIFIED' AND credential_validated_at IS NULL) OR (credential_ref IS NOT NULL AND credential_status IN ('VALID','INVALID') AND credential_validated_at IS NOT NULL)),
 CONSTRAINT ck_intelligence_source_configs_policy_codes CHECK(allowlist_policy_code ~ '^[A-Z][A-Z0-9_.:-]{0,63}$' AND limits_policy_code ~ '^[A-Z][A-Z0-9_.:-]{0,63}$' AND freshness_policy_code ~ '^[A-Z][A-Z0-9_.:-]{0,63}$'),
 CONSTRAINT ck_intelligence_source_configs_checkpoint CHECK(checkpoint_schema_version>=1 AND (checkpoint IS NULL OR (jsonb_typeof(checkpoint)='object' AND pg_column_size(checkpoint)<=65536))),
 CONSTRAINT ck_intelligence_source_configs_timestamps CHECK(updated_at>=created_at AND (last_checked_at IS NULL OR last_checked_at>=created_at) AND (last_success_at IS NULL OR (last_checked_at IS NOT NULL AND last_success_at<=last_checked_at))),
 CONSTRAINT ck_intelligence_source_configs_version CHECK(version_no>=1));
CREATE INDEX ix_intel_source_configs_due ON source.intelligence_source_configs(next_due_at,id) WHERE enabled;
CREATE INDEX ix_intel_source_configs_health ON source.intelligence_source_configs(health_status,last_checked_at,id);

CREATE TABLE ops.intelligence_jobs (
 id uuid DEFAULT uuidv7() NOT NULL,
 correlation_id uuid DEFAULT uuidv7() NOT NULL,
 root_correlation_id uuid NOT NULL,
 parent_job_id uuid,
 parent_job_type varchar(32),
 source_config_id uuid,
 job_type varchar(32) NOT NULL,
 trigger_kind varchar(16) NOT NULL,
 state varchar(16) DEFAULT 'PENDING' NOT NULL,
 priority smallint DEFAULT 0 NOT NULL,
 available_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 attempt_no smallint DEFAULT 0 NOT NULL,
 max_immediate_attempts smallint DEFAULT 3 NOT NULL,
 next_retry_at timestamptz,
 claimed_by varchar(128),
 claimed_at timestamptz,
 lease_expires_at timestamptz,
 heartbeat_at timestamptz,
 scope_sha256 bytea NOT NULL,
 request_fingerprint bytea NOT NULL,
 execution_id uuid,
 last_error_id uuid,
 checkpoint jsonb,
 cancel_requested_at timestamptz,
 completed_at timestamptz,
 version_no bigint DEFAULT 1 NOT NULL,
 created_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 updated_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 CONSTRAINT pk_intelligence_jobs PRIMARY KEY(id),
 CONSTRAINT fk_intelligence_jobs_parent FOREIGN KEY(parent_job_id,parent_job_type) REFERENCES ops.intelligence_jobs(id,job_type) ON DELETE RESTRICT,
 CONSTRAINT fk_intelligence_jobs_parent_root FOREIGN KEY(parent_job_id,root_correlation_id) REFERENCES ops.intelligence_jobs(id,root_correlation_id) ON DELETE RESTRICT,
 CONSTRAINT fk_intelligence_jobs_source_config FOREIGN KEY(source_config_id) REFERENCES source.intelligence_source_configs(id) ON DELETE RESTRICT,
 CONSTRAINT uq_intelligence_jobs_correlation UNIQUE(correlation_id),
 CONSTRAINT uq_intelligence_jobs_id_type UNIQUE(id,job_type),
 CONSTRAINT uq_intelligence_jobs_id_root UNIQUE(id,root_correlation_id),
 CONSTRAINT uq_intelligence_jobs_child UNIQUE(parent_job_id,source_config_id,job_type),
 CONSTRAINT ck_intelligence_jobs_type CHECK(job_type IN ('ENRICH_CVES','ENRICH_SOURCE_CVES','SYNC_SOURCE','RECONCILE','RETRY_BATCH')),
 CONSTRAINT ck_intelligence_jobs_trigger CHECK(trigger_kind IN ('IMPORT','SCHEDULER','MANUAL','RECOVERY','RETRY')),
 CONSTRAINT ck_intelligence_jobs_state CHECK(state IN ('PENDING','CLAIMED','RUNNING','RETRY_WAIT','COMPLETED','PARTIAL','FAILED','CANCELLED')),
 CONSTRAINT ck_intelligence_jobs_parent_shape CHECK((job_type='ENRICH_CVES' AND parent_job_id IS NULL AND parent_job_type IS NULL AND source_config_id IS NULL) OR (job_type='ENRICH_SOURCE_CVES' AND parent_job_id IS NOT NULL AND parent_job_type='ENRICH_CVES' AND source_config_id IS NOT NULL) OR (job_type IN ('SYNC_SOURCE','RETRY_BATCH') AND parent_job_id IS NULL AND parent_job_type IS NULL AND source_config_id IS NOT NULL) OR (job_type='RECONCILE' AND parent_job_id IS NULL AND parent_job_type IS NULL)),
 CONSTRAINT ck_intelligence_jobs_attempts CHECK(attempt_no>=0 AND max_immediate_attempts>=1 AND attempt_no<=max_immediate_attempts),
 CONSTRAINT ck_intelligence_jobs_hashes CHECK(octet_length(scope_sha256)=32 AND octet_length(request_fingerprint)=32),
 CONSTRAINT ck_intelligence_jobs_claim_shape CHECK((state IN ('CLAIMED','RUNNING') AND claimed_by IS NOT NULL AND claimed_at IS NOT NULL AND lease_expires_at IS NOT NULL AND heartbeat_at IS NOT NULL) OR (state NOT IN ('CLAIMED','RUNNING') AND claimed_by IS NULL AND claimed_at IS NULL AND lease_expires_at IS NULL AND heartbeat_at IS NULL)),
 CONSTRAINT ck_intelligence_jobs_retry_shape CHECK((state='RETRY_WAIT')=(next_retry_at IS NOT NULL)),
 CONSTRAINT ck_intelligence_jobs_completion_shape CHECK((state IN ('COMPLETED','PARTIAL','FAILED','CANCELLED'))=(completed_at IS NOT NULL)),
 CONSTRAINT ck_intelligence_jobs_checkpoint CHECK(checkpoint IS NULL OR (jsonb_typeof(checkpoint)='object' AND pg_column_size(checkpoint)<=65536)),
 CONSTRAINT ck_intelligence_jobs_timestamps CHECK(updated_at>=created_at AND available_at>=created_at AND (claimed_at IS NULL OR claimed_at>=created_at) AND (heartbeat_at IS NULL OR heartbeat_at>=claimed_at) AND (lease_expires_at IS NULL OR lease_expires_at>=heartbeat_at) AND (next_retry_at IS NULL OR next_retry_at>=created_at) AND (cancel_requested_at IS NULL OR cancel_requested_at>=created_at) AND (completed_at IS NULL OR completed_at>=created_at)),
 CONSTRAINT ck_intelligence_jobs_version CHECK(version_no>=1));
CREATE UNIQUE INDEX uq_intel_jobs_active_sync ON ops.intelligence_jobs(source_config_id,scope_sha256) WHERE job_type='SYNC_SOURCE' AND state IN ('PENDING','CLAIMED','RUNNING','RETRY_WAIT');
CREATE INDEX ix_intel_jobs_executable ON ops.intelligence_jobs(available_at,priority DESC,id) WHERE state='PENDING';
CREATE INDEX ix_intel_jobs_retryable ON ops.intelligence_jobs(next_retry_at,id) WHERE state='RETRY_WAIT';
CREATE INDEX ix_intel_jobs_expired_lease ON ops.intelligence_jobs(lease_expires_at,id) WHERE state IN ('CLAIMED','RUNNING');
CREATE INDEX ix_intel_jobs_parent_state ON ops.intelligence_jobs(parent_job_id,state,id);
CREATE INDEX ix_intel_jobs_source_created ON ops.intelligence_jobs(source_config_id,created_at DESC,id);

CREATE TABLE ops.intelligence_worker_nodes (
 id uuid DEFAULT uuidv7() NOT NULL,
 worker_instance_id varchar(128) NOT NULL,
 application_version varchar(64) NOT NULL,
 supported_contract_version smallint NOT NULL,
 started_at timestamptz NOT NULL,
 last_heartbeat_at timestamptz NOT NULL,
 current_job_id uuid,
 state varchar(16) NOT NULL,
 safe_detail varchar(1000),
 version_no bigint DEFAULT 1 NOT NULL,
 created_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 updated_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 CONSTRAINT pk_intelligence_worker_nodes PRIMARY KEY(id),
 CONSTRAINT fk_intel_worker_nodes_current_job FOREIGN KEY(current_job_id) REFERENCES ops.intelligence_jobs(id) ON DELETE RESTRICT,
 CONSTRAINT uq_intel_worker_nodes_instance UNIQUE(worker_instance_id),
 CONSTRAINT ck_intel_worker_nodes_instance CHECK(char_length(btrim(worker_instance_id)) BETWEEN 1 AND 128),
 CONSTRAINT ck_intel_worker_nodes_app_version CHECK(char_length(btrim(application_version)) BETWEEN 1 AND 64),
 CONSTRAINT ck_intel_worker_nodes_contract_version CHECK(supported_contract_version>=1),
 CONSTRAINT ck_intel_worker_nodes_state CHECK(state IN ('STARTING','READY','DEGRADED','STOPPING')),
 CONSTRAINT ck_intel_worker_nodes_detail CHECK(safe_detail IS NULL OR char_length(safe_detail)<=1000),
 CONSTRAINT ck_intel_worker_nodes_timestamps CHECK(last_heartbeat_at>=started_at AND created_at<=started_at AND updated_at>=created_at),
 CONSTRAINT ck_intel_worker_nodes_version CHECK(version_no>=1));
CREATE INDEX ix_intel_worker_nodes_state_heartbeat ON ops.intelligence_worker_nodes(state,last_heartbeat_at,id);

CREATE TABLE ingestion.intelligence_executions (
 id uuid DEFAULT uuidv7() NOT NULL,
 correlation_id uuid NOT NULL,
 source_config_id uuid NOT NULL,
 job_id uuid NOT NULL,
 trigger_kind varchar(16) NOT NULL,
 state varchar(16) DEFAULT 'PENDING' NOT NULL,
 phase varchar(24) DEFAULT 'IDENTIFICATION' NOT NULL,
 started_at timestamptz,
 finished_at timestamptz,
 next_retry_at timestamptz,
 total_count bigint DEFAULT 0 NOT NULL,
 processed_count bigint DEFAULT 0 NOT NULL,
 new_count bigint DEFAULT 0 NOT NULL,
 updated_count bigint DEFAULT 0 NOT NULL,
 unchanged_count bigint DEFAULT 0 NOT NULL,
 rejected_count bigint DEFAULT 0 NOT NULL,
 failed_count bigint DEFAULT 0 NOT NULL,
 attempt_no smallint DEFAULT 1 NOT NULL,
 checkpoint jsonb,
 parser_version varchar(64) NOT NULL,
 rules_version varchar(64) NOT NULL,
 current_error_id uuid,
 version_no bigint DEFAULT 1 NOT NULL,
 created_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 updated_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 CONSTRAINT pk_intelligence_executions PRIMARY KEY(id),
 CONSTRAINT fk_intel_executions_source_config FOREIGN KEY(source_config_id) REFERENCES source.intelligence_source_configs(id) ON DELETE RESTRICT,
 CONSTRAINT fk_intelligence_executions_job FOREIGN KEY(job_id) REFERENCES ops.intelligence_jobs(id) ON DELETE RESTRICT,
 CONSTRAINT uq_intelligence_executions_correlation UNIQUE(correlation_id),
 CONSTRAINT uq_intelligence_executions_job_attempt UNIQUE(job_id,attempt_no),
 CONSTRAINT ck_intelligence_executions_trigger CHECK(trigger_kind IN ('IMPORT','SCHEDULER','MANUAL','RECOVERY','RETRY')),
 CONSTRAINT ck_intelligence_executions_state CHECK(state IN ('PENDING','RUNNING','COMPLETED','PARTIAL','FAILED','CANCELLED')),
 CONSTRAINT ck_intelligence_executions_phase CHECK(phase IN ('IDENTIFICATION','PLANNING','ACQUISITION','VALIDATION','NORMALIZATION','PUBLICATION','RECONCILIATION','FINALIZATION')),
 CONSTRAINT ck_intelligence_executions_counts CHECK(total_count>=0 AND processed_count>=0 AND new_count>=0 AND updated_count>=0 AND unchanged_count>=0 AND rejected_count>=0 AND failed_count>=0 AND processed_count<=total_count AND new_count+updated_count+unchanged_count+rejected_count+failed_count<=processed_count),
 CONSTRAINT ck_intelligence_executions_attempt CHECK(attempt_no>=1),
 CONSTRAINT ck_intelligence_executions_checkpoint CHECK(checkpoint IS NULL OR (jsonb_typeof(checkpoint)='object' AND pg_column_size(checkpoint)<=65536)),
 CONSTRAINT ck_intelligence_executions_lifecycle CHECK((state='PENDING' AND started_at IS NULL AND finished_at IS NULL) OR (state='RUNNING' AND started_at IS NOT NULL AND finished_at IS NULL) OR (state IN ('COMPLETED','PARTIAL','FAILED','CANCELLED') AND started_at IS NOT NULL AND finished_at IS NOT NULL)),
 CONSTRAINT ck_intelligence_executions_timestamps CHECK(updated_at>=created_at AND (started_at IS NULL OR started_at>=created_at) AND (finished_at IS NULL OR finished_at>=started_at) AND (next_retry_at IS NULL OR next_retry_at>=created_at)),
 CONSTRAINT ck_intelligence_executions_versions CHECK(char_length(btrim(parser_version)) BETWEEN 1 AND 64 AND char_length(btrim(rules_version)) BETWEEN 1 AND 64),
 CONSTRAINT ck_intelligence_executions_version CHECK(version_no>=1));
CREATE INDEX ix_intel_executions_source_started ON ingestion.intelligence_executions(source_config_id,created_at DESC,id);
CREATE INDEX ix_intel_executions_state_created ON ingestion.intelligence_executions(state,created_at,id);

CREATE TABLE ingestion.intelligence_batches (
 id uuid DEFAULT uuidv7() NOT NULL,
 execution_id uuid NOT NULL,
 sequence_no integer NOT NULL,
 state varchar(16) DEFAULT 'PENDING' NOT NULL,
 phase varchar(24) DEFAULT 'IDENTIFICATION' NOT NULL,
 scope_sha256 bytea NOT NULL,
 total_count bigint DEFAULT 0 NOT NULL,
 processed_count bigint DEFAULT 0 NOT NULL,
 new_count bigint DEFAULT 0 NOT NULL,
 updated_count bigint DEFAULT 0 NOT NULL,
 unchanged_count bigint DEFAULT 0 NOT NULL,
 rejected_count bigint DEFAULT 0 NOT NULL,
 failed_count bigint DEFAULT 0 NOT NULL,
 checkpoint jsonb,
 attempt_no smallint DEFAULT 1 NOT NULL,
 publication_id uuid,
 current_error_id uuid,
 started_at timestamptz,
 finished_at timestamptz,
 version_no bigint DEFAULT 1 NOT NULL,
 created_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 updated_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 CONSTRAINT pk_intelligence_batches PRIMARY KEY(id),
 CONSTRAINT fk_intelligence_batches_execution FOREIGN KEY(execution_id) REFERENCES ingestion.intelligence_executions(id) ON DELETE RESTRICT,
 CONSTRAINT uq_intelligence_batches_sequence UNIQUE(execution_id,sequence_no),
 CONSTRAINT uq_intelligence_batches_scope UNIQUE(execution_id,scope_sha256),
 CONSTRAINT ck_intelligence_batches_sequence CHECK(sequence_no>=1),
 CONSTRAINT ck_intelligence_batches_state CHECK(state IN ('PENDING','CLAIMED','ACQUIRING','VALIDATING','NORMALIZING','PUBLISHING','COMPLETED','FAILED','RETRY_WAIT','CANCELLED')),
 CONSTRAINT ck_intelligence_batches_phase CHECK(phase IN ('IDENTIFICATION','PLANNING','ACQUISITION','VALIDATION','NORMALIZATION','PUBLICATION','RECONCILIATION','FINALIZATION')),
 CONSTRAINT ck_intelligence_batches_hash CHECK(octet_length(scope_sha256)=32),
 CONSTRAINT ck_intelligence_batches_counts CHECK(total_count>=0 AND processed_count>=0 AND new_count>=0 AND updated_count>=0 AND unchanged_count>=0 AND rejected_count>=0 AND failed_count>=0 AND processed_count<=total_count AND new_count+updated_count+unchanged_count+rejected_count+failed_count<=processed_count),
 CONSTRAINT ck_intelligence_batches_checkpoint CHECK(checkpoint IS NULL OR (jsonb_typeof(checkpoint)='object' AND pg_column_size(checkpoint)<=65536)),
 CONSTRAINT ck_intelligence_batches_attempt CHECK(attempt_no>=1),
 CONSTRAINT ck_intelligence_batches_lifecycle CHECK((state='PENDING' AND started_at IS NULL AND finished_at IS NULL) OR (state IN ('CLAIMED','ACQUIRING','VALIDATING','NORMALIZING','PUBLISHING','RETRY_WAIT') AND started_at IS NOT NULL AND finished_at IS NULL) OR (state IN ('COMPLETED','FAILED','CANCELLED') AND started_at IS NOT NULL AND finished_at IS NOT NULL)),
 CONSTRAINT ck_intelligence_batches_timestamps CHECK(updated_at>=created_at AND (started_at IS NULL OR started_at>=created_at) AND (finished_at IS NULL OR finished_at>=started_at)),
 CONSTRAINT ck_intelligence_batches_version CHECK(version_no>=1));
CREATE INDEX ix_intel_batches_execution_state ON ingestion.intelligence_batches(execution_id,state,sequence_no);

CREATE TABLE ingestion.intelligence_artifact_blobs (
 id uuid DEFAULT uuidv7() NOT NULL,
 sha256 bytea NOT NULL,
 compressed_bytes bigint NOT NULL,
 media_type varchar(255) NOT NULL,
 compression varchar(16) NOT NULL,
 storage_provider varchar(64),
 storage_reference varchar(512),
 state varchar(16) DEFAULT 'PRESENT' NOT NULL,
 purged_at timestamptz,
 purge_reason varchar(500),
 version_no bigint DEFAULT 1 NOT NULL,
 created_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 updated_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 CONSTRAINT pk_intelligence_artifact_blobs PRIMARY KEY(id),
 CONSTRAINT uq_intelligence_artifact_blobs_sha256 UNIQUE(sha256),
 CONSTRAINT ck_intelligence_artifact_blobs_hash CHECK(octet_length(sha256)=32),
 CONSTRAINT ck_intelligence_artifact_blobs_size CHECK(compressed_bytes>=0 AND compressed_bytes<=104857600),
 CONSTRAINT ck_intelligence_artifact_blobs_media CHECK(char_length(btrim(media_type)) BETWEEN 1 AND 255),
 CONSTRAINT ck_intelligence_artifact_blobs_compression CHECK(compression IN ('NONE','GZIP','ZIP')),
 CONSTRAINT ck_intelligence_artifact_blobs_state CHECK(state IN ('PRESENT','PURGED')),
 CONSTRAINT ck_intelligence_artifact_blobs_storage_shape CHECK((state='PRESENT' AND storage_provider IS NOT NULL AND storage_reference IS NOT NULL AND purged_at IS NULL AND purge_reason IS NULL) OR (state='PURGED' AND storage_provider IS NULL AND storage_reference IS NULL AND purged_at IS NOT NULL AND char_length(btrim(purge_reason)) BETWEEN 1 AND 500)),
 CONSTRAINT ck_intelligence_artifact_blobs_timestamps CHECK(updated_at>=created_at AND (purged_at IS NULL OR purged_at>=created_at)),
 CONSTRAINT ck_intelligence_artifact_blobs_version CHECK(version_no>=1));
CREATE INDEX ix_intel_artifact_blobs_state_created ON ingestion.intelligence_artifact_blobs(state,created_at,id);

CREATE TABLE ingestion.intelligence_artifact_manifests (
 id uuid DEFAULT uuidv7() NOT NULL,
 source_config_id uuid NOT NULL,
 execution_id uuid NOT NULL,
 batch_id uuid,
 blob_id uuid,
 manifest_sequence integer NOT NULL,
 endpoint_key varchar(128) NOT NULL,
 request_fingerprint bytea NOT NULL,
 result_fingerprint bytea NOT NULL,
 observed_sha256 bytea,
 observed_compressed_bytes bigint,
 observed_uncompressed_bytes bigint,
 media_type varchar(255),
 dataset_edition varchar(128),
 effective_at timestamptz,
 collected_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 retention_class varchar(32) NOT NULL,
 retention_until timestamptz,
 parser_version varchar(64) NOT NULL,
 rules_version varchar(64) NOT NULL,
 validator_version varchar(64) NOT NULL,
 validation_status varchar(16) NOT NULL,
 safe_error_code varchar(100),
 created_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 CONSTRAINT pk_intelligence_artifact_manifests PRIMARY KEY(id),
 CONSTRAINT fk_intel_manifests_source_config FOREIGN KEY(source_config_id) REFERENCES source.intelligence_source_configs(id) ON DELETE RESTRICT,
 CONSTRAINT fk_intel_manifests_execution FOREIGN KEY(execution_id) REFERENCES ingestion.intelligence_executions(id) ON DELETE RESTRICT,
 CONSTRAINT fk_intel_manifests_batch FOREIGN KEY(batch_id) REFERENCES ingestion.intelligence_batches(id) ON DELETE RESTRICT,
 CONSTRAINT fk_intel_manifests_blob FOREIGN KEY(blob_id) REFERENCES ingestion.intelligence_artifact_blobs(id) ON DELETE RESTRICT,
 CONSTRAINT uq_intel_manifests_execution_sequence UNIQUE(execution_id,manifest_sequence),
 CONSTRAINT uq_intel_manifests_request_result UNIQUE(source_config_id,request_fingerprint,result_fingerprint),
 CONSTRAINT ck_intel_manifests_sequence CHECK(manifest_sequence>=1),
 CONSTRAINT ck_intel_manifests_endpoint CHECK(endpoint_key ~ '^[A-Z][A-Z0-9_.:-]{0,127}$'),
 CONSTRAINT ck_intel_manifests_fingerprints CHECK(octet_length(request_fingerprint)=32 AND octet_length(result_fingerprint)=32),
 CONSTRAINT ck_intel_manifests_observed_hash CHECK(observed_sha256 IS NULL OR octet_length(observed_sha256)=32),
 CONSTRAINT ck_intel_manifests_sizes CHECK((observed_compressed_bytes IS NULL OR observed_compressed_bytes>=0) AND (observed_uncompressed_bytes IS NULL OR observed_uncompressed_bytes>=0)),
 CONSTRAINT ck_intel_manifests_retention CHECK(retention_class IN ('EPSS_CURRENT_PREVIOUS','KEV_CHANGED','NVD_MODIFIED_90D','NVD_BOOTSTRAP','MANIFEST_ONLY') AND (retention_until IS NULL OR retention_until>=collected_at)),
 CONSTRAINT ck_intel_manifests_versions CHECK(char_length(btrim(parser_version)) BETWEEN 1 AND 64 AND char_length(btrim(rules_version)) BETWEEN 1 AND 64 AND char_length(btrim(validator_version)) BETWEEN 1 AND 64),
 CONSTRAINT ck_intel_manifests_validation CHECK(validation_status IN ('PENDING','VALID','INVALID','NO_CHANGE') AND ((validation_status='INVALID')=(safe_error_code IS NOT NULL))),
 CONSTRAINT ck_intel_manifests_blob_shape CHECK((blob_id IS NULL AND observed_sha256 IS NULL) OR (blob_id IS NOT NULL AND observed_sha256 IS NOT NULL)),
 CONSTRAINT ck_intel_manifests_created CHECK(created_at>=collected_at));
CREATE INDEX ix_intel_manifests_source_collected ON ingestion.intelligence_artifact_manifests(source_config_id,collected_at DESC,id);
CREATE INDEX ix_intel_manifests_retention ON ingestion.intelligence_artifact_manifests(retention_until,id) WHERE blob_id IS NOT NULL;

CREATE TABLE ingestion.intelligence_errors (
 id uuid DEFAULT uuidv7() NOT NULL,
 execution_id uuid NOT NULL,
 batch_id uuid,
 source_config_id uuid NOT NULL,
 phase varchar(24) NOT NULL,
 category varchar(32) NOT NULL,
 safe_code varchar(100) NOT NULL,
 safe_message varchar(1000) NOT NULL,
 affected_count bigint DEFAULT 0 NOT NULL,
 retriable boolean NOT NULL,
 next_retry_at timestamptz,
 checkpoint jsonb,
 occurred_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 CONSTRAINT pk_intelligence_errors PRIMARY KEY(id),
 CONSTRAINT fk_intelligence_errors_execution FOREIGN KEY(execution_id) REFERENCES ingestion.intelligence_executions(id) ON DELETE RESTRICT,
 CONSTRAINT fk_intelligence_errors_batch FOREIGN KEY(batch_id) REFERENCES ingestion.intelligence_batches(id) ON DELETE RESTRICT,
 CONSTRAINT fk_intelligence_errors_source_config FOREIGN KEY(source_config_id) REFERENCES source.intelligence_source_configs(id) ON DELETE RESTRICT,
 CONSTRAINT ck_intelligence_errors_phase CHECK(phase IN ('IDENTIFICATION','PLANNING','ACQUISITION','VALIDATION','NORMALIZATION','PUBLICATION','RECONCILIATION','FINALIZATION')),
 CONSTRAINT ck_intelligence_errors_category CHECK(category IN ('DNS','CONNECTION','TIMEOUT','TLS','HTTP_AUTH','HTTP_NOT_FOUND','HTTP_RATE_LIMIT','HTTP_SERVER','MEDIA_TYPE','ARTIFACT_SIZE','HASH','STRUCTURE','PARSER','VALIDATION','STORAGE','PUBLICATION','CONFIGURATION','CREDENTIAL','CANCELLATION','RECOVERY')),
 CONSTRAINT ck_intelligence_errors_code CHECK(char_length(btrim(safe_code)) BETWEEN 1 AND 100 AND safe_code ~ '^[A-Z][A-Z0-9_.:-]*$'),
 CONSTRAINT ck_intelligence_errors_message CHECK(char_length(btrim(safe_message)) BETWEEN 1 AND 1000),
 CONSTRAINT ck_intelligence_errors_affected CHECK(affected_count>=0),
 CONSTRAINT ck_intelligence_errors_retry CHECK((retriable AND next_retry_at IS NOT NULL) OR (NOT retriable AND next_retry_at IS NULL)),
 CONSTRAINT ck_intelligence_errors_checkpoint CHECK(checkpoint IS NULL OR (jsonb_typeof(checkpoint)='object' AND pg_column_size(checkpoint)<=65536)),
 CONSTRAINT ck_intelligence_errors_timestamp CHECK(next_retry_at IS NULL OR next_retry_at>=occurred_at));
CREATE INDEX ix_intel_errors_execution_occurred ON ingestion.intelligence_errors(execution_id,occurred_at DESC,id);
CREATE INDEX ix_intel_errors_code_occurred ON ingestion.intelligence_errors(safe_code,occurred_at DESC,id);

ALTER TABLE source.intelligence_source_configs ADD CONSTRAINT fk_intel_source_configs_current_error FOREIGN KEY(current_error_id) REFERENCES ingestion.intelligence_errors(id) ON DELETE RESTRICT;
ALTER TABLE ingestion.intelligence_executions ADD CONSTRAINT fk_intel_executions_current_error FOREIGN KEY(current_error_id) REFERENCES ingestion.intelligence_errors(id) ON DELETE RESTRICT;
ALTER TABLE ingestion.intelligence_batches ADD CONSTRAINT fk_intel_batches_current_error FOREIGN KEY(current_error_id) REFERENCES ingestion.intelligence_errors(id) ON DELETE RESTRICT;
ALTER TABLE ops.intelligence_jobs ADD CONSTRAINT fk_intelligence_jobs_last_error FOREIGN KEY(last_error_id) REFERENCES ingestion.intelligence_errors(id) ON DELETE RESTRICT;

CREATE TABLE ingestion.intelligence_publications (
 id uuid DEFAULT uuidv7() NOT NULL,
 execution_id uuid NOT NULL,
 batch_id uuid NOT NULL,
 manifest_id uuid NOT NULL,
 revision_sha256 bytea NOT NULL,
 new_count bigint DEFAULT 0 NOT NULL,
 updated_count bigint DEFAULT 0 NOT NULL,
 unchanged_count bigint DEFAULT 0 NOT NULL,
 rejected_count bigint DEFAULT 0 NOT NULL,
 committed_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 CONSTRAINT pk_intelligence_publications PRIMARY KEY(id),
 CONSTRAINT fk_intel_publications_execution FOREIGN KEY(execution_id) REFERENCES ingestion.intelligence_executions(id) ON DELETE RESTRICT,
 CONSTRAINT fk_intelligence_publications_batch FOREIGN KEY(batch_id) REFERENCES ingestion.intelligence_batches(id) ON DELETE RESTRICT,
 CONSTRAINT fk_intel_publications_manifest FOREIGN KEY(manifest_id) REFERENCES ingestion.intelligence_artifact_manifests(id) ON DELETE RESTRICT,
 CONSTRAINT uq_intel_publications_batch_revision UNIQUE(batch_id,revision_sha256),
 CONSTRAINT ck_intel_publications_hash CHECK(octet_length(revision_sha256)=32),
 CONSTRAINT ck_intel_publications_counts CHECK(new_count>=0 AND updated_count>=0 AND unchanged_count>=0 AND rejected_count>=0));
CREATE INDEX ix_intel_publications_execution_committed ON ingestion.intelligence_publications(execution_id,committed_at,id);
ALTER TABLE ingestion.intelligence_batches ADD CONSTRAINT fk_intel_batches_publication FOREIGN KEY(publication_id) REFERENCES ingestion.intelligence_publications(id) ON DELETE RESTRICT;
ALTER TABLE ops.intelligence_jobs ADD CONSTRAINT fk_intelligence_jobs_execution FOREIGN KEY(execution_id) REFERENCES ingestion.intelligence_executions(id) ON DELETE RESTRICT;

CREATE TABLE ingestion.intelligence_technical_events (
 id uuid DEFAULT uuidv7() NOT NULL,
 execution_id uuid NOT NULL,
 batch_id uuid,
 sequence_no bigint NOT NULL,
 level varchar(16) NOT NULL,
 event_type varchar(100) NOT NULL,
 safe_details jsonb DEFAULT '{}'::jsonb NOT NULL,
 occurred_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 retention_until timestamptz NOT NULL,
 CONSTRAINT pk_intelligence_technical_events PRIMARY KEY(id),
 CONSTRAINT fk_intel_technical_events_execution FOREIGN KEY(execution_id) REFERENCES ingestion.intelligence_executions(id) ON DELETE RESTRICT,
 CONSTRAINT fk_intel_technical_events_batch FOREIGN KEY(batch_id) REFERENCES ingestion.intelligence_batches(id) ON DELETE RESTRICT,
 CONSTRAINT uq_intel_technical_events_sequence UNIQUE(execution_id,sequence_no),
 CONSTRAINT ck_intel_technical_events_sequence CHECK(sequence_no>=1),
 CONSTRAINT ck_intel_technical_events_level CHECK(level IN ('DEBUG','INFO','WARNING','ERROR')),
 CONSTRAINT ck_intel_technical_events_type CHECK(char_length(btrim(event_type)) BETWEEN 1 AND 100 AND event_type ~ '^[A-Z][A-Z0-9_.:-]*$'),
 CONSTRAINT ck_intel_technical_events_details CHECK(jsonb_typeof(safe_details)='object' AND pg_column_size(safe_details)<=65536),
 CONSTRAINT ck_intel_technical_events_retention CHECK(retention_until>=occurred_at));
CREATE INDEX ix_intel_technical_events_retention ON ingestion.intelligence_technical_events(retention_until,id);
CREATE INDEX ix_intel_technical_events_execution ON ingestion.intelligence_technical_events(execution_id,occurred_at,sequence_no);

CREATE TABLE ops.intelligence_job_targets (
 id uuid DEFAULT uuidv7() NOT NULL,
 job_id uuid NOT NULL,
 cve_identifier_id uuid NOT NULL,
 cve_identifier_type varchar(16) DEFAULT 'CVE' NOT NULL,
 state varchar(24) DEFAULT 'PENDING' NOT NULL,
 reason_code varchar(100),
 last_execution_id uuid,
 last_error_id uuid,
 completed_at timestamptz,
 version_no bigint DEFAULT 1 NOT NULL,
 created_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 updated_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
 CONSTRAINT pk_intelligence_job_targets PRIMARY KEY(id),
 CONSTRAINT fk_intelligence_job_targets_job FOREIGN KEY(job_id) REFERENCES ops.intelligence_jobs(id) ON DELETE RESTRICT,
 CONSTRAINT fk_intel_job_targets_cve FOREIGN KEY(cve_identifier_id,cve_identifier_type) REFERENCES knowledge.vulnerability_identifiers(id,identifier_type) ON DELETE RESTRICT,
 CONSTRAINT fk_intel_job_targets_execution FOREIGN KEY(last_execution_id) REFERENCES ingestion.intelligence_executions(id) ON DELETE RESTRICT,
 CONSTRAINT fk_intelligence_job_targets_error FOREIGN KEY(last_error_id) REFERENCES ingestion.intelligence_errors(id) ON DELETE RESTRICT,
 CONSTRAINT uq_intel_job_targets_job_cve UNIQUE(job_id,cve_identifier_id),
 CONSTRAINT ck_intel_job_targets_cve_type CHECK(cve_identifier_type='CVE'),
 CONSTRAINT ck_intelligence_job_targets_state CHECK(state IN ('PENDING','LOCAL_HIT','ACQUIRING','PUBLISHED','NOT_FOUND','NOT_APPLICABLE','FAILED')),
 CONSTRAINT ck_intel_job_targets_reason CHECK(reason_code IS NULL OR (char_length(reason_code) BETWEEN 1 AND 100 AND reason_code ~ '^[A-Z][A-Z0-9_.:-]*$')),
 CONSTRAINT ck_intel_job_targets_completion CHECK((state IN ('PUBLISHED','NOT_FOUND','NOT_APPLICABLE','FAILED'))=(completed_at IS NOT NULL)),
 CONSTRAINT ck_intel_job_targets_timestamps CHECK(updated_at>=created_at AND (completed_at IS NULL OR completed_at>=created_at)),
 CONSTRAINT ck_intel_job_targets_version CHECK(version_no>=1));
CREATE INDEX ix_intel_job_targets_job_state ON ops.intelligence_job_targets(job_id,state,id);
CREATE INDEX ix_intel_job_targets_cve_updated ON ops.intelligence_job_targets(cve_identifier_id,updated_at DESC,id);
""")


def _security() -> None:
    op.execute("""
CREATE FUNCTION ingestion.guard_intel_technical_event_retention() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' AND OLD.retention_until<=statement_timestamp() THEN RETURN OLD; END IF;
 RAISE EXCEPTION 'intelligence technical event is append-only until retention' USING ERRCODE='23000';
END $guard$;
CREATE TRIGGER trg_intel_manifests_append_only BEFORE UPDATE OR DELETE ON ingestion.intelligence_artifact_manifests FOR EACH ROW EXECUTE FUNCTION ingestion.reject_append_only_mutation();
CREATE TRIGGER trg_intel_publications_append_only BEFORE UPDATE OR DELETE ON ingestion.intelligence_publications FOR EACH ROW EXECUTE FUNCTION ingestion.reject_append_only_mutation();
CREATE TRIGGER trg_intel_errors_append_only BEFORE UPDATE OR DELETE ON ingestion.intelligence_errors FOR EACH ROW EXECUTE FUNCTION ingestion.reject_append_only_mutation();
CREATE TRIGGER trg_intel_technical_events_append_only BEFORE UPDATE OR DELETE ON ingestion.intelligence_technical_events FOR EACH ROW EXECUTE FUNCTION ingestion.guard_intel_technical_event_retention();
REVOKE ALL ON FUNCTION ingestion.guard_intel_technical_event_retention() FROM PUBLIC,tivm_core_app;
""")
    for schema, table in TABLES:
        op.execute(f"ALTER TABLE {schema}.{table} OWNER TO {MIGRATOR_ROLE}")
        op.execute(f"REVOKE ALL ON TABLE {schema}.{table} FROM PUBLIC, {APP_ROLE}")


def upgrade() -> None:
    _require(str(down_revision), "upgrade")
    op.execute(
        "LOCK TABLE source.source_systems,source.source_contracts,"
        "knowledge.vulnerability_identifiers IN ACCESS EXCLUSIVE MODE"
    )
    _create_tables()
    _security()


def downgrade() -> None:
    _require(revision, "downgrade")
    qualified = ",".join(f"{schema}.{table}" for schema, table in TABLES)
    op.execute(f"LOCK TABLE {qualified} IN ACCESS EXCLUSIVE MODE")
    unions = " UNION ALL ".join(
        f"SELECT '{schema}.{table}' AS relation WHERE EXISTS(SELECT 1 FROM {schema}.{table})"
        for schema, table in TABLES
    )
    populated = op.get_bind().execute(sa.text(unions)).first()
    if populated is not None:
        raise RuntimeError(
            f"Intelligence runtime downgrade refused: {populated.relation} contains data"
        )
    op.execute("""
ALTER TABLE ops.intelligence_jobs DROP CONSTRAINT fk_intelligence_jobs_execution;
ALTER TABLE ingestion.intelligence_batches DROP CONSTRAINT fk_intel_batches_publication;
ALTER TABLE ops.intelligence_jobs DROP CONSTRAINT fk_intelligence_jobs_last_error;
ALTER TABLE ingestion.intelligence_batches DROP CONSTRAINT fk_intel_batches_current_error;
ALTER TABLE ingestion.intelligence_executions DROP CONSTRAINT fk_intel_executions_current_error;
ALTER TABLE source.intelligence_source_configs DROP CONSTRAINT fk_intel_source_configs_current_error;

DROP TABLE ops.intelligence_job_targets RESTRICT;
DROP TABLE ingestion.intelligence_technical_events RESTRICT;
DROP TABLE ingestion.intelligence_publications RESTRICT;
DROP TABLE ingestion.intelligence_errors RESTRICT;
DROP TABLE ingestion.intelligence_artifact_manifests RESTRICT;
DROP TABLE ingestion.intelligence_artifact_blobs RESTRICT;
DROP TABLE ingestion.intelligence_batches RESTRICT;
DROP TABLE ingestion.intelligence_executions RESTRICT;
DROP TABLE ops.intelligence_worker_nodes RESTRICT;
DROP TABLE ops.intelligence_jobs RESTRICT;
DROP TABLE source.intelligence_source_configs RESTRICT;
DROP FUNCTION ingestion.guard_intel_technical_event_retention() RESTRICT;

ALTER TABLE knowledge.vulnerability_identifiers DROP CONSTRAINT uq_vulnerability_identifiers_id_type;
ALTER TABLE source.source_systems DROP CONSTRAINT ck_source_systems_source_kind;
ALTER TABLE source.source_systems ADD CONSTRAINT ck_source_systems_source_kind CHECK(source_kind IN ('FILE'));
""")
