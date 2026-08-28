"""Constraints y ACL de Intelligence runtime sobre PostgreSQL disposable."""

from uuid import uuid4

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

pytestmark = pytest.mark.integration


def _reject(connection, statement: str, parameters: dict[str, object]) -> None:
    with pytest.raises(DBAPIError), connection.begin_nested():
        connection.execute(text(statement), parameters)


def test_runtime_constraints_and_cve_target(database_engines: tuple[Engine, Engine]) -> None:
    _, engine = database_engines
    suffix = uuid4().hex[:12].upper()
    with engine.connect() as connection:
        transaction = connection.begin()
        try:
            _exercise_runtime_constraints(connection, suffix)
        finally:
            transaction.rollback()


def _exercise_runtime_constraints(connection, suffix: str) -> None:
    system_id = connection.scalar(
        text(
            "INSERT INTO source.source_systems(code,display_name,source_kind) "
            "VALUES(:code,'Intelligence test','HTTP_DATASET') RETURNING id"
        ),
        {"code": f"INT_{suffix}"},
    )
    contract_id = connection.scalar(
        text(
            "INSERT INTO source.source_contracts(source_system_id,contract_code,"
            "contract_version,format_kind,normalized_schema_version,descriptor_hash,status) "
            "VALUES(:system_id,'INT_TEST',1,'JSON',1,:hash,'ACTIVE') RETURNING id"
        ),
        {"system_id": system_id, "hash": b"c" * 32},
    )
    config_id = connection.scalar(
        text(
            "INSERT INTO source.intelligence_source_configs(source_system_id,"
            "active_contract_id,connector_code,mode,schedule_interval,schedule_anchor_at,"
            "next_due_at,allowlist_policy_code,limits_policy_code,freshness_policy_code) "
            "VALUES(:system_id,:contract_id,:code,'DATASET',interval '24 hours',now(),now(),"
            "'ALLOW_V1','LIMIT_V1','FRESH_V1') RETURNING id"
        ),
        {"system_id": system_id, "contract_id": contract_id, "code": f"INT_{suffix}"},
    )
    _reject(
        connection,
        "INSERT INTO source.intelligence_source_configs(source_system_id,active_contract_id,"
        "connector_code,mode,enabled,schedule_interval,schedule_anchor_at,next_due_at,"
        "health_status,allowlist_policy_code,limits_policy_code,freshness_policy_code) "
        "VALUES(:s,:c,:code,'BROKEN',true,interval '24 hours',now(),now(),'HEALTHY',"
        "'ALLOW_V1','LIMIT_V1','FRESH_V1')",
        {"s": system_id, "c": contract_id, "code": f"BAD_{suffix}"},
    )
    _reject(
        connection,
        "INSERT INTO source.intelligence_source_configs(source_system_id,active_contract_id,"
        "connector_code,mode,schedule_interval,schedule_anchor_at,next_due_at,health_status,"
        "allowlist_policy_code,limits_policy_code,freshness_policy_code) "
        "VALUES(:s,:c,:code,'DATASET',interval '24 hours',now(),now(),'BROKEN',"
        "'ALLOW_V1','LIMIT_V1','FRESH_V1')",
        {"s": system_id, "c": contract_id, "code": f"HEALTH_{suffix}"},
    )
    _reject(
        connection,
        "INSERT INTO source.intelligence_source_configs(source_system_id,active_contract_id,"
        "connector_code,mode,schedule_interval,schedule_anchor_at,next_due_at,credential_ref,"
        "credential_status,allowlist_policy_code,limits_policy_code,freshness_policy_code) "
        "VALUES(:s,:c,:code,'DATASET',interval '24 hours',now(),now(),'NVD_API_KEY','VALID',"
        "'ALLOW_V1','LIMIT_V1','FRESH_V1')",
        {"s": system_id, "c": contract_id, "code": f"CREDENTIAL_{suffix}"},
    )
    root = uuid4()
    parent_id = connection.scalar(
        text(
            "INSERT INTO ops.intelligence_jobs(root_correlation_id,job_type,trigger_kind,"
            "scope_sha256,request_fingerprint) VALUES(:root,'ENRICH_CVES','IMPORT',:scope,:fp) "
            "RETURNING id"
        ),
        {"root": root, "scope": b"s" * 32, "fp": b"f" * 32},
    )
    child_id = connection.scalar(
        text(
            "INSERT INTO ops.intelligence_jobs(root_correlation_id,parent_job_id,"
            "parent_job_type,"
            "source_config_id,job_type,trigger_kind,scope_sha256,request_fingerprint) "
            "VALUES(:root,:parent,'ENRICH_CVES',:source,'ENRICH_SOURCE_CVES','IMPORT',"
            ":scope,:fp) RETURNING id"
        ),
        {
            "root": root,
            "parent": parent_id,
            "source": config_id,
            "scope": b"s" * 32,
            "fp": b"g" * 32,
        },
    )
    _reject(
        connection,
        "INSERT INTO ops.intelligence_jobs(root_correlation_id,parent_job_id,parent_job_type,"
        "source_config_id,job_type,trigger_kind,scope_sha256,request_fingerprint) "
        "VALUES(:root,:parent,'ENRICH_CVES',:source,'ENRICH_SOURCE_CVES','IMPORT',:scope,:fp)",
        {
            "root": root,
            "parent": parent_id,
            "source": config_id,
            "scope": b"d" * 32,
            "fp": b"e" * 32,
        },
    )
    _reject(
        connection,
        "INSERT INTO ops.intelligence_jobs(root_correlation_id,source_config_id,job_type,"
        "trigger_kind,scope_sha256,request_fingerprint) "
        "VALUES(:root,:source,'ENRICH_CVES','IMPORT',:scope,:fp)",
        {"root": uuid4(), "source": config_id, "scope": b"x" * 32, "fp": b"y" * 32},
    )
    connection.execute(
        text(
            "INSERT INTO ops.intelligence_jobs(root_correlation_id,source_config_id,job_type,"
            "trigger_kind,scope_sha256,request_fingerprint) "
            "VALUES(:root,:source,'SYNC_SOURCE','MANUAL',:scope,:fp)"
        ),
        {"root": uuid4(), "source": config_id, "scope": b"z" * 32, "fp": b"1" * 32},
    )
    _reject(
        connection,
        "INSERT INTO ops.intelligence_jobs(root_correlation_id,source_config_id,job_type,"
        "trigger_kind,scope_sha256,request_fingerprint) "
        "VALUES(:root,:source,'SYNC_SOURCE','SCHEDULER',:scope,:fp)",
        {"root": uuid4(), "source": config_id, "scope": b"z" * 32, "fp": b"2" * 32},
    )
    vulnerability_id = connection.scalar(
        text(
            "INSERT INTO knowledge.vulnerabilities(origin_namespace) "
            "VALUES('INTELLIGENCE_TEST') RETURNING id"
        )
    )
    cve_id = connection.scalar(
        text(
            "INSERT INTO knowledge.vulnerability_identifiers(vulnerability_id,identifier_type,"
            "namespace,raw_value,normalized_value) VALUES(:v,'CVE','CVE','CVE-2026-999999',"
            "'CVE-2026-999999') RETURNING id"
        ),
        {"v": vulnerability_id},
    )
    advisory_id = connection.scalar(
        text(
            "INSERT INTO knowledge.vulnerability_identifiers(vulnerability_id,identifier_type,"
            "namespace,raw_value,normalized_value) "
            "VALUES(:v,'ADVISORY','TEST','ADV-1','ADV-1') "
            "RETURNING id"
        ),
        {"v": vulnerability_id},
    )
    connection.execute(
        text(
            "INSERT INTO ops.intelligence_job_targets(job_id,cve_identifier_id) VALUES(:job,:cve)"
        ),
        {"job": child_id, "cve": cve_id},
    )
    _reject(
        connection,
        "INSERT INTO ops.intelligence_job_targets(job_id,cve_identifier_id) VALUES(:job,:cve)",
        {"job": child_id, "cve": cve_id},
    )
    _reject(
        connection,
        "INSERT INTO ops.intelligence_job_targets(job_id,cve_identifier_id) "
        "VALUES(:job,:identifier)",
        {"job": child_id, "identifier": advisory_id},
    )
    blob_id = connection.scalar(
        text(
            "INSERT INTO ingestion.intelligence_artifact_blobs(sha256,compressed_bytes,"
            "media_type,compression,storage_provider,storage_reference) "
            "VALUES(:hash,10,'application/json','NONE','TEST','opaque/one') RETURNING id"
        ),
        {"hash": b"b" * 32},
    )
    _reject(
        connection,
        "INSERT INTO ingestion.intelligence_artifact_blobs(sha256,compressed_bytes,"
        "media_type,compression,storage_provider,storage_reference) "
        "VALUES(:hash,11,'application/json','NONE','TEST','opaque/two')",
        {"hash": b"b" * 32},
    )
    _reject(
        connection,
        "UPDATE ops.intelligence_jobs SET state='RUNNING' WHERE id=:id",
        {"id": child_id},
    )
    _reject(
        connection,
        "UPDATE ops.intelligence_jobs SET state='CLAIMED',claimed_by='worker-test',"
        "claimed_at=now(),heartbeat_at=now()-interval '1 second',"
        "lease_expires_at=now()+interval '5 minutes' WHERE id=:id",
        {"id": child_id},
    )
    execution_id = connection.scalar(
        text(
            "INSERT INTO ingestion.intelligence_executions(correlation_id,source_config_id,"
            "job_id,trigger_kind,parser_version,rules_version) "
            "VALUES(:correlation,:source,:job,'IMPORT','1','1') RETURNING id"
        ),
        {"correlation": uuid4(), "source": config_id, "job": child_id},
    )
    batch_id = connection.scalar(
        text(
            "INSERT INTO ingestion.intelligence_batches(execution_id,sequence_no,scope_sha256) "
            "VALUES(:execution,1,:scope) RETURNING id"
        ),
        {"execution": execution_id, "scope": b"q" * 32},
    )
    manifest_id = connection.scalar(
        text(
            "INSERT INTO ingestion.intelligence_artifact_manifests(source_config_id,"
            "execution_id,batch_id,blob_id,manifest_sequence,endpoint_key,request_fingerprint,"
            "result_fingerprint,observed_sha256,observed_compressed_bytes,media_type,"
            "retention_class,parser_version,rules_version,validator_version,validation_status) "
            "VALUES(:source,:execution,:batch,:blob,1,'TEST_ENDPOINT',:request,:result,:hash,10,"
            "'application/json','MANIFEST_ONLY','1','1','1','VALID') RETURNING id"
        ),
        {
            "source": config_id,
            "execution": execution_id,
            "batch": batch_id,
            "blob": blob_id,
            "request": b"r" * 32,
            "result": b"t" * 32,
            "hash": b"b" * 32,
        },
    )
    error_id = connection.scalar(
        text(
            "INSERT INTO ingestion.intelligence_errors(execution_id,batch_id,source_config_id,"
            "phase,category,safe_code,safe_message,retriable) "
            "VALUES(:execution,:batch,:source,'VALIDATION','VALIDATION','TEST_ERROR',"
            "'sanitized test error',false) RETURNING id"
        ),
        {"execution": execution_id, "batch": batch_id, "source": config_id},
    )
    publication_id = connection.scalar(
        text(
            "INSERT INTO ingestion.intelligence_publications(execution_id,batch_id,manifest_id,"
            "revision_sha256) VALUES(:execution,:batch,:manifest,:hash) RETURNING id"
        ),
        {
            "execution": execution_id,
            "batch": batch_id,
            "manifest": manifest_id,
            "hash": b"p" * 32,
        },
    )
    event_id = connection.scalar(
        text(
            "INSERT INTO ingestion.intelligence_technical_events(execution_id,batch_id,"
            "sequence_no,level,event_type,retention_until) "
            "VALUES(:execution,:batch,1,'INFO','TEST_EVENT',now()+interval '90 days') RETURNING id"
        ),
        {"execution": execution_id, "batch": batch_id},
    )
    for table, identifier in (
        ("intelligence_artifact_manifests", manifest_id),
        ("intelligence_errors", error_id),
        ("intelligence_publications", publication_id),
        ("intelligence_technical_events", event_id),
    ):
        _reject(
            connection,
            f"DELETE FROM ingestion.{table} WHERE id=:id",
            {"id": identifier},
        )


def test_runtime_is_global_owned_and_ungranted(database_engines: tuple[Engine, Engine]) -> None:
    _, engine = database_engines
    with engine.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT n.nspname,c.relname,r.rolname,c.relrowsecurity,c.relforcerowsecurity,"
                "has_table_privilege('public',c.oid,'SELECT'),"
                "has_table_privilege('tivm_core_app',c.oid,'SELECT,INSERT,UPDATE,DELETE') "
                "FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
                "JOIN pg_roles r ON r.oid=c.relowner WHERE c.relkind='r' "
                "AND c.relname LIKE 'intelligence_%' ORDER BY n.nspname,c.relname"
            )
        ).all()
        assert len(rows) == 11
        assert all(row[2:] == ("tivm_core_migrator", False, False, False, False) for row in rows)
        columns = connection.execute(
            text(
                "SELECT table_schema,table_name FROM information_schema.columns "
                "WHERE table_name LIKE 'intelligence_%' AND column_name='tenant_id'"
            )
        ).all()
        assert columns == []
