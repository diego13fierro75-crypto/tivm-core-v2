"""RLS, ACL, FKs y capabilities de Ingesta I0 contra PostgreSQL disposable."""

from collections.abc import Iterator
from dataclasses import dataclass
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from tivm_core.modules.iam.tenant_context import set_tenant_context

pytestmark = pytest.mark.integration


@dataclass(frozen=True)
class IngestionCase:
    tenant_a: UUID
    tenant_b: UUID
    principal_id: UUID
    system_id: UUID
    contract_id: UUID
    instance_a: UUID
    instance_b: UUID


@pytest.fixture(scope="module")
def ingestion_case(database_engines: tuple[Engine, Engine]) -> Iterator[IngestionCase]:
    app_engine, migration_engine = database_engines
    suffix = uuid4().hex[:12]
    with migration_engine.begin() as connection:
        principal_id = connection.scalar(
            text(
                "INSERT INTO iam.principals(email,display_name) "
                "VALUES(:email,'I0 actor') RETURNING id"
            ),
            {"email": f"ingestion-i0-{suffix}@example.test"},
        )
        tenant_a, tenant_b = connection.execute(
            text(
                "INSERT INTO iam.tenants(slug,display_name) VALUES "
                "(:slug_a,'I0 tenant A'),(:slug_b,'I0 tenant B') RETURNING id"
            ),
            {"slug_a": f"ing-i0-a-{suffix}", "slug_b": f"ing-i0-b-{suffix}"},
        ).scalars()
        system_id = connection.scalar(
            text(
                "INSERT INTO source.source_systems(code,display_name,source_kind) "
                "VALUES(:code,'Controlled file','FILE') RETURNING id"
            ),
            {"code": f"I0_{suffix.upper()}"},
        )
        contract_id = connection.scalar(
            text(
                "INSERT INTO source.source_contracts("
                "source_system_id,contract_code,contract_version,format_kind,"
                "normalized_schema_version,descriptor_hash,status) VALUES("
                ":system_id,'NORMALIZED_V1',1,'CONTROLLED',1,:digest,'ACTIVE') RETURNING id"
            ),
            {"system_id": system_id, "digest": b"c" * 32},
        )
    instances: list[UUID] = []
    try:
        for tenant_id, namespace in ((tenant_a, "instance-a"), (tenant_b, "instance-b")):
            with app_engine.begin() as connection:
                set_tenant_context(connection, tenant_id)
                instances.append(
                    connection.scalar(
                        text(
                            "INSERT INTO source.source_instances("
                            "tenant_id,source_system_id,source_contract_id,namespace,"
                            "display_name,created_by_principal_id) VALUES("
                            ":tenant_id,:system_id,:contract_id,:namespace,'I0 instance',"
                            ":principal_id) RETURNING id"
                        ),
                        {
                            "tenant_id": tenant_id,
                            "system_id": system_id,
                            "contract_id": contract_id,
                            "namespace": namespace,
                            "principal_id": principal_id,
                        },
                    )
                )
        yield IngestionCase(
            tenant_a,
            tenant_b,
            principal_id,
            system_id,
            contract_id,
            instances[0],
            instances[1],
        )
    finally:
        with migration_engine.begin() as connection:
            connection.execute(
                text("DELETE FROM source.source_instances WHERE id=ANY(:ids)"),
                {"ids": instances},
            )
            connection.execute(
                text("DELETE FROM source.source_contracts WHERE id=:id"), {"id": contract_id}
            )
            connection.execute(
                text("DELETE FROM source.source_systems WHERE id=:id"), {"id": system_id}
            )
            connection.execute(
                text("DELETE FROM iam.tenants WHERE id=ANY(:ids)"),
                {"ids": [tenant_a, tenant_b]},
            )
            connection.execute(
                text("DELETE FROM iam.principals WHERE id=:id"), {"id": principal_id}
            )


def test_rls_force_public_acl_and_global_catalog_read_only(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration_engine = database_engines
    tenant_tables = (
        ("source", "source_instances"),
        ("ingestion", "ingestion_artifacts"),
        ("ingestion", "import_batches"),
        ("ingestion", "staging_records"),
        ("ingestion", "staging_issues"),
        ("ingestion", "command_receipts"),
        ("ingestion", "events"),
    )
    with migration_engine.connect() as connection:
        for schema, table in tenant_tables:
            rls = connection.execute(
                text(
                    "SELECT relrowsecurity,relforcerowsecurity FROM pg_class c "
                    "JOIN pg_namespace n ON n.oid=c.relnamespace "
                    "WHERE n.nspname=:schema AND c.relname=:table"
                ),
                {"schema": schema, "table": table},
            ).one()
            assert rls == (True, True)
            assert (
                connection.scalar(
                    text("SELECT has_table_privilege('public',:table,'SELECT')"),
                    {"table": f"{schema}.{table}"},
                )
                is False
            )
            assert (
                connection.scalar(
                    text("SELECT has_table_privilege('tivm_core_app',:table,'DELETE')"),
                    {"table": f"{schema}.{table}"},
                )
                is False
            )
            assert (
                connection.scalar(
                    text("SELECT has_table_privilege('tivm_core_app',:table,'TRUNCATE')"),
                    {"table": f"{schema}.{table}"},
                )
                is False
            )
        for table in ("source.source_systems", "source.source_contracts"):
            assert (
                connection.scalar(
                    text("SELECT has_table_privilege('tivm_core_app',:table,'SELECT')"),
                    {"table": table},
                )
                is True
            )
            assert (
                connection.scalar(
                    text(
                        "SELECT has_table_privilege('tivm_core_app',:table,'INSERT,UPDATE,DELETE')"
                    ),
                    {"table": table},
                )
                is False
            )


def test_no_context_tenant_isolation_with_check_and_composite_fk(
    database_engines: tuple[Engine, Engine], ingestion_case: IngestionCase
) -> None:
    app_engine, _ = database_engines
    with app_engine.connect() as connection:
        assert connection.scalar(text("SELECT count(*) FROM source.source_instances")) == 0
    with app_engine.begin() as connection:
        set_tenant_context(connection, ingestion_case.tenant_a)
        assert connection.execute(
            text("SELECT id FROM source.source_instances ORDER BY id")
        ).scalars().all() == [ingestion_case.instance_a]
    with app_engine.connect() as connection:
        transaction = connection.begin()
        try:
            set_tenant_context(connection, ingestion_case.tenant_a)
            with pytest.raises(DBAPIError):
                connection.execute(
                    text(
                        "INSERT INTO ingestion.ingestion_artifacts("
                        "tenant_id,source_instance_id,original_filename,byte_size,sha256,"
                        "storage_provider,storage_reference,received_by_principal_id) VALUES("
                        ":tenant_id,:source_instance_id,'probe.json',1,:digest,'TEST',"
                        "'object/probe',:principal_id)"
                    ),
                    {
                        "tenant_id": ingestion_case.tenant_a,
                        "source_instance_id": ingestion_case.instance_b,
                        "digest": b"a" * 32,
                        "principal_id": ingestion_case.principal_id,
                    },
                )
        finally:
            transaction.rollback()


def test_receipt_event_sequence_and_append_only_are_enforced(
    database_engines: tuple[Engine, Engine], ingestion_case: IngestionCase
) -> None:
    app_engine, _ = database_engines
    correlation_id = uuid4()
    with app_engine.connect() as connection:
        transaction = connection.begin()
        try:
            set_tenant_context(connection, ingestion_case.tenant_a)
            artifact_id = connection.scalar(
                text(
                    "INSERT INTO ingestion.ingestion_artifacts("
                    "tenant_id,source_instance_id,original_filename,byte_size,sha256,"
                    "storage_provider,storage_reference,received_by_principal_id) VALUES("
                    ":tenant_id,:source_instance_id,'ledger.json',1,:digest,'TEST',"
                    "'object/ledger',:principal_id) RETURNING id"
                ),
                {
                    "tenant_id": ingestion_case.tenant_a,
                    "source_instance_id": ingestion_case.instance_a,
                    "digest": b"l" * 32,
                    "principal_id": ingestion_case.principal_id,
                },
            )
            batch_id = connection.scalar(
                text(
                    "INSERT INTO ingestion.import_batches("
                    "tenant_id,artifact_id,source_instance_id,source_contract_id,"
                    "processing_generation,requested_by_principal_id) VALUES("
                    ":tenant_id,:artifact_id,:source_instance_id,:source_contract_id,1,"
                    ":principal_id) RETURNING id"
                ),
                {
                    "tenant_id": ingestion_case.tenant_a,
                    "artifact_id": artifact_id,
                    "source_instance_id": ingestion_case.instance_a,
                    "source_contract_id": ingestion_case.contract_id,
                    "principal_id": ingestion_case.principal_id,
                },
            )
            connection.execute(
                text(
                    "INSERT INTO ingestion.command_receipts("
                    "tenant_id,correlation_id,command_type,request_fingerprint,batch_id,"
                    "result_type,result_status,result_id) VALUES("
                    ":tenant_id,:correlation_id,'CREATE_BATCH',:digest,:batch_id,"
                    "'BATCH','RECEIVED',:batch_id)"
                ),
                {
                    "tenant_id": ingestion_case.tenant_a,
                    "correlation_id": correlation_id,
                    "digest": b"r" * 32,
                    "batch_id": batch_id,
                },
            )
            connection.execute(
                text(
                    "INSERT INTO ingestion.events("
                    "tenant_id,batch_id,correlation_id,event_sequence,event_type,actor_kind,"
                    "actor_principal_id,previous_state,new_state,changes) VALUES("
                    ":tenant_id,:batch_id,:correlation_id,1,'BATCH_CREATED','HUMAN',"
                    ":principal_id,NULL,'RECEIVED','{}'::jsonb)"
                ),
                {
                    "tenant_id": ingestion_case.tenant_a,
                    "batch_id": batch_id,
                    "correlation_id": correlation_id,
                    "principal_id": ingestion_case.principal_id,
                },
            )
            for statement in (
                "UPDATE ingestion.command_receipts SET result_status='CHANGED' "
                "WHERE tenant_id=:tenant_id AND correlation_id=:correlation_id",
                "UPDATE ingestion.events SET reason='changed' "
                "WHERE tenant_id=:tenant_id AND correlation_id=:correlation_id",
                "INSERT INTO ingestion.events(tenant_id,batch_id,correlation_id,event_sequence,"
                "event_type,actor_kind,actor_principal_id,previous_state,new_state,changes) VALUES("
                ":tenant_id,:batch_id,:correlation_id,1,'BATCH_CREATED','HUMAN',:principal_id,"
                "NULL,'RECEIVED','{}'::jsonb)",
            ):
                savepoint = connection.begin_nested()
                try:
                    with pytest.raises(DBAPIError):
                        connection.execute(
                            text(statement),
                            {
                                "tenant_id": ingestion_case.tenant_a,
                                "correlation_id": correlation_id,
                                "batch_id": batch_id,
                                "principal_id": ingestion_case.principal_id,
                            },
                        )
                finally:
                    savepoint.rollback()
        finally:
            transaction.rollback()


def test_import_capability_catalog_and_role_mappings_are_exact(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration_engine = database_engines
    with migration_engine.connect() as connection:
        transaction = connection.begin()
        suffix = uuid4().hex[:12]
        tenant_id = connection.scalar(
            text(
                "INSERT INTO iam.tenants(slug,display_name) "
                "VALUES(:slug,'Capability tenant') RETURNING id"
            ),
            {"slug": f"i0-caps-{suffix}"},
        )
        actor_id = connection.scalar(
            text(
                "INSERT INTO iam.principals(email,display_name) "
                "VALUES(:email,'Capability actor') RETURNING id"
            ),
            {"email": f"i0-caps-{suffix}@example.test"},
        )
        connection.execute(
            text(
                "SELECT * FROM iam.internal_provision_tenant_system_roles("
                ":tenant_id,:actor_id,'SYSTEM','I0 capability test',:correlation_id)"
            ),
            {"tenant_id": tenant_id, "actor_id": actor_id, "correlation_id": uuid4()},
        )
        rows = connection.execute(
            text(
                "SELECT r.code,array_agg(c.code ORDER BY c.code) "
                "FROM iam.tenant_roles r JOIN iam.tenant_role_capabilities m "
                "ON m.role_id=r.id AND m.tenant_id=r.tenant_id "
                "JOIN iam.capabilities c ON c.id=m.capability_id "
                "WHERE r.tenant_id=:tenant_id AND c.code LIKE 'imports.%' "
                "GROUP BY r.code ORDER BY r.code"
            ),
            {"tenant_id": tenant_id},
        ).all()
        transaction.rollback()
    by_role = {code: capabilities for code, capabilities in rows}
    all_imports = ["imports.publish", "imports.read", "imports.reconcile", "imports.upload"]
    assert by_role.get("OWNER") == all_imports
    assert by_role.get("TENANT_ADMIN") == all_imports
    assert by_role.get("AUDITOR") == ["imports.read"]
