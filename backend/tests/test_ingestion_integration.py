"""RLS, ACL, FKs y capabilities de Ingesta I0 contra PostgreSQL disposable."""

import hashlib
import json
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from uuid import UUID, uuid4

import pytest
import sqlalchemy as sa
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from tivm_core.modules.asset_identity.models import Asset  # noqa: F401
from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.iam.tenant_context import set_tenant_context
from tivm_core.modules.ingestion.artifact_detection import DetectionResult
from tivm_core.modules.ingestion.contracts import (
    ExternalReference,
    FieldPresence,
    FindingTypeCandidate,
    NormalizedRecordV1,
    PresenceState,
    TechnicalSeverityCandidate,
)
from tivm_core.modules.ingestion.fingerprints import canonical_json_bytes
from tivm_core.modules.ingestion.http_imports import _preview
from tivm_core.modules.ingestion.intake_service import (
    create_intake,
    issue_original_download,
    select_source,
)
from tivm_core.modules.ingestion.known_contract_processing import (
    get_technical_preview,
    process_known_import,
)
from tivm_core.modules.ingestion.models import (
    ParserRun,
    StagingRecord,
    TechnicalSnapshot,
)
from tivm_core.modules.ingestion.parser_runs import start_parser_run
from tivm_core.modules.ingestion.profile_service import (
    get_profile_summary,
    list_profile_fields,
    list_profile_issues,
    profile_import,
)
from tivm_core.modules.ingestion.service import (
    IngestionNotFound,
    create_import_batch,
    register_artifact_metadata,
)
from tivm_core.modules.ingestion.storage import LocalArtifactStorage
from tivm_core.modules.ingestion.tenant_mapping_service import (
    activate_mapping,
    dry_run_mapping,
    get_mapping_context,
    retire_mapping,
    save_draft,
)
from tivm_core.modules.ingestion.validation_service import validate_and_stage_record
from tivm_core.modules.source_management.builtin import (
    GENERIC_CSV_SOURCE_CONTRACT_ID,
    GENERIC_FILE_SOURCE_SYSTEM_ID,
    GREENBONE_GVM_XML_SOURCE_CODE,
    GREENBONE_GVM_XML_SOURCE_CONTRACT_ID,
    GREENBONE_GVM_XML_SOURCE_SYSTEM_ID,
    TIVM_JSON_SOURCE_CODE,
    TIVM_JSON_SOURCE_CONTRACT_ID,
    TIVM_JSON_SOURCE_SYSTEM_ID,
)
from tivm_core.modules.source_management.service import create_source_instance

pytestmark = pytest.mark.integration
GREENBONE_FIXTURE = Path(__file__).parent / "fixtures" / "greenbone_gvm_minimal.xml"


@dataclass(frozen=True)
class IngestionCase:
    tenant_a: UUID
    tenant_b: UUID
    principal_id: UUID
    system_code: str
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
                "normalized_schema_version,parser_key,parser_version,descriptor_hash,"
                "status) VALUES("
                ":system_id,'NORMALIZED_V1',1,'CONTROLLED',1,'controlled-v1','1.0.0',"
                ":digest,'ACTIVE') RETURNING id"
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
            f"I0_{suffix.upper()}",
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
        ("ingestion", "parser_runs"),
        ("ingestion", "profile_runs"),
        ("ingestion", "profile_fields"),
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
        for table in (
            "source.source_systems",
            "source.source_contracts",
            "source.mapping_versions",
        ):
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


def test_validation_service_stages_valid_and_invalid_records_without_commit(
    database_engines: tuple[Engine, Engine], ingestion_case: IngestionCase
) -> None:
    app_engine, migration_engine = database_engines
    with migration_engine.begin() as connection:
        mapping_id = connection.scalar(
            text(
                "INSERT INTO source.mapping_versions("
                "source_contract_id,version,normalized_schema_version,descriptor,"
                "descriptor_sha256,status) VALUES(:contract_id,1,1,'{}'::jsonb,:digest,'ACTIVE') "
                "RETURNING id"
            ),
            {"contract_id": ingestion_case.contract_id, "digest": b"m" * 32},
        )
    access = TenantAccessContext(
        principal_id=ingestion_case.principal_id,
        tenant_id=ingestion_case.tenant_a,
        tenant_slug="integration",
        tenant_display_name="Integration",
        membership_id=uuid4(),
        authorization_version=1,
        capability_codes=frozenset({"imports.upload"}),
    )
    try:
        with Session(app_engine, expire_on_commit=False) as session:
            transaction = session.begin()
            set_tenant_context(session.connection(), ingestion_case.tenant_a)
            artifact = register_artifact_metadata(
                session,
                access,
                source_instance_id=ingestion_case.instance_a,
                original_filename="synthetic.json",
                byte_size=1,
                sha256=b"a" * 32,
                storage_provider="TEST",
                storage_reference="object/i1-validation",
            )
            batch = create_import_batch(session, access, artifact_id=artifact.id)
            run = start_parser_run(
                session,
                access,
                batch_id=batch.id,
                run_sequence=1,
                mapping_version_id=mapping_id,
            )

            def normalized(reference: str) -> NormalizedRecordV1:
                def present(value: object) -> FieldPresence:
                    return FieldPresence(state=PresenceState.PRESENT, value=value)

                return NormalizedRecordV1(
                    source_system=ingestion_case.system_code,
                    source_namespace="instance-a",
                    source_record_id=present(f"record-{reference}"),
                    observed_at=present(datetime(2026, 8, 11, tzinfo=UTC)),
                    plugin_namespace=present("controlled"),
                    plugin_id=present("plugin-1"),
                    reported_severity=present("raw-high"),
                    normalized_technical_severity_candidate=TechnicalSeverityCandidate.HIGH,
                    finding_type_candidate=FindingTypeCandidate.ACTIONABLE,
                    references=(ExternalReference(identifier_type="CVE", value=reference),),
                    evidence_payload=present({"proof": True}),
                    evidence_sha256=b"e" * 32,
                    raw_locator={"row": 1},
                    parser_key="controlled-v1",
                    parser_version="1.0.0",
                    mapping_version=1,
                    normalized_contract_version=1,
                )

            valid_staged, valid_result = validate_and_stage_record(
                session,
                access,
                parser_run_id=run.id,
                record_sequence=1,
                raw_record_sha256=b"1" * 32,
                record=normalized("CVE-2026-12345"),
            )
            invalid_staged, invalid_result = validate_and_stage_record(
                session,
                access,
                parser_run_id=run.id,
                record_sequence=2,
                raw_record_sha256=b"2" * 32,
                record=normalized("CVE-invalid"),
            )
            assert valid_staged.validation_state == "VALID" and valid_result.valid is True
            assert invalid_staged.validation_state == "INVALID" and invalid_result.valid is False
            assert session.in_transaction()
            transaction.rollback()
    finally:
        with migration_engine.begin() as connection:
            connection.execute(
                text("DELETE FROM source.mapping_versions WHERE id=:id"), {"id": mapping_id}
            )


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
                    "storage_provider,storage_reference,detected_format_kind,detection_outcome,"
                    "detector_key,detector_version,received_by_principal_id) VALUES("
                    ":tenant_id,:source_instance_id,'ledger.json',1,:digest,'TEST',"
                    "'object/ledger','JSON','KNOWN_CONTRACT','test-fixture','1',"
                    ":principal_id) RETURNING id"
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
                    "processing_generation,requested_by_principal_id,source_selection_method,"
                    "source_selected_at,source_selected_by_principal_id) VALUES("
                    ":tenant_id,:artifact_id,:source_instance_id,:source_contract_id,1,"
                    ":principal_id,'LEGACY_UPLOAD',CURRENT_TIMESTAMP,:principal_id) RETURNING id"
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
    all_imports = [
        "imports.mapping.manage",
        "imports.original.download",
        "imports.publish",
        "imports.read",
        "imports.reconcile",
        "imports.upload",
    ]
    assert by_role.get("OWNER") == all_imports
    assert by_role.get("TENANT_ADMIN") == all_imports
    assert by_role.get("AUDITOR") == ["imports.read"]


def test_csv_profile_persists_safe_fields_issues_and_awaits_explicit_mapping(
    database_engines: tuple[Engine, Engine],
    ingestion_case: IngestionCase,
    tmp_path: Path,
) -> None:
    app_engine, _ = database_engines
    access = TenantAccessContext(
        principal_id=ingestion_case.principal_id,
        tenant_id=ingestion_case.tenant_a,
        tenant_slug="integration",
        tenant_display_name="Integration",
        membership_id=uuid4(),
        authorization_version=1,
        capability_codes=frozenset({"imports.upload", "imports.read"}),
    )
    storage = LocalArtifactStorage(tmp_path / "profile-artifacts", maximum_bytes=1024 * 1024)
    staged = storage.stage(
        BytesIO(b"severity,port,password\nHigh,443,do-not-retain\nLow,80,secret\n"),
        declared_media_type="text/csv",
        original_filename="generic.csv",
        format_kind=None,
    )
    detection = DetectionResult(
        format_kind="CSV",
        detected_media_type="text/csv",
        outcome="PROFILING_ONLY",
    )
    with Session(app_engine, expire_on_commit=False) as session:
        transaction = session.begin()
        set_tenant_context(session.connection(), ingestion_case.tenant_a)
        intake = create_intake(
            session,
            access,
            staged=staged,
            detection=detection,
            storage=storage,
            original_filename="generic.csv",
            declared_media_type="text/csv",
            correlation_id=uuid4(),
        )
        assert intake.batch.state == "STORED"

        profiled = profile_import(
            session,
            access,
            import_id=intake.batch.id,
            expected_version=intake.batch.version_no,
            correlation_id=uuid4(),
            storage=storage,
        )
        assert profiled.run.state == "SUCCEEDED"
        assert profiled.batch.state == "AWAITING_MAPPING"
        assert profiled.run.record_count == 2
        assert profiled.run.field_count == 3

        summary = get_profile_summary(session, access, intake.batch.id)
        fields = list_profile_fields(session, access, intake.batch.id, cursor=None, limit=100)
        issues = list_profile_issues(session, access, intake.batch.id, cursor=None, limit=100)
        by_name = {item.source_name: item for item in fields.items}
        assert by_name["severity"].safe_examples == ["High", "Low"]
        assert by_name["password"].safe_examples == []
        assert summary.issue_error_count == 0
        assert issues.items == ()
        assert session.in_transaction()
        transaction.rollback()


def test_intake_custody_auto_source_and_verified_download_are_audited(
    database_engines: tuple[Engine, Engine],
    ingestion_case: IngestionCase,
    tmp_path: Path,
) -> None:
    app_engine, _ = database_engines
    access = TenantAccessContext(
        principal_id=ingestion_case.principal_id,
        tenant_id=ingestion_case.tenant_a,
        tenant_slug="integration",
        tenant_display_name="Integration",
        membership_id=uuid4(),
        authorization_version=1,
        capability_codes=frozenset({"imports.upload", "imports.read", "imports.original.download"}),
    )
    storage = LocalArtifactStorage(tmp_path / "artifacts", maximum_bytes=1024 * 1024)
    staged = storage.stage(
        BytesIO(b'{"format":"synthetic"}'),
        declared_media_type="application/json",
        original_filename="synthetic.json",
        format_kind=None,
    )
    detection = DetectionResult(
        format_kind="JSON",
        detected_media_type="application/json",
        outcome="KNOWN_CONTRACT",
        profile_key=ingestion_case.system_code,
        profile_version="1",
        source_contract_id=ingestion_case.contract_id,
    )
    with Session(app_engine, expire_on_commit=False) as session:
        transaction = session.begin()
        set_tenant_context(session.connection(), ingestion_case.tenant_a)
        intake = create_intake(
            session,
            access,
            staged=staged,
            detection=detection,
            storage=storage,
            original_filename="synthetic.json",
            declared_media_type="application/json",
            correlation_id=uuid4(),
        )
        assert intake.batch.state == "STORED"
        assert intake.batch.source_instance_id == ingestion_case.instance_a
        assert intake.batch.source_selection_method == "AUTO_UNIQUE"
        assert intake.artifact.source_instance_id is None

        issued = issue_original_download(
            session,
            access,
            import_id=intake.batch.id,
            correlation_id=uuid4(),
            storage=storage,
        )
        assert issued.payload == b'{"format":"synthetic"}'
        assert issued.integrity_failed is False

        stored_path = storage.path_for_reference(intake.artifact.storage_reference)
        stored_path.chmod(0o600)
        stored_path.write_bytes(b"tampered")
        stored_path.chmod(0o400)
        denied = issue_original_download(
            session,
            access,
            import_id=intake.batch.id,
            correlation_id=uuid4(),
            storage=storage,
        )
        assert denied.payload is None
        assert denied.integrity_failed is True
        assert intake.artifact.status == "QUARANTINED"
        assert intake.artifact.quarantine_reason == "ARTIFACT_INTEGRITY_FAILED"
        session.flush()
        event_types = set(
            session.scalars(
                text(
                    "SELECT event_type FROM ingestion.events "
                    "WHERE tenant_id=:tenant_id AND batch_id=:batch_id"
                ).bindparams(tenant_id=ingestion_case.tenant_a, batch_id=intake.batch.id)
            )
        )
        assert "ORIGINAL_DOWNLOAD_ISSUED" in event_types
        assert "ARTIFACT_INTEGRITY_FAILED" in event_types

        second_instance = session.scalar(
            text(
                "INSERT INTO source.source_instances("
                "tenant_id,source_system_id,source_contract_id,namespace,display_name,"
                "created_by_principal_id) VALUES("
                ":tenant_id,:system_id,:contract_id,'instance-a-second','Second instance',"
                ":principal_id) RETURNING id"
            ).bindparams(
                tenant_id=ingestion_case.tenant_a,
                system_id=ingestion_case.system_id,
                contract_id=ingestion_case.contract_id,
                principal_id=ingestion_case.principal_id,
            )
        )
        second_staged = storage.stage(
            BytesIO(b'{"format":"needs-source"}'),
            declared_media_type="application/json",
            original_filename="needs-source.json",
            format_kind=None,
        )
        awaiting = create_intake(
            session,
            access,
            staged=second_staged,
            detection=detection,
            storage=storage,
            original_filename="needs-source.json",
            declared_media_type="application/json",
            correlation_id=uuid4(),
        )
        assert awaiting.batch.state == "AWAITING_SOURCE_SELECTION"
        assert awaiting.batch.source_instance_id is None
        selected, replay = select_source(
            session,
            access,
            import_id=awaiting.batch.id,
            source_instance_id=second_instance,
            expected_version=awaiting.batch.version_no,
            correlation_id=uuid4(),
        )
        assert replay is False
        assert selected.state == "STORED"
        assert selected.source_instance_id == second_instance
        assert selected.source_selection_method == "HUMAN"
        transaction.rollback()


def _known_json_document() -> bytes:
    absent = {"state": "ABSENT"}
    evidence_sha = hashlib.sha256(
        canonical_json_bytes({"payload": absent, "reference": absent})
    ).hexdigest()
    record = {
        "source_record_id": {"state": "PRESENT", "value": "source-record-2c"},
        "source_occurrence_id": {"state": "PRESENT", "value": "source-observation-2c"},
        "source_asset_id": {"state": "PRESENT", "value": "source-asset-2c"},
        "asset_identifiers": [{"type": "IP_ADDRESS", "state": "PRESENT", "value": "192.0.2.25"}],
        "observed_at": {"state": "PRESENT", "value": "2026-08-17T12:00:00Z"},
        "plugin_namespace": {"state": "PRESENT", "value": "TIVM"},
        "plugin_id": {"state": "PRESENT", "value": "plugin-2c"},
        "plugin_name": {"state": "PRESENT", "value": "Synthetic contract test"},
        "title": {"state": "PRESENT", "value": "Synthetic finding"},
        "reported_severity": {"state": "PRESENT", "value": "high"},
        "technical_severity": "HIGH",
        "finding_type": "ACTIONABLE",
        "references": [{"type": "CVE", "value": "CVE-2026-12345"}],
        "service": {
            "port": {"state": "PRESENT", "value": 443},
            "protocol": {"state": "PRESENT", "value": "tcp"},
            "name": {"state": "PRESENT", "value": "https"},
        },
        "evidence": {"payload": absent, "reference": absent, "sha256": evidence_sha},
        "raw_locator": {"record_sequence": 1},
    }
    return json.dumps({"format": "TIVM_JSON", "version": 1, "records": [record]}).encode()


def _canonical_counts(session: Session, tenant_id: UUID) -> tuple[int, int, int]:
    findings = session.scalar(
        text("SELECT count(*) FROM finding.findings WHERE tenant_id=:tenant_id").bindparams(
            tenant_id=tenant_id
        )
    )
    observations = session.scalar(
        text("SELECT count(*) FROM detection.observations WHERE tenant_id=:tenant_id").bindparams(
            tenant_id=tenant_id
        )
    )
    published = session.scalar(
        text(
            "SELECT count(*) FROM ingestion.staging_records "
            "WHERE tenant_id=:tenant_id AND publication_state='PUBLISHED'"
        ).bindparams(tenant_id=tenant_id)
    )
    return int(findings or 0), int(observations or 0), int(published or 0)


@pytest.mark.parametrize(
    ("source_system_id", "source_contract_id", "source_code", "format_kind", "content"),
    (
        (
            TIVM_JSON_SOURCE_SYSTEM_ID,
            TIVM_JSON_SOURCE_CONTRACT_ID,
            TIVM_JSON_SOURCE_CODE,
            "JSON",
            _known_json_document(),
        ),
        (
            GREENBONE_GVM_XML_SOURCE_SYSTEM_ID,
            GREENBONE_GVM_XML_SOURCE_CONTRACT_ID,
            GREENBONE_GVM_XML_SOURCE_CODE,
            "XML",
            GREENBONE_FIXTURE.read_bytes(),
        ),
    ),
)
def test_known_profiled_artifact_processes_once_without_publication(
    database_engines: tuple[Engine, Engine],
    ingestion_case: IngestionCase,
    tmp_path: Path,
    source_system_id: UUID,
    source_contract_id: UUID,
    source_code: str,
    format_kind: str,
    content: bytes,
) -> None:
    app_engine, _ = database_engines
    access = TenantAccessContext(
        principal_id=ingestion_case.principal_id,
        tenant_id=ingestion_case.tenant_a,
        tenant_slug="integration",
        tenant_display_name="Integration",
        membership_id=uuid4(),
        authorization_version=1,
        capability_codes=frozenset({"imports.upload", "imports.read"}),
    )
    storage = LocalArtifactStorage(tmp_path / source_code.lower(), maximum_bytes=1024 * 1024)
    with Session(app_engine, expire_on_commit=False) as session:
        transaction = session.begin()
        set_tenant_context(session.connection(), ingestion_case.tenant_a)
        create_source_instance(
            session,
            access,
            source_system_id=source_system_id,
            source_contract_id=source_contract_id,
            namespace=f"phase-2c-{uuid4().hex[:12]}",
            display_name=f"Phase 2C {source_code}",
        )
        staged = storage.stage(
            BytesIO(content),
            declared_media_type=(
                "application/json" if format_kind == "JSON" else "application/xml"
            ),
            original_filename=("known.json" if format_kind == "JSON" else "known.xml"),
            format_kind=None,
        )
        intake = create_intake(
            session,
            access,
            staged=staged,
            detection=DetectionResult(
                format_kind=format_kind,
                detected_media_type=(
                    "application/json" if format_kind == "JSON" else "application/xml"
                ),
                outcome="KNOWN_CONTRACT",
                profile_key=source_code,
                profile_version="1",
                source_contract_id=source_contract_id,
            ),
            storage=storage,
            original_filename=("known.json" if format_kind == "JSON" else "known.xml"),
            declared_media_type=(
                "application/json" if format_kind == "JSON" else "application/xml"
            ),
            correlation_id=uuid4(),
        )
        profiled = profile_import(
            session,
            access,
            import_id=intake.batch.id,
            expected_version=intake.batch.version_no,
            correlation_id=uuid4(),
            storage=storage,
        )
        assert profiled.batch.state == "PROFILED"
        expected_version = profiled.batch.version_no
        canonical_before = _canonical_counts(session, ingestion_case.tenant_a)
        correlation_id = uuid4()

        processed = process_known_import(
            session,
            access,
            import_id=intake.batch.id,
            expected_version=expected_version,
            correlation_id=correlation_id,
            storage=storage,
            maximum_records=10_000,
        )
        assert processed.safe_error_code is None
        assert processed.batch.state == "TECHNICAL_PREVIEW_READY"
        assert processed.batch.published_records == 0
        assert processed.parser_run is not None
        assert processed.parser_run.state == "SUCCEEDED"
        preview = get_technical_preview(session, access, intake.batch.id)
        assert preview.accounting.reconciled is True
        assert (
            preview.accounting.profile_records
            == preview.accounting.batch_records
            == preview.accounting.parser_records
            == preview.accounting.staging_records
        )
        assert preview.records_read == profiled.run.record_count
        assert _canonical_counts(session, ingestion_case.tenant_a) == canonical_before
        staged_rows = tuple(
            session.scalars(
                sa.select(StagingRecord)
                .where(
                    StagingRecord.tenant_id == ingestion_case.tenant_a,
                    StagingRecord.batch_id == intake.batch.id,
                )
                .order_by(StagingRecord.record_sequence)
            )
        )
        safe_previews = tuple(_preview(item.normalized_payload) for item in staged_rows)
        assert any(item.get("cves") for item in safe_previews)
        for item in safe_previews:
            assert not {
                "evidence_payload",
                "evidence_summary_sanitized",
                "evidence_locator",
                "detection_details",
                "storage_reference",
                "raw_record_sha256",
            }.intersection(item)

        replay = process_known_import(
            session,
            access,
            import_id=intake.batch.id,
            expected_version=expected_version,
            correlation_id=correlation_id,
            storage=storage,
            maximum_records=10_000,
        )
        assert replay.replay is True
        assert replay.parser_run is not None
        assert replay.parser_run.id == processed.parser_run.id
        assert (
            session.scalar(
                sa.select(sa.func.count())
                .select_from(ParserRun)
                .where(
                    ParserRun.tenant_id == ingestion_case.tenant_a,
                    ParserRun.batch_id == intake.batch.id,
                )
            )
            == 1
        )
        assert (
            session.scalar(
                sa.select(sa.func.count())
                .select_from(StagingRecord)
                .where(
                    StagingRecord.tenant_id == ingestion_case.tenant_a,
                    StagingRecord.batch_id == intake.batch.id,
                )
            )
            == profiled.run.record_count
        )
        transaction.rollback()


def test_known_processing_blocks_tampered_artifact_before_parser(
    database_engines: tuple[Engine, Engine],
    ingestion_case: IngestionCase,
    tmp_path: Path,
) -> None:
    app_engine, _ = database_engines
    access = TenantAccessContext(
        principal_id=ingestion_case.principal_id,
        tenant_id=ingestion_case.tenant_a,
        tenant_slug="integration",
        tenant_display_name="Integration",
        membership_id=uuid4(),
        authorization_version=1,
        capability_codes=frozenset({"imports.upload", "imports.read"}),
    )
    storage = LocalArtifactStorage(tmp_path / "tamper", maximum_bytes=1024 * 1024)
    with Session(app_engine, expire_on_commit=False) as session:
        transaction = session.begin()
        set_tenant_context(session.connection(), ingestion_case.tenant_a)
        create_source_instance(
            session,
            access,
            source_system_id=TIVM_JSON_SOURCE_SYSTEM_ID,
            source_contract_id=TIVM_JSON_SOURCE_CONTRACT_ID,
            namespace=f"phase-2c-tamper-{uuid4().hex[:8]}",
            display_name="Phase 2C tamper",
        )
        content = _known_json_document()
        staged = storage.stage(
            BytesIO(content),
            declared_media_type="application/json",
            original_filename="known.json",
            format_kind=None,
        )
        intake = create_intake(
            session,
            access,
            staged=staged,
            detection=DetectionResult(
                format_kind="JSON",
                detected_media_type="application/json",
                outcome="KNOWN_CONTRACT",
                profile_key=TIVM_JSON_SOURCE_CODE,
                profile_version="1",
                source_contract_id=TIVM_JSON_SOURCE_CONTRACT_ID,
            ),
            storage=storage,
            original_filename="known.json",
            declared_media_type="application/json",
            correlation_id=uuid4(),
        )
        profiled = profile_import(
            session,
            access,
            import_id=intake.batch.id,
            expected_version=intake.batch.version_no,
            correlation_id=uuid4(),
            storage=storage,
        )
        path = storage.path_for_reference(intake.artifact.storage_reference)
        path.chmod(0o600)
        path.write_bytes(b"tampered-test-content")
        path.chmod(0o400)
        result = process_known_import(
            session,
            access,
            import_id=intake.batch.id,
            expected_version=profiled.batch.version_no,
            correlation_id=uuid4(),
            storage=storage,
            maximum_records=10_000,
        )
        assert result.safe_error_code == "ARTIFACT_INTEGRITY_FAILED"
        assert result.parser_run is None
        assert result.batch.state == "FAILED_BEFORE_PUBLISH"
        assert (
            session.scalar(
                sa.select(sa.func.count())
                .select_from(ParserRun)
                .where(
                    ParserRun.tenant_id == ingestion_case.tenant_a,
                    ParserRun.batch_id == intake.batch.id,
                )
            )
            == 0
        )
        transaction.rollback()


def test_generic_csv_mapping_reuse_process_snapshot_and_tenant_isolation(
    database_engines: tuple[Engine, Engine],
    ingestion_case: IngestionCase,
    tmp_path: Path,
) -> None:
    app_engine, _ = database_engines
    access_a = TenantAccessContext(
        principal_id=ingestion_case.principal_id,
        tenant_id=ingestion_case.tenant_a,
        tenant_slug="integration-a",
        tenant_display_name="Integration A",
        membership_id=uuid4(),
        authorization_version=1,
        capability_codes=frozenset({"imports.upload", "imports.read", "imports.mapping.manage"}),
    )
    access_b = TenantAccessContext(
        principal_id=ingestion_case.principal_id,
        tenant_id=ingestion_case.tenant_b,
        tenant_slug="integration-b",
        tenant_display_name="Integration B",
        membership_id=uuid4(),
        authorization_version=1,
        capability_codes=frozenset({"imports.mapping.manage"}),
    )
    storage = LocalArtifactStorage(tmp_path / "generic-csv", maximum_bytes=1024 * 1024)
    content = (
        b"plugin,ip,title,severity,port,cve,evidence,scanner_extra\n"
        b"oid-1,192.0.2.10,Finding one,HIGH,443,CVE-2026-10001,safe detail,retained\n"
        b"oid-2,192.0.2.11,Finding two,LOW,80,CVE-2026-10002,safe detail,retained\n"
    )
    descriptor = {
        "dsl_version": 1,
        "rules": [
            {
                "source": "$[1]",
                "target": "plugin_id",
                "required": True,
                "transforms": [{"op": "trim"}],
            },
            {
                "source": "$[2]",
                "target": "asset_ip",
                "required": True,
                "transforms": [{"op": "trim"}, {"op": "ip"}],
            },
            {
                "source": "$[3]",
                "target": "finding_name",
                "required": True,
                "transforms": [{"op": "trim"}],
            },
            {
                "source": "$[4]",
                "target": "scanner_severity",
                "required": False,
                "transforms": [{"op": "trim"}, {"op": "uppercase"}],
            },
            {
                "source": "$[5]",
                "target": "port",
                "required": False,
                "transforms": [{"op": "trim"}, {"op": "integer"}],
            },
            {
                "source": "$[6]",
                "target": "cve",
                "required": False,
                "transforms": [{"op": "trim"}, {"op": "uppercase"}, {"op": "cve"}],
            },
            {
                "source": "$[7]",
                "target": "evidence",
                "required": False,
                "transforms": [{"op": "trim"}],
            },
        ],
    }

    def create_profiled(session: Session, payload: bytes, filename: str):
        staged = storage.stage(
            BytesIO(payload),
            declared_media_type="text/csv",
            original_filename=filename,
            format_kind=None,
        )
        intake = create_intake(
            session,
            access_a,
            staged=staged,
            detection=DetectionResult(
                format_kind="CSV",
                detected_media_type="text/csv",
                outcome="PROFILING_ONLY",
            ),
            storage=storage,
            original_filename=filename,
            declared_media_type="text/csv",
            correlation_id=uuid4(),
        )
        profiled = profile_import(
            session,
            access_a,
            import_id=intake.batch.id,
            expected_version=intake.batch.version_no,
            correlation_id=uuid4(),
            storage=storage,
        )
        return intake, profiled

    with Session(app_engine, expire_on_commit=False) as session:
        transaction = session.begin()
        set_tenant_context(session.connection(), ingestion_case.tenant_a)
        create_source_instance(
            session,
            access_a,
            source_system_id=GENERIC_FILE_SOURCE_SYSTEM_ID,
            source_contract_id=GENERIC_CSV_SOURCE_CONTRACT_ID,
            namespace=f"generic-csv-{uuid4().hex[:12]}",
            display_name="Generic CSV integration",
        )
        intake, profiled = create_profiled(session, content, "generic.csv")
        assert profiled.batch.state == "AWAITING_MAPPING"
        assert profiled.batch.source_contract_id == GENERIC_CSV_SOURCE_CONTRACT_ID
        assert profiled.batch.source_instance_id is not None

        mapping = save_draft(
            session,
            access_a,
            import_id=intake.batch.id,
            expected_batch_version=profiled.batch.version_no,
            mapping_key="VULNERABILITY_IMPORT",
            normalized_schema_version=1,
            descriptor_payload=descriptor,
        )
        dry_run = dry_run_mapping(
            session,
            access_a,
            import_id=intake.batch.id,
            mapping_id=mapping.id,
            storage=storage,
        )
        assert (dry_run.sampled, dry_run.valid, dry_run.invalid) == (2, 2, 0)
        assert any(issue[0] == "PROFILE_FIELDS_NOT_PROMOTED" for issue in dry_run.issues)
        mapping, activation_run, batch = activate_mapping(
            session,
            access_a,
            import_id=intake.batch.id,
            mapping_id=mapping.id,
            expected_batch_version=profiled.batch.version_no,
            expected_mapping_version=mapping.version_no,
            storage=storage,
        )
        assert activation_run.valid == 2
        assert mapping.status == "ACTIVE"
        assert batch.state == "PROFILED"
        canonical_before = _canonical_counts(session, ingestion_case.tenant_a)
        process_correlation = uuid4()
        process_expected_version = batch.version_no

        processed = process_known_import(
            session,
            access_a,
            import_id=intake.batch.id,
            expected_version=process_expected_version,
            correlation_id=process_correlation,
            storage=storage,
            maximum_records=10_000,
        )
        assert processed.safe_error_code is None
        assert processed.batch.state == "TECHNICAL_PREVIEW_READY"
        assert processed.parser_run is not None
        assert processed.parser_run.mapping_version_id is None
        assert processed.parser_run.tenant_mapping_version_id == mapping.id
        snapshot = session.scalar(
            sa.select(TechnicalSnapshot).where(
                TechnicalSnapshot.tenant_id == ingestion_case.tenant_a,
                TechnicalSnapshot.batch_id == intake.batch.id,
            )
        )
        assert snapshot is not None
        assert snapshot.profile_run_id == profiled.run.id
        assert snapshot.parser_run_id == processed.parser_run.id
        assert snapshot.tenant_mapping_version_id == mapping.id
        assert snapshot.artifact_sha256 == intake.artifact.sha256
        assert snapshot.structural_signature_sha256 == profiled.run.structural_signature_sha256
        assert snapshot.normalization_key == "tivm-import-normalization"
        assert snapshot.staging_manifest_sha256 and snapshot.issue_manifest_sha256
        preview = get_technical_preview(session, access_a, intake.batch.id)
        assert preview.snapshot is not None and preview.snapshot.id == snapshot.id
        assert preview.accounting.reconciled is True
        assert _canonical_counts(session, ingestion_case.tenant_a) == canonical_before
        replay = process_known_import(
            session,
            access_a,
            import_id=intake.batch.id,
            expected_version=process_expected_version,
            correlation_id=process_correlation,
            storage=storage,
            maximum_records=10_000,
        )
        assert replay.replay is True
        assert replay.parser_run is not None and replay.parser_run.id == processed.parser_run.id

        reused_intake, reused_profile = create_profiled(session, content, "same-signature.csv")
        reused_context = get_mapping_context(session, access_a, reused_intake.batch.id)
        assert reused_profile.batch.state == "PROFILED"
        assert reused_context.mapping is not None
        assert reused_context.mapping.id == mapping.id

        changed = content.replace(b"plugin,ip,title", b"plugin,ip,title,service", 1)
        _, changed_profile = create_profiled(session, changed, "changed-signature.csv")
        assert changed_profile.batch.state == "AWAITING_MAPPING"
        set_tenant_context(session.connection(), ingestion_case.tenant_b)
        with pytest.raises(IngestionNotFound):
            retire_mapping(
                session,
                access_b,
                mapping_id=mapping.id,
                expected_mapping_version=mapping.version_no,
            )
        transaction.rollback()
