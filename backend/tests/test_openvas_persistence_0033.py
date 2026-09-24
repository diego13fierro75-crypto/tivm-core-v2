"""Persistencia OpenVAS 0033 en PostgreSQL disposable."""

import ast
import csv
import hashlib
import io
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path
from uuid import UUID, uuid4

import pytest
import sqlalchemy as sa
from fastapi import Response
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

import tivm_core.modules.asset_identity.models  # noqa: F401
from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.iam.tenant_context import set_tenant_context
from tivm_core.modules.ingestion.csv_dispatch import CsvSourceContext, run_csv_dry_run
from tivm_core.modules.ingestion.csv_replay import compare_csv_replay
from tivm_core.modules.ingestion.http_imports import _openvas_result_response
from tivm_core.modules.ingestion.multiscanner_csv import OPENVAS_CSV_V1
from tivm_core.modules.ingestion.openvas_persistence import (
    AuthenticatedOpenvasContext,
    OpenvasCustodyMetadata,
    OpenvasPersistenceError,
    persist_openvas_csv,
)
from tivm_core.modules.ingestion.openvas_publication import (
    OpenvasPublicationError,
    publish_openvas_snapshot,
)
from tivm_core.modules.ingestion.universal_models import (
    MultiscannerCsvSourceTimestamp,
    StagingCanonicalObservation,
)
from tivm_core.modules.vulnerability_management.http_findings import openvas_published_observation
from tivm_core.modules.vulnerability_management.models import Finding, Observation

pytestmark = pytest.mark.integration

MIGRATION_0033 = (
    Path(__file__).parents[1] / "alembic/versions/20260920_0033_multiscanner_csv_persistence.py"
)


def test_0033_seeds_openvas_manifest_but_no_tenant_binding() -> None:
    source = MIGRATION_0033.read_text(encoding="utf-8")
    assert "INSERT INTO ingestion.universal_source_manifests" in source
    assert "VALUES('OPENVAS_CSV_V1',1,'GREENBONE_OPENVAS'" in source
    assert "INSERT INTO source.source_contract_universal_bindings" not in source


def _constant_string_expression(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _constant_string_expression(node.left)
        right = _constant_string_expression(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def test_0033_source_contains_no_configured_artifact_custody_data() -> None:
    configured_path = os.environ.get("TIVM_TEST_OPENVAS_CSV_PATH")
    if configured_path is None:
        pytest.skip("custody source guard requires the configured artifact")
    artifact = Path(configured_path).resolve(strict=True)
    source = Path(__file__).read_text(encoding="utf-8")
    stem_parts = artifact.stem.split("-")
    source_sensitive_values = {
        str(artifact),
        str(artifact.parent),
        str(artifact.parent.parent),
        artifact.name,
        artifact.stem,
        hashlib.sha256(artifact.read_bytes()).hexdigest(),
        *("-".join(stem_parts[:index]) for index in range(2, len(stem_parts) + 1)),
    }
    literal_sensitive_values = source_sensitive_values | {
        artifact.parent.name,
        artifact.parent.parent.name,
    }
    source_sensitive_values.discard("")
    literal_sensitive_values.discard("")
    tree = ast.parse(source)
    constant_expressions = tuple(
        value for node in ast.walk(tree) if (value := _constant_string_expression(node)) is not None
    )
    assert not any(value in source for value in source_sensitive_values), (
        "versioned test source contains configured custody data"
    )
    assert not any(
        value in expression
        for value in literal_sensitive_values
        for expression in constant_expressions
    ), "constant string expressions contain configured custody data"


def test_0033_migration_closes_acl_and_replay_dependencies() -> None:
    source = MIGRATION_0033.read_text(encoding="utf-8")
    replay_sql = source.split("CREATE FUNCTION ingestion.compare_multiscanner_csv_replay_v1", 1)[
        1
    ].split("END $$;", 1)[0]
    assert "canonical_envelope_sha256" not in replay_sql
    assert "evidence_fingerprint_sha256" in replay_sql
    assert "material_fingerprint_sha256" in replay_sql
    assert "GRANT SELECT,INSERT" not in source
    assert "GRANT SELECT ON TABLE ingestion.multiscanner_csv_source_timestamps" in source
    assert "NOT VALID" not in source.split("def downgrade()", 1)[1]
    assert source.count("REVOKE ALL ON FUNCTION ingestion.csv_") >= 3
    assert source.count("REVOKE ALL ON FUNCTION ingestion.multiscanner_material_") == 2


@dataclass(frozen=True, slots=True)
class OpenvasCase:
    tenant_id: UUID
    principal_id: UUID
    membership_id: UUID
    session_digest: bytes
    source_instance_id: UUID
    namespace: str

    @property
    def access(self) -> TenantAccessContext:
        return TenantAccessContext(
            principal_id=self.principal_id,
            tenant_id=self.tenant_id,
            tenant_slug="openvas-test",
            tenant_display_name="OpenVAS test",
            membership_id=self.membership_id,
            authorization_version=1,
            capability_codes=frozenset(),
        )


@pytest.fixture(scope="module")
def openvas_case(database_engines: tuple[Engine, Engine]) -> OpenvasCase:
    _app, migrator = database_engines
    suffix = uuid4().hex[:10]
    session_digest = hashlib.sha256(f"openvas-session-{suffix}".encode()).digest()
    descriptor = OPENVAS_CSV_V1.descriptor_sha256
    with migrator.begin() as connection:
        principal = connection.scalar(
            text(
                "INSERT INTO iam.principals(email,display_name) "
                "VALUES(:email,'OpenVAS 0033 actor') RETURNING id"
            ),
            {"email": f"openvas-{suffix}@example.test"},
        )
        connection.execute(
            text(
                "INSERT INTO iam.password_credentials(principal_id,password_hash) "
                "VALUES(:principal,:password_hash)"
            ),
            {
                "principal": principal,
                "password_hash": "$argon2id$" + "synthetic-openvas-0033" * 4,
            },
        )
        tenant = connection.scalar(
            text(
                "INSERT INTO iam.tenants(slug,display_name) "
                "VALUES(:slug,'OpenVAS test') RETURNING id"
            ),
            {"slug": f"openvas-{suffix}"},
        )
        membership = connection.scalar(
            text(
                "INSERT INTO iam.memberships("
                "principal_id,tenant_id,status,invited_at,activated_at) "
                "VALUES(:principal,:tenant,'ACTIVE',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP) "
                "RETURNING id"
            ),
            {"principal": principal, "tenant": tenant},
        )
        connection.execute(
            text(
                "INSERT INTO iam.auth_sessions(principal_id,security_epoch_snapshot,session_kind,"
                "session_token_digest,csrf_token_digest,idle_expires_at,absolute_expires_at) "
                "SELECT id,security_epoch,'NORMAL',:session,:csrf,"
                "CURRENT_TIMESTAMP+INTERVAL '30 minutes',CURRENT_TIMESTAMP+INTERVAL '12 hours' "
                "FROM iam.principals WHERE id=:principal"
            ),
            {
                "principal": principal,
                "session": session_digest,
                "csrf": hashlib.sha256(session_digest).digest(),
            },
        )
        system = connection.scalar(
            text(
                "INSERT INTO source.source_systems(code,display_name,source_kind) "
                "VALUES(:code,'Greenbone OpenVAS','FILE') RETURNING id"
            ),
            {"code": f"OV{suffix.upper()}"},
        )
        contract = connection.scalar(
            text(
                "INSERT INTO source.source_contracts("
                "source_system_id,contract_code,contract_version,format_kind,"
                "normalized_schema_version,parser_key,parser_version,descriptor_hash,status) "
                "VALUES(:system,'OPENVAS_CSV',1,'CSV',1,'openvas-csv','1.0.0',"
                ":descriptor,'ACTIVE') "
                "RETURNING id"
            ),
            {"system": system, "descriptor": descriptor},
        )
        namespace = f"openvas-{suffix}"
        instance = connection.scalar(
            text(
                "INSERT INTO source.source_instances(tenant_id,source_system_id,source_contract_id,"
                "namespace,display_name,created_by_principal_id) "
                "VALUES(:tenant,:system,:contract,:namespace,'OpenVAS test',:principal) "
                "RETURNING id"
            ),
            {
                "tenant": tenant,
                "system": system,
                "contract": contract,
                "namespace": namespace,
                "principal": principal,
            },
        )
        connection.execute(
            text(
                "INSERT INTO source.source_contract_universal_bindings(source_contract_id,"
                "binding_version,manifest_key,manifest_version,source_contract_family,"
                "source_contract_version,source_contract_descriptor_sha256,"
                "binding_descriptor_sha256,status,created_by_revision) "
                "VALUES(:contract,1,'OPENVAS_CSV_V1',1,'OPENVAS_CSV_V1',1,:descriptor,"
                ":binding,'ENABLED','TEST_ONLY')"
            ),
            {
                "contract": contract,
                "descriptor": descriptor,
                "binding": hashlib.sha256(b"OPENVAS_TEST_BINDING_V1").digest(),
            },
        )
    return OpenvasCase(tenant, principal, membership, session_digest, instance, namespace)


def _row(**changes: str) -> dict[str, str]:
    values = dict.fromkeys(OPENVAS_CSV_V1.header, "")
    values.update(
        {
            "IP": "192.0.2.20",
            "Hostname": "host.example.invalid",
            "Port": "0",
            "Port Protocol": "tcp",
            "Severity": "8.0",
            "NVT Name": "Synthetic OpenVAS definition",
            "Summary": "Synthetic summary",
            "Specific Result": "Synthetic evidence",
            "NVT OID": "1.3.6.1.4.1.25623.1.0.1001",
            "CVEs": "CVE-2026-1001,CVE-2026-1002",
            "Timestamp": "2026-09-01T10:11:12",
            "Result ID": "00000000-0000-4000-8000-000000000101",
        }
    )
    values.update(changes)
    return values


def _artifact_rows(rows: list[dict[str, str]]) -> bytes:
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(OPENVAS_CSV_V1.header)
    for values in rows:
        writer.writerow([values[column] for column in OPENVAS_CSV_V1.header])
    return output.getvalue().encode()


def _artifact(**changes: str) -> bytes:
    return _artifact_rows([_row(**changes)])


def _reversed_csv_rows(content: bytes) -> bytes:
    records = list(csv.reader(io.StringIO(content.decode("utf-8-sig"), newline="")))
    assert len(records) > 1
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(records[0])
    writer.writerows(reversed(records[1:]))
    return output.getvalue().encode()


def _canonical_rows(content: bytes, case: OpenvasCase):
    dispatch = run_csv_dry_run(
        content,
        source_context=CsvSourceContext(case.source_instance_id, case.namespace),
    )
    assert dispatch.canonical_records is not None
    return dispatch.canonical_records


def _replay_4c_signature(
    baseline_content: bytes, candidate_content: bytes, case: OpenvasCase
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    decisions = compare_csv_replay(
        _canonical_rows(baseline_content, case),
        _canonical_rows(candidate_content, case),
    )
    return tuple(
        (decision.state.value, tuple(issue.code.value for issue in decision.issues))
        for decision in decisions
    )


def _persist(
    engine: Engine,
    case: OpenvasCase,
    content: bytes,
    reference: str,
    *,
    baseline: UUID | None = None,
    failure_hook=None,
):
    with Session(engine) as session, session.begin():
        set_tenant_context(session.connection(), case.tenant_id)
        return persist_openvas_csv(
            session,
            artifact_bytes=content,
            auth=AuthenticatedOpenvasContext(case.access, case.session_digest),
            source_instance_id=case.source_instance_id,
            source_namespace=case.namespace,
            custody=OpenvasCustodyMetadata("synthetic.csv", "DISPOSABLE", reference),
            baseline_batch_id=baseline,
            failure_hook=failure_hook,
        )


def _publish_4e(
    engine: Engine,
    case: OpenvasCase,
    content: bytes,
    *,
    baseline: UUID | None = None,
    failure_hook=None,
):
    with Session(engine, expire_on_commit=False) as session, session.begin():
        set_tenant_context(session.connection(), case.tenant_id)
        persisted = persist_openvas_csv(
            session,
            artifact_bytes=content,
            auth=AuthenticatedOpenvasContext(case.access, case.session_digest),
            source_instance_id=case.source_instance_id,
            source_namespace=case.namespace,
            custody=OpenvasCustodyMetadata(
                "synthetic.csv", "DISPOSABLE", f"openvas-4e-{uuid4().hex}"
            ),
            baseline_batch_id=baseline,
        )
        result = publish_openvas_snapshot(
            session,
            artifact_bytes=content,
            auth=AuthenticatedOpenvasContext(case.access, case.session_digest),
            persisted=persisted,
            failure_hook=failure_hook,
        )
        return persisted, result


def test_4e_publication_replay_and_reordering(
    database_engines: tuple[Engine, Engine], openvas_case: OpenvasCase
) -> None:
    app, _migrator = database_engines
    first = _row()
    second = _row(
        **{
            "NVT OID": "1.3.6.1.4.1.25623.1.0.1002",
            "NVT Name": "Synthetic informational definition",
            "CVEs": "",
            "Port": "",
            "Port Protocol": "",
            "Result ID": "00000000-0000-4000-8000-000000000102",
        }
    )
    artifact = _artifact_rows([first, second])
    _first_persisted, first_result = _publish_4e(app, openvas_case, artifact)
    assert first_result.publication.actionable_count == 1
    assert first_result.publication.informational_count == 1
    assert first_result.publication.assets_created == 1
    assert first_result.publication.definitions_created == 2
    assert first_result.publication.findings_created == 2
    assert first_result.publication.observations_created == 2
    assert {row.replay_state for row in first_result.rows} == {"NEW"}
    with Session(app) as session, session.begin():
        set_tenant_context(session.connection(), openvas_case.tenant_id)
        domain_before = (
            session.scalar(
                sa.select(sa.func.count())
                .select_from(Finding)
                .where(Finding.tenant_id == openvas_case.tenant_id)
            ),
            session.scalar(
                sa.select(sa.func.count())
                .select_from(Observation)
                .where(Observation.tenant_id == openvas_case.tenant_id)
            ),
        )
    _replayed, second_result = _publish_4e(app, openvas_case, artifact)
    assert second_result.publication.duplicate_count == 2
    assert second_result.publication.assets_created == 0
    assert second_result.publication.findings_created == 0
    assert second_result.publication.observations_created == 0
    assert {row.replay_state for row in second_result.rows} == {"DUPLICATE"}
    _reordered, reordered_result = _publish_4e(app, openvas_case, _artifact_rows([second, first]))
    assert reordered_result.publication.duplicate_count == 2
    assert {row.observation_id for row in first_result.rows} == {
        row.observation_id for row in reordered_result.rows
    }
    with Session(app) as session, session.begin():
        set_tenant_context(session.connection(), openvas_case.tenant_id)
        domain_after = (
            session.scalar(
                sa.select(sa.func.count())
                .select_from(Finding)
                .where(Finding.tenant_id == openvas_case.tenant_id)
            ),
            session.scalar(
                sa.select(sa.func.count())
                .select_from(Observation)
                .where(Observation.tenant_id == openvas_case.tenant_id)
            ),
        )
    assert domain_after == domain_before
    actionable = next(row for row in first_result.rows if row.classification == "ACTIONABLE")
    with Session(app) as session, session.begin():
        set_tenant_context(session.connection(), openvas_case.tenant_id)
        assert (
            session.scalar(
                sa.text(
                    "SELECT count(*) FROM finding.finding_references "
                    "WHERE tenant_id=:tenant AND finding_id=:finding AND identifier_type='CVE'"
                ),
                {"tenant": openvas_case.tenant_id, "finding": actionable.finding_id},
            )
            == 2
        )
        assert (
            session.scalar(
                sa.text(
                    "SELECT count(*) FROM ingestion.openvas_observation_lineage "
                    "WHERE tenant_id=:tenant AND observation_id=:observation"
                ),
                {"tenant": openvas_case.tenant_id, "observation": actionable.observation_id},
            )
            == 3
        )


def test_4e_evidence_variant_and_transaction_rollback(
    database_engines: tuple[Engine, Engine], openvas_case: OpenvasCase
) -> None:
    app, _migrator = database_engines
    baseline = _artifact(**{"Result ID": "00000000-0000-4000-8000-000000000201"})
    first, result = _publish_4e(app, openvas_case, baseline)
    variant = _artifact(
        **{
            "Result ID": "00000000-0000-4000-8000-000000000201",
            "Specific Result": "Different synthetic evidence for the same occurrence",
        }
    )
    _second, replay = _publish_4e(app, openvas_case, variant)
    assert replay.publication.observations_created == 0
    assert replay.publication.observations_reused == 1
    assert replay.publication.duplicate_count == 0
    assert replay.rows[0].replay_state == "EVIDENCE_VARIANT"
    assert replay.rows[0].observation_id == result.rows[0].observation_id
    with Session(app) as session, session.begin():
        set_tenant_context(session.connection(), openvas_case.tenant_id)
        before = tuple(
            session.scalar(sa.text(f"SELECT count(*) FROM {table}"))
            for table in (
                "asset.assets",
                "finding.findings",
                "detection.observations",
                "ingestion.openvas_observation_lineage",
                "ingestion.openvas_publications",
            )
        )
    rollback_artifact = _artifact(
        **{"IP": "198.51.100.48", "Result ID": "00000000-0000-4000-8000-000000000202"}
    )
    with pytest.raises(RuntimeError, match="synthetic rollback"):
        _publish_4e(
            app,
            openvas_case,
            rollback_artifact,
            failure_hook=lambda stage: (_ for _ in ()).throw(RuntimeError("synthetic rollback")),
        )
    with Session(app) as session, session.begin():
        set_tenant_context(session.connection(), openvas_case.tenant_id)
        after = tuple(
            session.scalar(sa.text(f"SELECT count(*) FROM {table}"))
            for table in (
                "asset.assets",
                "finding.findings",
                "detection.observations",
                "ingestion.openvas_observation_lineage",
                "ingestion.openvas_publications",
            )
        )
    assert after == before
    assert first.snapshot_id != replay.publication.snapshot_id


def test_4e_rejects_wrong_snapshot_and_preserves_empty_exposure(
    database_engines: tuple[Engine, Engine], openvas_case: OpenvasCase
) -> None:
    app, _migrator = database_engines
    content = _artifact(
        **{
            "Port": "",
            "Port Protocol": "",
            "CVEs": "",
            "Result ID": "00000000-0000-4000-8000-000000000301",
        }
    )
    persisted, result = _publish_4e(app, openvas_case, content)
    assert result.publication.informational_count == 1
    with Session(app) as session, session.begin():
        set_tenant_context(session.connection(), openvas_case.tenant_id)
        observation = session.scalar(
            sa.select(Observation).where(
                Observation.tenant_id == openvas_case.tenant_id,
                Observation.id == result.rows[0].observation_id,
            )
        )
        assert observation is not None
        assert observation.service_port is None
        assert observation.service_protocol is None
        assert observation.observed_at is None
        assert observation.normalized_finding_type == "INFORMATIONAL"
        with pytest.raises(OpenvasPublicationError, match="not finalized"):
            publish_openvas_snapshot(
                session,
                artifact_bytes=content,
                auth=AuthenticatedOpenvasContext(openvas_case.access, openvas_case.session_digest),
                persisted=replace(persisted, snapshot_id=uuid4()),
            )


def test_4e_same_snapshot_concurrent_publication_is_single_writer(
    database_engines: tuple[Engine, Engine], openvas_case: OpenvasCase
) -> None:
    app, _migrator = database_engines
    content = _artifact(
        **{"IP": "198.51.100.61", "Result ID": "00000000-0000-4000-8000-000000000401"}
    )
    persisted = _persist(app, openvas_case, content, f"concurrent-{uuid4().hex}")

    def publish_once() -> tuple[bool, int, int]:
        with Session(app, expire_on_commit=False) as session, session.begin():
            set_tenant_context(session.connection(), openvas_case.tenant_id)
            result = publish_openvas_snapshot(
                session,
                artifact_bytes=content,
                auth=AuthenticatedOpenvasContext(openvas_case.access, openvas_case.session_digest),
                persisted=persisted,
            )
            return (
                result.same_snapshot_replay,
                result.publication.assets_created,
                result.publication.observations_created,
            )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: publish_once(), range(2)))
    assert sorted(results) == [(False, 1, 1), (True, 1, 1)]
    with Session(app) as session, session.begin():
        set_tenant_context(session.connection(), openvas_case.tenant_id)
        assert (
            session.scalar(
                sa.text(
                    "SELECT count(*) FROM ingestion.openvas_publications "
                    "WHERE snapshot_id=:snapshot"
                ),
                {"snapshot": persisted.snapshot_id},
            )
            == 1
        )


def test_4e_api_projection_exposes_lineage_without_private_evidence(
    database_engines: tuple[Engine, Engine], openvas_case: OpenvasCase
) -> None:
    app, _migrator = database_engines
    content = _artifact(
        **{
            "IP": "198.51.100.62",
            "Port": "",
            "Port Protocol": "",
            "Specific Result": "Synthetic credential: do-not-expose",
            "Result ID": "00000000-0000-4000-8000-000000000402",
        }
    )
    persisted, published = _publish_4e(app, openvas_case, content)
    with Session(app) as session, session.begin():
        set_tenant_context(session.connection(), openvas_case.tenant_id)
        summary = _openvas_result_response(session, openvas_case.access, persisted.batch_id)
        detail = openvas_published_observation(
            published.rows[0].observation_id, Response(), session, openvas_case.access
        )
        assert summary.snapshot_state == "FINALIZED"
        assert summary.rows[0].observation_id == published.rows[0].observation_id
        assert detail.lineages[0].port_state == "EMPTY"
        assert detail.lineages[0].protocol_state == "EMPTY"
        assert detail.lineages[0].timestamp["local_datetime"] == "2026-09-01T10:11:12"
        assert detail.lineages[0].timestamp["instant_utc"]["state"] == "ABSENT"
        assert "do-not-expose" not in summary.model_dump_json()


def test_4e_mixed_classification_is_monotonic_in_either_row_order(
    database_engines: tuple[Engine, Engine], openvas_case: OpenvasCase
) -> None:
    app, _migrator = database_engines
    for suffix, reverse in (("63", False), ("64", True)):
        no_cve = _row(
            **{
                "IP": f"198.51.100.{suffix}",
                "CVEs": "",
                "Result ID": f"00000000-0000-4000-8000-0000000005{suffix}",
            }
        )
        with_cve = _row(
            **{
                "IP": f"198.51.100.{suffix}",
                "CVEs": "CVE-2026-1001,CVE-2026-1002",
                "Result ID": f"00000000-0000-4000-8000-0000000006{suffix}",
            }
        )
        rows = [with_cve, no_cve] if reverse else [no_cve, with_cve]
        _persisted, published = _publish_4e(app, openvas_case, _artifact_rows(rows))
        assert published.publication.findings_created == 1
        assert published.publication.findings_reused == 1
        assert published.publication.observations_created == 2
        assert {row.classification for row in published.rows} == {"INFORMATIONAL", "ACTIONABLE"}
        assert {row.finding_type for row in published.rows} == {"ACTIONABLE"}
        assert len({row.finding_id for row in published.rows}) == 1
        with Session(app) as session, session.begin():
            set_tenant_context(session.connection(), openvas_case.tenant_id)
            finding = session.scalar(
                sa.select(Finding).where(
                    Finding.tenant_id == openvas_case.tenant_id,
                    Finding.id == published.rows[0].finding_id,
                )
            )
            assert finding is not None and finding.finding_type == "ACTIONABLE"
            assert (
                session.scalar(
                    sa.text(
                        "SELECT count(*) FROM finding.finding_references "
                        "WHERE finding_id=:finding AND identifier_type='CVE'"
                    ),
                    {"finding": finding.id},
                )
                == 2
            )
            assert set(
                session.scalars(
                    sa.text(
                        "SELECT published_classification "
                        "FROM ingestion.openvas_observation_lineage "
                        "WHERE snapshot_id=:snapshot"
                    ),
                    {"snapshot": published.publication.snapshot_id},
                )
            ) == {"ACTIONABLE", "INFORMATIONAL"}


def test_4e_later_cve_promotes_once_and_replay_keeps_event_count(
    database_engines: tuple[Engine, Engine], openvas_case: OpenvasCase
) -> None:
    app, migrator = database_engines
    common = {"IP": "198.51.100.65", "NVT OID": "1.3.6.1.4.1.25623.1.0.1065"}
    initial = _artifact(
        **{**common, "CVEs": "", "Result ID": "00000000-0000-4000-8000-000000000701"}
    )
    promoted = _artifact(
        **{
            **common,
            "CVEs": "CVE-2026-1001",
            "Result ID": "00000000-0000-4000-8000-000000000702",
        }
    )
    _first, first_result = _publish_4e(app, openvas_case, initial)
    assert first_result.rows[0].finding_type == "INFORMATIONAL"
    _second, second_result = _publish_4e(app, openvas_case, promoted)
    assert second_result.rows[0].finding_id == first_result.rows[0].finding_id
    assert second_result.rows[0].finding_type == "ACTIONABLE"
    with Session(app) as session, session.begin():
        set_tenant_context(session.connection(), openvas_case.tenant_id)
        event_count = session.scalar(
            sa.text(
                "SELECT count(*) FROM finding.finding_events "
                "WHERE finding_id=:finding AND changes ? 'finding_type'"
            ),
            {"finding": second_result.rows[0].finding_id},
        )
        assert event_count == 1
    _replay, replay_result = _publish_4e(app, openvas_case, promoted)
    assert replay_result.rows[0].replay_state == "DUPLICATE"
    with migrator.connect() as connection:
        with pytest.raises(DBAPIError):
            connection.execute(
                sa.text(
                    "UPDATE finding.findings SET finding_type='INFORMATIONAL' WHERE id=:finding"
                ),
                {"finding": second_result.rows[0].finding_id},
            )
        connection.rollback()
    with Session(app) as session, session.begin():
        set_tenant_context(session.connection(), openvas_case.tenant_id)
        assert (
            session.scalar(
                sa.text(
                    "SELECT count(*) FROM finding.finding_events "
                    "WHERE finding_id=:finding AND changes ? 'finding_type'"
                ),
                {"finding": second_result.rows[0].finding_id},
            )
            == event_count
        )


def test_4e_new_tables_are_forced_rls_and_append_only(
    database_engines: tuple[Engine, Engine], openvas_case: OpenvasCase
) -> None:
    app, migrator = database_engines
    tables = (
        ("asset", "openvas_contextual_bindings"),
        ("knowledge", "openvas_definitions"),
        ("ingestion", "openvas_publications"),
        ("ingestion", "openvas_observation_lineage"),
    )
    with migrator.connect() as connection:
        for schema, table in tables:
            row = connection.execute(
                text(
                    "SELECT relrowsecurity,relforcerowsecurity FROM pg_class "
                    "WHERE oid=to_regclass(:relation)"
                ),
                {"relation": f"{schema}.{table}"},
            ).one()
            assert row == (True, True)
    with app.connect() as connection:
        for schema, table in tables:
            assert connection.scalar(text(f"SELECT count(*) FROM {schema}.{table}")) == 0
            assert (
                connection.scalar(
                    text("SELECT has_table_privilege(current_user,:relation,'UPDATE,DELETE')"),
                    {"relation": f"{schema}.{table}"},
                )
                is False
            )


def _replay_4d_signature(
    engine: Engine,
    case: OpenvasCase,
    baseline_content: bytes,
    candidate_content: bytes,
    label: str,
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    baseline = _persist(engine, case, baseline_content, f"replay-{label}-baseline-{uuid4().hex}")
    candidate = _persist(
        engine,
        case,
        candidate_content,
        f"replay-{label}-candidate-{uuid4().hex}",
        baseline=baseline.batch_id,
    )
    with Session(engine) as session, session.begin():
        set_tenant_context(session.connection(), case.tenant_id)
        rows = session.execute(
            text(
                "SELECT replay_state,replay_issue_codes FROM "
                "ingestion.compare_multiscanner_csv_replay_v1("
                ":tenant,:baseline,:candidate) ORDER BY record_sequence"
            ),
            {
                "tenant": case.tenant_id,
                "baseline": baseline.batch_id,
                "candidate": candidate.batch_id,
            },
        ).all()
    return tuple((row.replay_state, tuple(row.replay_issue_codes)) for row in rows)


def _ledger_counts(engine: Engine, case: OpenvasCase) -> tuple[int, ...]:
    with engine.connect() as connection, connection.begin():
        set_tenant_context(connection, case.tenant_id)
        return tuple(
            connection.execute(
                text("""
                    SELECT
                     (SELECT count(*) FROM ingestion.ingestion_artifacts),
                     (SELECT count(*) FROM ingestion.import_batches),
                     (SELECT count(*) FROM ingestion.staging_records),
                     (SELECT count(*) FROM ingestion.staging_canonical_observations),
                     (SELECT count(*) FROM ingestion.staging_issues),
                     (SELECT count(*) FROM ingestion.staging_classification_materializations),
                     (SELECT count(*) FROM ingestion.technical_snapshots_v2)
                """)
            ).one()
        )


def _domain_counts(engine: Engine) -> tuple[int, ...]:
    with engine.connect() as connection:
        return tuple(
            connection.execute(
                text("""
                    SELECT
                     (SELECT count(*) FROM asset.assets),
                     (SELECT count(*) FROM asset.asset_identifiers),
                     (SELECT count(*) FROM knowledge.vulnerabilities),
                     (SELECT count(*) FROM finding.findings),
                     (SELECT count(*) FROM detection.observations),
                     (SELECT count(*) FROM detection.observation_references)
                """)
            ).one()
        )


def test_synthetic_openvas_round_trip_and_replay(
    database_engines: tuple[Engine, Engine], openvas_case: OpenvasCase
) -> None:
    app, _migrator = database_engines
    content = _artifact()
    first = _persist(app, openvas_case, content, f"synthetic-{uuid4().hex}")
    second = _persist(
        app,
        openvas_case,
        content,
        f"synthetic-{uuid4().hex}",
        baseline=first.batch_id,
    )
    assert (
        first.logical_records,
        first.staging_records,
        first.canonical_records,
        first.processable_records,
        first.not_processable_records,
        first.classification_records,
        first.canonical_members,
    ) == (1, 1, 1, 1, 0, 1, 1)
    assert second.replay_counts == {"DUPLICATE": 1}


def test_synthetic_openvas_preserves_every_logical_row_and_presence_state(
    database_engines: tuple[Engine, Engine], openvas_case: OpenvasCase
) -> None:
    app, _migrator = database_engines
    valid = _row()
    content = _artifact_rows(
        [
            valid,
            valid,
            _row(
                Port="",
                **{
                    "Port Protocol": "",
                    "Result ID": "00000000-0000-4000-8000-000000000102",
                },
            ),
            _row(**{"Result ID": "not-a-uuid"}),
            _row(**{"NVT OID": ""}),
            _row(
                IP="",
                Hostname="",
                **{"Result ID": "00000000-0000-4000-8000-000000000103"},
            ),
        ]
    )
    summary = _persist(app, openvas_case, content, f"matrix-{uuid4().hex}")
    assert (
        summary.logical_records,
        summary.staging_records,
        summary.canonical_records,
        summary.processable_records,
        summary.not_processable_records,
        summary.classification_records,
        summary.canonical_members,
    ) == (6, 6, 6, 3, 3, 6, 6)
    with Session(app) as session, session.begin():
        set_tenant_context(session.connection(), openvas_case.tenant_id)
        projections = session.execute(
            text(
                "SELECT s.record_sequence,c.port_state,c.port_value,"
                "c.transport_protocol_state,c.transport_protocol_value "
                "FROM ingestion.staging_records s JOIN "
                "ingestion.staging_canonical_observations c "
                "ON (c.tenant_id,c.staging_record_id)=(s.tenant_id,s.id) "
                "WHERE s.batch_id=:batch ORDER BY s.record_sequence"
            ),
            {"batch": summary.batch_id},
        ).all()
    assert projections[0][1:] == ("PRESENT", 0, "PRESENT", "tcp")
    assert projections[2][1:] == ("EMPTY", None, "EMPTY", None)


def test_persistent_replay_matrix(
    database_engines: tuple[Engine, Engine], openvas_case: OpenvasCase
) -> None:
    app, _migrator = database_engines
    baseline = _persist(app, openvas_case, _artifact(), f"baseline-{uuid4().hex}")
    candidate = _artifact_rows(
        [
            _row(**{"Specific Result": "Evidence variant"}),
            _row(**{"Result ID": "00000000-0000-4000-8000-000000000111"}),
            _row(
                **{
                    "NVT OID": "1.3.6.1.4.1.25623.1.0.2002",
                    "Result ID": "00000000-0000-4000-8000-000000000112",
                }
            ),
            _row(**{"Result ID": "invalid"}),
        ]
    )
    compared = _persist(
        app,
        openvas_case,
        candidate,
        f"candidate-{uuid4().hex}",
        baseline=baseline.batch_id,
    )
    assert compared.replay_counts == {
        "EVIDENCE_VARIANT": 1,
        "NEW": 1,
        "NOT_PROCESSABLE": 1,
        "REOBSERVED": 1,
    }


def test_postgresql_replay_matches_4c_for_all_identity_cases(
    database_engines: tuple[Engine, Engine], openvas_case: OpenvasCase
) -> None:
    app, _migrator = database_engines
    r1 = _row()
    r2 = _row(
        **{
            "NVT OID": "1.3.6.1.4.1.25623.1.0.2002",
            "Result ID": "00000000-0000-4000-8000-000000000202",
        }
    )
    r3 = _row(
        **{
            "NVT OID": "1.3.6.1.4.1.25623.1.0.3003",
            "Result ID": "00000000-0000-4000-8000-000000000303",
        }
    )
    scenarios = (
        ("same-artifact-order", [r1, r2], [r1, r2]),
        ("reordered", [r1, r2], [r2, r1]),
        ("same-row-other-artifact", [r1, r2], [r1]),
        ("baseline-prefix", [r1], [r1, r2]),
        ("material-variant", [r1], [_row(Severity="9.0")]),
        ("evidence-variant", [r1], [_row(**{"Specific Result": "Other evidence"})]),
        (
            "evidence-and-material-variant",
            [r1],
            [_row(Severity="9.0", **{"Specific Result": "Other evidence"})],
        ),
        (
            "reobserved",
            [r1],
            [_row(**{"Result ID": "00000000-0000-4000-8000-000000000111"})],
        ),
        ("new-finding", [r1], [r3]),
        ("identical-physical-rows", [r1], [r1, r1]),
        ("sequence-locator-artifact-change", [r1], [r2, r1]),
    )
    observed: dict[str, tuple[tuple[str, tuple[str, ...]], ...]] = {}
    for label, baseline_rows, candidate_rows in scenarios:
        baseline_content = _artifact_rows(baseline_rows)
        candidate_content = _artifact_rows(candidate_rows)
        expected = _replay_4c_signature(baseline_content, candidate_content, openvas_case)
        actual = _replay_4d_signature(
            app,
            openvas_case,
            baseline_content,
            candidate_content,
            label,
        )
        assert actual == expected
        observed[label] = actual

    assert observed["reordered"] == (("DUPLICATE", ()), ("DUPLICATE", ()))
    assert observed["same-row-other-artifact"] == (("DUPLICATE", ()),)
    assert observed["material-variant"] == (("EVIDENCE_VARIANT", ("CANONICAL_VARIANT",)),)
    assert observed["evidence-variant"] == (("EVIDENCE_VARIANT", ("EVIDENCE_VARIANT",)),)
    assert observed["evidence-and-material-variant"] == (
        (
            "EVIDENCE_VARIANT",
            ("EVIDENCE_VARIANT", "CANONICAL_VARIANT"),
        ),
    )
    assert observed["reobserved"] == (("REOBSERVED", ()),)
    assert observed["new-finding"] == (("NEW", ()),)
    assert observed["identical-physical-rows"] == (
        ("DUPLICATE", ()),
        ("DUPLICATE", ()),
    )
    assert observed["sequence-locator-artifact-change"][1] == ("DUPLICATE", ())


@pytest.mark.parametrize(
    "failure_point",
    (
        "after_batch",
        "during_staging",
        "during_canonicalization",
        "during_issues",
        "before_seal",
        "during_finalization",
    ),
)
def test_openvas_batch_is_atomic_at_every_boundary(
    database_engines: tuple[Engine, Engine],
    openvas_case: OpenvasCase,
    failure_point: str,
) -> None:
    app, _migrator = database_engines
    before = _ledger_counts(app, openvas_case)

    def fail(selected: str) -> None:
        if selected == failure_point:
            raise RuntimeError(f"injected-{selected}")

    with pytest.raises(RuntimeError, match=f"injected-{failure_point}"):
        _persist(
            app,
            openvas_case,
            _artifact(),
            f"rollback-{failure_point}-{uuid4().hex}",
            failure_hook=fail,
        )
    assert _ledger_counts(app, openvas_case) == before


def test_multiscanner_rls_hides_rows_and_seal_rejects_late_issue(
    database_engines: tuple[Engine, Engine], openvas_case: OpenvasCase
) -> None:
    app, _migrator = database_engines
    summary = _persist(app, openvas_case, _artifact(), f"rls-{uuid4().hex}")
    with Session(app) as session, session.begin():
        foreign_tenant = uuid4()
        set_tenant_context(session.connection(), foreign_tenant)
        hidden_queries = (
            "SELECT count(*) FROM ingestion.import_batches WHERE id=:batch",
            "SELECT count(*) FROM ingestion.staging_records WHERE batch_id=:batch",
            "SELECT count(*) FROM ingestion.staging_canonical_observations WHERE batch_id=:batch",
            "SELECT count(*) FROM ingestion.staging_issues WHERE batch_id=:batch",
            "SELECT count(*) FROM ingestion.staging_classification_materializations "
            "WHERE batch_id=:batch",
            "SELECT count(*) FROM ingestion.technical_snapshots_v2 WHERE id=:snapshot",
            "SELECT count(*) FROM ingestion.technical_snapshot_v2_record_members "
            "WHERE snapshot_id=:snapshot",
            "SELECT count(*) FROM ingestion.technical_snapshot_v2_issue_members "
            "WHERE snapshot_id=:snapshot",
        )
        for query in hidden_queries:
            assert (
                session.scalar(
                    text(query),
                    {"batch": summary.batch_id, "snapshot": summary.snapshot_id},
                )
                == 0
            )
        assert (
            session.scalar(
                text(
                    "SELECT count(*) FROM ingestion.multiscanner_csv_source_timestamps "
                    "WHERE staging_record_id IN (SELECT staging_record_id FROM "
                    "ingestion.staging_canonical_observations WHERE batch_id=:batch)"
                ),
                {"batch": summary.batch_id},
            )
            == 0
        )
    foreign_access = TenantAccessContext(
        principal_id=openvas_case.principal_id,
        tenant_id=foreign_tenant,
        tenant_slug="foreign-test",
        tenant_display_name="Foreign test",
        membership_id=openvas_case.membership_id,
        authorization_version=1,
        capability_codes=frozenset(),
    )
    with (
        pytest.raises(OpenvasPersistenceError, match="source context unavailable"),
        Session(app) as session,
        session.begin(),
    ):
        set_tenant_context(session.connection(), foreign_tenant)
        persist_openvas_csv(
            session,
            artifact_bytes=_artifact(),
            auth=AuthenticatedOpenvasContext(foreign_access, openvas_case.session_digest),
            source_instance_id=openvas_case.source_instance_id,
            source_namespace=openvas_case.namespace,
            custody=OpenvasCustodyMetadata("synthetic.csv", "DISPOSABLE", f"foreign-{uuid4().hex}"),
        )
    with pytest.raises(DBAPIError), Session(app) as session, session.begin():
        set_tenant_context(session.connection(), openvas_case.tenant_id)
        staging = session.scalar(
            text(
                "SELECT id FROM ingestion.staging_records "
                "WHERE batch_id=:batch ORDER BY record_sequence LIMIT 1"
            ),
            {"batch": summary.batch_id},
        )
        session.execute(
            text(
                "INSERT INTO ingestion.staging_issues(tenant_id,batch_id,staging_record_id,"
                "phase,issue_code,severity,safe_message,disposition_effect) VALUES("
                ":tenant,:batch,:staging,'VALIDATE','CANONICAL_VARIANT','WARNING',"
                "'Synthetic late issue.','NONE')"
            ),
            {
                "tenant": openvas_case.tenant_id,
                "batch": summary.batch_id,
                "staging": staging,
            },
        )


def test_multiscanner_timestamp_acl_is_select_only_and_rls_enforced(
    database_engines: tuple[Engine, Engine], openvas_case: OpenvasCase
) -> None:
    app, migrator = database_engines
    summary = _persist(app, openvas_case, _artifact(), f"acl-{uuid4().hex}")
    with migrator.connect() as connection:
        privileges = connection.execute(
            text(
                "SELECT has_table_privilege('tivm_core_app',"
                "'ingestion.multiscanner_csv_source_timestamps','SELECT'),"
                "has_table_privilege('tivm_core_app',"
                "'ingestion.multiscanner_csv_source_timestamps','INSERT'),"
                "has_table_privilege('tivm_core_app',"
                "'ingestion.multiscanner_csv_source_timestamps','UPDATE'),"
                "has_table_privilege('tivm_core_app',"
                "'ingestion.multiscanner_csv_source_timestamps','DELETE'),"
                "EXISTS(SELECT 1 FROM pg_class c CROSS JOIN LATERAL "
                "aclexplode(COALESCE(c.relacl,acldefault('r',c.relowner))) a "
                "WHERE c.oid='ingestion.multiscanner_csv_source_timestamps'::regclass "
                "AND a.grantee=0),"
                "(SELECT NOT rolsuper AND NOT rolbypassrls FROM pg_roles "
                "WHERE rolname='tivm_core_app')"
            )
        ).one()
    assert privileges == (True, False, False, False, False, True)

    with app.begin() as connection:
        set_tenant_context(connection, openvas_case.tenant_id)
        staging = connection.scalar(
            text(
                "SELECT staging_record_id FROM ingestion.staging_canonical_observations "
                "WHERE batch_id=:batch LIMIT 1"
            ),
            {"batch": summary.batch_id},
        )
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM ingestion.multiscanner_csv_source_timestamps "
                    "WHERE staging_record_id=:staging"
                ),
                {"staging": staging},
            )
            > 0
        )
    with app.begin() as connection:
        set_tenant_context(connection, uuid4())
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM ingestion.multiscanner_csv_source_timestamps "
                    "WHERE staging_record_id=:staging"
                ),
                {"staging": staging},
            )
            == 0
        )

    statements = (
        (
            "INSERT INTO ingestion.multiscanner_csv_source_timestamps("
            "tenant_id,staging_record_id,timestamp_key,presence_state) "
            "VALUES(:tenant,:staging,'forbidden','ABSENT')",
            {"tenant": openvas_case.tenant_id, "staging": staging},
        ),
        (
            "UPDATE ingestion.multiscanner_csv_source_timestamps "
            "SET timestamp_key=timestamp_key WHERE staging_record_id=:staging",
            {"staging": staging},
        ),
        (
            "DELETE FROM ingestion.multiscanner_csv_source_timestamps "
            "WHERE staging_record_id=:staging",
            {"staging": staging},
        ),
    )
    for statement, parameters in statements:
        with pytest.raises(DBAPIError) as rejected, app.begin() as connection:
            set_tenant_context(connection, openvas_case.tenant_id)
            connection.execute(text(statement), parameters)
        assert rejected.value.orig.sqlstate == "42501"


def test_0033_helper_functions_have_no_public_execute(
    database_engines: tuple[Engine, Engine],
) -> None:
    _app, migrator = database_engines
    names = (
        "csv_strong_occurrence_identity_v1",
        "csv_source_finding_identity_v1",
        "openvas_exposure_identity_v1",
        "openvas_source_asset_identity_v1",
        "csv_evidence_fingerprint_v1",
        "multiscanner_material_projection_v1",
        "multiscanner_material_fingerprint_v1",
    )
    with migrator.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT p.proname,p.prosecdef,p.provolatile,p.proconfig,"
                "EXISTS(SELECT 1 FROM aclexplode(COALESCE(p.proacl,"
                "acldefault('f',p.proowner))) a WHERE a.grantee=0 "
                "AND a.privilege_type='EXECUTE') public_execute "
                "FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace "
                "WHERE n.nspname='ingestion' AND p.proname IN ("
                "'csv_strong_occurrence_identity_v1',"
                "'csv_source_finding_identity_v1',"
                "'openvas_exposure_identity_v1',"
                "'openvas_source_asset_identity_v1',"
                "'csv_evidence_fingerprint_v1',"
                "'multiscanner_material_projection_v1',"
                "'multiscanner_material_fingerprint_v1') ORDER BY p.proname"
            )
        ).all()
    assert tuple(row.proname for row in rows) == tuple(sorted(names))
    assert all(
        row.prosecdef is False
        and row.provolatile == "i"
        and row.proconfig == ["search_path=pg_catalog"]
        and row.public_execute is False
        for row in rows
    )


def test_0033_orm_checks_and_fk_match_physical_contract(
    database_engines: tuple[Engine, Engine],
) -> None:
    _app, migrator = database_engines
    probe_schema = f"orm_0033_{uuid4().hex}"

    def referred_schema(
        table: sa.Table,
        to_schema: str | None,
        _constraint: sa.ForeignKeyConstraint,
        source_schema: str | None,
    ) -> str | None:
        if table.name == "multiscanner_csv_source_timestamps":
            return to_schema
        return source_schema

    target_names = {
        "ck_multiscanner_csv_timestamp_key",
        "ck_stg_canon_occurrence_strategy",
        "ck_stg_canon_multiscanner_shape",
        "fk_multiscanner_csv_timestamp_row",
    }

    def normalized(definition: str) -> str:
        return "".join(definition.lower().replace(f"{probe_schema}.", "ingestion.").split())

    with migrator.connect() as connection:
        transaction = connection.begin()
        try:
            probe_metadata = sa.MetaData(
                naming_convention=StagingCanonicalObservation.metadata.naming_convention
            )
            referenced_tables = (
                ("ingestion", "staging_records"),
                ("source", "source_instances"),
                ("ingestion", "universal_source_manifests"),
                ("ingestion", "definition_authority_registry"),
            )
            for schema, table_name in referenced_tables:
                sa.Table(
                    table_name,
                    probe_metadata,
                    schema=schema,
                    autoload_with=connection,
                    resolve_fks=False,
                )
            canonical_probe = StagingCanonicalObservation.__table__.to_metadata(
                probe_metadata,
                schema=probe_schema,
                referred_schema_fn=referred_schema,
            )
            timestamp_probe = MultiscannerCsvSourceTimestamp.__table__.to_metadata(
                probe_metadata,
                schema=probe_schema,
                referred_schema_fn=referred_schema,
            )
            connection.execute(sa.schema.CreateSchema(probe_schema))
            probe_metadata.create_all(
                connection,
                tables=[canonical_probe, timestamp_probe],
                checkfirst=False,
            )
            rows = connection.execute(
                text(
                    "SELECT n.nspname schema_name,c.conname,"
                    "pg_get_constraintdef(c.oid,true) definition "
                    "FROM pg_constraint c "
                    "JOIN pg_class r ON r.oid=c.conrelid "
                    "JOIN pg_namespace n ON n.oid=r.relnamespace "
                    "WHERE n.nspname IN (:physical_schema,:probe_schema) "
                    "AND r.relname IN ('staging_canonical_observations',"
                    "'multiscanner_csv_source_timestamps')"
                ),
                {"physical_schema": "ingestion", "probe_schema": probe_schema},
            ).all()
            definitions = {
                schema: {
                    row.conname: normalized(row.definition)
                    for row in rows
                    if row.schema_name == schema and row.conname in target_names
                }
                for schema in ("ingestion", probe_schema)
            }
            assert definitions["ingestion"].keys() == target_names
            assert definitions[probe_schema].keys() == target_names
            assert definitions[probe_schema] == definitions["ingestion"]
        finally:
            transaction.rollback()


def test_same_result_id_is_scoped_by_source_instance_and_namespace(
    database_engines: tuple[Engine, Engine], openvas_case: OpenvasCase
) -> None:
    app, migrator = database_engines
    namespace = f"other-{uuid4().hex}"
    with migrator.begin() as connection:
        source_instance_id = connection.scalar(
            text(
                "INSERT INTO source.source_instances(tenant_id,source_system_id,"
                "source_contract_id,namespace,display_name,created_by_principal_id) "
                "SELECT tenant_id,source_system_id,source_contract_id,:namespace,"
                "'OpenVAS second instance',:principal FROM source.source_instances "
                "WHERE tenant_id=:tenant AND id=:instance RETURNING id"
            ),
            {
                "tenant": openvas_case.tenant_id,
                "instance": openvas_case.source_instance_id,
                "namespace": namespace,
                "principal": openvas_case.principal_id,
            },
        )
    other = replace(
        openvas_case,
        source_instance_id=source_instance_id,
        namespace=namespace,
    )
    first = _persist(app, openvas_case, _artifact(), f"scope-a-{uuid4().hex}")
    second = _persist(app, other, _artifact(), f"scope-b-{uuid4().hex}")
    with Session(app) as session, session.begin():
        set_tenant_context(session.connection(), openvas_case.tenant_id)
        identities = session.execute(
            text(
                "SELECT batch_id,source_occurrence_identity_sha256 "
                "FROM ingestion.staging_canonical_observations "
                "WHERE batch_id IN (:first,:second) ORDER BY batch_id"
            ),
            {"first": first.batch_id, "second": second.batch_id},
        ).all()
    assert len(identities) == 2
    assert (
        identities[0].source_occurrence_identity_sha256
        != identities[1].source_occurrence_identity_sha256
    )


def test_private_openvas_216_rows(
    database_engines: tuple[Engine, Engine], openvas_case: OpenvasCase
) -> None:
    configured_path = os.environ.get("TIVM_TEST_OPENVAS_CSV_PATH")
    if configured_path is None:
        pytest.skip("TIVM_TEST_OPENVAS_CSV_PATH is not configured")
    private_artifact = Path(configured_path)
    assert private_artifact.is_file()
    before = private_artifact.stat()
    content = private_artifact.read_bytes()
    initial_sha256 = hashlib.sha256(content).digest()
    app, _migrator = database_engines
    domain_before = _domain_counts(_migrator)
    first = _persist(app, openvas_case, content, f"custody-{uuid4().hex}")
    second = _persist(
        app,
        openvas_case,
        content,
        f"custody-{uuid4().hex}",
        baseline=first.batch_id,
    )
    reordered = _persist(
        app,
        openvas_case,
        _reversed_csv_rows(content),
        f"custody-reordered-{uuid4().hex}",
        baseline=first.batch_id,
    )
    assert (
        first.logical_records,
        first.staging_records,
        first.canonical_records,
        first.processable_records,
        first.not_processable_records,
        first.issue_records,
        first.classification_records,
        first.canonical_members,
        first.issue_members,
    ) == (216, 216, 216, 216, 0, 55, 216, 216, 55)
    dispatch = run_csv_dry_run(
        content,
        source_context=CsvSourceContext(openvas_case.source_instance_id, openvas_case.namespace),
    )
    assert dispatch.canonical_records is not None
    with _migrator.connect() as connection:
        persisted_bytes = tuple(
            connection.scalars(
                text(
                    "SELECT c.canonical_envelope_bytes FROM "
                    "ingestion.staging_canonical_observations c JOIN "
                    "ingestion.staging_records s ON "
                    "(s.tenant_id,s.id)=(c.tenant_id,c.staging_record_id) "
                    "WHERE c.tenant_id=:tenant AND c.batch_id=:batch "
                    "ORDER BY s.record_sequence"
                ),
                {"tenant": openvas_case.tenant_id, "batch": first.batch_id},
            )
        )
        snapshot = connection.execute(
            text(
                "SELECT state,octet_length(snapshot_sha256),"
                "octet_length(canonical_membership_root_sha256),"
                "octet_length(classification_membership_root_sha256),"
                "octet_length(issue_membership_root_sha256) "
                "FROM ingestion.technical_snapshots_v2 WHERE tenant_id=:tenant AND id=:snapshot"
            ),
            {"tenant": openvas_case.tenant_id, "snapshot": first.snapshot_id},
        ).one()
        issue_counts = connection.execute(
            text(
                "SELECT issue_code,count(*) FROM ingestion.staging_issues "
                "WHERE tenant_id=:tenant AND batch_id=:batch "
                "GROUP BY issue_code ORDER BY issue_code"
            ),
            {"tenant": openvas_case.tenant_id, "batch": first.batch_id},
        ).all()
        port_counts = connection.execute(
            text(
                "SELECT port_state,transport_protocol_state,count(*) "
                "FROM ingestion.staging_canonical_observations "
                "WHERE tenant_id=:tenant AND batch_id=:batch "
                "GROUP BY port_state,transport_protocol_state "
                "ORDER BY port_state,transport_protocol_state"
            ),
            {"tenant": openvas_case.tenant_id, "batch": first.batch_id},
        ).all()
        lineage = connection.scalar(
            text(
                "SELECT count(*) FROM ingestion.technical_snapshot_v2_record_members m "
                "JOIN ingestion.staging_canonical_observations c "
                "ON (c.tenant_id,c.staging_record_id)=(m.tenant_id,m.staging_record_id) "
                "JOIN ingestion.staging_records s "
                "ON (s.tenant_id,s.id)=(c.tenant_id,c.staging_record_id) "
                "JOIN ingestion.import_batches b "
                "ON (b.tenant_id,b.id)=(s.tenant_id,s.batch_id) "
                "JOIN ingestion.ingestion_artifacts a "
                "ON (a.tenant_id,a.id)=(b.tenant_id,b.artifact_id) "
                "JOIN source.source_instances si "
                "ON (si.tenant_id,si.id)=(b.tenant_id,b.source_instance_id) "
                "WHERE m.tenant_id=:tenant AND m.snapshot_id=:snapshot"
            ),
            {"tenant": openvas_case.tenant_id, "snapshot": first.snapshot_id},
        )
    assert persisted_bytes == tuple(row.canonical_bytes() for row in dispatch.canonical_records)
    assert snapshot == ("FINALIZED", 32, 32, 32, 32)
    assert second.replay_counts == {"DUPLICATE": 216}
    assert reordered.replay_counts == {"DUPLICATE": 216}
    assert issue_counts == [("MULTIPLE_CVE_ASSOCIATIONS", 55)]
    assert port_counts == [("EMPTY", "EMPTY", 12), ("PRESENT", "PRESENT", 204)]
    assert lineage == 216
    assert _domain_counts(_migrator) == domain_before
    after = private_artifact.stat()
    assert (before.st_mode, before.st_size, before.st_mtime_ns) == (
        after.st_mode,
        after.st_size,
        after.st_mtime_ns,
    )
    assert hashlib.sha256(private_artifact.read_bytes()).digest() == initial_sha256


def test_private_openvas_4e_publication_and_replay(
    database_engines: tuple[Engine, Engine], openvas_case: OpenvasCase
) -> None:
    configured_path = os.environ.get("TIVM_TEST_OPENVAS_CSV_PATH")
    if configured_path is None:
        pytest.skip("TIVM_TEST_OPENVAS_CSV_PATH is not configured")
    private_artifact = Path(configured_path)
    assert private_artifact.is_file()
    before = private_artifact.stat()
    content = private_artifact.read_bytes()
    initial_sha256 = hashlib.sha256(content).digest()
    app, _migrator = database_engines

    def counts() -> tuple[int, ...]:
        with Session(app) as session, session.begin():
            set_tenant_context(session.connection(), openvas_case.tenant_id)
            return tuple(
                session.scalar(sa.text(f"SELECT count(*) FROM {table}")) or 0
                for table in (
                    "asset.assets",
                    "knowledge.openvas_definitions",
                    "finding.findings",
                    "detection.observations",
                    "finding.finding_references",
                    "detection.observation_references",
                    "ingestion.import_batches",
                    "ingestion.staging_canonical_observations",
                    "ingestion.openvas_observation_lineage",
                    "ingestion.openvas_publications",
                )
            )

    baseline = counts()
    first, first_result = _publish_4e(app, openvas_case, content)
    first_counts = counts()
    second, second_result = _publish_4e(app, openvas_case, content, baseline=first.batch_id)
    second_counts = counts()
    reordered, reordered_result = _publish_4e(
        app, openvas_case, _reversed_csv_rows(content), baseline=first.batch_id
    )
    final_counts = counts()
    for persisted, result in (
        (first, first_result),
        (second, second_result),
        (reordered, reordered_result),
    ):
        assert (persisted.staging_records, persisted.canonical_records) == (216, 216)
        assert (persisted.processable_records, persisted.not_processable_records) == (216, 0)
        assert persisted.issue_records == 55
        assert result.publication.state == "PUBLISHED"
        assert len(result.rows) == 216
    assert second.replay_counts == {"DUPLICATE": 216}
    assert reordered.replay_counts == {"DUPLICATE": 216}
    assert second_result.publication.duplicate_count == 216
    assert reordered_result.publication.duplicate_count == 216
    assert {row.replay_state for row in second_result.rows} == {"DUPLICATE"}
    assert {row.replay_state for row in reordered_result.rows} == {"DUPLICATE"}
    assert (
        {row.observation_id for row in first_result.rows}
        == {row.observation_id for row in second_result.rows}
        == {row.observation_id for row in reordered_result.rows}
    )
    assert second_counts[:6] == first_counts[:6]
    assert final_counts[:6] == first_counts[:6]
    assert tuple(first_counts[index] - baseline[index] for index in (6, 7, 8, 9)) == (
        1,
        216,
        216,
        1,
    )
    assert tuple(second_counts[index] - first_counts[index] for index in (6, 7, 8, 9)) == (
        1,
        216,
        216,
        1,
    )
    assert tuple(final_counts[index] - second_counts[index] for index in (6, 7, 8, 9)) == (
        1,
        216,
        216,
        1,
    )
    with Session(app) as session, session.begin():
        set_tenant_context(session.connection(), openvas_case.tenant_id)
        exposure = session.execute(
            sa.text(
                "SELECT port_state,transport_protocol_state,count(*) "
                "FROM ingestion.staging_canonical_observations "
                "WHERE batch_id=:batch GROUP BY port_state,transport_protocol_state"
            ),
            {"batch": first.batch_id},
        ).all()
        assert sorted(exposure) == [("EMPTY", "EMPTY", 12), ("PRESENT", "PRESENT", 204)]
        assert (
            session.scalar(
                sa.text(
                    "SELECT count(*) FROM ingestion.openvas_observation_lineage "
                    "WHERE snapshot_id=:snapshot"
                ),
                {"snapshot": first.snapshot_id},
            )
            == 216
        )
        assert (
            session.scalar(
                sa.text(
                    "SELECT count(*) FROM ingestion.staging_classification_materializations "
                    "WHERE batch_id=:batch AND evaluation_result='NOT_EVALUATED'"
                ),
                {"batch": first.batch_id},
            )
            == 216
        )
    after = private_artifact.stat()
    assert (before.st_mode, before.st_size, before.st_mtime_ns) == (
        after.st_mode,
        after.st_size,
        after.st_mtime_ns,
    )
    assert hashlib.sha256(private_artifact.read_bytes()).digest() == initial_sha256
    classification = (
        first_result.publication.actionable_count,
        first_result.publication.informational_count,
    )
    print(
        "OPENVAS_4E_COUNTS "
        f"first_domain_delta={tuple(first_counts[i] - baseline[i] for i in range(6))} "
        f"replay_domain_delta={tuple(second_counts[i] - first_counts[i] for i in range(6))} "
        f"reordered_domain_delta={tuple(final_counts[i] - second_counts[i] for i in range(6))} "
        f"classification={classification}"
    )
