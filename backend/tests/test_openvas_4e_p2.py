"""4E-P2: correcciones cerradas de la vertical OpenVAS CSV (4EA-001 a 4EA-004)."""

import csv
import importlib.util
import io
import json
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_vulnerabilities_integration import Owner, _client, _input, _owner, _publish

from tivm_core.core.config import get_settings
from tivm_core.main import app
from tivm_core.modules.iam.http_auth import CSRF_COOKIE_NAME, SESSION_COOKIE_NAME
from tivm_core.modules.iam.session_tokens import digest_token
from tivm_core.modules.iam.tenant_access import begin_tenant_access
from tivm_core.modules.ingestion import openvas_publication
from tivm_core.modules.ingestion import service as ingestion_service
from tivm_core.modules.ingestion.csv_dispatch import CsvSourceContext, run_csv_dry_run
from tivm_core.modules.ingestion.multiscanner_csv import OPENVAS_CSV_V1
from tivm_core.modules.ingestion.openvas_persistence import (
    AuthenticatedOpenvasContext,
    OpenvasCustodyMetadata,
    persist_openvas_csv,
)
from tivm_core.modules.ingestion.openvas_publication import publish_openvas_snapshot
from tivm_core.modules.ingestion.states import BatchState
from tivm_core.modules.vulnerability_management.models import Finding, FindingType

pytestmark = pytest.mark.integration


@dataclass(frozen=True)
class Tenant:
    owner: Owner
    client: TestClient
    source_id: str
    namespace: str

    @property
    def prefix(self) -> str:
        return f"/api/v1/tenants/{self.owner.tenant_id}"

    def headers(self) -> dict[str, str]:
        return {
            "X-CSRF-Token": self.client.cookies[CSRF_COOKIE_NAME],
            "X-Correlation-ID": str(uuid4()),
        }


@pytest.fixture(autouse=True)
def _artifact_storage(tmp_path) -> Iterator[None]:
    settings = get_settings().model_copy(update={"artifact_storage_dir": tmp_path / "artifacts"})
    app.dependency_overrides[get_settings] = lambda: settings
    yield
    app.dependency_overrides.pop(get_settings, None)


@pytest.fixture
def tenant_factory(database_engines: tuple[Engine, Engine]) -> Iterator[Any]:
    opened: list[TestClient] = []

    def create(label: str) -> Tenant:
        owner = _owner(database_engines[1], f"p2-{label}")
        client = _client(owner)
        opened.append(client)
        prefix = f"/api/v1/tenants/{owner.tenant_id}"
        catalog = client.get(f"{prefix}/sources/catalog")
        assert catalog.status_code == 200, catalog.text
        contract = next(
            item for item in catalog.json()["items"] if item["contract_code"] == "OPENVAS_CSV"
        )
        namespace = f"openvas-p2-{label}-{uuid4().hex[:8]}"
        source = client.post(
            f"{prefix}/source-instances",
            json={
                "source_system_id": contract["source_system_id"],
                "source_contract_id": contract["source_contract_id"],
                "namespace": namespace,
                "display_name": "Synthetic OpenVAS P2 source",
            },
            headers={
                "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME],
                "X-Correlation-ID": str(uuid4()),
            },
        )
        assert source.status_code == 201, source.text
        return Tenant(owner, client, source.json()["id"], namespace)

    yield create
    for client in opened:
        client.close()


def _row(**changes: str) -> dict[str, str]:
    values = dict.fromkeys(OPENVAS_CSV_V1.header, "")
    values.update(
        {
            "IP": "192.0.2.201",
            "Hostname": "p2.example.invalid",
            "Port": "443",
            "Port Protocol": "tcp",
            "Severity": "5.0",
            "NVT Name": "Synthetic P2 NVT",
            "Summary": "Synthetic summary",
            "Specific Result": "Synthetic evidence",
            "NVT OID": "1.3.6.1.4.1.25623.1.0.2201",
            "CVEs": "",
            "Timestamp": "2026-09-01T10:11:12Z",
            "Result ID": "00000000-0000-4000-8000-000000002201",
        }
    )
    values.update(changes)
    return values


def _csv(rows: list[dict[str, str]]) -> bytes:
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(OPENVAS_CSV_V1.header)
    for values in rows:
        writer.writerow([values[column] for column in OPENVAS_CSV_V1.header])
    return output.getvalue().encode()


def _post_csv(tenant: Tenant, action: str, content: bytes, name: str = "p2.csv") -> Any:
    data = {"source_instance_id": tenant.source_id}
    if action == "publish":
        data["confirmed"] = "true"
    return tenant.client.post(
        f"{tenant.prefix}/imports/openvas/{action}",
        data=data,
        files={"artifact": (name, content, "text/csv")},
        headers={"X-CSRF-Token": tenant.client.cookies[CSRF_COOKIE_NAME]},
    )


def _publish_csv(tenant: Tenant, content: bytes, name: str = "p2.csv") -> dict[str, Any]:
    response = _post_csv(tenant, "publish", content, name)
    assert response.status_code == 201, response.text
    return response.json()


def _report(tenant: Tenant, batch_id: str) -> dict[str, Any]:
    response = tenant.client.get(f"{tenant.prefix}/scanner-reports/{batch_id}")
    assert response.status_code == 200, response.text
    return response.json()["summary"]


def _listed(tenant: Tenant, status_group: str = "ALL") -> dict[str, dict[str, Any]]:
    response = tenant.client.get(f"{tenant.prefix}/scanner-reports?status_group={status_group}")
    assert response.status_code == 200, response.text
    return {item["import_id"]: item for item in response.json()["items"]}


def _observation(tenant: Tenant, observation_id: str, lineage: str | None = None) -> Any:
    suffix = f"?lineage={lineage}" if lineage else ""
    return tenant.client.get(f"{tenant.prefix}/observations/published/{observation_id}{suffix}")


def _tenant_scalar(engine: Engine, tenant: Tenant, sql: str, **params: object) -> Any:
    with Session(engine) as session, session.begin():
        begin_tenant_access(
            session.connection(),
            tenant.client.cookies[SESSION_COOKIE_NAME],
            tenant.owner.tenant_id,
        )
        return session.scalar(text(sql), params)


def _batch_state(engine: Engine, tenant: Tenant, batch_id: str) -> tuple[Any, ...]:
    """Estado lógico completo de un batch publicado, leído con RLS del tenant."""
    queries = (
        "SELECT row_to_json(b)::text FROM ingestion.import_batches b WHERE id=:batch",
        "SELECT string_agg(row_to_json(s)::text,'|' ORDER BY s.id) "
        "FROM ingestion.staging_records s WHERE batch_id=:batch",
        "SELECT row_to_json(p)::text FROM ingestion.openvas_publications p WHERE batch_id=:batch",
        "SELECT string_agg(row_to_json(l)::text,'|' ORDER BY l.staging_record_id) "
        "FROM ingestion.openvas_observation_lineage l JOIN ingestion.technical_snapshots_v2 t "
        "ON (t.tenant_id,t.id)=(l.tenant_id,l.snapshot_id) WHERE t.batch_id=:batch",
        "SELECT row_to_json(t)::text FROM ingestion.technical_snapshots_v2 t WHERE batch_id=:batch",
        "SELECT (SELECT count(*) FROM asset.assets)||'/'||(SELECT count(*) FROM "
        "finding.findings)||'/'||(SELECT count(*) FROM detection.observations)||'/'||"
        "(SELECT count(*) FROM finding.finding_references)||'/'||"
        "(SELECT count(*) FROM knowledge.openvas_definitions)",
    )
    state = tuple(_tenant_scalar(engine, tenant, sql, batch=batch_id) for sql in queries)
    assert all(state), state
    return state


def _domain_counts(engine: Engine, tenant: Tenant) -> str:
    return _tenant_scalar(
        engine,
        tenant,
        "SELECT (SELECT count(*) FROM asset.assets)||'/'||(SELECT count(*) FROM "
        "finding.findings)||'/'||(SELECT count(*) FROM detection.observations)||'/'||"
        "(SELECT count(*) FROM finding.finding_references)||'/'||"
        "(SELECT count(*) FROM finding.finding_events)||'/'||"
        "(SELECT count(*) FROM finding.command_receipts)||'/'||"
        "(SELECT coalesce(sum(version_no),0) FROM finding.findings)",
    )


# --- P2-2: fila OpenVAS sin IP y contención de Reportes -------------------------------------

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
_SPEC = importlib.util.spec_from_file_location(
    "migration_0034", VERSIONS / "20260922_0034_openvas_publication.py"
)
assert _SPEC is not None and _SPEC.loader is not None
_MIGRATION_0034 = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MIGRATION_0034)
HOSTNAME_BRANCH_ROWS_SQL = _MIGRATION_0034._HOSTNAME_BRANCH_ROWS_SQL


def test_p2_0034_downgrade_restores_the_0033_asset_identity_verbatim() -> None:
    source_0033 = (VERSIONS / "20260920_0033_multiscanner_csv_persistence.py").read_text()
    start = source_0033.index("CREATE FUNCTION ingestion.openvas_source_asset_identity_v1")
    original = source_0033[start : source_0033.index("END $$;", start) + len("END $$;")]
    source_0034 = (VERSIONS / "20260922_0034_openvas_publication.py").read_text()
    restored = source_0034.split('_OPENVAS_ASSET_IDENTITY_0033 = r"""\n', 1)[1].split('\n"""', 1)[0]
    assert restored.replace("CREATE OR REPLACE FUNCTION", "CREATE FUNCTION", 1) == original
    ip_only = source_0034.split('_OPENVAS_ASSET_IDENTITY_IP_ONLY = r"""\n', 1)[1].split('\n"""')[0]
    assert "SOURCE_HOSTNAME" not in ip_only
    assert "x->>'identifier_type'='IP_ADDRESS'" in ip_only


def test_p2_server_asset_identity_matches_4c_and_ignores_hostname(
    database_engines: tuple[Engine, Engine],
) -> None:
    _app, migrator = database_engines
    source = UUID("00000000-0000-7000-8000-0000000022aa")
    cases = {
        "ip+host": _row(),
        "ip-only": _row(Hostname=""),
        "ipv6+host": _row(IP="2001:DB8::22"),
        "host-only": _row(IP=""),
        "invalid-ip+host": _row(IP="999.0.0.1"),
        "neither": _row(IP="", Hostname=""),
    }
    dispatch = run_csv_dry_run(
        _csv(list(cases.values())), source_context=CsvSourceContext(source, "p2-identity")
    )
    assert dispatch.canonical_records is not None
    with migrator.connect() as connection:
        for name, record in zip(cases, dispatch.canonical_records, strict=True):
            selectors = json.loads(record.canonical_bytes())["asset_selectors"]
            server = connection.scalar(
                text("SELECT ingestion.openvas_source_asset_identity_v1(CAST(:s AS jsonb),:n)"),
                {"s": json.dumps(selectors), "n": "p2-identity"},
            )
            assert server == record.identities.source_asset_sha256, name
            assert (server is None) == (name in {"host-only", "invalid-ip+host", "neither"}), name
            assert record.processability.state == (
                "PROCESSABLE" if server is not None else "NOT_PROCESSABLE"
            ), name
        # En 0034 las filas sin IP válida existen, pero nunca con identidad por hostname.
        inconsistent = HOSTNAME_BRANCH_ROWS_SQL.replace(
            "WHERE c.manifest_key='OPENVAS_CSV_V1'",
            "WHERE c.manifest_key='OPENVAS_CSV_V1' AND (c.processability_state<>'NOT_PROCESSABLE' "
            "OR c.source_asset_identity_sha256 IS NOT NULL)",
        )
        assert inconsistent != HOSTNAME_BRANCH_ROWS_SQL
        assert connection.scalar(text(inconsistent)) is False


def test_p2_openvas_row_without_ip_is_not_processable_and_reports_stay_200(
    database_engines: tuple[Engine, Engine], tenant_factory: Any
) -> None:
    app_engine, _migrator = database_engines
    tenant = tenant_factory("noip")
    content = _csv(
        [
            _row(**{"Result ID": "00000000-0000-4000-8000-000000002211", "CVEs": "CVE-2026-2211"}),
            _row(
                Hostname="",
                **{
                    "Result ID": "00000000-0000-4000-8000-000000002212",
                    "NVT OID": "1.3.6.1.4.1.25623.1.0.2212",
                },
            ),
            _row(IP="", **{"Result ID": "00000000-0000-4000-8000-000000002213"}),
            _row(IP="", Hostname="", **{"Result ID": "00000000-0000-4000-8000-000000002214"}),
            _row(IP="999.0.0.1", **{"Result ID": "00000000-0000-4000-8000-000000002215"}),
        ]
    )
    preview = _post_csv(tenant, "dry-run", content)
    assert preview.status_code == 200, preview.text
    assert (preview.json()["processable_records"], preview.json()["not_processable_records"]) == (
        2,
        3,
    )
    assert preview.json()["issue_code_counts"]["SOURCE_ASSET_IDENTITY_UNAVAILABLE"] == 3

    published = _publish_csv(tenant, content)
    assert (
        published["logical_records"],
        published["staging_records"],
        published["canonical_records"],
        published["processable_records"],
        published["not_processable_records"],
        published["not_published_count"],
        len(published["rows"]),
    ) == (5, 5, 5, 2, 3, 3, 2)
    assert published["issue_code_counts"]["SOURCE_ASSET_IDENTITY_UNAVAILABLE"] == 3
    assert {row["replay_state"] for row in published["rows"]} == {"NEW"}
    assert published["assets_created"] == 1 and published["assets_reused"] == 1
    batch = published["batch_id"]

    # Ninguna fila desaparece: staging = canonical = members = total del Snapshot.
    assert (
        _tenant_scalar(
            app_engine,
            tenant,
            "SELECT (SELECT count(*) FROM ingestion.staging_records WHERE batch_id=:b)||'/'||"
            "(SELECT count(*) FROM ingestion.staging_canonical_observations "
            " WHERE batch_id=:b)||'/'||"
            "(SELECT count(*) FROM ingestion.technical_snapshot_v2_record_members m "
            " JOIN ingestion.technical_snapshots_v2 t "
            " ON (t.tenant_id,t.id)=(m.tenant_id,m.snapshot_id) WHERE t.batch_id=:b)||'/'||"
            "(SELECT state||':'||total_records FROM ingestion.technical_snapshots_v2 "
            " WHERE batch_id=:b)",
            b=batch,
        )
        == "5/5/5/FINALIZED:5"
    )
    # Las tres filas sin IP conservan evidencia, timestamps e issue, sin lineage.
    rows = _tenant_scalar(
        app_engine,
        tenant,
        "SELECT json_agg(json_build_object("
        " 'envelope',convert_from(c.canonical_envelope_bytes,'UTF8'),"
        " 'issues',(SELECT array_agg(i.issue_code) FROM ingestion.staging_issues i "
        "   WHERE i.staging_record_id=c.staging_record_id),"
        " 'lineage',(SELECT count(*) FROM ingestion.openvas_observation_lineage l "
        "   WHERE l.staging_record_id=c.staging_record_id)))"
        " FROM ingestion.staging_canonical_observations c "
        " WHERE c.batch_id=:b AND c.processability_state='NOT_PROCESSABLE'",
        b=batch,
    )
    assert len(rows) == 3
    for item in rows:
        envelope = json.loads(item["envelope"])
        assert "SOURCE_ASSET_IDENTITY_UNAVAILABLE" in item["issues"]
        assert item["lineage"] == 0
        assert envelope["occurrence"]["timestamps"]["Timestamp"]["field"]["state"] == "PRESENT"
        assert envelope["evidence"]["state"] == "PRESENT"
    # El hostname no crea Assets: solo la IP válida tiene binding contextual.
    assert (
        _tenant_scalar(
            app_engine,
            tenant,
            "SELECT string_agg(canonical_ip,',') FROM asset.openvas_contextual_bindings",
        )
        == "192.0.2.201"
    )
    assert _tenant_scalar(app_engine, tenant, "SELECT count(*) FROM asset.assets") == 1

    listed = _listed(tenant)
    summary = listed[batch]
    assert summary == _report(tenant, batch)
    assert summary["integrity_error_code"] is None
    assert summary["status"] == "COMPLETED_WITH_QUARANTINE"
    decisions = sum(
        summary[key]
        for key in (
            "new_records",
            "reobserved_records",
            "evidence_variant_records",
            "duplicate_records",
        )
    )
    assert (decisions, summary["valid_records"], summary["published_records"]) == (2, 2, 2)
    assert summary["not_processable_records"] == 3
    assert decisions + summary["not_processable_records"] == summary["total_records"] == 5
    assert _listed(tenant, "COMPLETED")[batch] == summary
    assert tenant.client.get(f"{tenant.prefix}/imports/{batch}/openvas").status_code == 200


def test_p2_processable_row_without_contextual_ip_fails_closed(
    database_engines: tuple[Engine, Engine],
    tenant_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app_engine, _migrator = database_engines
    tenant = tenant_factory("failclosed")
    before_reports = set(_listed(tenant))
    before_domain = _domain_counts(app_engine, tenant)
    # Simula una fila que llega PROCESSABLE sin IP proyectable a la publicación.
    monkeypatch.setattr(openvas_publication, "_ip_and_hostname", lambda row: (None, "h.invalid"))
    response = _post_csv(
        tenant, "publish", _csv([_row(**{"Result ID": "00000000-0000-4000-8000-000000002221"})])
    )
    assert response.status_code == 409, response.text
    assert response.json()["detail"] == {"code": "OPENVAS_PUBLICATION_FAILED"}
    assert set(_listed(tenant)) == before_reports
    assert _domain_counts(app_engine, tenant) == before_domain
    assert _tenant_scalar(app_engine, tenant, "SELECT count(*) FROM ingestion.import_batches") == 0


def test_p2_inconsistent_import_is_contained_to_its_own_detail(
    database_engines: tuple[Engine, Engine], tenant_factory: Any
) -> None:
    _app, migrator = database_engines
    tenant = tenant_factory("containment")
    healthy = _publish_csv(
        tenant, _csv([_row(**{"Result ID": "00000000-0000-4000-8000-000000002231"})])
    )
    broken = _publish_csv(
        tenant,
        _csv(
            [
                _row(
                    IP="192.0.2.232",
                    **{"Result ID": "00000000-0000-4000-8000-000000002232"},
                )
            ]
        ),
    )
    tamper = (
        "UPDATE ingestion.openvas_publications SET not_published_count=not_published_count{} "
        "WHERE tenant_id=:tenant AND batch_id=:batch"
    )
    # Inconsistencia forzada solo en el entorno de prueba: el ledger deja de cuadrar.
    with migrator.begin() as connection:
        connection.execute(
            text(tamper.format("+1")),
            {"tenant": tenant.owner.tenant_id, "batch": broken["batch_id"]},
        )
    try:
        for status_group in ("ALL", "COMPLETED"):
            listed = _listed(tenant, status_group)
            assert listed[healthy["batch_id"]]["status"] == "COMPLETED"
            assert listed[healthy["batch_id"]]["integrity_error_code"] is None
            assert listed[broken["batch_id"]]["status"] == "INTEGRITY_ERROR"
            assert (
                listed[broken["batch_id"]]["integrity_error_code"]
                == "OPENVAS_REPORT_PROJECTION_INCONSISTENT"
            )
        detail = tenant.client.get(f"{tenant.prefix}/scanner-reports/{broken['batch_id']}")
        assert detail.status_code == 409, detail.text
        assert detail.status_code != 503
        assert detail.json()["detail"] == {
            "code": "OPENVAS_REPORT_PROJECTION_INCONSISTENT",
            "import_id": broken["batch_id"],
        }
        assert _report(tenant, healthy["batch_id"])["status"] == "COMPLETED"
    finally:
        with migrator.begin() as connection:
            connection.execute(
                text(tamper.format("-1")),
                {"tenant": tenant.owner.tenant_id, "batch": broken["batch_id"]},
            )
    assert _report(tenant, broken["batch_id"])["integrity_error_code"] is None


# --- P2-1: frontera irreversible del ciclo legacy ------------------------------------------


def _persist_only(app_engine: Engine, tenant: Tenant, content: bytes) -> Any:
    with Session(app_engine, expire_on_commit=False) as session, session.begin():
        cookie = tenant.client.cookies[SESSION_COOKIE_NAME]
        access = begin_tenant_access(session.connection(), cookie, tenant.owner.tenant_id)
        assert access is not None
        return persist_openvas_csv(
            session,
            artifact_bytes=content,
            auth=AuthenticatedOpenvasContext(access, digest_token(cookie)),
            source_instance_id=UUID(tenant.source_id),
            source_namespace=tenant.namespace,
            custody=OpenvasCustodyMetadata("p2.csv", "DISPOSABLE", f"p2-{uuid4().hex}"),
        )


def test_p2_cancel_before_publication_and_after_reverted_publication_is_unchanged(
    database_engines: tuple[Engine, Engine], tenant_factory: Any
) -> None:
    app_engine, _migrator = database_engines
    tenant = tenant_factory("cancel-before")
    content = _csv([_row(**{"Result ID": "00000000-0000-4000-8000-000000002241"})])
    persisted = _persist_only(app_engine, tenant, content)
    # Publicación revertida: la transacción falla después de proyectar la fila.
    with (
        pytest.raises(RuntimeError, match="synthetic P2 rollback"),
        Session(app_engine) as session,
        session.begin(),
    ):
        cookie = tenant.client.cookies[SESSION_COOKIE_NAME]
        access = begin_tenant_access(session.connection(), cookie, tenant.owner.tenant_id)
        assert access is not None
        publish_openvas_snapshot(
            session,
            artifact_bytes=content,
            auth=AuthenticatedOpenvasContext(access, digest_token(cookie)),
            persisted=persisted,
            failure_hook=lambda stage: (_ for _ in ()).throw(RuntimeError("synthetic P2 rollback")),
        )
    assert (
        _tenant_scalar(
            app_engine,
            tenant,
            "SELECT count(*) FROM ingestion.openvas_publications WHERE batch_id=:b",
            b=persisted.batch_id,
        )
        == 0
    )
    with Session(app_engine) as session, session.begin():
        cookie = tenant.client.cookies[SESSION_COOKIE_NAME]
        access = begin_tenant_access(session.connection(), cookie, tenant.owner.tenant_id)
        assert access is not None
        ingestion_service.reject_published_import_mutation(session, access, persisted.batch_id)
    cancelled = tenant.client.post(
        f"{tenant.prefix}/imports/{persisted.batch_id}/cancel",
        json={"reason": "synthetic cancel before publication"},
        headers=tenant.headers(),
    )
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["state"] == "CANCELLED_BEFORE_PUBLISH"


def test_p2_published_openvas_import_rejects_every_legacy_mutation(
    database_engines: tuple[Engine, Engine], tenant_factory: Any
) -> None:
    app_engine, migrator = database_engines
    tenant = tenant_factory("cancel-after")
    published = _publish_csv(
        tenant, _csv([_row(**{"Result ID": "00000000-0000-4000-8000-000000002251"})])
    )
    batch = published["batch_id"]
    before = _batch_state(app_engine, tenant, batch)
    version = tenant.client.get(f"{tenant.prefix}/imports/{batch}").json()["version_no"]

    cancel = tenant.client.post(
        f"{tenant.prefix}/imports/{batch}/cancel",
        json={"reason": "synthetic cancel after publication"},
        headers=tenant.headers(),
    )
    assert cancel.status_code == 409, cancel.text
    assert cancel.json()["detail"] == {"code": "OPENVAS_IMPORT_ALREADY_PUBLISHED"}
    assert _batch_state(app_engine, tenant, batch) == before

    mutations = {
        "profile": {"expected_version": version},
        "process": {"expected_version": version},
        "source-selection": {"source_instance_id": tenant.source_id, "expected_version": version},
        "source-instance": {"expected_version": version},
        "resolve-assets": {"expected_version": version},
        "historical-comparison": {"expected_version": version},
        "approve": {"expected_version": version, "comparison_id": str(uuid4())},
        "publish": {"expected_version": version},
        "act": None,
    }
    for action, payload in mutations.items():
        response = tenant.client.post(
            f"{tenant.prefix}/imports/{batch}/{action}",
            json=payload,
            headers=tenant.headers(),
        )
        assert not 200 <= response.status_code < 300, (action, response.status_code)
        assert _batch_state(app_engine, tenant, batch) == before, action

    # Guard central de servicio y trigger de base de datos, para cualquier otra ruta.
    with Session(app_engine) as session, session.begin():
        cookie = tenant.client.cookies[SESSION_COOKIE_NAME]
        access = begin_tenant_access(session.connection(), cookie, tenant.owner.tenant_id)
        assert access is not None
        with pytest.raises(ingestion_service.PublishedImportImmutable):
            ingestion_service.transition_batch(
                session,
                access,
                batch_id=UUID(batch),
                new_state=BatchState.CANCELLED_BEFORE_PUBLISH,
                now=datetime.now(UTC),
            )
    for sql in (
        "UPDATE ingestion.import_batches SET updated_at=updated_at WHERE id=:b",
        "UPDATE ingestion.staging_records SET updated_at=updated_at WHERE batch_id=:b",
    ):
        for engine in (app_engine, migrator):
            with engine.connect() as connection, pytest.raises(DBAPIError) as rejected:
                if engine is app_engine:
                    connection.execute(
                        text("SELECT set_config('app.tenant_id',:t,true)"),
                        {"t": str(tenant.owner.tenant_id)},
                    )
                connection.execute(text(sql), {"b": batch})
            assert ingestion_service.is_published_import_violation(rejected.value), sql
    assert _batch_state(app_engine, tenant, batch) == before
    assert tenant.client.get(f"{tenant.prefix}/imports/{batch}/openvas").status_code == 200
    assert _report(tenant, batch)["status"] == "COMPLETED"


# --- P2-4 y P2-5: CVE añadido al mismo Result ID y decisión histórica ------------------------


def test_p2_same_result_id_gaining_cve_is_evidence_variant(
    database_engines: tuple[Engine, Engine], tenant_factory: Any
) -> None:
    app_engine, _migrator = database_engines
    tenant = tenant_factory("variant")
    common = {
        "IP": "192.0.2.150",
        "NVT OID": "1.3.6.1.4.1.25623.1.0.2150",
        "Result ID": "00000000-0000-4000-8000-000000002150",
    }
    original = _csv([_row(**common, CVEs="")])
    variant = _csv([_row(**common, CVEs="CVE-2026-2150")])

    first = _publish_csv(tenant, original, "original.csv")
    assert first["rows"][0]["replay_state"] == "NEW"
    assert first["rows"][0]["finding_type"] == "INFORMATIONAL"
    ids = {key: first["rows"][0][key] for key in ("asset_id", "finding_id", "observation_id")}
    finding = ids["finding_id"]

    second = _publish_csv(tenant, variant, "variant.csv")
    row = second["rows"][0]
    assert row["replay_state"] == "EVIDENCE_VARIANT"
    assert {key: row[key] for key in ids} == ids
    assert (row["classification"], row["finding_type"]) == ("ACTIONABLE", "ACTIONABLE")
    assert (
        second["observations_created"],
        second["findings_created"],
        second["definitions_created"],
        second["assets_created"],
        second["duplicate_count"],
    ) == (0, 0, 0, 0, 0)
    assert _report(tenant, second["batch_id"])["evidence_variant_records"] == 1

    def finding_state() -> str:
        return _tenant_scalar(
            app_engine,
            tenant,
            "SELECT f.finding_type||'/'||f.version_no||'/'||"
            "(SELECT count(*) FROM finding.finding_references r WHERE r.finding_id=f.id "
            " AND r.identifier_type='CVE')||'/'||"
            "(SELECT count(*) FROM detection.observations o WHERE o.finding_id=f.id)||'/'||"
            "(SELECT string_agg(o.normalized_finding_type,',') FROM detection.observations o "
            " WHERE o.finding_id=f.id)||'/'||"
            "(SELECT count(*) FROM finding.finding_events e WHERE e.finding_id=f.id "
            " AND e.changes ? 'finding_type') FROM finding.findings f WHERE f.id=:f",
            f=finding,
        )

    assert finding_state() == "ACTIONABLE/2/1/1/INFORMATIONAL/1"
    lineage = _tenant_scalar(
        app_engine,
        tenant,
        "SELECT string_agg(published_classification||':'||replay_state,',' "
        " ORDER BY created_at,staging_record_id) FROM ingestion.openvas_observation_lineage "
        "WHERE observation_id=:o",
        o=ids["observation_id"],
    )
    assert lineage == "INFORMATIONAL:NEW,ACTIONABLE:EVIDENCE_VARIANT"
    domain = _domain_counts(app_engine, tenant)

    third = _publish_csv(tenant, variant, "variant-replay.csv")
    assert third["rows"][0]["replay_state"] == "DUPLICATE"
    assert third["duplicate_count"] == 1
    assert _domain_counts(app_engine, tenant) == domain
    fourth = _publish_csv(tenant, original, "original-replay.csv")
    assert fourth["rows"][0]["replay_state"] == "DUPLICATE"
    assert fourth["rows"][0]["finding_type"] == "ACTIONABLE"
    assert _domain_counts(app_engine, tenant) == domain
    assert finding_state() == "ACTIONABLE/2/1/1/INFORMATIONAL/1"

    observation = ids["observation_id"]
    for result, expected in (
        (first, "NEW"),
        (second, "EVIDENCE_VARIANT"),
        (third, "DUPLICATE"),
        (fourth, "DUPLICATE"),
    ):
        staging = result["rows"][0]["staging_record_id"]
        detail = _observation(tenant, observation, staging)
        assert detail.status_code == 200, detail.text
        body = detail.json()
        assert (body["decision"], body["decision_basis"]) == (expected, "IMPORT_LINEAGE")
        assert body["decision_staging_record_id"] == staging
        assert body["decision_batch_id"] == result["batch_id"]
    latest = _observation(tenant, observation).json()
    assert (latest["decision"], latest["decision_basis"]) == ("DUPLICATE", "LATEST_LINEAGE")
    assert latest["decision_staging_record_id"] == fourth["rows"][0]["staging_record_id"]
    assert [item["decision"] for item in latest["lineages"]] == [
        "NEW",
        "EVIDENCE_VARIANT",
        "DUPLICATE",
        "DUPLICATE",
    ]


def test_p2_observation_decision_matches_reports_and_is_tenant_scoped(
    database_engines: tuple[Engine, Engine], tenant_factory: Any
) -> None:
    tenant = tenant_factory("decision")
    foreign = tenant_factory("decision-foreign")
    first = _publish_csv(
        tenant,
        _csv([_row(IP="192.0.2.160", **{"Result ID": "00000000-0000-4000-8000-00000000a160"})]),
    )
    later = _csv([_row(IP="192.0.2.160", **{"Result ID": "00000000-0000-4000-8000-00000000a161"})])
    second = _publish_csv(tenant, later, "later.csv")
    replay = _publish_csv(tenant, later, "later-replay.csv")
    assert first["rows"][0]["finding_id"] == second["rows"][0]["finding_id"]
    for result, expected, counter in (
        (first, "NEW", "new_records"),
        (second, "REOBSERVED", "reobserved_records"),
        (replay, "DUPLICATE", "duplicate_records"),
    ):
        row = result["rows"][0]
        assert row["replay_state"] == expected
        assert _report(tenant, result["batch_id"])[counter] == 1
        imported = tenant.client.get(f"{tenant.prefix}/imports/{result['batch_id']}/openvas")
        assert imported.json()["rows"][0]["replay_state"] == expected
        detail = _observation(tenant, row["observation_id"], row["staging_record_id"])
        assert detail.status_code == 200, detail.text
        assert detail.json()["decision"] == expected
    no_context = _observation(tenant, first["rows"][0]["observation_id"]).json()
    assert (no_context["decision"], no_context["decision_basis"]) == ("NEW", "LATEST_LINEAGE")

    other = _publish_csv(
        foreign,
        _csv([_row(IP="192.0.2.160", **{"Result ID": "00000000-0000-4000-8000-00000000a160"})]),
    )
    other_row = other["rows"][0]
    own_row = first["rows"][0]
    assert _observation(tenant, other_row["observation_id"]).status_code == 404
    mismatch = _observation(tenant, own_row["observation_id"], other_row["staging_record_id"])
    assert mismatch.status_code == 404
    assert mismatch.json()["detail"] == {"code": "OPENVAS_LINEAGE_CONTEXT_NOT_FOUND"}
    unrelated = _observation(
        tenant, own_row["observation_id"], second["rows"][0]["staging_record_id"]
    )
    assert unrelated.status_code == 404
    assert (
        tenant.client.get(
            f"{foreign.prefix}/observations/published/{other_row['observation_id']}"
        ).status_code
        == 404
    )


# --- P2-6: promoción limitada a Findings universales ----------------------------------------


def test_p2_orm_promotion_is_limited_to_universal_findings() -> None:
    universal = Finding(
        finding_identity_scheme="UNIVERSAL_FINDING",
        finding_identity_version=2,
        finding_identity_sha256=b"\x01" * 32,
        finding_type="INFORMATIONAL",
    )
    universal.finding_type = "ACTIONABLE"
    universal.finding_type = "ACTIONABLE"
    with pytest.raises(ValueError, match="immutable"):
        universal.finding_type = "INFORMATIONAL"
    legacy = Finding(finding_type="INFORMATIONAL")
    with pytest.raises(ValueError, match="immutable"):
        legacy.finding_type = "ACTIONABLE"
    with pytest.raises(ValueError, match="immutable"):
        universal.finding_identity_sha256 = b"\x00" * 32


def test_p2_database_promotion_is_limited_to_universal_findings(
    database_engines: tuple[Engine, Engine], tenant_factory: Any
) -> None:
    app_engine, migrator = database_engines
    tenant = tenant_factory("promotion")
    published = _publish_csv(
        tenant,
        _csv([_row(IP="192.0.2.170", **{"Result ID": "00000000-0000-4000-8000-000000002170"})]),
    )
    universal = published["rows"][0]["finding_id"]
    asset = tenant.client.post(
        f"{tenant.prefix}/assets",
        json={"display_name": "p2-legacy-host"},
        headers=tenant.headers(),
    )
    assert asset.status_code == 201, asset.text
    legacy_result = _publish(
        app_engine,
        tenant.client,
        tenant.owner,
        _input(
            UUID(asset.json()["id"]),
            kind=FindingType.INFORMATIONAL,
            record="p2-legacy",
            occurrence="p2-legacy",
            severity=None,
        ),
        uuid4(),
    )
    legacy = legacy_result[1]
    assert (
        _tenant_scalar(
            app_engine,
            tenant,
            "SELECT coalesce(finding_identity_scheme,'LEGACY')||':'||finding_type "
            "FROM finding.findings WHERE id=:f",
            f=legacy,
        )
        == "LEGACY:INFORMATIONAL"
    )

    def update(sql: str, finding: object) -> None:
        with migrator.begin() as connection:
            connection.execute(text(sql), {"f": finding})

    promote = "UPDATE finding.findings SET finding_type='ACTIONABLE' WHERE id=:f"
    update(promote, universal)
    update(promote, universal)
    with pytest.raises(DBAPIError, match="classification transition is forbidden"):
        update("UPDATE finding.findings SET finding_type='INFORMATIONAL' WHERE id=:f", universal)
    with pytest.raises(DBAPIError, match="classification transition is forbidden"):
        update(promote, legacy)
    with pytest.raises(DBAPIError, match="finding identity is immutable"):
        update("UPDATE finding.findings SET asset_id=uuidv7() WHERE id=:f", universal)
    finding_type = "SELECT finding_type FROM finding.findings WHERE id=:f"
    assert _tenant_scalar(app_engine, tenant, finding_type, f=legacy) == "INFORMATIONAL"
    assert _tenant_scalar(app_engine, tenant, finding_type, f=universal) == "ACTIONABLE"
