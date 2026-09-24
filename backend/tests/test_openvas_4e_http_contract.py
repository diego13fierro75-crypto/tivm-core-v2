"""Contrato de rutas y permisos de la vertical OpenVAS CSV 4E."""

import csv
import io
from collections.abc import Iterable, Iterator
from typing import Any
from uuid import uuid4

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from tivm_core.admin.bootstrap_tenant import BootstrapArguments, InitialPassword, bootstrap
from tivm_core.core.config import get_settings
from tivm_core.main import app
from tivm_core.modules.iam.http_auth import CSRF_COOKIE_NAME
from tivm_core.modules.ingestion import http_imports
from tivm_core.modules.ingestion.http_models import OpenvasPublicationResponse
from tivm_core.modules.ingestion.multiscanner_csv import OPENVAS_CSV_V1
from tivm_core.modules.vulnerability_management.http_models import (
    OpenvasPublishedObservationResponse,
)

PREFIX = "/api/v1/tenants/{tenant_id}"


def _routes(routes: Iterable[Any]) -> Iterator[APIRoute]:
    for route in routes:
        if isinstance(route, APIRoute):
            yield route
        nested = getattr(route, "original_router", None)
        if nested is not None:
            yield from _routes(nested.routes)


def _route(path: str, method: str) -> APIRoute:
    return next(
        route for route in _routes(app.routes) if route.path == path and method in route.methods
    )


def _capability(route: APIRoute) -> list[str]:
    return [
        dep.call.__tivm_capability_code__
        for dep in route.dependant.dependencies
        if getattr(dep.call, "__tivm_capability_code__", None)
    ]


def test_openvas_routes_are_tenant_scoped_and_permissioned() -> None:
    expected = (
        ("GET", "/imports/openvas/sources", "imports.read"),
        ("POST", "/imports/openvas/dry-run", "imports.upload"),
        ("POST", "/imports/openvas/publish", "imports.publish"),
        ("GET", "/imports/{import_id}/openvas", "imports.read"),
        ("GET", "/assets/{asset_id}", "assets.read"),
        ("GET", "/findings", "vulnerabilities.read"),
        ("GET", "/informational-findings", "vulnerabilities.read"),
        (
            "GET",
            "/observations/published/{observation_id}",
            "vulnerabilities.evidence.read",
        ),
    )
    for method, suffix, capability in expected:
        route = _route(f"{PREFIX}{suffix}", method)
        assert _capability(route) == [capability]
        assert any(dep.call.__name__ == "get_db_session" for dep in route.dependant.dependencies)
    ordered = list(_routes(app.routes))
    assert ordered.index(_route(f"{PREFIX}/imports/openvas/publish", "POST")) < ordered.index(
        _route(f"{PREFIX}/imports/{{import_id}}/publish", "POST")
    )


def test_publish_payload_is_server_authoritative() -> None:
    route = _route(f"{PREFIX}/imports/openvas/publish", "POST")
    form_names = {param.name for param in route.dependant.body_params}
    assert form_names == {"artifact", "source_instance_id", "confirmed"}
    assert {"tenant_id", "principal_id", "contract_key", "sha256", "row_count"}.isdisjoint(
        form_names
    )
    assert {"snapshot_id", "issue_code_counts", "duplicate_count", "rows"} <= set(
        OpenvasPublicationResponse.model_fields
    )
    assert {"observation", "finding_type", "lineages"} <= set(
        OpenvasPublishedObservationResponse.model_fields
    )


@pytest.mark.integration
def test_openvas_http_dry_run_publish_result_and_auth(
    database_engines: tuple[Engine, Engine], tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _app_engine, migrator = database_engines
    suffix = uuid4().hex[:12]
    with migrator.begin() as connection:
        principal_id, tenant_id = connection.execute(text("SELECT uuidv7(),uuidv7()")).one()
        bootstrap(
            connection,
            BootstrapArguments(
                operation_id=uuid4(),
                principal_id=principal_id,
                principal_email=f"openvas-http-{suffix}@example.test",
                principal_display_name="OpenVAS HTTP synthetic",
                tenant_id=tenant_id,
                tenant_slug=f"openvas-http-{suffix}",
                tenant_display_name="OpenVAS HTTP synthetic",
                tenant_legal_name=None,
                reason="synthetic OpenVAS HTTP integration",
            ),
            InitialPassword("correct horse battery staple"),
        )
    settings = get_settings().model_copy(update={"artifact_storage_dir": tmp_path / "artifacts"})
    app.dependency_overrides[get_settings] = lambda: settings
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(OPENVAS_CSV_V1.header)
    for result_id, cves, is_informational in (
        ("00000000-0000-4000-8000-000000000801", "", False),
        ("00000000-0000-4000-8000-000000000802", "CVE-2026-1001", True),
    ):
        row = dict.fromkeys(OPENVAS_CSV_V1.header, "")
        row.update(
            {
                "IP": "192.0.2.81",
                "Hostname": "synthetic.example.invalid",
                "Port": "" if is_informational else "443",
                "Port Protocol": "" if is_informational else "tcp",
                "NVT Name": "Synthetic HTTP NVT",
                "NVT OID": (
                    "1.3.6.1.4.1.25623.1.0.1082"
                    if is_informational
                    else "1.3.6.1.4.1.25623.1.0.1081"
                ),
                "Specific Result": "Synthetic evidence",
                "CVEs": cves,
                "Timestamp": "2026-09-01T10:11:12",
                "Result ID": result_id,
            }
        )
        writer.writerow([row[column] for column in OPENVAS_CSV_V1.header])
    artifact = output.getvalue().encode()
    prefix = f"/api/v1/tenants/{tenant_id}"
    try:
        with TestClient(app, base_url="https://testserver") as client:
            assert client.get(f"{prefix}/imports/openvas/sources").status_code == 401
            login = client.post(
                "/api/v1/auth/login",
                json={
                    "email": f"openvas-http-{suffix}@example.test",
                    "password": "correct horse battery staple",
                },
            )
            assert login.status_code == 204
            headers = {"X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME]}
            catalog = client.get(f"{prefix}/sources/catalog")
            assert catalog.status_code == 200
            contract = next(
                item for item in catalog.json()["items"] if item["contract_code"] == "OPENVAS_CSV"
            )
            source = client.post(
                f"{prefix}/source-instances",
                json={
                    "source_system_id": contract["source_system_id"],
                    "source_contract_id": contract["source_contract_id"],
                    "namespace": f"openvas-http-{suffix}",
                    "display_name": "Synthetic OpenVAS source",
                },
                headers={**headers, "X-Correlation-ID": str(uuid4())},
            )
            assert source.status_code == 201
            source_id = source.json()["id"]
            listed = client.get(f"{prefix}/imports/openvas/sources")
            assert listed.status_code == 200, listed.json()
            preview = client.post(
                f"{prefix}/imports/openvas/dry-run",
                data={"source_instance_id": source_id},
                files={"artifact": ("synthetic.csv", artifact, "text/csv")},
                headers=headers,
            )
            assert preview.status_code == 200, preview.json()
            assert preview.json()["publishable"] is True
            assert preview.json()["processable_records"] == 2
            blocked = client.post(
                f"{prefix}/imports/openvas/publish",
                data={"source_instance_id": source_id, "confirmed": "false"},
                files={"artifact": ("synthetic.csv", artifact, "text/csv")},
                headers=headers,
            )
            assert blocked.status_code == 422
            published = client.post(
                f"{prefix}/imports/openvas/publish",
                data={"source_instance_id": source_id, "confirmed": "true"},
                files={"artifact": ("synthetic.csv", artifact, "text/csv")},
                headers=headers,
            )
            assert published.status_code == 201, published.json()
            payload = published.json()
            assert payload["findings_created"] == 2
            assert payload["actionable_count"] == 1
            assert payload["informational_count"] == 1
            assert {item["finding_type"] for item in payload["rows"]} == {
                "ACTIONABLE",
                "INFORMATIONAL",
            }
            assert {item["replay_state"] for item in payload["rows"]} == {"NEW"}
            reports = client.get(f"{prefix}/scanner-reports?status_group=ALL")
            assert reports.status_code == 200, reports.text
            report = next(
                item for item in reports.json()["items"] if item["import_id"] == payload["batch_id"]
            )
            assert report["status"] == "COMPLETED"
            assert (
                report["new_records"],
                report["reobserved_records"],
                report["duplicate_records"],
            ) == (
                2,
                0,
                0,
            )
            assert report["published_records"] == 2
            assert (
                client.get(f"{prefix}/scanner-reports?status_group=IN_PROGRESS").status_code == 200
            )
            assert payload["batch_id"] not in {
                item["import_id"]
                for item in client.get(f"{prefix}/scanner-reports?status_group=IN_PROGRESS").json()[
                    "items"
                ]
            }
            completed = client.get(f"{prefix}/scanner-reports?status_group=COMPLETED")
            assert completed.status_code == 200, completed.text
            assert payload["batch_id"] in {item["import_id"] for item in completed.json()["items"]}
            report_detail = client.get(f"{prefix}/scanner-reports/{payload['batch_id']}")
            assert report_detail.status_code == 200, report_detail.text
            assert report_detail.json()["summary"] == report
            actionable = client.get(f"{prefix}/findings")
            informational = client.get(f"{prefix}/informational-findings")
            assert actionable.status_code == 200, actionable.text
            assert informational.status_code == 200, informational.text
            assert {item["id"] for item in actionable.json()["items"]} == {
                item["finding_id"]
                for item in payload["rows"]
                if item["finding_type"] == "ACTIONABLE"
            }
            assert {item["id"] for item in informational.json()["items"]} == {
                item["finding_id"]
                for item in payload["rows"]
                if item["finding_type"] == "INFORMATIONAL"
            }
            assert client.get(f"{prefix}/findings?search=not-a-match").json()["items"] == []
            assert (
                client.get(f"{prefix}/informational-findings?search=not-a-match").json()["items"]
                == []
            )
            result = client.get(f"{prefix}/imports/{payload['batch_id']}/openvas")
            assert result.status_code == 200
            assert result.json()["snapshot_state"] == "FINALIZED"
            assert client.get(f"/api/v1/tenants/{uuid4()}/findings").status_code == 404
            assert (
                client.get(f"/api/v1/tenants/{uuid4()}/informational-findings").status_code == 404
            )
            foreign = client.get(f"/api/v1/tenants/{uuid4()}/imports/{payload['batch_id']}/openvas")
            assert foreign.status_code == 404
            observation_id = payload["rows"][0]["observation_id"]
            detail = client.get(f"{prefix}/observations/published/{observation_id}")
            assert detail.status_code == 200
            assert detail.json()["lineages"][0]["published_classification"] in {
                "ACTIONABLE",
                "INFORMATIONAL",
            }
            projections = []
            for row in payload["rows"]:
                response = client.get(f"{prefix}/observations/published/{row['observation_id']}")
                assert response.status_code == 200, response.text
                projections.extend(response.json()["lineages"])
            empty = [lineage for lineage in projections if lineage["port_state"] == "EMPTY"]
            assert len(empty) == 1
            assert empty[0]["port_value"] is None
            assert empty[0]["protocol_state"] == "EMPTY"
            assert empty[0]["protocol_value"] is None

            def publish_csv(content: bytes, filename: str) -> dict[str, Any]:
                response = client.post(
                    f"{prefix}/imports/openvas/publish",
                    data={"source_instance_id": source_id, "confirmed": "true"},
                    files={"artifact": (filename, content, "text/csv")},
                    headers=headers,
                )
                assert response.status_code == 201, response.text
                return response.json()

            def report_for(batch_id: str) -> dict[str, Any]:
                response = client.get(f"{prefix}/scanner-reports/{batch_id}")
                assert response.status_code == 200, response.text
                return response.json()["summary"]

            replay = publish_csv(artifact, "identical.csv")
            assert {row["replay_state"] for row in replay["rows"]} == {"DUPLICATE"}
            assert replay["observations_created"] == 0
            assert replay["findings_created"] == 0
            assert replay["duplicate_count"] == 2
            assert (
                report_for(replay["batch_id"])["new_records"],
                report_for(replay["batch_id"])["duplicate_records"],
            ) == (0, 2)
            assert report_for(replay["batch_id"])["published_records"] == 2

            lines = artifact.decode().splitlines(keepends=True)
            reordered = publish_csv(
                "".join([lines[0], *reversed(lines[1:])]).encode(), "reordered.csv"
            )
            assert {row["replay_state"] for row in reordered["rows"]} == {"DUPLICATE"}
            assert reordered["observations_created"] == 0
            assert reordered["findings_created"] == 0
            assert report_for(reordered["batch_id"])["duplicate_records"] == 2

            source_rows = list(csv.DictReader(io.StringIO(artifact.decode())))
            source_rows[0]["Result ID"] = "00000000-0000-4000-8000-000000000899"
            fresh = io.StringIO(newline="")
            fresh_writer = csv.DictWriter(
                fresh, fieldnames=OPENVAS_CSV_V1.header, lineterminator="\n"
            )
            fresh_writer.writeheader()
            fresh_writer.writerow(source_rows[0])
            reobserved = publish_csv(fresh.getvalue().encode(), "reobserved.csv")
            assert [row["replay_state"] for row in reobserved["rows"]] == ["REOBSERVED"]
            assert reobserved["findings_created"] == 0
            assert reobserved["observations_created"] == 1
            reobserved_summary = report_for(reobserved["batch_id"])
            assert (
                reobserved_summary["new_records"],
                reobserved_summary["reobserved_records"],
                reobserved_summary["duplicate_records"],
            ) == (0, 1, 0)
            assert reobserved_summary["published_records"] == 1

            committed_ids = {
                item["import_id"]
                for item in client.get(f"{prefix}/scanner-reports?status_group=ALL").json()["items"]
            }
            original_publish = http_imports.publish_openvas_snapshot

            def fail_after_publication(*args: Any, **kwargs: Any) -> None:
                original_publish(*args, **kwargs)
                raise RuntimeError("synthetic rollback after domain publication")

            monkeypatch.setattr(http_imports, "publish_openvas_snapshot", fail_after_publication)
            rolled_back = client.post(
                f"{prefix}/imports/openvas/publish",
                data={"source_instance_id": source_id, "confirmed": "true"},
                files={"artifact": ("rollback.csv", artifact, "text/csv")},
                headers=headers,
            )
            assert rolled_back.status_code == 409
            after_rollback = client.get(f"{prefix}/scanner-reports?status_group=ALL")
            assert after_rollback.status_code == 200, after_rollback.text
            assert {item["import_id"] for item in after_rollback.json()["items"]} == committed_ids
    finally:
        app.dependency_overrides.pop(get_settings, None)
