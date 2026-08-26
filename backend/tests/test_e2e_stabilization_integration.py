"""Smokes focales de estabilización encontrados por la E2E manual."""

from pathlib import Path
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, event, text

from tivm_core.admin.bootstrap_tenant import BootstrapArguments, InitialPassword, bootstrap
from tivm_core.core.config import get_settings
from tivm_core.main import app
from tivm_core.modules.iam.http_auth import CSRF_COOKIE_NAME

pytestmark = pytest.mark.integration
PASSWORD = "correct horse battery staple"
GREENBONE = Path(__file__).parent / "fixtures" / "greenbone_gvm_minimal.xml"


def _bootstrap(
    engine: Engine, label: str, *, platform_admin: bool = False
) -> tuple[UUID, UUID, str]:
    suffix = uuid4().hex[:12]
    with engine.begin() as connection:
        principal_id, tenant_id = connection.execute(text("SELECT uuidv7(),uuidv7()")).one()
        email = f"stabilization-{label}-{suffix}@example.test"
        bootstrap(
            connection,
            BootstrapArguments(
                operation_id=uuid4(),
                principal_id=principal_id,
                principal_email=email,
                principal_display_name=f"Stabilization {label}",
                tenant_id=tenant_id,
                tenant_slug=f"stabilization-{label}-{suffix}",
                tenant_display_name=f"Stabilization {label}",
                tenant_legal_name=None,
                reason="focused E2E stabilization",
                platform_admin=platform_admin,
            ),
            InitialPassword(PASSWORD),
        )
    return principal_id, tenant_id, email


def _client(email: str) -> TestClient:
    client = TestClient(app, base_url="https://testserver")
    response = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert response.status_code == 204
    return client


def _headers(client: TestClient) -> dict[str, str]:
    return {
        "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME],
        "X-Correlation-ID": str(uuid4()),
    }


def _intake(client: TestClient, tenant_id: UUID, import_id: str) -> dict[str, object]:
    response = client.get(f"/api/v1/tenants/{tenant_id}/imports/{import_id}/intake")
    assert response.status_code == 200, response.text
    return response.json()


def _prepare_greenbone(
    client: TestClient, tenant_id: UUID, payload: bytes
) -> tuple[dict[str, object], dict[str, object]]:
    upload = client.post(
        f"/api/v1/tenants/{tenant_id}/imports",
        files={"artifact": ("synthetic-greenbone.xml", payload, "application/xml")},
        headers=_headers(client),
    )
    assert upload.status_code == 201, upload.text
    intake = upload.json()
    profile = client.post(
        f"/api/v1/tenants/{tenant_id}/imports/{intake['id']}/profile",
        json={"expected_version": intake["version_no"]},
        headers=_headers(client),
    )
    assert profile.status_code == 200, profile.text
    intake = _intake(client, tenant_id, str(intake["id"]))
    process = client.post(
        f"/api/v1/tenants/{tenant_id}/imports/{intake['id']}/process",
        json={"expected_version": intake["version_no"]},
        headers=_headers(client),
    )
    assert process.status_code == 200, process.text
    assert process.json()["state"] == "TECHNICAL_PREVIEW_READY"
    intake = _intake(client, tenant_id, str(intake["id"]))
    resolve = client.post(
        f"/api/v1/tenants/{tenant_id}/imports/{intake['id']}/resolve-assets",
        json={"expected_version": intake["version_no"]},
        headers=_headers(client),
    )
    assert resolve.status_code == 200, resolve.text
    return intake, resolve.json()


def test_real_flow_stabilization(database_engines: tuple[Engine, Engine], tmp_path: Path) -> None:
    app_engine, migration_engine = database_engines
    _, admin_home, admin_email = _bootstrap(migration_engine, "platform", platform_admin=True)
    _, normal_tenant, normal_email = _bootstrap(migration_engine, "normal")
    settings = get_settings().model_copy(
        update={
            "artifact_storage_dir": tmp_path / "artifacts",
            "import_act_storage_dir": tmp_path / "acts",
            "artifact_upload_max_bytes": 1024 * 1024,
        }
    )
    app.dependency_overrides[get_settings] = lambda: settings
    try:
        with _client(admin_email) as admin, _client(normal_email) as normal:
            me = admin.get("/api/v1/auth/me")
            assert me.json()["platform_admin"] is True
            normal_me = normal.get("/api/v1/auth/me")
            assert normal_me.json()["platform_admin"] is False

            listed = admin.get("/api/v1/platform/tenants")
            assert listed.status_code == 200, listed.text
            assert str(normal_tenant) in {item["id"] for item in listed.json()["items"]}
            assert admin.get(f"/api/v1/tenants/{normal_tenant}/access").status_code == 200

            created = admin.post(
                "/api/v1/platform/tenants",
                json={
                    "slug": f"created-{uuid4().hex[:12]}",
                    "display_name": "Created from platform UI",
                    "legal_name": None,
                },
                headers=_headers(admin),
            )
            assert created.status_code == 201, created.text
            target = UUID(created.json()["id"])
            assert normal.get(f"/api/v1/tenants/{target}/access").status_code == 404
            platform_access = admin.get(f"/api/v1/tenants/{target}/access")
            assert platform_access.status_code == 200, platform_access.text
            with migration_engine.connect() as connection:
                membership = connection.scalar(
                    text(
                        "SELECT count(*) FROM iam.memberships "
                        "WHERE tenant_id=:tenant_id AND principal_id=("
                        "SELECT id FROM iam.principals WHERE email_normalized=lower(:email))"
                    ),
                    {"tenant_id": target, "email": admin_email},
                )
                assert membership == 0

            catalog = admin.get(f"/api/v1/tenants/{target}/sources/catalog")
            assert catalog.status_code == 200, catalog.text
            greenbone = next(
                item
                for item in catalog.json()["items"]
                if item["source_code"] == "GREENBONE_GVM_XML"
            )
            source = admin.post(
                f"/api/v1/tenants/{target}/source-instances",
                json={
                    "source_system_id": greenbone["source_system_id"],
                    "source_contract_id": greenbone["source_contract_id"],
                    "namespace": "greenbone-e2e",
                    "display_name": "Greenbone E2E",
                },
                headers=_headers(admin),
            )
            assert source.status_code == 201, source.text
            disabled_source = admin.patch(
                f"/api/v1/tenants/{target}/source-instances/{source.json()['id']}",
                json={"status": "DISABLED", "expected_version": source.json()["version_no"]},
                headers=_headers(admin),
            )
            assert disabled_source.status_code == 200, disabled_source.text
            active_source = admin.patch(
                f"/api/v1/tenants/{target}/source-instances/{source.json()['id']}",
                json={
                    "status": "ACTIVE",
                    "expected_version": disabled_source.json()["version_no"],
                },
                headers=_headers(admin),
            )
            assert active_source.status_code == 200, active_source.text

            payload = GREENBONE.read_bytes()
            first_upload = admin.post(
                f"/api/v1/tenants/{target}/imports",
                files={"artifact": ("scan.xml", payload, "application/xml")},
                headers=_headers(admin),
            )
            assert first_upload.status_code == 201, first_upload.text
            second_upload = admin.post(
                f"/api/v1/tenants/{target}/imports",
                files={"artifact": ("same-scan.xml", payload, "application/xml")},
                headers=_headers(admin),
            )
            assert second_upload.status_code == 201, second_upload.text
            assert second_upload.json()["id"] == first_upload.json()["id"]
            assert second_upload.json()["replay"] is True

            intake, resolved = _prepare_greenbone(
                admin,
                target,
                payload.replace(b"Synthetic security scan", b"Synthetic security scan 2"),
            )
            assert resolved["counts"]["matched"] == 2
            assert resolved["counts"]["unresolved"] == 0
            after_resolution = _intake(admin, target, str(intake["id"]))
            comparison = admin.post(
                f"/api/v1/tenants/{target}/imports/{intake['id']}/historical-comparison",
                json={"expected_version": after_resolution["version_no"]},
                headers=_headers(admin),
            )
            assert comparison.status_code == 200, comparison.text
            assert comparison.json()["counts"]["new"] >= 1
            assert comparison.json()["counts"]["not_processable"] == 0
            with migration_engine.connect() as connection:
                assert (
                    connection.scalar(
                        text("SELECT count(*) FROM asset.assets WHERE tenant_id=:tenant_id"),
                        {"tenant_id": target},
                    )
                    == 2
                )

            insufficient = payload.replace(
                b'<asset asset_id="44444444-4444-4444-8444-444444444444" />', b""
            ).replace(b'<asset asset_id="66666666-6666-4666-8666-666666666666" />', b"")
            unresolved_intake, unresolved = _prepare_greenbone(admin, target, insufficient)
            assert unresolved["counts"]["unresolved"] == 2
            with migration_engine.connect() as connection:
                assert (
                    connection.scalar(
                        text("SELECT count(*) FROM asset.assets WHERE tenant_id=:tenant_id"),
                        {"tenant_id": target},
                    )
                    == 2
                )
            unresolved_current = _intake(admin, target, str(unresolved_intake["id"]))
            unresolved_comparison = admin.post(
                f"/api/v1/tenants/{target}/imports/{unresolved_intake['id']}/historical-comparison",
                json={"expected_version": unresolved_current["version_no"]},
                headers=_headers(admin),
            )
            assert unresolved_comparison.status_code == 200, unresolved_comparison.text
            expected = unresolved_comparison.json()["counts"]["not_processable"]
            evidence = admin.get(f"/api/v1/tenants/{target}/quarantine-import-records")
            assert evidence.status_code == 200, evidence.text
            assert evidence.json()["total"] == expected == 2
            assert len(evidence.json()["items"]) == expected
            assert all(
                item["origin"]["import_id"] == str(unresolved_intake["id"])
                for item in evidence.json()["items"]
            )
            assert all(item["origin"]["original_filename"] for item in evidence.json()["items"])
            record_id = evidence.json()["items"][0]["id"]
            detail = admin.get(f"/api/v1/tenants/{target}/quarantine-import-records/{record_id}")
            assert detail.status_code == 200
            assert detail.json()["raw_locator"]
            assert "normalized_payload" not in detail.json()
            protected_evidence = admin.get(
                f"/api/v1/tenants/{target}/quarantine-import-records/{record_id}/evidence"
            )
            assert protected_evidence.status_code == 200
            assert protected_evidence.headers["cache-control"] == "no-store"
            assert protected_evidence.json()["normalized_payload"]
            assert (
                normal.get(
                    f"/api/v1/tenants/{normal_tenant}/quarantine-import-records/{record_id}"
                ).status_code
                == 404
            )
            searched = admin.get(
                f"/api/v1/tenants/{target}/quarantine-import-records",
                params={"search": evidence.json()["items"][0]["source_record_id"]},
            )
            assert searched.status_code == 200 and searched.json()["total"] >= 1
            first_page = admin.get(
                f"/api/v1/tenants/{target}/quarantine-import-records",
                params={"limit": 1, "sort": "received_desc"},
            )
            assert first_page.status_code == 200
            assert first_page.json()["next_cursor"] is not None
            second_page = admin.get(
                f"/api/v1/tenants/{target}/quarantine-import-records",
                params={
                    "limit": 1,
                    "sort": "received_desc",
                    "cursor": first_page.json()["next_cursor"],
                },
            )
            assert second_page.status_code == 200
            assert second_page.json()["items"][0]["id"] != first_page.json()["items"][0]["id"]
            query_counts: list[int] = []
            for page_limit in (1, 50):
                count = 0

                def count_query(*_args: object) -> None:
                    nonlocal count
                    count += 1

                event.listen(app_engine, "before_cursor_execute", count_query)
                try:
                    assert (
                        admin.get(
                            f"/api/v1/tenants/{target}/quarantine-import-records",
                            params={"limit": page_limit},
                        ).status_code
                        == 200
                    )
                finally:
                    event.remove(app_engine, "before_cursor_execute", count_query)
                query_counts.append(count)
            assert query_counts[0] == query_counts[1]
            assert (
                admin.get(
                    f"/api/v1/tenants/{target}/quarantine-import-records",
                    params={"cursor": "incompatible"},
                ).status_code
                == 422
            )

            candidates = admin.get(
                f"/api/v1/tenants/{target}/imports/{first_upload.json()['id']}/source-candidates"
            )
            assert candidates.status_code == 200
            assert active_source.json()["id"] in {
                item["source_instance_id"] for item in candidates.json()["items"]
            }

            with migration_engine.connect() as connection:
                audit_count = connection.scalar(
                    text(
                        "SELECT count(*) FROM iam.platform_audit_events "
                        "WHERE actor_principal_id=(SELECT id FROM iam.principals "
                        "WHERE email_normalized=lower(:email))"
                    ),
                    {"email": admin_email},
                )
            assert int(audit_count or 0) >= 4
            assert admin_home != target
    finally:
        app.dependency_overrides.pop(get_settings, None)
