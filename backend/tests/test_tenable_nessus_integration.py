"""Flujo PostgreSQL/HTTP focalizado del contrato Tenable/Nessus CSV."""

from __future__ import annotations

import csv
import io
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from tivm_core.admin.bootstrap_tenant import BootstrapArguments, InitialPassword, bootstrap
from tivm_core.core.config import get_settings
from tivm_core.main import app
from tivm_core.modules.iam.http_auth import CSRF_COOKIE_NAME

pytestmark = pytest.mark.integration
PASSWORD = "correct horse battery staple"
HEADER = (
    "Plugin ID",
    "CVE",
    "Risk",
    "Host",
    "Protocol",
    "Port",
    "Name",
    "Synopsis",
    "Description",
    "Solution",
    "Plugin Output",
    "Risk Factor",
)


def _row(*, host: str = "host-a.example.test", path: str = "/private/a") -> dict[str, str]:
    return {
        "Plugin ID": "209652",
        "CVE": "CVE-2024-38819",
        "Risk": "High",
        "Host": host,
        "Protocol": "tcp",
        "Port": "0",
        "Name": "Synthetic Tenable finding",
        "Synopsis": "A bounded synopsis.",
        "Description": "A bounded description.",
        "Solution": "Apply the vendor fix.",
        "Plugin Output": (f"Path : {path}\nInstalled version : 1.0\nFixed version : 2.0"),
        "Risk Factor": "Medium",
    }


def _csv(*rows: dict[str, str]) -> bytes:
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=HEADER, lineterminator="\r\n")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue().encode()


def _owner(engine: Engine) -> tuple[UUID, str]:
    suffix = uuid4().hex[:12]
    with engine.begin() as connection:
        principal_id, tenant_id = connection.execute(text("SELECT uuidv7(),uuidv7()")).one()
        email = f"tenable-adapter-{suffix}@example.test"
        bootstrap(
            connection,
            BootstrapArguments(
                operation_id=uuid4(),
                principal_id=principal_id,
                principal_email=email,
                principal_display_name="Tenable adapter test",
                tenant_id=tenant_id,
                tenant_slug=f"tenable-adapter-{suffix}",
                tenant_display_name="Tenable adapter test",
                tenant_legal_name=None,
                reason="Focused Tenable adapter integration",
            ),
            InitialPassword(PASSWORD),
        )
    return tenant_id, email


def _headers(client: TestClient) -> dict[str, str]:
    return {
        "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME],
        "X-Correlation-ID": str(uuid4()),
    }


def _intake(client: TestClient, tenant_id: UUID, import_id: str) -> dict[str, object]:
    response = client.get(f"/api/v1/tenants/{tenant_id}/imports/{import_id}/intake")
    assert response.status_code == 200, response.text
    return response.json()


def test_tenable_csv_creates_assets_and_compares_evidence_variants(
    database_engines: tuple[Engine, Engine], tmp_path: Path
) -> None:
    _, migration_engine = database_engines
    tenant_id, email = _owner(migration_engine)
    settings = get_settings().model_copy(
        update={
            "artifact_storage_dir": tmp_path / "tenable-artifacts",
            "artifact_upload_max_bytes": 1024 * 1024,
        }
    )
    app.dependency_overrides[get_settings] = lambda: settings
    same = _row()
    content = _csv(same, same, _row(path="/private/b"), _row(host="host-b.example.test"))

    try:
        with TestClient(app, base_url="https://testserver") as client:
            login = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
            assert login.status_code == 204
            uploaded = client.post(
                f"/api/v1/tenants/{tenant_id}/imports",
                files={"artifact": ("nessus.csv", content, "text/csv")},
                headers=_headers(client),
            )
            assert uploaded.status_code == 201, uploaded.text
            batch = uploaded.json()
            assert batch["state"] == "AWAITING_SOURCE_SELECTION"

            candidates = client.get(
                f"/api/v1/tenants/{tenant_id}/imports/{batch['id']}/source-candidates"
            )
            assert candidates.status_code == 200, candidates.text
            assert candidates.json()["detected_source_code"] == "TENABLE_NESSUS_CSV"
            assert candidates.json()["items"] == []

            selected = client.post(
                f"/api/v1/tenants/{tenant_id}/imports/{batch['id']}/source-instance",
                json={"expected_version": batch["version_no"]},
                headers=_headers(client),
            )
            assert selected.status_code == 200, selected.text
            assert selected.json()["id"] == batch["id"]
            assert selected.json()["state"] == "STORED"

            batch = _intake(client, tenant_id, batch["id"])
            profiled = client.post(
                f"/api/v1/tenants/{tenant_id}/imports/{batch['id']}/profile",
                json={"expected_version": batch["version_no"]},
                headers=_headers(client),
            )
            assert profiled.status_code == 200, profiled.text
            assert profiled.json()["record_count"] == 4

            batch = _intake(client, tenant_id, batch["id"])
            processed = client.post(
                f"/api/v1/tenants/{tenant_id}/imports/{batch['id']}/process",
                json={"expected_version": batch["version_no"]},
                headers=_headers(client),
            )
            assert processed.status_code == 200, processed.text
            assert processed.json()["state"] == "TECHNICAL_PREVIEW_READY"

            batch = _intake(client, tenant_id, batch["id"])
            resolved = client.post(
                f"/api/v1/tenants/{tenant_id}/imports/{batch['id']}/resolve-assets",
                json={"expected_version": batch["version_no"]},
                headers=_headers(client),
            )
            assert resolved.status_code == 200, resolved.text
            assert resolved.json()["counts"] == {
                "total": 4,
                "matched": 4,
                "unresolved": 0,
                "ambiguous": 0,
                "conflict": 0,
                "quarantined": 0,
                "ready": 4,
            }

            compared = client.post(
                f"/api/v1/tenants/{tenant_id}/imports/{batch['id']}/historical-comparison",
                json={"expected_version": resolved.json()["version_no"]},
                headers=_headers(client),
            )
            assert compared.status_code == 200, compared.text
            assert compared.json()["counts"] == {
                "total": 4,
                "new": 2,
                "reobserved": 0,
                "evidence_variant": 1,
                "duplicate": 1,
                "rejected": 0,
                "not_processable": 0,
                "informational": 0,
                "matched_assets": 2,
                "unmatched_assets": 0,
                "warnings": 5,
            }

        with migration_engine.connect() as connection:
            assert (
                connection.scalar(
                    text("SELECT count(*) FROM asset.assets WHERE tenant_id=:tenant_id"),
                    {"tenant_id": tenant_id},
                )
                == 2
            )
    finally:
        app.dependency_overrides.pop(get_settings, None)
