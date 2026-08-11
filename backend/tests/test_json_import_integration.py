"""Integración PostgreSQL/HTTP I2 para JSON TIVM v1 y preview seguro."""

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from tivm_core.admin.bootstrap_tenant import BootstrapArguments, InitialPassword, bootstrap
from tivm_core.core.config import get_settings
from tivm_core.main import app
from tivm_core.modules.iam.http_auth import CSRF_COOKIE_NAME
from tivm_core.modules.iam.passwords import hash_password
from tivm_core.modules.ingestion.fingerprints import canonical_json_bytes

pytestmark = pytest.mark.integration
PASSWORD = "correct horse battery staple"


@dataclass(frozen=True)
class Owner:
    tenant_id: UUID
    principal_id: UUID
    email: str


def _owner(engine: Engine, label: str) -> Owner:
    suffix = uuid4().hex[:12]
    with engine.begin() as connection:
        principal_id, tenant_id = connection.execute(text("SELECT uuidv7(),uuidv7()")).one()
        email = f"json-import-{label}-{suffix}@example.test"
        bootstrap(
            connection,
            BootstrapArguments(
                operation_id=uuid4(),
                principal_id=principal_id,
                principal_email=email,
                principal_display_name=f"JSON import {label}",
                tenant_id=tenant_id,
                tenant_slug=f"json-import-{label}-{suffix}",
                tenant_display_name=f"JSON import {label}",
                tenant_legal_name=None,
                reason="I2 JSON import integration",
            ),
            InitialPassword(PASSWORD),
        )
    return Owner(tenant_id, principal_id, email)


@pytest.fixture(scope="module")
def import_owners(database_engines: tuple[Engine, Engine]) -> tuple[Owner, Owner]:
    return _owner(database_engines[1], "a"), _owner(database_engines[1], "b")


@pytest.fixture(scope="module", autouse=True)
def private_storage(tmp_path_factory: pytest.TempPathFactory):
    settings = get_settings().model_copy(
        update={
            "artifact_storage_dir": tmp_path_factory.mktemp("i2-artifacts"),
            "artifact_upload_max_bytes": 4096,
        }
    )
    app.dependency_overrides[get_settings] = lambda: settings
    yield settings.artifact_storage_dir
    app.dependency_overrides.pop(get_settings, None)


def _client(owner: Owner) -> TestClient:
    client = TestClient(app, base_url="https://testserver")
    response = client.post("/api/v1/auth/login", json={"email": owner.email, "password": PASSWORD})
    assert response.status_code == 204
    return client


def _presence(state: str, value: object | None = None) -> dict[str, object]:
    result: dict[str, object] = {"state": state}
    if state == "PRESENT":
        result["value"] = value
    return result


def _record(*, informational: bool = False, valid: bool = True) -> dict[str, object]:
    payload = _presence("PRESENT", {"summary": "preview-safe evidence"})
    reference = _presence("ABSENT")
    digest = hashlib.sha256(
        canonical_json_bytes({"payload": payload, "reference": reference})
    ).hexdigest()
    return {
        "source_record_id": _presence("PRESENT", "record-1"),
        "source_occurrence_id": _presence("PRESENT", "occurrence-1"),
        "source_asset_id": _presence("PRESENT", "asset-source-1"),
        "asset_identifiers": [{"type": "IP_ADDRESS", "state": "PRESENT", "value": "10.0.0.1"}],
        "title": _presence("PRESENT", "Informational banner" if informational else "Issue"),
        "plugin_namespace": _presence("PRESENT", "TIVM"),
        "plugin_id": _presence("PRESENT", "plugin-1"),
        "reported_severity": _presence("PRESENT", "info" if informational else "medium"),
        "finding_type": "INFORMATIONAL" if informational else "ACTIONABLE",
        "technical_severity": None if informational else "MEDIUM",
        "references": [{"type": "CVE", "value": "CVE-invalid" if not valid else "CVE-2026-12345"}],
        "observed_at": _presence("PRESENT", "2026-08-11T12:00:00Z"),
        "evidence": {"payload": payload, "reference": reference, "sha256": digest},
        "raw_locator": {"row": 1},
    }


def _document(records: list[object], **extra: object) -> bytes:
    return json.dumps({"format": "TIVM_JSON", "version": 1, "records": records, **extra}).encode()


def _headers(client: TestClient, correlation: UUID | None = None) -> dict[str, str]:
    return {
        "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME],
        "X-Correlation-ID": str(correlation or uuid4()),
    }


def _upload(
    client: TestClient,
    owner: Owner,
    content: bytes,
    *,
    correlation: UUID | None = None,
    filename: str = "payload.json",
    media_type: str = "application/json",
):
    return client.post(
        f"/api/v1/tenants/{owner.tenant_id}/imports",
        files={"artifact": (filename, content, media_type)},
        headers=_headers(client, correlation),
    )


def _create_auditor(engine: Engine, owner: Owner) -> Owner:
    suffix = uuid4().hex[:12]
    email = f"json-import-auditor-{suffix}@example.test"
    with engine.begin() as connection:
        principal_id = connection.scalar(text("SELECT uuidv7()"))
        connection.execute(
            text(
                "INSERT INTO iam.principals(id,email,display_name) "
                "VALUES (:id,:email,'JSON import auditor')"
            ),
            {"id": principal_id, "email": email},
        )
        connection.execute(
            text(
                "INSERT INTO iam.password_credentials(principal_id,password_hash) "
                "VALUES (:id,:password_hash)"
            ),
            {"id": principal_id, "password_hash": hash_password(PASSWORD)},
        )
        invited = (
            connection.execute(
                text(
                    "SELECT * FROM iam.internal_invite_membership("
                    ":tenant_id,:principal_id,:actor_id,'SYSTEM','I2 auditor',:correlation)"
                ),
                {
                    "tenant_id": owner.tenant_id,
                    "principal_id": principal_id,
                    "actor_id": owner.principal_id,
                    "correlation": uuid4(),
                },
            )
            .mappings()
            .one()
        )
        active = (
            connection.execute(
                text(
                    "SELECT * FROM iam.internal_activate_membership("
                    ":tenant_id,:principal_id,:membership_id,:version,:actor_id,"
                    "'SYSTEM','I2 auditor',:correlation)"
                ),
                {
                    "tenant_id": owner.tenant_id,
                    "principal_id": principal_id,
                    "membership_id": invited["membership_id"],
                    "version": invited["version_no"],
                    "actor_id": owner.principal_id,
                    "correlation": uuid4(),
                },
            )
            .mappings()
            .one()
        )
        role_id = connection.scalar(
            text("SELECT id FROM iam.tenant_roles WHERE tenant_id=:tenant_id AND code='AUDITOR'"),
            {"tenant_id": owner.tenant_id},
        )
        connection.execute(
            text(
                "SELECT * FROM iam.internal_assign_membership_role("
                ":tenant_id,:principal_id,:membership_id,:role_id,:version,:actor_id,"
                "'SYSTEM','I2 auditor',:correlation)"
            ),
            {
                "tenant_id": owner.tenant_id,
                "principal_id": principal_id,
                "membership_id": invited["membership_id"],
                "role_id": role_id,
                "version": active["version_no"],
                "actor_id": owner.principal_id,
                "correlation": uuid4(),
            },
        )
    return Owner(owner.tenant_id, principal_id, email)


def test_auth_capability_csrf_correlation_and_type_boundaries(
    database_engines: tuple[Engine, Engine], import_owners: tuple[Owner, Owner]
) -> None:
    owner, _ = import_owners
    path = f"/api/v1/tenants/{owner.tenant_id}/imports"
    with TestClient(app, base_url="https://testserver") as anonymous:
        assert anonymous.get(path).status_code == 401

    with _client(owner) as client:
        no_csrf = client.post(
            path,
            files={"artifact": ("payload.json", _document([_record()]), "application/json")},
            headers={"X-Correlation-ID": str(uuid4())},
        )
        assert no_csrf.status_code == 403
        invalid_correlation = client.post(
            path,
            files={"artifact": ("payload.json", _document([_record()]), "application/json")},
            headers={"X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME], "X-Correlation-ID": "bad"},
        )
        assert invalid_correlation.status_code == 422
        for filename, media, content in (
            ("findings.csv", "text/csv", b"a,b"),
            ("findings.xlsx", "application/vnd.ms-excel", b"PK\x03\x04"),
            ("findings.xml", "application/xml", b"<report/>"),
        ):
            assert (
                _upload(client, owner, content, filename=filename, media_type=media).status_code
                == 415
            )
        assert _upload(client, owner, b"{" + b"x" * 4096).status_code == 413

    auditor = _create_auditor(database_engines[1], owner)
    with _client(auditor) as client:
        assert client.get(path).status_code == 200
        assert _upload(client, auditor, _document([_record()])).status_code == 403


def test_upload_preview_replay_conflict_cancel_and_tenant_isolation(
    database_engines: tuple[Engine, Engine],
    import_owners: tuple[Owner, Owner],
    private_storage: Path,
) -> None:
    _, migration_engine = database_engines
    owner, foreign = import_owners
    correlation = uuid4()
    content = _document([_record(), _record(informational=True)], tenant_id="ignored")
    with _client(owner) as client, _client(foreign) as foreign_client:
        sources = client.get(f"/api/v1/tenants/{owner.tenant_id}/sources")
        assert sources.status_code == 200
        assert sources.json()["items"][0]["source_code"] == "TIVM_JSON"
        assert sources.json()["items"][0]["source_instance_id"] is None

        created = _upload(
            client,
            owner,
            content,
            correlation=correlation,
            filename="../../untrusted.json",
        )
        assert created.status_code == 201, created.text
        body = created.json()
        import_id = UUID(body["id"])
        assert body["state"] == "VALIDATED"
        assert body["total_records"] == body["valid_records"] == 2
        assert body["invalid_records"] == 0
        assert "storage_reference" not in body and "artifact" not in body
        provisioned_sources = client.get(f"/api/v1/tenants/{owner.tenant_id}/sources")
        assert provisioned_sources.json()["items"][0]["source_instance_id"] is not None
        assert provisioned_sources.json()["items"][0]["namespace"] == "tivm-json-v1"

        replay = _upload(client, owner, content, correlation=correlation)
        assert replay.status_code == 201
        assert replay.json()["id"] == str(import_id) and replay.json()["replay"] is True
        conflict = _upload(
            client, owner, _document([_record(valid=False)]), correlation=correlation
        )
        assert conflict.status_code == 409

        listing = client.get(f"/api/v1/tenants/{owner.tenant_id}/imports")
        assert listing.status_code == 200
        assert str(import_id) in {item["id"] for item in listing.json()["items"]}
        records = client.get(f"/api/v1/tenants/{owner.tenant_id}/imports/{import_id}/records")
        assert records.status_code == 200
        assert len(records.json()["items"]) == 2
        assert all("evidence_payload" not in item["preview"] for item in records.json()["items"])
        issues = client.get(f"/api/v1/tenants/{owner.tenant_id}/imports/{import_id}/issues")
        assert issues.status_code == 200
        assert "TENANT_AUTHORITY_IGNORED" in {item["issue_code"] for item in issues.json()["items"]}

        assert (
            foreign_client.get(
                f"/api/v1/tenants/{foreign.tenant_id}/imports/{import_id}"
            ).status_code
            == 404
        )
        assert (
            foreign_client.get(f"/api/v1/tenants/{owner.tenant_id}/imports/{import_id}").status_code
            == 404
        )

        cancelled = client.post(
            f"/api/v1/tenants/{owner.tenant_id}/imports/{import_id}/cancel",
            headers=_headers(client),
        )
        assert cancelled.status_code == 200, cancelled.text
        assert cancelled.json()["state"] == "CANCELLED_BEFORE_PUBLISH"
        assert cancelled.json()["cancelled_records"] == 2

    files = tuple(private_storage.rglob("*.artifact"))
    assert len(files) == 1
    assert files[0].read_bytes() == content
    assert files[0].name != "untrusted.json"
    with migration_engine.connect() as connection:
        artifact = connection.execute(
            text(
                "SELECT original_filename,byte_size,sha256,storage_reference "
                "FROM ingestion.ingestion_artifacts "
                "WHERE tenant_id=:tenant_id"
            ),
            {"tenant_id": owner.tenant_id},
        ).one()
        assert artifact.original_filename == "untrusted.json"
        assert artifact.byte_size == len(content)
        assert artifact.sha256 == hashlib.sha256(content).digest()
        assert not artifact.storage_reference.startswith("/")
        columns = {
            row.column_name
            for row in connection.execute(
                text(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema='ingestion' AND table_name='ingestion_artifacts'"
                )
            )
        }
        assert "bytes" not in columns and "content" not in columns


def test_invalid_record_and_structural_json_remain_auditable(
    import_owners: tuple[Owner, Owner],
) -> None:
    owner, _ = import_owners
    with _client(owner) as client:
        row_invalid = _upload(client, owner, _document([_record(valid=False)]))
        assert row_invalid.status_code == 201
        row_body = row_invalid.json()
        assert row_body["state"] == "VALIDATED"
        assert row_body["invalid_records"] == 1
        row_issues = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/imports/{row_body['id']}/issues"
        )
        assert "INVALID_CVE" in {item["issue_code"] for item in row_issues.json()["items"]}

        malformed = _upload(client, owner, b'{"format":"TIVM_JSON",')
        assert malformed.status_code == 201
        malformed_body = malformed.json()
        assert malformed_body["state"] == "FAILED_BEFORE_PUBLISH"
        assert malformed_body["last_error_code"] == "INVALID_JSON"
        issues = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/imports/{malformed_body['id']}/issues"
        )
        assert issues.status_code == 200
        assert issues.json()["items"][0]["issue_code"] == "INVALID_JSON"
