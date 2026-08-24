"""Integración PostgreSQL/HTTP I2-I4 para import, resolución y publicación."""

import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from tivm_core.admin.bootstrap_tenant import BootstrapArguments, InitialPassword, bootstrap
from tivm_core.core.config import get_settings
from tivm_core.main import app
from tivm_core.modules.asset_identity.models import AssetIdentifierType
from tivm_core.modules.asset_identity.service import IdentifierInput, create_asset
from tivm_core.modules.iam.http_auth import CSRF_COOKIE_NAME, SESSION_COOKIE_NAME
from tivm_core.modules.iam.passwords import hash_password
from tivm_core.modules.iam.tenant_access import begin_tenant_access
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


def _record(
    *,
    informational: bool = False,
    valid: bool = True,
    source_asset_id: str | None = "asset-source-1",
    asset_ip: str = "10.0.0.1",
) -> dict[str, object]:
    payload = _presence("PRESENT", {"summary": "preview-safe evidence"})
    reference = _presence("ABSENT")
    digest = hashlib.sha256(
        canonical_json_bytes({"payload": payload, "reference": reference})
    ).hexdigest()
    return {
        "source_record_id": _presence("PRESENT", "record-1"),
        "source_occurrence_id": _presence("PRESENT", "occurrence-1"),
        "source_asset_id": (
            _presence("PRESENT", source_asset_id)
            if source_asset_id is not None
            else _presence("ABSENT")
        ),
        "asset_identifiers": [{"type": "IP_ADDRESS", "state": "PRESENT", "value": asset_ip}],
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
    source_code: str | None = None,
):
    return client.post(
        f"/api/v1/tenants/{owner.tenant_id}/imports",
        files={"artifact": (filename, content, media_type)},
        data=({"source_code": source_code} if source_code is not None else None),
        headers=_headers(client, correlation),
    )


def _resolve(client: TestClient, owner: Owner, import_body: dict[str, object], correlation=None):
    return client.post(
        f"/api/v1/tenants/{owner.tenant_id}/imports/{import_body['id']}/resolve-assets",
        json={"expected_version": import_body["version_no"]},
        headers=_headers(client, correlation),
    )


def _publish(client: TestClient, owner: Owner, import_body: dict[str, object], correlation=None):
    return client.post(
        f"/api/v1/tenants/{owner.tenant_id}/imports/{import_body['import_id']}/publish",
        json={"expected_version": import_body["version_no"]},
        headers=_headers(client, correlation),
    )


def _unique_record(
    source_asset_id: str,
    *,
    informational: bool = False,
    include_cve: bool = True,
) -> dict[str, object]:
    suffix = uuid4().hex
    record = _record(informational=informational, source_asset_id=source_asset_id)
    record["source_record_id"] = _presence("PRESENT", f"record-{suffix}")
    record["source_occurrence_id"] = _presence("PRESENT", f"occurrence-{suffix}")
    record["plugin_id"] = _presence("PRESENT", f"plugin-{suffix}")
    if not include_cve:
        record["references"] = []
    return record


def _asset_via_service(
    app_engine: Engine,
    client: TestClient,
    owner: Owner,
    *,
    source_asset_id: str,
    source_system: str = "tivm-json-v1",
) -> UUID:
    with Session(app_engine) as session, session.begin():
        access = begin_tenant_access(
            session.connection(), client.cookies[SESSION_COOKIE_NAME], owner.tenant_id
        )
        assert access is not None
        asset = create_asset(
            session,
            access,
            display_name=f"I4 asset {source_asset_id}",
            environment=None,
            location=None,
            identifiers=(
                IdentifierInput(
                    AssetIdentifierType.SOURCE_ASSET_ID,
                    source_asset_id,
                    source_system=source_system,
                ),
            ),
            correlation_id=uuid4(),
        )
        return asset.id


def _asset_identifier(
    engine: Engine,
    owner: Owner,
    *,
    identifier_type: str,
    value: str,
    source_system: str,
    archived: bool = False,
) -> UUID:
    with engine.begin() as connection:
        asset_id = connection.scalar(text("SELECT uuidv7()"))
        connection.execute(
            text(
                "INSERT INTO asset.assets("
                "id,tenant_id,display_name,status,created_by_principal_id,"
                "updated_by_principal_id,archived_at,archived_by_principal_id,archive_reason) "
                "VALUES (:id,:tenant_id,:display_name,:status,:principal_id,:principal_id,"
                "CASE WHEN :archived THEN CURRENT_TIMESTAMP END,"
                "CASE WHEN :archived THEN :principal_id END,"
                "CASE WHEN :archived THEN 'I3 archived fixture' END)"
            ),
            {
                "id": asset_id,
                "tenant_id": owner.tenant_id,
                "display_name": f"I3 asset {asset_id}",
                "status": "ARCHIVED" if archived else "ACTIVE",
                "principal_id": owner.principal_id,
                "archived": archived,
            },
        )
        connection.execute(
            text(
                "INSERT INTO asset.asset_identifiers("
                "id,tenant_id,asset_id,source_system,identifier_type,raw_value,"
                "normalized_value,status,correlation_id,created_by_principal_id) "
                "VALUES (uuidv7(),:tenant_id,:asset_id,:source_system,:identifier_type,"
                ":value,:value,'ACTIVE',:correlation,:principal_id)"
            ),
            {
                "tenant_id": owner.tenant_id,
                "asset_id": asset_id,
                "source_system": source_system,
                "identifier_type": identifier_type,
                "value": value,
                "correlation": uuid4(),
                "principal_id": owner.principal_id,
            },
        )
    return asset_id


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
        assert (
            _upload(
                client,
                owner,
                _document([_record()]),
                source_code="GREENBONE_GVM_XML",
            ).status_code
            == 415
        )

    auditor = _create_auditor(database_engines[1], owner)
    with _client(auditor) as client:
        assert client.get(path).status_code == 200
        assert _upload(client, auditor, _document([_record()])).status_code == 403


def test_greenbone_xml_upload_stages_v2_without_preview_evidence_leakage(
    database_engines: tuple[Engine, Engine],
    import_owners: tuple[Owner, Owner],
) -> None:
    app_engine, _ = database_engines
    owner, foreign = import_owners
    fixture = Path(__file__).parent / "fixtures" / "greenbone_gvm_minimal.xml"
    with _client(owner) as client, _client(foreign) as foreign_client:
        created = _upload(
            client,
            owner,
            fixture.read_bytes(),
            filename="synthetic-report.xml",
            media_type="application/xml",
            source_code="GREENBONE_GVM_XML",
        )
        assert created.status_code == 201, created.text
        body = created.json()
        assert body["state"] == "VALIDATED"
        assert body["total_records"] == 2
        assert body["valid_records"] == 2

        records = client.get(f"/api/v1/tenants/{owner.tenant_id}/imports/{body['id']}/records")
        assert records.status_code == 200
        first = records.json()["items"][0]["preview"]
        assert first["cves"] == ["CVE-2026-10001"]
        assert first["sensitive_evidence"] is False
        assert "evidence_payload" not in first
        assert "evidence_summary_sanitized" not in first
        assert "detection_details" not in first
        assert "solution" not in first

        sources = client.get(f"/api/v1/tenants/{owner.tenant_id}/sources")
        greenbone = next(
            item for item in sources.json()["items"] if item["source_code"] == "GREENBONE_GVM_XML"
        )
        assert greenbone["namespace"] == "greenbone-gvm-default"
        assert greenbone["source_instance_id"] is not None

        asset_ids = (
            _asset_via_service(
                app_engine,
                client,
                owner,
                source_asset_id="44444444-4444-4444-8444-444444444444",
                source_system="greenbone-gvm-default",
            ),
            _asset_via_service(
                app_engine,
                client,
                owner,
                source_asset_id="66666666-6666-4666-8666-666666666666",
                source_system="greenbone-gvm-default",
            ),
        )
        resolved = _resolve(client, owner, body)
        assert resolved.status_code == 200, resolved.text
        published = _publish(client, owner, resolved.json())
        assert published.status_code == 200, published.text
        assert published.json()["current_state"] == "COMPLETED"

        report_path = f"/api/v1/tenants/{owner.tenant_id}/scanner-reports/{body['id']}"
        detail_response = client.get(report_path)
        assert detail_response.status_code == 200, detail_response.text
        detail = detail_response.json()
        assert detail["summary"]["source_code"] == "GREENBONE_GVM_XML"
        assert detail["summary"]["status"] == "COMPLETED"
        assert detail["summary"]["total_records"] == 2
        assert detail["summary"]["valid_records"] == 2
        assert detail["summary"]["published_records"] == 2
        assert detail["summary"]["resolved_assets_count"] == 2
        assert detail["summary"]["severity_counts"] == {
            "critical": 0,
            "high": 1,
            "medium": 0,
            "low": 0,
            "unknown": 0,
        }
        assert detail["summary"]["records_with_cve"] == 1
        assert detail["summary"]["records_without_cve"] == 1
        assert detail["summary"]["distinct_cve_count"] == 1
        assert detail["technical_context"]["records_with_ip"] == 2
        assert detail["technical_context"]["distinct_ip_count"] == 2
        assert detail["technical_context"]["records_with_port"] == 1
        assert detail["technical_context"]["distinct_port_count"] == 1
        assert {item["resolved_asset_id"] for item in detail["assets"]} == {
            str(item) for item in asset_ids
        }
        assert {item["preferred_display_name"] for item in detail["assets"]} == {
            "synthetic.example.test",
            "192.0.2.11",
        }
        assert "Todos los registros fueron resueltos y publicados." in detail["messages"]
        assert "No existen registros en cuarentena para este import." in detail["messages"]
        assert "Este import no generó informativos." not in detail["messages"]

        serialized = json.dumps(detail)
        for forbidden in (
            "evidence_payload",
            "evidence_summary_sanitized",
            "evidence_locator",
            "detection_details",
            "evidence_reference",
            "evidence_sha256",
        ):
            assert forbidden not in serialized

        reports = client.get(f"/api/v1/tenants/{owner.tenant_id}/scanner-reports")
        assert reports.status_code == 200
        summary = next(item for item in reports.json()["items"] if item["import_id"] == body["id"])
        assert summary["source_display_name"] == "Greenbone GVM XML"

        records = client.get(f"/api/v1/tenants/{owner.tenant_id}/imports/{body['id']}/records")
        assert {item["resolved_asset_id"] for item in records.json()["items"]} == {
            str(item) for item in asset_ids
        }
        assert (
            foreign_client.get(
                f"/api/v1/tenants/{foreign.tenant_id}/scanner-reports/{body['id']}"
            ).status_code
            == 404
        )


def test_upload_preview_replay_conflict_cancel_and_tenant_isolation(
    database_engines: tuple[Engine, Engine],
    import_owners: tuple[Owner, Owner],
    private_storage: Path,
) -> None:
    _, migration_engine = database_engines
    owner, foreign = import_owners
    correlation = uuid4()
    content = _document([_record(), _record(informational=True)], tenant_id="ignored")
    artifacts_before = set(private_storage.rglob("*.artifact"))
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
            json={"reason": "Synthetic integration cancellation"},
            headers=_headers(client),
        )
        assert cancelled.status_code == 200, cancelled.text
        assert cancelled.json()["state"] == "CANCELLED_BEFORE_PUBLISH"
        assert cancelled.json()["cancelled_records"] == 2

    files = set(private_storage.rglob("*.artifact"))
    new_files = files - artifacts_before
    assert len(new_files) == 1
    new_file = new_files.pop()
    assert new_file.read_bytes() == content
    assert new_file.name != "untrusted.json"
    with migration_engine.connect() as connection:
        artifact = connection.execute(
            text(
                "SELECT a.original_filename,a.byte_size,a.sha256,a.storage_reference "
                "FROM ingestion.ingestion_artifacts a "
                "JOIN ingestion.import_batches b "
                "ON b.tenant_id=a.tenant_id AND b.artifact_id=a.id "
                "WHERE b.tenant_id=:tenant_id AND b.id=:import_id"
            ),
            {"tenant_id": owner.tenant_id, "import_id": import_id},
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


def test_i3_strong_match_replay_conflict_and_no_canonical_publish(
    database_engines: tuple[Engine, Engine], import_owners: tuple[Owner, Owner]
) -> None:
    _, migration_engine = database_engines
    owner, _ = import_owners
    asset_id = _asset_identifier(
        migration_engine,
        owner,
        identifier_type="SOURCE_ASSET_ID",
        value="i3-strong-match",
        source_system="tivm-json-v1",
    )
    with migration_engine.connect() as connection:
        before = connection.execute(
            text(
                "SELECT "
                "(SELECT count(*) FROM finding.findings WHERE tenant_id=:tenant_id),"
                "(SELECT count(*) FROM detection.observations WHERE tenant_id=:tenant_id),"
                "(SELECT count(*) FROM knowledge.vulnerabilities)"
            ),
            {"tenant_id": owner.tenant_id},
        ).one()

    correlation = uuid4()
    with _client(owner) as client:
        created = _upload(
            client,
            owner,
            _document([_record(source_asset_id="i3-strong-match")]),
        )
        assert created.status_code == 201
        body = created.json()
        resolved = _resolve(client, owner, body, correlation)
        assert resolved.status_code == 200, resolved.text
        result = resolved.json()
        assert result["previous_state"] == "VALIDATED"
        assert result["current_state"] == "READY_TO_PUBLISH"
        assert result["counts"] == {
            "total": 1,
            "matched": 1,
            "unresolved": 0,
            "ambiguous": 0,
            "conflict": 0,
            "quarantined": 0,
            "ready": 1,
        }
        assert result["records"][0]["resolved_asset_id"] == str(asset_id)
        assert result["records"][0]["publication_state"] == "READY"

        replay = _resolve(client, owner, body, correlation)
        assert replay.status_code == 200
        assert replay.json()["replay"] is True
        conflict = client.post(
            f"/api/v1/tenants/{owner.tenant_id}/imports/{body['id']}/resolve-assets",
            json={"expected_version": int(body["version_no"]) + 1},
            headers=_headers(client, correlation),
        )
        assert conflict.status_code == 409
        preview = client.get(f"/api/v1/tenants/{owner.tenant_id}/imports/{body['id']}/records")
        assert preview.json()["items"][0]["resolution_state"] == "MATCHED"
        assert "evidence_payload" not in preview.json()["items"][0]["preview"]

    with migration_engine.connect() as connection:
        after = connection.execute(
            text(
                "SELECT "
                "(SELECT count(*) FROM finding.findings WHERE tenant_id=:tenant_id),"
                "(SELECT count(*) FROM detection.observations WHERE tenant_id=:tenant_id),"
                "(SELECT count(*) FROM knowledge.vulnerabilities)"
            ),
            {"tenant_id": owner.tenant_id},
        ).one()
        assert after == before
        events = connection.scalar(
            text(
                "SELECT count(*) FROM ingestion.events "
                "WHERE tenant_id=:tenant_id AND correlation_id=:correlation"
            ),
            {"tenant_id": owner.tenant_id, "correlation": correlation},
        )
        assert events == 3


def test_i3_unresolved_ambiguous_archived_and_cross_tenant_are_conservative(
    database_engines: tuple[Engine, Engine], import_owners: tuple[Owner, Owner]
) -> None:
    _, migration_engine = database_engines
    owner, foreign = import_owners
    weak_ip = "10.33.44.55"
    _asset_identifier(
        migration_engine,
        owner,
        identifier_type="IP_ADDRESS",
        value=weak_ip,
        source_system="MANUAL",
    )
    _asset_identifier(
        migration_engine,
        owner,
        identifier_type="IP_ADDRESS",
        value=weak_ip,
        source_system="MANUAL",
    )
    _asset_identifier(
        migration_engine,
        owner,
        identifier_type="SOURCE_ASSET_ID",
        value="i3-archived",
        source_system="tivm-json-v1",
        archived=True,
    )
    _asset_identifier(
        migration_engine,
        foreign,
        identifier_type="SOURCE_ASSET_ID",
        value="i3-foreign-only",
        source_system="tivm-json-v1",
    )

    with _client(owner) as client:
        cases = (
            (_record(source_asset_id="missing-strong"), "UNRESOLVED", "ASSET_UNRESOLVED"),
            (
                _record(source_asset_id=None, asset_ip=weak_ip),
                "AMBIGUOUS",
                "ASSET_AMBIGUOUS",
            ),
            (_record(source_asset_id="i3-archived"), "QUARANTINED", "ASSET_ARCHIVED"),
            (
                _record(source_asset_id="i3-foreign-only"),
                "UNRESOLVED",
                "ASSET_UNRESOLVED",
            ),
        )
        for record, expected_state, issue_code in cases:
            created = _upload(client, owner, _document([record]))
            body = created.json()
            resolved = _resolve(client, owner, body)
            assert resolved.status_code == 200, resolved.text
            result = resolved.json()
            assert result["current_state"] == "ASSET_RESOLUTION_COMPLETED"
            assert result["records"][0]["resolution_state"] == expected_state
            assert result["records"][0]["resolved_asset_id"] is None
            assert result["records"][0]["publication_state"] == "NOT_READY"
            issues = client.get(f"/api/v1/tenants/{owner.tenant_id}/imports/{body['id']}/issues")
            matching = [item for item in issues.json()["items"] if item["phase"] == "RESOLVE_ASSET"]
            assert [item["issue_code"] for item in matching] == [issue_code]
            assert "preview-safe evidence" not in matching[0]["safe_message"]


def test_i3_route_security_and_invalid_states(
    database_engines: tuple[Engine, Engine], import_owners: tuple[Owner, Owner]
) -> None:
    owner, foreign = import_owners
    with _client(owner) as client, _client(foreign) as foreign_client:
        created = _upload(client, owner, _document([_record(source_asset_id="missing")]))
        body = created.json()
        path = f"/api/v1/tenants/{owner.tenant_id}/imports/{body['id']}/resolve-assets"
        with TestClient(app, base_url="https://testserver") as anonymous:
            anonymous_response = anonymous.post(path, json={"expected_version": body["version_no"]})
            assert anonymous_response.status_code == 401
        assert (
            client.post(
                path,
                json={"expected_version": body["version_no"]},
                headers={"X-Correlation-ID": str(uuid4())},
            ).status_code
            == 403
        )
        assert (
            client.post(
                path,
                json={"expected_version": body["version_no"]},
                headers={
                    "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME],
                    "X-Correlation-ID": "bad",
                },
            ).status_code
            == 422
        )
        assert (
            foreign_client.post(
                path,
                json={"expected_version": body["version_no"]},
                headers=_headers(foreign_client),
            ).status_code
            == 404
        )
        stale = client.post(
            path,
            json={"expected_version": int(body["version_no"]) + 1},
            headers=_headers(client),
        )
        assert stale.status_code == 409

        cancelled = _upload(client, owner, _document([_record()])).json()
        assert (
            client.post(
                f"/api/v1/tenants/{owner.tenant_id}/imports/{cancelled['id']}/cancel",
                json={"reason": "Synthetic cancellation before asset resolution"},
                headers=_headers(client),
            ).status_code
            == 200
        )
        assert _resolve(client, owner, cancelled).status_code == 409

        failed = _upload(client, owner, b'{"format":"TIVM_JSON",').json()
        assert _resolve(client, owner, failed).status_code == 409

    auditor = _create_auditor(database_engines[1], owner)
    with _client(owner) as owner_client:
        body = _upload(owner_client, owner, _document([_record()])).json()
    with _client(auditor) as auditor_client:
        assert _resolve(auditor_client, auditor, body).status_code == 403


def test_i4_mixed_publish_replay_security_and_no_knowledge_writes(
    database_engines: tuple[Engine, Engine], import_owners: tuple[Owner, Owner]
) -> None:
    app_engine, migration_engine = database_engines
    owner, foreign = import_owners
    strong_id = f"i4-publish-{uuid4().hex}"
    with _client(owner) as client, _client(foreign) as foreign_client:
        asset_id = _asset_via_service(app_engine, client, owner, source_asset_id=strong_id)
        with migration_engine.connect() as connection:
            knowledge_before = connection.scalar(
                text("SELECT count(*) FROM knowledge.vulnerabilities")
            )
        created = _upload(
            client,
            owner,
            _document(
                [
                    _unique_record(strong_id),
                    _unique_record(f"missing-{uuid4().hex}", include_cve=False),
                ]
            ),
        )
        assert created.status_code == 201
        resolved = _resolve(client, owner, created.json())
        assert resolved.status_code == 200
        resolved_body = resolved.json()
        assert resolved_body["current_state"] == "READY_TO_PUBLISH"

        correlation = uuid4()
        published = _publish(client, owner, resolved_body, correlation)
        assert published.status_code == 200, published.text
        body = published.json()
        assert body["previous_state"] == "READY_TO_PUBLISH"
        assert body["current_state"] == "COMPLETED_WITH_QUARANTINE"
        assert body["counts"] == {
            "ready": 1,
            "published": 1,
            "not_publishable": 1,
            "quarantined": 0,
            "failed": 0,
        }
        assert body["records"][0]["publication_state"] == "PUBLISHED"
        assert body["records"][0]["final_disposition"] == "PUBLISHED"
        assert body["records"][0]["observation_id"]
        assert body["records"][0]["finding_id"]
        assert body["records"][1]["publication_state"] == "NOT_PUBLISHABLE"
        assert body["records"][1]["final_disposition"] == "UNRESOLVED_ASSET"
        assert body["records"][1]["observation_id"] is None
        assert "preview-safe evidence" not in published.text
        assert "storage_reference" not in published.text

        replay = _publish(client, owner, resolved_body, correlation)
        assert replay.status_code == 200, replay.text
        assert replay.json()["replay"] is True
        assert replay.json()["records"] == body["records"]
        conflict = client.post(
            f"/api/v1/tenants/{owner.tenant_id}/imports/{body['import_id']}/publish",
            json={"expected_version": int(resolved_body["version_no"]) + 1},
            headers=_headers(client, correlation),
        )
        assert conflict.status_code == 409
        assert _publish(client, owner, resolved_body).status_code == 409

        path = f"/api/v1/tenants/{owner.tenant_id}/imports/{body['import_id']}/publish"
        with TestClient(app, base_url="https://testserver") as anonymous:
            assert (
                anonymous.post(
                    path, json={"expected_version": resolved_body["version_no"]}
                ).status_code
                == 401
            )
        assert (
            client.post(
                path,
                json={"expected_version": resolved_body["version_no"]},
                headers={"X-Correlation-ID": str(uuid4())},
            ).status_code
            == 403
        )
        assert (
            foreign_client.post(
                path,
                json={"expected_version": resolved_body["version_no"]},
                headers=_headers(foreign_client),
            ).status_code
            == 404
        )
        assert (
            client.post(path, json={"expected_version": 0}, headers=_headers(client)).status_code
            == 422
        )

    auditor = _create_auditor(migration_engine, owner)
    with _client(auditor) as auditor_client:
        assert (
            auditor_client.post(
                path,
                json={"expected_version": resolved_body["version_no"]},
                headers=_headers(auditor_client),
            ).status_code
            == 403
        )

    with migration_engine.connect() as connection:
        canonical = connection.execute(
            text(
                "SELECT "
                "(SELECT count(*) FROM finding.findings WHERE tenant_id=:tenant_id),"
                "(SELECT count(*) FROM finding.finding_references WHERE tenant_id=:tenant_id),"
                "(SELECT count(*) FROM finding.finding_events WHERE tenant_id=:tenant_id),"
                "(SELECT count(*) FROM detection.observations WHERE tenant_id=:tenant_id)"
            ),
            {"tenant_id": owner.tenant_id},
        ).one()
        assert all(value >= 1 for value in canonical)
        assert connection.scalar(text("SELECT count(*) FROM knowledge.vulnerabilities")) == (
            knowledge_before
        )
        staging = connection.execute(
            text(
                "SELECT publication_state,final_disposition,resolved_asset_id "
                "FROM ingestion.staging_records WHERE tenant_id=:tenant_id AND batch_id=:batch_id "
                "ORDER BY record_sequence"
            ),
            {"tenant_id": owner.tenant_id, "batch_id": UUID(body["import_id"])},
        ).all()
        assert staging == [
            ("PUBLISHED", "PUBLISHED", asset_id),
            ("NOT_PUBLISHABLE", "UNRESOLVED_ASSET", None),
        ]
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM ingestion.command_receipts "
                    "WHERE tenant_id=:tenant_id AND correlation_id=:correlation "
                    "AND command_type='PUBLISH_IMPORT'"
                ),
                {"tenant_id": owner.tenant_id, "correlation": correlation},
            )
            == 1
        )
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM ingestion.events "
                    "WHERE tenant_id=:tenant_id AND correlation_id=:correlation"
                ),
                {"tenant_id": owner.tenant_id, "correlation": correlation},
            )
            == 2
        )


def test_i4_all_ready_actionable_and_informational_complete(
    database_engines: tuple[Engine, Engine], import_owners: tuple[Owner, Owner]
) -> None:
    app_engine, _ = database_engines
    owner, _ = import_owners
    strong_id = f"i4-all-ready-{uuid4().hex}"
    with _client(owner) as client:
        _asset_via_service(app_engine, client, owner, source_asset_id=strong_id)
        first = _unique_record(strong_id, include_cve=False)
        reobserved = _unique_record(strong_id, include_cve=False)
        reobserved["source_occurrence_id"] = first["source_occurrence_id"]
        created = _upload(
            client,
            owner,
            _document(
                [
                    first,
                    reobserved,
                    _unique_record(strong_id, informational=True, include_cve=False),
                ]
            ),
        ).json()
        resolved = _resolve(client, owner, created).json()
        published = _publish(client, owner, resolved)
        assert published.status_code == 200, published.text
        body = published.json()
        assert body["current_state"] == "COMPLETED"
        assert body["counts"] == {
            "ready": 3,
            "published": 3,
            "not_publishable": 0,
            "quarantined": 0,
            "failed": 0,
        }
        finding_ids = [item["finding_id"] for item in body["records"]]
        assert all(finding_ids) and finding_ids[0] == finding_ids[1]
        assert finding_ids[2] != finding_ids[0]
        actionables = client.get(f"/api/v1/tenants/{owner.tenant_id}/findings")
        informationals = client.get(f"/api/v1/tenants/{owner.tenant_id}/informational-findings")
        assert finding_ids[0] in {item["id"] for item in actionables.json()["items"]}
        assert finding_ids[2] in {item["id"] for item in informationals.json()["items"]}


def test_i4_archived_asset_quarantines_and_induced_failure_rolls_back(
    monkeypatch: pytest.MonkeyPatch,
    database_engines: tuple[Engine, Engine],
    import_owners: tuple[Owner, Owner],
) -> None:
    from tivm_core.modules.ingestion import publication_service

    app_engine, migration_engine = database_engines
    owner, _ = import_owners
    archived_strong = f"i4-archived-{uuid4().hex}"
    with _client(owner) as client:
        archived_asset = _asset_via_service(
            app_engine, client, owner, source_asset_id=archived_strong
        )
        created = _upload(client, owner, _document([_unique_record(archived_strong)])).json()
        resolved = _resolve(client, owner, created).json()
        archived = client.post(
            f"/api/v1/tenants/{owner.tenant_id}/assets/{archived_asset}/archive",
            json={"expected_version": 1, "reason": "I4 archive race"},
            headers=_headers(client),
        )
        assert archived.status_code == 200
        publication = _publish(client, owner, resolved)
        assert publication.status_code == 200
        assert publication.json()["current_state"] == "COMPLETED_WITH_QUARANTINE"
        assert publication.json()["records"][0]["finding_id"] is None
        assert publication.json()["records"][0]["final_disposition"] == "QUARANTINED"

        rollback_strong = f"i4-rollback-{uuid4().hex}"
        _asset_via_service(app_engine, client, owner, source_asset_id=rollback_strong)
        rollback_created = _upload(
            client,
            owner,
            _document(
                [
                    _unique_record(rollback_strong),
                    _unique_record(rollback_strong, include_cve=False),
                ]
            ),
        ).json()
        rollback_resolved = _resolve(client, owner, rollback_created).json()
        with migration_engine.connect() as connection:
            before = connection.scalar(
                text("SELECT count(*) FROM detection.observations WHERE tenant_id=:tenant_id"),
                {"tenant_id": owner.tenant_id},
            )

        original_publish = publication_service.publish_observation
        calls = 0

        def fail_second(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise publication_service.FindingConflict("induced rollback")
            return original_publish(*args, **kwargs)

        monkeypatch.setattr(publication_service, "publish_observation", fail_second)
        failed = _publish(client, owner, rollback_resolved)
        assert failed.status_code == 409
        detail = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/imports/{rollback_resolved['import_id']}"
        )
        assert detail.json()["state"] == "READY_TO_PUBLISH"
        with migration_engine.connect() as connection:
            assert (
                connection.scalar(
                    text("SELECT count(*) FROM detection.observations WHERE tenant_id=:tenant_id"),
                    {"tenant_id": owner.tenant_id},
                )
                == before
            )


def test_i4_concurrent_publish_same_batch_does_not_duplicate(
    database_engines: tuple[Engine, Engine], import_owners: tuple[Owner, Owner]
) -> None:
    app_engine, migration_engine = database_engines
    owner, _ = import_owners
    strong_id = f"i4-concurrent-{uuid4().hex}"
    with _client(owner) as client:
        _asset_via_service(app_engine, client, owner, source_asset_id=strong_id)
        created = _upload(
            client, owner, _document([_unique_record(strong_id, include_cve=False)])
        ).json()
        resolved = _resolve(client, owner, created).json()

    def publish_once() -> int:
        with _client(owner) as concurrent_client:
            return _publish(concurrent_client, owner, resolved).status_code

    with ThreadPoolExecutor(max_workers=2) as executor:
        statuses = sorted(executor.map(lambda _item: publish_once(), range(2)))
    assert statuses == [200, 409]

    with migration_engine.connect() as connection:
        staging_ids = connection.scalars(
            text(
                "SELECT id FROM ingestion.staging_records "
                "WHERE tenant_id=:tenant_id AND batch_id=:batch_id"
            ),
            {"tenant_id": owner.tenant_id, "batch_id": UUID(resolved["import_id"])},
        ).all()
        assert len(staging_ids) == 1
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM detection.observations "
                    "WHERE tenant_id=:tenant_id AND correlation_id=:record_id"
                ),
                {"tenant_id": owner.tenant_id, "record_id": staging_ids[0]},
            )
            == 1
        )
