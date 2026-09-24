"""Integración PostgreSQL/HTTP/E2E del fundamento de activos."""

import hashlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from alembic.config import Config
from alembic.migration import MigrationContext
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy.orm import Session

from alembic import command
from tivm_core.admin.bootstrap_tenant import (
    BootstrapArguments,
    InitialPassword,
    bootstrap,
)
from tivm_core.main import app
from tivm_core.modules.asset_identity import service
from tivm_core.modules.asset_identity.models import AssetIdentifierType
from tivm_core.modules.iam.http_auth import CSRF_COOKIE_NAME, SESSION_COOKIE_NAME
from tivm_core.modules.iam.passwords import hash_password
from tivm_core.modules.iam.tenant_access import begin_tenant_access
from tivm_core.modules.vulnerability_management.models import FindingType, TechnicalSeverity
from tivm_core.modules.vulnerability_management.service import ObservationInput, publish_observation

pytestmark = pytest.mark.integration
PASSWORD = "correct horse battery staple"


@dataclass(frozen=True, slots=True)
class TenantOwner:
    tenant_id: UUID
    principal_id: UUID
    email: str


def _uuidv7(connection: object) -> UUID:
    return connection.scalar(text("SELECT uuidv7()"))  # type: ignore[attr-defined, no-any-return]


def _bootstrap_owner(migration_engine: Engine, label: str) -> TenantOwner:
    suffix = uuid4().hex[:16]
    email = f"asset-{label}-{suffix}@example.test"
    with migration_engine.begin() as connection:
        principal_id = _uuidv7(connection)
        tenant_id = _uuidv7(connection)
        bootstrap(
            connection,
            BootstrapArguments(
                operation_id=uuid4(),
                principal_id=principal_id,
                principal_email=email,
                principal_display_name=f"Asset {label} owner",
                tenant_id=tenant_id,
                tenant_slug=f"asset-{label}-{suffix}",
                tenant_display_name=f"Asset tenant {label}",
                tenant_legal_name=None,
                reason="Asset integration tenant",
            ),
            InitialPassword(PASSWORD),
        )
    return TenantOwner(tenant_id, principal_id, email)


@pytest.fixture(scope="module")
def asset_tenants(database_engines: tuple[Engine, Engine]) -> tuple[TenantOwner, TenantOwner]:
    _, migration_engine = database_engines
    return _bootstrap_owner(migration_engine, "a"), _bootstrap_owner(migration_engine, "b")


def _client(owner: TenantOwner) -> TestClient:
    client = TestClient(app, base_url="https://testserver")
    response = client.post(
        "/api/v1/auth/login",
        json={"email": owner.email, "password": PASSWORD},
    )
    assert response.status_code == 204
    return client


def _csrf(client: TestClient) -> dict[str, str]:
    return {"X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME]}


def _create_http_asset(
    client: TestClient,
    tenant_id: UUID,
    *,
    correlation_id: UUID | None = None,
    display_name: str = "Host One",
) -> tuple[UUID, UUID, dict[str, object]]:
    correlation = correlation_id or uuid4()
    payload: dict[str, object] = {
        "display_name": display_name,
        "environment": "production",
        "location": "quito",
        "identifiers": [
            {"identifier_type": "HOSTNAME", "value": "HOST-01."},
            {"identifier_type": "IP_ADDRESS", "value": "2001:0db8::1"},
        ],
    }
    response = client.post(
        f"/api/v1/tenants/{tenant_id}/assets",
        json=payload,
        headers={**_csrf(client), "X-Correlation-ID": str(correlation)},
    )
    assert response.status_code == 201, response.text
    return UUID(response.json()["id"]), correlation, payload


def test_owner_e2e_create_replay_events_search_and_idor(
    database_engines: tuple[Engine, Engine],
    asset_tenants: tuple[TenantOwner, TenantOwner],
) -> None:
    _, migration_engine = database_engines
    owner_a, owner_b = asset_tenants
    with _client(owner_a) as client_a, _client(owner_b) as client_b:
        asset_id, correlation, payload = _create_http_asset(client_a, owner_a.tenant_id)

        replay = client_a.post(
            f"/api/v1/tenants/{owner_a.tenant_id}/assets",
            json=payload,
            headers={**_csrf(client_a), "X-Correlation-ID": str(correlation)},
        )
        assert replay.status_code == 201
        assert replay.json()["id"] == str(asset_id)
        assert replay.json()["version_no"] == 1

        conflict_payload = {**payload, "display_name": "Different Host"}
        conflict = client_a.post(
            f"/api/v1/tenants/{owner_a.tenant_id}/assets",
            json=conflict_payload,
            headers={**_csrf(client_a), "X-Correlation-ID": str(correlation)},
        )
        assert conflict.status_code == 409

        listing = client_a.get(
            f"/api/v1/tenants/{owner_a.tenant_id}/assets",
            params={"search": "2001:db8::1"},
        )
        assert listing.status_code == 200
        assert [item["id"] for item in listing.json()["items"]] == [str(asset_id)]
        detail = client_a.get(f"/api/v1/tenants/{owner_a.tenant_id}/assets/{asset_id}")
        assert detail.status_code == 200
        assert [item["normalized_value"] for item in detail.json()["identifiers"]] == [
            "host-01",
            "2001:db8::1",
        ]

        duplicate_id, _, _ = _create_http_asset(
            client_a,
            owner_a.tenant_id,
            display_name=payload["display_name"],  # type: ignore[arg-type]
        )
        assert duplicate_id != asset_id
        first_page = client_a.get(
            f"/api/v1/tenants/{owner_a.tenant_id}/assets", params={"limit": 1}
        )
        assert first_page.status_code == 200
        assert len(first_page.json()["items"]) == 1
        assert first_page.json()["next_cursor"] is not None
        second_page = client_a.get(
            f"/api/v1/tenants/{owner_a.tenant_id}/assets",
            params={"limit": 1, "cursor": first_page.json()["next_cursor"]},
        )
        assert second_page.status_code == 200
        assert {
            first_page.json()["items"][0]["id"],
            second_page.json()["items"][0]["id"],
        } == {str(asset_id), str(duplicate_id)}

        assert (
            client_b.get(f"/api/v1/tenants/{owner_b.tenant_id}/assets/{asset_id}").status_code
            == 404
        )
        assert (
            client_b.get(f"/api/v1/tenants/{owner_a.tenant_id}/assets/{asset_id}").status_code
            == 404
        )

    with migration_engine.connect() as connection:
        events = connection.execute(
            text(
                "SELECT event_type,event_sequence FROM asset.asset_events "
                "WHERE tenant_id=:tenant_id AND correlation_id=:correlation "
                "ORDER BY event_sequence"
            ),
            {"tenant_id": owner_a.tenant_id, "correlation": correlation},
        ).all()
        receipt_count = connection.scalar(
            text(
                "SELECT count(*) FROM asset.asset_command_receipts "
                "WHERE tenant_id=:tenant_id AND correlation_id=:correlation"
            ),
            {"tenant_id": owner_a.tenant_id, "correlation": correlation},
        )
    assert events == [
        ("ASSET_CREATED", 1),
        ("ASSET_IDENTIFIER_ATTACHED", 2),
        ("ASSET_IDENTIFIER_ATTACHED", 3),
    ]
    assert receipt_count == 1


def test_context_criticality_archive_restore_and_stale_version(
    database_engines: tuple[Engine, Engine],
    asset_tenants: tuple[TenantOwner, TenantOwner],
) -> None:
    _, migration_engine = database_engines
    owner, _ = asset_tenants
    with _client(owner) as client:
        asset_id, _, _ = _create_http_asset(client, owner.tenant_id, display_name="Lifecycle Host")
        stale_correlation = uuid4()
        stale = client.patch(
            f"/api/v1/tenants/{owner.tenant_id}/assets/{asset_id}",
            json={"expected_version": 99, "environment": "test"},
            headers={**_csrf(client), "X-Correlation-ID": str(stale_correlation)},
        )
        assert stale.status_code == 409

        update = client.patch(
            f"/api/v1/tenants/{owner.tenant_id}/assets/{asset_id}",
            json={"expected_version": 1, "environment": "test", "location": None},
            headers={**_csrf(client), "X-Correlation-ID": str(uuid4())},
        )
        assert update.status_code == 200
        assert (update.json()["version_no"], update.json()["location"]) == (2, None)

        classified = client.patch(
            f"/api/v1/tenants/{owner.tenant_id}/assets/{asset_id}/criticality",
            json={
                "expected_version": 2,
                "confidentiality": 4,
                "integrity": 2,
                "availability": 3,
            },
            headers={**_csrf(client), "X-Correlation-ID": str(uuid4())},
        )
        assert classified.status_code == 200
        assert classified.json()["criticality_level"] == 4

        unknown = client.patch(
            f"/api/v1/tenants/{owner.tenant_id}/assets/{asset_id}/criticality",
            json={
                "expected_version": 3,
                "confidentiality": None,
                "integrity": None,
                "availability": None,
            },
            headers={**_csrf(client), "X-Correlation-ID": str(uuid4())},
        )
        assert unknown.status_code == 200
        assert unknown.json()["criticality_level"] is None

        archived = client.post(
            f"/api/v1/tenants/{owner.tenant_id}/assets/{asset_id}/archive",
            json={"expected_version": 4, "reason": "Retired host"},
            headers={**_csrf(client), "X-Correlation-ID": str(uuid4())},
        )
        assert archived.status_code == 200
        assert archived.json()["status"] == "ARCHIVED"
        default_list = client.get(f"/api/v1/tenants/{owner.tenant_id}/assets")
        assert str(asset_id) not in {item["id"] for item in default_list.json()["items"]}
        assert client.get(f"/api/v1/tenants/{owner.tenant_id}/assets/{asset_id}").status_code == 200

        restored = client.post(
            f"/api/v1/tenants/{owner.tenant_id}/assets/{asset_id}/restore",
            json={"expected_version": 5, "reason": "Returned to service"},
            headers={**_csrf(client), "X-Correlation-ID": str(uuid4())},
        )
        assert restored.status_code == 200
        assert restored.json()["status"] == "ACTIVE"

    with migration_engine.connect() as connection:
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM asset.asset_command_receipts "
                    "WHERE tenant_id=:tenant_id AND correlation_id=:correlation"
                ),
                {"tenant_id": owner.tenant_id, "correlation": stale_correlation},
            )
            == 0
        )


def _create_auditor(migration_engine: Engine, owner: TenantOwner) -> str:
    suffix = uuid4().hex[:16]
    email = f"asset-auditor-{suffix}@example.test"
    with migration_engine.begin() as connection:
        principal_id = _uuidv7(connection)
        connection.execute(
            text(
                "INSERT INTO iam.principals(id,email,display_name) "
                "VALUES (:id,:email,'Asset auditor')"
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
        invite = (
            connection.execute(
                text(
                    "SELECT * FROM iam.internal_invite_membership("
                    ":tenant_id,:principal_id,:actor_id,'SYSTEM','asset auditor',:correlation)"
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
        activate = (
            connection.execute(
                text(
                    "SELECT * FROM iam.internal_activate_membership("
                    ":tenant_id,:principal_id,:membership_id,:version,:actor_id,"
                    "'SYSTEM','asset auditor',:correlation)"
                ),
                {
                    "tenant_id": owner.tenant_id,
                    "principal_id": principal_id,
                    "membership_id": invite["membership_id"],
                    "version": invite["version_no"],
                    "actor_id": owner.principal_id,
                    "correlation": uuid4(),
                },
            )
            .mappings()
            .one()
        )
        auditor_role_id = connection.scalar(
            text("SELECT id FROM iam.tenant_roles WHERE tenant_id=:tenant_id AND code='AUDITOR'"),
            {"tenant_id": owner.tenant_id},
        )
        connection.execute(
            text(
                "SELECT * FROM iam.internal_assign_membership_role("
                ":tenant_id,:principal_id,:membership_id,:role_id,:version,"
                ":actor_id,'SYSTEM','asset auditor',:correlation)"
            ),
            {
                "tenant_id": owner.tenant_id,
                "principal_id": principal_id,
                "membership_id": invite["membership_id"],
                "role_id": auditor_role_id,
                "version": activate["version_no"],
                "actor_id": owner.principal_id,
                "correlation": uuid4(),
            },
        )
    return email


def test_authentication_capability_csrf_and_auditor_boundaries(
    database_engines: tuple[Engine, Engine],
    asset_tenants: tuple[TenantOwner, TenantOwner],
) -> None:
    _, migration_engine = database_engines
    owner, _ = asset_tenants
    path = f"/api/v1/tenants/{owner.tenant_id}/assets"
    with TestClient(app, base_url="https://testserver") as anonymous:
        assert anonymous.get(path).status_code == 401

    with _client(owner) as owner_client:
        assert (
            owner_client.post(
                path,
                json={"display_name": "No CSRF"},
                headers={"X-Correlation-ID": str(uuid4())},
            ).status_code
            == 403
        )

    auditor_email = _create_auditor(migration_engine, owner)
    auditor = TenantOwner(owner.tenant_id, uuid4(), auditor_email)
    with _client(auditor) as client:
        assert client.get(path).status_code == 200
        denied = client.post(
            path,
            json={"display_name": "Forbidden"},
            headers={**_csrf(client), "X-Correlation-ID": str(uuid4())},
        )
        assert denied.status_code == 403


def test_strong_identifier_is_tenant_scoped_and_concurrency_safe(
    database_engines: tuple[Engine, Engine],
    asset_tenants: tuple[TenantOwner, TenantOwner],
) -> None:
    app_engine, migration_engine = database_engines
    owner_a, owner_b = asset_tenants
    clients = [_client(owner_a), _client(owner_b)]
    try:
        tokens = [client.cookies[SESSION_COOKIE_NAME] for client in clients]
    finally:
        for client in clients:
            client.close()

    strong = f"scanner-{uuid4().hex}"

    def create(
        owner: TenantOwner,
        token: str,
        value: str,
        correlation_id: UUID | None = None,
    ) -> UUID:
        with Session(app_engine) as session, session.begin():
            access = begin_tenant_access(session.connection(), token, owner.tenant_id)
            assert access is not None
            asset = service.create_asset(
                session,
                access,
                display_name="Scanner host",
                environment=None,
                location=None,
                identifiers=(
                    service.IdentifierInput(
                        AssetIdentifierType.SOURCE_ASSET_ID,
                        value,
                        source_system="SCANNER_TEST",
                    ),
                ),
                correlation_id=correlation_id or uuid4(),
            )
            return asset.id

    replay_correlation = uuid4()
    first = create(owner_a, tokens[0], strong, replay_correlation)
    assert create(owner_a, tokens[0], strong, replay_correlation) == first
    second_tenant = create(owner_b, tokens[1], strong)
    assert first != second_tenant

    concurrent_value = f"scanner-{uuid4().hex}"

    def competing() -> str:
        try:
            create(owner_a, tokens[0], concurrent_value)
        except service.IdentifierConflict:
            return "CONFLICT"
        return "CREATED"

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = sorted(executor.map(lambda _index: competing(), range(2)))
    assert outcomes == ["CONFLICT", "CREATED"]
    with migration_engine.connect() as connection:
        linked = connection.scalar(
            text(
                "SELECT count(*) FROM asset.asset_identifiers "
                "WHERE tenant_id=:tenant_id AND source_system='SCANNER_TEST' "
                "AND identifier_type='SOURCE_ASSET_ID' AND normalized_value=:value"
            ),
            {"tenant_id": owner_a.tenant_id, "value": concurrent_value},
        )
    assert linked == 1


def test_rls_acl_and_cross_tenant_foreign_keys(
    database_engines: tuple[Engine, Engine],
    asset_tenants: tuple[TenantOwner, TenantOwner],
) -> None:
    app_engine, migration_engine = database_engines
    owner_a, owner_b = asset_tenants
    with _client(owner_a) as client_a, _client(owner_b) as client_b:
        asset_a, _, _ = _create_http_asset(client_a, owner_a.tenant_id, display_name="RLS A")
        asset_b, _, _ = _create_http_asset(client_b, owner_b.tenant_id, display_name="RLS B")

    with app_engine.begin() as connection:
        assert connection.scalar(text("SELECT count(*) FROM asset.assets")) == 0
        with pytest.raises(DBAPIError):
            connection.execute(
                text(
                    "INSERT INTO asset.assets(tenant_id,display_name,created_by_principal_id,"
                    "updated_by_principal_id) VALUES "
                    "(:tenant_id,'denied',:principal_id,:principal_id)"
                ),
                {"tenant_id": owner_a.tenant_id, "principal_id": owner_a.principal_id},
            )

    with migration_engine.connect() as connection:
        table_security = connection.execute(
            text(
                "SELECT relname,relrowsecurity,relforcerowsecurity "
                "FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
                "WHERE n.nspname='asset' AND relname=ANY(:tables) ORDER BY relname"
            ),
            {
                "tables": [
                    "assets",
                    "asset_identifiers",
                    "asset_command_receipts",
                    "asset_events",
                ]
            },
        ).all()
        privileges = set(
            connection.execute(
                text(
                    "SELECT table_name,privilege_type FROM information_schema.role_table_grants "
                    "WHERE table_schema='asset' AND grantee='tivm_core_app'"
                )
            ).all()
        )
        event_select_columns = set(
            connection.execute(
                text(
                    "SELECT column_name FROM information_schema.column_privileges "
                    "WHERE table_schema='asset' AND table_name='asset_events' "
                    "AND grantee='tivm_core_app' AND privilege_type='SELECT'"
                )
            ).scalars()
        )
        with pytest.raises(DBAPIError):
            connection.execute(
                text(
                    "INSERT INTO asset.asset_identifiers(tenant_id,asset_id,source_system,"
                    "identifier_type,raw_value,normalized_value,correlation_id,"
                    "created_by_principal_id) VALUES (:tenant_id,:asset_id,'MANUAL',"
                    "'HOSTNAME','cross','cross',:correlation,:principal_id)"
                ),
                {
                    "tenant_id": owner_a.tenant_id,
                    "asset_id": asset_b,
                    "correlation": uuid4(),
                    "principal_id": owner_a.principal_id,
                },
            )
    assert all(row.relrowsecurity and row.relforcerowsecurity for row in table_security)
    assert ("assets", "DELETE") not in privileges
    assert ("assets", "TRUNCATE") not in privileges
    assert privileges == {
        ("assets", "SELECT"),
        ("assets", "INSERT"),
        ("assets", "UPDATE"),
        ("asset_identifiers", "SELECT"),
        ("asset_identifiers", "INSERT"),
        ("asset_command_receipts", "SELECT"),
        ("asset_command_receipts", "INSERT"),
        ("asset_events", "INSERT"),
        ("openvas_contextual_bindings", "SELECT"),
        ("openvas_contextual_bindings", "INSERT"),
    }
    assert event_select_columns == {"id", "occurred_at"}
    assert asset_a != asset_b


def test_downgrade_with_asset_data_is_rejected_and_preserves_head(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration_engine = database_engines
    with pytest.raises(
        (SQLAlchemyError, RuntimeError),
        match=(
            "(0034 downgrade refused: OpenVAS publication data exists|"
            "0033 downgrade refused: multiscanner dependent data exists|"
            "0032 downgrade refused: V2 evidence exists|"
            "(Greenbone catalog|I2 JSON import contract|asset|vulnerability)"
            ".*(data|tables contain data))"
        ),
    ):
        command.downgrade(Config("alembic.ini"), "20260809_0012")
    with migration_engine.connect() as connection:
        assert MigrationContext.configure(connection).get_current_revision() == "20260922_0034"
        assert connection.scalar(text("SELECT count(*) FROM asset.assets")) > 0


def test_exposure_with_optional_service_is_consistent_and_tenant_scoped(
    database_engines: tuple[Engine, Engine],
    asset_tenants: tuple[TenantOwner, TenantOwner],
) -> None:
    app_engine, migration_engine = database_engines
    owner, foreign = asset_tenants
    with _client(owner) as client, _client(foreign) as foreign_client:
        asset_id, _, _ = _create_http_asset(client, owner.tenant_id, display_name="192.168.1.7")
        foreign_asset_id, _, _ = _create_http_asset(
            foreign_client, foreign.tenant_id, display_name="foreign"
        )

        def publish(
            port: int | None,
            protocol: str | None,
            sequence: int,
            target: TenantOwner,
            target_asset: UUID,
            *,
            title: str,
            classified: bool = True,
        ) -> UUID | None:
            observed_at = datetime(2026, 8, 25, 10, tzinfo=UTC) + timedelta(minutes=sequence)
            record = f"exposure-{target.tenant_id}-{port}-{protocol}-{sequence}"
            payload = {"record": record}
            item = ObservationInput(
                asset_id=target_asset,
                source_system="TEST_SCANNER",
                source_namespace="exposure-test",
                source_record_id=record,
                source_record_fingerprint=hashlib.sha256(record.encode()).digest(),
                source_occurrence_id=record,
                plugin_namespace="TEST_SCANNER",
                plugin_id=f"port-{port}-{protocol}-{title}",
                service_port=port,
                service_protocol=protocol,
                affected_service=None,
                reported_title=title,
                reported_classification="ACTIONABLE" if classified else None,
                normalized_finding_type=FindingType.ACTIONABLE if classified else None,
                reported_severity="medium" if classified else None,
                normalized_technical_severity=TechnicalSeverity.MEDIUM if classified else None,
                reported_cvss_version=None,
                reported_cvss_vector=None,
                reported_cvss_base_score=None,
                reported_cvss_source=None,
                source_first_seen_at=None,
                source_last_seen_at=None,
                observed_at=observed_at,
                received_at=observed_at,
                evidence_payload=payload,
                evidence_reference=f"scanner-report:result:{record}",
                evidence_sha256=hashlib.sha256(str(payload).encode()).digest(),
            )
            target_client = client if target == owner else foreign_client
            with Session(app_engine) as session, session.begin():
                access = begin_tenant_access(
                    session.connection(),
                    target_client.cookies[SESSION_COOKIE_NAME],
                    target.tenant_id,
                )
                assert access is not None
                result = publish_observation(session, access, item, correlation_id=uuid4())
                return result.finding.id if result.finding else None

        finding_ids: dict[str, UUID] = {}
        sequence = 0
        for port in (22, 80, 443, 8080, 8081):
            sequence += 1
            title = f"Finding for TCP/{port}"
            finding_id = publish(port, "tcp", sequence, owner, asset_id, title=title)
            assert finding_id is not None
            finding_ids[title] = finding_id
        duplicate_title = "Finding for TCP/443"
        duplicate_id = publish(443, "tcp", 6, owner, asset_id, title=duplicate_title)
        assert duplicate_id == finding_ids[duplicate_title]
        for title in (
            "Operating System (OS) End of Life (EOL) Detection",
            "TCP Timestamps Information Disclosure",
        ):
            sequence += 1
            finding_id = publish(None, "tcp", sequence, owner, asset_id, title=title)
            assert finding_id is not None
            finding_ids[title] = finding_id
        assert (
            finding_ids["Operating System (OS) End of Life (EOL) Detection"]
            != finding_ids["TCP Timestamps Information Disclosure"]
        )
        unresolved_id = publish(
            None,
            None,
            9,
            owner,
            asset_id,
            title="Unclassified source observation",
            classified=False,
        )
        assert unresolved_id is None
        publish(22, "tcp", 10, foreign, foreign_asset_id, title="Foreign finding")

        listing = client.get(f"/api/v1/tenants/{owner.tenant_id}/assets")
        listed = next(item for item in listing.json()["items"] if item["id"] == str(asset_id))
        detail = client.get(f"/api/v1/tenants/{owner.tenant_id}/assets/{asset_id}")
        assert listing.status_code == detail.status_code == 200
        payload = detail.json()
        assert listed["exposure_count"] == payload["exposure_count"] == 6
        assert listed["port_exposure_count"] == payload["port_exposure_count"] == 5
        assert listed["portless_exposure_count"] == payload["portless_exposure_count"] == 1
        assert listed["portless_exposure_observation_count"] == 2
        assert payload["portless_exposure_observation_count"] == 2
        assert listed["missing_network_context_count"] == 0
        assert payload["missing_network_context_count"] == 0
        assert payload["exposure_count"] == len(payload["exposures"])
        assert {(item["protocol"], item["port"]) for item in payload["exposures"]} == {
            ("tcp", 22),
            ("tcp", 80),
            ("tcp", 443),
            ("tcp", 8080),
            ("tcp", 8081),
            ("tcp", None),
        }
        assert all(
            item["protocol"] is not None or item["port"] is not None
            for item in payload["exposures"]
        )
        assert all(item["service"] is None for item in payload["exposures"])
        assert (
            next(item for item in payload["exposures"] if item["port"] == 443)["observation_count"]
            == 2
        )
        portless = next(item for item in payload["exposures"] if item["port"] is None)
        assert portless["protocol"] == "tcp"
        assert portless["observation_count"] == 2
        assert portless["finding_count"] == 2
        assert payload["observation_count"] == 8
        assert len(payload["recent_observations"]) == 9
        linked = [item for item in payload["recent_observations"] if item["finding_id"]]
        assert len(linked) == 8
        assert all(item["finding_type"] == "ACTIONABLE" for item in linked)
        assert all(item["finding_severity"] == "MEDIUM" for item in linked)
        assert {(item["finding_title"], UUID(item["finding_id"])) for item in linked} == set(
            finding_ids.items()
        )
        unresolved = next(
            item for item in payload["recent_observations"] if item["finding_id"] is None
        )
        assert unresolved["finding_title"] is None
        assert unresolved["finding_type"] is None
        assert unresolved["finding_severity"] is None

        with migration_engine.connect() as connection:
            related = connection.execute(
                text(
                    "SELECT id,tenant_id,asset_id FROM finding.findings "
                    "WHERE id = ANY(:finding_ids)"
                ),
                {"finding_ids": list(finding_ids.values())},
            ).all()
        assert len(related) == len(finding_ids)
        assert all(row.tenant_id == owner.tenant_id and row.asset_id == asset_id for row in related)

        networkless_id, _, _ = _create_http_asset(
            client, owner.tenant_id, display_name="no-port-or-protocol"
        )
        assert (
            publish(
                None,
                None,
                11,
                owner,
                networkless_id,
                title="Observation without network context",
            )
            is not None
        )
        networkless_listing = client.get(f"/api/v1/tenants/{owner.tenant_id}/assets").json()
        networkless_listed = next(
            item for item in networkless_listing["items"] if item["id"] == str(networkless_id)
        )
        networkless = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/assets/{networkless_id}"
        ).json()
        assert networkless_listed["exposure_count"] == networkless["exposure_count"] == 0
        assert networkless_listed["port_exposure_count"] == 0
        assert networkless_listed["portless_exposure_count"] == 0
        assert networkless_listed["portless_exposure_observation_count"] == 0
        assert networkless_listed["missing_network_context_count"] == 1
        assert networkless["missing_network_context_count"] == 1
        assert networkless["observation_count"] == 1
        assert networkless["exposures"] == []

        empty_id, _, _ = _create_http_asset(client, owner.tenant_id, display_name="no-exposure")
        empty = client.get(f"/api/v1/tenants/{owner.tenant_id}/assets/{empty_id}").json()
        assert empty["exposure_count"] == 0
        assert empty["port_exposure_count"] == 0
        assert empty["portless_exposure_count"] == 0
        assert empty["portless_exposure_observation_count"] == 0
        assert empty["missing_network_context_count"] == 0
        assert empty["exposures"] == []
