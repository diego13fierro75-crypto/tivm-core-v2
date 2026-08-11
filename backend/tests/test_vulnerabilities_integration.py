"""Integración PostgreSQL/HTTP del fundamento de Vulnerabilidades."""

import hashlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from tivm_core.admin.bootstrap_tenant import BootstrapArguments, InitialPassword, bootstrap
from tivm_core.main import app
from tivm_core.modules.iam.http_auth import CSRF_COOKIE_NAME, SESSION_COOKIE_NAME
from tivm_core.modules.iam.tenant_access import begin_tenant_access
from tivm_core.modules.vulnerability_management.identifiers import VulnerabilityIdentifierType
from tivm_core.modules.vulnerability_management.models import FindingType, TechnicalSeverity
from tivm_core.modules.vulnerability_management.service import (
    CorrelationConflict,
    ObservationInput,
    ReferenceInput,
    SourceRecordConflict,
    publish_observation,
)

pytestmark = pytest.mark.integration
PASSWORD = "correct horse battery staple"


@dataclass(frozen=True)
class Owner:
    tenant_id: UUID
    principal_id: UUID
    email: str


def _owner(engine: Engine, label: str) -> Owner:
    suffix = uuid4().hex[:10]
    with engine.begin() as connection:
        principal_id, tenant_id = connection.execute(text("SELECT uuidv7(),uuidv7()")).one()
        email = f"vulnerability-{label}-{suffix}@example.test"
        bootstrap(
            connection,
            BootstrapArguments(
                operation_id=uuid4(),
                principal_id=principal_id,
                principal_email=email,
                principal_display_name=f"Vulnerability {label}",
                tenant_id=tenant_id,
                tenant_slug=f"vulnerability-{label}-{suffix}",
                tenant_display_name=f"Vulnerability {label}",
                tenant_legal_name=None,
                reason="vulnerability integration",
            ),
            InitialPassword(PASSWORD),
        )
    return Owner(tenant_id, principal_id, email)


@pytest.fixture(scope="module")
def owners(database_engines: tuple[Engine, Engine]) -> tuple[Owner, Owner]:
    return _owner(database_engines[1], "a"), _owner(database_engines[1], "b")


def _client(owner: Owner) -> TestClient:
    client = TestClient(app, base_url="https://testserver")
    response = client.post("/api/v1/auth/login", json={"email": owner.email, "password": PASSWORD})
    assert response.status_code == 204
    return client


def _asset(client: TestClient, owner: Owner, name: str) -> UUID:
    response = client.post(
        f"/api/v1/tenants/{owner.tenant_id}/assets",
        json={"display_name": name},
        headers={
            "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME],
            "X-Correlation-ID": str(uuid4()),
        },
    )
    assert response.status_code == 201, response.text
    return UUID(response.json()["id"])


def _input(
    asset_id: UUID,
    *,
    kind: FindingType = FindingType.ACTIONABLE,
    occurrence: str | None = "occ-1",
    record: str = "record-1",
    severity: TechnicalSeverity | None = TechnicalSeverity.HIGH,
    title: str = "Remote service issue",
    cves: tuple[str, ...] = (),
    source_namespace: str = "scanner-instance-a",
    plugin_namespace: str = "TEST_SCANNER",
    received_at: datetime | None = None,
) -> ObservationInput:
    payload = {"title": title, "record": record, "raw_severity": "high"}
    return ObservationInput(
        asset_id=asset_id,
        source_system="TEST_SCANNER",
        source_namespace=source_namespace,
        source_record_id=record,
        source_record_fingerprint=hashlib.sha256(record.encode()).digest(),
        source_occurrence_id=occurrence,
        plugin_namespace=plugin_namespace,
        plugin_id="1001",
        reported_title=title,
        reported_classification=kind.value,
        normalized_finding_type=kind,
        reported_severity="info" if kind is FindingType.INFORMATIONAL else "high",
        normalized_technical_severity=None if kind is FindingType.INFORMATIONAL else severity,
        reported_cvss_version="3.1" if kind is FindingType.ACTIONABLE else None,
        reported_cvss_vector=None,
        reported_cvss_base_score=Decimal("8.1") if kind is FindingType.ACTIONABLE else None,
        reported_cvss_source="TEST_SCANNER" if kind is FindingType.ACTIONABLE else None,
        source_first_seen_at=None,
        source_last_seen_at=None,
        observed_at=None,
        received_at=received_at or datetime.now(UTC),
        evidence_payload=payload,
        evidence_reference=None,
        evidence_sha256=hashlib.sha256(str(sorted(payload.items())).encode()).digest(),
        references=tuple(
            ReferenceInput(VulnerabilityIdentifierType.CVE, "CVE", value) for value in cves
        ),
    )


def _publish(
    app_engine: Engine, client: TestClient, owner: Owner, item: ObservationInput, correlation: UUID
):
    with Session(app_engine) as session, session.begin():
        access = begin_tenant_access(
            session.connection(), client.cookies[SESSION_COOKIE_NAME], owner.tenant_id
        )
        assert access is not None
        result = publish_observation(session, access, item, correlation_id=correlation)
        result_ids = (
            result.status.value,
            result.finding.id if result.finding else None,
            result.finding.version_no if result.finding else None,
            result.observation.id,
            result.replayed,
        )
    return result_ids


def test_publish_actionable_replay_reobserve_and_http_separation(
    database_engines: tuple[Engine, Engine], owners: tuple[Owner, Owner]
) -> None:
    app_engine, _ = database_engines
    owner, foreign = owners
    with _client(owner) as client, _client(foreign) as foreign_client:
        asset_id = _asset(client, owner, "Finding host")
        first = _input(asset_id, cves=("CVE-2026-12345", "CVE-2026-12346"))
        correlation = uuid4()
        published = _publish(app_engine, client, owner, first, correlation)
        assert published[0:3] == ("PUBLISHED", published[1], 1)
        assert _publish(app_engine, client, owner, first, correlation)[1:] == (
            *published[1:4],
            True,
        )

        with Session(app_engine) as session, session.begin():
            access = begin_tenant_access(
                session.connection(), client.cookies[SESSION_COOKIE_NAME], owner.tenant_id
            )
            assert access
            with pytest.raises(CorrelationConflict):
                publish_observation(
                    session,
                    access,
                    _input(asset_id, record="changed", occurrence="occ-1"),
                    correlation_id=correlation,
                )

        second = _input(
            asset_id,
            occurrence="occ-1",
            record="record-2",
            severity=TechnicalSeverity.CRITICAL,
            title="Changed title",
        )
        reobserved = _publish(app_engine, client, owner, second, uuid4())
        assert reobserved[1:3] == (published[1], 2)

        info = _input(
            asset_id,
            kind=FindingType.INFORMATIONAL,
            record="info-1",
            occurrence="info-occ",
            severity=None,
            title="Banner information",
        )
        information = _publish(app_engine, client, owner, info, uuid4())
        assert information[0] == "PUBLISHED" and information[1] != published[1]

        actionables = client.get(f"/api/v1/tenants/{owner.tenant_id}/findings")
        informationals = client.get(f"/api/v1/tenants/{owner.tenant_id}/informational-findings")
        summary = client.get(f"/api/v1/tenants/{owner.tenant_id}/findings/summary")
        assert [row["id"] for row in actionables.json()["items"]] == [str(published[1])]
        assert [row["id"] for row in informationals.json()["items"]] == [str(information[1])]
        assert summary.json()["total"] == 1 and summary.json()["critical"] == 1
        evidence = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/findings/{published[1]}/observations"
        )
        assert evidence.status_code == 200 and len(evidence.json()["items"]) == 2
        assert all(row["observed_at"] is None for row in evidence.json()["items"])
        assert (
            foreign_client.get(
                f"/api/v1/tenants/{foreign.tenant_id}/findings/{published[1]}"
            ).status_code
            == 404
        )


def test_source_record_conflict_provisional_and_archived_quarantine(
    database_engines: tuple[Engine, Engine], owners: tuple[Owner, Owner]
) -> None:
    app_engine, _ = database_engines
    owner = owners[0]
    with _client(owner) as client:
        asset_id = _asset(client, owner, "Quarantine host")
        provisional = _input(asset_id, occurrence=None, record="provisional-1")
        first = _publish(app_engine, client, owner, provisional, uuid4())
        assert first[0] == "PUBLISHED"
        detail = client.get(f"/api/v1/tenants/{owner.tenant_id}/findings/{first[1]}")
        assert detail.json()["identity_status"] == "PROVISIONAL"

        conflict = _input(asset_id, occurrence=None, record="provisional-1", title="different")
        with Session(app_engine) as session, session.begin():
            access = begin_tenant_access(
                session.connection(), client.cookies[SESSION_COOKIE_NAME], owner.tenant_id
            )
            assert access
            with pytest.raises(SourceRecordConflict):
                publish_observation(session, access, conflict, correlation_id=uuid4())

        archived = client.post(
            f"/api/v1/tenants/{owner.tenant_id}/assets/{asset_id}/archive",
            json={"expected_version": 1, "reason": "retired host"},
            headers={
                "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME],
                "X-Correlation-ID": str(uuid4()),
            },
        )
        assert archived.status_code == 200
        quarantined = _publish(
            app_engine,
            client,
            owner,
            _input(asset_id, record="archived-1", occurrence="archived-occ"),
            uuid4(),
        )
        assert quarantined[0:3] == ("QUARANTINED", None, None)
        unresolved = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/observations",
            params={"publication_status": "QUARANTINED"},
        )
        assert any(
            row["resolution_reason"] == "ASSET_ARCHIVED" for row in unresolved.json()["items"]
        )


def test_rollback_retry_invalid_reference_and_knowledge_match(
    database_engines: tuple[Engine, Engine], owners: tuple[Owner, Owner]
) -> None:
    app_engine, migration_engine = database_engines
    owner = owners[0]
    with _client(owner) as client:
        asset_id = _asset(client, owner, "Rollback host")
        item = _input(asset_id, record="rollback-record", occurrence="rollback-occurrence")
        correlation = uuid4()
        with Session(app_engine) as session:
            transaction = session.begin()
            access = begin_tenant_access(
                session.connection(), client.cookies[SESSION_COOKIE_NAME], owner.tenant_id
            )
            assert access
            publish_observation(session, access, item, correlation_id=correlation)
            transaction.rollback()
        retried = _publish(app_engine, client, owner, item, correlation)
        assert retried[0] == "PUBLISHED" and retried[-1] is False

        invalid = _input(
            asset_id,
            record="invalid-cve-record",
            occurrence="invalid-cve-occurrence",
            cves=("CVE-invalid",),
        )
        quarantined = _publish(app_engine, client, owner, invalid, uuid4())
        assert quarantined[0:3] == ("QUARANTINED", None, None)

        known_cve = f"CVE-2026-{int(uuid4().hex[:12], 16)}"
        with migration_engine.begin() as connection:
            vulnerability_id = connection.scalar(
                text(
                    """
                    INSERT INTO knowledge.vulnerabilities(title,origin_namespace)
                    VALUES ('Known vulnerability','TEST') RETURNING id
                    """
                )
            )
            connection.execute(
                text(
                    """
                        INSERT INTO knowledge.vulnerability_identifiers(
                            vulnerability_id,identifier_type,namespace,raw_value,normalized_value
                        ) VALUES (:id,'CVE','CVE',:cve,:cve)
                        """
                ),
                {"id": vulnerability_id, "cve": known_cve},
            )
        matched = _input(
            asset_id,
            record="known-cve-record",
            occurrence="known-cve-occurrence",
            cves=(known_cve,),
        )
        _publish(app_engine, client, owner, matched, uuid4())
        affected = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/vulnerabilities/{vulnerability_id}/affected-assets"
        )
        assert affected.status_code == 200
        assert [row["id"] for row in affected.json()["items"]] == [str(asset_id)]
        assert (
            client.get(
                f"/api/v1/tenants/{owner.tenant_id}/findings", params={"cursor": "invalid"}
            ).status_code
            == 422
        )
        assert (
            client.get(f"/api/v1/tenants/{owner.tenant_id}/assets/{uuid4()}/findings").status_code
            == 404
        )


def test_identity_boundaries_and_concurrent_reobservation(
    database_engines: tuple[Engine, Engine], owners: tuple[Owner, Owner]
) -> None:
    app_engine, _ = database_engines
    owner = owners[0]
    with _client(owner) as client:
        asset_id = _asset(client, owner, "Identity boundary host")
        same_title_a = _publish(
            app_engine,
            client,
            owner,
            _input(asset_id, record="title-a", occurrence=None, title="Identical title"),
            uuid4(),
        )
        same_title_b = _publish(
            app_engine,
            client,
            owner,
            _input(
                asset_id,
                record="title-b",
                occurrence=None,
                title="Identical title",
                plugin_namespace="ANOTHER_PLUGIN_NAMESPACE",
            ),
            uuid4(),
        )
        assert same_title_a[1] != same_title_b[1]

        cross_source_a = _publish(
            app_engine,
            client,
            owner,
            _input(
                asset_id,
                record="cross-source-a",
                occurrence="shared-source-id",
                cves=("CVE-2026-70001",),
            ),
            uuid4(),
        )
        cross_source_b = _publish(
            app_engine,
            client,
            owner,
            _input(
                asset_id,
                record="cross-source-b",
                occurrence="shared-source-id",
                cves=("CVE-2026-70001",),
                source_namespace="scanner-instance-b",
            ),
            uuid4(),
        )
        assert cross_source_a[1] != cross_source_b[1]

        token = client.cookies[SESSION_COOKIE_NAME]
        concurrent_received_at = datetime.now(UTC)
        concurrent_items = (
            _input(
                asset_id,
                record="concurrent-a",
                occurrence="concurrent-occurrence",
                received_at=concurrent_received_at,
            ),
            _input(
                asset_id,
                record="concurrent-b",
                occurrence="concurrent-occurrence",
                received_at=concurrent_received_at,
            ),
        )

        def publish_concurrently(item: ObservationInput) -> UUID:
            with Session(app_engine) as session, session.begin():
                access = begin_tenant_access(session.connection(), token, owner.tenant_id)
                assert access
                result = publish_observation(session, access, item, correlation_id=uuid4())
                assert result.finding
                return result.finding.id

        with ThreadPoolExecutor(max_workers=2) as pool:
            finding_ids = tuple(pool.map(publish_concurrently, concurrent_items))
        assert finding_ids[0] == finding_ids[1]


def test_rls_acl_and_append_only(
    database_engines: tuple[Engine, Engine], owners: tuple[Owner, Owner]
) -> None:
    app_engine, migration_engine = database_engines
    with app_engine.begin() as connection:
        assert connection.scalar(text("SELECT count(*) FROM finding.findings")) == 0
    with migration_engine.connect() as connection:
        security = connection.execute(
            text(
                """
                SELECT n.nspname,c.relname,c.relrowsecurity,c.relforcerowsecurity
                FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                WHERE (n.nspname,c.relname) IN (
                    ('finding','findings'),('finding','finding_references'),
                    ('finding','command_receipts'),('detection','observations'),
                    ('finding','finding_events')
                ) ORDER BY 1,2
                """
            )
        ).all()
        privileges = set(
            connection.execute(
                text(
                    """
                    SELECT table_schema,table_name,privilege_type
                    FROM information_schema.role_table_grants
                    WHERE grantee='tivm_core_app'
                      AND table_schema IN ('knowledge','finding','detection')
                    """
                )
            ).all()
        )
        observation_id = connection.scalar(text("SELECT id FROM detection.observations LIMIT 1"))
    assert len(security) == 5 and all(
        row.relrowsecurity and row.relforcerowsecurity for row in security
    )
    assert not any(row[2] in {"DELETE", "TRUNCATE"} for row in privileges)
    assert ("knowledge", "vulnerabilities", "SELECT") in privileges
    assert not any(
        row[:2] == ("knowledge", "vulnerabilities") and row[2] != "SELECT" for row in privileges
    )
    if observation_id:
        with pytest.raises(DBAPIError), migration_engine.begin() as connection:
            connection.execute(
                text("UPDATE detection.observations SET reported_title='changed' WHERE id=:id"),
                {"id": observation_id},
            )
