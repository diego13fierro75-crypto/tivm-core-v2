"""Integración PostgreSQL/HTTP del fundamento de Vulnerabilidades."""

import hashlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from decimal import Decimal
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, event, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from tivm_core.admin.bootstrap_tenant import BootstrapArguments, InitialPassword, bootstrap
from tivm_core.main import app
from tivm_core.modules.iam.http_auth import CSRF_COOKIE_NAME, SESSION_COOKIE_NAME
from tivm_core.modules.iam.tenant_access import begin_tenant_access
from tivm_core.modules.vulnerability_management import service as finding_service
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
        assert summary.json()["total"] == 1 and summary.json()["high"] == 1
        quarantine_summary = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/quarantine-observations/summary"
        )
        assert quarantine_summary.status_code == 200
        assert quarantine_summary.json() == {"total": 0, "unresolved": 0, "quarantined": 0}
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
        provisional = replace(
            _input(asset_id, occurrence=None, record="provisional-1"),
            source_record_fingerprint=None,
            plugin_namespace=None,
            plugin_id=None,
        )
        first = _publish(app_engine, client, owner, provisional, uuid4())
        assert first[0] == "PUBLISHED"
        detail = client.get(f"/api/v1/tenants/{owner.tenant_id}/findings/{first[1]}")
        assert detail.json()["identity_status"] == "PROVISIONAL"

        conflict_base = _input(asset_id, occurrence=None, record="conflict-1")
        _publish(app_engine, client, owner, conflict_base, uuid4())
        conflict = _input(asset_id, occurrence=None, record="conflict-1", title="different")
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
        quarantine_summary = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/quarantine-observations/summary"
        )
        assert quarantine_summary.json() == {"total": 1, "unresolved": 0, "quarantined": 1}
        quarantine_list = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/quarantine-observations",
            params={"search": "archived-1", "sort": "received_desc"},
        )
        assert quarantine_list.status_code == 200, quarantine_list.text
        assert quarantine_list.json()["total"] == 1
        row = quarantine_list.json()["items"][0]
        assert row["id"] == str(quarantined[3])
        assert row["origin"] == {
            "import_id": None,
            "artifact_id": None,
            "original_filename": None,
        }
        assert "evidence_payload" not in row and row["asset"] is not None
        detail = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/quarantine-observations/{quarantined[3]}"
        )
        assert detail.status_code == 200
        assert detail.json()["id"] == str(quarantined[3])
        assert "finding_id" not in detail.json()
        evidence = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/quarantine-observations/{quarantined[3]}/evidence"
        )
        assert evidence.status_code == 200
        assert evidence.headers["cache-control"] == "no-store"
        assert evidence.json()["evidence_payload"]["record"] == "archived-1"
        assert (
            client.get(
                f"/api/v1/tenants/{owner.tenant_id}/quarantine-observations",
                params={"cursor": "incompatible"},
            ).status_code
            == 422
        )
        with _client(owners[1]) as foreign_client:
            assert (
                foreign_client.get(
                    f"/api/v1/tenants/{owners[1].tenant_id}/quarantine-observations/{quarantined[3]}"
                ).status_code
                == 404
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


def test_actionable_read_model_filters_cursor_aggregates_and_fixed_query_count(
    database_engines: tuple[Engine, Engine], owners: tuple[Owner, Owner]
) -> None:
    app_engine, _ = database_engines
    owner, foreign = owners
    with _client(owner) as client, _client(foreign) as foreign_client:
        asset_response = client.post(
            f"/api/v1/tenants/{owner.tenant_id}/assets",
            json={
                "display_name": "actionable-read-host",
                "environment": "production",
                "location": "quito",
                "identifiers": [
                    {"identifier_type": "HOSTNAME", "value": "ACTIONABLE-READ-HOST"},
                    {"identifier_type": "IP_ADDRESS", "value": "198.51.100.42"},
                ],
            },
            headers={
                "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME],
                "X-Correlation-ID": str(uuid4()),
            },
        )
        assert asset_response.status_code == 201
        asset_id = UUID(asset_response.json()["id"])
        observed = datetime(2026, 8, 25, 12, 0, tzinfo=UTC)
        cve = ReferenceInput(VulnerabilityIdentifierType.CVE, "CVE", "CVE-2026-88001")
        advisory = ReferenceInput(
            VulnerabilityIdentifierType.ADVISORY, "vendor-advisory", "ADV-88001"
        )
        primary_input = replace(
            _input(
                asset_id,
                record="rich-primary-1",
                occurrence="rich-primary",
                title="Actionable rich finding",
            ),
            observed_at=observed,
            service_protocol="tcp",
            service_port=443,
            affected_service="https",
            references=(advisory, cve),
        )
        primary = _publish(app_engine, client, owner, primary_input, uuid4())
        _publish(
            app_engine,
            client,
            owner,
            replace(
                primary_input,
                source_record_id="rich-primary-2",
                source_record_fingerprint=hashlib.sha256(b"rich-primary-2").digest(),
                received_at=datetime(2026, 8, 25, 13, 0, tzinfo=UTC),
            ),
            uuid4(),
        )
        without_cve = _publish(
            app_engine,
            client,
            owner,
            replace(
                _input(
                    asset_id,
                    record="rich-no-cve",
                    occurrence="rich-no-cve",
                    title="Actionable without CVE",
                ),
                service_protocol=None,
                service_port=None,
                affected_service=None,
            ),
            uuid4(),
        )
        provisional = _publish(
            app_engine,
            client,
            owner,
            replace(
                _input(
                    asset_id,
                    record="rich-provisional",
                    occurrence=None,
                    title="Provisional actionable",
                ),
                source_record_fingerprint=None,
                plugin_namespace=None,
                plugin_id=None,
            ),
            uuid4(),
        )
        unclassified = _publish(
            app_engine,
            client,
            owner,
            replace(
                _input(
                    asset_id,
                    record="rich-unclassified",
                    occurrence="rich-unclassified",
                    severity=None,
                    title="Unclassified actionable",
                ),
                plugin_namespace="UNCLASSIFIED_PLUGIN",
            ),
            uuid4(),
        )
        informational = _publish(
            app_engine,
            client,
            owner,
            _input(
                asset_id,
                kind=FindingType.INFORMATIONAL,
                record="rich-info",
                occurrence="rich-info",
                severity=None,
                title="Informational excluded",
            ),
            uuid4(),
        )

        collection = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/findings",
            params={"asset_id": str(asset_id), "sort": "title_asc"},
        )
        assert collection.status_code == 200
        body = collection.json()
        ids = {row["id"] for row in body["items"]}
        assert ids == {
            str(primary[1]),
            str(without_cve[1]),
            str(provisional[1]),
            str(unclassified[1]),
        }
        assert str(informational[1]) not in ids
        rich = next(row for row in body["items"] if row["id"] == str(primary[1]))
        assert rich["asset"]["id"] == str(asset_id)
        assert rich["primary_reference"]["raw_value"] == "CVE-2026-88001"
        assert rich["observation_count"] == 2
        assert rich["exposures"] == [
            {
                "protocol": "tcp",
                "port": 443,
                "service": "https",
                "observation_count": 2,
                "sources": ["TEST_SCANNER:scanner-instance-a"],
            }
        ]
        assert len(rich["sources"]) == 1 and rich["sources"][0]["observation_count"] == 2
        no_context = next(row for row in body["items"] if row["id"] == str(without_cve[1]))
        assert no_context["exposures"][0]["protocol"] is None
        assert no_context["exposures"][0]["port"] is None

        summary = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/findings/summary",
            params={"asset_id": str(asset_id)},
        ).json()
        assert summary["total"] == 4 and summary["unknown"] == 1
        assert sum(summary[key] for key in ("unknown", "low", "medium", "high", "critical")) == 4
        assert client.get(
            f"/api/v1/tenants/{owner.tenant_id}/findings", params={"search": "CVE-2026-88001"}
        ).json()["items"][0]["id"] == str(primary[1])
        assert {
            row["id"]
            for row in client.get(
                f"/api/v1/tenants/{owner.tenant_id}/findings", params={"search": "198.51.100.42"}
            ).json()["items"]
        } >= ids
        assert {
            row["id"]
            for row in client.get(
                f"/api/v1/tenants/{owner.tenant_id}/findings",
                params={"search": "Actionable rich finding"},
            ).json()["items"]
        } == {str(primary[1])}
        assert {
            row["id"]
            for row in client.get(
                f"/api/v1/tenants/{owner.tenant_id}/findings",
                params={"asset_id": str(asset_id), "has_cve": False},
            ).json()["items"]
        } == {str(without_cve[1]), str(provisional[1]), str(unclassified[1])}
        assert client.get(
            f"/api/v1/tenants/{owner.tenant_id}/findings",
            params={"asset_id": str(asset_id), "identity_status": "PROVISIONAL"},
        ).json()["items"][0]["id"] == str(provisional[1])
        assert client.get(
            f"/api/v1/tenants/{owner.tenant_id}/findings",
            params={"asset_id": str(asset_id), "source_system": "TEST_SCANNER"},
        ).json()["items"]
        assert {
            row["id"]
            for row in client.get(
                f"/api/v1/tenants/{owner.tenant_id}/findings",
                params={"asset_id": str(asset_id), "unclassified": True},
            ).json()["items"]
        } == {str(unclassified[1])}
        assert {
            row["id"]
            for row in client.get(
                f"/api/v1/tenants/{owner.tenant_id}/findings",
                params={
                    "asset_id": str(asset_id),
                    "record_status": "ACTIVE",
                    "environment": "production",
                    "location": "quito",
                },
            ).json()["items"]
        } == ids
        assert (
            client.get(
                f"/api/v1/tenants/{owner.tenant_id}/findings",
                params={"asset_id": str(asset_id), "record_status": "ARCHIVED"},
            ).json()["items"]
            == []
        )
        assert client.get(
            f"/api/v1/tenants/{owner.tenant_id}/findings",
            params={"asset_id": str(asset_id), "technical_severity": "HIGH"},
        ).json()["items"]

        for sort in (
            "last_observed_desc",
            "severity_desc",
            "title_asc",
            "asset_asc",
            "observation_count_desc",
            "first_observed_desc",
        ):
            ordered = client.get(
                f"/api/v1/tenants/{owner.tenant_id}/findings",
                params={"asset_id": str(asset_id), "sort": sort, "limit": 2},
            )
            assert ordered.status_code == 200, (sort, ordered.text)
            ordered_body = ordered.json()
            assert ordered_body["next_cursor"]
            continued = client.get(
                f"/api/v1/tenants/{owner.tenant_id}/findings",
                params={
                    "asset_id": str(asset_id),
                    "sort": sort,
                    "limit": 2,
                    "cursor": ordered_body["next_cursor"],
                },
            )
            assert continued.status_code == 200, (sort, continued.text)

        first_page = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/findings",
            params={"asset_id": str(asset_id), "sort": "title_asc", "limit": 1},
        ).json()
        assert first_page["next_cursor"] and "{" not in first_page["next_cursor"]
        second_page = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/findings",
            params={
                "asset_id": str(asset_id),
                "sort": "title_asc",
                "limit": 1,
                "cursor": first_page["next_cursor"],
            },
        ).json()
        assert second_page["items"][0]["id"] != first_page["items"][0]["id"]
        detail = client.get(f"/api/v1/tenants/{owner.tenant_id}/findings/{primary[1]}").json()
        assert detail["asset"]["display_name"] == "actionable-read-host"
        assert detail["source_count"] == 1 and detail["observation_count"] == 2
        assert (
            foreign_client.get(
                f"/api/v1/tenants/{foreign.tenant_id}/findings/{primary[1]}"
            ).status_code
            == 404
        )

        token = client.cookies[SESSION_COOKIE_NAME]
        query_count = 0

        def count_query(*_args: object) -> None:
            nonlocal query_count
            query_count += 1

        with Session(app_engine) as session, session.begin():
            access = begin_tenant_access(session.connection(), token, owner.tenant_id)
            assert access
            event.listen(app_engine, "before_cursor_execute", count_query)
            try:
                page = finding_service.list_findings(
                    session,
                    access,
                    finding_type=FindingType.ACTIONABLE,
                    limit=100,
                    cursor=None,
                    asset_id=asset_id,
                )
                finding_service.enrich_findings(session, access, tuple(page.items))
            finally:
                event.remove(app_engine, "before_cursor_execute", count_query)
        assert query_count == 7


def test_informational_read_model_filters_detail_and_fixed_query_count(
    database_engines: tuple[Engine, Engine], owners: tuple[Owner, Owner]
) -> None:
    app_engine, migration_engine = database_engines
    owner, foreign = owners
    with _client(owner) as client, _client(foreign) as foreign_client:
        asset_response = client.post(
            f"/api/v1/tenants/{owner.tenant_id}/assets",
            json={
                "display_name": "informational-read-host",
                "environment": "production",
                "location": "quito",
                "identifiers": [
                    {"identifier_type": "HOSTNAME", "value": "INFO-READ-HOST"},
                    {"identifier_type": "IP_ADDRESS", "value": "192.0.2.91"},
                ],
            },
            headers={
                "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME],
                "X-Correlation-ID": str(uuid4()),
            },
        )
        assert asset_response.status_code == 201
        asset_id = UUID(asset_response.json()["id"])
        first_observed = datetime(2026, 8, 20, 10, 0, tzinfo=UTC)
        last_observed = datetime(2026, 8, 21, 11, 0, tzinfo=UTC)
        references = (
            ReferenceInput(VulnerabilityIdentifierType.ADVISORY, "vendor", "ADV-INFO-1"),
            ReferenceInput(VulnerabilityIdentifierType.CVE, "CVE", "CVE-2026-99001"),
        )
        primary_input = replace(
            _input(
                asset_id,
                kind=FindingType.INFORMATIONAL,
                record="informational-rich-1",
                occurrence="informational-rich",
                severity=None,
                title="Informational service banner",
                received_at=datetime(2026, 8, 20, 12, 0, tzinfo=UTC),
            ),
            observed_at=first_observed,
            service_protocol="tcp",
            service_port=443,
            affected_service="https",
            references=references,
        )
        primary = _publish(app_engine, client, owner, primary_input, uuid4())
        _publish(
            app_engine,
            client,
            owner,
            replace(
                primary_input,
                source_record_id="informational-rich-2",
                source_record_fingerprint=hashlib.sha256(b"informational-rich-2").digest(),
                observed_at=last_observed,
                received_at=datetime(2026, 8, 21, 12, 0, tzinfo=UTC),
            ),
            uuid4(),
        )
        provisional = _publish(
            app_engine,
            client,
            owner,
            replace(
                _input(
                    asset_id,
                    kind=FindingType.INFORMATIONAL,
                    record="informational-provisional",
                    occurrence=None,
                    severity=None,
                    title="Provisional informational note",
                ),
                source_record_fingerprint=None,
                plugin_namespace=None,
                plugin_id=None,
                service_protocol=None,
                service_port=None,
                affected_service=None,
            ),
            uuid4(),
        )
        actionable = _publish(
            app_engine,
            client,
            owner,
            _input(
                asset_id,
                record="informational-separation-actionable",
                occurrence="informational-separation-actionable",
                title="Actionable excluded from informational",
            ),
            uuid4(),
        )

        collection = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/informational-findings",
            params={"asset_id": str(asset_id), "sort": "title_asc"},
        )
        assert collection.status_code == 200, collection.text
        body = collection.json()
        assert {row["id"] for row in body["items"]} == {str(primary[1]), str(provisional[1])}
        assert str(actionable[1]) not in {row["id"] for row in body["items"]}
        assert all("technical_severity" not in row for row in body["items"])
        rich = next(row for row in body["items"] if row["id"] == str(primary[1]))
        assert rich["primary_reference"]["raw_value"] == "CVE-2026-99001"
        assert rich["observation_count"] == 2 and rich["source_count"] == 1
        assert rich["exposures"] == [
            {
                "protocol": "tcp",
                "port": 443,
                "service": "https",
                "observation_count": 2,
                "sources": ["TEST_SCANNER:scanner-instance-a"],
            }
        ]
        null_context = next(row for row in body["items"] if row["id"] == str(provisional[1]))
        assert null_context["exposures"][0]["protocol"] is None
        assert null_context["exposures"][0]["port"] is None
        assert null_context["exposures"][0]["service"] is None

        summary = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/informational-findings/summary",
            params={"asset_id": str(asset_id)},
        )
        assert summary.status_code == 200, summary.text
        assert summary.json() == {"total": 2, "assets": 1, "observations": 3, "sources": 1}
        for search in (
            "Informational service banner",
            "CVE-2026-99001",
            "1001",
            "informational-read-host",
            "192.0.2.91",
        ):
            filtered = client.get(
                f"/api/v1/tenants/{owner.tenant_id}/informational-findings",
                params={"asset_id": str(asset_id), "search": search},
            )
            assert filtered.status_code == 200, (search, filtered.text)
            assert any(row["id"] == str(primary[1]) for row in filtered.json()["items"])
            matching_summary = client.get(
                f"/api/v1/tenants/{owner.tenant_id}/informational-findings/summary",
                params={"asset_id": str(asset_id), "search": search},
            ).json()
            assert matching_summary["total"] == len(filtered.json()["items"])
        assert client.get(
            f"/api/v1/tenants/{owner.tenant_id}/informational-findings",
            params={"asset_id": str(asset_id), "identity_status": "PROVISIONAL"},
        ).json()["items"][0]["id"] == str(provisional[1])
        assert client.get(
            f"/api/v1/tenants/{owner.tenant_id}/informational-findings",
            params={"asset_id": str(asset_id), "source_system": "TEST_SCANNER"},
        ).json()["items"]
        date_filtered = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/informational-findings",
            params={
                "asset_id": str(asset_id),
                "environment": "production",
                "location": "quito",
                "received_from": "2026-08-21T00:00:00Z",
                "received_to": "2026-08-22T00:00:00Z",
            },
        ).json()["items"]
        assert [row["id"] for row in date_filtered] == [str(primary[1])]

        for sort in (
            "last_observed_desc",
            "first_observed_desc",
            "title_asc",
            "asset_asc",
            "observation_count_desc",
        ):
            first_page = client.get(
                f"/api/v1/tenants/{owner.tenant_id}/informational-findings",
                params={"asset_id": str(asset_id), "sort": sort, "limit": 1},
            )
            assert first_page.status_code == 200, (sort, first_page.text)
            cursor = first_page.json()["next_cursor"]
            assert cursor and "{" not in cursor
            second_page = client.get(
                f"/api/v1/tenants/{owner.tenant_id}/informational-findings",
                params={
                    "asset_id": str(asset_id),
                    "sort": sort,
                    "limit": 1,
                    "cursor": cursor,
                },
            )
            assert second_page.status_code == 200, (sort, second_page.text)
            assert second_page.json()["items"][0]["id"] != first_page.json()["items"][0]["id"]
            incompatible = client.get(
                f"/api/v1/tenants/{owner.tenant_id}/informational-findings",
                params={"sort": "title_asc", "cursor": cursor},
            )
            if sort != "title_asc":
                assert incompatible.status_code == 422

        detail = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/informational-findings/{primary[1]}"
        )
        assert detail.status_code == 200
        assert "technical_severity" not in detail.json()
        assert detail.json()["sources"][0]["observation_count"] == 2
        evidence = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/informational-findings/{primary[1]}/observations"
        )
        assert evidence.status_code == 200
        assert {row["finding_id"] for row in evidence.json()["items"]} == {str(primary[1])}
        assert all(row["normalized_technical_severity"] is None for row in evidence.json()["items"])
        assert (
            foreign_client.get(
                f"/api/v1/tenants/{foreign.tenant_id}/informational-findings/{primary[1]}"
            ).status_code
            == 404
        )

        archived_asset_id = _asset(client, owner, "archived informational host")
        archived_asset_finding = _publish(
            app_engine,
            client,
            owner,
            _input(
                archived_asset_id,
                kind=FindingType.INFORMATIONAL,
                record="archived-asset-information",
                occurrence="archived-asset-information",
                severity=None,
            ),
            uuid4(),
        )
        archived = client.post(
            f"/api/v1/tenants/{owner.tenant_id}/assets/{archived_asset_id}/archive",
            json={"expected_version": 1, "reason": "integration fixture"},
            headers={
                "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME],
                "X-Correlation-ID": str(uuid4()),
            },
        )
        assert archived.status_code == 200
        assert not client.get(
            f"/api/v1/tenants/{owner.tenant_id}/informational-findings",
            params={"asset_id": str(archived_asset_id)},
        ).json()["items"]
        included = client.get(
            f"/api/v1/tenants/{owner.tenant_id}/informational-findings",
            params={"asset_id": str(archived_asset_id), "include_archived_assets": True},
        ).json()["items"]
        assert included[0]["id"] == str(archived_asset_finding[1])

        with migration_engine.begin() as connection:
            connection.execute(
                text(
                    """
                    UPDATE finding.findings
                    SET record_status='ARCHIVED', archived_at=CURRENT_TIMESTAMP,
                        archive_reason='integration fixture', version_no=version_no+1
                    WHERE tenant_id=:tenant_id AND id=:finding_id
                    """
                ),
                {"tenant_id": owner.tenant_id, "finding_id": provisional[1]},
            )
        assert (
            client.get(
                f"/api/v1/tenants/{owner.tenant_id}/informational-findings",
                params={"asset_id": str(asset_id), "record_status": "ARCHIVED"},
            ).json()["items"][0]["record_status"]
            == "ARCHIVED"
        )

        token = client.cookies[SESSION_COOKIE_NAME]
        query_count = 0

        def count_query(*_args: object) -> None:
            nonlocal query_count
            query_count += 1

        with Session(app_engine) as session, session.begin():
            access = begin_tenant_access(session.connection(), token, owner.tenant_id)
            assert access
            event.listen(app_engine, "before_cursor_execute", count_query)
            try:
                page = finding_service.list_findings(
                    session,
                    access,
                    finding_type=FindingType.INFORMATIONAL,
                    limit=100,
                    cursor=None,
                    asset_id=asset_id,
                )
                finding_service.enrich_findings(session, access, tuple(page.items))
            finally:
                event.remove(app_engine, "before_cursor_execute", count_query)
        assert query_count == 7
