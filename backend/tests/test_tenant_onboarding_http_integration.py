"""E2E del onboarding offline hasta autorización tenant mediante HTTP."""

from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from tivm_core.admin.bootstrap_tenant import BootstrapArguments, InitialPassword, bootstrap
from tivm_core.main import app
from tivm_core.modules.iam.http_auth import CSRF_COOKIE_NAME, SESSION_COOKIE_NAME
from tivm_core.modules.iam.passwords import verify_password
from tivm_core.modules.iam.role_models import CAPABILITY_CODES

pytestmark = pytest.mark.integration

PASSWORD = "correct horse battery staple"


def _values(
    *,
    principal_id: UUID,
    principal_email: str,
    tenant_id: UUID,
    suffix: str,
    label: str,
) -> BootstrapArguments:
    return BootstrapArguments(
        operation_id=uuid4(),
        principal_id=principal_id,
        principal_email=principal_email,
        principal_display_name="Operational Tenant Owner",
        tenant_id=tenant_id,
        tenant_slug=f"onboarding-{label}-{suffix}",
        tenant_display_name=f"Onboarding {label.title()}",
        tenant_legal_name=None,
        reason="operational tenant onboarding E2E",
    )


def _cleanup(
    migration_engine: Engine,
    *,
    principal_id: UUID,
    tenant_ids: tuple[UUID, ...],
) -> None:
    with migration_engine.begin() as connection:
        parameters = {"principal_id": principal_id, "tenant_ids": list(tenant_ids)}
        connection.execute(
            text("DELETE FROM iam.security_events WHERE target_principal_id=:principal_id"),
            parameters,
        )
        connection.execute(
            text("DELETE FROM iam.auth_sessions WHERE principal_id=:principal_id"), parameters
        )
        connection.execute(
            text("DELETE FROM iam.authentication_attempts WHERE principal_id=:principal_id"),
            parameters,
        )
        connection.execute(
            text("DELETE FROM iam.authorization_role_events WHERE tenant_id=ANY(:tenant_ids)"),
            parameters,
        )
        connection.execute(
            text("DELETE FROM iam.membership_roles WHERE tenant_id=ANY(:tenant_ids)"), parameters
        )
        connection.execute(
            text("DELETE FROM iam.tenant_role_capabilities WHERE tenant_id=ANY(:tenant_ids)"),
            parameters,
        )
        connection.execute(
            text("DELETE FROM iam.tenant_roles WHERE tenant_id=ANY(:tenant_ids)"), parameters
        )
        connection.execute(
            text("DELETE FROM iam.authorization_events WHERE tenant_id=ANY(:tenant_ids)"),
            parameters,
        )
        connection.execute(
            text("DELETE FROM iam.memberships WHERE tenant_id=ANY(:tenant_ids)"), parameters
        )
        connection.execute(
            text("DELETE FROM iam.password_credentials WHERE principal_id=:principal_id"),
            parameters,
        )
        connection.execute(text("DELETE FROM iam.tenants WHERE id=ANY(:tenant_ids)"), parameters)
        connection.execute(text("DELETE FROM iam.principals WHERE id=:principal_id"), parameters)


def test_onboarding_login_list_and_access_are_tenant_isolated(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration_engine = database_engines
    suffix = uuid4().hex[:12]
    principal_email = f"onboarding-owner-{suffix}@example.test"
    principal_id: UUID | None = None
    tenant_ids: tuple[UUID, ...] = ()

    try:
        with migration_engine.begin() as connection:
            principal_id, target_id, suspended_id, archived_id, foreign_id = connection.execute(
                text("SELECT uuidv7(),uuidv7(),uuidv7(),uuidv7(),uuidv7()")
            ).one()
            tenant_ids = (target_id, suspended_id, archived_id, foreign_id)
            password = InitialPassword(PASSWORD)
            target_result = bootstrap(
                connection,
                _values(
                    principal_id=principal_id,
                    principal_email=principal_email,
                    tenant_id=target_id,
                    suffix=suffix,
                    label="target",
                ),
                password,
            )
            bootstrap(
                connection,
                _values(
                    principal_id=principal_id,
                    principal_email=principal_email,
                    tenant_id=suspended_id,
                    suffix=suffix,
                    label="suspended",
                ),
                password,
            )
            bootstrap(
                connection,
                _values(
                    principal_id=principal_id,
                    principal_email=principal_email,
                    tenant_id=archived_id,
                    suffix=suffix,
                    label="archived",
                ),
                password,
            )
            connection.execute(
                text(
                    "UPDATE iam.tenants SET status=CASE id "
                    "WHEN :suspended_id THEN 'SUSPENDED' "
                    "WHEN :archived_id THEN 'ARCHIVED' ELSE status END "
                    "WHERE id IN (:suspended_id,:archived_id)"
                ),
                {"suspended_id": suspended_id, "archived_id": archived_id},
            )
            connection.execute(
                text(
                    "INSERT INTO iam.tenants (id,slug,display_name,status) "
                    "VALUES (:id,:slug,'Foreign Tenant','ACTIVE')"
                ),
                {"id": foreign_id, "slug": f"onboarding-foreign-{suffix}"},
            )

        assert target_result["credential_result"] == "APPLIED"
        with migration_engine.connect() as connection:
            target_state = connection.execute(
                text(
                    "SELECT t.status AS tenant_status,p.status AS principal_status,"
                    "c.password_hash,c.must_change_password,m.status AS membership_status,"
                    "r.code AS role_code,mr.status AS assignment_status "
                    "FROM iam.tenants t JOIN iam.memberships m ON m.tenant_id=t.id "
                    "JOIN iam.principals p ON p.id=m.principal_id "
                    "JOIN iam.password_credentials c ON c.principal_id=p.id "
                    "JOIN iam.membership_roles mr ON mr.membership_id=m.id "
                    "AND mr.tenant_id=m.tenant_id "
                    "JOIN iam.tenant_roles r ON r.id=mr.role_id AND r.tenant_id=mr.tenant_id "
                    "WHERE t.id=:tenant_id AND p.id=:principal_id"
                ),
                {"tenant_id": target_id, "principal_id": principal_id},
            ).one()
            catalog_counts = connection.execute(
                text(
                    "SELECT (SELECT count(*) FROM iam.tenant_roles WHERE tenant_id=:tenant_id),"
                    "(SELECT count(*) FROM iam.tenant_role_capabilities "
                    "WHERE tenant_id=:tenant_id)"
                ),
                {"tenant_id": target_id},
            ).one()

        assert target_state.tenant_status == "ACTIVE"
        assert target_state.principal_status == "ACTIVE"
        assert target_state.password_hash.startswith("$argon2id$")
        assert verify_password(target_state.password_hash, PASSWORD).valid is True
        assert target_state.must_change_password is False
        assert target_state.membership_status == "ACTIVE"
        assert target_state.role_code == "OWNER"
        assert target_state.assignment_status == "ACTIVE"
        assert catalog_counts == (3, 37)

        with TestClient(app, base_url="https://testserver") as client:
            login = client.post(
                "/api/v1/auth/login",
                json={"email": principal_email, "password": PASSWORD},
            )
            assert login.status_code == 204
            assert client.cookies.get(SESSION_COOKIE_NAME)
            assert client.cookies.get(CSRF_COOKIE_NAME)

            tenant_list = client.get("/api/v1/tenants")
            assert tenant_list.status_code == 200
            assert tenant_list.json() == {
                "items": [
                    {
                        "id": str(target_id),
                        "slug": f"onboarding-target-{suffix}",
                        "display_name": "Onboarding Target",
                    }
                ]
            }

            access = client.get(f"/api/v1/tenants/{target_id}/access")
            assert access.status_code == 200
            assert access.json()["tenant"] == tenant_list.json()["items"][0]
            assert access.json()["capabilities"] == sorted(CAPABILITY_CODES)

            for inaccessible_id in (foreign_id, suspended_id, archived_id):
                denied = client.get(f"/api/v1/tenants/{inaccessible_id}/access")
                assert denied.status_code == 404
                assert denied.json() == {"detail": "Not found"}
    finally:
        if principal_id is not None and tenant_ids:
            _cleanup(
                migration_engine,
                principal_id=principal_id,
                tenant_ids=tenant_ids,
            )
