"""E2E HTTP + PostgreSQL del cambio y remediación de password."""

from collections.abc import Iterator
from dataclasses import dataclass
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from tivm_core.main import app
from tivm_core.modules.iam.http_auth import CSRF_COOKIE_NAME, SESSION_COOKIE_NAME
from tivm_core.modules.iam.passwords import hash_password
from tivm_core.modules.iam.security_lifecycle import (
    LifecycleConflict,
    LifecyclePersistenceError,
    require_credential_remediation,
)
from tivm_core.modules.iam.session_tokens import digest_token
from tivm_core.modules.iam.sessions import resolve_session

pytestmark = pytest.mark.integration
PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "new correct horse battery staple"


@dataclass(frozen=True, slots=True)
class LifecyclePrincipal:
    principal_id: UUID
    email: str


@pytest.fixture
def lifecycle_http_principal(
    database_engines: tuple[Engine, Engine],
) -> Iterator[LifecyclePrincipal]:
    _, migrator = database_engines
    principal_id: UUID | None = None
    email = f"password-lifecycle-{uuid4().hex}@example.com"
    try:
        with migrator.begin() as connection:
            principal_id = connection.scalar(
                text(
                    "INSERT INTO iam.principals(email,display_name) "
                    "VALUES(:email,'Password Lifecycle') RETURNING id"
                ),
                {"email": email},
            )
            connection.execute(
                text(
                    "INSERT INTO iam.password_credentials(principal_id,password_hash) "
                    "VALUES(:id,:password_hash)"
                ),
                {"id": principal_id, "password_hash": hash_password(PASSWORD)},
            )
        assert principal_id is not None
        yield LifecyclePrincipal(principal_id, email)
    finally:
        if principal_id is not None:
            with migrator.begin() as connection:
                connection.execute(
                    text("DELETE FROM iam.security_events WHERE target_principal_id=:id"),
                    {"id": principal_id},
                )
                connection.execute(
                    text("DELETE FROM iam.authentication_attempts WHERE principal_id=:id"),
                    {"id": principal_id},
                )
                connection.execute(
                    text("DELETE FROM iam.auth_sessions WHERE principal_id=:id"),
                    {"id": principal_id},
                )
                connection.execute(
                    text("DELETE FROM iam.password_credentials WHERE principal_id=:id"),
                    {"id": principal_id},
                )
                connection.execute(
                    text("DELETE FROM iam.principals WHERE id=:id"), {"id": principal_id}
                )


def https_client() -> TestClient:
    return TestClient(app, base_url="https://testserver")


def login(client: TestClient, principal: LifecyclePrincipal, password: str = PASSWORD):
    return client.post("/api/v1/auth/login", json={"email": principal.email, "password": password})


def password_request(
    client: TestClient,
    endpoint: str,
    current_password: str = PASSWORD,
    new_password: str = NEW_PASSWORD,
    csrf_header: str | None = None,
):
    headers = {"X-Correlation-ID": str(uuid4())}
    if csrf_header is not None:
        headers["X-CSRF-Token"] = csrf_header
    return client.post(
        endpoint,
        headers=headers,
        json={"current_password": current_password, "new_password": new_password},
    )


def credential_state(migrator: Engine, principal_id: UUID):
    with migrator.connect() as connection:
        return connection.execute(
            text(
                "SELECT p.security_epoch,p.version_no principal_version,c.password_hash,"
                "c.password_changed_at,c.must_change_password,c.version_no credential_version,"
                "(SELECT count(*) FROM iam.auth_sessions s WHERE s.principal_id=p.id "
                "AND s.revoked_at IS NOT NULL) revoked_sessions,"
                "(SELECT count(*) FROM iam.security_events e WHERE e.target_principal_id=p.id "
                "AND e.event_type='PASSWORD_CHANGED') password_events "
                "FROM iam.principals p JOIN iam.password_credentials c ON c.principal_id=p.id "
                "WHERE p.id=:id"
            ),
            {"id": principal_id},
        ).one()


def activate_remediation(migrator: Engine, principal_id: UUID) -> None:
    with migrator.begin() as connection:
        versions = connection.execute(
            text(
                "SELECT p.version_no principal_version,c.version_no credential_version "
                "FROM iam.principals p JOIN iam.password_credentials c ON c.principal_id=p.id "
                "WHERE p.id=:id"
            ),
            {"id": principal_id},
        ).one()
        result = require_credential_remediation(
            connection,
            principal_id,
            versions.principal_version,
            versions.credential_version,
            principal_id,
            uuid4(),
            "HTTP_E2E",
        )
    assert result == "APPLIED"


def assert_secure_replacement_cookies(response) -> None:
    cookies = response.headers.get_list("set-cookie")
    assert len(cookies) == 4
    replacements = [value for value in cookies if "Max-Age=43200" in value]
    assert len(replacements) == 2
    assert all("Secure" in value and "SameSite=lax" in value for value in replacements)
    session = next(value for value in replacements if SESSION_COOKIE_NAME in value)
    csrf = next(value for value in replacements if CSRF_COOKIE_NAME in value)
    assert "HttpOnly" in session and "HttpOnly" not in csrf


def test_normal_password_change_replaces_session_and_authentication_contract(
    database_engines: tuple[Engine, Engine], lifecycle_http_principal: LifecyclePrincipal
) -> None:
    app_engine, migrator = database_engines
    with https_client() as client:
        assert login(client, lifecycle_http_principal).status_code == 204
        old_session = client.cookies[SESSION_COOKIE_NAME]
        old_csrf = client.cookies[CSRF_COOKIE_NAME]
        before = credential_state(migrator, lifecycle_http_principal.principal_id)
        response = password_request(client, "/api/v1/auth/password/change", csrf_header=old_csrf)
        new_session = client.cookies[SESSION_COOKIE_NAME]
        new_csrf = client.cookies[CSRF_COOKIE_NAME]
        me = client.get("/api/v1/auth/me")

    assert response.status_code == 204 and response.content == b""
    assert response.headers["cache-control"] == "no-store"
    assert_secure_replacement_cookies(response)
    assert new_session != old_session and new_csrf != old_csrf
    assert me.status_code == 200
    after = credential_state(migrator, lifecycle_http_principal.principal_id)
    assert after.security_epoch == before.security_epoch + 1
    assert after.principal_version == before.principal_version + 1
    assert after.credential_version == before.credential_version + 1
    assert after.password_changed_at > before.password_changed_at
    assert not after.must_change_password and after.password_events == 1
    with migrator.connect() as connection:
        old = connection.execute(
            text(
                "SELECT revoked_at,revoke_reason FROM iam.auth_sessions "
                "WHERE session_token_digest=:digest"
            ),
            {"digest": digest_token(old_session)},
        ).one()
        current = connection.execute(
            text(
                "SELECT session_kind,revoked_at FROM iam.auth_sessions "
                "WHERE session_token_digest=:digest"
            ),
            {"digest": digest_token(new_session)},
        ).one()
    assert old.revoked_at is not None and old.revoke_reason == "PASSWORD_CHANGE"
    assert current.session_kind == "NORMAL" and current.revoked_at is None
    with app_engine.connect() as connection:
        assert resolve_session(connection, old_session) is None
        assert resolve_session(connection, new_session) is not None
    with https_client() as old_password_client:
        assert login(old_password_client, lifecycle_http_principal).status_code == 401
        assert login(old_password_client, lifecycle_http_principal, NEW_PASSWORD).status_code == 204


def test_remediation_http_restricted_session_becomes_normal_after_password_change(
    database_engines: tuple[Engine, Engine], lifecycle_http_principal: LifecyclePrincipal
) -> None:
    _, migrator = database_engines
    activate_remediation(migrator, lifecycle_http_principal.principal_id)
    with https_client() as client:
        restricted_login = login(client, lifecycle_http_principal)
        old_session = client.cookies[SESSION_COOKIE_NAME]
        csrf = client.cookies[CSRF_COOKIE_NAME]
        before = credential_state(migrator, lifecycle_http_principal.principal_id)
        me_before = client.get("/api/v1/auth/me")
        tenant_before = client.get(f"/api/v1/tenants/{uuid4()}/access")
        response = password_request(client, "/api/v1/auth/password/remediate", csrf_header=csrf)
        new_session = client.cookies[SESSION_COOKIE_NAME]
        me_after = client.get("/api/v1/auth/me")

    assert restricted_login.status_code == 200
    assert restricted_login.json() == {"state": "CREDENTIAL_REMEDIATION_REQUIRED"}
    assert me_before.status_code == tenant_before.status_code == 403
    assert response.status_code == 204 and response.content == b""
    assert_secure_replacement_cookies(response)
    assert new_session != old_session and me_after.status_code == 200
    after = credential_state(migrator, lifecycle_http_principal.principal_id)
    assert after.security_epoch == before.security_epoch + 1
    assert after.credential_version == before.credential_version + 1
    assert not after.must_change_password and after.password_events == 1
    with migrator.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT session_token_digest,session_kind,revoked_at,revoke_reason "
                "FROM iam.auth_sessions WHERE principal_id=:id"
            ),
            {"id": lifecycle_http_principal.principal_id},
        ).all()
    old = next(row for row in rows if row.session_token_digest == digest_token(old_session))
    new = next(row for row in rows if row.session_token_digest == digest_token(new_session))
    assert old.revoked_at is not None and old.revoke_reason == "PASSWORD_CHANGE"
    assert new.session_kind == "NORMAL" and new.revoked_at is None


@pytest.mark.parametrize(
    ("endpoint", "remediation"),
    [
        ("/api/v1/auth/password/change", False),
        ("/api/v1/auth/password/remediate", True),
    ],
)
@pytest.mark.parametrize(
    "invalid_csrf", ["missing_header", "missing_cookie", "mismatch", "other_session"]
)
def test_password_lifecycle_csrf_failures_have_no_mutation(
    database_engines: tuple[Engine, Engine],
    lifecycle_http_principal: LifecyclePrincipal,
    endpoint: str,
    remediation: bool,
    invalid_csrf: str,
) -> None:
    _, migrator = database_engines
    if remediation:
        activate_remediation(migrator, lifecycle_http_principal.principal_id)
    with https_client() as client:
        assert login(client, lifecycle_http_principal).status_code in {200, 204}
        original_csrf = client.cookies[CSRF_COOKIE_NAME]
        header: str | None = original_csrf
        if invalid_csrf == "missing_header":
            header = None
        elif invalid_csrf == "missing_cookie":
            client.cookies.delete(CSRF_COOKIE_NAME)
        elif invalid_csrf == "mismatch":
            header = "different-csrf-token"
        else:
            with https_client() as other:
                assert login(other, lifecycle_http_principal).status_code in {200, 204}
                header = other.cookies[CSRF_COOKIE_NAME]
        before = credential_state(migrator, lifecycle_http_principal.principal_id)
        response = password_request(client, endpoint, csrf_header=header)

    assert response.status_code == 403
    assert response.json() == {"detail": "CSRF validation failed"}
    assert "set-cookie" not in response.headers
    after = credential_state(migrator, lifecycle_http_principal.principal_id)
    assert tuple(after) == tuple(before)


@pytest.mark.parametrize(
    "endpoint",
    ["/api/v1/auth/password/change", "/api/v1/auth/password/remediate"],
)
def test_password_lifecycle_missing_or_invalid_session_is_401(
    endpoint: str,
) -> None:
    with https_client() as client:
        response = password_request(client, endpoint, csrf_header="csrf-token")
        assert response.status_code == 401
        client.cookies.set(SESSION_COOKIE_NAME, "invalid-session-token")
        client.cookies.set(CSRF_COOKIE_NAME, "csrf-token")
        invalid = password_request(client, endpoint, csrf_header="csrf-token")
    assert invalid.status_code == 401


@pytest.mark.parametrize(
    ("current_password", "new_password", "expected_status"),
    [
        ("incorrect password value", NEW_PASSWORD, 403),
        (PASSWORD, PASSWORD, 422),
    ],
)
def test_password_change_proof_failures_do_not_mutate(
    database_engines: tuple[Engine, Engine],
    lifecycle_http_principal: LifecyclePrincipal,
    current_password: str,
    new_password: str,
    expected_status: int,
) -> None:
    _, migrator = database_engines
    with https_client() as client:
        assert login(client, lifecycle_http_principal).status_code == 204
        csrf = client.cookies[CSRF_COOKIE_NAME]
        before = credential_state(migrator, lifecycle_http_principal.principal_id)
        response = password_request(
            client,
            "/api/v1/auth/password/change",
            current_password=current_password,
            new_password=new_password,
            csrf_header=csrf,
        )
    assert response.status_code == expected_status
    assert "set-cookie" not in response.headers
    assert tuple(credential_state(migrator, lifecycle_http_principal.principal_id)) == tuple(before)


def test_password_change_stale_apply_is_409_without_partial_mutation(
    database_engines: tuple[Engine, Engine],
    lifecycle_http_principal: LifecyclePrincipal,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, migrator = database_engines
    with https_client() as client:
        assert login(client, lifecycle_http_principal).status_code == 204
        csrf = client.cookies[CSRF_COOKIE_NAME]
        before = credential_state(migrator, lifecycle_http_principal.principal_id)
        monkeypatch.setattr(
            "tivm_core.modules.iam.http_auth.apply_password_change",
            lambda *_args: (_ for _ in ()).throw(LifecycleConflict("stale")),
        )
        response = password_request(client, "/api/v1/auth/password/change", csrf_header=csrf)
    assert response.status_code == 409
    assert tuple(credential_state(migrator, lifecycle_http_principal.principal_id)) == tuple(before)


def test_post_change_issue_failure_keeps_password_change_and_allows_relogin(
    database_engines: tuple[Engine, Engine],
    lifecycle_http_principal: LifecyclePrincipal,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app_engine, migrator = database_engines
    with https_client() as client:
        assert login(client, lifecycle_http_principal).status_code == 204
        old_session = client.cookies[SESSION_COOKIE_NAME]
        csrf = client.cookies[CSRF_COOKIE_NAME]
        before = credential_state(migrator, lifecycle_http_principal.principal_id)
        monkeypatch.setattr(
            "tivm_core.modules.iam.http_auth.issue_after_password_change",
            lambda *_args: (_ for _ in ()).throw(LifecyclePersistenceError("unavailable")),
        )
        response = password_request(client, "/api/v1/auth/password/change", csrf_header=csrf)
        assert SESSION_COOKIE_NAME not in client.cookies
        assert CSRF_COOKIE_NAME not in client.cookies

    assert response.status_code == 204
    assert len(response.headers.get_list("set-cookie")) == 2
    after = credential_state(migrator, lifecycle_http_principal.principal_id)
    assert after.security_epoch == before.security_epoch + 1
    assert after.credential_version == before.credential_version + 1
    assert after.password_events == 1 and after.revoked_sessions == 1
    with app_engine.connect() as connection:
        assert resolve_session(connection, old_session) is None
    with https_client() as relogin:
        assert login(relogin, lifecycle_http_principal).status_code == 401
        assert login(relogin, lifecycle_http_principal, NEW_PASSWORD).status_code == 204
