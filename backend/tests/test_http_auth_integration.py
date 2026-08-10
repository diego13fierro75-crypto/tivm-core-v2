"""Integraciones HTTP preparadas para ejecutarse después del upgrade I1B.2B."""

from collections.abc import Iterator
from dataclasses import dataclass
from uuid import UUID, uuid4

import pytest
from argon2 import PasswordHasher
from argon2.low_level import Type
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from tivm_core.main import app
from tivm_core.modules.iam.authentication import authenticate_principal_and_issue
from tivm_core.modules.iam.http_auth import CSRF_COOKIE_NAME, SESSION_COOKIE_NAME
from tivm_core.modules.iam.passwords import hash_password
from tivm_core.modules.iam.session_tokens import digest_token
from tivm_core.modules.iam.sessions import SessionPersistenceError, resolve_session

pytestmark = pytest.mark.integration

PASSWORD = "correct horse battery staple"


@dataclass(frozen=True, slots=True)
class TemporaryPrincipal:
    principal_id: UUID
    email: str
    password: str


@pytest.fixture
def temporary_http_principal(
    database_engines: tuple[Engine, Engine],
) -> Iterator[TemporaryPrincipal]:
    """Crea un principal con credencial y elimina toda evidencia en finally."""
    _, migration_engine = database_engines
    principal_id: UUID | None = None
    email = f"i1b2b-{uuid4().hex}@example.com"
    try:
        with migration_engine.begin() as connection:
            principal_id = connection.scalar(
                text(
                    "INSERT INTO iam.principals (email, display_name) "
                    "VALUES (:email, 'I1B.2B Temporary Principal') RETURNING id"
                ),
                {"email": email},
            )
            connection.execute(
                text(
                    "INSERT INTO iam.password_credentials (principal_id, password_hash) "
                    "VALUES (:principal_id, :password_hash)"
                ),
                {"principal_id": principal_id, "password_hash": hash_password(PASSWORD)},
            )
        assert principal_id is not None
        yield TemporaryPrincipal(principal_id, email, PASSWORD)
    finally:
        if principal_id is not None:
            with migration_engine.begin() as connection:
                # This fixture owns the principal and its complete isolated audit graph.
                connection.execute(
                    text(
                        "DELETE FROM iam.security_events WHERE target_principal_id = :principal_id"
                    ),
                    {"principal_id": principal_id},
                )
                connection.execute(
                    text(
                        "DELETE FROM iam.authentication_attempts WHERE principal_id = :principal_id"
                    ),
                    {"principal_id": principal_id},
                )
                connection.execute(
                    text("DELETE FROM iam.auth_sessions WHERE principal_id = :principal_id"),
                    {"principal_id": principal_id},
                )
                connection.execute(
                    text("DELETE FROM iam.password_credentials WHERE principal_id = :principal_id"),
                    {"principal_id": principal_id},
                )
                connection.execute(
                    text("DELETE FROM iam.principals WHERE id = :principal_id"),
                    {"principal_id": principal_id},
                )


def https_client() -> TestClient:
    return TestClient(app, base_url="https://testserver")


def login(client: TestClient, principal: TemporaryPrincipal):
    return client.post(
        "/api/v1/auth/login",
        json={"email": principal.email, "password": principal.password},
    )


def test_login_issues_secure_opaque_cookies_and_only_persists_digests(
    database_engines: tuple[Engine, Engine],
    temporary_http_principal: TemporaryPrincipal,
) -> None:
    _, migration_engine = database_engines
    with https_client() as client:
        response = login(client, temporary_http_principal)

        assert response.status_code == 204
        assert response.content == b""
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["pragma"] == "no-cache"
        session_token = response.cookies[SESSION_COOKIE_NAME]
        csrf_token = response.cookies[CSRF_COOKIE_NAME]
        headers = response.headers.get_list("set-cookie")
        assert all("Secure" in value and "SameSite=lax" in value for value in headers)
        assert any(SESSION_COOKIE_NAME in value and "HttpOnly" in value for value in headers)
        assert any(CSRF_COOKIE_NAME in value and "HttpOnly" not in value for value in headers)

    with migration_engine.connect() as connection:
        stored = connection.execute(
            text(
                "SELECT session_token_digest, csrf_token_digest "
                "FROM iam.auth_sessions WHERE principal_id = :principal_id"
            ),
            {"principal_id": temporary_http_principal.principal_id},
        ).one()

    assert stored.session_token_digest == digest_token(session_token)
    assert stored.csrf_token_digest == digest_token(csrf_token)
    assert session_token.encode() not in (stored.session_token_digest, stored.csrf_token_digest)
    assert csrf_token.encode() not in (stored.session_token_digest, stored.csrf_token_digest)


def test_all_invalid_login_states_have_identical_unauthorized_response(
    database_engines: tuple[Engine, Engine],
    temporary_http_principal: TemporaryPrincipal,
) -> None:
    _, migration_engine = database_engines

    def request(email: str, password: str):
        with https_client() as client:
            return client.post("/api/v1/auth/login", json={"email": email, "password": password})

    responses = [
        request(temporary_http_principal.email, "incorrect password value"),
        request(f"missing-{uuid4().hex}@example.com", temporary_http_principal.password),
    ]
    with migration_engine.begin() as connection:
        connection.execute(
            text("UPDATE iam.principals SET status = 'DISABLED' WHERE id = :principal_id"),
            {"principal_id": temporary_http_principal.principal_id},
        )
    responses.append(request(temporary_http_principal.email, temporary_http_principal.password))
    with migration_engine.begin() as connection:
        connection.execute(
            text("UPDATE iam.principals SET status = 'ACTIVE' WHERE id = :principal_id"),
            {"principal_id": temporary_http_principal.principal_id},
        )
        connection.execute(
            text("DELETE FROM iam.password_credentials WHERE principal_id = :principal_id"),
            {"principal_id": temporary_http_principal.principal_id},
        )
    responses.append(request(temporary_http_principal.email, temporary_http_principal.password))

    assert {
        (
            response.status_code,
            response.text,
            response.headers["cache-control"],
            response.headers["pragma"],
        )
        for response in responses
    } == {(401, '{"detail":"Invalid credentials"}', "no-store", "no-cache")}
    assert all("set-cookie" not in response.headers for response in responses)
    with migration_engine.connect() as connection:
        assert (
            connection.scalar(
                text("SELECT count(*) FROM iam.auth_sessions WHERE principal_id = :principal_id"),
                {"principal_id": temporary_http_principal.principal_id},
            )
            == 0
        )


def test_locked_principal_gets_uniform_http_401_with_correct_password(
    database_engines: tuple[Engine, Engine],
    temporary_http_principal: TemporaryPrincipal,
) -> None:
    _, migration_engine = database_engines
    invalid_responses = []
    with https_client() as client:
        for _ in range(5):
            invalid_responses.append(
                client.post(
                    "/api/v1/auth/login",
                    json={
                        "email": temporary_http_principal.email,
                        "password": "incorrect password value",
                    },
                )
            )

        with migration_engine.connect() as connection:
            locked_credential = connection.execute(
                text(
                    "SELECT failed_attempts, locked_until, version_no "
                    "FROM iam.password_credentials WHERE principal_id = :principal_id"
                ),
                {"principal_id": temporary_http_principal.principal_id},
            ).one()
            sessions_before = connection.scalar(
                text("SELECT count(*) FROM iam.auth_sessions WHERE principal_id = :principal_id"),
                {"principal_id": temporary_http_principal.principal_id},
            )
            attempts_before = connection.scalar(
                text(
                    "SELECT count(*) FROM iam.authentication_attempts "
                    "WHERE principal_id = :principal_id"
                ),
                {"principal_id": temporary_http_principal.principal_id},
            )
            fifth_outcome = connection.scalar(
                text(
                    "SELECT outcome FROM iam.authentication_attempts "
                    "WHERE principal_id = :principal_id ORDER BY started_at DESC LIMIT 1"
                ),
                {"principal_id": temporary_http_principal.principal_id},
            )

        blocked_response = login(client, temporary_http_principal)

    expected_contract = (401, '{"detail":"Invalid credentials"}', "no-store", "no-cache")
    assert all(
        (
            response.status_code,
            response.text,
            response.headers["cache-control"],
            response.headers["pragma"],
        )
        == expected_contract
        for response in invalid_responses
    )
    assert (
        blocked_response.status_code,
        blocked_response.text,
        blocked_response.headers["cache-control"],
        blocked_response.headers["pragma"],
    ) == expected_contract
    assert "set-cookie" not in blocked_response.headers
    assert locked_credential.failed_attempts == 5
    assert locked_credential.locked_until is not None
    assert fifth_outcome == "LOCKED"

    with migration_engine.connect() as connection:
        after = connection.execute(
            text(
                "SELECT c.failed_attempts, c.locked_until, c.version_no, "
                "p.last_authenticated_at "
                "FROM iam.password_credentials c JOIN iam.principals p "
                "ON p.id = c.principal_id WHERE c.principal_id = :principal_id"
            ),
            {"principal_id": temporary_http_principal.principal_id},
        ).one()
        sessions_after = connection.scalar(
            text("SELECT count(*) FROM iam.auth_sessions WHERE principal_id = :principal_id"),
            {"principal_id": temporary_http_principal.principal_id},
        )
        ledger = connection.execute(
            text(
                "SELECT outcome, finished_at FROM iam.authentication_attempts "
                "WHERE principal_id = :principal_id ORDER BY started_at"
            ),
            {"principal_id": temporary_http_principal.principal_id},
        ).all()

    assert after.failed_attempts == 5
    assert after.locked_until == locked_credential.locked_until
    assert after.version_no == locked_credential.version_no
    assert after.last_authenticated_at is None
    assert sessions_before == sessions_after == 0
    assert attempts_before == 5
    assert len(ledger) == attempts_before + 1
    assert ledger[-1].outcome == "LOCKED"
    assert ledger[-1].finished_at is not None
    assert all(row.outcome != "PENDING" for row in ledger)


def test_issue_session_failure_rolls_back_successful_authentication_state(
    database_engines: tuple[Engine, Engine],
    temporary_http_principal: TemporaryPrincipal,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, migration_engine = database_engines
    legacy_hash = PasswordHasher(
        time_cost=2,
        memory_cost=32_768,
        parallelism=2,
        hash_len=32,
        salt_len=16,
        type=Type.ID,
    ).hash(PASSWORD)
    with migration_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE iam.password_credentials SET password_hash = :password_hash, "
                "failed_attempts = 3, locked_until = NULL "
                "WHERE principal_id = :principal_id"
            ),
            {
                "principal_id": temporary_http_principal.principal_id,
                "password_hash": legacy_hash,
            },
        )

    with migration_engine.connect() as connection:
        before_credential = connection.execute(
            text(
                "SELECT password_hash, password_changed_at, version_no, failed_attempts, "
                "locked_until FROM iam.password_credentials WHERE principal_id = :principal_id"
            ),
            {"principal_id": temporary_http_principal.principal_id},
        ).one()
        before_principal = connection.execute(
            text(
                "SELECT version_no, last_authenticated_at FROM iam.principals "
                "WHERE id = :principal_id"
            ),
            {"principal_id": temporary_http_principal.principal_id},
        ).one()
        attempts_before = connection.scalar(
            text(
                "SELECT count(*) FROM iam.authentication_attempts "
                "WHERE principal_id = :principal_id"
            ),
            {"principal_id": temporary_http_principal.principal_id},
        )
        sessions_before = connection.scalar(
            text("SELECT count(*) FROM iam.auth_sessions WHERE principal_id = :principal_id"),
            {"principal_id": temporary_http_principal.principal_id},
        )

    atomic_finish_reached = False

    def unavailable_atomic_finish(*args, **kwargs):
        nonlocal atomic_finish_reached
        result = authenticate_principal_and_issue(*args, **kwargs)
        assert result.issued_session is not None
        atomic_finish_reached = True
        raise SessionPersistenceError("session persistence unavailable")

    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.authenticate_principal_and_issue",
        unavailable_atomic_finish,
    )
    with https_client() as client:
        response = login(client, temporary_http_principal)
        assert SESSION_COOKIE_NAME not in client.cookies
        assert CSRF_COOKIE_NAME not in client.cookies

    assert atomic_finish_reached is True
    assert response.status_code == 503
    assert response.json() == {"detail": "Service unavailable"}
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"
    assert "set-cookie" not in response.headers

    with migration_engine.connect() as connection:
        after_credential = connection.execute(
            text(
                "SELECT password_hash, password_changed_at, version_no, failed_attempts, "
                "locked_until FROM iam.password_credentials WHERE principal_id = :principal_id"
            ),
            {"principal_id": temporary_http_principal.principal_id},
        ).one()
        after_principal = connection.execute(
            text(
                "SELECT version_no, last_authenticated_at FROM iam.principals "
                "WHERE id = :principal_id"
            ),
            {"principal_id": temporary_http_principal.principal_id},
        ).one()
        attempts_after = connection.scalar(
            text(
                "SELECT count(*) FROM iam.authentication_attempts "
                "WHERE principal_id = :principal_id"
            ),
            {"principal_id": temporary_http_principal.principal_id},
        )
        sessions_after = connection.scalar(
            text("SELECT count(*) FROM iam.auth_sessions WHERE principal_id = :principal_id"),
            {"principal_id": temporary_http_principal.principal_id},
        )

    assert tuple(after_credential) == tuple(before_credential)
    assert tuple(after_principal) == tuple(before_principal)
    assert attempts_after == attempts_before == 0
    assert sessions_after == sessions_before == 0


def test_malformed_stored_hash_matches_wrong_password_http_contract(
    database_engines: tuple[Engine, Engine],
    temporary_http_principal: TemporaryPrincipal,
) -> None:
    _, migration_engine = database_engines
    malformed_hash = "$argon2id$" + "malformed" * 8

    with https_client() as client:
        wrong_password = client.post(
            "/api/v1/auth/login",
            json={
                "email": temporary_http_principal.email,
                "password": "incorrect password value",
            },
        )
        with migration_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE iam.password_credentials SET password_hash = :password_hash "
                    "WHERE principal_id = :principal_id"
                ),
                {
                    "principal_id": temporary_http_principal.principal_id,
                    "password_hash": malformed_hash,
                },
            )
        malformed = client.post(
            "/api/v1/auth/login",
            json={
                "email": temporary_http_principal.email,
                "password": temporary_http_principal.password,
            },
        )

    expected = (401, '{"detail":"Invalid credentials"}', "no-store", "no-cache")
    assert (
        wrong_password.status_code,
        wrong_password.text,
        wrong_password.headers["cache-control"],
        wrong_password.headers["pragma"],
    ) == expected
    assert (
        malformed.status_code,
        malformed.text,
        malformed.headers["cache-control"],
        malformed.headers["pragma"],
    ) == expected
    assert "set-cookie" not in wrong_password.headers
    assert "set-cookie" not in malformed.headers
    with migration_engine.connect() as connection:
        assert (
            connection.scalar(
                text("SELECT count(*) FROM iam.auth_sessions WHERE principal_id = :principal_id"),
                {"principal_id": temporary_http_principal.principal_id},
            )
            == 0
        )


def test_me_returns_safe_fields_without_touching_session(
    database_engines: tuple[Engine, Engine],
    temporary_http_principal: TemporaryPrincipal,
) -> None:
    _, migration_engine = database_engines
    with https_client() as client:
        assert login(client, temporary_http_principal).status_code == 204
        with migration_engine.connect() as connection:
            before = connection.execute(
                text(
                    "SELECT last_seen_at, version_no FROM iam.auth_sessions "
                    "WHERE principal_id = :principal_id"
                ),
                {"principal_id": temporary_http_principal.principal_id},
            ).one()
        response = client.get("/api/v1/auth/me")
        with migration_engine.connect() as connection:
            after = connection.execute(
                text(
                    "SELECT last_seen_at, version_no FROM iam.auth_sessions "
                    "WHERE principal_id = :principal_id"
                ),
                {"principal_id": temporary_http_principal.principal_id},
            ).one()

    assert response.status_code == 200
    assert response.json() == {
        "id": str(temporary_http_principal.principal_id),
        "email": temporary_http_principal.email,
        "display_name": "I1B.2B Temporary Principal",
        "status": "ACTIVE",
    }
    assert set(response.json()) == {"id", "email", "display_name", "status"}
    assert tuple(after) == tuple(before)


def test_me_rejects_missing_fake_revoked_expired_and_disabled_sessions(
    database_engines: tuple[Engine, Engine],
    temporary_http_principal: TemporaryPrincipal,
) -> None:
    _, migration_engine = database_engines
    with https_client() as client:
        assert client.get("/api/v1/auth/me").status_code == 401
        client.cookies.set(SESSION_COOKIE_NAME, "fake-session-token")
        assert client.get("/api/v1/auth/me").status_code == 401
        client.cookies.clear()
        assert login(client, temporary_http_principal).status_code == 204
        with migration_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE iam.auth_sessions SET revoked_at = clock_timestamp(), "
                    "revoke_reason = 'ADMIN' WHERE principal_id = :principal_id"
                ),
                {"principal_id": temporary_http_principal.principal_id},
            )
        assert client.get("/api/v1/auth/me").status_code == 401

        client.cookies.clear()
        assert login(client, temporary_http_principal).status_code == 204
        with migration_engine.begin() as connection:
            connection.execute(
                text(
                    "WITH test_clock AS (SELECT clock_timestamp() AS now) "
                    "UPDATE iam.auth_sessions SET "
                    "created_at = test_clock.now - INTERVAL '2 hours', "
                    "last_seen_at = test_clock.now - INTERVAL '90 minutes', "
                    "idle_expires_at = test_clock.now - INTERVAL '60 minutes', "
                    "absolute_expires_at = test_clock.now + INTERVAL '60 minutes' "
                    "FROM test_clock "
                    "WHERE session_token_digest = :digest"
                ),
                {"digest": digest_token(client.cookies[SESSION_COOKIE_NAME])},
            )
        assert client.get("/api/v1/auth/me").status_code == 401

        client.cookies.clear()
        assert login(client, temporary_http_principal).status_code == 204
        with migration_engine.begin() as connection:
            connection.execute(
                text("UPDATE iam.principals SET status = 'DISABLED' WHERE id = :principal_id"),
                {"principal_id": temporary_http_principal.principal_id},
            )
        assert client.get("/api/v1/auth/me").status_code == 401


def test_logout_revokes_with_logout_reason_and_deletes_cookies(
    database_engines: tuple[Engine, Engine],
    temporary_http_principal: TemporaryPrincipal,
) -> None:
    app_engine, migration_engine = database_engines
    with https_client() as client:
        assert login(client, temporary_http_principal).status_code == 204
        session_token = client.cookies[SESSION_COOKIE_NAME]
        csrf_token = client.cookies[CSRF_COOKIE_NAME]
        response = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf_token})
        assert SESSION_COOKIE_NAME not in client.cookies
        assert CSRF_COOKIE_NAME not in client.cookies

    assert response.status_code == 204
    assert response.content == b""
    assert response.headers["cache-control"] == "no-store"
    deletion_headers = response.headers.get_list("set-cookie")
    assert len(deletion_headers) == 2
    session_deletion = next(value for value in deletion_headers if SESSION_COOKIE_NAME in value)
    csrf_deletion = next(value for value in deletion_headers if CSRF_COOKIE_NAME in value)
    for value in deletion_headers:
        assert "Path=/" in value
        assert "Secure" in value
        assert "Max-Age=0" in value
        assert "Domain=" not in value
    assert "HttpOnly" in session_deletion
    assert "HttpOnly" not in csrf_deletion
    with migration_engine.connect() as connection:
        state = connection.execute(
            text(
                "SELECT revoked_at, revoke_reason FROM iam.auth_sessions "
                "WHERE principal_id = :principal_id"
            ),
            {"principal_id": temporary_http_principal.principal_id},
        ).one()
    assert state.revoked_at is not None
    assert state.revoke_reason == "LOGOUT"
    with app_engine.connect() as connection:
        assert resolve_session(connection, session_token) is None


def test_disabled_principal_logout_is_unauthorized_and_deletes_cookies(
    database_engines: tuple[Engine, Engine],
    temporary_http_principal: TemporaryPrincipal,
) -> None:
    _, migration_engine = database_engines
    with https_client() as client:
        assert login(client, temporary_http_principal).status_code == 204
        csrf_token = client.cookies[CSRF_COOKIE_NAME]
        with migration_engine.begin() as connection:
            connection.execute(
                text("UPDATE iam.principals SET status = 'DISABLED' WHERE id = :principal_id"),
                {"principal_id": temporary_http_principal.principal_id},
            )

        response = client.post(
            "/api/v1/auth/logout",
            headers={"X-CSRF-Token": csrf_token},
        )
        assert SESSION_COOKIE_NAME not in client.cookies
        assert CSRF_COOKIE_NAME not in client.cookies

    assert response.status_code == 401
    assert response.json() == {"detail": "Authentication required"}
    with migration_engine.connect() as connection:
        state = connection.execute(
            text(
                "SELECT revoked_at, revoke_reason FROM iam.auth_sessions "
                "WHERE principal_id = :principal_id"
            ),
            {"principal_id": temporary_http_principal.principal_id},
        ).one()
        logout_events = connection.scalar(
            text(
                "SELECT count(*) FROM iam.security_events "
                "WHERE target_principal_id = :principal_id "
                "AND event_type = 'SESSION_LOGOUT'"
            ),
            {"principal_id": temporary_http_principal.principal_id},
        )
    assert state.revoked_at is None
    assert state.revoke_reason is None
    assert logout_events == 0


@pytest.mark.parametrize("invalid_state", ["REVOKED", "EXPIRED", "STALE_EPOCH"])
def test_invalid_session_logout_is_uniform_and_preserves_historical_state(
    database_engines: tuple[Engine, Engine],
    temporary_http_principal: TemporaryPrincipal,
    invalid_state: str,
) -> None:
    _, migration_engine = database_engines
    with https_client() as client:
        assert login(client, temporary_http_principal).status_code == 204
        session_token = client.cookies[SESSION_COOKIE_NAME]
        csrf_token = client.cookies[CSRF_COOKIE_NAME]
        session_digest = digest_token(session_token)
        with migration_engine.begin() as connection:
            if invalid_state == "REVOKED":
                connection.execute(
                    text(
                        "UPDATE iam.auth_sessions SET revoked_at = clock_timestamp(), "
                        "revoke_reason = 'ADMIN', updated_at = clock_timestamp(), "
                        "version_no = version_no + 1 WHERE session_token_digest = :digest"
                    ),
                    {"digest": session_digest},
                )
            elif invalid_state == "EXPIRED":
                connection.execute(
                    text(
                        "WITH test_clock AS (SELECT clock_timestamp() AS now) "
                        "UPDATE iam.auth_sessions SET "
                        "created_at = test_clock.now - INTERVAL '3 minutes', "
                        "last_seen_at = test_clock.now - INTERVAL '2 minutes', "
                        "idle_expires_at = test_clock.now - INTERVAL '1 minute', "
                        "absolute_expires_at = test_clock.now + INTERVAL '1 hour' "
                        "FROM test_clock "
                        "WHERE session_token_digest = :digest"
                    ),
                    {"digest": session_digest},
                )
            else:
                connection.execute(
                    text(
                        "UPDATE iam.principals SET security_epoch = security_epoch + 1, "
                        "version_no = version_no + 1 WHERE id = :principal_id"
                    ),
                    {"principal_id": temporary_http_principal.principal_id},
                )

        response = client.post(
            "/api/v1/auth/logout",
            headers={"X-CSRF-Token": csrf_token},
        )
        assert SESSION_COOKIE_NAME not in client.cookies
        assert CSRF_COOKIE_NAME not in client.cookies

    assert response.status_code == 401
    assert response.json() == {"detail": "Authentication required"}
    with migration_engine.connect() as connection:
        state = connection.execute(
            text(
                "SELECT revoked_at, revoke_reason FROM iam.auth_sessions "
                "WHERE session_token_digest = :digest"
            ),
            {"digest": session_digest},
        ).one()
        logout_events = connection.scalar(
            text(
                "SELECT count(*) FROM iam.security_events "
                "WHERE target_principal_id = :principal_id "
                "AND event_type = 'SESSION_LOGOUT'"
            ),
            {"principal_id": temporary_http_principal.principal_id},
        )
    if invalid_state == "REVOKED":
        assert state.revoked_at is not None
        assert state.revoke_reason == "ADMIN"
    else:
        assert state.revoked_at is None
        assert state.revoke_reason is None
    assert logout_events == 0


def test_valid_restricted_session_can_logout(
    database_engines: tuple[Engine, Engine],
    temporary_http_principal: TemporaryPrincipal,
) -> None:
    _, migration_engine = database_engines
    with migration_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE iam.password_credentials SET must_change_password = true, "
                "version_no = version_no + 1 WHERE principal_id = :principal_id"
            ),
            {"principal_id": temporary_http_principal.principal_id},
        )

    with https_client() as client:
        login_response = login(client, temporary_http_principal)
        assert login_response.status_code == 200
        assert login_response.json() == {"state": "CREDENTIAL_REMEDIATION_REQUIRED"}
        csrf_token = client.cookies[CSRF_COOKIE_NAME]
        response = client.post(
            "/api/v1/auth/logout",
            headers={"X-CSRF-Token": csrf_token},
        )

    assert response.status_code == 204
    with migration_engine.connect() as connection:
        state = connection.execute(
            text(
                "SELECT session_kind, revoked_at, revoke_reason FROM iam.auth_sessions "
                "WHERE principal_id = :principal_id"
            ),
            {"principal_id": temporary_http_principal.principal_id},
        ).one()
        logout_events = connection.scalar(
            text(
                "SELECT count(*) FROM iam.security_events "
                "WHERE target_principal_id = :principal_id "
                "AND event_type = 'SESSION_LOGOUT'"
            ),
            {"principal_id": temporary_http_principal.principal_id},
        )
    assert state.session_kind == "CREDENTIAL_REMEDIATION"
    assert state.revoked_at is not None
    assert state.revoke_reason == "LOGOUT"
    assert logout_events == 1


@pytest.mark.parametrize("case", ["missing_header", "missing_cookie", "mismatch"])
def test_logout_csrf_failures_do_not_revoke(
    database_engines: tuple[Engine, Engine],
    temporary_http_principal: TemporaryPrincipal,
    case: str,
) -> None:
    _, migration_engine = database_engines
    with https_client() as client:
        assert login(client, temporary_http_principal).status_code == 204
        csrf_token = client.cookies[CSRF_COOKIE_NAME]
        headers = {} if case == "missing_header" else {"X-CSRF-Token": csrf_token}
        if case == "missing_cookie":
            client.cookies.delete(CSRF_COOKIE_NAME)
        if case == "mismatch":
            headers["X-CSRF-Token"] = "different-csrf-token"
        response = client.post("/api/v1/auth/logout", headers=headers)

    assert response.status_code == 403
    with migration_engine.connect() as connection:
        revoked_at = connection.scalar(
            text("SELECT revoked_at FROM iam.auth_sessions WHERE principal_id = :principal_id"),
            {"principal_id": temporary_http_principal.principal_id},
        )
    assert revoked_at is None


def test_logout_rejects_csrf_from_another_session(
    temporary_http_principal: TemporaryPrincipal,
) -> None:
    with https_client() as first, https_client() as second:
        assert login(first, temporary_http_principal).status_code == 204
        assert login(second, temporary_http_principal).status_code == 204
        csrf_from_second = second.cookies[CSRF_COOKIE_NAME]
        first.cookies.set(CSRF_COOKIE_NAME, csrf_from_second)
        response = first.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf_from_second})

    assert response.status_code == 403


def test_logout_rejects_invalid_session_as_unauthorized() -> None:
    with https_client() as client:
        client.cookies.set(SESSION_COOKIE_NAME, "invalid-session-token")
        client.cookies.set(CSRF_COOKIE_NAME, "matching-csrf-token")
        response = client.post(
            "/api/v1/auth/logout", headers={"X-CSRF-Token": "matching-csrf-token"}
        )

    assert response.status_code == 401
    assert response.json() == {"detail": "Authentication required"}


def test_csrf_function_catalog_and_existing_table_privileges(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration_engine = database_engines
    with migration_engine.connect() as connection:
        function = connection.execute(
            text(
                "SELECT pg_get_userbyid(p.proowner) AS owner, p.prosecdef, p.provolatile, "
                "p.proconfig, has_function_privilege('tivm_core_app', p.oid, 'EXECUTE'), "
                "EXISTS (SELECT 1 FROM aclexplode(coalesce(p.proacl, "
                "acldefault('f', p.proowner))) acl WHERE acl.grantee = 0 "
                "AND acl.privilege_type = 'EXECUTE') AS public_execute "
                "FROM pg_proc p WHERE p.oid = "
                "'iam.validate_auth_session_csrf(bytea,bytea)'::regprocedure"
            )
        ).one()
        table_privileges = connection.execute(
            text(
                "SELECT privilege_type FROM information_schema.role_table_grants "
                "WHERE grantee = 'tivm_core_app' AND table_schema = 'iam' "
                "AND table_name = 'auth_sessions'"
            )
        ).all()

    assert tuple(function) == (
        "tivm_core_migrator",
        True,
        "s",
        ["search_path=pg_catalog"],
        True,
        False,
    )
    assert table_privileges == []
