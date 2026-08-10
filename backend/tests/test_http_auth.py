"""Pruebas HTTP unitarias de rutas, cookies y protección CSRF."""

import ast
import inspect
import textwrap
from collections.abc import Iterator
from contextlib import contextmanager
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import SQLAlchemyError

from tivm_core.db.session import get_db_session
from tivm_core.main import app
from tivm_core.modules.iam.authentication import (
    AuthenticationPersistenceError,
    AuthenticationResult,
    LoginResult,
)
from tivm_core.modules.iam.authentication_models import AuthenticationOutcome
from tivm_core.modules.iam.http_auth import (
    COOKIE_MAX_AGE_SECONDS,
    CSRF_COOKIE_NAME,
    CSRF_PROTECTED_METHODS,
    SESSION_COOKIE_NAME,
    AuthenticatedContext,
    InvalidSession,
    csrf_tokens_match,
    delete_auth_cookies,
    logout,
    require_session_csrf,
    set_auth_cookies,
)
from tivm_core.modules.iam.models import PrincipalStatus
from tivm_core.modules.iam.security_lifecycle import LifecyclePersistenceError
from tivm_core.modules.iam.session_models import SessionKind
from tivm_core.modules.iam.sessions import IssuedSession, SessionPersistenceError


class SessionStub:
    def __init__(self, commit_error: SQLAlchemyError | None = None) -> None:
        self.connection_value = object()
        self.commit_error = commit_error
        self.completed_transactions = 0

    @contextmanager
    def begin(self):
        yield self
        if self.commit_error is not None:
            raise self.commit_error
        self.completed_transactions += 1

    def connection(self):
        return self.connection_value


@pytest.fixture
def client() -> TestClient:
    with client_for_session(SessionStub()) as test_client:
        yield test_client


@contextmanager
def client_for_session(session: SessionStub) -> Iterator[TestClient]:
    app.dependency_overrides[get_db_session] = lambda: session
    original_touch = app.state.session_touch

    async def no_touch(_token: str) -> None:
        return None

    app.state.session_touch = no_touch
    try:
        with TestClient(app, base_url="https://testserver") as test_client:
            yield test_client
    finally:
        app.state.session_touch = original_touch
        app.dependency_overrides.clear()


def issued_session() -> IssuedSession:
    from datetime import UTC, datetime, timedelta

    now = datetime.now(UTC)
    return IssuedSession(
        session_id=uuid4(),
        session_token="runtime-session-token",
        csrf_token="runtime-csrf-token",
        idle_expires_at=now + timedelta(minutes=30),
        absolute_expires_at=now + timedelta(hours=12),
    )


def test_auth_routes_are_registered_once_with_exact_contract() -> None:
    schema = app.openapi()
    assert list(schema["paths"]).count("/api/v1/auth/login") == 1
    assert list(schema["paths"]).count("/api/v1/auth/logout") == 1
    assert list(schema["paths"]).count("/api/v1/auth/me") == 1
    assert list(schema["paths"]).count("/api/v1/auth/password/change") == 1
    assert list(schema["paths"]).count("/api/v1/auth/password/remediate") == 1
    assert set(schema["paths"]["/api/v1/auth/login"]) == {"post"}
    assert set(schema["paths"]["/api/v1/auth/logout"]) == {"post"}
    assert set(schema["paths"]["/api/v1/auth/me"]) == {"get"}
    assert set(schema["paths"]["/api/v1/auth/password/change"]) == {"post"}
    assert set(schema["paths"]["/api/v1/auth/password/remediate"]) == {"post"}
    me_parameters = schema["paths"]["/api/v1/auth/me"]["get"]["parameters"]
    logout_parameters = schema["paths"]["/api/v1/auth/logout"]["post"]["parameters"]
    assert {(item["name"], item["in"]) for item in me_parameters} == {
        (SESSION_COOKIE_NAME, "cookie")
    }
    assert {(item["name"], item["in"]) for item in logout_parameters} == {
        (SESSION_COOKIE_NAME, "cookie"),
        (CSRF_COOKIE_NAME, "cookie"),
        ("X-CSRF-Token", "header"),
    }
    serialized = str(schema).lower()
    assert "bearer" not in serialized
    assert "jwt" not in serialized


def test_cookie_helpers_use_exact_secure_attributes() -> None:
    from starlette.responses import Response

    response = Response()
    set_auth_cookies(response, "session-value", "csrf-value")
    cookies = response.headers.getlist("set-cookie")

    assert len(cookies) == 2
    session_cookie = next(value for value in cookies if SESSION_COOKIE_NAME in value)
    csrf_cookie = next(value for value in cookies if CSRF_COOKIE_NAME in value)
    for value in cookies:
        assert "Secure" in value
        assert "SameSite=lax" in value
        assert "Path=/" in value
        assert f"Max-Age={COOKIE_MAX_AGE_SECONDS}" in value
        assert "Domain=" not in value
    assert "HttpOnly" in session_cookie
    assert "HttpOnly" not in csrf_cookie

    deleted = Response()
    delete_auth_cookies(deleted)
    deletion_headers = deleted.headers.getlist("set-cookie")
    assert len(deletion_headers) == 2
    assert all("Path=/" in value and "Max-Age=0" in value for value in deletion_headers)


def test_csrf_comparison_is_constant_and_rejects_invalid_values(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, str]] = []

    def compare(left: str, right: str) -> bool:
        calls.append((left, right))
        return left == right

    monkeypatch.setattr("tivm_core.modules.iam.http_auth.hmac.compare_digest", compare)

    assert csrf_tokens_match("same", "same") is True
    assert csrf_tokens_match("left", "right") is False
    assert csrf_tokens_match(None, "right") is False
    assert csrf_tokens_match("", "right") is False
    assert csrf_tokens_match("left", "") is False
    assert csrf_tokens_match("x" * 1025, "right") is False
    assert csrf_tokens_match("left", "x" * 1025) is False
    assert csrf_tokens_match("contains\x00nul", "contains\x00nul") is False
    assert calls == [("same", "same"), ("left", "right")]


def test_csrf_reusable_contract_covers_all_authenticated_mutation_methods(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert {"POST", "PUT", "PATCH", "DELETE"} == CSRF_PROTECTED_METHODS
    calls: list[tuple[object, ...]] = []
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.resolve_logout_session",
        lambda *args: calls.append(("session", *args)),
    )
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.validate_session_csrf",
        lambda *args: calls.append(("server", *args)) or True,
    )

    require_session_csrf(object(), "session-token", "csrf-token", "csrf-token")  # type: ignore[arg-type]

    assert [call[0] for call in calls] == ["session", "server"]


def test_logout_delegates_csrf_to_the_reusable_same_transaction_guard() -> None:
    tree = ast.parse(textwrap.dedent(inspect.getsource(logout)))
    calls = [
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    ]

    assert calls.count("require_session_csrf") == 1
    assert "validate_session_csrf" not in calls
    assert "csrf_tokens_match" not in calls


def test_login_success_sets_secure_cookies_without_body(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    principal_id = uuid4()
    issued = issued_session()
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.authenticate_principal_and_issue",
        lambda *_args: LoginResult(
            AuthenticationResult(True, principal_id, AuthenticationOutcome.SUCCESS),
            SessionKind.NORMAL,
            issued,
        ),
    )

    response = client.post(
        "/api/v1/auth/login",
        json={"email": "person@example.com", "password": "secret value"},
    )

    assert response.status_code == 204
    assert response.content == b""
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"
    assert response.cookies[SESSION_COOKIE_NAME] == issued.session_token
    assert response.cookies[CSRF_COOKIE_NAME] == issued.csrf_token


def test_login_failure_is_generic_and_sets_no_cookies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session = SessionStub()
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.authenticate_principal_and_issue",
        lambda *_args: LoginResult(
            AuthenticationResult(False, None, AuthenticationOutcome.FAILURE), None, None
        ),
    )

    with client_for_session(session) as test_client:
        response = test_client.post(
            "/api/v1/auth/login",
            json={"email": "missing@example.com", "password": "wrong password"},
        )

    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid credentials"}
    assert "set-cookie" not in response.headers
    assert response.headers["cache-control"] == "no-store"
    assert "missing@example.com" not in response.text
    assert "wrong password" not in response.text
    assert session.completed_transactions == 1


def test_login_must_change_issues_only_restricted_state(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    issued = issued_session()
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.authenticate_principal_and_issue",
        lambda *_args: LoginResult(
            AuthenticationResult(True, uuid4(), AuthenticationOutcome.SUCCESS),
            SessionKind.CREDENTIAL_REMEDIATION,
            issued,
        ),
    )
    response = client.post(
        "/api/v1/auth/login",
        json={"email": "person@example.com", "password": "secret value"},
    )
    assert response.status_code == 200
    assert response.json() == {"state": "CREDENTIAL_REMEDIATION_REQUIRED"}
    assert response.cookies[SESSION_COOKIE_NAME] == issued.session_token


def test_restricted_session_on_me_is_actionable_forbidden(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.resolve_authenticated_context",
        lambda *_args: (_ for _ in ()).throw(InvalidSession("restricted")),
    )
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth._is_restricted_session", lambda *_args: True
    )
    client.cookies.set(SESSION_COOKIE_NAME, "restricted-session")
    response = client.get("/api/v1/auth/me")
    assert response.status_code == 403
    assert response.json() == {
        "detail": "Credential remediation required",
        "code": "CREDENTIAL_REMEDIATION_REQUIRED",
    }


def test_login_persistence_failure_is_generic_service_unavailable(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unavailable(*_args):
        raise AuthenticationPersistenceError("hidden database detail")

    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.authenticate_principal_and_issue", unavailable
    )

    response = client.post(
        "/api/v1/auth/login",
        json={"email": "person@example.com", "password": "secret value"},
    )

    assert response.status_code == 503
    assert response.json() == {"detail": "Service unavailable"}
    assert "set-cookie" not in response.headers
    assert "hidden database detail" not in response.text


def test_login_validation_does_not_echo_password(client: TestClient) -> None:
    password = "sensitive-" + "x" * 129

    response = client.post(
        "/api/v1/auth/login",
        json={"email": "person@example.com", "password": password},
    )

    assert response.status_code == 422
    assert response.json() == {"detail": "Invalid request"}
    assert password not in response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"
    assert "set-cookie" not in response.headers


def test_login_nul_validation_is_generic_and_does_not_echo_password(
    client: TestClient,
) -> None:
    password = "valid-value-with-nul\x00suffix"

    response = client.post(
        "/api/v1/auth/login",
        json={"email": "person@example.com", "password": password},
    )

    assert response.status_code == 422
    assert response.json() == {"detail": "Invalid request"}
    assert password not in response.text
    assert password not in str(response.headers)
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"
    assert "set-cookie" not in response.headers


def test_login_commit_failure_sets_no_cookies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    issued = issued_session()
    internal_id = uuid4()
    hidden_detail = f"commit failed {internal_id} {issued.session_token}"
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.authenticate_principal_and_issue",
        lambda *_args: LoginResult(
            AuthenticationResult(True, internal_id, AuthenticationOutcome.SUCCESS),
            SessionKind.NORMAL,
            issued,
        ),
    )

    with client_for_session(SessionStub(SQLAlchemyError(hidden_detail))) as test_client:
        response = test_client.post(
            "/api/v1/auth/login",
            json={"email": "person@example.com", "password": "secret value"},
        )

    assert response.status_code == 503
    assert response.json() == {"detail": "Service unavailable"}
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"
    assert "set-cookie" not in response.headers
    assert response.status_code != 204
    for sensitive in (str(internal_id), issued.session_token, issued.csrf_token, hidden_detail):
        assert sensitive not in response.text
        assert sensitive not in str(response.headers)


def test_login_session_issue_failure_rolls_back_authentication_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session = SessionStub()

    def unavailable(*_args):
        raise SessionPersistenceError("hidden session detail")

    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.authenticate_principal_and_issue",
        unavailable,
    )

    with client_for_session(session) as test_client:
        response = test_client.post(
            "/api/v1/auth/login",
            json={"email": "person@example.com", "password": "secret value"},
        )

    assert response.status_code == 503
    assert response.json() == {"detail": "Service unavailable"}
    assert "set-cookie" not in response.headers
    assert "hidden session detail" not in response.text
    assert session.completed_transactions == 0


def test_me_returns_only_safe_principal_fields(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    principal_id = uuid4()
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.resolve_authenticated_context",
        lambda *_args: AuthenticatedContext(
            principal_id,
            "person@example.com",
            "Person",
            PrincipalStatus.ACTIVE,
        ),
    )

    client.cookies.set(SESSION_COOKIE_NAME, "runtime-session-token")
    response = client.get("/api/v1/auth/me")

    assert response.status_code == 200
    assert response.json() == {
        "id": str(principal_id),
        "email": "person@example.com",
        "display_name": "Person",
        "status": "ACTIVE",
    }
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


def test_me_without_session_is_generic_unauthorized(client: TestClient) -> None:
    response = client.get("/api/v1/auth/me")

    assert response.status_code == 401
    assert response.json() == {"detail": "Authentication required"}
    assert response.headers["cache-control"] == "no-store"


def test_logout_requires_matching_and_server_validated_csrf(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.resolve_logout_session",
        lambda *_args: None,
    )
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.validate_session_csrf", lambda *_args: True
    )
    revoke_calls: list[tuple[object, ...]] = []

    def revoke(*args):
        revoke_calls.append(args)
        return "APPLIED"

    monkeypatch.setattr("tivm_core.modules.iam.http_auth.logout_session", revoke)

    client.cookies.set(SESSION_COOKIE_NAME, "runtime-session-token")
    client.cookies.set(CSRF_COOKIE_NAME, "runtime-csrf-token")
    response = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": "runtime-csrf-token"})

    assert response.status_code == 204
    assert response.content == b""
    assert len(revoke_calls) == 1
    assert response.headers["cache-control"] == "no-store"
    deletion_headers = response.headers.get_list("set-cookie")
    assert len(deletion_headers) == 2
    assert all("Max-Age=0" in value for value in deletion_headers)


def test_logout_csrf_mismatch_does_not_validate_or_revoke(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.resolve_logout_session",
        lambda *_args: None,
    )
    validate_calls: list[object] = []
    revoke_calls: list[object] = []
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.validate_session_csrf",
        lambda *args: validate_calls.append(args),
    )
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.logout_session",
        lambda *args: revoke_calls.append(args),
    )

    client.cookies.set(SESSION_COOKIE_NAME, "runtime-session-token")
    client.cookies.set(CSRF_COOKIE_NAME, "cookie-csrf-token")
    response = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": "different-csrf-token"})

    assert response.status_code == 403
    assert response.json() == {"detail": "CSRF validation failed"}
    assert validate_calls == []
    assert revoke_calls == []
    assert "set-cookie" not in response.headers


def test_logout_rejects_server_side_csrf_mismatch_without_revoking(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.resolve_logout_session",
        lambda *_args: None,
    )
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.validate_session_csrf", lambda *_args: False
    )
    revoke_calls: list[object] = []
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.logout_session",
        lambda *args: revoke_calls.append(args),
    )
    client.cookies.set(SESSION_COOKIE_NAME, "runtime-session-token")
    client.cookies.set(CSRF_COOKIE_NAME, "runtime-csrf-token")

    response = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": "runtime-csrf-token"})

    assert response.status_code == 403
    assert revoke_calls == []


def test_logout_without_session_is_unauthorized_before_csrf(client: TestClient) -> None:
    response = client.post("/api/v1/auth/logout")

    assert response.status_code == 401
    assert response.json() == {"detail": "Authentication required"}
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize(
    ("cookie_value", "header_value"),
    [
        ("", "valid"),
        ("valid", ""),
        ("x" * 1025, "valid"),
        ("valid", "x" * 1025),
        ("cookie", "header"),
    ],
)
def test_logout_invalid_csrf_values_return_403_without_persistence_calls(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    cookie_value: str,
    header_value: str,
) -> None:
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.resolve_logout_session",
        lambda *_args: None,
    )
    validate_calls: list[object] = []
    revoke_calls: list[object] = []
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.validate_session_csrf",
        lambda *args: validate_calls.append(args),
    )
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.logout_session",
        lambda *args: revoke_calls.append(args),
    )
    client.cookies.set(SESSION_COOKIE_NAME, "runtime-session-token")
    client.cookies.set(CSRF_COOKIE_NAME, cookie_value)

    response = client.post(
        "/api/v1/auth/logout",
        headers={"X-CSRF-Token": header_value},
    )

    assert response.status_code == 403
    assert response.json() == {"detail": "CSRF validation failed"}
    assert validate_calls == []
    assert revoke_calls == []


def test_csrf_nul_is_rejected_before_constant_time_comparison(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    compare_calls: list[object] = []
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.hmac.compare_digest",
        lambda *args: compare_calls.append(args),
    )

    assert csrf_tokens_match("contains\x00nul", "contains\x00nul") is False
    assert compare_calls == []


def test_logout_commit_failure_does_not_delete_cookies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    internal_id = uuid4()
    session_token = "runtime-session-token"
    csrf_token = "runtime-csrf-token"
    hidden_detail = f"commit failed {internal_id} {session_token}"
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.resolve_logout_session",
        lambda *_args: None,
    )
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.validate_session_csrf", lambda *_args: True
    )
    monkeypatch.setattr("tivm_core.modules.iam.http_auth.logout_session", lambda *_args: "APPLIED")

    with client_for_session(SessionStub(SQLAlchemyError(hidden_detail))) as test_client:
        test_client.cookies.set(SESSION_COOKIE_NAME, session_token)
        test_client.cookies.set(CSRF_COOKIE_NAME, csrf_token)
        response = test_client.post(
            "/api/v1/auth/logout",
            headers={"X-CSRF-Token": csrf_token},
        )

    assert response.status_code == 503
    assert response.json() == {"detail": "Service unavailable"}
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"
    assert "set-cookie" not in response.headers
    assert "Max-Age=0" not in str(response.headers)
    for sensitive in (str(internal_id), session_token, csrf_token, hidden_detail):
        assert sensitive not in response.text
        assert sensitive not in str(response.headers)


def test_password_change_post_commit_issue_failure_keeps_mutation_success(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    principal_id = uuid4()
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.snapshot_password_change",
        lambda *_args: object(),
    )
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.prepare_password_change",
        lambda *_args: object(),
    )
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.apply_password_change",
        lambda *_args: ("APPLIED", principal_id, 2),
    )

    def issue_failure(*_args):
        raise LifecyclePersistenceError("hidden post-commit failure")

    monkeypatch.setattr(
        "tivm_core.modules.iam.http_auth.issue_after_password_change", issue_failure
    )
    client.cookies.set(SESSION_COOKIE_NAME, "session-token")
    client.cookies.set(CSRF_COOKIE_NAME, "csrf-token")
    response = client.post(
        "/api/v1/auth/password/change",
        headers={"X-CSRF-Token": "csrf-token", "X-Correlation-ID": str(uuid4())},
        json={
            "current_password": "current-password-value",
            "new_password": "new-password-value",
        },
    )
    assert response.status_code == 204
    assert response.content == b""
    deletion_headers = response.headers.get_list("set-cookie")
    assert len(deletion_headers) == 2
    assert all("Max-Age=0" in value for value in deletion_headers)
    assert "hidden post-commit failure" not in str(response.headers)
