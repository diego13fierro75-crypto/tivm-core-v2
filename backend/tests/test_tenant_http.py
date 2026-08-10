"""Unit and HTTP contracts for tenant authorization per request."""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException, Request
from fastapi.testclient import TestClient
from sqlalchemy import Connection
from sqlalchemy.exc import SQLAlchemyError

from tivm_core.db.session import get_db_session
from tivm_core.main import app
from tivm_core.modules.iam.http_auth import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    CSRF_PROTECTED_METHODS,
    NO_STORE_HEADERS,
    SESSION_COOKIE_NAME,
    AuthenticatedContext,
    CsrfValidationError,
    InvalidSession,
)
from tivm_core.modules.iam.models import PrincipalStatus
from tivm_core.modules.iam.tenant_access import (
    AccessibleTenant,
    TenantAccessContext,
    TenantAccessPersistenceError,
    begin_tenant_access,
    list_accessible_tenants,
)


class SessionStub:
    def __init__(self) -> None:
        self.connection_value = object()
        self.completed_transactions = 0

    @contextmanager
    def begin(self):
        yield self
        self.completed_transactions += 1

    def connection(self):
        return self.connection_value


class CommitFailingSessionStub(SessionStub):
    @contextmanager
    def begin(self):
        yield self
        raise SQLAlchemyError("hidden commit failure")


@contextmanager
def client_for_session(session: SessionStub) -> Iterator[TestClient]:
    app.dependency_overrides[get_db_session] = lambda: session
    original_touch = app.state.session_touch

    async def no_touch(_token: str) -> None:
        return None

    app.state.session_touch = no_touch
    try:
        with TestClient(app, base_url="https://testserver") as client:
            yield client
    finally:
        app.state.session_touch = original_touch
        app.dependency_overrides.clear()


def authenticated(principal_id: UUID) -> AuthenticatedContext:
    return AuthenticatedContext(
        principal_id=principal_id,
        email="person@example.com",
        display_name="Person",
        status=PrincipalStatus.ACTIVE,
    )


def access_context(
    *,
    principal_id: UUID | None = None,
    tenant_id: UUID | None = None,
    capability_codes: frozenset[str] = frozenset({"tenant.roles.read"}),
) -> TenantAccessContext:
    return TenantAccessContext(
        principal_id=principal_id or uuid4(),
        tenant_id=tenant_id or uuid4(),
        tenant_slug="alpha-tenant",
        tenant_display_name="Alpha Tenant",
        membership_id=uuid4(),
        authorization_version=7,
        capability_codes=capability_codes,
    )


def test_tenant_routes_have_exact_input_and_output_contract() -> None:
    schema = app.openapi()
    listing = schema["paths"]["/api/v1/tenants"]["get"]
    access = schema["paths"]["/api/v1/tenants/{tenant_id}/access"]["get"]

    assert {(item["name"], item["in"]) for item in listing["parameters"]} == {
        (SESSION_COOKIE_NAME, "cookie")
    }
    assert {(item["name"], item["in"]) for item in access["parameters"]} == {
        ("tenant_id", "path"),
        (SESSION_COOKIE_NAME, "cookie"),
    }
    serialized = str({"listing": listing, "access": access}).lower()
    for forbidden in (
        "membership_id",
        "authorization_version",
        "principal_id",
        "session_digest",
        "role_id",
    ):
        assert forbidden not in serialized


def test_tenant_access_context_is_immutable_and_contains_no_secret() -> None:
    context = access_context()

    assert isinstance(context.capability_codes, frozenset)
    with pytest.raises(FrozenInstanceError):
        context.tenant_slug = "changed"  # type: ignore[misc]
    representation = repr(context).lower()
    assert "session" not in representation
    assert "token" not in representation
    assert "digest" not in representation


def tenant_request(method: str, *, csrf: bool = False) -> Request:
    headers: list[tuple[bytes, bytes]] = []
    if csrf:
        headers.extend(
            [
                (b"cookie", f"{CSRF_COOKIE_NAME}=csrf-token".encode()),
                (CSRF_HEADER_NAME.lower().encode(), b"csrf-token"),
            ]
        )
    return Request(
        {
            "type": "http",
            "method": method,
            "path": f"/api/v1/tenants/{uuid4()}/resource",
            "headers": headers,
            "state": {},
        }
    )


def test_tenant_get_skips_csrf_before_begin_access(monkeypatch: pytest.MonkeyPatch) -> None:
    from tivm_core.modules.iam.http_tenants import get_tenant_access_context

    principal_id = uuid4()
    tenant_id = uuid4()
    events: list[str] = []
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.resolve_authenticated_context",
        lambda *_args: events.append("auth") or authenticated(principal_id),
    )
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.require_session_csrf",
        lambda *_args: events.append("csrf"),
    )
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.begin_tenant_access",
        lambda *_args: (
            events.append("begin") or access_context(principal_id=principal_id, tenant_id=tenant_id)
        ),
    )

    dependency = get_tenant_access_context(
        tenant_id, tenant_request("GET"), SessionStub(), "session-token"
    )
    assert next(dependency).tenant_id == tenant_id
    events.append("handler")
    with pytest.raises(StopIteration):
        next(dependency)
    assert events == ["auth", "begin", "handler"]


@pytest.mark.parametrize("method", sorted(CSRF_PROTECTED_METHODS))
def test_tenant_mutators_validate_csrf_before_begin_and_handler(
    method: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tivm_core.modules.iam.http_tenants import get_tenant_access_context

    principal_id = uuid4()
    tenant_id = uuid4()
    events: list[str] = []
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.resolve_authenticated_context",
        lambda *_args: events.append("auth") or authenticated(principal_id),
    )
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.require_session_csrf",
        lambda *_args: events.append("csrf"),
    )
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.begin_tenant_access",
        lambda *_args: (
            events.append("begin") or access_context(principal_id=principal_id, tenant_id=tenant_id)
        ),
    )

    dependency = get_tenant_access_context(
        tenant_id, tenant_request(method, csrf=True), SessionStub(), "session-token"
    )
    assert next(dependency).tenant_id == tenant_id
    events.append("handler")
    with pytest.raises(StopIteration):
        next(dependency)
    assert events == ["auth", "csrf", "begin", "handler"]


def test_tenant_csrf_failure_prevents_begin_and_handler(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tivm_core.modules.iam.http_tenants import get_tenant_access_context

    events: list[str] = []
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.resolve_authenticated_context",
        lambda *_args: events.append("auth") or authenticated(uuid4()),
    )

    def reject_csrf(*_args: object) -> None:
        events.append("csrf")
        raise CsrfValidationError("hidden")

    monkeypatch.setattr("tivm_core.modules.iam.http_tenants.require_session_csrf", reject_csrf)
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.begin_tenant_access",
        lambda *_args: events.append("begin"),
    )
    dependency = get_tenant_access_context(
        uuid4(), tenant_request("POST", csrf=True), SessionStub(), "session-token"
    )

    with pytest.raises(HTTPException) as error:
        next(dependency)
    assert error.value.status_code == 403
    assert events == ["auth", "csrf"]


def test_list_accessible_tenants_maps_ordered_rows_and_sends_only_digest() -> None:
    first_id = uuid4()
    second_id = uuid4()
    expected = [
        SimpleNamespace(
            _mapping={
                "tenant_id": first_id,
                "tenant_slug": "alpha",
                "tenant_display_name": "Alpha",
            }
        ),
        SimpleNamespace(
            _mapping={
                "tenant_id": second_id,
                "tenant_slug": "beta",
                "tenant_display_name": "Beta",
            }
        ),
    ]
    connection = Mock(spec=Connection)
    connection.execute.return_value.all.return_value = expected

    result = list_accessible_tenants(connection, "opaque-session-token")

    assert result == (
        AccessibleTenant(first_id, "alpha", "Alpha"),
        AccessibleTenant(second_id, "beta", "Beta"),
    )
    statement, parameters = connection.execute.call_args.args
    sql = str(statement).lower()
    assert "from iam.list_accessible_tenants" in sql
    for forbidden_table in ("iam.memberships", "iam.tenant_roles", "iam.capabilities"):
        assert forbidden_table not in sql
    assert parameters["session_token_digest"] != b"opaque-session-token"
    assert len(parameters["session_token_digest"]) == 32


def test_list_accessible_tenants_rejects_unordered_or_duplicate_database_rows() -> None:
    tenant_id = uuid4()
    connection = Mock(spec=Connection)
    connection.execute.return_value.all.return_value = [
        SimpleNamespace(
            _mapping={
                "tenant_id": tenant_id,
                "tenant_slug": "beta",
                "tenant_display_name": "Beta",
            }
        ),
        SimpleNamespace(
            _mapping={
                "tenant_id": tenant_id,
                "tenant_slug": "alpha",
                "tenant_display_name": "Alpha",
            }
        ),
    ]

    with pytest.raises(TenantAccessPersistenceError):
        list_accessible_tenants(connection, "opaque-session-token")


def test_begin_tenant_access_maps_canonical_immutable_context() -> None:
    principal_id = uuid4()
    tenant_id = uuid4()
    membership_id = uuid4()
    connection = Mock(spec=Connection)
    connection.in_transaction.return_value = True
    connection.execute.return_value.mappings.return_value.one_or_none.return_value = {
        "principal_id": principal_id,
        "tenant_id": tenant_id,
        "tenant_slug": "tenant-a",
        "tenant_display_name": "Tenant A",
        "membership_id": membership_id,
        "authorization_version": 3,
        "capability_codes": [
            "tenant.authorization.audit.read",
            "tenant.memberships.read",
            "tenant.roles.read",
        ],
    }

    result = begin_tenant_access(connection, "opaque-session-token", tenant_id)

    assert result == TenantAccessContext(
        principal_id=principal_id,
        tenant_id=tenant_id,
        tenant_slug="tenant-a",
        tenant_display_name="Tenant A",
        membership_id=membership_id,
        authorization_version=3,
        capability_codes=frozenset(
            {
                "tenant.authorization.audit.read",
                "tenant.memberships.read",
                "tenant.roles.read",
            }
        ),
    )
    statement, parameters = connection.execute.call_args.args
    sql = str(statement).lower()
    assert "from iam.begin_tenant_access" in sql
    assert "internal_resolve_membership_capabilities" not in sql
    for forbidden_table in ("iam.memberships", "iam.tenant_roles", "iam.capabilities"):
        assert forbidden_table not in sql
    assert set(parameters) == {"session_token_digest", "tenant_id"}
    assert parameters["tenant_id"] == tenant_id


@pytest.mark.parametrize(
    "codes",
    [
        ["tenant.roles.read", "tenant.roles.read"],
        ["tenant.roles.read", "tenant.memberships.read"],
        ["tenant.unknown"],
    ],
)
def test_begin_tenant_access_rejects_noncanonical_database_capabilities(codes: list[str]) -> None:
    tenant_id = uuid4()
    connection = Mock(spec=Connection)
    connection.in_transaction.return_value = True
    connection.execute.return_value.mappings.return_value.one_or_none.return_value = {
        "principal_id": uuid4(),
        "tenant_id": tenant_id,
        "tenant_slug": "tenant-a",
        "tenant_display_name": "Tenant A",
        "membership_id": uuid4(),
        "authorization_version": 1,
        "capability_codes": codes,
    }

    with pytest.raises(TenantAccessPersistenceError):
        begin_tenant_access(connection, "opaque-session-token", tenant_id)


def test_begin_tenant_access_requires_active_transaction() -> None:
    connection = Mock(spec=Connection)
    connection.in_transaction.return_value = False

    with pytest.raises(RuntimeError, match="active transaction"):
        begin_tenant_access(connection, "opaque-session-token", uuid4())
    connection.execute.assert_not_called()


def test_tenant_list_returns_zero_one_and_many_without_internal_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    principal_id = uuid4()
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.resolve_authenticated_context",
        lambda *_args: authenticated(principal_id),
    )
    cases = (
        (),
        (AccessibleTenant(uuid4(), "alpha", "Alpha"),),
        (
            AccessibleTenant(uuid4(), "alpha", "Alpha"),
            AccessibleTenant(uuid4(), "beta", "Beta"),
        ),
    )

    for expected in cases:
        session = SessionStub()
        monkeypatch.setattr(
            "tivm_core.modules.iam.http_tenants.list_accessible_tenants",
            lambda *_args, expected=expected: expected,
        )
        with client_for_session(session) as client:
            client.cookies.set(SESSION_COOKIE_NAME, "opaque-session-token")
            response = client.get("/api/v1/tenants")

        assert response.status_code == 200
        assert [item["slug"] for item in response.json()["items"]] == [
            item.tenant_slug for item in expected
        ]
        assert all(set(item) == {"id", "slug", "display_name"} for item in response.json()["items"])
        assert response.headers["cache-control"] == NO_STORE_HEADERS["Cache-Control"]
        assert response.headers["pragma"] == NO_STORE_HEADERS["Pragma"]
        assert session.completed_transactions == 1


def test_tenant_list_invalid_session_is_uniform_401(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.resolve_authenticated_context",
        lambda *_args: (_ for _ in ()).throw(InvalidSession("hidden")),
    )

    with client_for_session(SessionStub()) as client:
        response = client.get("/api/v1/tenants")

    assert response.status_code == 401
    assert response.json() == {"detail": "Authentication required"}
    assert response.headers["cache-control"] == "no-store"


def test_tenant_list_persistence_failure_is_uniform_503(monkeypatch: pytest.MonkeyPatch) -> None:
    principal_id = uuid4()
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.resolve_authenticated_context",
        lambda *_args: authenticated(principal_id),
    )
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.list_accessible_tenants",
        lambda *_args: (_ for _ in ()).throw(TenantAccessPersistenceError("hidden")),
    )

    with client_for_session(SessionStub()) as client:
        client.cookies.set(SESSION_COOKIE_NAME, "opaque-session-token")
        response = client.get("/api/v1/tenants")

    assert response.status_code == 503
    assert response.json() == {"detail": "Service unavailable"}
    assert "hidden" not in response.text


def test_tenant_access_uses_path_only_and_hides_internal_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    principal_id = uuid4()
    path_tenant_id = uuid4()
    attacker_tenant_id = uuid4()
    captured: list[UUID] = []
    expected = access_context(principal_id=principal_id, tenant_id=path_tenant_id)
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.resolve_authenticated_context",
        lambda *_args: authenticated(principal_id),
    )

    def resolve(_connection: object, _token: str, tenant_id: UUID) -> TenantAccessContext:
        captured.append(tenant_id)
        return expected

    monkeypatch.setattr("tivm_core.modules.iam.http_tenants.begin_tenant_access", resolve)
    session = SessionStub()
    with client_for_session(session) as client:
        client.cookies.set(SESSION_COOKIE_NAME, "opaque-session-token")
        response = client.request(
            "GET",
            f"/api/v1/tenants/{path_tenant_id}/access",
            params={"tenant_id": str(attacker_tenant_id), "principal_id": str(uuid4())},
            json={
                "tenant_id": str(attacker_tenant_id),
                "membership_id": str(uuid4()),
                "capability": "tenant.owners.manage",
            },
        )

    assert response.status_code == 200
    assert captured == [path_tenant_id]
    assert response.json() == {
        "tenant": {
            "id": str(path_tenant_id),
            "slug": "alpha-tenant",
            "display_name": "Alpha Tenant",
        },
        "capabilities": ["tenant.roles.read"],
    }
    serialized = response.text.lower()
    for forbidden in ("membership_id", "authorization_version", "principal_id", "session"):
        assert forbidden not in serialized
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"
    assert session.completed_transactions == 1


def test_tenant_access_invalid_uuid_is_422() -> None:
    with client_for_session(SessionStub()) as client:
        response = client.get("/api/v1/tenants/not-a-uuid/access")

    assert response.status_code == 422
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


def test_tenant_inaccessible_states_are_uniform_404(monkeypatch: pytest.MonkeyPatch) -> None:
    principal_id = uuid4()
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.resolve_authenticated_context",
        lambda *_args: authenticated(principal_id),
    )
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.begin_tenant_access", lambda *_args: None
    )

    with client_for_session(SessionStub()) as client:
        client.cookies.set(SESSION_COOKIE_NAME, "opaque-session-token")
        response = client.get(f"/api/v1/tenants/{uuid4()}/access")

    assert response.status_code == 404
    assert response.json() == {"detail": "Not found"}
    assert response.headers["cache-control"] == "no-store"


def test_tenant_access_without_session_is_uniform_401(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.resolve_authenticated_context",
        lambda *_args: (_ for _ in ()).throw(InvalidSession("hidden")),
    )

    with client_for_session(SessionStub()) as client:
        response = client.get(f"/api/v1/tenants/{uuid4()}/access")

    assert response.status_code == 401
    assert response.json() == {"detail": "Authentication required"}
    assert response.headers["cache-control"] == "no-store"


def test_tenant_access_rejects_principal_mismatch_as_503(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.resolve_authenticated_context",
        lambda *_args: authenticated(uuid4()),
    )
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.begin_tenant_access",
        lambda *_args: access_context(principal_id=uuid4()),
    )

    with client_for_session(SessionStub()) as client:
        client.cookies.set(SESSION_COOKIE_NAME, "opaque-session-token")
        response = client.get(f"/api/v1/tenants/{uuid4()}/access")

    assert response.status_code == 503
    assert response.json() == {"detail": "Service unavailable"}


def test_tenant_access_database_failure_is_uniform_503(monkeypatch: pytest.MonkeyPatch) -> None:
    principal_id = uuid4()
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.resolve_authenticated_context",
        lambda *_args: authenticated(principal_id),
    )
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.begin_tenant_access",
        lambda *_args: (_ for _ in ()).throw(TenantAccessPersistenceError("hidden")),
    )

    with client_for_session(SessionStub()) as client:
        client.cookies.set(SESSION_COOKIE_NAME, "opaque-session-token")
        response = client.get(f"/api/v1/tenants/{uuid4()}/access")

    assert response.status_code == 503
    assert response.json() == {"detail": "Service unavailable"}
    assert "hidden" not in response.text


def test_tenant_access_commit_failure_prevents_success_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    principal_id = uuid4()
    tenant_id = uuid4()
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.resolve_authenticated_context",
        lambda *_args: authenticated(principal_id),
    )
    monkeypatch.setattr(
        "tivm_core.modules.iam.http_tenants.begin_tenant_access",
        lambda *_args: access_context(principal_id=principal_id, tenant_id=tenant_id),
    )

    with client_for_session(CommitFailingSessionStub()) as client:
        client.cookies.set(SESSION_COOKIE_NAME, "opaque-session-token")
        response = client.get(f"/api/v1/tenants/{tenant_id}/access")

    assert response.status_code == 503
    assert response.json() == {"detail": "Service unavailable"}
    assert "hidden commit failure" not in response.text


def test_require_capability_allows_exact_code_and_denies_missing() -> None:
    from tivm_core.modules.iam.http_tenants import require_capability

    dependency = require_capability("tenant.roles.read")
    assert dependency.__tivm_capability_code__ == "tenant.roles.read"
    context = access_context(capability_codes=frozenset({"tenant.roles.read"}))
    assert dependency(context) is context

    with pytest.raises(HTTPException) as error:
        require_capability("tenant.memberships.read")(context)
    assert error.value.status_code == 403
    assert error.value.detail == "Forbidden"
    assert error.value.headers == NO_STORE_HEADERS


def test_require_capability_rejects_unknown_programmer_configuration() -> None:
    from tivm_core.modules.iam.http_tenants import require_capability

    with pytest.raises(ValueError, match="unknown capability code"):
        require_capability("tenant.attacker.supplied")
