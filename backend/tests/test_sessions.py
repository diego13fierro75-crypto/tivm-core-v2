"""Pruebas unitarias del servicio interno de sesiones."""

import inspect
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy.exc import DBAPIError

from tivm_core.modules.iam.session_models import SessionRevokeReason
from tivm_core.modules.iam.session_tokens import IssuedToken, digest_token
from tivm_core.modules.iam.sessions import (
    DEFAULT_ABSOLUTE_TIMEOUT,
    DEFAULT_IDLE_TIMEOUT,
    SessionPersistenceError,
    SessionPolicy,
    issue_session,
    resolve_session,
    revoke_session,
    touch_session,
    validate_session_csrf,
)


class ResultStub:
    def __init__(self, value: object = None, mapping: dict[str, object] | None = None) -> None:
        self.value = value
        self.mapping = mapping

    def scalar_one(self) -> object:
        return self.value

    def mappings(self) -> "ResultStub":
        return self

    def one(self) -> dict[str, object]:
        assert self.mapping is not None
        return self.mapping

    def one_or_none(self) -> dict[str, object] | None:
        return self.mapping


class ConnectionStub:
    def __init__(
        self,
        *results: ResultStub,
        active_transaction: bool = True,
        database_error: DBAPIError | None = None,
    ) -> None:
        self.results = list(results)
        self.active_transaction = active_transaction
        self.database_error = database_error
        self.calls: list[tuple[str, dict[str, object]]] = []

    def in_transaction(self) -> bool:
        return self.active_transaction

    def execute(self, statement: object, parameters: dict[str, object]) -> ResultStub:
        self.calls.append((str(statement), parameters))
        if self.database_error is not None:
            raise self.database_error
        return self.results.pop(0)


def test_default_policy_and_maximum_validation() -> None:
    policy = SessionPolicy()

    assert policy.idle_timeout == DEFAULT_IDLE_TIMEOUT == timedelta(minutes=30)
    assert policy.absolute_timeout == DEFAULT_ABSOLUTE_TIMEOUT == timedelta(hours=12)

    with pytest.raises(ValueError, match="idle timeout"):
        SessionPolicy(idle_timeout=timedelta(0))
    with pytest.raises(ValueError, match="30 minutes"):
        SessionPolicy(idle_timeout=timedelta(minutes=31))
    with pytest.raises(ValueError, match="absolute timeout"):
        SessionPolicy(
            idle_timeout=timedelta(minutes=30),
            absolute_timeout=timedelta(minutes=30),
        )
    with pytest.raises(ValueError, match="12 hours"):
        SessionPolicy(absolute_timeout=timedelta(hours=13))


def test_public_operations_do_not_accept_caller_controlled_now() -> None:
    for operation in (issue_session, resolve_session, touch_session, revoke_session):
        assert "now" not in inspect.signature(operation).parameters


@pytest.mark.parametrize("operation", ["issue", "touch", "revoke"])
def test_write_operations_require_active_transaction(operation: str) -> None:
    connection = ConnectionStub(active_transaction=False)

    with pytest.raises(RuntimeError, match="active transaction"):
        if operation == "issue":
            issue_session(connection, uuid4(), SessionPolicy())  # type: ignore[arg-type]
        elif operation == "touch":
            touch_session(connection, "valid-token")  # type: ignore[arg-type]
        else:
            revoke_session(connection, "valid-token", SessionRevokeReason.LOGOUT)  # type: ignore[arg-type]


def test_issue_uses_function_and_never_persists_raw_tokens(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session_id = uuid4()
    principal_id = uuid4()
    session_value = "session-token-secret"
    csrf_value = "csrf-token-secret"
    now = datetime.now(UTC)
    connection = ConnectionStub(
        ResultStub(
            mapping={
                "session_id": session_id,
                "idle_expires_at": now + timedelta(minutes=30),
                "absolute_expires_at": now + timedelta(hours=12),
            }
        )
    )
    monkeypatch.setattr(
        "tivm_core.modules.iam.sessions.generate_session_token",
        lambda: IssuedToken(session_value, b"s" * 32),
    )
    monkeypatch.setattr(
        "tivm_core.modules.iam.sessions.generate_csrf_token",
        lambda: IssuedToken(csrf_value, b"c" * 32),
    )

    issued = issue_session(connection, principal_id, SessionPolicy())  # type: ignore[arg-type]

    sql, parameters = connection.calls[0]
    assert "FROM iam.issue_auth_session" in sql
    assert "INSERT INTO iam.auth_sessions" not in sql
    assert parameters["session_token_digest"] == b"s" * 32
    assert parameters["csrf_token_digest"] == b"c" * 32
    assert session_value not in sql and session_value not in parameters.values()
    assert csrf_value not in sql and csrf_value not in parameters.values()
    assert issued.session_id == session_id
    assert session_value not in repr(issued)
    assert csrf_value not in repr(issued)


def test_resolve_uses_digest_function_without_direct_table_access() -> None:
    now = datetime.now(UTC)
    session_id = uuid4()
    principal_id = uuid4()
    connection = ConnectionStub(
        ResultStub(
            mapping={
                "session_id": session_id,
                "principal_id": principal_id,
                "last_seen_at": now,
                "idle_expires_at": now + timedelta(minutes=30),
                "absolute_expires_at": now + timedelta(hours=12),
            }
        )
    )

    resolved = resolve_session(connection, "valid-token")  # type: ignore[arg-type]

    sql, parameters = connection.calls[0]
    assert "FROM iam.resolve_auth_session" in sql
    assert "FROM iam.auth_sessions" not in sql
    assert parameters == {"session_token_digest": digest_token("valid-token")}
    assert resolved is not None
    assert resolved.session_id == session_id

    unavailable = ConnectionStub(ResultStub(mapping=None))
    assert resolve_session(unavailable, "valid-token") is None  # type: ignore[arg-type]


def test_touch_uses_digest_and_validated_timeout() -> None:
    connection = ConnectionStub(ResultStub(True))

    updated = touch_session(connection, "valid-token", timedelta(minutes=15))  # type: ignore[arg-type]

    sql, parameters = connection.calls[0]
    assert updated is True
    assert "iam.touch_auth_session" in sql
    assert "session_id" not in sql
    assert parameters == {
        "session_token_digest": digest_token("valid-token"),
        "idle_timeout_seconds": 900,
    }

    with pytest.raises(ValueError, match="idle timeout"):
        touch_session(ConnectionStub(), "valid-token", timedelta(minutes=31))  # type: ignore[arg-type]


def test_revoke_uses_digest_and_validates_reason() -> None:
    connection = ConnectionStub(ResultStub(True))

    assert revoke_session(connection, "valid-token", SessionRevokeReason.LOGOUT) is True  # type: ignore[arg-type]
    sql, parameters = connection.calls[0]
    assert "iam.revoke_auth_session" in sql
    assert "session_id" not in sql
    assert parameters == {
        "session_token_digest": digest_token("valid-token"),
        "reason": "LOGOUT",
    }

    with pytest.raises(ValueError, match="revoke reason"):
        revoke_session(ConnectionStub(), "valid-token", "INVALID")  # type: ignore[arg-type]


def test_service_contains_no_direct_auth_sessions_dml_or_select() -> None:
    source = Path(inspect.getsourcefile(issue_session) or "").read_text(encoding="utf-8")
    forbidden = (
        "INSERT INTO iam.auth_sessions",
        "FROM iam.auth_sessions",
        "UPDATE iam.auth_sessions",
        "DELETE FROM iam.auth_sessions",
    )

    assert all(statement not in source for statement in forbidden)


def test_validate_csrf_calls_only_function_with_two_digests() -> None:
    connection = ConnectionStub(ResultStub(True))

    assert validate_session_csrf(connection, "session-token", "csrf-token") is True  # type: ignore[arg-type]

    sql, parameters = connection.calls[0]
    assert "iam.validate_auth_session_csrf" in sql
    assert "FROM iam.auth_sessions" not in sql
    assert parameters == {
        "session_token_digest": digest_token("session-token"),
        "csrf_token_digest": digest_token("csrf-token"),
    }


def test_validate_csrf_database_error_is_sanitized() -> None:
    raw_session_token = "raw-session-token-secret"
    raw_csrf_token = "raw-csrf-token-secret"
    database_error = DBAPIError(
        "sensitive statement",
        {"digest": digest_token(raw_session_token)},
        Exception("database failure"),
        False,
    )
    connection = ConnectionStub(database_error=database_error)

    with pytest.raises(SessionPersistenceError) as captured:
        validate_session_csrf(connection, raw_session_token, raw_csrf_token)  # type: ignore[arg-type]

    message = str(captured.value)
    assert message == "session persistence operation failed"
    assert raw_session_token not in message
    assert raw_csrf_token not in message
    assert captured.value.__cause__ is None
    assert captured.value.__context__ is None


@pytest.mark.parametrize("operation", ["issue", "resolve", "touch", "revoke"])
def test_database_errors_are_sanitized_without_bound_parameters(
    operation: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_token = "raw-session-token-secret"
    secret_digest = digest_token(raw_token)
    principal_id = uuid4()
    database_error = DBAPIError(
        "sensitive statement",
        {"digest": secret_digest, "principal_id": principal_id},
        Exception("database failure"),
        False,
    )
    connection = ConnectionStub(database_error=database_error)
    monkeypatch.setattr(
        "tivm_core.modules.iam.sessions.generate_session_token",
        lambda: IssuedToken(raw_token, secret_digest),
    )
    monkeypatch.setattr(
        "tivm_core.modules.iam.sessions.generate_csrf_token",
        lambda: IssuedToken("csrf-secret", b"c" * 32),
    )

    with pytest.raises(SessionPersistenceError) as captured:
        if operation == "issue":
            issue_session(connection, principal_id, SessionPolicy())  # type: ignore[arg-type]
        elif operation == "resolve":
            resolve_session(connection, raw_token)  # type: ignore[arg-type]
        elif operation == "touch":
            touch_session(connection, raw_token)  # type: ignore[arg-type]
        else:
            revoke_session(connection, raw_token, SessionRevokeReason.LOGOUT)  # type: ignore[arg-type]

    message = str(captured.value)
    assert message == "session persistence operation failed"
    assert raw_token not in message
    assert repr(secret_digest) not in message
    assert str(principal_id) not in message
    assert captured.value.__cause__ is None
    assert captured.value.__context__ is None
