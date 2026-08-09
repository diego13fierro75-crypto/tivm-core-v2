"""Pruebas unitarias del servicio transaccional de autenticación."""

from dataclasses import fields
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy.exc import DBAPIError

from tivm_core.modules.iam import authentication
from tivm_core.modules.iam.authentication import (
    LOCK_DURATION_SECONDS,
    MAX_FAILED_ATTEMPTS,
    AuthenticationPersistenceError,
    authenticate_principal_and_issue,
    normalize_email,
)
from tivm_core.modules.iam.authentication_models import AuthenticationOutcome
from tivm_core.modules.iam.passwords import PasswordVerification, hash_password

PASSWORD = "correct horse battery staple"


class ResultStub:
    def __init__(self, row: dict[str, object]) -> None:
        self.row = row

    def mappings(self) -> "ResultStub":
        return self

    def one(self) -> dict[str, object]:
        return self.row


class ConnectionStub:
    def __init__(
        self,
        rows: list[dict[str, object]] | None = None,
        *,
        database_error_on_call: int | None = None,
        active_transaction: bool = True,
    ) -> None:
        self.rows = list(rows or [])
        self.database_error_on_call = database_error_on_call
        self.active_transaction = active_transaction
        self.calls: list[tuple[str, dict[str, object]]] = []

    def in_transaction(self) -> bool:
        return self.active_transaction

    def execute(self, statement, parameters):
        self.calls.append((str(statement), parameters))
        if self.database_error_on_call == len(self.calls):
            raise DBAPIError(
                "SELECT sensitive",
                {"hidden": "value"},
                Exception("database unavailable"),
                False,
            )
        return ResultStub(self.rows.pop(0))


def begin_row(**overrides: object) -> dict[str, object]:
    row: dict[str, object] = {
        "attempt_id": uuid4(),
        "principal_id": uuid4(),
        "principal_status": "ACTIVE",
        "password_hash": hash_password(PASSWORD),
        "credential_present": True,
        "failed_attempts": 0,
        "locked_until": None,
        "locked_at_start": False,
        "credential_version_no": 1,
        "started_at": datetime.now(UTC),
    }
    row.update(overrides)
    return row


def finish_row(**overrides: object) -> dict[str, object]:
    now = datetime.now(UTC)
    row: dict[str, object] = {
        "authenticated": False,
        "outcome": "FAILURE",
        "principal_id": uuid4(),
        "failed_attempts": 1,
        "locked_until": None,
        "last_authenticated_at": None,
        "rehashed": False,
        "credential_version_no": 2,
        "session_kind": "NORMAL",
        "session_id": uuid4(),
        "idle_expires_at": now,
        "absolute_expires_at": now,
    }
    row.update(overrides)
    return row


def authenticate(connection: ConnectionStub, email: str, password: str):
    return authenticate_principal_and_issue(connection, email, password).authentication  # type: ignore[arg-type]


def test_policy_constants_match_approved_five_attempts_and_fifteen_minutes() -> None:
    assert MAX_FAILED_ATTEMPTS == 5
    assert LOCK_DURATION_SECONDS == 900


def test_email_normalization_matches_generated_lower_email() -> None:
    assert normalize_email(" Person@Example.COM ") == "person@example.com"


def test_authentication_requires_an_active_transaction() -> None:
    with pytest.raises(RuntimeError, match="active transaction"):
        authenticate_principal_and_issue(
            ConnectionStub(active_transaction=False),  # type: ignore[arg-type]
            "person@example.com",
            PASSWORD,
        )


def test_success_uses_only_parameterized_begin_and_atomic_finish_issue_function() -> None:
    start = begin_row()
    final = finish_row(
        authenticated=True,
        outcome="SUCCESS",
        principal_id=start["principal_id"],
        failed_attempts=0,
        last_authenticated_at=datetime.now(UTC),
    )
    connection = ConnectionStub([start, final])

    result = authenticate(
        connection,
        " Person@Example.COM ",
        PASSWORD,
    )

    assert result.authenticated is True
    assert result.principal_id == start["principal_id"]
    assert result.outcome is AuthenticationOutcome.SUCCESS
    assert {field.name for field in fields(result)} == {
        "authenticated",
        "principal_id",
        "outcome",
    }
    begin_sql, begin_parameters = connection.calls[0]
    finish_sql, finish_parameters = connection.calls[1]
    assert "iam.begin_password_authentication(:email_normalized)" in begin_sql
    assert begin_parameters == {"email_normalized": "person@example.com"}
    assert "iam.finish_password_authentication_and_issue(" in finish_sql
    assert finish_parameters["attempt_id"] == start["attempt_id"]
    assert finish_parameters["expected_password_hash"] == start["password_hash"]
    assert finish_parameters["password_valid"] is True
    assert "person@example.com" not in begin_sql
    assert start["password_hash"] not in finish_sql


def test_missing_identity_uses_dummy_and_does_not_finish_or_create_ledger(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    start = begin_row(
        attempt_id=None,
        principal_id=None,
        principal_status=None,
        password_hash=None,
        credential_present=False,
        failed_attempts=None,
        credential_version_no=None,
    )
    calls: list[str] = []

    def verification(password_hash: str, _candidate: str) -> PasswordVerification:
        calls.append(password_hash)
        return PasswordVerification(valid=False, needs_rehash=False)

    monkeypatch.setattr(authentication, "verify_password", verification)
    connection = ConnectionStub([start])

    result = authenticate(
        connection,
        "missing@example.com",
        PASSWORD,
    )

    assert result.authenticated is False
    assert result.principal_id is None
    assert result.outcome is None
    assert calls == [authentication._DUMMY_PASSWORD_HASH]
    assert len(connection.calls) == 1


@pytest.mark.parametrize(
    ("start_overrides", "final_outcome"),
    [
        ({"password_hash": None, "credential_present": False}, "NO_CREDENTIAL"),
        ({"principal_status": "DISABLED"}, "DISABLED"),
        ({"locked_at_start": True}, "LOCKED"),
    ],
)
def test_known_non_authenticating_states_are_finalized_generically(
    start_overrides: dict[str, object],
    final_outcome: str,
) -> None:
    start = begin_row(**start_overrides)
    final = finish_row(outcome=final_outcome)
    connection = ConnectionStub([start, final])

    result = authenticate(
        connection,
        "person@example.com",
        PASSWORD,
    )

    assert result.authenticated is False
    assert result.principal_id is None
    assert result.outcome is AuthenticationOutcome(final_outcome)
    assert len(connection.calls) == 2


def test_wrong_password_against_valid_hash_performs_one_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    start = begin_row()
    calls: list[str] = []

    def verification(password_hash: str, _candidate: str) -> PasswordVerification:
        calls.append(password_hash)
        return PasswordVerification(valid=False, needs_rehash=False)

    monkeypatch.setattr(authentication, "verify_password", verification)
    connection = ConnectionStub([start, finish_row()])

    result = authenticate(
        connection,
        "person@example.com",
        PASSWORD,
    )

    assert result.authenticated is False
    assert calls == [start["password_hash"]]
    assert connection.calls[1][1]["password_valid"] is False


def test_malformed_hash_performs_dummy_work_and_finalizes_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    malformed_hash = "$argon2id$malformed-encoded-value"
    start = begin_row(password_hash=malformed_hash)
    calls: list[str] = []

    def verification(password_hash: str, _candidate: str) -> PasswordVerification:
        calls.append(password_hash)
        return PasswordVerification(
            valid=False,
            needs_rehash=False,
            malformed_hash=password_hash == malformed_hash,
        )

    monkeypatch.setattr(authentication, "verify_password", verification)
    connection = ConnectionStub([start, finish_row()])

    authenticate(connection, "person@example.com", PASSWORD)

    assert calls == [malformed_hash, authentication._DUMMY_PASSWORD_HASH]
    assert connection.calls[1][1]["password_valid"] is False


def test_valid_password_needing_rehash_passes_only_new_hash_to_finish(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    start = begin_row()
    replacement_hash = "$argon2id$" + "x" * 64
    monkeypatch.setattr(
        authentication,
        "verify_password",
        lambda *_args: PasswordVerification(valid=True, needs_rehash=True),
    )
    monkeypatch.setattr(authentication, "hash_password", lambda _password: replacement_hash)
    connection = ConnectionStub(
        [
            start,
            finish_row(
                authenticated=True,
                outcome="SUCCESS",
                principal_id=start["principal_id"],
                rehashed=True,
            ),
        ]
    )

    result = authenticate(
        connection,
        "person@example.com",
        PASSWORD,
    )

    assert result.authenticated is True
    assert connection.calls[1][1]["new_password_hash"] == replacement_hash
    assert replacement_hash not in connection.calls[1][0]


@pytest.mark.parametrize("database_error_on_call", [1, 2])
def test_database_errors_are_sanitized(database_error_on_call: int) -> None:
    connection = ConnectionStub(
        [begin_row(), finish_row()],
        database_error_on_call=database_error_on_call,
    )

    with pytest.raises(AuthenticationPersistenceError) as captured:
        authenticate_principal_and_issue(  # type: ignore[arg-type]
            connection,
            "secret-person@example.com",
            PASSWORD,
        )

    assert str(captured.value) == "authentication persistence unavailable"
    assert "secret-person@example.com" not in str(captured.value)


def test_service_contains_no_direct_identity_state_writes() -> None:
    source = Path(authentication.__file__).read_text(encoding="utf-8")
    normalized = " ".join(source.upper().split())

    assert not hasattr(authentication, "authenticate_principal")
    assert "UPDATE IAM.PRINCIPALS" not in normalized
    assert "UPDATE IAM.PASSWORD_CREDENTIALS" not in normalized
    assert "INSERT INTO IAM.AUTHENTICATION_ATTEMPTS" not in normalized
    assert "IAM.FINISH_PASSWORD_AUTHENTICATION(" not in normalized
