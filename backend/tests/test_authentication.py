"""Pruebas unitarias del servicio de autenticación por contraseña."""

from dataclasses import fields
from uuid import uuid4

import pytest
from sqlalchemy.exc import DBAPIError

from tivm_core.modules.iam import authentication
from tivm_core.modules.iam.authentication import (
    AuthenticationPersistenceError,
    InvalidCredentials,
    authenticate_principal,
    normalize_email,
)
from tivm_core.modules.iam.passwords import PasswordVerification, hash_password

PASSWORD = "correct horse battery staple"


class ResultStub:
    def __init__(self, row: dict[str, object] | None) -> None:
        self.row = row

    def mappings(self) -> "ResultStub":
        return self

    def one_or_none(self) -> dict[str, object] | None:
        return self.row


class ConnectionStub:
    def __init__(
        self,
        row: dict[str, object] | None = None,
        database_error: DBAPIError | None = None,
    ) -> None:
        self.row = row
        self.database_error = database_error
        self.calls: list[tuple[str, dict[str, object]]] = []

    def execute(self, statement, parameters):
        self.calls.append((str(statement), parameters))
        if self.database_error is not None:
            raise self.database_error
        return ResultStub(self.row)


def principal_row(**overrides: object) -> dict[str, object]:
    row: dict[str, object] = {
        "id": uuid4(),
        "status": "ACTIVE",
        "password_hash": hash_password(PASSWORD),
    }
    row.update(overrides)
    return row


def test_email_normalization_matches_generated_lower_email() -> None:
    assert normalize_email(" Person@Example.COM ") == "person@example.com"


def test_authentication_uses_parameterized_minimal_query() -> None:
    row = principal_row()
    connection = ConnectionStub(row)

    result = authenticate_principal(connection, " Person@Example.COM ", PASSWORD)  # type: ignore[arg-type]

    sql, parameters = connection.calls[0]
    assert result.principal_id == row["id"]
    assert parameters == {"email_normalized": "person@example.com"}
    assert "person@example.com" not in sql
    assert "principal.id, principal.status, credential.password_hash" in sql
    assert {field.name for field in fields(result)} == {"principal_id"}


@pytest.mark.parametrize(
    ("row", "candidate"),
    [
        (principal_row(), "incorrect password value"),
        (principal_row(status="DISABLED"), PASSWORD),
        (principal_row(password_hash=None), PASSWORD),
        (principal_row(password_hash="malformed"), PASSWORD),
        (None, PASSWORD),
    ],
)
def test_all_invalid_authentication_states_are_generic(
    row: dict[str, object] | None,
    candidate: str,
) -> None:
    with pytest.raises(InvalidCredentials) as captured:
        authenticate_principal(ConnectionStub(row), "person@example.com", candidate)  # type: ignore[arg-type]

    assert str(captured.value) == "invalid credentials"
    assert "person@example.com" not in str(captured.value)
    assert candidate not in str(captured.value)


@pytest.mark.parametrize("row", [None, principal_row(password_hash=None)])
def test_dummy_hash_is_verified_for_missing_identity_or_credential(
    row: dict[str, object] | None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, str]] = []

    def verification(password_hash: str, candidate: str) -> PasswordVerification:
        calls.append((password_hash, candidate))
        return PasswordVerification(valid=False, needs_rehash=False)

    monkeypatch.setattr(authentication, "verify_password", verification)

    with pytest.raises(InvalidCredentials):
        authenticate_principal(ConnectionStub(row), "missing@example.com", PASSWORD)  # type: ignore[arg-type]

    assert calls == [(authentication._DUMMY_PASSWORD_HASH, PASSWORD)]
    assert authentication._DUMMY_PASSWORD_HASH.startswith("$argon2id$")


def test_disabled_principal_still_performs_password_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    row = principal_row(status="DISABLED")
    calls: list[tuple[str, str]] = []

    def verification(password_hash: str, candidate: str) -> PasswordVerification:
        calls.append((password_hash, candidate))
        return PasswordVerification(valid=True, needs_rehash=False)

    monkeypatch.setattr(authentication, "verify_password", verification)

    with pytest.raises(InvalidCredentials):
        authenticate_principal(ConnectionStub(row), "person@example.com", PASSWORD)  # type: ignore[arg-type]

    assert calls == [(row["password_hash"], PASSWORD)]


def test_wrong_password_against_valid_hash_performs_one_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    row = principal_row()
    calls: list[str] = []

    def verification(password_hash: str, _candidate: str) -> PasswordVerification:
        calls.append(password_hash)
        return PasswordVerification(valid=False, needs_rehash=False)

    monkeypatch.setattr(authentication, "verify_password", verification)

    with pytest.raises(InvalidCredentials):
        authenticate_principal(ConnectionStub(row), "person@example.com", PASSWORD)  # type: ignore[arg-type]

    assert calls == [row["password_hash"]]


def test_malformed_hash_performs_one_dummy_verification_before_rejection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    malformed_hash = "$argon2id$malformed-encoded-value"
    row = principal_row(password_hash=malformed_hash)
    calls: list[tuple[str, str]] = []

    def verification(password_hash: str, candidate: str) -> PasswordVerification:
        calls.append((password_hash, candidate))
        return PasswordVerification(
            valid=False,
            needs_rehash=False,
            malformed_hash=password_hash == malformed_hash,
        )

    monkeypatch.setattr(authentication, "verify_password", verification)

    with pytest.raises(InvalidCredentials):
        authenticate_principal(ConnectionStub(row), "person@example.com", PASSWORD)  # type: ignore[arg-type]

    assert calls == [
        (malformed_hash, PASSWORD),
        (authentication._DUMMY_PASSWORD_HASH, PASSWORD),
    ]


def test_disabled_principal_with_malformed_hash_performs_dummy_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    malformed_hash = "$argon2id$malformed-encoded-value"
    row = principal_row(status="DISABLED", password_hash=malformed_hash)
    calls: list[str] = []

    def verification(password_hash: str, _candidate: str) -> PasswordVerification:
        calls.append(password_hash)
        return PasswordVerification(
            valid=False,
            needs_rehash=False,
            malformed_hash=password_hash == malformed_hash,
        )

    monkeypatch.setattr(authentication, "verify_password", verification)

    with pytest.raises(InvalidCredentials):
        authenticate_principal(ConnectionStub(row), "person@example.com", PASSWORD)  # type: ignore[arg-type]

    assert calls == [malformed_hash, authentication._DUMMY_PASSWORD_HASH]


def test_database_error_is_sanitized() -> None:
    email = "secret-person@example.com"
    database_error = DBAPIError(
        "SELECT sensitive",
        {"email": email},
        Exception("database unavailable"),
        False,
    )

    with pytest.raises(AuthenticationPersistenceError) as captured:
        authenticate_principal(ConnectionStub(database_error=database_error), email, PASSWORD)  # type: ignore[arg-type]

    assert str(captured.value) == "authentication persistence unavailable"
    assert email not in str(captured.value)
    assert captured.value.__cause__ is None
    assert captured.value.__context__ is None
