"""Autenticación transaccional de principals humanos mediante funciones IAM."""

from dataclasses import dataclass, field
from uuid import UUID

from sqlalchemy import Connection, text
from sqlalchemy.exc import DBAPIError

from tivm_core.modules.iam.authentication_models import AuthenticationOutcome
from tivm_core.modules.iam.models import PrincipalStatus
from tivm_core.modules.iam.passwords import hash_password, verify_password

MAX_FAILED_ATTEMPTS = 5
LOCK_DURATION_SECONDS = 900
_DUMMY_PASSWORD_HASH = hash_password("not-a-real-account-password")


class InvalidCredentials(RuntimeError):
    """Credenciales no válidas sin información sobre la identidad consultada."""


class AuthenticationPersistenceError(RuntimeError):
    """Fallo genérico y sanitizado de persistencia durante autenticación."""


@dataclass(frozen=True, slots=True)
class AuthenticationResult:
    """Resultado seguro que no conserva hashes ni valores introducidos."""

    authenticated: bool
    principal_id: UUID | None
    outcome: AuthenticationOutcome | None


@dataclass(frozen=True, slots=True)
class _AuthenticationStart:
    """Estado transitorio protegido por los locks de la transacción."""

    attempt_id: UUID | None
    principal_id: UUID | None
    principal_status: str | None
    password_hash: str | None = field(repr=False)
    credential_present: bool
    locked_at_start: bool


def normalize_email(value: str) -> str:
    """Normaliza un correo para búsquedas coherentes con lower(email)."""
    if not isinstance(value, str):
        raise ValueError("invalid email")
    normalized = value.strip().lower()
    if not normalized or len(normalized) > 320 or any(char.isspace() for char in normalized):
        raise ValueError("invalid email")
    if normalized.count("@") != 1:
        raise ValueError("invalid email")
    local_part, domain = normalized.split("@")
    if not local_part or not domain or domain.startswith(".") or domain.endswith("."):
        raise ValueError("invalid email")
    return normalized


def _require_transaction(connection: Connection) -> None:
    if not connection.in_transaction():
        raise RuntimeError("an active transaction is required")


def _begin_authentication(connection: Connection, normalized_email: str) -> _AuthenticationStart:
    persistence_failed = False
    try:
        row = (
            connection.execute(
                text(
                    "SELECT attempt_id, principal_id, principal_status, password_hash, "
                    "credential_present, failed_attempts, locked_until, locked_at_start, "
                    "credential_version_no, started_at "
                    "FROM iam.begin_password_authentication(:email_normalized)"
                ),
                {"email_normalized": normalized_email},
            )
            .mappings()
            .one()
        )
    except DBAPIError:
        persistence_failed = True
        row = None
    if persistence_failed:
        raise AuthenticationPersistenceError("authentication persistence unavailable")
    assert row is not None
    return _AuthenticationStart(
        attempt_id=row["attempt_id"],
        principal_id=row["principal_id"],
        principal_status=row["principal_status"],
        password_hash=row["password_hash"],
        credential_present=bool(row["credential_present"]),
        locked_at_start=bool(row["locked_at_start"]),
    )


def _finish_authentication(
    connection: Connection,
    start: _AuthenticationStart,
    *,
    password_valid: bool,
    new_password_hash: str | None,
) -> AuthenticationResult:
    assert start.attempt_id is not None
    persistence_failed = False
    try:
        row = (
            connection.execute(
                text(
                    "SELECT authenticated, outcome, principal_id, failed_attempts, "
                    "locked_until, last_authenticated_at, rehashed, credential_version_no "
                    "FROM iam.finish_password_authentication("
                    ":attempt_id, :password_valid, :expected_password_hash, :new_password_hash)"
                ),
                {
                    "attempt_id": start.attempt_id,
                    "password_valid": password_valid,
                    "expected_password_hash": start.password_hash,
                    "new_password_hash": new_password_hash,
                },
            )
            .mappings()
            .one()
        )
    except DBAPIError:
        persistence_failed = True
        row = None
    if persistence_failed:
        raise AuthenticationPersistenceError("authentication persistence unavailable")
    assert row is not None
    invalid_outcome = False
    try:
        outcome = AuthenticationOutcome(row["outcome"])
    except (TypeError, ValueError):
        invalid_outcome = True
        outcome = AuthenticationOutcome.STALE_CREDENTIAL
    if invalid_outcome:
        raise AuthenticationPersistenceError("authentication persistence unavailable")
    authenticated = bool(row["authenticated"])
    principal_id = row["principal_id"] if authenticated else None
    return AuthenticationResult(authenticated, principal_id, outcome)


def authenticate_principal(
    connection: Connection,
    email: str,
    password: str,
) -> AuthenticationResult:
    """Finaliza un intento bajo los locks mantenidos por la transacción llamadora."""
    _require_transaction(connection)
    normalized_email = normalize_email(email)
    start = _begin_authentication(connection, normalized_email)

    if start.principal_id is None:
        verify_password(_DUMMY_PASSWORD_HASH, password)
        return AuthenticationResult(False, None, None)

    password_hash = start.password_hash or _DUMMY_PASSWORD_HASH
    verification = verify_password(password_hash, password)
    if verification.malformed_hash:
        verify_password(_DUMMY_PASSWORD_HASH, password)

    new_password_hash = None
    if (
        verification.valid
        and verification.needs_rehash
        and start.credential_present
        and start.principal_status == PrincipalStatus.ACTIVE.value
        and not start.locked_at_start
    ):
        new_password_hash = hash_password(password)

    return _finish_authentication(
        connection,
        start,
        password_valid=verification.valid and not verification.malformed_hash,
        new_password_hash=new_password_hash,
    )
