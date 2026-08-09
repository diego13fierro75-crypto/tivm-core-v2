"""Servicio interno, transaccional y sin dependencias HTTP para sesiones opacas."""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import Connection, text
from sqlalchemy.exc import DBAPIError

from tivm_core.modules.iam.session_models import SessionKind, SessionRevokeReason
from tivm_core.modules.iam.session_tokens import (
    digest_token,
    generate_csrf_token,
    generate_session_token,
)

DEFAULT_IDLE_TIMEOUT = timedelta(minutes=30)
DEFAULT_ABSOLUTE_TIMEOUT = timedelta(hours=12)
MAX_IDLE_TIMEOUT = timedelta(minutes=30)
MAX_ABSOLUTE_TIMEOUT = timedelta(hours=12)


class SessionPersistenceError(RuntimeError):
    """Error genérico que evita exponer parámetros de persistencia."""


@dataclass(frozen=True, slots=True)
class SessionPolicy:
    """Límites centralizados para sesiones emitidas."""

    idle_timeout: timedelta = DEFAULT_IDLE_TIMEOUT
    absolute_timeout: timedelta = DEFAULT_ABSOLUTE_TIMEOUT

    def __post_init__(self) -> None:
        idle_seconds = self.idle_timeout.total_seconds()
        absolute_seconds = self.absolute_timeout.total_seconds()
        if idle_seconds < 1 or not idle_seconds.is_integer():
            raise ValueError("idle timeout must be a positive whole number of seconds")
        if self.idle_timeout > MAX_IDLE_TIMEOUT:
            raise ValueError("idle timeout must not exceed 30 minutes")
        if absolute_seconds < 1 or not absolute_seconds.is_integer():
            raise ValueError("absolute timeout must be a positive whole number of seconds")
        if self.absolute_timeout <= self.idle_timeout:
            raise ValueError("absolute timeout must exceed idle timeout")
        if self.absolute_timeout > MAX_ABSOLUTE_TIMEOUT:
            raise ValueError("absolute timeout must not exceed 12 hours")


@dataclass(frozen=True, slots=True)
class IssuedSession:
    """Sesión emitida; los tokens quedan excluidos de repr."""

    session_id: UUID
    session_token: str = field(repr=False)
    csrf_token: str = field(repr=False)
    idle_expires_at: datetime
    absolute_expires_at: datetime


@dataclass(frozen=True, slots=True)
class ResolvedSession:
    """Sesión activa resuelta sin material secreto ni credenciales."""

    session_id: UUID
    principal_id: UUID
    email: str
    display_name: str
    session_kind: SessionKind
    version_no: int
    security_epoch: int
    last_seen_at: datetime
    idle_expires_at: datetime
    absolute_expires_at: datetime


def resolve_remediation_session(connection: Connection, raw_token: str) -> ResolvedSession | None:
    """Resuelve exclusivamente una sesión restringida vigente."""
    token_digest = digest_token(raw_token)
    try:
        row = (
            connection.execute(
                text(
                    "SELECT session_id,principal_id,session_kind,version_no,security_epoch,"
                    "last_seen_at,idle_expires_at,absolute_expires_at "
                    "FROM iam.resolve_credential_remediation_session(:digest)"
                ),
                {"digest": token_digest},
            )
            .mappings()
            .one_or_none()
        )
    except DBAPIError as error:
        raise SessionPersistenceError("session persistence operation failed") from error
    if row is None:
        return None
    return ResolvedSession(
        session_id=row["session_id"],
        principal_id=row["principal_id"],
        email="",
        display_name="",
        session_kind=SessionKind(row["session_kind"]),
        version_no=row["version_no"],
        security_epoch=row["security_epoch"],
        last_seen_at=row["last_seen_at"],
        idle_expires_at=row["idle_expires_at"],
        absolute_expires_at=row["absolute_expires_at"],
    )


def _require_transaction(connection: Connection) -> None:
    if not connection.in_transaction():
        raise RuntimeError("an active transaction is required")


def _validated_uuid(value: UUID | str, field_name: str) -> UUID:
    try:
        return value if isinstance(value, UUID) else UUID(value)
    except (TypeError, ValueError, AttributeError) as error:
        raise ValueError(f"invalid {field_name}") from error


def _timeout_seconds(timeout: timedelta, maximum: timedelta, field_name: str) -> int:
    seconds = timeout.total_seconds()
    if seconds < 1 or not seconds.is_integer() or timeout > maximum:
        raise ValueError(f"invalid {field_name}")
    return int(seconds)


def issue_session(
    connection: Connection,
    principal_id: UUID | str,
    policy: SessionPolicy,
) -> IssuedSession:
    """Emite mediante PostgreSQL y devuelve los tokens opacos una única vez."""
    _require_transaction(connection)
    validated_principal_id = _validated_uuid(principal_id, "principal_id")
    session_token = generate_session_token()
    csrf_token = generate_csrf_token()

    persistence_failed = False
    try:
        row = (
            connection.execute(
                text(
                    "SELECT session_id, idle_expires_at, absolute_expires_at "
                    "FROM iam.issue_auth_session("
                    ":principal_id, :session_token_digest, :csrf_token_digest, "
                    ":idle_timeout_seconds, :absolute_timeout_seconds)"
                ),
                {
                    "principal_id": validated_principal_id,
                    "session_token_digest": session_token.digest,
                    "csrf_token_digest": csrf_token.digest,
                    "idle_timeout_seconds": int(policy.idle_timeout.total_seconds()),
                    "absolute_timeout_seconds": int(policy.absolute_timeout.total_seconds()),
                },
            )
            .mappings()
            .one()
        )
    except DBAPIError:
        persistence_failed = True
        row = None
    if persistence_failed:
        raise SessionPersistenceError("session persistence operation failed")
    assert row is not None

    return IssuedSession(
        session_id=row["session_id"],
        session_token=session_token.value,
        csrf_token=csrf_token.value,
        idle_expires_at=row["idle_expires_at"],
        absolute_expires_at=row["absolute_expires_at"],
    )


def resolve_session(connection: Connection, raw_token: str) -> ResolvedSession | None:
    """Resuelve mediante PostgreSQL una sesión activa sin tocar sus timestamps."""
    token_digest = digest_token(raw_token)
    persistence_failed = False
    try:
        row = (
            connection.execute(
                text(
                    "SELECT session_id, principal_id, last_seen_at, idle_expires_at, "
                    "absolute_expires_at, email, display_name, session_kind, version_no, "
                    "security_epoch "
                    "FROM iam.resolve_auth_session(:session_token_digest)"
                ),
                {"session_token_digest": token_digest},
            )
            .mappings()
            .one_or_none()
        )
    except DBAPIError:
        persistence_failed = True
        row = None
    if persistence_failed:
        raise SessionPersistenceError("session persistence operation failed")

    if row is None:
        return None
    return ResolvedSession(
        session_id=row["session_id"],
        principal_id=row["principal_id"],
        email=row["email"],
        display_name=row["display_name"],
        session_kind=SessionKind(row["session_kind"]),
        version_no=row["version_no"],
        security_epoch=row["security_epoch"],
        last_seen_at=row["last_seen_at"],
        idle_expires_at=row["idle_expires_at"],
        absolute_expires_at=row["absolute_expires_at"],
    )


def touch_session(
    connection: Connection,
    raw_token: str,
) -> str:
    """Extiende mediante digest una sesión sin aceptar timestamps del llamador."""
    _require_transaction(connection)
    token_digest = digest_token(raw_token)
    persistence_failed = False
    try:
        result = str(
            connection.execute(
                text("SELECT iam.touch_auth_session(:session_token_digest)"),
                {"session_token_digest": token_digest},
            ).scalar_one()
        )
    except DBAPIError:
        persistence_failed = True
        result = "INVALID"
    if persistence_failed:
        raise SessionPersistenceError("session persistence operation failed")
    return result


def revoke_session(
    connection: Connection,
    raw_token: str,
    reason: SessionRevokeReason | str,
) -> bool:
    """Revoca mediante digest una sesión de forma irreversible e idempotente."""
    _require_transaction(connection)
    token_digest = digest_token(raw_token)
    try:
        validated_reason = SessionRevokeReason(reason)
    except (TypeError, ValueError) as error:
        raise ValueError("invalid session revoke reason") from error
    persistence_failed = False
    try:
        result = bool(
            connection.execute(
                text("SELECT iam.revoke_auth_session(:session_token_digest, :reason)"),
                {
                    "session_token_digest": token_digest,
                    "reason": validated_reason.value,
                },
            ).scalar_one()
        )
    except DBAPIError:
        persistence_failed = True
        result = False
    if persistence_failed:
        raise SessionPersistenceError("session persistence operation failed")
    return result


def logout_session(connection: Connection, raw_token: str, correlation_id: UUID | str) -> str:
    """Revoca la sesión actual con evento SESSION_LOGOUT exactamente una vez."""
    _require_transaction(connection)
    token_digest = digest_token(raw_token)
    correlation = _validated_uuid(correlation_id, "correlation_id")
    try:
        return str(
            connection.execute(
                text("SELECT iam.logout_auth_session(:digest,:correlation_id)"),
                {"digest": token_digest, "correlation_id": correlation},
            ).scalar_one()
        )
    except DBAPIError as error:
        raise SessionPersistenceError("session persistence operation failed") from error


def validate_session_csrf(
    connection: Connection,
    raw_session_token: str,
    raw_csrf_token: str,
) -> bool:
    """Valida server-side el par de tokens exclusivamente mediante sus digests."""
    session_token_digest = digest_token(raw_session_token)
    csrf_token_digest = digest_token(raw_csrf_token)
    persistence_failed = False
    try:
        result = bool(
            connection.execute(
                text(
                    "SELECT iam.validate_auth_session_csrf("
                    ":session_token_digest, :csrf_token_digest)"
                ),
                {
                    "session_token_digest": session_token_digest,
                    "csrf_token_digest": csrf_token_digest,
                },
            ).scalar_one()
        )
    except DBAPIError:
        persistence_failed = True
        result = False
    if persistence_failed:
        raise SessionPersistenceError("session persistence operation failed")
    return result
