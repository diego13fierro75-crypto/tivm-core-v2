"""Autenticación interna de principals humanos, sin dependencias HTTP."""

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import Connection, text
from sqlalchemy.exc import DBAPIError

from tivm_core.modules.iam.models import PrincipalStatus
from tivm_core.modules.iam.passwords import hash_password, verify_password

_DUMMY_PASSWORD_HASH = hash_password("not-a-real-account-password")


class InvalidCredentials(RuntimeError):
    """Credenciales no válidas sin información sobre la identidad consultada."""


class AuthenticationPersistenceError(RuntimeError):
    """Fallo genérico y sanitizado de persistencia durante autenticación."""


@dataclass(frozen=True, slots=True)
class AuthenticatedPrincipal:
    """Resultado interno que excluye hashes y atributos no necesarios."""

    principal_id: UUID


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


def authenticate_principal(
    connection: Connection,
    email: str,
    password: str,
) -> AuthenticatedPrincipal:
    """Verifica credenciales sin modificar principals ni credenciales."""
    normalized_email = normalize_email(email)
    persistence_failed = False
    try:
        row = (
            connection.execute(
                text(
                    "SELECT principal.id, principal.status, credential.password_hash "
                    "FROM iam.principals AS principal "
                    "LEFT JOIN iam.password_credentials AS credential "
                    "ON credential.principal_id = principal.id "
                    "WHERE principal.email_normalized = :email_normalized "
                    "LIMIT 1"
                ),
                {"email_normalized": normalized_email},
            )
            .mappings()
            .one_or_none()
        )
    except DBAPIError:
        persistence_failed = True
        row = None
    if persistence_failed:
        raise AuthenticationPersistenceError("authentication persistence unavailable")

    password_hash = _DUMMY_PASSWORD_HASH if row is None else row["password_hash"]
    if password_hash is None:
        password_hash = _DUMMY_PASSWORD_HASH
    verification = verify_password(password_hash, password)
    if verification.malformed_hash:
        verify_password(_DUMMY_PASSWORD_HASH, password)

    if (
        row is None
        or row["password_hash"] is None
        or row["status"] != PrincipalStatus.ACTIVE.value
        or not verification.valid
    ):
        raise InvalidCredentials("invalid credentials")

    return AuthenticatedPrincipal(principal_id=row["id"])
