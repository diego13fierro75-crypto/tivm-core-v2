"""Primitivas puras para tokens opacos de sesión y CSRF."""

import hashlib
import hmac
import secrets
from dataclasses import dataclass, field

TOKEN_ENTROPY_BYTES = 32
MAX_TOKEN_LENGTH = 1024


@dataclass(frozen=True, slots=True)
class IssuedToken:
    """Token recién emitido; su representación nunca expone el valor."""

    value: str = field(repr=False)
    digest: bytes = field(repr=False)


def is_valid_token_value(token: object) -> bool:
    """Valida límites estructurales sin exponer el valor recibido."""
    return (
        isinstance(token, str)
        and bool(token)
        and len(token) <= MAX_TOKEN_LENGTH
        and "\x00" not in token
    )


def _validate_token(token: str) -> None:
    if not is_valid_token_value(token):
        raise ValueError("invalid opaque token")


def digest_token(token: str) -> bytes:
    """Calcula el digest SHA-256 persistible de un token opaco."""
    _validate_token(token)
    return hashlib.sha256(token.encode("utf-8")).digest()


def verify_token_digest(token: str, expected_digest: bytes) -> bool:
    """Compara un token con un digest SHA-256 en tiempo constante."""
    if not isinstance(expected_digest, bytes) or len(expected_digest) != 32:
        raise ValueError("invalid token digest")
    return hmac.compare_digest(digest_token(token), expected_digest)


def _generate_token() -> IssuedToken:
    value = secrets.token_urlsafe(TOKEN_ENTROPY_BYTES)
    return IssuedToken(value=value, digest=digest_token(value))


def generate_session_token() -> IssuedToken:
    """Emite un token de sesión URL-safe con al menos 256 bits de entropía."""
    return _generate_token()


def generate_csrf_token() -> IssuedToken:
    """Emite un token CSRF independiente con al menos 256 bits de entropía."""
    return _generate_token()
