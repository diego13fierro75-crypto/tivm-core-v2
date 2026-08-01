"""Hashing y verificación de contraseñas humanas mediante Argon2id."""

from dataclasses import dataclass

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128
PASSWORD_HASHER = PasswordHasher()


@dataclass(frozen=True, slots=True)
class PasswordVerification:
    """Resultado seguro de una verificación de contraseña."""

    valid: bool
    needs_rehash: bool


def _validate_password_input(password: str) -> None:
    if not isinstance(password, str):
        raise ValueError("password must be a string")
    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        raise ValueError("password length is outside the allowed range")
    if "\x00" in password:
        raise ValueError("password contains a forbidden NUL character")


def hash_password(password: str) -> str:
    """Genera un hash Argon2id codificado con una sal aleatoria."""
    _validate_password_input(password)
    return PASSWORD_HASHER.hash(password)


def verify_password(password_hash: str, candidate_password: str) -> PasswordVerification:
    """Verifica sin propagar detalles internos de hashes inválidos o no coincidentes."""
    try:
        _validate_password_input(candidate_password)
        valid = PASSWORD_HASHER.verify(password_hash, candidate_password)
    except (InvalidHashError, VerificationError, ValueError, TypeError):
        return PasswordVerification(valid=False, needs_rehash=False)

    return PasswordVerification(
        valid=valid,
        needs_rehash=PASSWORD_HASHER.check_needs_rehash(password_hash),
    )
