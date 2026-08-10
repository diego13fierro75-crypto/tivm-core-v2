"""Hashing y verificación de contraseñas humanas mediante Argon2id."""

from dataclasses import dataclass

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from argon2.low_level import Type

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST_KIB = 65_536
ARGON2_PARALLELISM = 4
ARGON2_HASH_LENGTH = 32
ARGON2_SALT_LENGTH = 16
PASSWORD_HASHER = PasswordHasher(
    time_cost=ARGON2_TIME_COST,
    memory_cost=ARGON2_MEMORY_COST_KIB,
    parallelism=ARGON2_PARALLELISM,
    hash_len=ARGON2_HASH_LENGTH,
    salt_len=ARGON2_SALT_LENGTH,
    type=Type.ID,
)


@dataclass(frozen=True, slots=True)
class PasswordVerification:
    """Resultado seguro de una verificación de contraseña."""

    valid: bool
    needs_rehash: bool
    malformed_hash: bool = False


def validate_password(password: str) -> None:
    """Valida un secreto con la política canónica sin transformarlo ni hashearlo."""
    if not isinstance(password, str):
        raise ValueError("password must be a string")
    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        raise ValueError("password length is outside the allowed range")
    if "\x00" in password:
        raise ValueError("password contains a forbidden NUL character")


def hash_password(password: str) -> str:
    """Genera un hash Argon2id codificado con una sal aleatoria."""
    validate_password(password)
    return PASSWORD_HASHER.hash(password)


def verify_password(password_hash: str, candidate_password: str) -> PasswordVerification:
    """Verifica sin propagar detalles internos de hashes inválidos o no coincidentes."""
    try:
        validate_password(candidate_password)
    except (ValueError, TypeError):
        return PasswordVerification(valid=False, needs_rehash=False)

    try:
        valid = PASSWORD_HASHER.verify(password_hash, candidate_password)
    except VerifyMismatchError:
        return PasswordVerification(valid=False, needs_rehash=False)
    except (AttributeError, InvalidHashError, VerificationError, TypeError):
        return PasswordVerification(
            valid=False,
            needs_rehash=False,
            malformed_hash=True,
        )

    return PasswordVerification(
        valid=valid,
        needs_rehash=PASSWORD_HASHER.check_needs_rehash(password_hash),
    )
