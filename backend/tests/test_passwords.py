"""Pruebas unitarias del servicio Argon2id."""

import pytest

from tivm_core.modules.iam.passwords import hash_password, verify_password

PASSWORD = "correct horse battery staple"


def test_hash_password_uses_argon2id_without_plaintext() -> None:
    password_hash = hash_password(PASSWORD)

    assert password_hash.startswith("$argon2id$")
    assert PASSWORD not in password_hash


def test_hash_password_uses_a_random_salt() -> None:
    assert hash_password(PASSWORD) != hash_password(PASSWORD)


def test_correct_and_incorrect_password_verification() -> None:
    password_hash = hash_password(PASSWORD)

    valid_result = verify_password(password_hash, PASSWORD)
    invalid_result = verify_password(password_hash, "incorrect password value")

    assert valid_result.valid is True
    assert isinstance(valid_result.needs_rehash, bool)
    assert invalid_result.valid is False
    assert invalid_result.needs_rehash is False
    assert invalid_result.malformed_hash is False


def test_malformed_hash_does_not_escape_argon2_exceptions() -> None:
    result = verify_password("not-an-argon2-hash", PASSWORD)

    assert result.valid is False
    assert result.needs_rehash is False
    assert result.malformed_hash is True


def test_non_string_hash_is_classified_as_malformed() -> None:
    result = verify_password(123, PASSWORD)  # type: ignore[arg-type]

    assert result.valid is False
    assert result.needs_rehash is False
    assert result.malformed_hash is True


@pytest.mark.parametrize("password", ["short", "x" * 129, "valid length\x00but nul"])
def test_hash_password_rejects_invalid_input(password: str) -> None:
    with pytest.raises(ValueError):
        hash_password(password)


def test_password_whitespace_is_not_trimmed() -> None:
    password = "  password with spaces  "
    password_hash = hash_password(password)

    assert verify_password(password_hash, password).valid is True
    assert verify_password(password_hash, password.strip()).valid is False
