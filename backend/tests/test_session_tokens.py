"""Pruebas unitarias de tokens opacos de sesión."""

import hashlib
import re

import pytest

from tivm_core.modules.iam.session_tokens import (
    MAX_TOKEN_LENGTH,
    digest_token,
    generate_csrf_token,
    generate_session_token,
    is_valid_token_value,
    verify_token_digest,
)


def test_generated_tokens_are_url_safe_random_and_digest_to_sha256() -> None:
    first = generate_session_token()
    second = generate_session_token()
    csrf = generate_csrf_token()

    assert re.fullmatch(r"[A-Za-z0-9_-]+", first.value)
    assert first.value != second.value
    assert first.value != csrf.value
    assert len(first.digest) == 32
    assert first.digest == hashlib.sha256(first.value.encode()).digest()
    assert first.value.encode() not in first.digest


def test_verify_token_digest_uses_valid_and_invalid_results() -> None:
    issued = generate_session_token()

    assert verify_token_digest(issued.value, issued.digest) is True
    assert verify_token_digest(generate_session_token().value, issued.digest) is False


@pytest.mark.parametrize("token", ["", 123, "x" * (MAX_TOKEN_LENGTH + 1), "valid\x00token"])
def test_invalid_token_input_is_rejected_without_echo(token: object) -> None:
    with pytest.raises(ValueError, match="invalid opaque token") as error:
        digest_token(token)  # type: ignore[arg-type]

    if token:
        assert str(token) not in str(error.value)


@pytest.mark.parametrize(
    ("token", "expected"),
    [
        ("valid-token", True),
        ("", False),
        (None, False),
        ("x" * (MAX_TOKEN_LENGTH + 1), False),
        ("valid\x00token", False),
    ],
)
def test_token_value_validation_is_centralized(token: object, expected: bool) -> None:
    assert is_valid_token_value(token) is expected


@pytest.mark.parametrize("digest", [b"", b"x" * 31, b"x" * 33, "x" * 32])
def test_invalid_expected_digest_is_rejected(digest: object) -> None:
    with pytest.raises(ValueError, match="invalid token digest"):
        verify_token_digest("valid-token", digest)  # type: ignore[arg-type]


def test_issued_token_repr_does_not_expose_value_or_digest() -> None:
    issued = generate_session_token()

    assert repr(issued) == "IssuedToken()"
    assert issued.value not in repr(issued)
    assert repr(issued.digest) not in repr(issued)
