"""Pruebas puras de la fase Argon2 fuera de locks."""

from uuid import uuid4

import pytest

from tivm_core.modules.iam.passwords import hash_password, verify_password
from tivm_core.modules.iam.security_lifecycle import (
    CredentialVerificationError,
    PasswordChangeSnapshot,
    prepare_password_change,
)


def snapshot(password: str = "current-password-value") -> PasswordChangeSnapshot:
    return PasswordChangeSnapshot(
        session_id=uuid4(),
        principal_id=uuid4(),
        session_version_no=4,
        security_epoch=3,
        credential_version_no=8,
        password_hash=hash_password(password),
        must_change_password=False,
    )


def test_prepare_password_change_verifies_and_hashes_outside_database() -> None:
    prepared = prepare_password_change(
        snapshot(), "current-password-value", "a-different-password-value"
    )
    assert verify_password(prepared.new_password_hash, "a-different-password-value").valid
    assert "current-password-value" not in repr(prepared)
    assert "a-different-password-value" not in repr(prepared)


def test_prepare_password_change_rejects_wrong_or_reused_password() -> None:
    with pytest.raises(CredentialVerificationError):
        prepare_password_change(snapshot(), "wrong-password-value", "new-password-value")
    with pytest.raises(ValueError, match="must differ"):
        prepare_password_change(snapshot(), "current-password-value", "current-password-value")
