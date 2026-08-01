"""Pruebas de contratos Pydantic para autenticación HTTP."""

from uuid import uuid4

import pytest
from pydantic import SecretStr, ValidationError

from tivm_core.modules.iam.http_models import LoginRequest, PrincipalResponse
from tivm_core.modules.iam.models import PrincipalStatus


def test_login_request_normalizes_email_and_hides_password() -> None:
    payload = LoginRequest(email=" Person@Example.COM ", password="secret value")

    assert payload.email == "person@example.com"
    assert isinstance(payload.password, SecretStr)
    assert payload.password.get_secret_value() == "secret value"
    assert "secret value" not in repr(payload)
    assert payload.model_dump(mode="json")["password"] == "**********"


@pytest.mark.parametrize(
    "email",
    ["", "not-an-email", "@example.com", "person@", "person@@example.com", "p@.example"],
)
def test_login_request_rejects_invalid_email(email: str) -> None:
    with pytest.raises(ValidationError):
        LoginRequest(email=email, password="secret value")


@pytest.mark.parametrize("password", ["x" * 129, "valid value\x00with nul"])
def test_login_request_rejects_invalid_password_input(password: str) -> None:
    with pytest.raises(ValidationError) as captured:
        LoginRequest(email="person@example.com", password=password)

    assert password not in str(captured.value)


def test_principal_response_contains_only_approved_fields() -> None:
    response = PrincipalResponse(
        id=uuid4(),
        email="person@example.com",
        display_name="Person",
        status=PrincipalStatus.ACTIVE,
    )

    assert set(response.model_dump()) == {"id", "email", "display_name", "status"}
    serialized = repr(response).lower()
    for forbidden in (
        "password_hash",
        "failed_attempts",
        "locked_until",
        "session_id",
        "csrf",
        "version_no",
    ):
        assert forbidden not in serialized
