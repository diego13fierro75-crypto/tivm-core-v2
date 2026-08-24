"""Contratos HTTP seguros del módulo IAM."""

from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from tivm_core.modules.iam.authentication import normalize_email
from tivm_core.modules.iam.models import PrincipalStatus
from tivm_core.modules.iam.passwords import MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH


class LoginRequest(BaseModel):
    """Credenciales de entrada sin exposición del secreto en representaciones."""

    model_config = ConfigDict(extra="forbid")

    email: str = Field(max_length=320)
    password: SecretStr = Field(max_length=MAX_PASSWORD_LENGTH)

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        """Normaliza bordes y valida la estructura mínima aprobada."""
        return normalize_email(value)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: SecretStr) -> SecretStr:
        """Limita el tamaño de entrada sin alterar silenciosamente el secreto."""
        secret = value.get_secret_value()
        if "\x00" in secret:
            raise ValueError("invalid password input")
        return value


class PrincipalResponse(BaseModel):
    """Vista pública mínima de un principal autenticado."""

    id: UUID
    email: str
    display_name: str
    status: PrincipalStatus
    platform_admin: bool = False


class PasswordChangeRequest(BaseModel):
    """Secretos necesarios para cambio o remediación de credencial."""

    model_config = ConfigDict(extra="forbid")

    current_password: SecretStr = Field(max_length=MAX_PASSWORD_LENGTH)
    new_password: SecretStr = Field(min_length=MIN_PASSWORD_LENGTH, max_length=MAX_PASSWORD_LENGTH)

    @field_validator("current_password", "new_password")
    @classmethod
    def validate_password_input(cls, value: SecretStr) -> SecretStr:
        if "\x00" in value.get_secret_value():
            raise ValueError("invalid password input")
        return value


class RemediationLoginResponse(BaseModel):
    """Estado accionable que no expone detalles de la credencial."""

    state: str = "CREDENTIAL_REMEDIATION_REQUIRED"


class TenantSummaryResponse(BaseModel):
    """Vista pública mínima de un tenant accesible."""

    model_config = ConfigDict(frozen=True)

    id: UUID
    slug: str
    display_name: str


class PlatformTenantResponse(TenantSummaryResponse):
    status: str
    version_no: int


class PlatformTenantListResponse(BaseModel):
    items: tuple[PlatformTenantResponse, ...]


class CreateTenantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    slug: str = Field(min_length=3, max_length=63)
    display_name: str = Field(min_length=1, max_length=200)
    legal_name: str | None = Field(default=None, max_length=250)


class SetTenantStatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str
    expected_version: int = Field(ge=1)


class TenantDeletionPreviewResponse(BaseModel):
    tenant_id: UUID
    tenant_slug: str
    tenant_display_name: str
    tenant_status: str
    confirmation_text: str
    counts: dict[str, int]
    active_imports: int


class DeleteTenantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirmation_text: str = Field(min_length=3, max_length=200)
    reason: str = Field(min_length=3, max_length=1000)


class TenantDeletionResponse(BaseModel):
    tenant_id: UUID
    tenant_slug: str
    result: str
    counts: dict[str, int]


class TenantListResponse(BaseModel):
    """Colección ordenada de tenants accesibles para la sesión."""

    model_config = ConfigDict(frozen=True)

    items: tuple[TenantSummaryResponse, ...]


class TenantAccessResponse(BaseModel):
    """Tenant autorizado y capabilities efectivas sin metadatos internos."""

    model_config = ConfigDict(frozen=True)

    tenant: TenantSummaryResponse
    capabilities: tuple[str, ...]
