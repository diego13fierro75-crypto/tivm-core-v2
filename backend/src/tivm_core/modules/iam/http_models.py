"""Contratos HTTP seguros del módulo IAM."""

from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from tivm_core.modules.iam.authentication import normalize_email
from tivm_core.modules.iam.models import PrincipalStatus
from tivm_core.modules.iam.passwords import MAX_PASSWORD_LENGTH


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


class TenantSummaryResponse(BaseModel):
    """Vista pública mínima de un tenant accesible."""

    model_config = ConfigDict(frozen=True)

    id: UUID
    slug: str
    display_name: str


class TenantListResponse(BaseModel):
    """Colección ordenada de tenants accesibles para la sesión."""

    model_config = ConfigDict(frozen=True)

    items: tuple[TenantSummaryResponse, ...]


class TenantAccessResponse(BaseModel):
    """Tenant autorizado y capabilities efectivas sin metadatos internos."""

    model_config = ConfigDict(frozen=True)

    tenant: TenantSummaryResponse
    capabilities: tuple[str, ...]
