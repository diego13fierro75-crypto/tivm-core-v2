"""Módulo IAM de VulnPlatform — Core v2."""

from tivm_core.modules.iam.models import (
    PasswordCredential,
    Principal,
    PrincipalStatus,
    Tenant,
    TenantStatus,
)

__all__ = [
    "PasswordCredential",
    "Principal",
    "PrincipalStatus",
    "Tenant",
    "TenantStatus",
]
