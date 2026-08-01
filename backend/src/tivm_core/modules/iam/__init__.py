"""Módulo IAM de VulnPlatform — Core v2."""

from tivm_core.modules.iam.authentication_models import (
    AuthenticationAttempt,
    AuthenticationOutcome,
)
from tivm_core.modules.iam.models import (
    PasswordCredential,
    Principal,
    PrincipalStatus,
    Tenant,
    TenantStatus,
)
from tivm_core.modules.iam.session_models import AuthSession, SessionRevokeReason

__all__ = [
    "AuthenticationAttempt",
    "AuthenticationOutcome",
    "AuthSession",
    "PasswordCredential",
    "Principal",
    "PrincipalStatus",
    "SessionRevokeReason",
    "Tenant",
    "TenantStatus",
]
