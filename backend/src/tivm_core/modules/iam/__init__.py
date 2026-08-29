"""Módulo IAM de VulnPlatform — Core v2."""

from tivm_core.modules.iam.authentication_models import (
    AuthenticationAttempt,
    AuthenticationOutcome,
)
from tivm_core.modules.iam.global_access import GlobalAccessContext
from tivm_core.modules.iam.membership_models import (
    AuthorizationEvent,
    AuthorizationEventSource,
    AuthorizationEventType,
    Membership,
    MembershipStatus,
)
from tivm_core.modules.iam.models import (
    PasswordCredential,
    Principal,
    PrincipalStatus,
    Tenant,
    TenantStatus,
)
from tivm_core.modules.iam.platform_authorization_models import (
    PlatformCommandReceipt,
    PrincipalPlatformCapability,
)
from tivm_core.modules.iam.role_models import (
    AuthorizationRoleEvent,
    AuthorizationRoleEventType,
    Capability,
    CapabilityScope,
    CapabilityStatus,
    MembershipRole,
    MembershipRoleStatus,
    TenantRole,
    TenantRoleCapability,
    TenantRoleCode,
    TenantRoleStatus,
)
from tivm_core.modules.iam.security_event_models import (
    SecurityEvent,
    SecurityEventSource,
    SecurityEventType,
)
from tivm_core.modules.iam.session_models import AuthSession, SessionKind, SessionRevokeReason
from tivm_core.modules.iam.tenant_access import AccessibleTenant, TenantAccessContext

__all__ = [
    "AuthenticationAttempt",
    "AuthenticationOutcome",
    "AccessibleTenant",
    "AuthSession",
    "AuthorizationEvent",
    "AuthorizationEventSource",
    "AuthorizationEventType",
    "AuthorizationRoleEvent",
    "AuthorizationRoleEventType",
    "Capability",
    "CapabilityScope",
    "CapabilityStatus",
    "GlobalAccessContext",
    "Membership",
    "MembershipStatus",
    "MembershipRole",
    "MembershipRoleStatus",
    "PasswordCredential",
    "Principal",
    "PrincipalPlatformCapability",
    "PrincipalStatus",
    "SessionRevokeReason",
    "PlatformCommandReceipt",
    "SessionKind",
    "SecurityEvent",
    "SecurityEventSource",
    "SecurityEventType",
    "Tenant",
    "TenantAccessContext",
    "TenantRole",
    "TenantRoleCapability",
    "TenantRoleCode",
    "TenantRoleStatus",
    "TenantStatus",
]
