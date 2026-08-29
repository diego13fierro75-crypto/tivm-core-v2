"""Contratos unitarios de autorización global explícita."""

from uuid import uuid4

import pytest
from fastapi import HTTPException

from tivm_core.modules.iam.global_access import GlobalAccessContext
from tivm_core.modules.iam.http_global import require_global_capability
from tivm_core.modules.iam.platform_authorization_models import (
    PlatformCommandReceipt,
    PrincipalPlatformCapability,
)
from tivm_core.modules.iam.platform_authorization_service import command_fingerprint
from tivm_core.modules.iam.role_models import (
    CAPABILITY_CODES,
    PLATFORM_CAPABILITY_CODES,
    Capability,
    CapabilityScope,
)


def test_catalog_separates_tenant_and_platform_capabilities() -> None:
    assert CapabilityScope.PLATFORM == "PLATFORM"
    assert PLATFORM_CAPABILITY_CODES == (
        "platform.authorization.manage",
        "imports.classification_rules.manage",
    )
    assert not set(CAPABILITY_CODES) & set(PLATFORM_CAPABILITY_CODES)
    capability = Capability(
        code="platform.authorization.manage",
        description="Platform authorization",
        scope="PLATFORM",
    )
    assert capability.scope == "PLATFORM"


def test_global_dependency_rejects_tenant_code_and_does_not_inspect_roles() -> None:
    with pytest.raises(ValueError, match="unknown platform capability"):
        require_global_capability("imports.publish")
    dependency = require_global_capability("platform.authorization.manage")
    context = GlobalAccessContext(uuid4(), uuid4(), 1, frozenset())
    with pytest.raises(HTTPException) as denied:
        dependency(context)
    assert denied.value.status_code == 403


def test_command_fingerprint_is_canonical_and_payload_sensitive() -> None:
    first = command_fingerprint("GRANT_PLATFORM_CAPABILITY", {"b": 2, "a": 1})
    replay = command_fingerprint("GRANT_PLATFORM_CAPABILITY", {"a": 1, "b": 2})
    changed = command_fingerprint("GRANT_PLATFORM_CAPABILITY", {"a": 1, "b": 3})
    assert len(first) == 32
    assert first == replay
    assert first != changed


@pytest.mark.parametrize(
    ("model", "constraints", "indexes"),
    (
        (
            PrincipalPlatformCapability,
            {
                "pk_principal_platform_capabilities",
                "fk_platform_capability_principal",
                "fk_platform_capability_catalog",
                "fk_platform_capability_granted_by",
                "fk_platform_capability_revoked_by",
                "fk_platform_assignment_grant_receipt",
                "fk_platform_assignment_revoke_receipt",
                "ck_principal_platform_capabilities_scope",
                "ck_principal_platform_capabilities_status",
                "ck_principal_platform_capabilities_version",
                "ck_principal_platform_capabilities_grant_actor",
                "ck_principal_platform_capabilities_revoke_state",
                "ck_principal_platform_capabilities_grant_reason",
                "ck_principal_platform_capabilities_revoke_reason",
                "ck_principal_platform_capabilities_revoked_after_grant",
            },
            {
                "uq_platform_capability_active",
                "ix_platform_capability_resolution",
                "ix_platform_capability_grant_correlation",
                "ix_platform_capability_revoke_correlation",
            },
        ),
        (
            PlatformCommandReceipt,
            {
                "pk_platform_command_receipts",
                "fk_platform_receipt_actor",
                "fk_platform_receipt_target",
                "fk_platform_receipt_capability",
                "fk_platform_receipt_assignment",
                "ck_platform_command_receipts_command",
                "ck_platform_command_receipts_version",
                "ck_platform_command_receipts_fingerprint",
                "ck_platform_command_receipts_scope",
                "ck_platform_command_receipts_result",
                "ck_platform_command_receipts_actor",
            },
            set(),
        ),
    ),
)
def test_platform_authorization_models_register_exact_metadata(
    model: type[object], constraints: set[str], indexes: set[str]
) -> None:
    assert model.__table__.fullname in {
        "iam.principal_platform_capabilities",
        "iam.platform_command_receipts",
    }
    assert {constraint.name for constraint in model.__table__.constraints} == constraints
    assert {index.name for index in model.__table__.indexes} == indexes
