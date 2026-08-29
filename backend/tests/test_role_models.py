"""Unit contracts for I1C.2 tenant authorization models."""

from datetime import UTC, datetime
from uuid import uuid4

import pytest
import sqlalchemy as sa

from tivm_core.db.base import Base
from tivm_core.modules.iam.role_models import (
    CAPABILITY_CODES,
    PLATFORM_CAPABILITY_CODES,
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

EXPECTED_TABLES = {
    "source.source_systems",
    "source.source_contracts",
    "source.source_instances",
    "source.mapping_versions",
    "ingestion.ingestion_artifacts",
    "ingestion.import_batches",
    "ingestion.staging_records",
    "ingestion.staging_issues",
    "ingestion.command_receipts",
    "ingestion.events",
    "ingestion.parser_runs",
    "ingestion.profile_runs",
    "ingestion.profile_fields",
    "asset.asset_command_receipts",
    "asset.asset_events",
    "asset.asset_identifiers",
    "asset.assets",
    "detection.observations",
    "finding.command_receipts",
    "finding.finding_events",
    "finding.finding_references",
    "finding.findings",
    "knowledge.vulnerability_identifiers",
    "knowledge.vulnerabilities",
    "iam.authentication_attempts",
    "iam.auth_sessions",
    "iam.authorization_events",
    "iam.authorization_role_events",
    "iam.capabilities",
    "iam.memberships",
    "iam.membership_roles",
    "iam.password_credentials",
    "iam.principals",
    "iam.security_events",
    "iam.tenant_role_capabilities",
    "iam.tenant_roles",
    "iam.tenants",
}


def test_role_models_register_exact_authorized_metadata() -> None:
    assert set(Base.metadata.tables) == EXPECTED_TABLES


def test_role_enums_and_capability_catalog_are_closed() -> None:
    assert {member.value for member in CapabilityScope} == {"TENANT", "PLATFORM"}
    assert {member.value for member in CapabilityStatus} == {"ACTIVE"}
    assert {member.value for member in TenantRoleCode} == {
        "OWNER",
        "TENANT_ADMIN",
        "AUDITOR",
    }
    assert {member.value for member in TenantRoleStatus} == {"ACTIVE"}
    assert {member.value for member in MembershipRoleStatus} == {"ACTIVE", "REVOKED"}
    assert {member.value for member in AuthorizationRoleEventType} == {
        "SYSTEM_ROLES_PROVISIONED",
        "ROLE_ASSIGNED",
        "ROLE_REVOKED",
        "ROLE_REASSIGNED",
    }
    assert len(CAPABILITY_CODES) == 22
    assert "tenant.owners.manage" in CAPABILITY_CODES
    assert {"assets.read", "assets.manage", "assets.classify"} <= set(CAPABILITY_CODES)
    assert {"vulnerabilities.read", "vulnerabilities.evidence.read"} <= set(CAPABILITY_CODES)
    assert {"imports.read", "imports.upload", "imports.publish", "imports.reconcile"} <= set(
        CAPABILITY_CODES
    )
    assert "imports.original.download" in CAPABILITY_CODES
    assert "imports.mapping.manage" in CAPABILITY_CODES
    assert PLATFORM_CAPABILITY_CODES == (
        "platform.authorization.manage",
        "imports.classification_rules.manage",
    )


@pytest.mark.parametrize(
    ("model", "expected_constraints", "expected_indexes"),
    [
        (
            Capability,
            {
                "pk_capabilities",
                "uq_capabilities_code",
                "uq_capabilities_id_scope",
                "ck_capabilities_code_catalog",
                "ck_capabilities_code_format",
                "ck_capabilities_description",
                "ck_capabilities_scope",
                "ck_capabilities_is_system",
                "ck_capabilities_status",
                "ck_capabilities_version_no",
                "ck_capabilities_updated_not_before_created",
            },
            set(),
        ),
        (
            TenantRole,
            {
                "pk_tenant_roles",
                "fk_tenant_roles_tenant_id_tenants",
                "uq_tenant_roles_tenant_id_code",
                "uq_tenant_roles_id_tenant_id",
                "ck_tenant_roles_code",
                "ck_tenant_roles_display_name",
                "ck_tenant_roles_description",
                "ck_tenant_roles_is_system",
                "ck_tenant_roles_status",
                "ck_tenant_roles_version_no",
                "ck_tenant_roles_updated_not_before_created",
            },
            {"ix_tenant_roles_tenant_id_status"},
        ),
        (
            TenantRoleCapability,
            {
                "pk_tenant_role_capabilities",
                "fk_tenant_role_caps_role_tenant_roles",
                "fk_tenant_role_caps_capability_capabilities",
                "fk_tenant_role_caps_created_by_principals",
                "ck_tenant_role_capabilities_capability_scope",
            },
            {"ix_tenant_role_caps_capability_id"},
        ),
        (
            MembershipRole,
            {
                "pk_membership_roles",
                "fk_membership_roles_membership_tenant_memberships",
                "fk_membership_roles_role_tenant_tenant_roles",
                "fk_membership_roles_assigned_by_principals",
                "fk_membership_roles_revoked_by_principals",
                "uq_membership_roles_membership_id_role_id",
                "uq_membership_roles_event_identity",
                "ck_membership_roles_status",
                "ck_membership_roles_version_no",
                "ck_membership_roles_revoke_reason",
                "ck_membership_roles_assigned_not_before_created",
                "ck_membership_roles_updated_not_before_created",
                "ck_membership_roles_revoked_not_before_assigned",
                "ck_membership_roles_state",
            },
            {
                "ix_membership_roles_membership_id_status",
                "ix_membership_roles_tenant_id_role_id_status",
            },
        ),
        (
            AuthorizationRoleEvent,
            {
                "pk_authorization_role_events",
                "fk_auth_role_events_tenant_tenants",
                "fk_auth_role_events_actor_principals",
                "fk_auth_role_events_assignment_identity",
                "uq_authorization_role_events_correlation_id",
                "ck_authorization_role_events_event_type",
                "ck_authorization_role_events_source",
                "ck_authorization_role_events_reason",
                "ck_authorization_role_events_assignment_statuses",
                "ck_authorization_role_events_event_family",
                "ck_authorization_role_events_version_values",
                "ck_authorization_role_events_event_transition",
            },
            {
                "ix_auth_role_events_tenant_occurred",
                "ix_auth_role_events_membership_occurred",
                "ix_auth_role_events_role_occurred",
                "ix_auth_role_events_assignment_occurred",
                "ix_auth_role_events_actor_occurred",
                "uq_auth_role_events_system_provisioned_tenant",
            },
        ),
    ],
)
def test_constraints_and_indexes_are_exact(
    model: type, expected_constraints: set[str], expected_indexes: set[str]
) -> None:
    assert {constraint.name for constraint in model.__table__.constraints} == expected_constraints
    assert {index.name for index in model.__table__.indexes} == expected_indexes


def test_columns_use_uuid_bigint_and_timezone_aware_types() -> None:
    assert isinstance(Capability.__table__.c.id.type, sa.Uuid)
    assert str(Capability.__table__.c.id.server_default.arg) == "uuidv7()"
    assert isinstance(TenantRole.__table__.c.version_no.type, sa.BigInteger)
    assert TenantRole.__table__.c.created_at.type.timezone is True
    assert MembershipRole.__table__.c.revoked_at.nullable is True
    assert AuthorizationRoleEvent.__table__.c.correlation_id.nullable is False
    assert "metadata" not in AuthorizationRoleEvent.__table__.c
    assert "capability_id" not in AuthorizationRoleEvent.__table__.c


def test_partial_index_and_fail_closed_checks_are_preserved() -> None:
    partial = next(
        index
        for index in AuthorizationRoleEvent.__table__.indexes
        if index.name == "uq_auth_role_events_system_provisioned_tenant"
    )
    assert partial.unique is True
    assert str(partial.dialect_options["postgresql"]["where"]) == (
        "event_type = 'SYSTEM_ROLES_PROVISIONED'"
    )
    checks = {
        constraint.name: str(constraint.sqltext)
        for constraint in AuthorizationRoleEvent.__table__.constraints
        if isinstance(constraint, sa.CheckConstraint)
    }
    assert checks["ck_authorization_role_events_event_family"].endswith("IS TRUE")
    assert checks["ck_authorization_role_events_event_transition"].endswith("IS TRUE")
    assert checks["ck_authorization_role_events_version_values"].endswith("IS TRUE")
    version_values = checks["ck_authorization_role_events_version_values"]
    role_assigned = version_values.split("event_type = 'ROLE_ASSIGNED'", maxsplit=1)[1].split(
        "event_type IN", maxsplit=1
    )[0]
    assert "previous_membership_version >= 1" in role_assigned
    assert "new_membership_version = previous_membership_version + 1" in role_assigned
    assert "previous_authorization_version >= 1" in role_assigned
    assert "new_authorization_version = previous_authorization_version + 1" in role_assigned


def test_capability_validators_reject_noncanonical_values() -> None:
    with pytest.raises(ValueError, match="capability code"):
        Capability(code="tenant.unknown", description="Unknown")
    with pytest.raises(ValueError, match="description"):
        Capability(code=CAPABILITY_CODES[0], description="   ")
    with pytest.raises(ValueError, match="system capability version must be one"):
        Capability(code=CAPABILITY_CODES[0], description="Read", version_no=2)


def test_membership_role_state_validator_is_fail_closed() -> None:
    now = datetime.now(UTC)
    active = MembershipRole(
        membership_id=uuid4(),
        tenant_id=uuid4(),
        role_id=uuid4(),
        status="ACTIVE",
        assigned_at=now,
        created_at=now,
        updated_at=now,
    )
    assert active.validate_state() is active
    with pytest.raises(ValueError, match="revoked membership role"):
        MembershipRole(
            membership_id=uuid4(),
            tenant_id=uuid4(),
            role_id=uuid4(),
            status="REVOKED",
            assigned_at=now,
            created_at=now,
            updated_at=now,
            revoked_at=now,
            revoke_reason=None,
        ).validate_state()


def test_representations_do_not_disclose_audit_fields() -> None:
    assignment = MembershipRole(
        id=uuid4(), membership_id=uuid4(), tenant_id=uuid4(), role_id=uuid4()
    )
    event = AuthorizationRoleEvent(
        event_id=uuid4(),
        tenant_id=uuid4(),
        event_type="SYSTEM_ROLES_PROVISIONED",
        reason="sensitive reason",
        correlation_id=uuid4(),
        source="BOOTSTRAP",
    )
    assignment_repr = repr(assignment)
    event_repr = repr(event)
    assert "assigned_by" not in assignment_repr
    assert "revoke_reason" not in assignment_repr
    assert "reason" not in event_repr
    assert "correlation" not in event_repr
    assert "actor" not in event_repr


def test_models_define_no_relationships_or_event_mutators() -> None:
    for model in (
        Capability,
        TenantRole,
        TenantRoleCapability,
        MembershipRole,
        AuthorizationRoleEvent,
    ):
        assert model.__mapper__.relationships.keys() == []
    assert not hasattr(AuthorizationRoleEvent, "update")
    assert not hasattr(AuthorizationRoleEvent, "delete")
