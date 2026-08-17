"""Pruebas unitarias de memberships y auditoría base I1C.1."""

from datetime import UTC, datetime
from uuid import uuid4

import pytest
import sqlalchemy as sa

from tivm_core.db.base import Base
from tivm_core.modules.iam.membership_models import (
    AuthorizationEvent,
    AuthorizationEventSource,
    AuthorizationEventType,
    Membership,
    MembershipStatus,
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
    "iam.authorization_role_events",
    "iam.authentication_attempts",
    "iam.auth_sessions",
    "iam.authorization_events",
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


def test_metadata_contains_exactly_authorized_iam_tables() -> None:
    assert set(Base.metadata.tables) == EXPECTED_TABLES


def test_membership_enums_are_closed() -> None:
    assert {member.value for member in MembershipStatus} == {
        "INVITED",
        "ACTIVE",
        "SUSPENDED",
        "REVOKED",
    }
    assert {member.value for member in AuthorizationEventType} == {
        "MEMBERSHIP_INVITED",
        "MEMBERSHIP_ACTIVATED",
        "MEMBERSHIP_SUSPENDED",
        "MEMBERSHIP_REACTIVATED",
        "MEMBERSHIP_REVOKED",
        "MEMBERSHIP_REINVITED",
    }
    assert {member.value for member in AuthorizationEventSource} == {
        "BOOTSTRAP",
        "MIGRATION",
        "SYSTEM",
    }


def test_membership_columns_types_nullability_and_defaults() -> None:
    columns = Membership.__table__.c

    assert list(columns.keys()) == [
        "id",
        "principal_id",
        "tenant_id",
        "status",
        "authorization_version",
        "invited_at",
        "activated_at",
        "suspended_at",
        "revoked_at",
        "created_at",
        "updated_at",
        "created_by_principal_id",
        "updated_by_principal_id",
        "revoked_by_principal_id",
        "revoke_reason",
        "version_no",
    ]
    assert isinstance(columns.id.type, sa.Uuid)
    assert str(columns.id.server_default.arg) == "uuidv7()"
    assert columns.status.type.length == 16
    assert columns.status.server_default is None
    assert str(columns.authorization_version.server_default.arg) == "1"
    assert columns.invited_at.type.timezone is True and not columns.invited_at.nullable
    for name in ("activated_at", "suspended_at", "revoked_at"):
        assert columns[name].type.timezone is True and columns[name].nullable
    assert str(columns.created_at.server_default.arg) == "CURRENT_TIMESTAMP"
    assert str(columns.updated_at.server_default.arg) == "CURRENT_TIMESTAMP"
    assert columns.revoke_reason.type.length == 500
    assert str(columns.version_no.server_default.arg) == "1"


def test_membership_constraints_are_deterministic() -> None:
    assert {constraint.name for constraint in Membership.__table__.constraints} == {
        "ck_memberships_activated_not_before_invited",
        "ck_memberships_active_state",
        "ck_memberships_authorization_version_gte_1",
        "ck_memberships_invited_state",
        "ck_memberships_non_revoked_has_no_revocation",
        "ck_memberships_revoke_reason",
        "ck_memberships_revoked_not_before_activated",
        "ck_memberships_revoked_not_before_invited",
        "ck_memberships_revoked_state",
        "ck_memberships_status",
        "ck_memberships_suspended_not_before_activated",
        "ck_memberships_suspended_state",
        "ck_memberships_updated_not_before_created",
        "ck_memberships_version_no_gte_1",
        "fk_memberships_created_by_principal_id_principals",
        "fk_memberships_principal_id_principals",
        "fk_memberships_revoked_by_principal_id_principals",
        "fk_memberships_tenant_id_tenants",
        "fk_memberships_updated_by_principal_id_principals",
        "pk_memberships",
        "uq_memberships_id_tenant_id",
        "uq_memberships_principal_id_tenant_id",
    }


def test_membership_foreign_keys_are_restrictive() -> None:
    foreign_keys = Membership.__table__.foreign_key_constraints

    assert len(foreign_keys) == 5
    assert all(constraint.ondelete == "RESTRICT" for constraint in foreign_keys)
    assert {element.target_fullname for fk in foreign_keys for element in fk.elements} == {
        "iam.principals.id",
        "iam.tenants.id",
    }


def test_membership_has_only_two_explicit_indexes() -> None:
    assert {index.name for index in Membership.__table__.indexes} == {
        "ix_memberships_principal_id_status",
        "ix_memberships_tenant_id_status",
    }


def test_membership_validators_and_repr_are_safe() -> None:
    now = datetime.now(UTC)
    membership = Membership(
        id=uuid4(),
        principal_id=uuid4(),
        tenant_id=uuid4(),
        status="INVITED",
        invited_at=now,
        created_at=now,
        updated_at=now,
        revoke_reason=None,
    )

    with pytest.raises(ValueError, match="status"):
        membership.status = "UNKNOWN"
    with pytest.raises(ValueError, match="at least 1"):
        membership.version_no = 0
    with pytest.raises(ValueError, match="at least 1"):
        membership.authorization_version = 0
    with pytest.raises(ValueError, match="revoke reason"):
        membership.revoke_reason = "   "
    with pytest.raises(ValueError, match="revoke reason"):
        membership.revoke_reason = "x" * 501
    with pytest.raises(ValueError, match="timezone-aware"):
        membership.invited_at = datetime.now()
    with pytest.raises(ValueError, match="immutable"):
        membership.principal_id = uuid4()

    membership.revoke_reason = "  controlled reason  "
    assert membership.revoke_reason == "controlled reason"
    representation = repr(membership)
    assert "controlled reason" not in representation
    assert "created_by" not in representation


def test_authorization_event_columns_are_minimal() -> None:
    columns = AuthorizationEvent.__table__.c

    assert set(columns.keys()) == {
        "event_id",
        "occurred_at",
        "actor_principal_id",
        "tenant_id",
        "membership_id",
        "event_type",
        "reason",
        "previous_status",
        "new_status",
        "previous_version_no",
        "new_version_no",
        "previous_authorization_version",
        "new_authorization_version",
        "correlation_id",
        "source",
    }
    assert str(columns.event_id.server_default.arg) == "uuidv7()"
    assert str(columns.occurred_at.server_default.arg) == "CURRENT_TIMESTAMP"
    assert columns.event_type.type.length == 32
    assert columns.reason.type.length == 500
    assert columns.source.type.length == 16
    for forbidden in (
        "metadata",
        "outcome",
        "target_principal_id",
        "role_id",
        "ip",
        "user_agent",
        "email",
    ):
        assert forbidden not in columns


def test_authorization_event_constraints_and_indexes_are_deterministic() -> None:
    assert {constraint.name for constraint in AuthorizationEvent.__table__.constraints} == {
        "ck_authorization_events_event_transition",
        "ck_authorization_events_event_type",
        "ck_authorization_events_new_authorization_version_gte_1",
        "ck_authorization_events_new_status",
        "ck_authorization_events_new_version_no_gte_1",
        "ck_authorization_events_previous_status",
        "ck_authorization_events_previous_versions_pair",
        "ck_authorization_events_reason",
        "ck_authorization_events_source",
        "ck_authorization_events_version_progression",
        "fk_authorization_events_actor_principal_id_principals",
        "fk_authorization_events_membership_id_tenant_id_memberships",
        "fk_authorization_events_tenant_id_tenants",
        "pk_authorization_events",
        "uq_authorization_events_correlation_id",
    }
    assert {index.name for index in AuthorizationEvent.__table__.indexes} == {
        "ix_authorization_events_actor_principal_id_occurred_at",
        "ix_authorization_events_membership_id_occurred_at",
        "ix_authorization_events_tenant_id_occurred_at",
    }


def test_authorization_event_transition_checks_are_fail_closed_for_nulls() -> None:
    checks = {
        constraint.name: " ".join(str(constraint.sqltext).upper().split())
        for constraint in AuthorizationEvent.__table__.constraints
        if isinstance(constraint, sa.CheckConstraint)
    }
    version_pair = checks["ck_authorization_events_previous_versions_pair"]
    progression = checks["ck_authorization_events_version_progression"]
    transition = checks["ck_authorization_events_event_transition"]

    assert version_pair.endswith("IS TRUE")
    assert "PREVIOUS_VERSION_NO IS NULL" in version_pair
    assert "PREVIOUS_AUTHORIZATION_VERSION IS NULL" in version_pair
    assert "PREVIOUS_VERSION_NO IS NOT NULL AND PREVIOUS_VERSION_NO >= 1" in version_pair
    assert (
        "PREVIOUS_AUTHORIZATION_VERSION IS NOT NULL AND PREVIOUS_AUTHORIZATION_VERSION >= 1"
    ) in version_pair

    assert progression.endswith("IS TRUE")
    assert "EVENT_TYPE = 'MEMBERSHIP_INVITED'" in progression
    assert "NEW_VERSION_NO = 1 AND NEW_AUTHORIZATION_VERSION = 1" in progression
    assert "EVENT_TYPE <> 'MEMBERSHIP_INVITED'" in progression
    assert "PREVIOUS_VERSION_NO IS NOT NULL" in progression
    assert "PREVIOUS_AUTHORIZATION_VERSION IS NOT NULL" in progression

    assert transition.startswith("(CASE EVENT_TYPE")
    assert transition.count("PREVIOUS_STATUS IS NOT NULL") == 5
    assert transition.endswith("ELSE FALSE END) IS TRUE")


def test_authorization_event_has_no_relationships_or_mutation_api() -> None:
    assert list(Membership.__mapper__.relationships) == []
    assert list(AuthorizationEvent.__mapper__.relationships) == []
    assert not hasattr(AuthorizationEvent, "update")
    assert not hasattr(AuthorizationEvent, "delete")


def test_authorization_event_validators_and_repr_are_safe() -> None:
    now = datetime.now(UTC)
    actor_id = uuid4()
    correlation_id = uuid4()
    event = AuthorizationEvent(
        event_id=uuid4(),
        occurred_at=now,
        actor_principal_id=actor_id,
        tenant_id=uuid4(),
        membership_id=uuid4(),
        event_type="MEMBERSHIP_INVITED",
        reason="  internal provisioning  ",
        previous_status=None,
        new_status="INVITED",
        previous_version_no=None,
        new_version_no=1,
        previous_authorization_version=None,
        new_authorization_version=1,
        correlation_id=correlation_id,
        source="SYSTEM",
    )

    assert event.reason == "internal provisioning"
    with pytest.raises(ValueError, match="event type"):
        event.event_type = "OTHER"
    with pytest.raises(ValueError, match="source"):
        event.source = "HTTP"
    with pytest.raises(ValueError, match="status"):
        event.new_status = "OTHER"
    with pytest.raises(ValueError, match="at least 1"):
        event.new_version_no = 0
    with pytest.raises(ValueError, match="timezone-aware"):
        event.occurred_at = datetime.now()
    with pytest.raises(ValueError, match="immutable"):
        event.correlation_id = uuid4()

    representation = repr(event)
    assert event.reason not in representation
    assert str(correlation_id) not in representation
    assert str(actor_id) not in representation
