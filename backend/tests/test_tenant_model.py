"""Pruebas unitarias del único modelo autorizado en I1A."""

from uuid import uuid4

import pytest
import sqlalchemy as sa

from tivm_core.db.base import Base
from tivm_core.modules.iam.models import Tenant, TenantStatus


def test_metadata_contains_tenant_and_authorized_authentication_models() -> None:
    assert set(Base.metadata.tables) == {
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
        "iam.authorization_events",
        "iam.authentication_attempts",
        "iam.auth_sessions",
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
    assert Tenant.__table__.schema == "iam"


def test_tenant_has_deterministic_constraint_names() -> None:
    constraint_names = {constraint.name for constraint in Tenant.__table__.constraints}

    assert constraint_names == {
        "pk_tenants",
        "uq_tenants_slug",
        "ck_tenants_slug_format",
        "ck_tenants_display_name_nonempty",
        "ck_tenants_status",
        "ck_tenants_version_no_gte_1",
    }


def test_tenant_column_types_nullability_and_defaults() -> None:
    columns = Tenant.__table__.c

    assert isinstance(columns.id.type, sa.Uuid)
    assert str(columns.id.server_default.arg) == "uuidv7()"
    assert columns.slug.type.length == 63 and columns.slug.nullable is False
    assert columns.display_name.type.length == 200 and columns.display_name.nullable is False
    assert columns.legal_name.type.length == 250 and columns.legal_name.nullable is True
    assert columns.status.type.length == 16
    assert str(columns.status.server_default.arg) == "'ACTIVE'"
    assert isinstance(columns.created_at.type, sa.DateTime)
    assert columns.created_at.type.timezone is True
    assert isinstance(columns.updated_at.type, sa.DateTime)
    assert columns.updated_at.type.timezone is True
    assert isinstance(columns.version_no.type, sa.BigInteger)
    assert str(columns.version_no.server_default.arg) == "1"


@pytest.mark.parametrize("slug", ["ab", "-abc", "abc-", "a_b", "a" * 64])
def test_invalid_slugs_are_rejected(slug: str) -> None:
    with pytest.raises(ValueError, match="invalid tenant slug"):
        Tenant(slug=slug, display_name="Tenant")


def test_slug_is_stored_lowercase() -> None:
    tenant = Tenant(slug="Tenant-One", display_name="Tenant One")

    assert tenant.slug == "tenant-one"


@pytest.mark.parametrize("status", [member.value for member in TenantStatus])
def test_approved_statuses_are_accepted(status: str) -> None:
    tenant = Tenant(slug="tenant-one", display_name="Tenant", status=status)

    assert tenant.status == status


def test_unapproved_status_is_rejected() -> None:
    with pytest.raises(ValueError, match="invalid tenant status"):
        Tenant(slug="tenant-one", display_name="Tenant", status="DELETED")


def test_version_no_must_be_positive() -> None:
    with pytest.raises(ValueError, match="at least 1"):
        Tenant(slug="tenant-one", display_name="Tenant", version_no=0)


def test_display_and_legal_name_limits() -> None:
    with pytest.raises(ValueError, match="display name"):
        Tenant(slug="tenant-one", display_name="   ")
    with pytest.raises(ValueError, match="display name"):
        Tenant(slug="tenant-one", display_name="x" * 201)
    with pytest.raises(ValueError, match="legal name"):
        Tenant(slug="tenant-one", display_name="Tenant", legal_name="x" * 251)


def test_tenant_id_is_immutable_after_assignment() -> None:
    tenant = Tenant(id=uuid4(), slug="tenant-one", display_name="Tenant")

    with pytest.raises(ValueError, match="immutable"):
        tenant.id = uuid4()
