"""Pruebas unitarias del ledger de autenticación I1B.2C.1."""

from datetime import UTC, datetime
from uuid import uuid4

import pytest
import sqlalchemy as sa

from tivm_core.db.base import Base
from tivm_core.modules.iam.authentication_models import (
    AuthenticationAttempt,
    AuthenticationOutcome,
)


def test_metadata_contains_exactly_authorized_iam_tables() -> None:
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


def test_authentication_attempt_constraints_are_deterministic() -> None:
    assert {constraint.name for constraint in AuthenticationAttempt.__table__.constraints} == {
        "ck_authentication_attempts_credential_version_no_after_gte_1",
        "ck_authentication_attempts_credential_version_no_gte_1",
        "ck_authentication_attempts_credential_presence",
        "ck_authentication_attempts_failed_attempts_after_nonnegative",
        "ck_authentication_attempts_failure_state",
        "ck_authentication_attempts_finished_not_before_started",
        "ck_authentication_attempts_finished_state",
        "ck_authentication_attempts_locked_state",
        "ck_authentication_attempts_negative_has_no_last_auth",
        "ck_authentication_attempts_no_credential_state",
        "ck_authentication_attempts_outcome",
        "ck_authentication_attempts_pending_has_no_result",
        "ck_authentication_attempts_rehash_requires_success",
        "ck_authentication_attempts_success_state",
        "fk_authentication_attempts_principal_id_principals",
        "pk_authentication_attempts",
    }


def test_authentication_attempt_outcome_constraints_are_complete() -> None:
    checks = {
        constraint.name: " ".join(str(constraint.sqltext).split())
        for constraint in AuthenticationAttempt.__table__.constraints
        if isinstance(constraint, sa.CheckConstraint)
    }

    assert checks["ck_authentication_attempts_credential_presence"] == (
        "(credential_present = true AND credential_version_no IS NOT NULL) OR "
        "(credential_present = false AND credential_version_no IS NULL)"
    )
    assert checks["ck_authentication_attempts_negative_has_no_last_auth"] == (
        "outcome = 'SUCCESS' OR last_authenticated_at_after IS NULL"
    )
    assert (
        "failed_attempts_after BETWEEN 1 AND 4"
        in checks["ck_authentication_attempts_failure_state"]
    )
    assert "failed_attempts_after = 5" in checks["ck_authentication_attempts_locked_state"]
    assert "credential_present = false" in checks["ck_authentication_attempts_no_credential_state"]
    success = checks["ck_authentication_attempts_success_state"]
    assert "credential_present = true" in success
    assert "credential_version_no IS NOT NULL" in success
    assert "credential_version_no_after IS NOT NULL" in success


def test_authentication_attempt_indexes_are_deterministic() -> None:
    assert {index.name for index in AuthenticationAttempt.__table__.indexes} == {
        "ix_authentication_attempts_outcome",
        "ix_authentication_attempts_principal_id",
        "ix_authentication_attempts_principal_id_started_at",
        "ix_authentication_attempts_started_at",
    }


def test_authentication_attempt_columns_defaults_and_fk() -> None:
    columns = AuthenticationAttempt.__table__.c
    foreign_key = next(iter(AuthenticationAttempt.__table__.foreign_key_constraints))

    assert isinstance(columns.id.type, sa.Uuid)
    assert str(columns.id.server_default.arg) == "uuidv7()"
    assert columns.principal_id.nullable is False
    assert columns.started_at.type.timezone is True and columns.started_at.nullable is False
    assert str(columns.started_at.server_default.arg) == "CURRENT_TIMESTAMP"
    assert columns.finished_at.type.timezone is True and columns.finished_at.nullable is True
    assert columns.locked_at_start.nullable is False
    assert columns.credential_present.nullable is False
    assert str(columns.outcome.server_default.arg) == "'PENDING'"
    assert str(columns.rehashed.server_default.arg) == "false"
    assert foreign_key.name == "fk_authentication_attempts_principal_id_principals"
    assert foreign_key.ondelete == "RESTRICT"
    assert {element.target_fullname for element in foreign_key.elements} == {"iam.principals.id"}


def test_authentication_attempt_contains_no_sensitive_columns() -> None:
    assert {column.name for column in AuthenticationAttempt.__table__.c} == {
        "id",
        "principal_id",
        "started_at",
        "finished_at",
        "locked_at_start",
        "credential_present",
        "credential_version_no",
        "outcome",
        "rehashed",
        "failed_attempts_after",
        "locked_until_after",
        "last_authenticated_at_after",
        "credential_version_no_after",
    }


def test_authentication_attempt_validators_reject_invalid_values() -> None:
    now = datetime.now(UTC)
    principal_id = uuid4()

    with pytest.raises(ValueError, match="outcome"):
        AuthenticationAttempt(
            principal_id=principal_id,
            started_at=now,
            locked_at_start=False,
            credential_present=True,
            outcome="OTHER",
        )
    with pytest.raises(ValueError, match="nonnegative"):
        AuthenticationAttempt(
            principal_id=principal_id,
            started_at=now,
            locked_at_start=False,
            credential_present=True,
            failed_attempts_after=-1,
        )
    with pytest.raises(ValueError, match="at least 1"):
        AuthenticationAttempt(
            principal_id=principal_id,
            started_at=now,
            locked_at_start=False,
            credential_present=True,
            credential_version_no=0,
        )


def test_authentication_attempt_identity_fields_are_immutable() -> None:
    attempt = AuthenticationAttempt(
        id=uuid4(),
        principal_id=uuid4(),
        started_at=datetime.now(UTC),
        locked_at_start=False,
        credential_present=True,
        outcome=AuthenticationOutcome.PENDING.value,
    )

    with pytest.raises(ValueError, match="immutable"):
        attempt.id = uuid4()
    with pytest.raises(ValueError, match="immutable"):
        attempt.principal_id = uuid4()
