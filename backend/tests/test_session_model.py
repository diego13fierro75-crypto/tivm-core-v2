"""Pruebas unitarias del modelo de sesiones opacas."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
import sqlalchemy as sa

from tivm_core.db.base import Base
from tivm_core.modules.iam.session_models import AuthSession, SessionRevokeReason

DIGEST_A = b"a" * 32
DIGEST_B = b"b" * 32


def valid_session(**overrides: object) -> AuthSession:
    now = datetime.now(UTC)
    values: dict[str, object] = {
        "id": uuid4(),
        "principal_id": uuid4(),
        "session_token_digest": DIGEST_A,
        "csrf_token_digest": DIGEST_B,
        "created_at": now,
        "idle_expires_at": now + timedelta(minutes=30),
        "absolute_expires_at": now + timedelta(hours=12),
    }
    values.update(overrides)
    return AuthSession(**values)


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


def test_auth_session_constraints_are_deterministic() -> None:
    assert {constraint.name for constraint in AuthSession.__table__.constraints} == {
        "ck_auth_sessions_absolute_expires_after_created",
        "ck_auth_sessions_absolute_within_maximum",
        "ck_auth_sessions_csrf_token_digest_length",
        "ck_auth_sessions_idle_after_last_seen",
        "ck_auth_sessions_idle_not_after_absolute",
        "ck_auth_sessions_idle_within_maximum",
        "ck_auth_sessions_last_seen_not_before_created",
        "ck_auth_sessions_revocation_pair",
        "ck_auth_sessions_revoke_reason",
        "ck_auth_sessions_revoked_not_before_created",
        "ck_auth_sessions_session_token_digest_length",
        "ck_auth_sessions_session_kind",
        "ck_auth_sessions_security_epoch_snapshot_gte_1",
        "ck_auth_sessions_version_no_gte_1",
        "fk_auth_sessions_principal_id_principals",
        "pk_auth_sessions",
        "uq_auth_sessions_session_token_digest",
    }


def test_auth_session_indexes_are_deterministic() -> None:
    assert {index.name for index in AuthSession.__table__.indexes} == {
        "ix_auth_sessions_absolute_expires_at",
        "ix_auth_sessions_idle_expires_at",
        "ix_auth_sessions_principal_id",
        "ix_auth_sessions_principal_epoch",
        "ix_auth_sessions_revoked_at",
    }


def test_auth_session_columns_defaults_and_fk() -> None:
    columns = AuthSession.__table__.c
    foreign_key = next(iter(AuthSession.__table__.foreign_key_constraints))

    assert isinstance(columns.id.type, sa.Uuid)
    assert str(columns.id.server_default.arg) == "uuidv7()"
    assert isinstance(columns.session_token_digest.type, sa.LargeBinary)
    assert isinstance(columns.csrf_token_digest.type, sa.LargeBinary)
    assert str(columns.created_at.server_default.arg) == "CURRENT_TIMESTAMP"
    assert str(columns.last_seen_at.server_default.arg) == "CURRENT_TIMESTAMP"
    assert columns.idle_expires_at.type.timezone is True
    assert columns.absolute_expires_at.type.timezone is True
    assert columns.revoked_at.nullable is True
    assert columns.revoke_reason.type.length == 32
    assert str(columns.updated_at.server_default.arg) == "CURRENT_TIMESTAMP"
    assert str(columns.version_no.server_default.arg) == "1"
    assert columns.security_epoch_snapshot.nullable is False
    assert columns.session_kind.type.length == 32
    assert foreign_key.name == "fk_auth_sessions_principal_id_principals"
    assert foreign_key.ondelete == "RESTRICT"
    assert {element.target_fullname for element in foreign_key.elements} == {"iam.principals.id"}


@pytest.mark.parametrize("field", ["session_token_digest", "csrf_token_digest"])
@pytest.mark.parametrize("value", [b"", b"x" * 31, b"x" * 33, "x" * 32])
def test_digests_must_be_exactly_32_bytes(field: str, value: object) -> None:
    with pytest.raises(ValueError, match="invalid session digest"):
        valid_session(**{field: value})


def test_immutable_session_fields_cannot_change() -> None:
    session = valid_session()

    for field, replacement in (
        ("id", uuid4()),
        ("principal_id", uuid4()),
        ("session_token_digest", b"c" * 32),
        ("csrf_token_digest", b"d" * 32),
        ("created_at", session.created_at + timedelta(seconds=1)),
        ("absolute_expires_at", session.absolute_expires_at + timedelta(seconds=1)),
    ):
        with pytest.raises(ValueError, match="immutable"):
            setattr(session, field, replacement)


def test_revoke_reason_and_version_are_validated() -> None:
    for reason in SessionRevokeReason:
        assert valid_session(revoke_reason=reason.value).revoke_reason == reason.value

    with pytest.raises(ValueError, match="revoke reason"):
        valid_session(revoke_reason="UNKNOWN")
    with pytest.raises(ValueError, match="at least 1"):
        valid_session(version_no=0)


def test_temporal_and_revocation_constraints_cover_required_invariants() -> None:
    sql = " ".join(
        str(constraint.sqltext)
        for constraint in AuthSession.__table__.constraints
        if isinstance(constraint, sa.CheckConstraint)
    )

    assert "last_seen_at >= created_at" in sql
    assert "idle_expires_at > last_seen_at" in sql
    assert "absolute_expires_at > created_at" in sql
    assert "idle_expires_at <= absolute_expires_at" in sql
    assert "idle_expires_at <= last_seen_at + INTERVAL '30 minutes'" in sql
    assert "absolute_expires_at <= created_at + INTERVAL '12 hours'" in sql
    assert "revoked_at IS NULL OR revoked_at >= created_at" in sql
    assert "revoked_at IS NULL AND revoke_reason IS NULL" in sql
    assert "revoked_at IS NOT NULL AND revoke_reason IS NOT NULL" in sql
    assert "version_no >= 1" in sql
