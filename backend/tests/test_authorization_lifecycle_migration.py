"""Contrato estático de la revisión I1C.4 0011."""

from pathlib import Path

MIGRATION = (
    Path(__file__).resolve().parents[1]
    / "alembic/versions/20260801_0011_authorization_lifecycle_sessions.py"
)


def source() -> str:
    return MIGRATION.read_text(encoding="utf-8")


def test_revision_chain_and_schema_contract_are_frozen() -> None:
    text = source()
    assert 'revision: str = "20260801_0011"' in text
    assert 'down_revision: str | Sequence[str] | None = "20260801_0010"' in text
    for fragment in (
        '"security_epoch"',
        '"security_epoch_snapshot"',
        '"session_kind"',
        '"security_events"',
        "security_epoch >= 1",
        "security_epoch_snapshot >= 1",
        "CREDENTIAL_REMEDIATION",
    ):
        assert fragment in text


def test_migration_invalidates_every_principal_with_legacy_session_rows() -> None:
    text = source()
    assert "SELECT DISTINCT principal_id FROM iam.auth_sessions" in text
    assert "SET security_epoch=2, version_no=p.version_no+1" in text
    assert "revoke_reason='SECURITY_UPGRADE'" in text
    assert "s.idle_expires_at>pg_catalog.clock_timestamp()" in text
    assert "s.absolute_expires_at>pg_catalog.clock_timestamp()" in text
    assert "'SESSION_REVOKE_ALL'" in text
    assert "'MIGRATION'" in text
    assert "CREDENTIAL_REMEDIATION_REQUIRED" in text
    assert (
        "must_change_password=true"
        not in text.split("WITH legacy_principals", 1)[1].split("_create_functions()", 1)[0]
    )


def test_security_boundaries_are_closed_and_generic_issue_is_revoked() -> None:
    text = source()
    assert "SECURITY DEFINER SET search_path=pg_catalog" in text
    assert 'op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")' in text
    assert "iam.issue_auth_session(uuid, bytea, bytea, integer, integer)" in text
    assert "iam.finish_password_authentication(uuid, boolean, text, text)" in text
    assert "v_attempt_outcome<>'PENDING'" in text
    assert "internal_issue_auth_session" in text
    assert "_secure_function(signature, False)" in text
    assert "REVOKE ALL ON TABLE iam.security_events FROM PUBLIC" in text
    assert "REVOKE ALL ON TABLE iam.principals" in text


def test_downgrade_is_fail_closed_and_never_uses_cascade() -> None:
    text = source()
    assert "I1C.4 downgrade refused" in text
    assert "security_epoch<>1" in text
    assert "session_kind<>'NORMAL'" in text
    assert "must_change_password" in text
    assert "CASCADE" not in text.upper()


def test_locking_and_time_contracts_are_explicit() -> None:
    text = source()
    assert "FROM iam.principals p WHERE p.id=p_principal_id FOR UPDATE" in text
    assert "interval '30 minutes'" in text
    assert "interval '12 hours'" in text
    assert "interval '5 minutes'" in text
    assert "LEAST(v_now+interval '30 minutes',v_absolute)" in text
