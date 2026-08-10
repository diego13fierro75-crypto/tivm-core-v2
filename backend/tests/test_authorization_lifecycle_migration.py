"""Contrato estático de la revisión I1C.4 0011."""

import os
import subprocess
import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
MIGRATION = BACKEND_ROOT / "alembic/versions/20260801_0011_authorization_lifecycle_sessions.py"


def source() -> str:
    return MIGRATION.read_text(encoding="utf-8")


def offline_sql(command: str, revision_range: str) -> str:
    env = os.environ.copy()
    env.update(
        {
            "TIVM_APP_DATABASE_URL": (
                "postgresql+psycopg://tivm_core_app:FAKE_APP@127.0.0.1:5432/tivm_core_v2"
            ),
            "TIVM_MIGRATION_DATABASE_URL": (
                "postgresql+psycopg://tivm_core_migrator:FAKE_DDL@127.0.0.1:5432/tivm_core_v2"
            ),
        }
    )
    result = subprocess.run(
        [sys.executable, "-m", "alembic", command, revision_range, "--sql"],
        cwd=BACKEND_ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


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


def test_apply_password_change_qualifies_mutation_identifiers_against_out_parameters() -> None:
    text = source()
    apply_sql = text.split('APPLY_PASSWORD_SQL = r"""', 1)[1].split('"""', 1)[0]

    assert "UPDATE iam.password_credentials AS credential" in apply_sql
    assert "version_no=credential.version_no+1" in apply_sql
    assert "WHERE credential.principal_id=v_p.id" in apply_sql
    assert "UPDATE iam.principals AS principal" in apply_sql
    assert "WHERE principal.id=v_p.id" in apply_sql
    assert "WHERE principal_id=v_p.id" not in apply_sql


def test_historical_revoke_reason_constraint_identity_is_frozen() -> None:
    text = source()
    assert text.count('op.f("ck_auth_sessions_revoke_reason")') == 2

    upgrade_sql = offline_sql("upgrade", "20260801_0010:20260801_0011")
    downgrade_sql = offline_sql("downgrade", "20260801_0011:20260801_0010")

    for sql in (upgrade_sql, downgrade_sql):
        assert "ck_auth_sessions_ck_auth_sessions_revoke_reason" not in sql
        assert "DROP CONSTRAINT ck_auth_sessions_revoke_reason" in sql
