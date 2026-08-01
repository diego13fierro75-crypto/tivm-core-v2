"""Pruebas estáticas de la revisión I1B.2A endurecida."""

import os
import subprocess
import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
MIGRATION_FILE = BACKEND_ROOT / "alembic" / "versions" / "20260731_0004_create_auth_sessions.py"


def migration_source() -> str:
    return MIGRATION_FILE.read_text(encoding="utf-8")


def migration_upgrade_sql() -> str:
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
        [
            sys.executable,
            "-m",
            "alembic",
            "upgrade",
            "20260731_0003:20260731_0004",
            "--sql",
        ],
        cwd=BACKEND_ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def test_migration_has_expected_parent_and_objects() -> None:
    source = migration_source()

    assert 'revision: str = "20260731_0004"' in source
    assert 'down_revision: str | Sequence[str] | None = "20260731_0003"' in source
    assert source.count("op.create_table(") == 1
    assert source.count("CREATE FUNCTION iam.") == 4


def test_upgrade_sql_has_four_hardened_functions_and_no_table_access() -> None:
    sql = migration_upgrade_sql()
    normalized = sql.upper()

    assert normalized.count("CREATE TABLE IAM.AUTH_SESSIONS") == 1
    assert normalized.count("CREATE FUNCTION IAM.") == 4
    assert normalized.count("SECURITY DEFINER") == 4
    assert normalized.count("SET SEARCH_PATH = PG_CATALOG") == 4
    assert normalized.count("REVOKE ALL ON FUNCTION") == 8
    assert normalized.count("ON FUNCTION IAM.") == 12
    assert normalized.count("FROM PUBLIC") == 5
    assert normalized.count("GRANT EXECUTE ON FUNCTION") == 4
    assert "GRANT SELECT ON TABLE IAM.AUTH_SESSIONS" not in normalized
    assert "GRANT INSERT" not in normalized
    assert "GRANT UPDATE" not in normalized
    assert "GRANT DELETE" not in normalized
    assert "GRANT TRUNCATE" not in normalized
    assert "ENABLE ROW LEVEL SECURITY" not in normalized
    assert "CASCADE" not in normalized


def test_migration_enforces_maximum_lifetimes_and_clock_ownership() -> None:
    source = migration_source()

    assert "last_seen_at >= created_at" in source
    assert "idle_expires_at > last_seen_at" in source
    assert "idle_expires_at <= last_seen_at + INTERVAL '30 minutes'" in source
    assert "absolute_expires_at <= created_at + INTERVAL '12 hours'" in source
    assert "p_idle_timeout_seconds > 1800" in source
    assert "p_absolute_timeout_seconds > 43200" in source
    assert source.count("v_now := pg_catalog.clock_timestamp()") == 4


def test_functions_use_digests_and_not_session_ids_for_access() -> None:
    source = migration_source()

    assert "iam.issue_auth_session(uuid, bytea, bytea, integer, integer)" in source
    assert "iam.resolve_auth_session(bytea)" in source
    assert "iam.touch_auth_session(bytea, integer)" in source
    assert "iam.revoke_auth_session(bytea, text)" in source
    assert "p_session_id" not in source
    assert "p_last_seen_at" not in source
    assert "p_idle_expires_at" not in source
    assert "p_revoked_at" not in source
    assert "WHERE stored_session.session_token_digest = p_session_token_digest" in source


def test_issue_and_resolve_functions_own_time_and_visibility() -> None:
    source = migration_source()

    assert "p_idle_timeout_seconds < 1" in source
    assert "p_absolute_timeout_seconds <= p_idle_timeout_seconds" in source
    assert "pg_catalog.octet_length(p_session_token_digest) <> 32" in source
    assert "pg_catalog.octet_length(p_csrf_token_digest) <> 32" in source
    assert "FROM iam.principals AS principal" in source
    assert "created_at," in source and "last_seen_at," in source
    assert "v_now + pg_catalog.make_interval(secs => p_idle_timeout_seconds)" in source
    assert "v_now + pg_catalog.make_interval(secs => p_absolute_timeout_seconds)" in source
    assert "stored_session.revoked_at IS NULL" in source
    assert "stored_session.idle_expires_at > v_now" in source
    assert "stored_session.absolute_expires_at > v_now" in source
    assert (
        "stored_session.csrf_token_digest"
        not in source.split("CREATE FUNCTION iam.resolve_auth_session", maxsplit=1)[1].split(
            "CREATE FUNCTION iam.touch_auth_session", maxsplit=1
        )[0]
    )


def test_touch_and_revoke_use_server_clock_and_are_irreversible() -> None:
    source = migration_source()

    assert "last_seen_at = v_now" in source
    assert "idle_expires_at = LEAST(" in source
    assert "version_no = stored_session.version_no + 1" in source
    assert "revoked_at = v_now" in source
    assert "revoke_reason = p_reason" in source
    assert "AND stored_session.revoked_at IS NULL" in source
    assert "RETURN updated_count = 1" in source


def test_downgrade_is_guarded_and_scoped() -> None:
    source = migration_source()
    downgrade = source.split("def downgrade()", maxsplit=1)[1]

    assert "IF EXISTS (SELECT 1 FROM iam.auth_sessions)" in downgrade
    assert "RAISE EXCEPTION" in downgrade
    assert downgrade.count("DROP FUNCTION") == 1
    assert "for signature in FUNCTION_SIGNATURES" in downgrade
    assert 'op.drop_table(TABLE_NAME, schema="iam")' in downgrade
    assert "DROP SCHEMA" not in downgrade.upper()
    assert "CASCADE" not in source.upper()
    assert "iam.tenants" not in downgrade
    assert "iam.principals" not in downgrade
    assert "iam.password_credentials" not in downgrade


def test_migration_checks_migrator_online() -> None:
    source = migration_source()

    assert source.count("if not context.is_offline_mode()") == 2
    assert source.count('sa.text("SELECT current_user")') == 2
    assert source.count("current_user != MIGRATOR_ROLE") == 2
