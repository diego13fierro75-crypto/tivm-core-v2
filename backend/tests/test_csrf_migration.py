"""Pruebas estáticas de la revisión de validación CSRF I1B.2B."""

import os
import subprocess
import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
MIGRATION_FILE = BACKEND_ROOT / "alembic" / "versions" / "20260731_0005_validate_session_csrf.py"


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
            "20260731_0004:20260731_0005",
            "--sql",
        ],
        cwd=BACKEND_ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def test_migration_has_expected_parent_and_single_function() -> None:
    source = migration_source()

    assert 'revision: str = "20260731_0005"' in source
    assert 'down_revision: str | Sequence[str] | None = "20260731_0004"' in source
    assert source.count("CREATE FUNCTION iam.validate_auth_session_csrf") == 1
    assert "op.create_table" not in source
    assert "op.add_column" not in source


def test_upgrade_sql_has_only_hardened_csrf_function() -> None:
    normalized = migration_upgrade_sql().upper()

    assert normalized.count("CREATE FUNCTION IAM.VALIDATE_AUTH_SESSION_CSRF") == 1
    assert normalized.count("SECURITY DEFINER") == 1
    assert normalized.count("VOLATILE") == 1
    assert normalized.count("SET SEARCH_PATH = PG_CATALOG") == 1
    assert normalized.count("REVOKE ALL ON FUNCTION") == 2
    assert normalized.count("GRANT EXECUTE ON FUNCTION") == 1
    assert "FROM IAM.AUTH_SESSIONS AS STORED_SESSION" in normalized
    assert "CREATE TABLE" not in normalized
    assert "ALTER TABLE" not in normalized
    assert "GRANT SELECT" not in normalized
    assert "GRANT INSERT" not in normalized
    assert "ENABLE ROW LEVEL SECURITY" not in normalized
    assert "CREATE POLICY" not in normalized
    assert "CASCADE" not in normalized


def test_function_validates_digests_and_server_side_session_state() -> None:
    source = migration_source()

    assert source.count("pg_catalog.octet_length(") == 2
    assert "v_now := pg_catalog.clock_timestamp()" in source
    assert "stored_session.session_token_digest = p_session_token_digest" in source
    assert "stored_session.csrf_token_digest = p_csrf_token_digest" in source
    assert "stored_session.revoked_at IS NULL" in source
    assert "stored_session.idle_expires_at > v_now" in source
    assert "stored_session.absolute_expires_at > v_now" in source
    assert "p_session_id" not in source
    assert "p_now" not in source


def test_downgrade_is_exact_and_non_destructive() -> None:
    source = migration_source()
    downgrade = source.split("def downgrade()", maxsplit=1)[1]

    assert "if not context.is_offline_mode()" in downgrade
    assert "current_user != MIGRATOR_ROLE" in downgrade
    assert downgrade.count("REVOKE ALL ON FUNCTION") == 2
    assert "DROP FUNCTION {FUNCTION_SIGNATURE}" in downgrade
    assert "DROP TABLE" not in downgrade.upper()
    assert "DROP SCHEMA" not in downgrade.upper()
    assert "CASCADE" not in source.upper()
