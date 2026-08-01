"""Pruebas estáticas de la fase contract I1B.2C.2."""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

BACKEND_ROOT = Path(__file__).resolve().parents[1]
MIGRATION_FILE = (
    BACKEND_ROOT / "alembic" / "versions" / "20260731_0007_revoke_password_credentials_select.py"
)


def migration_source() -> str:
    return MIGRATION_FILE.read_text(encoding="utf-8")


def migration_section(name: str) -> str:
    source = migration_source()
    section = source.split(f"def {name}()", maxsplit=1)[1]
    if name == "upgrade":
        section = section.split("def downgrade()", maxsplit=1)[0]
    return section


@pytest.fixture(scope="module")
def upgrade_sql() -> str:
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
            "20260731_0006:20260731_0007",
            "--sql",
        ],
        cwd=BACKEND_ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def test_migration_has_expected_identity_and_parent() -> None:
    source = migration_source()

    assert 'revision: str = "20260731_0007"' in source
    assert 'down_revision: str | Sequence[str] | None = "20260731_0006"' in source
    assert 'MIGRATOR_ROLE = "tivm_core_migrator"' in source
    assert 'APP_ROLE = "tivm_core_app"' in source
    assert 'TABLE_NAME = "password_credentials"' in source
    assert 'BEGIN_SIGNATURE = "iam.begin_password_authentication(text)"' in source
    assert (
        'FINISH_SIGNATURE = "iam.finish_password_authentication(uuid, boolean, text, text)"'
        in source
    )


def test_online_guards_require_migrator_table_and_exact_function_contract() -> None:
    source = migration_source()

    assert source.count("if not context.is_offline_mode()") == 4
    assert 'sa.text("SELECT current_user")' in source
    assert "current_user != MIGRATOR_ROLE" in source
    assert "stored_schema.nspname = 'iam'" in source
    assert "stored_table.relname = :table_name" in source
    assert 'state["owner"] == MIGRATOR_ROLE' in source
    assert 'state["rls_enabled"] is False' in source
    assert 'state["force_rls"] is False' in source
    assert 'state["public_has_privilege"] is False' in source
    assert 'state["explicit_column_grants"] == 0' in source
    assert 'state["inherited_role_count"] == 0' in source
    for privilege in (
        "select",
        "insert",
        "update",
        "delete",
        "truncate",
        "references",
        "trigger",
    ):
        assert f'state["app_{privilege}"]' in source

    assert "pg_catalog.to_regprocedure(:signature)" in source
    assert 'state["security_definer"] is True' in source
    assert 'state["volatility"] == "v"' in source
    assert 'state["language"] == "plpgsql"' in source
    assert '["search_path=pg_catalog"]' in source
    assert 'state["app_execute"] is True' in source
    assert 'state["public_execute"] is False' in source


def test_upgrade_and_downgrade_change_only_the_exact_select_privilege() -> None:
    upgrade = migration_section("upgrade")
    downgrade = migration_section("downgrade")

    assert (
        'f"REVOKE SELECT ON TABLE {quoted_schema}.{quoted_table} FROM {quoted_app_role}"' in upgrade
    )
    assert "GRANT SELECT ON TABLE" not in upgrade
    assert (
        'f"GRANT SELECT ON TABLE {quoted_schema}.{quoted_table} TO {quoted_app_role}"' in downgrade
    )
    assert "REVOKE SELECT ON TABLE" not in downgrade
    assert "_validate_table_state(connection, expect_select=True)" in upgrade
    assert "_validate_table_state(connection, expect_select=False)" in upgrade
    assert "_validate_table_state(connection, expect_select=False)" in downgrade
    assert "_validate_table_state(connection, expect_select=True)" in downgrade
    assert upgrade.count("_validate_functions(connection)") == 2
    assert downgrade.count("_validate_functions(connection)") == 2


def test_source_contains_no_structural_or_out_of_scope_privilege_changes() -> None:
    source = migration_source().upper()

    for forbidden in (
        "REVOKE ALL",
        "GRANT ALL",
        "ALL PRIVILEGES",
        "CASCADE",
        "CREATE TABLE",
        "DROP TABLE",
        "ALTER TABLE",
        "CREATE FUNCTION",
        "DROP FUNCTION",
        "ENABLE ROW LEVEL SECURITY",
        "DISABLE ROW LEVEL SECURITY",
        "FORCE ROW LEVEL SECURITY",
        "CREATE ROLE",
        "ALTER ROLE",
        "DROP ROLE",
        "CREATE SCHEMA",
        "DROP SCHEMA",
        "ALTER DEFAULT PRIVILEGES",
    ):
        assert forbidden not in source
    assert re.search(r"(?:GRANT|REVOKE)[^\n;]*\bPUBLIC\b", source) is None


def test_offline_upgrade_contains_only_revoke_and_alembic_version_update(
    upgrade_sql: str,
) -> None:
    normalized = " ".join(upgrade_sql.upper().split())

    assert (
        normalized.count("REVOKE SELECT ON TABLE IAM.PASSWORD_CREDENTIALS FROM TIVM_CORE_APP") == 1
    )
    assert "UPDATE ALEMBIC_VERSION" in normalized
    for forbidden in (
        "CREATE TABLE",
        "DROP TABLE",
        "CREATE FUNCTION",
        "DROP FUNCTION",
        "ALTER TABLE",
        "ENABLE ROW LEVEL SECURITY",
        "FORCE ROW LEVEL SECURITY",
        "GRANT SELECT ON TABLE IAM.PASSWORD_CREDENTIALS",
        "REVOKE ALL",
        "GRANT ALL",
        "ALL PRIVILEGES",
        "PUBLIC",
        "ALTER DEFAULT PRIVILEGES",
        "CASCADE",
        "CREATE ROLE",
        "ALTER ROLE",
        "DROP ROLE",
        "CREATE SCHEMA",
        "DROP SCHEMA",
    ):
        assert forbidden not in normalized
