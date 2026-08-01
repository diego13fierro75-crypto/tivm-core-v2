"""Pruebas estáticas de la revisión I1A."""

import os
import subprocess
import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
MIGRATION_FILE = BACKEND_ROOT / "alembic" / "versions" / "20260731_0002_create_tenants_and_rls.py"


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
                "postgresql+psycopg://tivm_core_migrator:FAKE_MIGRATOR@127.0.0.1:5432/tivm_core_v2"
            ),
        }
    )
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "alembic",
            "upgrade",
            "20260731_0001:20260731_0002",
            "--sql",
        ],
        cwd=BACKEND_ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def test_migration_creates_safe_current_tenant_function() -> None:
    source = migration_source()

    assert "CREATE FUNCTION iam.current_tenant_id()" in source
    assert "RETURNS uuid" in source
    assert "STABLE" in source
    assert "SECURITY INVOKER" in source
    assert "pg_input_is_valid" in source
    assert "'uuid'::pg_catalog.regtype" not in source
    assert "pg_catalog.current_setting('app.tenant_id', true),\n            'uuid'" in source
    assert "current_setting('app.tenant_id', true)" in source
    assert "GRANT EXECUTE ON FUNCTION iam.current_tenant_id()" in source


def test_offline_sql_uses_text_type_name_for_pg_input_is_valid() -> None:
    sql = migration_upgrade_sql()

    assert "pg_catalog.pg_input_is_valid(" in sql
    assert "pg_catalog.current_setting('app.tenant_id', true),\n            'uuid'" in sql
    assert "'uuid'::pg_catalog.regtype" not in sql


def test_migration_enables_rls_with_operation_specific_policies() -> None:
    source = migration_source()

    assert "ALTER TABLE iam.tenants ENABLE ROW LEVEL SECURITY" in source
    assert "FOR SELECT TO" in source
    assert "FOR UPDATE TO" in source
    assert "FOR DELETE TO" in source
    assert "FOR INSERT TO" not in source
    assert "WITH CHECK (id = iam.current_tenant_id())" in source


def test_migration_does_not_use_cascade() -> None:
    assert "CASCADE" not in migration_source().upper()


def test_downgrade_rejects_nonempty_table_and_preserves_schema() -> None:
    downgrade = migration_source().split("def downgrade()", maxsplit=1)[1]

    assert "IF EXISTS (SELECT 1 FROM iam.tenants)" in downgrade
    assert "RAISE EXCEPTION" in downgrade
    assert downgrade.count("DROP POLICY") == 3
    assert "DISABLE ROW LEVEL SECURITY" in downgrade
    assert 'op.drop_table("tenants", schema="iam")' in downgrade
    assert "DROP FUNCTION iam.current_tenant_id()" in downgrade
    assert "DROP SCHEMA" not in downgrade


def test_downgrade_checks_migrator_online() -> None:
    downgrade = migration_source().split("def downgrade()", maxsplit=1)[1]

    assert "if not context.is_offline_mode()" in downgrade
    assert 'sa.text("SELECT current_user")' in downgrade
    assert "current_user != MIGRATOR_ROLE" in downgrade
