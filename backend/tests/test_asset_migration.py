"""Contratos estáticos y SQL offline de la revisión D2/0013."""

import os
import subprocess
import sys
from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory

BACKEND_ROOT = Path(__file__).resolve().parents[1]
MIGRATION = BACKEND_ROOT / "alembic/versions/20260810_0013_create_asset_foundation.py"


def _offline(*arguments: str) -> str:
    env = os.environ.copy()
    env.update(
        {
            "TIVM_APP_DATABASE_URL": (
                "postgresql+psycopg://tivm_core_app:FAKE@127.0.0.1:5432/disposable"
            ),
            "TIVM_MIGRATION_DATABASE_URL": (
                "postgresql+psycopg://tivm_core_migrator:FAKE@127.0.0.1:5432/disposable"
            ),
        }
    )
    return subprocess.run(
        [sys.executable, "-m", "alembic", *arguments, "--sql"],
        cwd=BACKEND_ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def test_revision_is_single_head_after_0012() -> None:
    scripts = ScriptDirectory.from_config(Config(BACKEND_ROOT / "alembic.ini"))
    assert scripts.get_heads() == ["20260811_0018"]
    assert scripts.get_revision("20260810_0013").down_revision == "20260809_0012"


def test_upgrade_sql_creates_exact_asset_tables_and_tenant_security() -> None:
    sql = _offline("upgrade", "20260809_0012:20260810_0013")
    for table in (
        "asset.assets",
        "asset.asset_identifiers",
        "asset.asset_command_receipts",
        "asset.asset_events",
    ):
        assert f"CREATE TABLE {table}" in sql
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY" in sql
        assert f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY" in sql
        assert f"REVOKE ALL ON TABLE {table} FROM PUBLIC, tivm_core_app" in sql
        assert f"CREATE POLICY {table.split('.')[-1]}_migrator_maintenance" in sql
    assert "USING (tenant_id = iam.current_tenant_id())" in sql
    assert "WITH CHECK (tenant_id = iam.current_tenant_id())" in sql
    assert "GRANT DELETE" not in sql
    assert "GRANT TRUNCATE" not in sql
    assert "GRANT SELECT (id, occurred_at) ON asset.asset_events" in sql
    assert "uq_asset_events_tenant_correlation_sequence" in sql
    assert "UNIQUE (tenant_id, correlation_id)" not in sql


def test_upgrade_extends_capabilities_and_provisioning_exactly() -> None:
    sql = _offline("upgrade", "20260809_0012:20260810_0013")
    assert sql.count("'assets.read'") >= 1
    assert sql.count("'assets.manage'") >= 1
    assert sql.count("'assets.classify'") >= 1
    assert "v_rows <> 31" in sql
    assert "authorization_version=membership.authorization_version+1" in sql


def test_downgrade_is_empty_only_fail_closed_and_has_no_cascade() -> None:
    source = MIGRATION.read_text(encoding="utf-8")
    downgrade = source.split("def downgrade()", maxsplit=1)[1]
    assert "asset tables contain data" in downgrade
    assert "LOCK TABLE asset.asset_events" in downgrade
    assert "DROP FUNCTION asset.reject_append_only_mutation() RESTRICT" in downgrade
    assert "CASCADE" not in downgrade.upper()
    assert "DROP SCHEMA" not in downgrade.upper()
    assert "DROP DATABASE" not in downgrade.upper()
