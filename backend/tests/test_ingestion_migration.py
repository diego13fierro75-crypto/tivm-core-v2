"""Contrato offline de la migración Source/Ingestion I0."""

import os
import subprocess
import sys
from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "alembic/versions/20260811_0015_create_ingestion_foundation.py"
TABLES = (
    "source.source_systems",
    "source.source_contracts",
    "source.source_instances",
    "ingestion.ingestion_artifacts",
    "ingestion.import_batches",
    "ingestion.staging_records",
    "ingestion.staging_issues",
    "ingestion.command_receipts",
    "ingestion.events",
)


def _offline(*arguments: str) -> str:
    env = os.environ.copy()
    env.update(
        {
            "TIVM_APP_DATABASE_URL": "postgresql+psycopg://app:FAKE@127.0.0.1/db",
            "TIVM_MIGRATION_DATABASE_URL": "postgresql+psycopg://migrator:FAKE@127.0.0.1/db",
        }
    )
    return subprocess.run(
        [sys.executable, "-m", "alembic", *arguments, "--sql"],
        cwd=ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def test_ingestion_i0_revision_is_ancestor_of_current_head() -> None:
    scripts = ScriptDirectory.from_config(Config(ROOT / "alembic.ini"))
    current_head = scripts.get_current_head()
    assert current_head is not None
    revisions = {item.revision for item in scripts.walk_revisions(base="base", head=current_head)}
    assert "20260811_0015" in revisions
    assert scripts.get_revision("20260811_0015").down_revision == "20260810_0014"


def test_upgrade_creates_only_nine_i0_tables_with_no_cascade() -> None:
    sql = _offline("upgrade", "20260810_0014:20260811_0015")
    normalized = " ".join(sql.upper().split())
    assert all(f"CREATE TABLE {table.upper()}" in normalized for table in TABLES)
    assert normalized.count("CREATE TABLE ") == 9
    assert " CASCADE" not in normalized
    assert "MULTIPART" not in normalized and "UPLOADFILE" not in normalized


def test_upgrade_enforces_rls_acl_append_only_and_tenant_fks() -> None:
    sql = _offline("upgrade", "20260810_0014:20260811_0015")
    normalized = " ".join(sql.upper().split())
    for table in TABLES[2:]:
        assert f"ALTER TABLE {table.upper()} ENABLE ROW LEVEL SECURITY" in normalized
        assert f"ALTER TABLE {table.upper()} FORCE ROW LEVEL SECURITY" in normalized
        assert f"REVOKE ALL ON TABLE {table.upper()} FROM PUBLIC, TIVM_CORE_APP" in normalized
    assert (
        "GRANT SELECT ON SOURCE.SOURCE_SYSTEMS,SOURCE.SOURCE_CONTRACTS TO TIVM_CORE_APP"
        in normalized
    )
    assert (
        "GRANT SELECT,INSERT"
        not in normalized.split(
            "GRANT SELECT ON SOURCE.SOURCE_SYSTEMS,SOURCE.SOURCE_CONTRACTS", maxsplit=1
        )[0]
    )
    assert "TRG_STAGING_ISSUES_APPEND_ONLY" in normalized
    assert "TRG_INGESTION_COMMAND_RECEIPTS_APPEND_ONLY" in normalized
    assert "TRG_INGESTION_EVENTS_APPEND_ONLY" in normalized
    assert "REFERENCES ASSET.ASSETS(TENANT_ID,ID) ON DELETE RESTRICT" in normalized
    assert (
        "REFERENCES INGESTION.COMMAND_RECEIPTS(TENANT_ID,CORRELATION_ID) ON DELETE RESTRICT"
        in normalized
    )
    assert "UNIQUE(TENANT_ID,CORRELATION_ID,EVENT_SEQUENCE)" in normalized


def test_capabilities_and_role_mappings_are_exact() -> None:
    sql = _offline("upgrade", "20260810_0014:20260811_0015")
    assert all(
        code in sql
        for code in ("imports.read", "imports.upload", "imports.publish", "imports.reconcile")
    )
    assert "v_rows <> 46" in sql
    assert "<> 20" in sql and "<> 19" in sql and "<> 7" in sql


def test_downgrade_is_empty_only_and_never_cascades() -> None:
    source = MIGRATION.read_text(encoding="utf-8")
    downgrade = source.split("def downgrade()", maxsplit=1)[1]
    assert "ingestion tables contain data" in downgrade
    assert "LOCK TABLE" in downgrade
    assert "RESTRICT" in downgrade
    assert "CASCADE" not in downgrade
    assert "DROP DATABASE" not in downgrade
