"""Contrato offline de la migración I1 parser contract."""

import os
import subprocess
import sys
from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "alembic/versions/20260811_0016_create_ingestion_parser_contract.py"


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


def test_i1_revision_is_unique_head_and_descends_from_i0() -> None:
    scripts = ScriptDirectory.from_config(Config(ROOT / "alembic.ini"))
    assert scripts.get_heads() == ["20260811_0017"]
    assert scripts.get_revision("20260811_0016").down_revision == "20260811_0015"


def test_upgrade_creates_only_mapping_versions_and_parser_runs_securely() -> None:
    sql = _offline("upgrade", "20260811_0015:20260811_0016")
    normalized = " ".join(sql.upper().split())
    assert "CREATE TABLE SOURCE.MAPPING_VERSIONS" in normalized
    assert "CREATE TABLE INGESTION.PARSER_RUNS" in normalized
    assert normalized.count("CREATE TABLE ") == 2
    assert "ENABLE ROW LEVEL SECURITY" in normalized
    assert "FORCE ROW LEVEL SECURITY" in normalized
    assert "GRANT SELECT ON SOURCE.MAPPING_VERSIONS TO TIVM_CORE_APP" in normalized
    assert "GRANT SELECT,INSERT,UPDATE ON INGESTION.PARSER_RUNS TO TIVM_CORE_APP" in normalized
    assert "GRANT DELETE" not in normalized and "GRANT TRUNCATE" not in normalized
    assert "CASCADE" not in normalized


def test_downgrade_is_empty_only_and_has_no_cascade() -> None:
    downgrade = MIGRATION.read_text(encoding="utf-8").split("def downgrade()", maxsplit=1)[1]
    assert "parser contract tables contain data" in downgrade
    assert "LOCK TABLE" in downgrade
    assert "RESTRICT" in downgrade
    assert "CASCADE" not in downgrade
