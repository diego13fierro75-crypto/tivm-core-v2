"""Contrato revisable de la migración 0021 de profiling técnico."""

import os
import subprocess
import sys
from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "alembic/versions/20260817_0021_import_profiling_foundation.py"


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


def test_0021_is_single_head_and_descends_from_intake() -> None:
    scripts = ScriptDirectory.from_config(Config(ROOT / "alembic.ini"))
    assert scripts.get_heads() == ["20260817_0021"]
    assert scripts.get_revision("20260817_0021").down_revision == "20260816_0020"


def test_upgrade_contains_exact_profiling_security_and_authorization_contract() -> None:
    sql = _offline("upgrade", "20260816_0020:20260817_0021")
    normalized = " ".join(sql.upper().split())
    for expected in (
        "CREATE TABLE INGESTION.PROFILE_RUNS",
        "CREATE TABLE INGESTION.PROFILE_FIELDS",
        "PROFILE_RUN_ID",
        "TECHNICAL_PREVIEW_READY",
        "IMPORTS.MAPPING.MANAGE",
        "ENABLE ROW LEVEL SECURITY",
        "FORCE ROW LEVEL SECURITY",
        "PROFILE_RUNS_TENANT_ISOLATION",
        "PROFILE_FIELDS_TENANT_ISOLATION",
    ):
        assert expected in normalized
    assert "DROP TABLE" not in normalized
    assert "TRUNCATE" not in normalized
    assert "CASCADE" not in normalized


def test_downgrade_refuses_profiling_evidence_and_never_uses_cascade() -> None:
    downgrade = MIGRATION.read_text(encoding="utf-8").split("def downgrade()", maxsplit=1)[1]
    assert "profiling evidence exists" in downgrade
    assert "LOCK TABLE" in downgrade
    assert "RESTRICT" in downgrade
    assert "CASCADE" not in downgrade
