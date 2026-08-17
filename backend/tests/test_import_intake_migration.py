"""Contrato revisable de la migración 0020 de intake y descarga original."""

import os
import subprocess
import sys
from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "alembic/versions/20260816_0020_import_intake_and_original_download.py"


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


def test_0020_remains_in_the_single_head_chain_and_descends_from_greenbone() -> None:
    scripts = ScriptDirectory.from_config(Config(ROOT / "alembic.ini"))
    assert scripts.get_heads() == ["20260817_0021"]
    assert scripts.get_revision("20260816_0020").down_revision == "20260816_0019"


def test_upgrade_is_non_destructive_and_contains_exact_intake_contract() -> None:
    sql = _offline("upgrade", "20260816_0019:20260816_0020")
    normalized = " ".join(sql.upper().split())
    assert "DETECTED_FORMAT_KIND" in normalized
    assert "AWAITING_SOURCE_SELECTION" in normalized
    assert "IMPORTS.ORIGINAL.DOWNLOAD" in normalized
    assert "ORIGINAL_DOWNLOAD_ISSUED" in normalized
    assert "ARTIFACT_INTEGRITY_FAILED" in normalized
    assert "DROP TABLE" not in normalized
    assert "TRUNCATE" not in normalized
    assert "CASCADE" not in normalized


def test_downgrade_refuses_new_intake_evidence_and_never_uses_cascade() -> None:
    downgrade = MIGRATION.read_text(encoding="utf-8").split("def downgrade()", maxsplit=1)[1]
    assert "intake or download evidence exists" in downgrade
    assert "LOCK TABLE" in downgrade
    assert "CASCADE" not in downgrade
