"""Contrato offline de la migración I3 de resolución de activos."""

import os
import subprocess
import sys
from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "alembic/versions/20260811_0018_create_asset_resolution_i3.py"


def _offline(*arguments: str) -> str:
    env = os.environ.copy()
    env.update(
        {
            "TIVM_APP_DATABASE_URL": "postgresql+psycopg://app:FAKE@127.0.0.1/db",
            "TIVM_MIGRATION_DATABASE_URL": ("postgresql+psycopg://migrator:FAKE@127.0.0.1/db"),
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


def test_i3_revision_is_unique_head_and_descends_from_i2() -> None:
    scripts = ScriptDirectory.from_config(Config(ROOT / "alembic.ini"))
    assert scripts.get_heads() == ["20260829_0032"]
    assert scripts.get_revision("20260811_0018").down_revision == "20260811_0017"


def test_i3_upgrade_only_expands_state_and_event_constraints() -> None:
    sql = _offline("upgrade", "20260811_0017:20260811_0018")
    normalized = " ".join(sql.upper().split())
    assert "RESOLVING_ASSETS" in normalized
    assert "ASSET_RESOLUTION_COMPLETED" in normalized
    assert "STAGING_RECORD_RESOLVED" in normalized
    assert "CREATE TABLE" not in normalized
    assert "GRANT " not in normalized
    assert "CASCADE" not in normalized


def test_i3_downgrade_requires_no_resolution_data() -> None:
    downgrade = MIGRATION.read_text(encoding="utf-8").split("def downgrade()", maxsplit=1)[1]
    assert "I3 data exists" in downgrade
    assert "LOCK TABLE" in downgrade
    assert "resolution_state<>'NOT_ATTEMPTED'" in downgrade
    assert "RESOLVE_IMPORT_ASSETS" in downgrade
    assert "CASCADE" not in downgrade
