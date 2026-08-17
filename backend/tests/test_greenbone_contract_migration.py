"""Contrato offline de la migración de catálogo GREENBONE_GVM_XML v1."""

import os
import subprocess
import sys
from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "alembic/versions/20260816_0019_create_greenbone_gvm_xml_contract.py"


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


def test_greenbone_revision_is_the_single_head() -> None:
    scripts = ScriptDirectory.from_config(Config(ROOT / "alembic.ini"))
    assert scripts.get_heads() == ["20260817_0021"]
    assert scripts.get_revision("20260816_0019").down_revision == "20260811_0018"


def test_upgrade_is_catalog_data_only() -> None:
    sql = _offline("upgrade", "20260811_0018:20260816_0019")
    normalized = " ".join(sql.upper().split())
    assert "INSERT INTO SOURCE.SOURCE_SYSTEMS" in normalized
    assert "INSERT INTO SOURCE.SOURCE_CONTRACTS" in normalized
    assert "INSERT INTO SOURCE.MAPPING_VERSIONS" in normalized
    assert "GREENBONE_GVM_XML" in normalized
    assert "GREENBONE-GVM-XML" in normalized
    assert "CREATE TABLE" not in normalized
    assert "GRANT " not in normalized
    assert "CASCADE" not in normalized


def test_downgrade_refuses_used_catalog_and_deletes_only_seed_rows() -> None:
    downgrade = MIGRATION.read_text(encoding="utf-8").split("def downgrade()", maxsplit=1)[1]
    assert "tenant or parser data exists" in downgrade
    assert "LOCK TABLE" in downgrade
    assert "DELETE FROM source.mapping_versions" in downgrade
    assert "DELETE FROM source.source_contracts" in downgrade
    assert "DELETE FROM source.source_systems" in downgrade
    assert "CASCADE" not in downgrade
