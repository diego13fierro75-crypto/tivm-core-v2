"""Pruebas estáticas de la cadena de revisiones Alembic."""

from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory


def test_alembic_has_expected_single_head() -> None:
    backend_root = Path(__file__).resolve().parents[1]
    config = Config(backend_root / "alembic.ini")
    scripts = ScriptDirectory.from_config(config)

    assert scripts.get_heads() == ["20260922_0034"]
    assert scripts.get_revision("20260922_0034").down_revision == "20260920_0033"
    assert scripts.get_revision("20260920_0033").down_revision == "20260829_0032"
    assert scripts.get_revision("20260829_0032").down_revision == "20260828_0031"
    assert scripts.get_revision("20260817_0021").down_revision == "20260816_0020"
    assert scripts.get_revision("20260816_0019").down_revision == "20260811_0018"
    assert scripts.get_revision("20260811_0018").down_revision == "20260811_0017"
    assert scripts.get_revision("20260811_0017").down_revision == "20260811_0016"
    assert scripts.get_revision("20260810_0014").down_revision == "20260810_0013"
    assert scripts.get_revision("20260810_0013").down_revision == "20260809_0012"
    assert scripts.get_revision("20260809_0012").down_revision == "20260801_0011"
    assert scripts.get_revision("20260801_0010").down_revision == "20260801_0009"
    assert scripts.get_revision("20260801_0009").down_revision == "20260801_0008"
    assert scripts.get_revision("20260801_0008").down_revision == "20260731_0007"
    assert scripts.get_revision("20260731_0007").down_revision == "20260731_0006"
    assert scripts.get_revision("20260731_0006").down_revision == "20260731_0005"
    assert scripts.get_revision("20260731_0005").down_revision == "20260731_0004"
    assert scripts.get_revision("20260731_0004").down_revision == "20260731_0003"
    assert scripts.get_revision("20260731_0003").down_revision == "20260731_0002"
    assert scripts.get_revision("20260731_0002").down_revision == "20260731_0001"
    assert scripts.get_revision("20260731_0001").down_revision is None
