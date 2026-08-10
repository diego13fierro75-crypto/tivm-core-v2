"""Validación online y detección transaccional de drift de IAM/Core 0012."""

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest
from sqlalchemy import Engine, text

pytestmark = pytest.mark.integration
MIGRATION = (
    Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "20260809_0012_validate_iam_contract.py"
)


def migration_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("iam_contract_0012_integration", MIGRATION)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_0012_validator_accepts_published_contract(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migrator = database_engines
    module = migration_module()
    with migrator.connect() as connection:
        module._validate_contract(connection)


def test_0012_detects_function_search_path_drift_and_rollback_restores_it(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migrator = database_engines
    module = migration_module()
    with migrator.connect() as connection:
        transaction = connection.begin()
        connection.execute(
            text("ALTER FUNCTION iam.resolve_auth_session(bytea) SET search_path=public")
        )
        with pytest.raises(RuntimeError, match="function contract drift"):
            module._validate_contract(connection)
        transaction.rollback()
        module._validate_contract(connection)
