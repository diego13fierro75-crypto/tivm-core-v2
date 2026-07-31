"""Pruebas de integración contra PostgreSQL aprovisionado."""

import pytest
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from pydantic import ValidationError
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError, SQLAlchemyError

from tivm_core.core.config import get_settings
from tivm_core.db.health import database_is_ready
from tivm_core.db.session import create_app_engine, create_migration_engine

pytestmark = pytest.mark.integration

EXPECTED_SCHEMAS = {
    "iam",
    "source",
    "ingestion",
    "asset",
    "knowledge",
    "detection",
    "finding",
    "risk",
    "governance",
    "ops",
    "migration",
}


@pytest.fixture(scope="module")
def database_engines() -> tuple[Engine, Engine]:
    try:
        settings = get_settings()
    except ValidationError:
        pytest.skip(".env no está aprovisionado")

    app_engine = create_app_engine(settings)
    migration_engine = create_migration_engine(settings)
    try:
        with app_engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        with migration_engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except SQLAlchemyError:
        app_engine.dispose()
        migration_engine.dispose()
        pytest.skip("PostgreSQL local no está disponible con los roles de I0")

    yield app_engine, migration_engine
    app_engine.dispose()
    migration_engine.dispose()


def test_readiness_with_postgresql(database_engines: tuple[Engine, Engine]) -> None:
    app_engine, _ = database_engines

    assert database_is_ready(app_engine) is True


def test_application_connects_with_expected_role(database_engines: tuple[Engine, Engine]) -> None:
    app_engine, _ = database_engines

    with app_engine.connect() as connection:
        current_user = connection.execute(text("SELECT current_user")).scalar_one()

    assert current_user == "tivm_core_app"


def test_application_role_cannot_execute_ddl(database_engines: tuple[Engine, Engine]) -> None:
    app_engine, _ = database_engines
    ddl_was_rejected = False

    with app_engine.connect() as connection:
        transaction = connection.begin()
        try:
            connection.execute(text("CREATE TABLE iam.i0a_ddl_probe (id integer)"))
        except DBAPIError:
            ddl_was_rejected = True
        finally:
            transaction.rollback()

    assert ddl_was_rejected, "el rol de aplicación pudo ejecutar DDL"


def test_canonical_schemas_exist_after_alembic(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration_engine = database_engines

    with migration_engine.connect() as connection:
        schemas = set(
            connection.execute(
                text("SELECT nspname FROM pg_namespace WHERE nspname = ANY (:schemas)"),
                {"schemas": sorted(EXPECTED_SCHEMAS)},
            ).scalars()
        )

    assert schemas == EXPECTED_SCHEMAS


def test_canonical_schemas_have_no_domain_tables(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration_engine = database_engines

    with migration_engine.connect() as connection:
        tables = connection.execute(
            text(
                "SELECT table_schema, table_name "
                "FROM information_schema.tables "
                "WHERE table_schema = ANY (:schemas)"
            ),
            {"schemas": sorted(EXPECTED_SCHEMAS)},
        ).all()

    assert tables == []


def test_database_is_at_current_alembic_revision(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration_engine = database_engines
    config = Config("alembic.ini")
    scripts = ScriptDirectory.from_config(config)

    with migration_engine.connect() as connection:
        current_revision = MigrationContext.configure(connection).get_current_revision()

    assert current_revision == scripts.get_current_head() == "20260731_0001"
