"""Fixtures compartidos por pruebas de integración PostgreSQL."""

import pytest
from pydantic import ValidationError
from sqlalchemy import Engine, text
from sqlalchemy.exc import SQLAlchemyError

from tivm_core.core.config import get_settings
from tivm_core.db.session import create_app_engine, create_migration_engine


@pytest.fixture(scope="session")
def database_engines() -> tuple[Engine, Engine]:
    """Proporciona motores app/migrator o salta si PostgreSQL no está disponible."""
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
        pytest.skip("PostgreSQL local no está disponible con los roles de I1A")

    yield app_engine, migration_engine
    app_engine.dispose()
    migration_engine.dispose()
