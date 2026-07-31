"""Comprobación mínima y no sensible de PostgreSQL."""

from sqlalchemy import Engine, text
from sqlalchemy.exc import SQLAlchemyError

from tivm_core.db.session import get_app_engine


def database_is_ready(engine: Engine | None = None) -> bool:
    """Devuelve si PostgreSQL acepta una consulta con el rol de aplicación."""
    try:
        selected_engine = engine if engine is not None else get_app_engine()
        with selected_engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except (SQLAlchemyError, ValueError):
        return False
    return True
