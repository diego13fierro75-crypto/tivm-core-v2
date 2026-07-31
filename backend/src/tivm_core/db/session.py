"""Motores y sesiones PostgreSQL con roles separados."""

from collections.abc import Generator
from functools import lru_cache

from pydantic import SecretStr
from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

from tivm_core.core.config import Settings, get_settings


def _database_url(value: SecretStr) -> str:
    """Extrae el secreto únicamente en el límite de conexión."""
    return value.get_secret_value()


def create_app_engine(settings: Settings) -> Engine:
    """Crea el motor DML de larga duración usado por la aplicación."""
    return create_engine(
        _database_url(settings.app_database_url),
        pool_pre_ping=True,
        pool_size=settings.database_pool_size,
        max_overflow=settings.database_max_overflow,
        pool_timeout=settings.database_pool_timeout_seconds,
        hide_parameters=True,
        connect_args={
            "options": "-c timezone=UTC",
            "connect_timeout": settings.database_connect_timeout_seconds,
        },
    )


def create_migration_engine(settings: Settings) -> Engine:
    """Crea un motor DDL aislado y sin pool persistente para Alembic."""
    return create_engine(
        _database_url(settings.migration_database_url),
        pool_pre_ping=True,
        poolclass=NullPool,
        hide_parameters=True,
        connect_args={
            "options": "-c timezone=UTC",
            "connect_timeout": settings.database_connect_timeout_seconds,
        },
    )


@lru_cache
def get_app_engine() -> Engine:
    """Devuelve el motor de aplicación compartido por el proceso."""
    return create_app_engine(get_settings())


@lru_cache
def get_session_factory() -> sessionmaker[Session]:
    """Construye la fábrica de sesiones DML sin commits implícitos."""
    return sessionmaker(bind=get_app_engine(), autoflush=False, expire_on_commit=False)


def get_db_session() -> Generator[Session]:
    """Proporciona y cierra una sesión de aplicación."""
    with get_session_factory()() as session:
        yield session
