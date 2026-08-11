"""Configuración explícita y segura de VulnPlatform — Core v2."""

from functools import lru_cache
from pathlib import Path
from typing import Literal, Self

from pydantic import NonNegativeInt, PositiveInt, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

PROJECT_ROOT = Path(__file__).resolve().parents[4]
ENV_FILE = PROJECT_ROOT / ".env"


class Settings(BaseSettings):
    """Configuración obtenida de variables de entorno o del `.env` raíz."""

    model_config = SettingsConfigDict(
        env_file=ENV_FILE,
        env_file_encoding="utf-8",
        env_prefix="TIVM_",
        case_sensitive=False,
        extra="ignore",
    )

    environment: Literal["development", "test", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    app_database_url: SecretStr
    migration_database_url: SecretStr
    database_pool_size: PositiveInt = 5
    database_max_overflow: NonNegativeInt = 10
    database_pool_timeout_seconds: PositiveInt = 30
    database_connect_timeout_seconds: PositiveInt = 5
    artifact_storage_dir: Path = Path.home() / ".local/share/tivm-core-v2/artifacts"
    artifact_upload_max_bytes: PositiveInt = 10 * 1024 * 1024
    artifact_import_max_records: PositiveInt = 10_000

    @field_validator("artifact_storage_dir")
    @classmethod
    def validate_artifact_storage_dir(cls, value: Path) -> Path:
        """Mantiene artifacts privados fuera del repositorio/webroot."""
        resolved = value.expanduser().resolve(strict=False)
        if (
            not resolved.is_absolute()
            or resolved == PROJECT_ROOT
            or PROJECT_ROOT in resolved.parents
        ):
            raise ValueError("debe estar fuera del repositorio")
        return resolved

    @field_validator("app_database_url", "migration_database_url")
    @classmethod
    def validate_postgresql_url(cls, value: SecretStr) -> SecretStr:
        """Rechaza URLs incompletas o drivers diferentes del driver aprobado."""
        try:
            url = make_url(value.get_secret_value())
        except ArgumentError as exc:
            raise ValueError("debe ser una URL PostgreSQL válida") from exc

        if url.drivername != "postgresql+psycopg":
            raise ValueError("debe usar el driver postgresql+psycopg")
        if not url.username or not url.password or not url.database:
            raise ValueError("debe incluir usuario, contraseña y base de datos")
        return value

    @model_validator(mode="after")
    def validate_separate_database_roles(self) -> Self:
        """Impide reutilizar el mismo rol para DDL y para la aplicación."""
        app_url = make_url(self.app_database_url.get_secret_value())
        migration_url = make_url(self.migration_database_url.get_secret_value())

        if app_url.username == migration_url.username:
            raise ValueError(
                "las conexiones de aplicación y migraciones deben usar roles distintos"
            )
        if app_url.database != migration_url.database:
            raise ValueError("las conexiones deben apuntar a la misma base de datos")
        return self


@lru_cache
def get_settings() -> Settings:
    """Devuelve una única configuración validada por proceso."""
    return Settings()  # type: ignore[call-arg]
