"""Pruebas de configuración y separación de privilegios."""

from pathlib import Path

import pytest
from pydantic import ValidationError
from sqlalchemy.engine import make_url

from tivm_core.core.config import ENV_FILE, PROJECT_ROOT, Settings
from tivm_core.db.session import create_app_engine, create_migration_engine

APP_URL = "postgresql+psycopg://tivm_core_app:fake-app@127.0.0.1:5432/tivm_core_v2"
MIGRATION_URL = "postgresql+psycopg://tivm_core_migrator:fake-migrator@127.0.0.1:5432/tivm_core_v2"


def build_settings(**overrides: object) -> Settings:
    values = {
        "app_database_url": APP_URL,
        "migration_database_url": MIGRATION_URL,
        **overrides,
    }
    return Settings(_env_file=None, **values)  # type: ignore[arg-type]


def test_env_file_is_read_from_repository_root() -> None:
    assert Path(__file__).resolve().parents[2] == PROJECT_ROOT
    assert ENV_FILE == PROJECT_ROOT / ".env"


def test_database_connections_use_separate_roles() -> None:
    settings = build_settings()

    app_role = make_url(settings.app_database_url.get_secret_value()).username
    migration_role = make_url(settings.migration_database_url.get_secret_value()).username

    assert app_role == "tivm_core_app"
    assert migration_role == "tivm_core_migrator"
    assert app_role != migration_role


def test_same_database_role_is_rejected() -> None:
    with pytest.raises(ValidationError, match="deben usar roles distintos"):
        build_settings(migration_database_url=APP_URL)


@pytest.mark.parametrize(
    ("field", "invalid_value"),
    [
        ("database_pool_size", 0),
        ("database_pool_size", -1),
        ("database_max_overflow", -1),
        ("database_pool_timeout_seconds", 0),
        ("database_pool_timeout_seconds", -1),
        ("database_connect_timeout_seconds", 0),
        ("database_connect_timeout_seconds", -1),
        ("artifact_upload_max_bytes", 0),
        ("artifact_import_max_records", 0),
    ],
)
def test_invalid_pool_values_are_rejected(field: str, invalid_value: int) -> None:
    with pytest.raises(ValidationError):
        build_settings(**{field: invalid_value})


def test_zero_max_overflow_is_accepted() -> None:
    settings = build_settings(database_max_overflow=0)

    assert settings.database_max_overflow == 0


def test_artifact_storage_must_be_outside_repository() -> None:
    with pytest.raises(ValidationError, match="fuera del repositorio"):
        build_settings(artifact_storage_dir=PROJECT_ROOT / "artifacts")
    settings = build_settings(artifact_storage_dir=PROJECT_ROOT.parent / "private-artifacts")
    assert settings.artifact_storage_dir == (PROJECT_ROOT.parent / "private-artifacts").resolve()


def test_validation_errors_do_not_expose_database_password() -> None:
    exposed_password = "must-not-appear"

    with pytest.raises(ValidationError) as error:
        build_settings(
            app_database_url=(f"sqlite://tivm_core_app:{exposed_password}@127.0.0.1/tivm_core_v2")
        )

    assert exposed_password not in str(error.value)


def test_database_secrets_are_masked() -> None:
    serialized = build_settings().model_dump_json()

    assert "fake-app" not in serialized
    assert "fake-migrator" not in serialized
    assert "**********" in serialized


def test_engines_enable_safe_connection_options() -> None:
    settings = build_settings()
    app_engine = create_app_engine(settings)
    migration_engine = create_migration_engine(settings)

    try:
        assert app_engine.pool._pre_ping is True
        assert migration_engine.pool._pre_ping is True
        assert app_engine.hide_parameters is True
        assert migration_engine.hide_parameters is True
    finally:
        app_engine.dispose()
        migration_engine.dispose()
