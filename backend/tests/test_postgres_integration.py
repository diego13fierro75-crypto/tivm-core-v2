"""Pruebas de integración contra PostgreSQL aprovisionado."""

import pytest
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from tivm_core.db.health import database_is_ready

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


def test_only_expected_domain_table_exists(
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

    assert set(tables) == {
        ("source", "source_systems"),
        ("source", "source_contracts"),
        ("source", "source_instances"),
        ("source", "mapping_versions"),
        ("ingestion", "ingestion_artifacts"),
        ("ingestion", "import_batches"),
        ("ingestion", "staging_records"),
        ("ingestion", "staging_issues"),
        ("ingestion", "command_receipts"),
        ("ingestion", "events"),
        ("ingestion", "parser_runs"),
        ("iam", "authorization_role_events"),
        ("iam", "authentication_attempts"),
        ("iam", "auth_sessions"),
        ("iam", "authorization_events"),
        ("iam", "capabilities"),
        ("iam", "memberships"),
        ("iam", "membership_roles"),
        ("iam", "password_credentials"),
        ("iam", "principals"),
        ("iam", "security_events"),
        ("iam", "tenant_role_capabilities"),
        ("iam", "tenant_roles"),
        ("iam", "tenants"),
        ("asset", "assets"),
        ("asset", "asset_identifiers"),
        ("asset", "asset_command_receipts"),
        ("asset", "asset_events"),
        ("knowledge", "vulnerabilities"),
        ("knowledge", "vulnerability_identifiers"),
        ("finding", "findings"),
        ("finding", "finding_references"),
        ("finding", "command_receipts"),
        ("detection", "observations"),
        ("finding", "finding_events"),
    }


def test_database_is_at_current_alembic_revision(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration_engine = database_engines
    config = Config("alembic.ini")
    scripts = ScriptDirectory.from_config(config)

    with migration_engine.connect() as connection:
        current_revision = MigrationContext.configure(connection).get_current_revision()

    assert current_revision == scripts.get_current_head() == "20260816_0019"
