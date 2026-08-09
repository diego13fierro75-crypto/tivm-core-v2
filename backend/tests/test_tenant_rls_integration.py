"""Pruebas de aislamiento RLS de tenants contra PostgreSQL real."""

from collections.abc import Iterator
from dataclasses import dataclass
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from tivm_core.modules.iam.tenant_context import get_tenant_context, set_tenant_context

pytestmark = pytest.mark.integration


@dataclass(frozen=True)
class TemporaryTenants:
    """Identificadores de los dos tenants temporales de la prueba."""

    tenant_a: UUID
    tenant_b: UUID
    slug_a: str
    slug_b: str


@pytest.fixture(scope="module")
def temporary_tenants(
    database_engines: tuple[Engine, Engine],
) -> Iterator[TemporaryTenants]:
    _, migration_engine = database_engines
    suffix = uuid4().hex[:12]
    slug_a = f"i1a-a-{suffix}"
    slug_b = f"i1a-b-{suffix}"
    tenant_ids: list[UUID] = []

    try:
        with migration_engine.begin() as connection:
            rows = connection.execute(
                text(
                    "INSERT INTO iam.tenants (slug, display_name) "
                    "VALUES (:slug_a, 'I1A Tenant A'), (:slug_b, 'I1A Tenant B') "
                    "RETURNING id, slug"
                ),
                {"slug_a": slug_a, "slug_b": slug_b},
            ).all()
        tenants_by_slug = {row.slug: row.id for row in rows}
        tenant_ids.extend(tenants_by_slug.values())
        yield TemporaryTenants(
            tenant_a=tenants_by_slug[slug_a],
            tenant_b=tenants_by_slug[slug_b],
            slug_a=slug_a,
            slug_b=slug_b,
        )
    finally:
        if tenant_ids:
            with migration_engine.begin() as connection:
                connection.execute(
                    text("DELETE FROM iam.tenants WHERE id = ANY (:tenant_ids)"),
                    {"tenant_ids": tenant_ids},
                )


def test_no_context_has_no_effective_tenant_and_direct_table_access_is_denied(
    database_engines: tuple[Engine, Engine],
    temporary_tenants: TemporaryTenants,
) -> None:
    app_engine, _ = database_engines

    with app_engine.connect() as connection:
        assert get_tenant_context(connection) is None
        with pytest.raises(DBAPIError):
            connection.execute(text("SELECT id FROM iam.tenants"))


@pytest.mark.parametrize("tenant_attribute", ["tenant_a", "tenant_b"])
def test_low_level_context_alone_does_not_authorize_direct_table_access(
    database_engines: tuple[Engine, Engine],
    temporary_tenants: TemporaryTenants,
    tenant_attribute: str,
) -> None:
    app_engine, _ = database_engines
    expected_id = getattr(temporary_tenants, tenant_attribute)

    with app_engine.connect() as connection:
        transaction = connection.begin()
        try:
            set_tenant_context(connection, expected_id)
            assert get_tenant_context(connection) == expected_id
            with pytest.raises(DBAPIError):
                connection.execute(text("SELECT id FROM iam.tenants"))
        finally:
            transaction.rollback()


def test_malformed_context_is_safe_and_direct_access_remains_denied(
    database_engines: tuple[Engine, Engine],
    temporary_tenants: TemporaryTenants,
) -> None:
    app_engine, _ = database_engines

    with app_engine.connect() as connection:
        transaction = connection.begin()
        try:
            connection.execute(
                text("SELECT set_config('app.tenant_id', :tenant_id, true)"),
                {"tenant_id": "malformed-tenant-id"},
            )
            assert get_tenant_context(connection) is None
            with pytest.raises(DBAPIError):
                connection.execute(text("SELECT id FROM iam.tenants"))
        finally:
            transaction.rollback()


def test_low_level_tenant_context_cannot_bypass_direct_dml_acl(
    database_engines: tuple[Engine, Engine],
    temporary_tenants: TemporaryTenants,
) -> None:
    app_engine, migration_engine = database_engines

    operations = (
        (
            "UPDATE iam.tenants SET display_name = 'Blocked' WHERE id = :tenant_b",
            {"tenant_b": temporary_tenants.tenant_b},
        ),
        (
            "UPDATE iam.tenants SET id = :replacement_id WHERE id = :tenant_b",
            {"replacement_id": uuid4(), "tenant_b": temporary_tenants.tenant_b},
        ),
        (
            "DELETE FROM iam.tenants WHERE id = :tenant_b",
            {"tenant_b": temporary_tenants.tenant_b},
        ),
    )
    for statement, parameters in operations:
        with app_engine.connect() as connection:
            transaction = connection.begin()
            try:
                set_tenant_context(connection, temporary_tenants.tenant_a)
                with pytest.raises(DBAPIError):
                    connection.execute(text(statement), parameters)
            finally:
                transaction.rollback()
    with migration_engine.connect() as connection:
        display_name = connection.scalar(
            text("SELECT display_name FROM iam.tenants WHERE id = :tenant_b"),
            {"tenant_b": temporary_tenants.tenant_b},
        )
    assert display_name == "I1A Tenant B"


def test_tenant_cannot_change_own_id(
    database_engines: tuple[Engine, Engine],
    temporary_tenants: TemporaryTenants,
) -> None:
    app_engine, migration_engine = database_engines
    replacement_id = uuid4()

    with migration_engine.connect() as connection:
        original_row = connection.execute(
            text(
                "SELECT id, slug, display_name, legal_name, status, "
                "created_at, updated_at, version_no "
                "FROM iam.tenants WHERE id = :tenant_a"
            ),
            {"tenant_a": temporary_tenants.tenant_a},
        ).one()

    with app_engine.connect() as connection:
        transaction = connection.begin()
        try:
            set_tenant_context(connection, temporary_tenants.tenant_a)
            with pytest.raises(DBAPIError):
                connection.execute(
                    text("UPDATE iam.tenants SET id = :replacement_id WHERE id = :tenant_a"),
                    {
                        "replacement_id": replacement_id,
                        "tenant_a": temporary_tenants.tenant_a,
                    },
                )
        finally:
            transaction.rollback()

    with migration_engine.connect() as connection:
        persisted_row = connection.execute(
            text(
                "SELECT id, slug, display_name, legal_name, status, "
                "created_at, updated_at, version_no "
                "FROM iam.tenants WHERE id = :tenant_a"
            ),
            {"tenant_a": temporary_tenants.tenant_a},
        ).one()
        replacement_exists = connection.scalar(
            text("SELECT EXISTS (SELECT 1 FROM iam.tenants WHERE id = :replacement_id)"),
            {"replacement_id": replacement_id},
        )

    assert persisted_row == original_row
    assert replacement_exists is False


def test_application_cannot_insert_tenant(
    database_engines: tuple[Engine, Engine],
) -> None:
    app_engine, _ = database_engines

    with app_engine.connect() as connection:
        transaction = connection.begin()
        try:
            with pytest.raises(DBAPIError):
                connection.execute(
                    text(
                        "INSERT INTO iam.tenants (slug, display_name) "
                        "VALUES (:slug, 'Blocked Insert')"
                    ),
                    {"slug": f"blocked-{uuid4().hex[:12]}"},
                )
        finally:
            transaction.rollback()


@pytest.mark.parametrize(
    "ddl",
    [
        "CREATE TABLE iam.i1a_ddl_probe (id integer)",
        "CREATE SCHEMA i1a_schema_probe",
    ],
)
def test_application_cannot_execute_ddl(
    database_engines: tuple[Engine, Engine],
    ddl: str,
) -> None:
    app_engine, _ = database_engines

    with app_engine.connect() as connection:
        transaction = connection.begin()
        ddl_was_rejected = False
        try:
            connection.execute(text(ddl))
        except DBAPIError:
            ddl_was_rejected = True
        finally:
            transaction.rollback()

    assert ddl_was_rejected


def test_transaction_local_context_does_not_leak_through_pool(
    database_engines: tuple[Engine, Engine],
    temporary_tenants: TemporaryTenants,
) -> None:
    app_engine, _ = database_engines

    with app_engine.begin() as connection:
        set_tenant_context(connection, temporary_tenants.tenant_a)
        assert get_tenant_context(connection) == temporary_tenants.tenant_a

    with app_engine.begin() as connection:
        assert get_tenant_context(connection) is None


def test_generated_tenant_ids_are_uuidv7(temporary_tenants: TemporaryTenants) -> None:
    assert temporary_tenants.tenant_a.version == 7
    assert temporary_tenants.tenant_b.version == 7


def test_tenant_security_catalog_state(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration_engine = database_engines

    with migration_engine.connect() as connection:
        owner, rls_enabled, force_rls_enabled = connection.execute(
            text(
                "SELECT pg_get_userbyid(relowner), relrowsecurity, relforcerowsecurity "
                "FROM pg_class "
                "WHERE oid = 'iam.tenants'::regclass"
            )
        ).one()
        app_role_state = connection.execute(
            text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'tivm_core_app'")
        ).one()
        schema_usage, schema_create = connection.execute(
            text(
                "SELECT has_schema_privilege('tivm_core_app', 'iam', 'USAGE'), "
                "has_schema_privilege('tivm_core_app', 'iam', 'CREATE')"
            )
        ).one()
        table_privileges = connection.execute(
            text(
                "SELECT privilege_type FROM information_schema.role_table_grants "
                "WHERE grantee = 'tivm_core_app' "
                "AND table_schema = 'iam' AND table_name = 'tenants'"
            )
        ).scalars()
        policies = connection.execute(
            text(
                "SELECT policyname, cmd, roles FROM pg_policies "
                "WHERE schemaname = 'iam' AND tablename = 'tenants'"
            )
        ).all()
        function_state = connection.execute(
            text(
                "SELECT p.prosecdef, p.provolatile, p.proconfig, "
                "has_function_privilege('tivm_core_app', p.oid, 'EXECUTE'), "
                "EXISTS ("
                "SELECT 1 FROM aclexplode("
                "coalesce(p.proacl, acldefault('f', p.proowner))"
                ") acl WHERE acl.grantee = 0 AND acl.privilege_type = 'EXECUTE'"
                ") "
                "FROM pg_proc p "
                "WHERE p.oid = 'iam.current_tenant_id()'::regprocedure"
            )
        ).one()

    assert owner == "tivm_core_migrator"
    assert rls_enabled is True
    assert force_rls_enabled is False
    assert app_role_state == (False, False)
    assert owner != "tivm_core_app"
    assert schema_usage is True and schema_create is False
    assert set(table_privileges) == set()
    assert len(policies) == 3
    assert {(row.policyname, row.cmd) for row in policies} == {
        ("pol_tenants_select_tenant", "SELECT"),
        ("pol_tenants_update_tenant", "UPDATE"),
        ("pol_tenants_delete_tenant", "DELETE"),
    }
    assert all(set(row.roles) == {"tivm_core_app"} for row in policies)
    security_definer, volatility, function_config, app_execute, public_execute = function_state
    assert security_definer is False
    assert volatility == "s"
    assert "search_path=pg_catalog" in set(function_config or [])
    assert app_execute is True
    assert public_execute is False
