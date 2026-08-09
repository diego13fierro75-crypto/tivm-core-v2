"""Static contracts for the I1C.3 tenant HTTP authorization migration."""

import ast
import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType

BACKEND_ROOT = Path(__file__).resolve().parents[1]
MIGRATION_FILE = (
    BACKEND_ROOT / "alembic" / "versions" / "20260801_0010_create_tenant_http_authorization.py"
)


def migration_source() -> str:
    return MIGRATION_FILE.read_text(encoding="utf-8")


def migration_module() -> ModuleType:
    specification = importlib.util.spec_from_file_location(
        "tenant_access_migration", MIGRATION_FILE
    )
    assert specification is not None and specification.loader is not None
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def normalized(value: str) -> str:
    return " ".join(value.upper().split())


def offline_upgrade_sql() -> str:
    environment = os.environ.copy()
    environment.update(
        {
            "TIVM_APP_DATABASE_URL": (
                "postgresql+psycopg://tivm_core_app:FAKE_APP@127.0.0.1:5432/tivm_core_v2"
            ),
            "TIVM_MIGRATION_DATABASE_URL": (
                "postgresql+psycopg://tivm_core_migrator:FAKE_DDL@127.0.0.1:5432/tivm_core_v2"
            ),
        }
    )
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "alembic",
            "upgrade",
            "20260801_0009:20260801_0010",
            "--sql",
        ],
        cwd=BACKEND_ROOT,
        env=environment,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def offline_downgrade_sql() -> str:
    environment = os.environ.copy()
    environment.update(
        {
            "TIVM_APP_DATABASE_URL": (
                "postgresql+psycopg://tivm_core_app:FAKE_APP@127.0.0.1:5432/tivm_core_v2"
            ),
            "TIVM_MIGRATION_DATABASE_URL": (
                "postgresql+psycopg://tivm_core_migrator:FAKE_DDL@127.0.0.1:5432/tivm_core_v2"
            ),
        }
    )
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "alembic",
            "downgrade",
            "20260801_0010:20260801_0009",
            "--sql",
        ],
        cwd=BACKEND_ROOT,
        env=environment,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def test_revision_identity_chain_and_scope_are_exact() -> None:
    module = migration_module()
    source = migration_source()

    assert module.revision == "20260801_0010"
    assert module.down_revision == "20260801_0009"
    assert module.branch_labels is None
    assert module.depends_on is None
    assert MIGRATION_FILE.name == "20260801_0010_create_tenant_http_authorization.py"
    assert module.FUNCTION_SIGNATURES == (
        "iam.begin_tenant_access(bytea, uuid)",
        "iam.list_accessible_tenants(bytea)",
    )
    tree = ast.parse(source)
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
    forbidden_calls = {
        "create_table",
        "add_column",
        "create_index",
        "create_unique_constraint",
        "alter_column",
    }
    assert not {
        call.func.attr
        for call in calls
        if isinstance(call.func, ast.Attribute) and call.func.attr in forbidden_calls
    }


def test_begin_tenant_access_has_exact_contract_and_resets_context_first() -> None:
    module = migration_module()
    sql = module.BEGIN_TENANT_ACCESS_SQL
    compact = normalized(sql)

    assert compact.count("CREATE FUNCTION IAM.BEGIN_TENANT_ACCESS") == 1
    assert "P_SESSION_TOKEN_DIGEST BYTEA, P_TENANT_ID UUID" in compact
    assert (
        "RETURNS TABLE ( PRINCIPAL_ID UUID, TENANT_ID UUID, TENANT_SLUG VARCHAR(63), "
        "TENANT_DISPLAY_NAME VARCHAR(200), MEMBERSHIP_ID UUID, "
        "AUTHORIZATION_VERSION BIGINT, CAPABILITY_CODES TEXT[] )"
    ) in compact
    assert "LANGUAGE PLPGSQL VOLATILE SECURITY DEFINER SET SEARCH_PATH = PG_CATALOG" in compact
    reset = "PG_CATALOG.SET_CONFIG('APP.TENANT_ID', '', TRUE)"
    success = "PG_CATALOG.SET_CONFIG('APP.TENANT_ID', V_TENANT_ID::TEXT, TRUE)"
    assert compact.count(reset) == 1
    assert compact.count(success) == 1
    assert compact.index(reset) < compact.index("IF P_SESSION_TOKEN_DIGEST")
    assert compact.index(success) > compact.index("IF NOT FOUND")
    assert "PG_CATALOG.OCTET_LENGTH(P_SESSION_TOKEN_DIGEST) <> 32" in compact
    assert "STORED_SESSION.REVOKED_AT IS NULL" in compact
    assert "STORED_SESSION.IDLE_EXPIRES_AT>V_NOW" in compact
    assert "STORED_SESSION.ABSOLUTE_EXPIRES_AT>V_NOW" in compact
    assert "STORED_PRINCIPAL.STATUS='ACTIVE'" in compact
    assert "STORED_MEMBERSHIP.PRINCIPAL_ID=STORED_PRINCIPAL.ID" in compact
    assert "STORED_MEMBERSHIP.TENANT_ID=P_TENANT_ID" in compact
    assert "STORED_MEMBERSHIP.STATUS='ACTIVE'" in compact
    assert "STORED_TENANT.STATUS='ACTIVE'" in compact
    assert "IAM.INTERNAL_RESOLVE_MEMBERSHIP_CAPABILITIES(" in compact
    assert "P_PRINCIPAL_ID" not in compact
    assert "P_MEMBERSHIP_ID" not in compact


def test_list_accessible_tenants_is_stable_ordered_and_does_not_set_context() -> None:
    module = migration_module()
    compact = normalized(module.LIST_ACCESSIBLE_TENANTS_SQL)

    assert compact.count("CREATE FUNCTION IAM.LIST_ACCESSIBLE_TENANTS") == 1
    assert "P_SESSION_TOKEN_DIGEST BYTEA" in compact
    assert (
        "RETURNS TABLE ( TENANT_ID UUID, TENANT_SLUG VARCHAR(63), "
        "TENANT_DISPLAY_NAME VARCHAR(200) )"
    ) in compact
    assert "LANGUAGE SQL STABLE SECURITY DEFINER SET SEARCH_PATH = PG_CATALOG" in compact
    assert "STORED_PRINCIPAL.STATUS='ACTIVE'" in compact
    assert "STORED_MEMBERSHIP.PRINCIPAL_ID=STORED_PRINCIPAL.ID" in compact
    assert "STORED_MEMBERSHIP.STATUS='ACTIVE'" in compact
    assert "STORED_TENANT.STATUS='ACTIVE'" in compact
    assert "ORDER BY STORED_TENANT.SLUG ASC, STORED_TENANT.ID ASC" in compact
    assert "SET_CONFIG" not in compact
    assert "P_TENANT_ID" not in compact
    assert "P_PRINCIPAL_ID" not in compact
    assert "P_MEMBERSHIP_ID" not in compact


def test_function_bodies_have_no_mutating_or_unsafe_sql() -> None:
    module = migration_module()
    bodies = normalized(module.BEGIN_TENANT_ACCESS_SQL + module.LIST_ACCESSIBLE_TENANTS_SQL)

    for forbidden in (
        "INSERT INTO",
        "UPDATE IAM.",
        "DELETE FROM",
        "TRUNCATE",
        " CASCADE",
        " COMMIT",
        " ROLLBACK",
        "EXECUTE FORMAT",
        "EXECUTE IMMEDIATE",
        "DBLINK",
        "CREATE TABLE",
        "ALTER TABLE",
        "DROP TABLE",
    ):
        assert forbidden not in bodies


def test_offline_upgrade_has_exact_acl_and_no_schema_expansion() -> None:
    sql = normalized(offline_upgrade_sql())

    assert sql.count("CREATE FUNCTION IAM.BEGIN_TENANT_ACCESS") == 1
    assert sql.count("CREATE FUNCTION IAM.LIST_ACCESSIBLE_TENANTS") == 1
    assert sql.count("SECURITY DEFINER") == 2
    assert sql.count("SET SEARCH_PATH = PG_CATALOG") == 2
    assert sql.count("OWNER TO TIVM_CORE_MIGRATOR") == 2
    assert sql.count("GRANT EXECUTE ON FUNCTION IAM.") == 2
    assert sql.count("REVOKE ALL ON FUNCTION IAM.BEGIN_TENANT_ACCESS") == 2
    assert sql.count("REVOKE ALL ON FUNCTION IAM.LIST_ACCESSIBLE_TENANTS") == 2
    assert "REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLE IAM.TENANTS FROM TIVM_CORE_APP" in sql
    assert (
        "REVOKE ALL ON FUNCTION IAM.INTERNAL_RESOLVE_MEMBERSHIP_CAPABILITIES(UUID, UUID) "
        "FROM TIVM_CORE_APP"
    ) in sql
    for forbidden in (
        "CREATE TABLE",
        "ADD COLUMN",
        "CREATE INDEX",
        "INSERT INTO IAM.CAPABILITIES",
        "INSERT INTO IAM.TENANT_ROLES",
        "CREATE POLICY",
        "ALTER DEFAULT PRIVILEGES",
        " CASCADE",
    ):
        assert forbidden not in sql


def test_upgrade_has_online_preconditions_and_exact_postconditions() -> None:
    source = migration_source()
    tree = ast.parse(source)
    functions = {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    upgrade = ast.unparse(functions["upgrade"])

    assert "not context.is_offline_mode()" in upgrade
    assert "_require_migrator_and_revision(connection, down_revision)" in upgrade
    assert "_require_internal_resolver_closed(connection)" in upgrade
    assert "_validate_0010_state(connection)" in upgrade
    assert "GRANT EXECUTE ON FUNCTION" in upgrade
    assert "INTERNAL_RESOLVER_SIGNATURE" in upgrade


def test_downgrade_restores_exact_0009_acl_without_touching_data() -> None:
    source = migration_source()
    downgrade = source.split("def downgrade()", maxsplit=1)[1]
    compact = normalized(downgrade)

    assert "_REQUIRE_MIGRATOR_AND_REVISION(CONNECTION, REVISION)" in compact
    assert compact.count("DROP FUNCTION {SIGNATURE}") == 1
    assert "FOR SIGNATURE IN REVERSED(FUNCTION_SIGNATURES)" in compact
    assert '", ".JOIN(TENANT_DML_PRIVILEGES)' in compact
    assert "GRANT {PRIVILEGES} ON TABLE IAM.TENANTS TO {QUOTED_APP}" in compact
    assert "_REQUIRE_INTERNAL_RESOLVER_CLOSED(CONNECTION)" in compact
    for forbidden in (
        "DELETE FROM",
        "TRUNCATE",
        " CASCADE",
        "INSERT INTO IAM.CAPABILITIES",
        "UPDATE IAM.CAPABILITIES",
        "UPDATE IAM.MEMBERSHIPS",
        "UPDATE IAM.AUTH_SESSIONS",
    ):
        assert forbidden not in compact

    sql = normalized(offline_downgrade_sql())
    assert sql.count("DROP FUNCTION IAM.BEGIN_TENANT_ACCESS(BYTEA, UUID)") == 1
    assert sql.count("DROP FUNCTION IAM.LIST_ACCESSIBLE_TENANTS(BYTEA)") == 1
    assert "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE IAM.TENANTS TO TIVM_CORE_APP" in sql
    for forbidden in ("DELETE FROM", "TRUNCATE", " CASCADE"):
        assert forbidden not in sql


def test_migration_does_not_change_rls_policies_or_default_privileges() -> None:
    source = normalized(migration_source())

    assert "CREATE POLICY" not in source
    assert "DROP POLICY" not in source
    assert "ENABLE ROW LEVEL SECURITY" not in source
    assert "DISABLE ROW LEVEL SECURITY" not in source
    assert "FORCE ROW LEVEL SECURITY" not in source
    assert "ALTER DEFAULT PRIVILEGES" not in source
