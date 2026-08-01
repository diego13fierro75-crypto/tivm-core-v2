"""Pruebas estáticas de la migración I1C.1 / 0008."""

import ast
import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from tivm_core.modules.iam.membership_models import AuthorizationEvent, Membership

BACKEND_ROOT = Path(__file__).resolve().parents[1]
MIGRATION_FILE = (
    BACKEND_ROOT
    / "alembic"
    / "versions"
    / "20260801_0008_create_memberships_and_authorization_events.py"
)


def migration_source() -> str:
    return MIGRATION_FILE.read_text(encoding="utf-8")


def migration_module() -> ModuleType:
    specification = importlib.util.spec_from_file_location("membership_migration", MIGRATION_FILE)
    assert specification is not None and specification.loader is not None
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def migration_upgrade_sql() -> str:
    env = os.environ.copy()
    env.update(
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
            "20260731_0007:20260801_0008",
            "--sql",
        ],
        cwd=BACKEND_ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def normalize_sql(value: str) -> str:
    return " ".join(value.upper().split())


def test_revision_parent_and_scope_are_exact() -> None:
    source = migration_source()
    module = migration_module()

    assert module.revision == "20260801_0008"
    assert module.down_revision == "20260731_0007"
    assert len(module.FUNCTION_SIGNATURES) == 6
    assert len(module.FUNCTION_SQL) == 6
    assert source.count("op.create_table(") == 2
    assert "auth_sessions" not in source
    for forbidden in (
        "tenant_roles",
        "capabilities",
        "membership_roles",
        "active_tenant_id",
        "CREATE POLICY",
        "ENABLE ROW LEVEL SECURITY",
    ):
        assert forbidden not in source


def test_offline_sql_contains_only_the_approved_objects() -> None:
    normalized = migration_upgrade_sql().upper()

    assert normalized.count("CREATE TABLE IAM.MEMBERSHIPS") == 1
    assert normalized.count("CREATE TABLE IAM.AUTHORIZATION_EVENTS") == 1
    assert normalized.count("CREATE INDEX") == 5
    assert normalized.count("CREATE FUNCTION IAM.INTERNAL_") == 6
    assert normalized.count("SECURITY DEFINER") == 6
    assert normalized.count("SET SEARCH_PATH = PG_CATALOG") == 6
    assert normalized.count(" OWNER TO TIVM_CORE_MIGRATOR") == 8
    assert normalized.count("REVOKE ALL ON TABLE IAM.") == 4
    assert normalized.count("REVOKE ALL ON FUNCTION IAM.") == 12
    assert normalized.count("FROM PUBLIC") == 8
    assert normalized.count("FROM TIVM_CORE_APP") == 8
    assert "GRANT EXECUTE" not in normalized
    assert "ENABLE ROW LEVEL SECURITY" not in normalized
    assert "CREATE POLICY" not in normalized
    assert "ALTER DEFAULT PRIVILEGES" not in normalized
    assert "CASCADE" not in normalized
    for forbidden_catalog in (
        "INSERT INTO IAM.TENANT_ROLES",
        "INSERT INTO IAM.CAPABILITIES",
        "INSERT INTO IAM.MEMBERSHIP_ROLES",
    ):
        assert forbidden_catalog not in normalized
    assert normalized.count("UPDATE ALEMBIC_VERSION") == 1


def test_model_and_migration_checks_are_equivalent() -> None:
    normalized = normalize_sql(migration_upgrade_sql())

    for model in (Membership, AuthorizationEvent):
        checks = [
            constraint
            for constraint in model.__table__.constraints
            if isinstance(constraint, sa.CheckConstraint)
        ]
        for constraint in checks:
            expression = str(constraint.sqltext.compile(dialect=postgresql.dialect()))
            assert f"CONSTRAINT {constraint.name.upper()}" in normalized
            assert normalize_sql(expression) in normalized


def test_authorization_event_null_sensitive_checks_are_fail_closed_offline() -> None:
    checks = {
        constraint.name: normalize_sql(str(constraint.sqltext))
        for constraint in AuthorizationEvent.__table__.constraints
        if isinstance(constraint, sa.CheckConstraint)
    }
    offline_sql = normalize_sql(migration_upgrade_sql())
    version_pair = checks["ck_authorization_events_previous_versions_pair"]
    progression = checks["ck_authorization_events_version_progression"]
    transition = checks["ck_authorization_events_event_transition"]

    assert version_pair.endswith("IS TRUE")
    assert "PREVIOUS_VERSION_NO IS NULL" in version_pair
    assert "PREVIOUS_AUTHORIZATION_VERSION IS NULL" in version_pair
    assert "PREVIOUS_VERSION_NO IS NOT NULL AND PREVIOUS_VERSION_NO >= 1" in version_pair
    assert (
        "PREVIOUS_AUTHORIZATION_VERSION IS NOT NULL AND PREVIOUS_AUTHORIZATION_VERSION >= 1"
    ) in version_pair

    assert progression.endswith("IS TRUE")
    assert "EVENT_TYPE <> 'MEMBERSHIP_INVITED'" in progression
    assert "PREVIOUS_VERSION_NO IS NOT NULL" in progression
    assert "PREVIOUS_AUTHORIZATION_VERSION IS NOT NULL" in progression
    assert "NEW_VERSION_NO = 1 AND NEW_AUTHORIZATION_VERSION = 1" in progression

    assert transition.startswith("(CASE EVENT_TYPE")
    assert transition.count("PREVIOUS_STATUS IS NOT NULL") == 5
    assert transition.endswith("ELSE FALSE END) IS TRUE")

    for name, expression in (
        ("ck_authorization_events_previous_versions_pair", version_pair),
        ("ck_authorization_events_version_progression", progression),
        ("ck_authorization_events_event_transition", transition),
    ):
        assert f"CONSTRAINT {name.upper()}" in offline_sql
        assert expression in offline_sql


def test_postgresql18_constraint_catalog_is_validated_without_not_null_noise() -> None:
    module = migration_module()

    def constraint_type(name: str) -> str:
        return {"ck": "c", "fk": "f", "pk": "p", "uq": "u"}[name[:2]]

    catalog_rows = [
        (table_name, name, constraint_type(name), "")
        for table_name, names in (
            (module.MEMBERSHIPS_TABLE, module.MEMBERSHIP_CONSTRAINT_NAMES),
            (module.EVENTS_TABLE, module.EVENT_CONSTRAINT_NAMES),
        )
        for name in names
    ]
    catalog_rows.extend(
        [
            ("memberships", "memberships_id_not_null", "n", "NOT NULL id"),
            (
                "authorization_events",
                "authorization_events_event_id_not_null",
                "n",
                "NOT NULL event_id",
            ),
        ]
    )

    assert module._explicit_constraints_by_table(catalog_rows) == {
        module.MEMBERSHIPS_TABLE: module.MEMBERSHIP_CONSTRAINT_NAMES,
        module.EVENTS_TABLE: module.EVENT_CONSTRAINT_NAMES,
    }

    canonical_definitions = {
        "ck_authorization_events_previous_versions_pair": (
            "CHECK (((previous_version_no IS NULL) AND "
            "(previous_authorization_version IS NULL) OR "
            "(previous_version_no IS NOT NULL) AND (previous_version_no >= 1) AND "
            "(previous_authorization_version IS NOT NULL) AND "
            "(previous_authorization_version >= 1)) IS TRUE)"
        ),
        "ck_authorization_events_version_progression": (
            "CHECK (((event_type::text = 'MEMBERSHIP_INVITED'::text) AND "
            "(previous_version_no IS NULL) AND "
            "(previous_authorization_version IS NULL) AND (new_version_no = 1) AND "
            "(new_authorization_version = 1) OR "
            "(event_type::text <> 'MEMBERSHIP_INVITED'::text) AND "
            "(previous_version_no IS NOT NULL) AND "
            "(previous_authorization_version IS NOT NULL) AND "
            "(new_version_no = previous_version_no + 1) AND "
            "(new_authorization_version = previous_authorization_version + 1)) IS TRUE)"
        ),
        "ck_authorization_events_event_transition": (
            "CHECK ((CASE event_type "
            "WHEN 'MEMBERSHIP_INVITED'::text THEN "
            "(previous_status IS NULL) AND (new_status::text = 'INVITED'::text) "
            "WHEN 'MEMBERSHIP_ACTIVATED'::text THEN "
            "(previous_status IS NOT NULL) AND "
            "(previous_status::text = 'INVITED'::text) AND "
            "(new_status::text = 'ACTIVE'::text) "
            "WHEN 'MEMBERSHIP_SUSPENDED'::text THEN "
            "(previous_status IS NOT NULL) AND "
            "(previous_status::text = 'ACTIVE'::text) AND "
            "(new_status::text = 'SUSPENDED'::text) "
            "WHEN 'MEMBERSHIP_REACTIVATED'::text THEN "
            "(previous_status IS NOT NULL) AND "
            "(previous_status::text = 'SUSPENDED'::text) AND "
            "(new_status::text = 'ACTIVE'::text) "
            "WHEN 'MEMBERSHIP_REVOKED'::text THEN "
            "(previous_status IS NOT NULL) AND "
            "(previous_status::text = ANY "
            "(ARRAY['INVITED'::character varying, 'ACTIVE'::character varying, "
            "'SUSPENDED'::character varying]::text[])) AND "
            "(new_status::text = 'REVOKED'::text) "
            "WHEN 'MEMBERSHIP_REINVITED'::text THEN "
            "(previous_status IS NOT NULL) AND "
            "(previous_status::text = 'REVOKED'::text) AND "
            "(new_status::text = 'INVITED'::text) "
            "ELSE false END) IS TRUE)"
        ),
    }
    critical_rows = [
        (module.EVENTS_TABLE, name, "c", definition)
        for name, definition in canonical_definitions.items()
    ]

    assert module._critical_event_check_definitions_match(critical_rows) is True

    stale_rows = list(critical_rows)
    stale_rows[0] = (
        stale_rows[0][0],
        stale_rows[0][1],
        stale_rows[0][2],
        "CHECK (previous_version_no IS NULL OR previous_version_no >= 1)",
    )
    assert module._critical_event_check_definitions_match(stale_rows) is False

    missing_is_true_rows = list(critical_rows)
    missing_is_true_rows[1] = (
        missing_is_true_rows[1][0],
        missing_is_true_rows[1][1],
        missing_is_true_rows[1][2],
        missing_is_true_rows[1][3].replace(" IS TRUE)", ")"),
    )
    assert module._critical_event_check_definitions_match(missing_is_true_rows) is False

    wrong_name_rows = list(critical_rows)
    wrong_name_rows[2] = (
        wrong_name_rows[2][0],
        "ck_authorization_events_wrong_transition",
        wrong_name_rows[2][2],
        wrong_name_rows[2][3],
    )
    assert module._critical_event_check_definitions_match(wrong_name_rows) is False


def test_tables_have_exact_constraints_and_indexes() -> None:
    module = migration_module()

    assert {constraint.name for constraint in Membership.__table__.constraints} == (
        module.MEMBERSHIP_CONSTRAINT_NAMES
    )
    assert {constraint.name for constraint in AuthorizationEvent.__table__.constraints} == (
        module.EVENT_CONSTRAINT_NAMES
    )
    assert {index.name for index in Membership.__table__.indexes} == {
        "ix_memberships_principal_id_status",
        "ix_memberships_tenant_id_status",
    }
    assert {index.name for index in AuthorizationEvent.__table__.indexes} == {
        "ix_authorization_events_actor_principal_id_occurred_at",
        "ix_authorization_events_membership_id_occurred_at",
        "ix_authorization_events_tenant_id_occurred_at",
    }


def test_all_functions_are_migrator_only_and_hardened() -> None:
    source = migration_source()
    module = migration_module()

    for function_sql in module.FUNCTION_SQL:
        normalized = normalize_sql(function_sql)
        assert "LANGUAGE PLPGSQL" in normalized
        assert "VOLATILE SECURITY DEFINER SET SEARCH_PATH = PG_CATALOG" in normalized
        assert "EXECUTE" not in normalized
        assert "COMMIT" not in normalized
        assert "EXECUTE IMMEDIATE" not in normalized
        assert normalized.count("PG_CATALOG.CLOCK_TIMESTAMP()") == 1

    upgrade = source.split("def upgrade()", maxsplit=1)[1].split("def downgrade()", maxsplit=1)[0]
    assert "GRANT EXECUTE" not in upgrade
    assert "REVOKE ALL ON FUNCTION {signature} FROM PUBLIC" in upgrade
    assert "REVOKE ALL ON FUNCTION {signature} FROM {quoted_app_role}" in upgrade


def test_advisory_lock_precedes_replay_lookup() -> None:
    module = migration_module()

    for function_sql in module.FUNCTION_SQL:
        lock = function_sql.index("pg_catalog.pg_advisory_xact_lock")
        replay = function_sql.index("FROM iam.authorization_events AS stored_event")
        assert lock < replay
        assert "pg_catalog.hashtextextended(p_correlation_id::text, 0)" in function_sql
        assert "una colisión solo añade serialización" in function_sql


def test_functions_normalize_reason_and_compare_replays_null_safely() -> None:
    module = migration_module()

    for function_sql in module.FUNCTION_SQL:
        assert function_sql.count("v_reason := pg_catalog.btrim(p_reason)") == 1
        assert "pg_catalog.char_length(v_reason) NOT BETWEEN 1 AND 500" in function_sql
        assert "v_event_actor_principal_id IS NOT DISTINCT FROM p_actor_principal_id" in (
            function_sql
        )
        assert "'NO_CHANGE'::text" in function_sql
        assert "'CORRELATION_CONFLICT'::text" in function_sql


def test_transition_lock_order_and_target_revalidation_are_explicit() -> None:
    module = migration_module()

    for function_sql in module.FUNCTION_SQL:
        tenant = function_sql.index("FROM iam.tenants AS stored_tenant")
        principal = function_sql.index("FROM iam.principals AS stored_principal")
        membership = function_sql.index("FROM iam.memberships AS stored_membership", principal)
        event_insert = function_sql.index("INSERT INTO iam.authorization_events")
        assert tenant < principal < membership < event_insert
        assert "ORDER BY stored_principal.id" in function_sql

    for function_sql in module.FUNCTION_SQL[1:]:
        assert "stored_membership.id = p_membership_id" in function_sql
        assert "stored_membership.tenant_id = p_tenant_id" in function_sql
        assert "stored_membership.principal_id = p_target_principal_id" in function_sql
        assert "v_previous_version_no <> p_expected_version" in function_sql


def test_lifecycle_sql_contains_only_approved_transitions() -> None:
    module = migration_module()
    all_functions = "\n".join(module.FUNCTION_SQL)

    for event_type in (
        "MEMBERSHIP_INVITED",
        "MEMBERSHIP_ACTIVATED",
        "MEMBERSHIP_SUSPENDED",
        "MEMBERSHIP_REACTIVATED",
        "MEMBERSHIP_REVOKED",
        "MEMBERSHIP_REINVITED",
    ):
        assert event_type in all_functions

    activate, suspend, reactivate, revoke, reinvite = module.FUNCTION_SQL[1:]
    assert "v_status NOT IN ('INVITED')" in activate
    assert "v_status NOT IN ('ACTIVE')" in suspend
    assert "v_status NOT IN ('SUSPENDED')" in reactivate
    assert "v_status NOT IN ('INVITED', 'ACTIVE', 'SUSPENDED')" in revoke
    assert "v_status NOT IN ('REVOKED')" in reinvite
    assert "revoke_reason = v_reason" in revoke
    assert "invited_at = v_now" in reinvite
    assert "activated_at = NULL" in reinvite


def test_upgrade_has_fail_closed_online_guards_and_postconditions() -> None:
    source = migration_source()
    tree = ast.parse(source)
    functions = {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    upgrade = functions["upgrade"]
    downgrade = functions["downgrade"]

    upgrade_online_guards = [
        statement
        for statement in upgrade.body
        if isinstance(statement, ast.If)
        and ast.unparse(statement.test) == "not context.is_offline_mode()"
    ]
    downgrade_online_guards = [
        statement
        for statement in downgrade.body
        if isinstance(statement, ast.If)
        and ast.unparse(statement.test) == "not context.is_offline_mode()"
    ]
    assert len(upgrade_online_guards) == 2
    assert len(downgrade_online_guards) == 1

    upgrade_precondition_calls = {
        ast.unparse(call.func)
        for call in ast.walk(upgrade_online_guards[0])
        if isinstance(call, ast.Call)
    }
    upgrade_postcondition_calls = {
        ast.unparse(call.func)
        for call in ast.walk(upgrade_online_guards[1])
        if isinstance(call, ast.Call)
    }
    downgrade_precondition_calls = {
        ast.unparse(call.func)
        for call in ast.walk(downgrade_online_guards[0])
        if isinstance(call, ast.Call)
    }
    first_ddl = next(
        statement
        for statement in upgrade.body
        if any(
            isinstance(call, ast.Call) and ast.unparse(call.func) == "op.create_table"
            for call in ast.walk(statement)
        )
    )

    assert {"_require_migrator", "_require_upgrade_preconditions"} <= (upgrade_precondition_calls)
    assert "_validate_created_objects" in upgrade_postcondition_calls
    assert {"_require_migrator", "_validate_created_objects"} <= (downgrade_precondition_calls)
    assert upgrade_online_guards[0].lineno < first_ddl.lineno
    assert first_ddl.lineno < upgrade_online_guards[1].lineno

    guarded_downgrade_nodes = {
        id(node) for guard in downgrade_online_guards for node in ast.walk(guard)
    }
    downgrade_catalog_queries = [
        call
        for call in ast.walk(downgrade)
        if isinstance(call, ast.Call) and ast.unparse(call.func) == "connection.execute"
    ]
    assert downgrade_catalog_queries
    assert all(id(call) in guarded_downgrade_nodes for call in downgrade_catalog_queries)

    assert "SELECT version_num FROM alembic_version" in source
    assert "pg_catalog.to_regprocedure('uuidv7()')" in source
    assert "default_table_privileges" in source
    assert "stored_role.rolsuper" in source
    assert "stored_role.rolbypassrls" in source
    assert "inherited_role_count" in source


def test_downgrade_locks_guards_and_drops_in_dependency_order() -> None:
    source = migration_source()
    downgrade = source.split("def downgrade()", maxsplit=1)[1]
    normalized = normalize_sql(downgrade)

    lock_statement = "LOCK TABLE IAM.MEMBERSHIPS, IAM.AUTHORIZATION_EVENTS IN ACCESS EXCLUSIVE MODE"
    lock = normalized.index(lock_statement)
    guard = normalized.index("IF EXISTS (SELECT 1 FROM IAM.AUTHORIZATION_EVENTS)")
    drop_function = normalized.index("DROP FUNCTION {SIGNATURE}")
    drop_events = normalized.index("OP.DROP_TABLE(EVENTS_TABLE")
    drop_memberships = normalized.index("OP.DROP_TABLE(MEMBERSHIPS_TABLE")
    assert lock < guard < drop_function < drop_events < drop_memberships
    assert "for signature in reversed(FUNCTION_SIGNATURES)" in downgrade
    assert normalized.count(lock_statement) == 1
    assert "CASCADE" not in source
    assert "TRUNCATE" not in normalized
    assert "DELETE FROM" not in normalized
