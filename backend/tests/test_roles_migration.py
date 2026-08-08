"""Static contract tests for the I1C.2 Alembic revision."""

import ast
import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

MIGRATION_FILE = (
    Path(__file__).resolve().parents[1]
    / "alembic/versions/20260801_0009_create_tenant_roles_and_capabilities.py"
)


def _source() -> str:
    return MIGRATION_FILE.read_text(encoding="utf-8")


def _module():
    spec = importlib.util.spec_from_file_location("migration_0009", MIGRATION_FILE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _normalized(value: str) -> str:
    return " ".join(value.split())


def _offline_sql() -> str:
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
            "20260801_0008:20260801_0009",
            "--sql",
        ],
        cwd=MIGRATION_FILE.parents[2],
        env=environment,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def test_revision_identity_and_chain_are_exact() -> None:
    module = _module()
    assert module.revision == "20260801_0009"
    assert module.down_revision == "20260801_0008"
    assert module.branch_labels is None
    assert module.depends_on is None
    assert MIGRATION_FILE.name == "20260801_0009_create_tenant_roles_and_capabilities.py"


def test_capability_seed_ids_codes_descriptions_and_order_are_exact() -> None:
    module = _module()
    assert module.CAPABILITY_SEED == (
        (
            "2dfc6def-eae4-599a-9932-60847b5bbf05",
            "tenant.memberships.read",
            "Read tenant memberships.",
        ),
        (
            "a6238c9f-9564-595a-900f-ca798aca0d16",
            "tenant.memberships.invite",
            "Invite principals to the tenant.",
        ),
        (
            "3e3f6258-ad37-5422-b1ce-083d01c0208a",
            "tenant.memberships.activate",
            "Activate invited tenant memberships.",
        ),
        (
            "37c5ec0d-17aa-5c8f-9ac9-a6f022f89eb1",
            "tenant.memberships.suspend",
            "Suspend active tenant memberships.",
        ),
        (
            "a9acb4e7-2294-5bcb-88bf-07d1faaafcd0",
            "tenant.memberships.revoke",
            "Revoke tenant memberships.",
        ),
        (
            "77dcd5e4-3425-5d39-b2ce-373919db71a9",
            "tenant.memberships.reinvite",
            "Reinvite revoked tenant memberships.",
        ),
        (
            "4edb8eb9-9cdb-5f5f-b928-8e37d89fea8a",
            "tenant.roles.read",
            "Read tenant roles and assignments.",
        ),
        (
            "11acba0c-dca2-53bf-a2fd-9a5be8b1bf52",
            "tenant.roles.assign",
            "Assign non-OWNER tenant roles.",
        ),
        (
            "cf41188f-d844-5a20-832c-a880ce11d25b",
            "tenant.roles.revoke",
            "Revoke non-OWNER tenant role assignments.",
        ),
        (
            "06837b71-4c2c-524a-b79d-91065d3c4f00",
            "tenant.authorization.audit.read",
            "Read tenant authorization audit events.",
        ),
        (
            "0c2e1512-f3f8-5651-82f5-6a5b4a04bce0",
            "tenant.owners.manage",
            "Assign and revoke OWNER role assignments.",
        ),
    )


def test_five_tables_and_ten_explicit_indexes_are_created() -> None:
    source = _source()
    for table in (
        "capabilities",
        "tenant_roles",
        "tenant_role_capabilities",
        "membership_roles",
        "authorization_role_events",
    ):
        assert source.count(f'op.create_table(\n        "{table}"') == 1
    expected_indexes = {
        "ix_tenant_roles_tenant_id_status",
        "ix_tenant_role_caps_capability_id",
        "ix_membership_roles_membership_id_status",
        "ix_membership_roles_tenant_id_role_id_status",
        "ix_auth_role_events_tenant_occurred",
        "ix_auth_role_events_membership_occurred",
        "ix_auth_role_events_role_occurred",
        "ix_auth_role_events_assignment_occurred",
        "ix_auth_role_events_actor_occurred",
        "uq_auth_role_events_system_provisioned_tenant",
    }
    assert expected_indexes <= set(re.findall(r'"((?:ix|uq)_[^"]+)"', source))
    assert source.count("op.create_index(") == 10
    assert "event_type = 'SYSTEM_ROLES_PROVISIONED'" in source


def test_required_constraints_and_fail_closed_checks_are_present() -> None:
    source = _normalized(_source())
    for name in (
        "pk_capabilities",
        "uq_capabilities_code",
        "ck_capabilities_code_catalog",
        "pk_tenant_roles",
        "uq_tenant_roles_id_tenant_id",
        "pk_tenant_role_capabilities",
        "pk_membership_roles",
        "uq_membership_roles_event_identity",
        "ck_membership_roles_state",
        "pk_authorization_role_events",
        "uq_authorization_role_events_correlation_id",
        "ck_authorization_role_events_event_family",
        "ck_authorization_role_events_version_values",
        "ck_authorization_role_events_event_transition",
    ):
        assert name in source
    assert source.count(") IS TRUE") >= 5
    assert 'ondelete="RESTRICT"' in source


def test_function_signatures_properties_and_acl_are_closed() -> None:
    module = _module()
    assert len(module.NEW_FUNCTIONS) == 5
    function_sql = "\n".join(sql for _, sql in module.NEW_FUNCTIONS)
    replacement_sql = module.SUSPEND_MEMBERSHIP_0009_SQL + module.REVOKE_MEMBERSHIP_0009_SQL
    assert function_sql.count("CREATE FUNCTION iam.internal_") == 5
    assert replacement_sql.count("CREATE OR REPLACE FUNCTION iam.internal_") == 2
    assert (function_sql + replacement_sql).count("SECURITY DEFINER") == 7
    assert (function_sql + replacement_sql).count("SET search_path = pg_catalog") == 7
    assert function_sql.count(" VOLATILE ") == 4
    assert replacement_sql.count(" VOLATILE ") == 2
    assert function_sql.count(" STABLE ") == 1
    source = _source()
    assert "REVOKE ALL ON FUNCTION {signature} FROM PUBLIC" in source
    assert "REVOKE ALL ON FUNCTION {signature} FROM {quoted_app}" in source
    assert "GRANT EXECUTE" not in source


def test_replacement_and_restore_definitions_keep_exact_signatures() -> None:
    module = _module()
    assert module.SUSPEND_SIGNATURE == (
        "iam.internal_suspend_membership(uuid, uuid, uuid, bigint, uuid, text, text, uuid)"
    )
    assert module.REVOKE_MEMBERSHIP_SIGNATURE == (
        "iam.internal_revoke_membership(uuid, uuid, uuid, bigint, uuid, text, text, uuid)"
    )
    for sql in (
        module.SUSPEND_MEMBERSHIP_0008_SQL,
        module.REVOKE_MEMBERSHIP_0008_SQL,
        module.SUSPEND_MEMBERSHIP_0009_SQL,
        module.REVOKE_MEMBERSHIP_0009_SQL,
    ):
        assert "SECURITY DEFINER SET search_path = pg_catalog" in sql
        assert "clock_timestamp()" in sql
        assert "authorization_events" in sql
    assert "LAST_OWNER_REQUIRED" in module.SUSPEND_MEMBERSHIP_0009_SQL
    assert "LAST_OWNER_REQUIRED" in module.REVOKE_MEMBERSHIP_0009_SQL
    assert "ACTIVE_ROLES_PRESENT" in module.REVOKE_MEMBERSHIP_0009_SQL
    assert "membership_roles" not in module.SUSPEND_MEMBERSHIP_0008_SQL
    assert "membership_roles" not in module.REVOKE_MEMBERSHIP_0008_SQL


def test_last_owner_locking_and_idempotency_contract_are_explicit() -> None:
    module = _module()
    mutation_sql = "\n".join(
        sql for _, sql in module.NEW_FUNCTIONS if "resolve_membership_capabilities" not in sql
    )
    mutation_sql += module.SUSPEND_MEMBERSHIP_0009_SQL + module.REVOKE_MEMBERSHIP_0009_SQL
    assert mutation_sql.count("pg_advisory_xact_lock") == 6
    assert mutation_sql.count("CORRELATION_CONFLICT") >= 6
    assert mutation_sql.count("NO_CHANGE") >= 6
    assert "FROM iam.tenants WHERE id=p_tenant_id FOR UPDATE" in _normalized(mutation_sql)
    assert "code='OWNER'" in mutation_sql
    assert "owner_assignment.status='ACTIVE'" in mutation_sql


def test_resolver_is_internal_stable_and_returns_ordered_distinct_codes() -> None:
    module = _module()
    sql = module.RESOLVE_FUNCTION_SQL
    assert "RETURNS TABLE (authorization_version bigint, capability_codes text[])" in sql
    assert "LANGUAGE sql STABLE SECURITY DEFINER" in sql
    assert "array_agg(DISTINCT capability.code ORDER BY capability.code)" in sql
    assert "COALESCE" in sql
    assert "stored_membership.status='ACTIVE'" in sql
    assert "stored_role.status='ACTIVE'" in sql
    assert "capability.status='ACTIVE'" in sql


def test_role_assigned_requires_positive_consecutive_membership_versions() -> None:
    source = _normalized(_source())
    table_sql = source.split('op.create_table( "authorization_role_events"', maxsplit=1)[1].split(
        'op.create_index( "ix_auth_role_events_tenant_occurred"', maxsplit=1
    )[0]
    role_assigned = table_sql.split("((event_type='ROLE_ASSIGNED')", maxsplit=1)[1].split(
        "((event_type IN ('ROLE_REVOKED','ROLE_REASSIGNED'))", maxsplit=1
    )[0]
    assert "previous_membership_version>=1" in role_assigned
    assert "new_membership_version=previous_membership_version+1" in role_assigned
    assert "previous_authorization_version>=1" in role_assigned
    assert "new_authorization_version=previous_authorization_version+1" in role_assigned


def test_returns_table_column_references_are_qualified_against_ambiguity() -> None:
    module = _module()
    function_sql = [sql for _signature, sql in module.NEW_FUNCTIONS]
    function_sql.extend(
        (
            module.SUSPEND_MEMBERSHIP_0008_SQL,
            module.REVOKE_MEMBERSHIP_0008_SQL,
            module.SUSPEND_MEMBERSHIP_0009_SQL,
            module.REVOKE_MEMBERSHIP_0009_SQL,
        )
    )
    risky_columns = {
        "event_id",
        "status",
        "version_no",
        "authorization_version",
        "membership_id",
        "role_id",
        "assignment_id",
    }
    for sql in function_sql:
        returns_table = re.search(r"RETURNS TABLE\s*\((.*?)\)", sql, flags=re.DOTALL)
        assert returns_table is not None
        output_columns = {
            column
            for column in risky_columns
            if re.search(rf"(?<![.\w]){column}\s+\w+", returns_table.group(1))
        }
        for select_list in re.findall(r"\bSELECT\b([^;]*?)\bFROM\b", sql, flags=re.DOTALL):
            without_literals = re.sub(r"'[^']*'", "", select_list)
            for column in output_columns:
                without_literals = re.sub(
                    rf"\bAS\s+{column}\b", "", without_literals, flags=re.IGNORECASE
                )
                assert re.search(rf"(?<![.\w]){column}(?!\w)", without_literals) is None
        for clause_line in re.findall(
            r"^\s*(?:WHERE|AND|OR|ON|ORDER BY|RETURNING)\s+([^;]+)",
            sql,
            flags=re.MULTILINE,
        ):
            without_literals = re.sub(r"'[^']*'", "", clause_line)
            for column in output_columns:
                assert re.search(rf"(?<![.\w]){column}(?!\w)", without_literals) is None


def test_return_query_branches_preserve_declared_runtime_types() -> None:
    module = _module()
    function_sql = [sql for _signature, sql in module.NEW_FUNCTIONS]
    function_sql.extend(
        (
            module.SUSPEND_MEMBERSHIP_0009_SQL,
            module.REVOKE_MEMBERSHIP_0009_SQL,
        )
    )
    for sql in function_sql:
        returns_table = re.search(r"RETURNS TABLE\s*\((.*?)\)", sql, flags=re.DOTALL)
        assert returns_table is not None
        output_types = [
            definition.strip().split()[-1] for definition in returns_table.group(1).split(",")
        ]
        return_queries = re.findall(r"RETURN QUERY SELECT\s+(.*?);", sql, flags=re.DOTALL)
        for return_query in return_queries:
            expressions = [expression.strip() for expression in return_query.split(",")]
            assert len(expressions) == len(output_types)
            for output_type, expression in zip(output_types, expressions, strict=True):
                assert expression.upper() != "NULL"
                if output_type == "bigint":
                    assert re.fullmatch(r"[+-]?\d+", expression) is None
                if output_type == "text" and expression.startswith("v_event."):
                    assert expression.endswith("::text")

    assign_applied = next(
        return_query
        for return_query in re.findall(
            r"RETURN QUERY SELECT\s+(.*?);", module.ASSIGN_FUNCTION_SQL, flags=re.DOTALL
        )
        if return_query.lstrip().startswith("'APPLIED'")
    )
    assign_expressions = [expression.strip() for expression in assign_applied.split(",")]
    assert assign_expressions[4] == "'ACTIVE'::text"
    assert assign_expressions[5] == "1::bigint"


def test_provision_assign_and_reassign_require_exact_canonical_provisioning() -> None:
    module = _module()
    guard = _normalized(module.CANONICAL_TENANT_PROVISIONING_DRIFT_SQL)
    assert "stored_role.code, stored_role.display_name, stored_role.description" in guard
    assert "stored_role.is_system, stored_role.status, stored_role.version_no" in guard
    assert "<> 3" in guard
    assert "<> 24" in guard
    assert "SYSTEM_ROLES_PROVISIONED" in guard
    assert "<> 1" in guard
    assert "IS DISTINCT FROM provisioning_event.actor_principal_id" in guard
    assert "mapped_role.code='OWNER'" in guard
    assert "mapped_role.code='TENANT_ADMIN'" in guard
    assert "mapped_role.code='AUDITOR'" in guard
    assert ") IS NOT TRUE" in guard
    assert _normalized(module.CANONICAL_CAPABILITY_DRIFT_SQL) in guard
    for sql in (
        module.PROVISION_FUNCTION_SQL,
        module.ASSIGN_FUNCTION_SQL,
        module.REASSIGN_FUNCTION_SQL,
    ):
        assert guard in _normalized(sql)
    assert guard not in _normalized(module.REVOKE_ROLE_FUNCTION_SQL)
    assert guard not in _normalized(module.SUSPEND_MEMBERSHIP_0009_SQL)
    assert guard not in _normalized(module.REVOKE_MEMBERSHIP_0009_SQL)


def test_online_guards_separate_postgres18_not_null_contract() -> None:
    source = _source()
    tree = ast.parse(source)
    functions = {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    assert "_require_upgrade_preconditions" in functions
    assert "_validate_created_objects" in functions
    assert "stored_constraint.contype IN ('c','f','p','u')" in source
    assert "stored_column.attnotnull" in source
    assert "stored_constraint.contype IN ('c','f','p','u','n')" not in source
    upgrade = ast.get_source_segment(source, functions["upgrade"])
    assert upgrade is not None
    assert upgrade.index("_require_upgrade_preconditions") < upgrade.index("_create_tables")
    assert upgrade.index("_create_tables") < upgrade.index("_validate_created_objects")


def test_downgrade_is_fail_closed_and_restores_0008_functions() -> None:
    source = _source()
    downgrade = source.split("def downgrade()", maxsplit=1)[1]
    assert (
        "LOCK TABLE iam.tenants, iam.memberships, iam.capabilities, iam.tenant_roles" in downgrade
    )
    assert "iam.tenant_role_capabilities, iam.membership_roles" in downgrade
    assert "iam.authorization_role_events IN ACCESS EXCLUSIVE MODE" in downgrade
    assert "IN ACCESS EXCLUSIVE MODE" in _normalized(downgrade)
    assert "canonical capability seed drift" in downgrade
    module = _module()
    assert "IF {CANONICAL_CAPABILITY_DRIFT_SQL} THEN" in downgrade
    for identifier, code, description in module.CAPABILITY_SEED:
        canonical_row = _normalized(
            f"('{identifier}','{code}','{description}','TENANT',true,'ACTIVE',1)"
        )
        assert canonical_row in _normalized(module.CANONICAL_CAPABILITY_ROWS_SQL)
    assert "SUSPEND_MEMBERSHIP_0008_SQL" in downgrade
    assert "REVOKE_MEMBERSHIP_0008_SQL" in downgrade
    assert " CASCADE" not in downgrade.upper()
    assert "DELETE FROM" not in downgrade.upper()
    assert "TRUNCATE" not in downgrade.upper()
    assert "COMMIT" not in downgrade.upper()


def test_scope_excludes_sessions_http_rls_and_prior_authorization_ledger_changes() -> None:
    source = _source()
    assert "auth_sessions" not in source
    assert "ALTER TABLE iam.authorization_events" not in source
    assert "ENABLE ROW LEVEL SECURITY" not in source
    assert "FORCE ROW LEVEL SECURITY" not in source
    assert "CREATE POLICY" not in source
    assert "tivm_core_app" in source


def test_offline_sql_has_exact_object_and_privilege_counts() -> None:
    sql = " ".join(_offline_sql().upper().split())
    assert sql.count("CREATE TABLE IAM.") == 5
    assert sql.count("CREATE INDEX") + sql.count("CREATE UNIQUE INDEX") == 10
    assert sql.count("INSERT INTO IAM.CAPABILITIES") == 1
    assert sql.count("CREATE FUNCTION IAM.INTERNAL_") == 5
    assert sql.count("CREATE OR REPLACE FUNCTION IAM.INTERNAL_") == 2
    assert sql.count("SECURITY DEFINER") == 7
    assert sql.count(" VOLATILE ") == 6
    assert sql.count(" STABLE ") == 1
    assert sql.count("ALTER FUNCTION IAM.INTERNAL_") == 7
    assert sql.count("ALTER TABLE IAM.") == 5
    assert sql.count("REVOKE ALL ON TABLE IAM.") == 10
    assert sql.count("REVOKE ALL ON FUNCTION IAM.INTERNAL_") == 14
    assert "GRANT EXECUTE" not in sql
    assert "ENABLE ROW LEVEL SECURITY" not in sql
    assert "FORCE ROW LEVEL SECURITY" not in sql
    assert "CREATE POLICY" not in sql
    assert "AUTH_SESSIONS" not in sql
    assert "ALTER TABLE IAM.AUTHORIZATION_EVENTS" not in sql
    assert "ALTER TABLE IAM.TENANTS" not in sql
    assert " CASCADE" not in sql
    assert "DELETE FROM" not in sql
    assert "TRUNCATE" not in sql
    assert sql.count("UPDATE ALEMBIC_VERSION") == 1
