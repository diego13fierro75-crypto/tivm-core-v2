"""Contrato estático de la revisión Alembic 0012, exclusivamente validativa."""

import ast
import importlib.util
from pathlib import Path
from types import ModuleType

MIGRATION = (
    Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "20260809_0012_validate_iam_contract.py"
)
MUTATING_SQL = {
    "ALTER",
    "CREATE",
    "DELETE",
    "DROP",
    "GRANT",
    "INSERT",
    "REVOKE",
    "TRUNCATE",
    "UPDATE",
}


def migration_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("iam_contract_0012", MIGRATION)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_0012_is_linear_validation_only_revision() -> None:
    module = migration_module()
    assert module.revision == "20260809_0012"
    assert module.down_revision == "20260801_0011"
    assert module.branch_labels is None
    assert module.depends_on is None


def test_0012_contains_no_functional_ddl_or_dml() -> None:
    source = MIGRATION.read_text(encoding="utf-8")
    tree = ast.parse(source)
    sql_literals: list[str] = []
    op_calls: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            if node.func.value.id == "op":
                op_calls.append(node.func.attr)
            if (
                node.func.value.id == "sa"
                and node.func.attr == "text"
                and node.args
                and isinstance(node.args[0], ast.Constant)
            ):
                sql_literals.append(node.args[0].value)

    assert op_calls == ["get_bind", "get_bind"]
    assert sql_literals
    for statement in sql_literals:
        first_word = statement.lstrip().split(maxsplit=1)[0].upper()
        assert first_word not in MUTATING_SQL
    assert "CASCADE" not in source.upper()


def test_0012_online_preflight_and_offline_limit_are_explicit() -> None:
    source = MIGRATION.read_text(encoding="utf-8")
    assert source.count("if context.is_offline_mode():") == 2
    assert "current_user" in source
    assert "alembic_version" in source
    assert "_require_online_preflight(connection, str(down_revision))" in source
    assert "_require_online_preflight(connection, revision)" in source
    assert source.count("_validate_contract(connection)") == 2


def test_0012_names_every_required_contract_surface() -> None:
    source = MIGRATION.read_text(encoding="utf-8")
    for expected in (
        "principals",
        "password_credentials",
        "auth_sessions",
        "security_events",
        "rolsuper",
        "rolbypassrls",
        "relrowsecurity",
        "pg_policy",
        "attacl",
        "prosecdef",
        "proconfig",
        "provolatile",
        "search_path=pg_catalog",
        "ix_auth_sessions_principal_epoch",
        "ix_security_events_target_principal_occurred",
        "iam.revoke_auth_session(bytea, text)",
        "iam.touch_auth_session(bytea, integer)",
        "iam.finish_password_authentication(uuid, boolean, text, text)",
    ):
        assert expected in source
