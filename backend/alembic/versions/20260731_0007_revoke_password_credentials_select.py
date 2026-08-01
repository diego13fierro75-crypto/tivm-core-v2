"""Retira la lectura directa de credenciales al rol de aplicación.

Revision ID: 20260731_0007
Revises: 20260731_0006
Create Date: 2026-08-01 00:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.engine import Connection, RowMapping

from alembic import context, op

revision: str = "20260731_0007"
down_revision: str | Sequence[str] | None = "20260731_0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
APP_ROLE = "tivm_core_app"
TABLE_NAME = "password_credentials"

BEGIN_SIGNATURE = "iam.begin_password_authentication(text)"
FINISH_SIGNATURE = "iam.finish_password_authentication(uuid, boolean, text, text)"
FUNCTION_SIGNATURES = (BEGIN_SIGNATURE, FINISH_SIGNATURE)


def _require_migrator(connection: Connection, operation: str) -> None:
    current_user = connection.execute(sa.text("SELECT current_user")).scalar_one()
    if current_user != MIGRATOR_ROLE:
        raise RuntimeError(f"I1B.2C.2 {operation} requires the dedicated migrator role")


def _table_state(connection: Connection) -> RowMapping:
    state = (
        connection.execute(
            sa.text(
                """
                SELECT
                    pg_catalog.pg_get_userbyid(stored_table.relowner) AS owner,
                    stored_table.relrowsecurity AS rls_enabled,
                    stored_table.relforcerowsecurity AS force_rls,
                    ARRAY(
                        SELECT privilege.privilege_type
                        FROM pg_catalog.aclexplode(
                            COALESCE(
                                stored_table.relacl,
                                pg_catalog.acldefault('r', stored_table.relowner)
                            )
                        ) AS privilege
                        JOIN pg_catalog.pg_roles AS grantee
                          ON grantee.oid = privilege.grantee
                        WHERE grantee.rolname = :app_role
                        ORDER BY privilege.privilege_type
                    ) AS direct_app_privileges,
                    EXISTS (
                        SELECT 1
                        FROM pg_catalog.aclexplode(
                            COALESCE(
                                stored_table.relacl,
                                pg_catalog.acldefault('r', stored_table.relowner)
                            )
                        ) AS privilege
                        WHERE privilege.grantee = 0
                    ) AS public_has_privilege,
                    (
                        SELECT pg_catalog.count(*)
                        FROM pg_catalog.pg_attribute AS stored_column
                        WHERE stored_column.attrelid = stored_table.oid
                          AND stored_column.attnum > 0
                          AND NOT stored_column.attisdropped
                          AND stored_column.attacl IS NOT NULL
                          AND pg_catalog.cardinality(stored_column.attacl) > 0
                    ) AS explicit_column_grants,
                    (
                        SELECT pg_catalog.count(*)
                        FROM pg_catalog.pg_auth_members AS membership
                        JOIN pg_catalog.pg_roles AS member
                          ON member.oid = membership.member
                        WHERE member.rolname = :app_role
                    ) AS inherited_role_count,
                    pg_catalog.has_table_privilege(
                        :app_role, stored_table.oid, 'SELECT'
                    ) AS app_select,
                    pg_catalog.has_table_privilege(
                        :app_role, stored_table.oid, 'INSERT'
                    ) AS app_insert,
                    pg_catalog.has_table_privilege(
                        :app_role, stored_table.oid, 'UPDATE'
                    ) AS app_update,
                    pg_catalog.has_table_privilege(
                        :app_role, stored_table.oid, 'DELETE'
                    ) AS app_delete,
                    pg_catalog.has_table_privilege(
                        :app_role, stored_table.oid, 'TRUNCATE'
                    ) AS app_truncate,
                    pg_catalog.has_table_privilege(
                        :app_role, stored_table.oid, 'REFERENCES'
                    ) AS app_references,
                    pg_catalog.has_table_privilege(
                        :app_role, stored_table.oid, 'TRIGGER'
                    ) AS app_trigger,
                    (
                        SELECT pg_catalog.count(*)
                        FROM pg_catalog.pg_attribute AS stored_column
                        WHERE stored_column.attrelid = stored_table.oid
                          AND stored_column.attnum > 0
                          AND NOT stored_column.attisdropped
                          AND pg_catalog.has_column_privilege(
                              :app_role,
                              stored_table.oid,
                              stored_column.attnum,
                              'SELECT'
                          )
                    ) AS effective_select_columns
                FROM pg_catalog.pg_class AS stored_table
                JOIN pg_catalog.pg_namespace AS stored_schema
                  ON stored_schema.oid = stored_table.relnamespace
                WHERE stored_schema.nspname = 'iam'
                  AND stored_table.relname = :table_name
                  AND stored_table.relkind IN ('r', 'p')
                """
            ),
            {"app_role": APP_ROLE, "table_name": TABLE_NAME},
        )
        .mappings()
        .one_or_none()
    )
    if state is None:
        raise RuntimeError("I1B.2C.2 password credential table precondition failed")
    return state


def _validate_table_state(connection: Connection, *, expect_select: bool) -> None:
    state = _table_state(connection)
    expected_direct_privileges = ["SELECT"] if expect_select else []
    expected_select_columns = 9 if expect_select else 0
    checks = (
        state["owner"] == MIGRATOR_ROLE,
        state["rls_enabled"] is False,
        state["force_rls"] is False,
        state["public_has_privilege"] is False,
        list(state["direct_app_privileges"]) == expected_direct_privileges,
        state["explicit_column_grants"] == 0,
        state["inherited_role_count"] == 0,
        state["app_select"] is expect_select,
        state["app_insert"] is False,
        state["app_update"] is False,
        state["app_delete"] is False,
        state["app_truncate"] is False,
        state["app_references"] is False,
        state["app_trigger"] is False,
        state["effective_select_columns"] == expected_select_columns,
    )
    if not all(checks):
        raise RuntimeError("I1B.2C.2 password credential privilege precondition failed")


def _function_state(connection: Connection, signature: str) -> RowMapping:
    state = (
        connection.execute(
            sa.text(
                """
                SELECT
                    pg_catalog.pg_get_userbyid(stored_function.proowner) AS owner,
                    stored_function.prosecdef AS security_definer,
                    stored_function.provolatile AS volatility,
                    function_language.lanname AS language,
                    stored_function.proconfig AS configuration,
                    pg_catalog.has_function_privilege(
                        :app_role, stored_function.oid, 'EXECUTE'
                    ) AS app_execute,
                    EXISTS (
                        SELECT 1
                        FROM pg_catalog.aclexplode(
                            COALESCE(
                                stored_function.proacl,
                                pg_catalog.acldefault('f', stored_function.proowner)
                            )
                        ) AS privilege
                        WHERE privilege.grantee = 0
                          AND privilege.privilege_type = 'EXECUTE'
                    ) AS public_execute
                FROM pg_catalog.pg_proc AS stored_function
                JOIN pg_catalog.pg_language AS function_language
                  ON function_language.oid = stored_function.prolang
                WHERE stored_function.oid = pg_catalog.to_regprocedure(:signature)
                """
            ),
            {"app_role": APP_ROLE, "signature": signature},
        )
        .mappings()
        .one_or_none()
    )
    if state is None:
        raise RuntimeError("I1B.2C.2 authentication function precondition failed")
    return state


def _validate_functions(connection: Connection) -> None:
    for signature in FUNCTION_SIGNATURES:
        state = _function_state(connection, signature)
        checks = (
            state["owner"] == MIGRATOR_ROLE,
            state["security_definer"] is True,
            state["volatility"] == "v",
            state["language"] == "plpgsql",
            list(state["configuration"] or ()) == ["search_path=pg_catalog"],
            state["app_execute"] is True,
            state["public_execute"] is False,
        )
        if not all(checks):
            raise RuntimeError("I1B.2C.2 authentication function precondition failed")


def upgrade() -> None:
    """Retira únicamente la lectura directa de la tabla de credenciales."""
    connection = op.get_bind()
    preparer = connection.dialect.identifier_preparer
    quoted_schema = preparer.quote("iam")
    quoted_table = preparer.quote(TABLE_NAME)
    quoted_app_role = preparer.quote(APP_ROLE)

    if not context.is_offline_mode():
        _require_migrator(connection, "upgrade")
        _validate_table_state(connection, expect_select=True)
        _validate_functions(connection)

    op.execute(f"REVOKE SELECT ON TABLE {quoted_schema}.{quoted_table} FROM {quoted_app_role}")

    if not context.is_offline_mode():
        _validate_table_state(connection, expect_select=False)
        _validate_functions(connection)


def downgrade() -> None:
    """Restaura exclusivamente el SELECT directo del contrato anterior."""
    connection = op.get_bind()
    preparer = connection.dialect.identifier_preparer
    quoted_schema = preparer.quote("iam")
    quoted_table = preparer.quote(TABLE_NAME)
    quoted_app_role = preparer.quote(APP_ROLE)

    if not context.is_offline_mode():
        _require_migrator(connection, "downgrade")
        _validate_table_state(connection, expect_select=False)
        _validate_functions(connection)

    op.execute(f"GRANT SELECT ON TABLE {quoted_schema}.{quoted_table} TO {quoted_app_role}")

    if not context.is_offline_mode():
        _validate_table_state(connection, expect_select=True)
        _validate_functions(connection)
