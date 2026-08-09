"""Crea la frontera PostgreSQL de autorización tenant para HTTP.

Revision ID: 20260801_0010
Revises: 20260801_0009
Create Date: 2026-08-08 00:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.engine import Connection

from alembic import context, op

revision: str = "20260801_0010"
down_revision: str | Sequence[str] | None = "20260801_0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
APP_ROLE = "tivm_core_app"
BEGIN_ACCESS_SIGNATURE = "iam.begin_tenant_access(bytea, uuid)"
LIST_TENANTS_SIGNATURE = "iam.list_accessible_tenants(bytea)"
INTERNAL_RESOLVER_SIGNATURE = "iam.internal_resolve_membership_capabilities(uuid, uuid)"
FUNCTION_SIGNATURES = (BEGIN_ACCESS_SIGNATURE, LIST_TENANTS_SIGNATURE)
TENANT_DML_PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "DELETE")

BEGIN_TENANT_ACCESS_SQL = r"""
CREATE FUNCTION iam.begin_tenant_access(
    p_session_token_digest bytea,
    p_tenant_id uuid
) RETURNS TABLE (
    principal_id uuid,
    tenant_id uuid,
    tenant_slug varchar(63),
    tenant_display_name varchar(200),
    membership_id uuid,
    authorization_version bigint,
    capability_codes text[]
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    v_now timestamp with time zone;
    v_principal_id uuid;
    v_tenant_id uuid;
    v_tenant_slug varchar(63);
    v_tenant_display_name varchar(200);
    v_membership_id uuid;
    v_authorization_version bigint;
    v_capability_codes text[];
BEGIN
    PERFORM pg_catalog.set_config('app.tenant_id', '', true);

    IF p_session_token_digest IS NULL
       OR pg_catalog.octet_length(p_session_token_digest) <> 32
       OR p_tenant_id IS NULL THEN
        RETURN;
    END IF;

    v_now := pg_catalog.clock_timestamp();
    SELECT stored_principal.id,
           stored_tenant.id,
           stored_tenant.slug,
           stored_tenant.display_name,
           stored_membership.id
      INTO v_principal_id,
           v_tenant_id,
           v_tenant_slug,
           v_tenant_display_name,
           v_membership_id
      FROM iam.auth_sessions AS stored_session
      JOIN iam.principals AS stored_principal
        ON stored_principal.id=stored_session.principal_id
       AND stored_principal.status='ACTIVE'
      JOIN iam.memberships AS stored_membership
        ON stored_membership.principal_id=stored_principal.id
       AND stored_membership.tenant_id=p_tenant_id
       AND stored_membership.status='ACTIVE'
      JOIN iam.tenants AS stored_tenant
        ON stored_tenant.id=stored_membership.tenant_id
       AND stored_tenant.status='ACTIVE'
     WHERE stored_session.session_token_digest=p_session_token_digest
       AND stored_session.revoked_at IS NULL
       AND stored_session.idle_expires_at>v_now
       AND stored_session.absolute_expires_at>v_now;

    IF NOT FOUND THEN
        RETURN;
    END IF;

    SELECT resolved.authorization_version,
           resolved.capability_codes
      INTO v_authorization_version,
           v_capability_codes
      FROM iam.internal_resolve_membership_capabilities(
          v_tenant_id,
          v_membership_id
      ) AS resolved;

    IF NOT FOUND
       OR v_authorization_version IS NULL
       OR v_authorization_version < 1
       OR v_capability_codes IS NULL THEN
        RETURN;
    END IF;

    PERFORM pg_catalog.set_config('app.tenant_id', v_tenant_id::text, true);
    RETURN QUERY SELECT
        v_principal_id,
        v_tenant_id,
        v_tenant_slug,
        v_tenant_display_name,
        v_membership_id,
        v_authorization_version,
        v_capability_codes;
END
$function$
"""

LIST_ACCESSIBLE_TENANTS_SQL = r"""
CREATE FUNCTION iam.list_accessible_tenants(
    p_session_token_digest bytea
) RETURNS TABLE (
    tenant_id uuid,
    tenant_slug varchar(63),
    tenant_display_name varchar(200)
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
    SELECT stored_tenant.id,
           stored_tenant.slug,
           stored_tenant.display_name
      FROM iam.auth_sessions AS stored_session
      JOIN iam.principals AS stored_principal
        ON stored_principal.id=stored_session.principal_id
       AND stored_principal.status='ACTIVE'
      JOIN iam.memberships AS stored_membership
        ON stored_membership.principal_id=stored_principal.id
       AND stored_membership.status='ACTIVE'
      JOIN iam.tenants AS stored_tenant
        ON stored_tenant.id=stored_membership.tenant_id
       AND stored_tenant.status='ACTIVE'
     WHERE p_session_token_digest IS NOT NULL
       AND pg_catalog.octet_length(p_session_token_digest)=32
       AND stored_session.session_token_digest=p_session_token_digest
       AND stored_session.revoked_at IS NULL
       AND stored_session.idle_expires_at>pg_catalog.statement_timestamp()
       AND stored_session.absolute_expires_at>pg_catalog.statement_timestamp()
     ORDER BY stored_tenant.slug ASC, stored_tenant.id ASC
$function$
"""


def _function_state(connection: Connection, signature: str) -> dict[str, object] | None:
    row = (
        connection.execute(
            sa.text(
                "SELECT pg_get_userbyid(p.proowner) AS owner, p.prosecdef AS security_definer, "
                "p.provolatile AS volatility, l.lanname AS language, p.proconfig AS configuration, "
                "has_function_privilege(:app_role,p.oid,'EXECUTE') AS app_execute, "
                "EXISTS (SELECT 1 FROM aclexplode("
                "coalesce(p.proacl,acldefault('f',p.proowner))) acl "
                "WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE') AS public_execute "
                "FROM pg_proc AS p JOIN pg_language AS l ON l.oid=p.prolang "
                "WHERE p.oid=to_regprocedure(:signature)"
            ),
            {"app_role": APP_ROLE, "signature": signature},
        )
        .mappings()
        .one_or_none()
    )
    return dict(row) if row is not None else None


def _tenant_privileges(connection: Connection) -> dict[str, bool]:
    row = (
        connection.execute(
            sa.text(
                "SELECT "
                "has_table_privilege(:app_role,'iam.tenants','SELECT') AS select_privilege, "
                "has_table_privilege(:app_role,'iam.tenants','INSERT') AS insert_privilege, "
                "has_table_privilege(:app_role,'iam.tenants','UPDATE') AS update_privilege, "
                "has_table_privilege(:app_role,'iam.tenants','DELETE') AS delete_privilege"
            ),
            {"app_role": APP_ROLE},
        )
        .mappings()
        .one()
    )
    return dict(row)


def _require_migrator_and_revision(connection: Connection, expected_revision: str) -> None:
    current_user, current_revision = connection.execute(
        sa.text("SELECT current_user,(SELECT version_num FROM alembic_version)")
    ).one()
    if current_user != MIGRATOR_ROLE or current_revision != expected_revision:
        raise RuntimeError("I1C.3 database precondition failed")


def _require_internal_resolver_closed(connection: Connection) -> None:
    state = _function_state(connection, INTERNAL_RESOLVER_SIGNATURE)
    if state is None or state["app_execute"] is not False or state["public_execute"] is not False:
        raise RuntimeError("I1C.3 internal resolver ACL precondition failed")


def _validate_0010_state(connection: Connection) -> None:
    expected = {
        BEGIN_ACCESS_SIGNATURE: ("v", "plpgsql"),
        LIST_TENANTS_SIGNATURE: ("s", "sql"),
    }
    for signature, (volatility, language) in expected.items():
        state = _function_state(connection, signature)
        if state is None or not all(
            (
                state["owner"] == MIGRATOR_ROLE,
                state["security_definer"] is True,
                state["volatility"] == volatility,
                state["language"] == language,
                list(state["configuration"] or ()) == ["search_path=pg_catalog"],
                state["app_execute"] is True,
                state["public_execute"] is False,
            )
        ):
            raise RuntimeError("I1C.3 function postcondition failed")
    if any(_tenant_privileges(connection).values()):
        raise RuntimeError("I1C.3 tenant ACL postcondition failed")
    _require_internal_resolver_closed(connection)


def upgrade() -> None:
    connection = op.get_bind()
    preparer = connection.dialect.identifier_preparer
    quoted_migrator = preparer.quote(MIGRATOR_ROLE)
    quoted_app = preparer.quote(APP_ROLE)
    if not context.is_offline_mode():
        _require_migrator_and_revision(connection, down_revision)
        if any(
            _function_state(connection, signature) is not None for signature in FUNCTION_SIGNATURES
        ):
            raise RuntimeError("I1C.3 function already exists")
        if not all(_tenant_privileges(connection).values()):
            raise RuntimeError("I1C.3 tenant ACL precondition failed")
        _require_internal_resolver_closed(connection)

    op.execute(BEGIN_TENANT_ACCESS_SQL)
    op.execute(LIST_ACCESSIBLE_TENANTS_SQL)
    for signature in FUNCTION_SIGNATURES:
        op.execute(f"ALTER FUNCTION {signature} OWNER TO {quoted_migrator}")
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM {quoted_app}")
        op.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO {quoted_app}")
    privileges = ", ".join(TENANT_DML_PRIVILEGES)
    op.execute(f"REVOKE {privileges} ON TABLE iam.tenants FROM {quoted_app}")
    op.execute(f"REVOKE ALL ON FUNCTION {INTERNAL_RESOLVER_SIGNATURE} FROM {quoted_app}")

    if not context.is_offline_mode():
        _validate_0010_state(connection)


def downgrade() -> None:
    connection = op.get_bind()
    preparer = connection.dialect.identifier_preparer
    quoted_app = preparer.quote(APP_ROLE)
    if not context.is_offline_mode():
        _require_migrator_and_revision(connection, revision)
        _validate_0010_state(connection)

    for signature in reversed(FUNCTION_SIGNATURES):
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM {quoted_app}")
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
        op.execute(f"DROP FUNCTION {signature}")
    privileges = ", ".join(TENANT_DML_PRIVILEGES)
    op.execute(f"GRANT {privileges} ON TABLE iam.tenants TO {quoted_app}")

    if not context.is_offline_mode():
        if not all(_tenant_privileges(connection).values()):
            raise RuntimeError("I1C.3 downgrade tenant ACL restoration failed")
        if any(
            _function_state(connection, signature) is not None for signature in FUNCTION_SIGNATURES
        ):
            raise RuntimeError("I1C.3 downgrade function restoration failed")
        _require_internal_resolver_closed(connection)
