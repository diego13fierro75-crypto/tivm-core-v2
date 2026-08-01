"""Crea validación server-side de CSRF para sesiones autenticadas.

Revision ID: 20260731_0005
Revises: 20260731_0004
Create Date: 2026-07-31 00:00:04
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import context, op

revision: str = "20260731_0005"
down_revision: str | Sequence[str] | None = "20260731_0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
APP_ROLE = "tivm_core_app"
FUNCTION_SIGNATURE = "iam.validate_auth_session_csrf(bytea, bytea)"


def upgrade() -> None:
    """Crea la única función autorizada por I1B.2B."""
    connection = op.get_bind()
    preparer = connection.dialect.identifier_preparer
    quoted_migrator_role = preparer.quote(MIGRATOR_ROLE)
    quoted_app_role = preparer.quote(APP_ROLE)

    if not context.is_offline_mode():
        current_user = connection.execute(sa.text("SELECT current_user")).scalar_one()
        if current_user != MIGRATOR_ROLE:
            raise RuntimeError("la revisión I1B.2B debe ejecutarse como tivm_core_migrator")

    op.execute(
        """
CREATE FUNCTION iam.validate_auth_session_csrf(
    p_session_token_digest bytea,
    p_csrf_token_digest bytea
) RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    v_now timestamp with time zone;
BEGIN
    IF p_session_token_digest IS NULL
       OR pg_catalog.octet_length(p_session_token_digest) <> 32
       OR p_csrf_token_digest IS NULL
       OR pg_catalog.octet_length(p_csrf_token_digest) <> 32 THEN
        RAISE EXCEPTION 'invalid csrf digest' USING ERRCODE = '22023';
    END IF;

    v_now := pg_catalog.clock_timestamp();
    RETURN EXISTS (
        SELECT 1
        FROM iam.auth_sessions AS stored_session
        WHERE stored_session.session_token_digest = p_session_token_digest
          AND stored_session.csrf_token_digest = p_csrf_token_digest
          AND stored_session.revoked_at IS NULL
          AND stored_session.idle_expires_at > v_now
          AND stored_session.absolute_expires_at > v_now
    );
END
$function$
"""
    )
    op.execute(f"ALTER FUNCTION {FUNCTION_SIGNATURE} OWNER TO {quoted_migrator_role}")
    op.execute(f"REVOKE ALL ON FUNCTION {FUNCTION_SIGNATURE} FROM PUBLIC")
    op.execute(f"REVOKE ALL ON FUNCTION {FUNCTION_SIGNATURE} FROM {quoted_app_role}")
    op.execute(f"GRANT EXECUTE ON FUNCTION {FUNCTION_SIGNATURE} TO {quoted_app_role}")


def downgrade() -> None:
    """Elimina exclusivamente la función CSRF creada por esta revisión."""
    connection = op.get_bind()
    preparer = connection.dialect.identifier_preparer
    quoted_app_role = preparer.quote(APP_ROLE)

    if not context.is_offline_mode():
        current_user = connection.execute(sa.text("SELECT current_user")).scalar_one()
        if current_user != MIGRATOR_ROLE:
            raise RuntimeError("la revisión I1B.2B debe revertirse como tivm_core_migrator")

    op.execute(f"REVOKE ALL ON FUNCTION {FUNCTION_SIGNATURE} FROM {quoted_app_role}")
    op.execute(f"REVOKE ALL ON FUNCTION {FUNCTION_SIGNATURE} FROM PUBLIC")
    op.execute(f"DROP FUNCTION {FUNCTION_SIGNATURE}")
