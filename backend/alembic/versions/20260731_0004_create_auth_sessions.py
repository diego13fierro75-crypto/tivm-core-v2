"""Crea sesiones opacas globales y funciones controladas de acceso.

Revision ID: 20260731_0004
Revises: 20260731_0003
Create Date: 2026-07-31 00:00:03
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import context, op

revision: str = "20260731_0004"
down_revision: str | Sequence[str] | None = "20260731_0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
APP_ROLE = "tivm_core_app"
TABLE_NAME = "auth_sessions"
ISSUE_SIGNATURE = "iam.issue_auth_session(uuid, bytea, bytea, integer, integer)"
RESOLVE_SIGNATURE = "iam.resolve_auth_session(bytea)"
TOUCH_SIGNATURE = "iam.touch_auth_session(bytea, integer)"
REVOKE_SIGNATURE = "iam.revoke_auth_session(bytea, text)"
FUNCTION_SIGNATURES = (
    ISSUE_SIGNATURE,
    RESOLVE_SIGNATURE,
    TOUCH_SIGNATURE,
    REVOKE_SIGNATURE,
)


def upgrade() -> None:
    """Crea persistencia de sesiones accesible solo mediante funciones."""
    connection = op.get_bind()
    preparer = connection.dialect.identifier_preparer
    quoted_migrator_role = preparer.quote(MIGRATOR_ROLE)
    quoted_app_role = preparer.quote(APP_ROLE)

    if not context.is_offline_mode():
        current_user = connection.execute(sa.text("SELECT current_user")).scalar_one()
        if current_user != MIGRATOR_ROLE:
            raise RuntimeError("la revisión I1B.2A debe ejecutarse como tivm_core_migrator")

    op.create_table(
        TABLE_NAME,
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("uuidv7()"),
            nullable=False,
        ),
        sa.Column("principal_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("session_token_digest", postgresql.BYTEA(), nullable=False),
        sa.Column("csrf_token_digest", postgresql.BYTEA(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column(
            "last_seen_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column("idle_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("absolute_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoke_reason", sa.String(length=32), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column("version_no", sa.BigInteger(), server_default=sa.text("1"), nullable=False),
        sa.CheckConstraint(
            "octet_length(session_token_digest) = 32",
            name="session_token_digest_length",
        ),
        sa.CheckConstraint(
            "octet_length(csrf_token_digest) = 32",
            name="csrf_token_digest_length",
        ),
        sa.CheckConstraint(
            "last_seen_at >= created_at",
            name="last_seen_not_before_created",
        ),
        sa.CheckConstraint(
            "idle_expires_at > last_seen_at",
            name="idle_after_last_seen",
        ),
        sa.CheckConstraint(
            "absolute_expires_at > created_at",
            name="absolute_expires_after_created",
        ),
        sa.CheckConstraint(
            "idle_expires_at <= absolute_expires_at",
            name="idle_not_after_absolute",
        ),
        sa.CheckConstraint(
            "idle_expires_at <= last_seen_at + INTERVAL '30 minutes'",
            name="idle_within_maximum",
        ),
        sa.CheckConstraint(
            "absolute_expires_at <= created_at + INTERVAL '12 hours'",
            name="absolute_within_maximum",
        ),
        sa.CheckConstraint(
            "revoked_at IS NULL OR revoked_at >= created_at",
            name="revoked_not_before_created",
        ),
        sa.CheckConstraint(
            "(revoked_at IS NULL AND revoke_reason IS NULL) OR "
            "(revoked_at IS NOT NULL AND revoke_reason IS NOT NULL)",
            name="revocation_pair",
        ),
        sa.CheckConstraint(
            "revoke_reason IS NULL OR revoke_reason IN "
            "('LOGOUT', 'REPLACED', 'PASSWORD_CHANGE', 'ADMIN', 'EXPIRED')",
            name="revoke_reason",
        ),
        sa.CheckConstraint("version_no >= 1", name="version_no_gte_1"),
        sa.ForeignKeyConstraint(
            ["principal_id"],
            ["iam.principals.id"],
            name="fk_auth_sessions_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_auth_sessions"),
        sa.UniqueConstraint(
            "session_token_digest",
            name="uq_auth_sessions_session_token_digest",
        ),
        schema="iam",
    )
    op.create_index("ix_auth_sessions_principal_id", TABLE_NAME, ["principal_id"], schema="iam")
    op.create_index(
        "ix_auth_sessions_idle_expires_at", TABLE_NAME, ["idle_expires_at"], schema="iam"
    )
    op.create_index(
        "ix_auth_sessions_absolute_expires_at",
        TABLE_NAME,
        ["absolute_expires_at"],
        schema="iam",
    )
    op.create_index("ix_auth_sessions_revoked_at", TABLE_NAME, ["revoked_at"], schema="iam")

    op.execute(f"ALTER TABLE iam.{TABLE_NAME} OWNER TO {quoted_migrator_role}")
    op.execute(f"REVOKE ALL ON TABLE iam.{TABLE_NAME} FROM PUBLIC")
    op.execute(f"REVOKE ALL ON TABLE iam.{TABLE_NAME} FROM {quoted_app_role}")

    op.execute(
        """
CREATE FUNCTION iam.issue_auth_session(
    p_principal_id uuid,
    p_session_token_digest bytea,
    p_csrf_token_digest bytea,
    p_idle_timeout_seconds integer,
    p_absolute_timeout_seconds integer
) RETURNS TABLE (
    session_id uuid,
    idle_expires_at timestamp with time zone,
    absolute_expires_at timestamp with time zone
)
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
        RAISE EXCEPTION 'invalid session digest' USING ERRCODE = '22023';
    END IF;
    IF p_principal_id IS NULL OR NOT EXISTS (
        SELECT 1 FROM iam.principals AS principal
        WHERE principal.id = p_principal_id
    ) THEN
        RAISE EXCEPTION 'invalid session principal' USING ERRCODE = '23503';
    END IF;
    IF p_idle_timeout_seconds IS NULL
       OR p_idle_timeout_seconds < 1
       OR p_idle_timeout_seconds > 1800
       OR p_absolute_timeout_seconds IS NULL
       OR p_absolute_timeout_seconds <= p_idle_timeout_seconds
       OR p_absolute_timeout_seconds > 43200 THEN
        RAISE EXCEPTION 'invalid session timeout' USING ERRCODE = '22023';
    END IF;

    v_now := pg_catalog.clock_timestamp();
    RETURN QUERY
    INSERT INTO iam.auth_sessions AS new_session (
        principal_id,
        session_token_digest,
        csrf_token_digest,
        created_at,
        last_seen_at,
        idle_expires_at,
        absolute_expires_at,
        updated_at
    ) VALUES (
        p_principal_id,
        p_session_token_digest,
        p_csrf_token_digest,
        v_now,
        v_now,
        v_now + pg_catalog.make_interval(secs => p_idle_timeout_seconds),
        v_now + pg_catalog.make_interval(secs => p_absolute_timeout_seconds),
        v_now
    )
    RETURNING new_session.id, new_session.idle_expires_at, new_session.absolute_expires_at;
END
$function$
"""
    )
    op.execute(
        """
CREATE FUNCTION iam.resolve_auth_session(
    p_session_token_digest bytea
) RETURNS TABLE (
    session_id uuid,
    principal_id uuid,
    last_seen_at timestamp with time zone,
    idle_expires_at timestamp with time zone,
    absolute_expires_at timestamp with time zone
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    v_now timestamp with time zone;
BEGIN
    IF p_session_token_digest IS NULL
       OR pg_catalog.octet_length(p_session_token_digest) <> 32 THEN
        RAISE EXCEPTION 'invalid session digest' USING ERRCODE = '22023';
    END IF;

    v_now := pg_catalog.clock_timestamp();
    RETURN QUERY
    SELECT stored_session.id,
           stored_session.principal_id,
           stored_session.last_seen_at,
           stored_session.idle_expires_at,
           stored_session.absolute_expires_at
    FROM iam.auth_sessions AS stored_session
    WHERE stored_session.session_token_digest = p_session_token_digest
      AND stored_session.revoked_at IS NULL
      AND stored_session.idle_expires_at > v_now
      AND stored_session.absolute_expires_at > v_now
    LIMIT 1;
END
$function$
"""
    )
    op.execute(
        """
CREATE FUNCTION iam.touch_auth_session(
    p_session_token_digest bytea,
    p_idle_timeout_seconds integer
) RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    v_now timestamp with time zone;
    updated_count integer;
BEGIN
    IF p_session_token_digest IS NULL
       OR pg_catalog.octet_length(p_session_token_digest) <> 32 THEN
        RAISE EXCEPTION 'invalid session digest' USING ERRCODE = '22023';
    END IF;
    IF p_idle_timeout_seconds IS NULL
       OR p_idle_timeout_seconds < 1
       OR p_idle_timeout_seconds > 1800 THEN
        RAISE EXCEPTION 'invalid session timeout' USING ERRCODE = '22023';
    END IF;

    v_now := pg_catalog.clock_timestamp();
    UPDATE iam.auth_sessions AS stored_session
    SET last_seen_at = v_now,
        idle_expires_at = LEAST(
            v_now + pg_catalog.make_interval(secs => p_idle_timeout_seconds),
            stored_session.absolute_expires_at
        ),
        updated_at = v_now,
        version_no = stored_session.version_no + 1
    WHERE stored_session.session_token_digest = p_session_token_digest
      AND stored_session.revoked_at IS NULL
      AND stored_session.idle_expires_at > v_now
      AND stored_session.absolute_expires_at > v_now;
    GET DIAGNOSTICS updated_count = ROW_COUNT;
    RETURN updated_count = 1;
END
$function$
"""
    )
    op.execute(
        """
CREATE FUNCTION iam.revoke_auth_session(
    p_session_token_digest bytea,
    p_reason text
) RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    v_now timestamp with time zone;
    updated_count integer;
BEGIN
    IF p_session_token_digest IS NULL
       OR pg_catalog.octet_length(p_session_token_digest) <> 32 THEN
        RAISE EXCEPTION 'invalid session digest' USING ERRCODE = '22023';
    END IF;
    IF p_reason IS NULL OR p_reason NOT IN
        ('LOGOUT', 'REPLACED', 'PASSWORD_CHANGE', 'ADMIN', 'EXPIRED') THEN
        RAISE EXCEPTION 'invalid session revoke reason' USING ERRCODE = '22023';
    END IF;

    v_now := pg_catalog.clock_timestamp();
    UPDATE iam.auth_sessions AS stored_session
    SET revoked_at = v_now,
        revoke_reason = p_reason,
        updated_at = v_now,
        version_no = stored_session.version_no + 1
    WHERE stored_session.session_token_digest = p_session_token_digest
      AND stored_session.revoked_at IS NULL;
    GET DIAGNOSTICS updated_count = ROW_COUNT;
    RETURN updated_count = 1;
END
$function$
"""
    )

    for signature in FUNCTION_SIGNATURES:
        op.execute(f"ALTER FUNCTION {signature} OWNER TO {quoted_migrator_role}")
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM {quoted_app_role}")
        op.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO {quoted_app_role}")


def downgrade() -> None:
    """Revierte I1B.2A solo cuando no existen sesiones persistidas."""
    connection = op.get_bind()
    preparer = connection.dialect.identifier_preparer
    quoted_app_role = preparer.quote(APP_ROLE)

    if not context.is_offline_mode():
        current_user = connection.execute(sa.text("SELECT current_user")).scalar_one()
        if current_user != MIGRATOR_ROLE:
            raise RuntimeError("la revisión I1B.2A debe revertirse como tivm_core_migrator")

    op.execute(
        """
DO $guard$
BEGIN
    IF EXISTS (SELECT 1 FROM iam.auth_sessions) THEN
        RAISE EXCEPTION 'iam.auth_sessions contiene filas; downgrade I1B.2A rechazado';
    END IF;
END
$guard$
"""
    )

    for signature in FUNCTION_SIGNATURES:
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM {quoted_app_role}")
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
        op.execute(f"DROP FUNCTION {signature}")

    op.execute(f"REVOKE ALL ON TABLE iam.{TABLE_NAME} FROM {quoted_app_role}")
    op.execute(f"REVOKE ALL ON TABLE iam.{TABLE_NAME} FROM PUBLIC")
    op.drop_index("ix_auth_sessions_revoked_at", table_name=TABLE_NAME, schema="iam")
    op.drop_index("ix_auth_sessions_absolute_expires_at", table_name=TABLE_NAME, schema="iam")
    op.drop_index("ix_auth_sessions_idle_expires_at", table_name=TABLE_NAME, schema="iam")
    op.drop_index("ix_auth_sessions_principal_id", table_name=TABLE_NAME, schema="iam")
    op.drop_table(TABLE_NAME, schema="iam")
