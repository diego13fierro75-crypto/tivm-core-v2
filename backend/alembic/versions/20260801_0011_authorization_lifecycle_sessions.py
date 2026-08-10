# ruff: noqa: E501
"""Implementa lifecycle global de seguridad y sesiones restringidas.

Revision ID: 20260801_0011
Revises: 20260801_0010
Create Date: 2026-08-09 00:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import context, op

revision: str = "20260801_0011"
down_revision: str | Sequence[str] | None = "20260801_0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
APP_ROLE = "tivm_core_app"

APP_FUNCTIONS = (
    "iam.finish_password_authentication_and_issue(uuid, boolean, text, text, bytea, bytea)",
    "iam.resolve_auth_session(bytea)",
    "iam.resolve_credential_remediation_session(bytea)",
    "iam.validate_auth_session_csrf(bytea, bytea)",
    "iam.touch_auth_session(bytea)",
    "iam.logout_auth_session(bytea, uuid)",
    "iam.snapshot_password_change(bytea, bytea, text)",
    "iam.apply_password_change(uuid, bytea, bytea, text, bigint, bigint, text, boolean, text, uuid)",
    "iam.issue_post_password_change_session(uuid, uuid, bytea, bytea)",
    "iam.begin_tenant_access(bytea, uuid)",
    "iam.list_accessible_tenants(bytea)",
)

INTERNAL_FUNCTIONS = (
    "iam.internal_issue_auth_session(uuid, bytea, bytea, text, uuid, text)",
    "iam.internal_invalidate_principal_sessions(uuid, bigint, text)",
    "iam.revoke_one_auth_session(uuid, uuid, text, uuid, text)",
    "iam.revoke_all_auth_sessions(uuid, uuid, text, uuid, text)",
    "iam.disable_principal(uuid, bigint, uuid, uuid, text)",
    "iam.require_credential_remediation(uuid, bigint, bigint, uuid, uuid, text)",
)

OLD_APP_FUNCTIONS = (
    "iam.issue_auth_session(uuid, bytea, bytea, integer, integer)",
    "iam.touch_auth_session(bytea, integer)",
    "iam.revoke_auth_session(bytea, text)",
    "iam.finish_password_authentication(uuid, boolean, text, text)",
)

EVENT_TYPES = (
    "SESSION_ISSUED",
    "SESSION_LOGOUT",
    "SESSION_REVOKED",
    "SESSION_REVOKE_ALL",
    "PASSWORD_CHANGED",
    "CREDENTIAL_REMEDIATION_REQUIRED",
    "PRINCIPAL_DISABLED",
    "PRINCIPAL_REENABLED",
)


def _quoted_roles() -> tuple[str, str]:
    connection = op.get_bind()
    preparer = connection.dialect.identifier_preparer
    return preparer.quote(MIGRATOR_ROLE), preparer.quote(APP_ROLE)


def _preflight(expected_revision: str) -> None:
    if context.is_offline_mode():
        return
    connection = op.get_bind()
    user, current_revision = connection.execute(
        sa.text("SELECT current_user,(SELECT version_num FROM alembic_version)")
    ).one()
    if user != MIGRATOR_ROLE or current_revision != expected_revision:
        raise RuntimeError("I1C.4 database precondition failed")


def _secure_function(signature: str, app_execute: bool) -> None:
    quoted_migrator, quoted_app = _quoted_roles()
    op.execute(f"ALTER FUNCTION {signature} OWNER TO {quoted_migrator}")
    op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
    op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM {quoted_app}")
    if app_execute:
        op.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO {quoted_app}")


def upgrade() -> None:
    """Añade epoch, invalida sesiones legacy y cierra las fronteras IAM."""
    _preflight("20260801_0010")
    quoted_migrator, quoted_app = _quoted_roles()

    op.add_column(
        "principals",
        sa.Column("security_epoch", sa.BigInteger(), server_default=sa.text("1"), nullable=False),
        schema="iam",
    )
    op.create_check_constraint(
        "security_epoch_gte_1", "principals", "security_epoch >= 1", schema="iam"
    )
    op.add_column(
        "auth_sessions",
        sa.Column(
            "security_epoch_snapshot", sa.BigInteger(), server_default=sa.text("1"), nullable=False
        ),
        schema="iam",
    )
    op.add_column(
        "auth_sessions",
        sa.Column(
            "session_kind", sa.String(32), server_default=sa.text("'NORMAL'"), nullable=False
        ),
        schema="iam",
    )
    op.create_check_constraint(
        "security_epoch_snapshot_gte_1",
        "auth_sessions",
        "security_epoch_snapshot >= 1",
        schema="iam",
    )
    op.create_check_constraint(
        "session_kind",
        "auth_sessions",
        "session_kind IN ('NORMAL', 'CREDENTIAL_REMEDIATION')",
        schema="iam",
    )
    op.drop_constraint(
        op.f("ck_auth_sessions_revoke_reason"),
        "auth_sessions",
        schema="iam",
        type_="check",
    )
    op.create_check_constraint(
        "revoke_reason",
        "auth_sessions",
        "revoke_reason IS NULL OR revoke_reason IN "
        "('LOGOUT','REPLACED','PASSWORD_CHANGE','ADMIN','EXPIRED','PASSWORD_RESET',"
        "'PRINCIPAL_DISABLED','CREDENTIAL_REMEDIATION','REVOKE_ONE','REVOKE_ALL','SECURITY_UPGRADE')",
        schema="iam",
    )
    op.create_index(
        op.f("ix_auth_sessions_principal_epoch"),
        "auth_sessions",
        ["principal_id", "security_epoch_snapshot"],
        schema="iam",
    )

    op.create_table(
        "security_events",
        sa.Column(
            "event_id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("uuidv7()"),
            nullable=False,
        ),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column("event_type", sa.String(48), nullable=False),
        sa.Column("actor_principal_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("target_principal_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("target_session_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("reason", sa.String(500), nullable=True),
        sa.Column("correlation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("previous_security_epoch", sa.BigInteger(), nullable=True),
        sa.Column("new_security_epoch", sa.BigInteger(), nullable=True),
        sa.Column("previous_principal_version_no", sa.BigInteger(), nullable=True),
        sa.Column("new_principal_version_no", sa.BigInteger(), nullable=True),
        sa.Column("previous_credential_version_no", sa.BigInteger(), nullable=True),
        sa.Column("new_credential_version_no", sa.BigInteger(), nullable=True),
        sa.Column("previous_session_version_no", sa.BigInteger(), nullable=True),
        sa.Column("new_session_version_no", sa.BigInteger(), nullable=True),
        sa.CheckConstraint("event_type IN ('" + "','".join(EVENT_TYPES) + "')", name="event_type"),
        sa.CheckConstraint("source IN ('HTTP','SYSTEM','MIGRATION')", name="source"),
        sa.CheckConstraint(
            "(event_type='SESSION_ISSUED' AND reason IS NULL) OR "
            "(event_type<>'SESSION_ISSUED' AND reason IS NOT NULL "
            "AND char_length(btrim(reason)) BETWEEN 1 AND 500)",
            name="reason",
        ),
        sa.ForeignKeyConstraint(
            ["actor_principal_id"],
            ["iam.principals.id"],
            name="fk_security_events_actor_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["target_principal_id"],
            ["iam.principals.id"],
            name="fk_security_events_target_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["target_session_id"],
            ["iam.auth_sessions.id"],
            name="fk_security_events_target_session_id_auth_sessions",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("event_id", name="pk_security_events"),
        sa.UniqueConstraint(
            "target_principal_id",
            "correlation_id",
            "event_type",
            name="uq_security_events_target_correlation_type",
        ),
        schema="iam",
    )
    op.create_index(
        op.f("ix_security_events_target_principal_occurred"),
        "security_events",
        ["target_principal_id", "occurred_at"],
        schema="iam",
    )
    op.create_index(
        op.f("ix_security_events_target_session"),
        "security_events",
        ["target_session_id"],
        schema="iam",
    )
    op.create_index(
        op.f("ix_security_events_correlation"),
        "security_events",
        ["correlation_id"],
        schema="iam",
    )
    op.execute(f"ALTER TABLE iam.security_events OWNER TO {quoted_migrator}")
    op.execute("REVOKE ALL ON TABLE iam.security_events FROM PUBLIC")
    op.execute(f"REVOKE ALL ON TABLE iam.security_events FROM {quoted_app}")
    op.execute(f"REVOKE ALL ON TABLE iam.principals FROM {quoted_app}")
    op.execute(f"GRANT USAGE ON SCHEMA iam TO {quoted_app}")

    # Un upgrade de seguridad no preserva sesiones emitidas bajo el contrato 0010.
    op.execute(
        """
WITH legacy_principals AS (
    SELECT DISTINCT principal_id FROM iam.auth_sessions
), advanced AS (
    UPDATE iam.principals AS p
       SET security_epoch=2, version_no=p.version_no+1, updated_at=pg_catalog.clock_timestamp()
      FROM legacy_principals AS legacy
     WHERE p.id=legacy.principal_id
     RETURNING p.id, p.version_no-1 AS old_version, p.version_no AS new_version
), revoked AS (
    UPDATE iam.auth_sessions AS s
       SET revoked_at=pg_catalog.clock_timestamp(), revoke_reason='SECURITY_UPGRADE',
           updated_at=pg_catalog.clock_timestamp(), version_no=s.version_no+1
      FROM advanced AS p
     WHERE s.principal_id=p.id AND s.security_epoch_snapshot=1
       AND s.revoked_at IS NULL
       AND s.idle_expires_at>pg_catalog.clock_timestamp()
       AND s.absolute_expires_at>pg_catalog.clock_timestamp()
     RETURNING s.principal_id
)
INSERT INTO iam.security_events (
    event_type,target_principal_id,reason,correlation_id,source,
    previous_security_epoch,new_security_epoch,
    previous_principal_version_no,new_principal_version_no
)
SELECT 'SESSION_REVOKE_ALL', advanced.id, 'SECURITY_UPGRADE', pg_catalog.uuidv7(), 'MIGRATION',
       1, 2, advanced.old_version, advanced.new_version
  FROM advanced
"""
    )

    op.alter_column("auth_sessions", "security_epoch_snapshot", schema="iam", server_default=None)
    op.alter_column("auth_sessions", "session_kind", schema="iam", server_default=None)

    op.execute(f"REVOKE ALL ON FUNCTION iam.resolve_auth_session(bytea) FROM {quoted_app}")
    op.execute("REVOKE ALL ON FUNCTION iam.resolve_auth_session(bytea) FROM PUBLIC")
    op.execute("DROP FUNCTION iam.resolve_auth_session(bytea)")
    _create_functions()
    for signature in OLD_APP_FUNCTIONS:
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM {quoted_app}")
    for signature in APP_FUNCTIONS:
        _secure_function(signature, True)
    for signature in INTERNAL_FUNCTIONS:
        _secure_function(signature, False)


def _create_functions() -> None:
    op.execute(INTERNAL_ISSUE_SQL)
    op.execute(FINISH_AND_ISSUE_SQL)
    op.execute(RESOLVE_NORMAL_SQL)
    op.execute(RESOLVE_RESTRICTED_SQL)
    op.execute(VALIDATE_CSRF_SQL)
    op.execute(TOUCH_SQL)
    op.execute(INTERNAL_INVALIDATE_SQL)
    op.execute(LOGOUT_SQL)
    op.execute(REVOKE_ONE_SQL)
    op.execute(REVOKE_ALL_SQL)
    op.execute(SNAPSHOT_PASSWORD_SQL)
    op.execute(APPLY_PASSWORD_SQL)
    op.execute(POST_PASSWORD_ISSUE_SQL)
    op.execute(DISABLE_PRINCIPAL_SQL)
    op.execute(REQUIRE_REMEDIATION_SQL)
    op.execute(BEGIN_TENANT_ACCESS_SQL)
    op.execute(LIST_TENANTS_SQL)


INTERNAL_ISSUE_SQL = r"""
CREATE FUNCTION iam.internal_issue_auth_session(
    p_principal_id uuid, p_session_token_digest bytea, p_csrf_token_digest bytea,
    p_session_kind text, p_correlation_id uuid, p_source text
) RETURNS TABLE(session_id uuid, idle_expires_at timestamptz, absolute_expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_now timestamptz; v_epoch bigint; v_status text; v_must_change boolean; v_id uuid;
BEGIN
    IF p_principal_id IS NULL OR p_correlation_id IS NULL
       OR octet_length(p_session_token_digest)<>32 OR octet_length(p_csrf_token_digest)<>32
       OR p_session_kind NOT IN ('NORMAL','CREDENTIAL_REMEDIATION')
       OR p_source NOT IN ('HTTP','SYSTEM') THEN
        RAISE EXCEPTION 'invalid session issuance' USING ERRCODE='22023';
    END IF;
    SELECT p.status,p.security_epoch INTO v_status,v_epoch
      FROM iam.principals p WHERE p.id=p_principal_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'session issuance precondition failed' USING ERRCODE='P0001';
    END IF;
    SELECT c.must_change_password INTO v_must_change
      FROM iam.password_credentials c WHERE c.principal_id=p_principal_id FOR UPDATE;
    IF NOT FOUND OR v_status<>'ACTIVE'
       OR (p_session_kind='NORMAL' AND v_must_change)
       OR (p_session_kind='CREDENTIAL_REMEDIATION' AND NOT v_must_change) THEN
        RAISE EXCEPTION 'session issuance precondition failed' USING ERRCODE='P0001';
    END IF;
    IF EXISTS (SELECT 1 FROM iam.security_events e WHERE e.target_principal_id=p_principal_id
               AND e.correlation_id=p_correlation_id AND e.event_type='SESSION_ISSUED') THEN
        RAISE EXCEPTION 'session issuance replay' USING ERRCODE='23505';
    END IF;
    v_now:=clock_timestamp();
    INSERT INTO iam.auth_sessions(principal_id,security_epoch_snapshot,session_kind,
        session_token_digest,csrf_token_digest,created_at,last_seen_at,idle_expires_at,
        absolute_expires_at,updated_at)
    VALUES(p_principal_id,v_epoch,p_session_kind,p_session_token_digest,p_csrf_token_digest,
        v_now,v_now,v_now+interval '30 minutes',v_now+interval '12 hours',v_now)
    RETURNING id INTO v_id;
    INSERT INTO iam.security_events(event_type,target_principal_id,target_session_id,
        reason,correlation_id,source,previous_security_epoch,new_security_epoch)
    VALUES('SESSION_ISSUED',p_principal_id,v_id,NULL,p_correlation_id,p_source,v_epoch,v_epoch);
    RETURN QUERY SELECT v_id,v_now+interval '30 minutes',v_now+interval '12 hours';
END $function$
"""

FINISH_AND_ISSUE_SQL = r"""
CREATE FUNCTION iam.finish_password_authentication_and_issue(
    p_attempt_id uuid, p_password_valid boolean, p_expected_password_hash text,
    p_new_password_hash text, p_session_token_digest bytea, p_csrf_token_digest bytea
) RETURNS TABLE(authenticated boolean,outcome text,principal_id uuid,session_kind text,
                session_id uuid,idle_expires_at timestamptz,absolute_expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_auth record; v_issue record; v_kind text; v_attempt_outcome text;
BEGIN
    SELECT a.outcome INTO v_attempt_outcome FROM iam.authentication_attempts a
     WHERE a.id=p_attempt_id FOR UPDATE;
    IF NOT FOUND OR v_attempt_outcome<>'PENDING' THEN
        RETURN QUERY SELECT false,'STALE_CREDENTIAL',NULL::uuid,NULL::text,
            NULL::uuid,NULL::timestamptz,NULL::timestamptz;
        RETURN;
    END IF;
    SELECT * INTO v_auth FROM iam.finish_password_authentication(
        p_attempt_id,p_password_valid,p_expected_password_hash,p_new_password_hash);
    IF NOT v_auth.authenticated THEN
        RETURN QUERY SELECT false,v_auth.outcome,NULL::uuid,NULL::text,NULL::uuid,NULL::timestamptz,NULL::timestamptz;
        RETURN;
    END IF;
    SELECT CASE WHEN c.must_change_password THEN 'CREDENTIAL_REMEDIATION' ELSE 'NORMAL' END
      INTO v_kind FROM iam.password_credentials c WHERE c.principal_id=v_auth.principal_id;
    SELECT * INTO v_issue FROM iam.internal_issue_auth_session(v_auth.principal_id,
        p_session_token_digest,p_csrf_token_digest,v_kind,p_attempt_id,'HTTP');
    RETURN QUERY SELECT true,v_auth.outcome,v_auth.principal_id,v_kind,
        v_issue.session_id,v_issue.idle_expires_at,v_issue.absolute_expires_at;
END $function$
"""

RESOLVE_NORMAL_SQL = r"""
CREATE OR REPLACE FUNCTION iam.resolve_auth_session(p_session_token_digest bytea)
RETURNS TABLE(session_id uuid,principal_id uuid,email varchar(320),display_name varchar(200),
    session_kind varchar(32),last_seen_at timestamptz,idle_expires_at timestamptz,
    absolute_expires_at timestamptz,version_no bigint,security_epoch bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $function$
 SELECT s.id,p.id,p.email,p.display_name,s.session_kind,s.last_seen_at,s.idle_expires_at,
        s.absolute_expires_at,s.version_no,p.security_epoch
 FROM iam.auth_sessions s JOIN iam.principals p ON p.id=s.principal_id
 JOIN iam.password_credentials c ON c.principal_id=p.id
 WHERE p_session_token_digest IS NOT NULL AND octet_length(p_session_token_digest)=32
   AND s.session_token_digest=p_session_token_digest AND s.revoked_at IS NULL
   AND s.idle_expires_at>statement_timestamp() AND s.absolute_expires_at>statement_timestamp()
   AND p.status='ACTIVE' AND s.session_kind='NORMAL'
   AND s.security_epoch_snapshot=p.security_epoch AND c.must_change_password=false
$function$
"""

RESOLVE_RESTRICTED_SQL = r"""
CREATE FUNCTION iam.resolve_credential_remediation_session(p_session_token_digest bytea)
RETURNS TABLE(session_id uuid,principal_id uuid,session_kind varchar(32),version_no bigint,
    security_epoch bigint,last_seen_at timestamptz,idle_expires_at timestamptz,absolute_expires_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $function$
 SELECT s.id,p.id,s.session_kind,s.version_no,p.security_epoch,s.last_seen_at,s.idle_expires_at,s.absolute_expires_at
 FROM iam.auth_sessions s JOIN iam.principals p ON p.id=s.principal_id
 JOIN iam.password_credentials c ON c.principal_id=p.id
 WHERE p_session_token_digest IS NOT NULL AND octet_length(p_session_token_digest)=32
   AND s.session_token_digest=p_session_token_digest AND s.revoked_at IS NULL
   AND s.idle_expires_at>statement_timestamp() AND s.absolute_expires_at>statement_timestamp()
   AND p.status='ACTIVE' AND s.session_kind='CREDENTIAL_REMEDIATION'
   AND s.security_epoch_snapshot=p.security_epoch AND c.must_change_password=true
$function$
"""

VALIDATE_CSRF_SQL = r"""
CREATE OR REPLACE FUNCTION iam.validate_auth_session_csrf(p_session_token_digest bytea,p_csrf_token_digest bytea)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $function$
 SELECT EXISTS(SELECT 1 FROM iam.auth_sessions s JOIN iam.principals p ON p.id=s.principal_id
   JOIN iam.password_credentials c ON c.principal_id=p.id
  WHERE octet_length(p_session_token_digest)=32 AND octet_length(p_csrf_token_digest)=32
    AND s.session_token_digest=p_session_token_digest AND s.csrf_token_digest=p_csrf_token_digest
    AND s.revoked_at IS NULL AND s.idle_expires_at>statement_timestamp()
    AND s.absolute_expires_at>statement_timestamp() AND p.status='ACTIVE'
    AND s.security_epoch_snapshot=p.security_epoch
    AND ((s.session_kind='NORMAL' AND NOT c.must_change_password)
      OR (s.session_kind='CREDENTIAL_REMEDIATION' AND c.must_change_password)))
$function$
"""

TOUCH_SQL = r"""
CREATE FUNCTION iam.touch_auth_session(p_session_token_digest bytea)
RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_now timestamptz; v_id uuid; v_principal_id uuid;
 v_last timestamptz; v_absolute timestamptz;
BEGIN
 v_now:=clock_timestamp();
 SELECT s.principal_id INTO v_principal_id FROM iam.auth_sessions s
 WHERE s.session_token_digest=p_session_token_digest;
 IF NOT FOUND THEN RETURN 'INVALID'; END IF;
 PERFORM 1 FROM iam.principals p WHERE p.id=v_principal_id FOR UPDATE;
 SELECT s.id,s.last_seen_at,s.absolute_expires_at INTO v_id,v_last,v_absolute
 FROM iam.auth_sessions s JOIN iam.principals p ON p.id=s.principal_id
 JOIN iam.password_credentials c ON c.principal_id=p.id
 WHERE octet_length(p_session_token_digest)=32 AND s.session_token_digest=p_session_token_digest
   AND s.revoked_at IS NULL AND s.idle_expires_at>v_now AND s.absolute_expires_at>v_now
   AND p.status='ACTIVE' AND s.security_epoch_snapshot=p.security_epoch
   AND ((s.session_kind='NORMAL' AND NOT c.must_change_password)
     OR (s.session_kind='CREDENTIAL_REMEDIATION' AND c.must_change_password));
 IF NOT FOUND THEN RETURN 'INVALID'; END IF;
 IF v_last>v_now-interval '5 minutes' THEN RETURN 'VALID_NO_CHANGE'; END IF;
 UPDATE iam.auth_sessions SET last_seen_at=v_now,
   idle_expires_at=LEAST(v_now+interval '30 minutes',v_absolute),updated_at=v_now,version_no=version_no+1
 WHERE id=v_id AND revoked_at IS NULL;
 IF FOUND THEN RETURN 'TOUCHED'; END IF;
 RETURN 'INVALID';
END $function$
"""

INTERNAL_INVALIDATE_SQL = r"""
CREATE FUNCTION iam.internal_invalidate_principal_sessions(p_principal_id uuid,p_old_epoch bigint,p_reason text)
RETURNS integer LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_count integer; v_now timestamptz;
BEGIN
 IF p_reason NOT IN ('PASSWORD_CHANGE','PASSWORD_RESET','PRINCIPAL_DISABLED',
                     'CREDENTIAL_REMEDIATION','REVOKE_ALL') THEN
  RAISE EXCEPTION 'invalid invalidation reason' USING ERRCODE='22023'; END IF;
 v_now:=clock_timestamp();
 UPDATE iam.auth_sessions SET revoked_at=v_now,revoke_reason=p_reason,updated_at=v_now,version_no=version_no+1
 WHERE principal_id=p_principal_id AND security_epoch_snapshot=p_old_epoch
   AND revoked_at IS NULL AND idle_expires_at>v_now AND absolute_expires_at>v_now;
 GET DIAGNOSTICS v_count=ROW_COUNT; RETURN v_count;
END $function$
"""

LOGOUT_SQL = r"""
CREATE FUNCTION iam.logout_auth_session(p_session_token_digest bytea,p_correlation_id uuid)
RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_session record; v_now timestamptz;
BEGIN
 v_now:=clock_timestamp();
 SELECT s.* INTO v_session FROM iam.auth_sessions s
 WHERE s.session_token_digest=p_session_token_digest;
 IF NOT FOUND THEN RETURN 'NOT_FOUND'; END IF;
 PERFORM 1 FROM iam.principals p WHERE p.id=v_session.principal_id FOR UPDATE;
 SELECT s.* INTO v_session FROM iam.auth_sessions s
 WHERE s.session_token_digest=p_session_token_digest FOR UPDATE;
 IF EXISTS(SELECT 1 FROM iam.security_events e WHERE e.target_principal_id=v_session.principal_id
  AND e.correlation_id=p_correlation_id AND e.event_type='SESSION_LOGOUT') THEN
  IF EXISTS(SELECT 1 FROM iam.security_events e WHERE e.target_principal_id=v_session.principal_id
   AND e.correlation_id=p_correlation_id AND e.event_type='SESSION_LOGOUT'
   AND e.target_session_id=v_session.id AND e.reason='LOGOUT' AND e.source='HTTP') THEN
   RETURN 'NO_CHANGE'; END IF;
  RETURN 'CORRELATION_CONFLICT';
 END IF;
 IF v_session.revoked_at IS NOT NULL THEN RETURN 'ALREADY_REVOKED'; END IF;
 IF v_session.idle_expires_at<=v_now OR v_session.absolute_expires_at<=v_now THEN RETURN 'ALREADY_EXPIRED'; END IF;
 UPDATE iam.auth_sessions SET revoked_at=v_now,revoke_reason='LOGOUT',updated_at=v_now,version_no=version_no+1
 WHERE id=v_session.id;
 INSERT INTO iam.security_events(event_type,actor_principal_id,target_principal_id,target_session_id,
  reason,correlation_id,source,previous_session_version_no,new_session_version_no)
 VALUES('SESSION_LOGOUT',v_session.principal_id,v_session.principal_id,v_session.id,
  'LOGOUT',p_correlation_id,'HTTP',v_session.version_no,v_session.version_no+1);
 RETURN 'APPLIED';
END $function$
"""

REVOKE_ONE_SQL = r"""
CREATE FUNCTION iam.revoke_one_auth_session(p_actor_principal_id uuid,p_target_session_id uuid,
 p_reason text,p_correlation_id uuid,p_source text) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_session record; v_now timestamptz;
BEGIN
 SELECT s.* INTO v_session FROM iam.auth_sessions s WHERE s.id=p_target_session_id;
 IF NOT FOUND THEN RETURN 'NOT_FOUND'; END IF;
 PERFORM 1 FROM iam.principals p WHERE p.id=v_session.principal_id FOR UPDATE;
 SELECT s.* INTO v_session FROM iam.auth_sessions s WHERE s.id=p_target_session_id FOR UPDATE;
 IF p_actor_principal_id IS DISTINCT FROM v_session.principal_id THEN RETURN 'NOT_FOUND'; END IF;
 IF EXISTS(SELECT 1 FROM iam.security_events e WHERE e.target_principal_id=v_session.principal_id
  AND e.correlation_id=p_correlation_id AND e.event_type='SESSION_REVOKED') THEN
  IF EXISTS(SELECT 1 FROM iam.security_events e WHERE e.target_principal_id=v_session.principal_id
   AND e.correlation_id=p_correlation_id AND e.event_type='SESSION_REVOKED'
   AND e.target_session_id=v_session.id AND e.actor_principal_id IS NOT DISTINCT FROM p_actor_principal_id
   AND e.reason=p_reason AND e.source=p_source) THEN RETURN 'NO_CHANGE'; END IF;
  RETURN 'CORRELATION_CONFLICT';
 END IF;
 v_now:=clock_timestamp();
 IF v_session.revoked_at IS NOT NULL THEN RETURN 'ALREADY_REVOKED'; END IF;
 IF v_session.idle_expires_at<=v_now OR v_session.absolute_expires_at<=v_now THEN RETURN 'ALREADY_EXPIRED'; END IF;
 IF p_reason IS NULL OR char_length(btrim(p_reason)) NOT BETWEEN 1 AND 500 THEN
  RAISE EXCEPTION 'invalid reason' USING ERRCODE='22023'; END IF;
 UPDATE iam.auth_sessions SET revoked_at=v_now,revoke_reason='REVOKE_ONE',updated_at=v_now,version_no=version_no+1
 WHERE id=v_session.id;
 INSERT INTO iam.security_events(event_type,actor_principal_id,target_principal_id,target_session_id,
  reason,correlation_id,source,previous_session_version_no,new_session_version_no)
 VALUES('SESSION_REVOKED',p_actor_principal_id,v_session.principal_id,v_session.id,p_reason,
  p_correlation_id,p_source,v_session.version_no,v_session.version_no+1);
 RETURN 'APPLIED';
END $function$
"""

REVOKE_ALL_SQL = r"""
CREATE FUNCTION iam.revoke_all_auth_sessions(p_actor_principal_id uuid,p_target_principal_id uuid,
 p_reason text,p_correlation_id uuid,p_source text)
RETURNS TABLE(result text,old_epoch bigint,new_epoch bigint,physical_revoked_count integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_p record; v_count integer; v_existing record;
BEGIN
 SELECT * INTO v_p FROM iam.principals p WHERE p.id=p_target_principal_id FOR UPDATE;
 IF NOT FOUND THEN RETURN QUERY SELECT 'NOT_FOUND',NULL::bigint,NULL::bigint,0; RETURN; END IF;
 SELECT * INTO v_existing FROM iam.security_events e
 WHERE e.target_principal_id=p_target_principal_id AND e.correlation_id=p_correlation_id
 AND e.event_type='SESSION_REVOKE_ALL';
 IF FOUND THEN
  IF v_existing.actor_principal_id IS NOT DISTINCT FROM p_actor_principal_id
   AND v_existing.reason=p_reason AND v_existing.source=p_source THEN
   RETURN QUERY SELECT 'NO_CHANGE',v_existing.previous_security_epoch,
    v_existing.new_security_epoch,0; RETURN;
  END IF;
  RETURN QUERY SELECT 'CORRELATION_CONFLICT',v_p.security_epoch,v_p.security_epoch,0; RETURN;
 END IF;
 UPDATE iam.principals SET security_epoch=v_p.security_epoch+1,version_no=v_p.version_no+1,
  updated_at=clock_timestamp() WHERE id=p_target_principal_id;
 v_count:=iam.internal_invalidate_principal_sessions(p_target_principal_id,v_p.security_epoch,'REVOKE_ALL');
 INSERT INTO iam.security_events(event_type,actor_principal_id,target_principal_id,reason,
  correlation_id,source,previous_security_epoch,new_security_epoch,
  previous_principal_version_no,new_principal_version_no)
 VALUES('SESSION_REVOKE_ALL',p_actor_principal_id,p_target_principal_id,p_reason,p_correlation_id,p_source,
  v_p.security_epoch,v_p.security_epoch+1,v_p.version_no,v_p.version_no+1);
 RETURN QUERY SELECT 'APPLIED',v_p.security_epoch,v_p.security_epoch+1,v_count;
END $function$
"""

SNAPSHOT_PASSWORD_SQL = r"""
CREATE FUNCTION iam.snapshot_password_change(p_session_token_digest bytea,p_csrf_token_digest bytea,p_expected_kind text)
RETURNS TABLE(session_id uuid,principal_id uuid,session_version_no bigint,security_epoch bigint,
 credential_version_no bigint,password_hash text,must_change_password boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $function$
 SELECT s.id,p.id,s.version_no,p.security_epoch,c.version_no,c.password_hash,c.must_change_password
 FROM iam.auth_sessions s JOIN iam.principals p ON p.id=s.principal_id
 JOIN iam.password_credentials c ON c.principal_id=p.id
 WHERE s.session_token_digest=p_session_token_digest AND s.csrf_token_digest=p_csrf_token_digest
   AND s.revoked_at IS NULL AND s.idle_expires_at>statement_timestamp()
   AND s.absolute_expires_at>statement_timestamp() AND p.status='ACTIVE'
   AND s.security_epoch_snapshot=p.security_epoch AND s.session_kind=p_expected_kind
   AND ((p_expected_kind='NORMAL' AND NOT c.must_change_password)
     OR (p_expected_kind='CREDENTIAL_REMEDIATION' AND c.must_change_password))
$function$
"""

APPLY_PASSWORD_SQL = r"""
CREATE FUNCTION iam.apply_password_change(p_session_id uuid,p_session_token_digest bytea,
 p_csrf_token_digest bytea,p_expected_kind text,p_expected_session_version bigint,
 p_expected_credential_version bigint,p_expected_password_hash text,p_expected_must_change boolean,
 p_new_password_hash text,p_correlation_id uuid)
RETURNS TABLE(result text,principal_id uuid,new_security_epoch bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_p record; v_s record; v_c record; v_now timestamptz; v_count integer;
BEGIN
 SELECT p.* INTO v_p FROM iam.principals p JOIN iam.auth_sessions s ON s.principal_id=p.id
 WHERE s.id=p_session_id FOR UPDATE OF p;
 IF NOT FOUND THEN RETURN QUERY SELECT 'STALE_PRECONDITION',NULL::uuid,NULL::bigint; RETURN; END IF;
 SELECT * INTO v_s FROM iam.auth_sessions s WHERE s.id=p_session_id FOR UPDATE;
 SELECT * INTO v_c FROM iam.password_credentials c WHERE c.principal_id=v_p.id FOR UPDATE;
 v_now:=clock_timestamp();
 IF EXISTS(SELECT 1 FROM iam.security_events e WHERE e.target_principal_id=v_p.id
  AND e.correlation_id=p_correlation_id AND e.event_type='PASSWORD_CHANGED') THEN
  IF EXISTS(SELECT 1 FROM iam.security_events e WHERE e.target_principal_id=v_p.id
   AND e.correlation_id=p_correlation_id AND e.event_type='PASSWORD_CHANGED'
   AND e.target_session_id=v_s.id
   AND e.previous_credential_version_no=p_expected_credential_version
   AND e.previous_session_version_no=p_expected_session_version) THEN
   RETURN QUERY SELECT 'NO_CHANGE',v_p.id,
    (SELECT e.new_security_epoch FROM iam.security_events e
      WHERE e.target_principal_id=v_p.id AND e.correlation_id=p_correlation_id
       AND e.event_type='PASSWORD_CHANGED'); RETURN;
  END IF;
  RETURN QUERY SELECT 'CORRELATION_CONFLICT',v_p.id,v_p.security_epoch; RETURN;
 END IF;
 IF v_p.status<>'ACTIVE' OR v_s.session_token_digest<>p_session_token_digest
  OR v_s.csrf_token_digest<>p_csrf_token_digest OR v_s.revoked_at IS NOT NULL
  OR v_s.idle_expires_at<=v_now OR v_s.absolute_expires_at<=v_now
  OR v_s.session_kind<>p_expected_kind OR v_s.security_epoch_snapshot<>v_p.security_epoch
  OR v_s.version_no<>p_expected_session_version OR v_c.version_no<>p_expected_credential_version
  OR v_c.password_hash<>p_expected_password_hash OR v_c.must_change_password<>p_expected_must_change
  OR (p_expected_kind='NORMAL' AND p_expected_must_change)
  OR (p_expected_kind='CREDENTIAL_REMEDIATION' AND NOT p_expected_must_change) THEN
   RETURN QUERY SELECT 'STALE_PRECONDITION',v_p.id,v_p.security_epoch; RETURN; END IF;
 UPDATE iam.password_credentials AS credential
 SET password_hash=p_new_password_hash,password_changed_at=v_now,
  must_change_password=false,failed_attempts=0,locked_until=NULL,updated_at=v_now,
  version_no=credential.version_no+1
 WHERE credential.principal_id=v_p.id;
 UPDATE iam.principals AS principal
 SET security_epoch=v_p.security_epoch+1,version_no=v_p.version_no+1,updated_at=v_now
 WHERE principal.id=v_p.id;
 v_count:=iam.internal_invalidate_principal_sessions(v_p.id,v_p.security_epoch,'PASSWORD_CHANGE');
 INSERT INTO iam.security_events(event_type,actor_principal_id,target_principal_id,target_session_id,
  reason,correlation_id,source,previous_security_epoch,new_security_epoch,
  previous_principal_version_no,new_principal_version_no,
  previous_credential_version_no,new_credential_version_no,
  previous_session_version_no,new_session_version_no)
 VALUES('PASSWORD_CHANGED',v_p.id,v_p.id,v_s.id,'PASSWORD_CHANGE',p_correlation_id,'HTTP',
  v_p.security_epoch,v_p.security_epoch+1,v_p.version_no,v_p.version_no+1,
  v_c.version_no,v_c.version_no+1,v_s.version_no,v_s.version_no+1);
 RETURN QUERY SELECT 'APPLIED',v_p.id,v_p.security_epoch+1;
END $function$
"""

POST_PASSWORD_ISSUE_SQL = r"""
CREATE FUNCTION iam.issue_post_password_change_session(p_principal_id uuid,p_correlation_id uuid,
 p_session_token_digest bytea,p_csrf_token_digest bytea)
RETURNS TABLE(session_id uuid,idle_expires_at timestamptz,absolute_expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_event record;
BEGIN
 SELECT * INTO v_event FROM iam.security_events e WHERE e.target_principal_id=p_principal_id
  AND e.correlation_id=p_correlation_id AND e.event_type='PASSWORD_CHANGED' FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'password change proof missing' USING ERRCODE='P0001'; END IF;
 RETURN QUERY SELECT * FROM iam.internal_issue_auth_session(p_principal_id,p_session_token_digest,
  p_csrf_token_digest,'NORMAL',p_correlation_id,'HTTP');
END $function$
"""

DISABLE_PRINCIPAL_SQL = r"""
CREATE FUNCTION iam.disable_principal(p_target_principal_id uuid,p_expected_version bigint,
 p_actor_principal_id uuid,p_correlation_id uuid,p_reason text) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_p record; v_count integer; v_existing record;
BEGIN
 SELECT * INTO v_p FROM iam.principals p WHERE p.id=p_target_principal_id FOR UPDATE;
 IF NOT FOUND THEN RETURN 'NOT_FOUND'; END IF;
 SELECT * INTO v_existing FROM iam.security_events e WHERE e.target_principal_id=p_target_principal_id
  AND e.correlation_id=p_correlation_id AND e.event_type='PRINCIPAL_DISABLED';
 IF FOUND THEN
  IF v_existing.actor_principal_id IS NOT DISTINCT FROM p_actor_principal_id
   AND v_existing.reason=p_reason THEN RETURN 'NO_CHANGE'; END IF;
  RETURN 'CORRELATION_CONFLICT';
 END IF;
 IF v_p.status<>'ACTIVE' OR v_p.version_no<>p_expected_version THEN RETURN 'STALE_PRECONDITION'; END IF;
 UPDATE iam.principals SET status='DISABLED',security_epoch=v_p.security_epoch+1,
  version_no=v_p.version_no+1,updated_at=clock_timestamp() WHERE id=v_p.id;
 v_count:=iam.internal_invalidate_principal_sessions(v_p.id,v_p.security_epoch,'PRINCIPAL_DISABLED');
 INSERT INTO iam.security_events(event_type,actor_principal_id,target_principal_id,reason,correlation_id,
  source,previous_security_epoch,new_security_epoch,previous_principal_version_no,new_principal_version_no)
 VALUES('PRINCIPAL_DISABLED',p_actor_principal_id,v_p.id,p_reason,p_correlation_id,'SYSTEM',
  v_p.security_epoch,v_p.security_epoch+1,v_p.version_no,v_p.version_no+1);
 RETURN 'APPLIED';
END $function$
"""

REQUIRE_REMEDIATION_SQL = r"""
CREATE FUNCTION iam.require_credential_remediation(p_target_principal_id uuid,p_expected_principal_version bigint,
 p_expected_credential_version bigint,p_actor_principal_id uuid,p_correlation_id uuid,p_reason text)
RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_p record; v_c record; v_count integer; v_existing record;
BEGIN
 SELECT * INTO v_p FROM iam.principals p WHERE p.id=p_target_principal_id FOR UPDATE;
 SELECT * INTO v_c FROM iam.password_credentials c WHERE c.principal_id=p_target_principal_id FOR UPDATE;
 IF NOT FOUND THEN RETURN 'NOT_FOUND'; END IF;
 SELECT * INTO v_existing FROM iam.security_events e WHERE e.target_principal_id=p_target_principal_id
  AND e.correlation_id=p_correlation_id AND e.event_type='CREDENTIAL_REMEDIATION_REQUIRED';
 IF FOUND THEN
  IF v_existing.actor_principal_id IS NOT DISTINCT FROM p_actor_principal_id
   AND v_existing.reason=p_reason THEN RETURN 'NO_CHANGE'; END IF;
  RETURN 'CORRELATION_CONFLICT';
 END IF;
 IF v_p.status<>'ACTIVE' OR v_p.version_no<>p_expected_principal_version
  OR v_c.version_no<>p_expected_credential_version OR v_c.must_change_password THEN
  RETURN 'STALE_PRECONDITION'; END IF;
 UPDATE iam.password_credentials SET must_change_password=true,updated_at=clock_timestamp(),
  version_no=v_c.version_no+1 WHERE principal_id=v_p.id;
 UPDATE iam.principals SET security_epoch=v_p.security_epoch+1,version_no=v_p.version_no+1,
  updated_at=clock_timestamp() WHERE id=v_p.id;
 v_count:=iam.internal_invalidate_principal_sessions(v_p.id,v_p.security_epoch,'CREDENTIAL_REMEDIATION');
 INSERT INTO iam.security_events(event_type,actor_principal_id,target_principal_id,reason,correlation_id,
  source,previous_security_epoch,new_security_epoch,previous_principal_version_no,new_principal_version_no,
  previous_credential_version_no,new_credential_version_no)
 VALUES('CREDENTIAL_REMEDIATION_REQUIRED',p_actor_principal_id,v_p.id,p_reason,p_correlation_id,'SYSTEM',
  v_p.security_epoch,v_p.security_epoch+1,v_p.version_no,v_p.version_no+1,v_c.version_no,v_c.version_no+1);
 RETURN 'APPLIED';
END $function$
"""

# Tenant functions are replaced only to add normal-session/epoch/credential predicates.
BEGIN_TENANT_ACCESS_SQL = r"""
CREATE OR REPLACE FUNCTION iam.begin_tenant_access(p_session_token_digest bytea,p_tenant_id uuid)
RETURNS TABLE(principal_id uuid,tenant_id uuid,tenant_slug varchar(63),tenant_display_name varchar(200),
 membership_id uuid,authorization_version bigint,capability_codes text[])
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_now timestamptz; v_principal uuid; v_tenant uuid; v_slug varchar(63);
 v_name varchar(200); v_membership uuid; v_auth bigint; v_caps text[];
BEGIN
 PERFORM set_config('app.tenant_id','',true);
 IF octet_length(p_session_token_digest)<>32 OR p_tenant_id IS NULL THEN RETURN; END IF;
 v_now:=clock_timestamp();
 SELECT p.id,t.id,t.slug,t.display_name,m.id INTO v_principal,v_tenant,v_slug,v_name,v_membership
 FROM iam.auth_sessions s JOIN iam.principals p ON p.id=s.principal_id AND p.status='ACTIVE'
 JOIN iam.password_credentials c ON c.principal_id=p.id AND c.must_change_password=false
 JOIN iam.memberships m ON m.principal_id=p.id AND m.tenant_id=p_tenant_id AND m.status='ACTIVE'
 JOIN iam.tenants t ON t.id=m.tenant_id AND t.status='ACTIVE'
 WHERE s.session_token_digest=p_session_token_digest AND s.revoked_at IS NULL
  AND s.idle_expires_at>v_now AND s.absolute_expires_at>v_now AND s.session_kind='NORMAL'
  AND s.security_epoch_snapshot=p.security_epoch;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT r.authorization_version,r.capability_codes INTO v_auth,v_caps
 FROM iam.internal_resolve_membership_capabilities(v_tenant,v_membership) r;
 IF NOT FOUND OR v_auth IS NULL OR v_auth<1 OR v_caps IS NULL THEN RETURN; END IF;
 PERFORM set_config('app.tenant_id',v_tenant::text,true);
 RETURN QUERY SELECT v_principal,v_tenant,v_slug,v_name,v_membership,v_auth,v_caps;
END $function$
"""

LIST_TENANTS_SQL = r"""
CREATE OR REPLACE FUNCTION iam.list_accessible_tenants(p_session_token_digest bytea)
RETURNS TABLE(tenant_id uuid,tenant_slug varchar(63),tenant_display_name varchar(200))
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $function$
 SELECT t.id,t.slug,t.display_name FROM iam.auth_sessions s
 JOIN iam.principals p ON p.id=s.principal_id AND p.status='ACTIVE'
 JOIN iam.password_credentials c ON c.principal_id=p.id AND c.must_change_password=false
 JOIN iam.memberships m ON m.principal_id=p.id AND m.status='ACTIVE'
 JOIN iam.tenants t ON t.id=m.tenant_id AND t.status='ACTIVE'
 WHERE octet_length(p_session_token_digest)=32 AND s.session_token_digest=p_session_token_digest
  AND s.revoked_at IS NULL AND s.idle_expires_at>statement_timestamp()
  AND s.absolute_expires_at>statement_timestamp() AND s.session_kind='NORMAL'
  AND s.security_epoch_snapshot=p.security_epoch
 ORDER BY t.slug,t.id
$function$
"""

OLD_RESOLVE_SQL = r"""
CREATE FUNCTION iam.resolve_auth_session(p_session_token_digest bytea)
RETURNS TABLE(session_id uuid,principal_id uuid,last_seen_at timestamptz,
 idle_expires_at timestamptz,absolute_expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_now timestamptz;
BEGIN
 IF p_session_token_digest IS NULL OR octet_length(p_session_token_digest)<>32 THEN
  RAISE EXCEPTION 'invalid session digest' USING ERRCODE='22023'; END IF;
 v_now:=clock_timestamp();
 RETURN QUERY SELECT s.id,s.principal_id,s.last_seen_at,s.idle_expires_at,s.absolute_expires_at
 FROM iam.auth_sessions s WHERE s.session_token_digest=p_session_token_digest
 AND s.revoked_at IS NULL AND s.idle_expires_at>v_now AND s.absolute_expires_at>v_now LIMIT 1;
END $function$
"""

OLD_VALIDATE_CSRF_SQL = r"""
CREATE OR REPLACE FUNCTION iam.validate_auth_session_csrf(p_session_token_digest bytea,p_csrf_token_digest bytea)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_now timestamptz;
BEGIN
 IF p_session_token_digest IS NULL OR octet_length(p_session_token_digest)<>32
  OR p_csrf_token_digest IS NULL OR octet_length(p_csrf_token_digest)<>32 THEN
  RAISE EXCEPTION 'invalid csrf digest' USING ERRCODE='22023'; END IF;
 v_now:=clock_timestamp();
 RETURN EXISTS(SELECT 1 FROM iam.auth_sessions s
  WHERE s.session_token_digest=p_session_token_digest AND s.csrf_token_digest=p_csrf_token_digest
   AND s.revoked_at IS NULL AND s.idle_expires_at>v_now AND s.absolute_expires_at>v_now);
END $function$
"""

OLD_BEGIN_TENANT_ACCESS_SQL = r"""
CREATE OR REPLACE FUNCTION iam.begin_tenant_access(p_session_token_digest bytea,p_tenant_id uuid)
RETURNS TABLE(principal_id uuid,tenant_id uuid,tenant_slug varchar(63),tenant_display_name varchar(200),
 membership_id uuid,authorization_version bigint,capability_codes text[])
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_now timestamptz; v_principal uuid; v_tenant uuid; v_slug varchar(63);
 v_name varchar(200); v_membership uuid; v_auth bigint; v_caps text[];
BEGIN
 PERFORM set_config('app.tenant_id','',true);
 IF octet_length(p_session_token_digest)<>32 OR p_tenant_id IS NULL THEN RETURN; END IF;
 v_now:=clock_timestamp();
 SELECT p.id,t.id,t.slug,t.display_name,m.id INTO v_principal,v_tenant,v_slug,v_name,v_membership
 FROM iam.auth_sessions s JOIN iam.principals p ON p.id=s.principal_id AND p.status='ACTIVE'
 JOIN iam.memberships m ON m.principal_id=p.id AND m.tenant_id=p_tenant_id AND m.status='ACTIVE'
 JOIN iam.tenants t ON t.id=m.tenant_id AND t.status='ACTIVE'
 WHERE s.session_token_digest=p_session_token_digest AND s.revoked_at IS NULL
  AND s.idle_expires_at>v_now AND s.absolute_expires_at>v_now;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT r.authorization_version,r.capability_codes INTO v_auth,v_caps
 FROM iam.internal_resolve_membership_capabilities(v_tenant,v_membership) r;
 IF NOT FOUND OR v_auth IS NULL OR v_auth<1 OR v_caps IS NULL THEN RETURN; END IF;
 PERFORM set_config('app.tenant_id',v_tenant::text,true);
 RETURN QUERY SELECT v_principal,v_tenant,v_slug,v_name,v_membership,v_auth,v_caps;
END $function$
"""

OLD_LIST_TENANTS_SQL = r"""
CREATE OR REPLACE FUNCTION iam.list_accessible_tenants(p_session_token_digest bytea)
RETURNS TABLE(tenant_id uuid,tenant_slug varchar(63),tenant_display_name varchar(200))
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $function$
 SELECT t.id,t.slug,t.display_name FROM iam.auth_sessions s
 JOIN iam.principals p ON p.id=s.principal_id AND p.status='ACTIVE'
 JOIN iam.memberships m ON m.principal_id=p.id AND m.status='ACTIVE'
 JOIN iam.tenants t ON t.id=m.tenant_id AND t.status='ACTIVE'
 WHERE octet_length(p_session_token_digest)=32 AND s.session_token_digest=p_session_token_digest
  AND s.revoked_at IS NULL AND s.idle_expires_at>statement_timestamp()
  AND s.absolute_expires_at>statement_timestamp() ORDER BY t.slug,t.id
$function$
"""


def downgrade() -> None:
    """Restaura 0010 solo si 0011 nunca fue ejercida."""
    _preflight("20260801_0011")
    if not context.is_offline_mode():
        connection = op.get_bind()
        exercised = connection.execute(
            sa.text("""
SELECT EXISTS(SELECT 1 FROM iam.security_events)
 OR EXISTS(SELECT 1 FROM iam.principals WHERE security_epoch<>1)
 OR EXISTS(SELECT 1 FROM iam.auth_sessions WHERE session_kind<>'NORMAL' OR security_epoch_snapshot<>1)
 OR EXISTS(SELECT 1 FROM iam.auth_sessions WHERE revoke_reason IN
 ('PASSWORD_RESET','PRINCIPAL_DISABLED','CREDENTIAL_REMEDIATION','REVOKE_ONE','REVOKE_ALL','SECURITY_UPGRADE'))
 OR EXISTS(SELECT 1 FROM iam.password_credentials WHERE must_change_password)
""")
        ).scalar_one()
        if exercised:
            raise RuntimeError("I1C.4 downgrade refused: lifecycle state would be lost")
    quoted_migrator, quoted_app = _quoted_roles()
    for signature in APP_FUNCTIONS + INTERNAL_FUNCTIONS:
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM {quoted_app}")
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
    drop_new = INTERNAL_FUNCTIONS + (
        APP_FUNCTIONS[0],
        APP_FUNCTIONS[1],
        APP_FUNCTIONS[2],
        APP_FUNCTIONS[4],
        APP_FUNCTIONS[5],
        APP_FUNCTIONS[6],
        APP_FUNCTIONS[7],
        APP_FUNCTIONS[8],
    )
    for signature in reversed(drop_new):
        op.execute(f"DROP FUNCTION {signature}")
    op.execute(OLD_RESOLVE_SQL)
    op.execute(OLD_VALIDATE_CSRF_SQL)
    op.execute(OLD_BEGIN_TENANT_ACCESS_SQL)
    op.execute(OLD_LIST_TENANTS_SQL)
    for signature in OLD_APP_FUNCTIONS:
        op.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO {quoted_app}")
    op.execute(f"GRANT EXECUTE ON FUNCTION iam.resolve_auth_session(bytea) TO {quoted_app}")
    op.execute(
        f"GRANT EXECUTE ON FUNCTION iam.validate_auth_session_csrf(bytea, bytea) TO {quoted_app}"
    )
    op.drop_index(
        op.f("ix_security_events_correlation"), table_name="security_events", schema="iam"
    )
    op.drop_index(
        op.f("ix_security_events_target_session"), table_name="security_events", schema="iam"
    )
    op.drop_index(
        op.f("ix_security_events_target_principal_occurred"),
        table_name="security_events",
        schema="iam",
    )
    op.drop_table("security_events", schema="iam")
    op.drop_index(
        op.f("ix_auth_sessions_principal_epoch"), table_name="auth_sessions", schema="iam"
    )
    op.drop_constraint(
        op.f("ck_auth_sessions_revoke_reason"),
        "auth_sessions",
        schema="iam",
        type_="check",
    )
    op.create_check_constraint(
        "revoke_reason",
        "auth_sessions",
        "revoke_reason IS NULL OR revoke_reason IN ('LOGOUT','REPLACED','PASSWORD_CHANGE','ADMIN','EXPIRED')",
        schema="iam",
    )
    op.drop_constraint(
        op.f("ck_auth_sessions_session_kind"),
        "auth_sessions",
        schema="iam",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_auth_sessions_security_epoch_snapshot_gte_1"),
        "auth_sessions",
        schema="iam",
        type_="check",
    )
    op.drop_column("auth_sessions", "session_kind", schema="iam")
    op.drop_column("auth_sessions", "security_epoch_snapshot", schema="iam")
    op.drop_constraint(
        op.f("ck_principals_security_epoch_gte_1"),
        "principals",
        schema="iam",
        type_="check",
    )
    op.drop_column("principals", "security_epoch", schema="iam")
    op.execute(f"ALTER TABLE iam.auth_sessions OWNER TO {quoted_migrator}")
    op.execute(f"GRANT SELECT ON TABLE iam.principals TO {quoted_app}")
