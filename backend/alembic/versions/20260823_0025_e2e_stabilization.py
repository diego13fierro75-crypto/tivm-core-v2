"""Añade PLATFORM_ADMIN global y auditoría administrativa mínima.

Revision ID: 20260823_0025
Revises: 20260823_0024
Create Date: 2026-08-23 20:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import context, op

revision: str = "20260823_0025"
down_revision: str | Sequence[str] | None = "20260823_0024"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "tivm_core_app"
MIGRATOR_ROLE = "tivm_core_migrator"

RESOLVE_PLATFORM_ADMIN_SQL = r"""
CREATE OR REPLACE FUNCTION iam.resolve_platform_admin(p_session_token_digest bytea)
RETURNS uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $function$
 SELECT p.id
 FROM iam.auth_sessions s JOIN iam.principals p ON p.id=s.principal_id
 WHERE p_session_token_digest IS NOT NULL
   AND pg_catalog.octet_length(p_session_token_digest)=32
   AND s.session_token_digest=p_session_token_digest
   AND s.revoked_at IS NULL
   AND s.idle_expires_at>pg_catalog.statement_timestamp()
   AND s.absolute_expires_at>pg_catalog.statement_timestamp()
   AND p.status='ACTIVE' AND p.platform_role='PLATFORM_ADMIN'
$function$
"""

LIST_ACCESSIBLE_SQL = r"""
CREATE OR REPLACE FUNCTION iam.list_accessible_tenants(p_session_token_digest bytea)
RETURNS TABLE (tenant_id uuid,tenant_slug varchar(63),tenant_display_name varchar(200))
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $function$
 WITH authenticated AS (
   SELECT p.id,p.platform_role
   FROM iam.auth_sessions s JOIN iam.principals p ON p.id=s.principal_id
   WHERE p_session_token_digest IS NOT NULL
     AND pg_catalog.octet_length(p_session_token_digest)=32
     AND s.session_token_digest=p_session_token_digest AND s.revoked_at IS NULL
     AND s.idle_expires_at>pg_catalog.statement_timestamp()
     AND s.absolute_expires_at>pg_catalog.statement_timestamp() AND p.status='ACTIVE'
 )
 SELECT t.id,t.slug,t.display_name
 FROM authenticated a CROSS JOIN iam.tenants t
 WHERE t.status='ACTIVE' AND (
   a.platform_role='PLATFORM_ADMIN' OR EXISTS (
     SELECT 1 FROM iam.memberships m
     WHERE m.principal_id=a.id AND m.tenant_id=t.id AND m.status='ACTIVE'
   )
 ) ORDER BY t.slug,t.id
$function$
"""

BEGIN_ACCESS_SQL = r"""
CREATE OR REPLACE FUNCTION iam.begin_tenant_access(
 p_session_token_digest bytea,p_tenant_id uuid
) RETURNS TABLE (
 principal_id uuid,tenant_id uuid,tenant_slug varchar(63),tenant_display_name varchar(200),
 membership_id uuid,authorization_version bigint,capability_codes text[]
) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE
 v_now timestamptz; v_principal_id uuid; v_platform_role text; v_principal_version bigint;
 v_tenant_slug varchar(63); v_tenant_name varchar(200); v_membership_id uuid;
 v_authorization_version bigint; v_codes text[];
BEGIN
 PERFORM pg_catalog.set_config('app.tenant_id','',true);
 IF p_session_token_digest IS NULL OR pg_catalog.octet_length(p_session_token_digest)<>32
    OR p_tenant_id IS NULL THEN RETURN; END IF;
 v_now:=pg_catalog.clock_timestamp();
 SELECT p.id,p.platform_role,p.version_no INTO v_principal_id,v_platform_role,v_principal_version
 FROM iam.auth_sessions s JOIN iam.principals p ON p.id=s.principal_id AND p.status='ACTIVE'
 WHERE s.session_token_digest=p_session_token_digest AND s.revoked_at IS NULL
   AND s.idle_expires_at>v_now AND s.absolute_expires_at>v_now;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT t.slug,t.display_name INTO v_tenant_slug,v_tenant_name FROM iam.tenants t
 WHERE t.id=p_tenant_id AND t.status='ACTIVE';
 IF NOT FOUND THEN RETURN; END IF;
 IF v_platform_role='PLATFORM_ADMIN' THEN
   SELECT pg_catalog.array_agg(c.code ORDER BY c.code) INTO v_codes
   FROM iam.capabilities c WHERE c.status='ACTIVE';
   v_authorization_version:=v_principal_version;
 ELSE
   SELECT m.id INTO v_membership_id FROM iam.memberships m
   WHERE m.principal_id=v_principal_id AND m.tenant_id=p_tenant_id AND m.status='ACTIVE';
   IF NOT FOUND THEN RETURN; END IF;
   SELECT r.authorization_version,r.capability_codes
   INTO v_authorization_version,v_codes
   FROM iam.internal_resolve_membership_capabilities(p_tenant_id,v_membership_id) r;
   IF NOT FOUND THEN RETURN; END IF;
 END IF;
 IF v_authorization_version IS NULL OR v_authorization_version<1 OR v_codes IS NULL THEN
   RETURN;
 END IF;
 PERFORM pg_catalog.set_config('app.tenant_id',p_tenant_id::text,true);
 IF v_platform_role='PLATFORM_ADMIN' THEN
   INSERT INTO iam.platform_audit_events(
     actor_principal_id,tenant_id,event_type,correlation_id
   ) VALUES (v_principal_id,p_tenant_id,'TENANT_ACCESSED',uuidv7());
 END IF;
 RETURN QUERY SELECT v_principal_id,p_tenant_id,v_tenant_slug,v_tenant_name,
   v_membership_id,v_authorization_version,v_codes;
END $function$
"""

LIST_PLATFORM_TENANTS_SQL = r"""
CREATE FUNCTION iam.list_platform_tenants(p_session_token_digest bytea)
RETURNS TABLE (tenant_id uuid,tenant_slug varchar(63),tenant_display_name varchar(200),
 tenant_status varchar(16),version_no bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $function$
 SELECT t.id,t.slug,t.display_name,t.status,t.version_no FROM iam.tenants t
 WHERE iam.resolve_platform_admin(p_session_token_digest) IS NOT NULL
 ORDER BY t.slug,t.id
$function$
"""

CREATE_PLATFORM_TENANT_SQL = r"""
CREATE FUNCTION iam.create_platform_tenant(
 p_session_token_digest bytea,p_slug text,p_display_name text,p_legal_name text,
 p_correlation_id uuid
) RETURNS TABLE (tenant_id uuid,tenant_slug varchar(63),tenant_display_name varchar(200),
 tenant_status varchar(16),version_no bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_actor uuid; v_tenant uuid; v_provision text;
BEGIN
 v_actor:=iam.resolve_platform_admin(p_session_token_digest);
 IF v_actor IS NULL OR p_correlation_id IS NULL THEN RETURN; END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_correlation_id::text,0));
 IF EXISTS (SELECT 1 FROM iam.platform_audit_events e WHERE e.correlation_id=p_correlation_id)
 THEN
   RETURN QUERY SELECT t.id,t.slug,t.display_name,t.status,t.version_no
   FROM iam.platform_audit_events e JOIN iam.tenants t ON t.id=e.tenant_id
   WHERE e.correlation_id=p_correlation_id AND e.actor_principal_id=v_actor
     AND e.event_type='TENANT_CREATED';
   RETURN;
 END IF;
 INSERT INTO iam.tenants(slug,display_name,legal_name,status)
 VALUES (p_slug,p_display_name,p_legal_name,'ACTIVE') RETURNING id INTO v_tenant;
 SELECT r.result_code INTO v_provision
 FROM iam.internal_provision_tenant_system_roles(
   v_tenant,v_actor,'SYSTEM','Platform tenant creation',
   uuidv7()
 ) r;
 IF v_provision NOT IN ('APPLIED','NO_CHANGE','ROLES_ALREADY_PROVISIONED') THEN
   RAISE EXCEPTION 'tenant role provisioning failed';
 END IF;
 PERFORM pg_catalog.set_config('app.tenant_id',v_tenant::text,true);
 INSERT INTO iam.platform_audit_events(
   actor_principal_id,tenant_id,event_type,new_status,correlation_id
 ) VALUES (v_actor,v_tenant,'TENANT_CREATED','ACTIVE',p_correlation_id);
 RETURN QUERY SELECT t.id,t.slug,t.display_name,t.status,t.version_no
 FROM iam.tenants t WHERE t.id=v_tenant;
END $function$
"""

SET_TENANT_STATUS_SQL = r"""
CREATE FUNCTION iam.set_platform_tenant_status(
 p_session_token_digest bytea,p_tenant_id uuid,p_status text,p_expected_version bigint,
 p_correlation_id uuid
) RETURNS TABLE (tenant_id uuid,tenant_slug varchar(63),tenant_display_name varchar(200),
 tenant_status varchar(16),version_no bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_actor uuid; v_previous text;
BEGIN
 v_actor:=iam.resolve_platform_admin(p_session_token_digest);
 IF v_actor IS NULL OR p_correlation_id IS NULL OR p_status NOT IN ('ACTIVE','SUSPENDED')
 THEN RETURN; END IF;
 SELECT t.status INTO v_previous FROM iam.tenants t
 WHERE t.id=p_tenant_id AND t.version_no=p_expected_version FOR UPDATE;
 IF NOT FOUND OR v_previous='ARCHIVED' THEN RETURN; END IF;
 UPDATE iam.tenants SET status=p_status,version_no=version_no+1,
   updated_at=pg_catalog.clock_timestamp() WHERE id=p_tenant_id;
 PERFORM pg_catalog.set_config('app.tenant_id',p_tenant_id::text,true);
 INSERT INTO iam.platform_audit_events(
  actor_principal_id,tenant_id,event_type,previous_status,new_status,correlation_id
 ) VALUES (v_actor,p_tenant_id,'TENANT_STATUS_CHANGED',v_previous,p_status,p_correlation_id);
 RETURN QUERY SELECT t.id,t.slug,t.display_name,t.status,t.version_no
 FROM iam.tenants t WHERE t.id=p_tenant_id;
END $function$
"""

RECORD_ACTION_SQL = r"""
CREATE FUNCTION iam.record_platform_action(
 p_session_token_digest bytea,p_tenant_id uuid,p_subject_id uuid,p_event_type text,
 p_previous_status text,p_new_status text,p_correlation_id uuid
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog AS $function$
DECLARE v_actor uuid;
BEGIN
 v_actor:=iam.resolve_platform_admin(p_session_token_digest);
 IF v_actor IS NULL OR p_event_type NOT IN (
   'SOURCE_INSTANCE_CREATED','SOURCE_INSTANCE_STATUS_CHANGED'
 )
    OR p_correlation_id IS NULL THEN RETURN false; END IF;
 PERFORM pg_catalog.set_config('app.tenant_id',p_tenant_id::text,true);
 INSERT INTO iam.platform_audit_events(actor_principal_id,tenant_id,subject_id,event_type,
   previous_status,new_status,correlation_id)
 VALUES(v_actor,p_tenant_id,p_subject_id,p_event_type,p_previous_status,p_new_status,p_correlation_id);
 RETURN true;
END $function$
"""

LEGACY_LIST_ACCESSIBLE_SQL = r"""
CREATE OR REPLACE FUNCTION iam.list_accessible_tenants(p_session_token_digest bytea)
RETURNS TABLE (tenant_id uuid,tenant_slug varchar(63),tenant_display_name varchar(200))
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $function$
 SELECT t.id,t.slug,t.display_name
 FROM iam.auth_sessions s
 JOIN iam.principals p ON p.id=s.principal_id AND p.status='ACTIVE'
 JOIN iam.memberships m ON m.principal_id=p.id AND m.status='ACTIVE'
 JOIN iam.tenants t ON t.id=m.tenant_id AND t.status='ACTIVE'
 WHERE p_session_token_digest IS NOT NULL
   AND pg_catalog.octet_length(p_session_token_digest)=32
   AND s.session_token_digest=p_session_token_digest AND s.revoked_at IS NULL
   AND s.idle_expires_at>pg_catalog.statement_timestamp()
   AND s.absolute_expires_at>pg_catalog.statement_timestamp()
 ORDER BY t.slug,t.id
$function$
"""

LEGACY_BEGIN_ACCESS_SQL = r"""
CREATE OR REPLACE FUNCTION iam.begin_tenant_access(
 p_session_token_digest bytea,p_tenant_id uuid
) RETURNS TABLE (
 principal_id uuid,tenant_id uuid,tenant_slug varchar(63),tenant_display_name varchar(200),
 membership_id uuid,authorization_version bigint,capability_codes text[]
) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE
 v_now timestamptz; v_principal_id uuid; v_slug varchar(63); v_name varchar(200);
 v_membership uuid; v_version bigint; v_codes text[];
BEGIN
 PERFORM pg_catalog.set_config('app.tenant_id','',true);
 IF p_session_token_digest IS NULL OR pg_catalog.octet_length(p_session_token_digest)<>32
    OR p_tenant_id IS NULL THEN RETURN; END IF;
 v_now:=pg_catalog.clock_timestamp();
 SELECT p.id,t.slug,t.display_name,m.id INTO v_principal_id,v_slug,v_name,v_membership
 FROM iam.auth_sessions s JOIN iam.principals p ON p.id=s.principal_id AND p.status='ACTIVE'
 JOIN iam.memberships m ON m.principal_id=p.id AND m.tenant_id=p_tenant_id AND m.status='ACTIVE'
 JOIN iam.tenants t ON t.id=m.tenant_id AND t.status='ACTIVE'
 WHERE s.session_token_digest=p_session_token_digest AND s.revoked_at IS NULL
   AND s.idle_expires_at>v_now AND s.absolute_expires_at>v_now;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT r.authorization_version,r.capability_codes INTO v_version,v_codes
 FROM iam.internal_resolve_membership_capabilities(p_tenant_id,v_membership) r;
 IF NOT FOUND OR v_version IS NULL OR v_version<1 OR v_codes IS NULL THEN RETURN; END IF;
 PERFORM pg_catalog.set_config('app.tenant_id',p_tenant_id::text,true);
 RETURN QUERY SELECT v_principal_id,p_tenant_id,v_slug,v_name,v_membership,v_version,v_codes;
END $function$
"""


def _require(expected: str) -> None:
    if context.is_offline_mode():
        return
    user, current = (
        op.get_bind()
        .execute(sa.text("SELECT current_user,(SELECT version_num FROM alembic_version)"))
        .one()
    )
    if user != MIGRATOR_ROLE or current != expected:
        raise RuntimeError("0025 database precondition failed")


def _secure(signature: str) -> None:
    op.execute(f"ALTER FUNCTION {signature} OWNER TO {MIGRATOR_ROLE}")
    op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
    op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM {APP_ROLE}")
    op.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO {APP_ROLE}")


def upgrade() -> None:
    _require(str(down_revision))
    op.add_column(
        "principals",
        sa.Column("platform_role", sa.String(32), server_default="NONE", nullable=False),
        schema="iam",
    )
    op.create_check_constraint(
        "ck_principals_platform_role",
        "principals",
        "platform_role IN ('NONE','PLATFORM_ADMIN')",
        schema="iam",
    )
    op.create_table(
        "platform_audit_events",
        sa.Column("event_id", sa.UUID(), server_default=sa.text("uuidv7()"), nullable=False),
        sa.Column("actor_principal_id", sa.UUID(), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column("subject_id", sa.UUID()),
        sa.Column("event_type", sa.String(48), nullable=False),
        sa.Column("previous_status", sa.String(32)),
        sa.Column("new_status", sa.String(32)),
        sa.Column("correlation_id", sa.UUID(), nullable=False),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("event_id", name="pk_platform_audit_events"),
        sa.ForeignKeyConstraint(
            ["actor_principal_id"],
            ["iam.principals.id"],
            name="fk_platform_audit_events_actor_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_platform_audit_events_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("correlation_id", name="uq_platform_audit_events_correlation_id"),
        sa.CheckConstraint(
            "event_type IN ('PLATFORM_ADMIN_GRANTED','TENANT_ACCESSED',"
            "'TENANT_CREATED','TENANT_STATUS_CHANGED','SOURCE_INSTANCE_CREATED',"
            "'SOURCE_INSTANCE_STATUS_CHANGED')",
            name="ck_platform_audit_events_event_type",
        ),
        sa.CheckConstraint(
            "previous_status IS NULL OR char_length(btrim(previous_status)) BETWEEN 1 AND 32",
            name="ck_platform_audit_events_previous_status",
        ),
        sa.CheckConstraint(
            "new_status IS NULL OR char_length(btrim(new_status)) BETWEEN 1 AND 32",
            name="ck_platform_audit_events_new_status",
        ),
        schema="iam",
    )
    op.create_index(
        "ix_platform_audit_events_actor_occurred",
        "platform_audit_events",
        ["actor_principal_id", "occurred_at"],
        schema="iam",
    )
    op.create_index(
        "ix_platform_audit_events_tenant_occurred",
        "platform_audit_events",
        ["tenant_id", "occurred_at"],
        schema="iam",
    )
    op.execute("ALTER TABLE iam.platform_audit_events ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE iam.platform_audit_events FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY platform_audit_tenant_isolation ON iam.platform_audit_events "
        "USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),'')::uuid) "
        "WITH CHECK (tenant_id = "
        "NULLIF(current_setting('app.tenant_id',true),'')::uuid)"
    )
    op.execute(RESOLVE_PLATFORM_ADMIN_SQL)
    op.execute(LIST_ACCESSIBLE_SQL)
    op.execute(BEGIN_ACCESS_SQL)
    op.execute(LIST_PLATFORM_TENANTS_SQL)
    op.execute(CREATE_PLATFORM_TENANT_SQL)
    op.execute(SET_TENANT_STATUS_SQL)
    op.execute(RECORD_ACTION_SQL)
    for signature in (
        "iam.resolve_platform_admin(bytea)",
        "iam.list_accessible_tenants(bytea)",
        "iam.begin_tenant_access(bytea,uuid)",
        "iam.list_platform_tenants(bytea)",
        "iam.create_platform_tenant(bytea,text,text,text,uuid)",
        "iam.set_platform_tenant_status(bytea,uuid,text,bigint,uuid)",
        "iam.record_platform_action(bytea,uuid,uuid,text,text,text,uuid)",
    ):
        _secure(signature)
    op.execute(f"REVOKE ALL ON TABLE iam.platform_audit_events FROM {APP_ROLE}")


def downgrade() -> None:
    _require(revision)
    connection = op.get_bind()
    if not context.is_offline_mode():
        events, admins = connection.execute(
            sa.text(
                "SELECT (SELECT count(*) FROM iam.platform_audit_events),"
                "(SELECT count(*) FROM iam.principals WHERE platform_role<>'NONE')"
            )
        ).one()
        if events or admins:
            raise RuntimeError("0025 downgrade would discard platform authorization history")
    op.execute(LEGACY_LIST_ACCESSIBLE_SQL)
    op.execute(LEGACY_BEGIN_ACCESS_SQL)
    for signature in (
        "iam.record_platform_action(bytea,uuid,uuid,text,text,text,uuid)",
        "iam.set_platform_tenant_status(bytea,uuid,text,bigint,uuid)",
        "iam.create_platform_tenant(bytea,text,text,text,uuid)",
        "iam.list_platform_tenants(bytea)",
        "iam.resolve_platform_admin(bytea)",
    ):
        op.execute(f"DROP FUNCTION {signature}")
    _secure("iam.list_accessible_tenants(bytea)")
    _secure("iam.begin_tenant_access(bytea,uuid)")
    op.execute("DROP POLICY platform_audit_tenant_isolation ON iam.platform_audit_events")
    op.drop_index(
        "ix_platform_audit_events_tenant_occurred", table_name="platform_audit_events", schema="iam"
    )
    op.drop_index(
        "ix_platform_audit_events_actor_occurred", table_name="platform_audit_events", schema="iam"
    )
    op.drop_table("platform_audit_events", schema="iam")
    op.drop_constraint("ck_principals_platform_role", "principals", schema="iam", type_="check")
    op.drop_column("principals", "platform_role", schema="iam")
