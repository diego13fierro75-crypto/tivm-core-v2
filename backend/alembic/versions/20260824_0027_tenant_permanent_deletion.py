# ruff: noqa: E501
"""Eliminación permanente, explícita e idempotente de tenants.

Revision ID: 20260824_0027
Revises: 20260823_0026
Create Date: 2026-08-24 10:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import context, op

revision: str = "20260824_0027"
down_revision: str | Sequence[str] | None = "20260823_0026"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "tivm_core_app"
MIGRATOR_ROLE = "tivm_core_migrator"

EVENT_TYPE_CONSTRAINT = "ck_platform_audit_events_event_type"
EVENT_SCOPE_CONSTRAINT = "ck_platform_audit_events_scope_matches_event_type"
EVENT_DETAILS_CONSTRAINT = "ck_platform_audit_events_details"

COUNT_FUNCTION_SQL = r"""
CREATE FUNCTION iam.internal_tenant_deletion_counts(p_tenant_id uuid)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $function$
 SELECT pg_catalog.jsonb_build_object(
  'asset.asset_command_receipts',(SELECT pg_catalog.count(*) FROM asset.asset_command_receipts WHERE tenant_id=p_tenant_id),
  'asset.asset_events',(SELECT pg_catalog.count(*) FROM asset.asset_events WHERE tenant_id=p_tenant_id),
  'asset.asset_identifiers',(SELECT pg_catalog.count(*) FROM asset.asset_identifiers WHERE tenant_id=p_tenant_id),
  'asset.assets',(SELECT pg_catalog.count(*) FROM asset.assets WHERE tenant_id=p_tenant_id),
  'detection.observations',(SELECT pg_catalog.count(*) FROM detection.observations WHERE tenant_id=p_tenant_id),
  'finding.command_receipts',(SELECT pg_catalog.count(*) FROM finding.command_receipts WHERE tenant_id=p_tenant_id),
  'finding.finding_events',(SELECT pg_catalog.count(*) FROM finding.finding_events WHERE tenant_id=p_tenant_id),
  'finding.finding_references',(SELECT pg_catalog.count(*) FROM finding.finding_references WHERE tenant_id=p_tenant_id),
  'finding.findings',(SELECT pg_catalog.count(*) FROM finding.findings WHERE tenant_id=p_tenant_id),
  'iam.authorization_events',(SELECT pg_catalog.count(*) FROM iam.authorization_events WHERE tenant_id=p_tenant_id),
  'iam.authorization_role_events',(SELECT pg_catalog.count(*) FROM iam.authorization_role_events WHERE tenant_id=p_tenant_id),
  'iam.membership_roles',(SELECT pg_catalog.count(*) FROM iam.membership_roles WHERE tenant_id=p_tenant_id),
  'iam.memberships',(SELECT pg_catalog.count(*) FROM iam.memberships WHERE tenant_id=p_tenant_id),
  'iam.platform_audit_events',(SELECT pg_catalog.count(*) FROM iam.platform_audit_events WHERE tenant_id=p_tenant_id),
  'iam.tenant_role_capabilities',(SELECT pg_catalog.count(*) FROM iam.tenant_role_capabilities WHERE tenant_id=p_tenant_id),
  'iam.tenant_roles',(SELECT pg_catalog.count(*) FROM iam.tenant_roles WHERE tenant_id=p_tenant_id),
  'ingestion.command_receipts',(SELECT pg_catalog.count(*) FROM ingestion.command_receipts WHERE tenant_id=p_tenant_id),
  'ingestion.events',(SELECT pg_catalog.count(*) FROM ingestion.events WHERE tenant_id=p_tenant_id),
  'ingestion.historical_comparison_records',(SELECT pg_catalog.count(*) FROM ingestion.historical_comparison_records WHERE tenant_id=p_tenant_id),
  'ingestion.historical_comparisons',(SELECT pg_catalog.count(*) FROM ingestion.historical_comparisons WHERE tenant_id=p_tenant_id),
  'ingestion.import_acts',(SELECT pg_catalog.count(*) FROM ingestion.import_acts WHERE tenant_id=p_tenant_id),
  'ingestion.import_approvals',(SELECT pg_catalog.count(*) FROM ingestion.import_approvals WHERE tenant_id=p_tenant_id),
  'ingestion.import_batches',(SELECT pg_catalog.count(*) FROM ingestion.import_batches WHERE tenant_id=p_tenant_id),
  'ingestion.import_reconciliations',(SELECT pg_catalog.count(*) FROM ingestion.import_reconciliations WHERE tenant_id=p_tenant_id),
  'ingestion.ingestion_artifacts',(SELECT pg_catalog.count(*) FROM ingestion.ingestion_artifacts WHERE tenant_id=p_tenant_id),
  'ingestion.parser_runs',(SELECT pg_catalog.count(*) FROM ingestion.parser_runs WHERE tenant_id=p_tenant_id),
  'ingestion.profile_fields',(SELECT pg_catalog.count(*) FROM ingestion.profile_fields WHERE tenant_id=p_tenant_id),
  'ingestion.profile_runs',(SELECT pg_catalog.count(*) FROM ingestion.profile_runs WHERE tenant_id=p_tenant_id),
  'ingestion.staging_issues',(SELECT pg_catalog.count(*) FROM ingestion.staging_issues WHERE tenant_id=p_tenant_id),
  'ingestion.staging_records',(SELECT pg_catalog.count(*) FROM ingestion.staging_records WHERE tenant_id=p_tenant_id),
  'ingestion.technical_snapshots',(SELECT pg_catalog.count(*) FROM ingestion.technical_snapshots WHERE tenant_id=p_tenant_id),
  'source.source_instances',(SELECT pg_catalog.count(*) FROM source.source_instances WHERE tenant_id=p_tenant_id),
  'source.tenant_mapping_versions',(SELECT pg_catalog.count(*) FROM source.tenant_mapping_versions WHERE tenant_id=p_tenant_id)
 )
$function$
"""

PREVIEW_FUNCTION_SQL = r"""
CREATE FUNCTION iam.preview_platform_tenant_deletion(
 p_session_token_digest bytea,p_tenant_id uuid
) RETURNS TABLE(
 tenant_id uuid,tenant_slug varchar(63),tenant_display_name varchar(200),
 tenant_status varchar(16),counts jsonb,active_imports bigint
) LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $function$
 SELECT t.id,t.slug,t.display_name,t.status,
  iam.internal_tenant_deletion_counts(t.id),
  (SELECT pg_catalog.count(*) FROM ingestion.import_batches b
   WHERE b.tenant_id=t.id AND b.state NOT IN (
    'COMPLETED','COMPLETED_WITH_QUARANTINE','FAILED_BEFORE_PUBLISH','CANCELLED_BEFORE_PUBLISH'
   ))
 FROM iam.tenants t
 WHERE t.id=p_tenant_id
   AND iam.resolve_platform_admin(p_session_token_digest) IS NOT NULL
$function$
"""

DELETE_FUNCTION_SQL = r"""
CREATE FUNCTION iam.delete_platform_tenant(
 p_session_token_digest bytea,p_tenant_id uuid,p_confirmation_text text,
 p_reason text,p_correlation_id uuid
) RETURNS TABLE(
 operation_status varchar(16),tenant_id uuid,tenant_slug varchar(63),
 tenant_display_name varchar(200),counts jsonb,
 artifact_references text[],import_act_references text[]
) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE
 v_actor uuid; v_slug varchar(63); v_name varchar(200); v_previous_status varchar(16);
 v_counts jsonb; v_active bigint; v_artifacts text[]; v_acts text[];
 v_operation iam.tenant_deletion_operations%ROWTYPE;
BEGIN
 v_actor:=iam.resolve_platform_admin(p_session_token_digest);
 IF v_actor IS NULL OR p_tenant_id IS NULL OR p_correlation_id IS NULL THEN RETURN; END IF;
 IF p_reason IS NULL OR pg_catalog.char_length(pg_catalog.btrim(p_reason)) NOT BETWEEN 3 AND 1000
 THEN RAISE EXCEPTION 'invalid tenant deletion reason' USING ERRCODE='22023'; END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(
  pg_catalog.hashtextextended('tenant-deletion:'||p_correlation_id::text,0)
 );
 SELECT * INTO v_operation FROM iam.tenant_deletion_operations
 WHERE correlation_id=p_correlation_id FOR UPDATE;
 IF FOUND THEN
  IF v_operation.actor_principal_id<>v_actor OR v_operation.tenant_id<>p_tenant_id
    OR p_confirmation_text IS DISTINCT FROM v_operation.tenant_slug
    OR pg_catalog.btrim(p_reason) IS DISTINCT FROM v_operation.reason
  THEN RAISE EXCEPTION 'tenant deletion correlation conflict' USING ERRCODE='23000'; END IF;
  RETURN QUERY SELECT v_operation.status,v_operation.tenant_id,v_operation.tenant_slug,
   v_operation.tenant_display_name,v_operation.counts,v_operation.artifact_references,
   v_operation.import_act_references;
  RETURN;
 END IF;
 IF EXISTS(SELECT 1 FROM iam.platform_audit_events WHERE correlation_id=p_correlation_id)
 THEN RAISE EXCEPTION 'tenant deletion correlation conflict' USING ERRCODE='23000'; END IF;

 SELECT t.slug,t.display_name,t.status INTO v_slug,v_name,v_previous_status
 FROM iam.tenants t WHERE t.id=p_tenant_id FOR UPDATE;
 IF NOT FOUND THEN RETURN; END IF;
 IF p_confirmation_text IS DISTINCT FROM v_slug
 THEN RAISE EXCEPTION 'tenant deletion confirmation mismatch' USING ERRCODE='22023'; END IF;
 SELECT pg_catalog.count(*) INTO v_active FROM ingestion.import_batches b
 WHERE b.tenant_id=p_tenant_id AND b.state NOT IN (
  'COMPLETED','COMPLETED_WITH_QUARANTINE','FAILED_BEFORE_PUBLISH','CANCELLED_BEFORE_PUBLISH'
 );
 IF v_active<>0 THEN
  RAISE EXCEPTION 'tenant has active imports' USING ERRCODE='55000';
 END IF;
 v_counts:=iam.internal_tenant_deletion_counts(p_tenant_id);
 SELECT coalesce(
  pg_catalog.array_agg(a.storage_reference::text ORDER BY a.id),ARRAY[]::text[]
 )
 INTO v_artifacts FROM ingestion.ingestion_artifacts a WHERE a.tenant_id=p_tenant_id;
 SELECT coalesce(
  pg_catalog.array_agg(a.storage_reference::text ORDER BY a.id),ARRAY[]::text[]
 )
 INTO v_acts FROM ingestion.import_acts a WHERE a.tenant_id=p_tenant_id;

 INSERT INTO iam.tenant_deletion_operations(
  correlation_id,actor_principal_id,tenant_id,tenant_slug,tenant_display_name,reason,
  counts,artifact_references,import_act_references,status
 ) VALUES(
  p_correlation_id,v_actor,p_tenant_id,v_slug,v_name,pg_catalog.btrim(p_reason),
  v_counts,v_artifacts,v_acts,'DELETING'
 );
 PERFORM pg_catalog.set_config('app.tenant_id',p_tenant_id::text,true);
 PERFORM pg_catalog.set_config('app.tenant_deletion_correlation',p_correlation_id::text,true);

 DELETE FROM ingestion.import_acts AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM ingestion.import_reconciliations AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM ingestion.import_approvals AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM ingestion.historical_comparison_records AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM finding.finding_events AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM ingestion.historical_comparisons AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM ingestion.events AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM detection.observations AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM ingestion.technical_snapshots AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM ingestion.staging_issues AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM ingestion.profile_fields AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM ingestion.command_receipts AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM ingestion.staging_records AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM ingestion.profile_runs AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM ingestion.parser_runs AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM ingestion.import_batches AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM ingestion.ingestion_artifacts AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM iam.authorization_role_events AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM finding.finding_references AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM finding.command_receipts AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM asset.asset_events AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM source.tenant_mapping_versions AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM source.source_instances AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM iam.tenant_role_capabilities AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM iam.membership_roles AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM iam.authorization_events AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM finding.findings AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM asset.asset_identifiers AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM asset.asset_command_receipts AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM iam.tenant_roles AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM iam.platform_audit_events AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM iam.memberships AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM asset.assets AS target WHERE target.tenant_id=p_tenant_id;
 DELETE FROM iam.tenants WHERE id=p_tenant_id;

 UPDATE iam.tenant_deletion_operations SET status='DB_DELETED',database_deleted_at=pg_catalog.clock_timestamp()
 WHERE correlation_id=p_correlation_id;
 INSERT INTO iam.platform_audit_events(
  actor_principal_id,tenant_id,subject_id,event_type,previous_status,new_status,
  details,correlation_id
 ) VALUES(
  v_actor,NULL,p_tenant_id,'TENANT_DELETED',v_previous_status,'DELETED',
  pg_catalog.jsonb_build_object(
   'tenant_slug',v_slug,'tenant_display_name',v_name,'reason',pg_catalog.btrim(p_reason),
   'counts',v_counts,'original_artifacts',pg_catalog.cardinality(v_artifacts),
   'import_acts',pg_catalog.cardinality(v_acts)
  ),p_correlation_id
 );
 SELECT * INTO v_operation FROM iam.tenant_deletion_operations
 WHERE correlation_id=p_correlation_id;
 RETURN QUERY SELECT v_operation.status,v_operation.tenant_id,v_operation.tenant_slug,
  v_operation.tenant_display_name,v_operation.counts,v_operation.artifact_references,
  v_operation.import_act_references;
END
$function$
"""

FINALIZE_FUNCTION_SQL = r"""
CREATE FUNCTION iam.complete_platform_tenant_deletion(
 p_session_token_digest bytea,p_correlation_id uuid
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog AS $function$
DECLARE v_actor uuid; v_operation iam.tenant_deletion_operations%ROWTYPE;
BEGIN
 v_actor:=iam.resolve_platform_admin(p_session_token_digest);
 IF v_actor IS NULL OR p_correlation_id IS NULL THEN RETURN false; END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(
  pg_catalog.hashtextextended('tenant-deletion:'||p_correlation_id::text,0)
 );
 SELECT * INTO v_operation FROM iam.tenant_deletion_operations
 WHERE correlation_id=p_correlation_id FOR UPDATE;
 IF NOT FOUND OR v_operation.actor_principal_id<>v_actor THEN RETURN false; END IF;
 IF v_operation.status='COMPLETED' THEN RETURN true; END IF;
 IF v_operation.status<>'DB_DELETED' THEN RETURN false; END IF;
 UPDATE iam.tenant_deletion_operations
 SET status='COMPLETED',completed_at=pg_catalog.clock_timestamp()
 WHERE correlation_id=p_correlation_id;
 RETURN true;
END
$function$
"""

CONTROLLED_ASSET_TRIGGER_SQL = r"""
CREATE OR REPLACE FUNCTION asset.reject_append_only_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $function$
BEGIN
 IF TG_OP='DELETE' AND EXISTS(
  SELECT 1 FROM iam.tenant_deletion_operations o
  WHERE o.correlation_id=NULLIF(pg_catalog.current_setting('app.tenant_deletion_correlation',true),'')::uuid
    AND o.tenant_id=OLD.tenant_id AND o.status='DELETING'
 ) THEN RETURN OLD; END IF;
 RAISE EXCEPTION 'asset ledger is append-only' USING ERRCODE='23000';
END
$function$
"""

CONTROLLED_FINDING_TRIGGER_SQL = r"""
CREATE OR REPLACE FUNCTION finding.reject_append_only_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $function$
BEGIN
 IF TG_OP='DELETE' AND EXISTS(
  SELECT 1 FROM iam.tenant_deletion_operations o
  WHERE o.correlation_id=NULLIF(pg_catalog.current_setting('app.tenant_deletion_correlation',true),'')::uuid
    AND o.tenant_id=OLD.tenant_id AND o.status='DELETING'
 ) THEN RETURN OLD; END IF;
 RAISE EXCEPTION 'vulnerability ledger is append-only' USING ERRCODE='23000';
END
$function$
"""

CONTROLLED_INGESTION_TRIGGER_SQL = r"""
CREATE OR REPLACE FUNCTION ingestion.reject_append_only_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $function$
BEGIN
 IF TG_OP='DELETE' AND EXISTS(
  SELECT 1 FROM iam.tenant_deletion_operations o
  WHERE o.correlation_id=NULLIF(pg_catalog.current_setting('app.tenant_deletion_correlation',true),'')::uuid
    AND o.tenant_id=OLD.tenant_id AND o.status='DELETING'
 ) THEN RETURN OLD; END IF;
 RAISE EXCEPTION 'ingestion ledger is append-only' USING ERRCODE='23000';
END
$function$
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
        raise RuntimeError("0027 database precondition failed")


def _secure(signature: str, *, app_execute: bool) -> None:
    op.execute(f"ALTER FUNCTION {signature} OWNER TO {MIGRATOR_ROLE}")
    op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC,{APP_ROLE}")
    if app_execute:
        op.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO {APP_ROLE}")


def upgrade() -> None:
    _require(str(down_revision))
    op.drop_constraint(
        op.f(EVENT_SCOPE_CONSTRAINT),
        "platform_audit_events",
        schema="iam",
        type_="check",
    )
    op.drop_constraint(EVENT_TYPE_CONSTRAINT, "platform_audit_events", schema="iam", type_="check")
    op.add_column(
        "platform_audit_events",
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text())),
        schema="iam",
    )
    op.create_check_constraint(
        "event_type",
        "platform_audit_events",
        "event_type IN ('PLATFORM_ADMIN_GRANTED','TENANT_ACCESSED','TENANT_CREATED',"
        "'TENANT_STATUS_CHANGED','SOURCE_INSTANCE_CREATED','SOURCE_INSTANCE_STATUS_CHANGED',"
        "'TENANT_DELETED')",
        schema="iam",
    )
    op.create_check_constraint(
        "scope_matches_event_type",
        "platform_audit_events",
        "(event_type IN ('PLATFORM_ADMIN_GRANTED','TENANT_DELETED') AND tenant_id IS NULL) OR "
        "(event_type NOT IN ('PLATFORM_ADMIN_GRANTED','TENANT_DELETED') AND tenant_id IS NOT NULL)",
        schema="iam",
    )
    op.create_check_constraint(
        "details",
        "platform_audit_events",
        "(event_type='TENANT_DELETED' AND subject_id IS NOT NULL AND previous_status IS NOT NULL "
        "AND new_status='DELETED' AND jsonb_typeof(details)='object' "
        "AND octet_length(details::text)<=65536) OR "
        "(event_type<>'TENANT_DELETED' AND details IS NULL)",
        schema="iam",
    )
    op.create_table(
        "tenant_deletion_operations",
        sa.Column("correlation_id", sa.UUID(), nullable=False),
        sa.Column("actor_principal_id", sa.UUID(), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column("tenant_slug", sa.String(63), nullable=False),
        sa.Column("tenant_display_name", sa.String(200), nullable=False),
        sa.Column("reason", sa.String(1000), nullable=False),
        sa.Column("counts", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("artifact_references", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("import_act_references", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column("database_deleted_at", sa.DateTime(timezone=True)),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.PrimaryKeyConstraint("correlation_id", name="pk_tenant_deletion_operations"),
        sa.ForeignKeyConstraint(
            ["actor_principal_id"],
            ["iam.principals.id"],
            name="fk_tenant_deletion_operations_actor_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "char_length(tenant_slug) BETWEEN 3 AND 63 AND char_length(btrim(tenant_display_name)) "
            "BETWEEN 1 AND 200 AND char_length(btrim(reason)) BETWEEN 3 AND 1000",
            name="text",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(counts)='object' AND octet_length(counts::text)<=65536",
            name="counts",
        ),
        sa.CheckConstraint(
            "status IN ('DELETING','DB_DELETED','COMPLETED')",
            name="status",
        ),
        sa.CheckConstraint(
            "(status='DELETING' AND database_deleted_at IS NULL AND completed_at IS NULL) OR "
            "(status='DB_DELETED' AND database_deleted_at IS NOT NULL AND completed_at IS NULL) OR "
            "(status='COMPLETED' AND database_deleted_at IS NOT NULL AND completed_at IS NOT NULL)",
            name="lifecycle",
        ),
        schema="iam",
    )
    op.create_index(
        "ix_tenant_deletion_operations_tenant",
        "tenant_deletion_operations",
        ["tenant_id", "created_at"],
        schema="iam",
    )
    op.execute("ALTER TABLE iam.tenant_deletion_operations OWNER TO tivm_core_migrator")
    op.execute("ALTER TABLE iam.tenant_deletion_operations ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE iam.tenant_deletion_operations FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY tenant_deletion_operations_migrator ON iam.tenant_deletion_operations "
        "FOR ALL TO tivm_core_migrator USING (true) WITH CHECK (true)"
    )
    op.execute("REVOKE ALL ON TABLE iam.tenant_deletion_operations FROM PUBLIC,tivm_core_app")

    op.execute(COUNT_FUNCTION_SQL)
    op.execute(PREVIEW_FUNCTION_SQL)
    op.execute(DELETE_FUNCTION_SQL)
    op.execute(FINALIZE_FUNCTION_SQL)
    for signature, app_execute in (
        ("iam.internal_tenant_deletion_counts(uuid)", False),
        ("iam.preview_platform_tenant_deletion(bytea,uuid)", True),
        ("iam.delete_platform_tenant(bytea,uuid,text,text,uuid)", True),
        ("iam.complete_platform_tenant_deletion(bytea,uuid)", True),
    ):
        _secure(signature, app_execute=app_execute)
    op.execute(CONTROLLED_ASSET_TRIGGER_SQL)
    op.execute(CONTROLLED_FINDING_TRIGGER_SQL)
    op.execute(CONTROLLED_INGESTION_TRIGGER_SQL)


def downgrade() -> None:
    _require(revision)
    if not context.is_offline_mode():
        operations, events = (
            op.get_bind()
            .execute(
                sa.text(
                    "SELECT (SELECT count(*) FROM iam.tenant_deletion_operations),"
                    "(SELECT count(*) FROM iam.platform_audit_events WHERE event_type='TENANT_DELETED')"
                )
            )
            .one()
        )
        if operations or events:
            raise RuntimeError("0027 downgrade cannot restore permanently deleted tenant data")
    op.execute(
        "CREATE OR REPLACE FUNCTION asset.reject_append_only_mutation() RETURNS trigger "
        "LANGUAGE plpgsql SET search_path=pg_catalog AS $f$ BEGIN "
        "RAISE EXCEPTION 'asset ledger is append-only' USING ERRCODE='23000'; END $f$"
    )
    op.execute(
        "CREATE OR REPLACE FUNCTION finding.reject_append_only_mutation() RETURNS trigger "
        "LANGUAGE plpgsql SET search_path=pg_catalog AS $f$ BEGIN "
        "RAISE EXCEPTION 'vulnerability ledger is append-only' USING ERRCODE='23000'; END $f$"
    )
    op.execute(
        "CREATE OR REPLACE FUNCTION ingestion.reject_append_only_mutation() RETURNS trigger "
        "LANGUAGE plpgsql SET search_path=pg_catalog AS $f$ BEGIN "
        "RAISE EXCEPTION 'ingestion ledger is append-only' USING ERRCODE='23000'; END $f$"
    )
    for signature in (
        "iam.complete_platform_tenant_deletion(bytea,uuid)",
        "iam.delete_platform_tenant(bytea,uuid,text,text,uuid)",
        "iam.preview_platform_tenant_deletion(bytea,uuid)",
        "iam.internal_tenant_deletion_counts(uuid)",
    ):
        op.execute(f"DROP FUNCTION {signature}")
    op.execute("DROP POLICY tenant_deletion_operations_migrator ON iam.tenant_deletion_operations")
    op.drop_index(
        "ix_tenant_deletion_operations_tenant",
        table_name="tenant_deletion_operations",
        schema="iam",
    )
    op.drop_table("tenant_deletion_operations", schema="iam")
    op.drop_constraint(
        op.f(EVENT_DETAILS_CONSTRAINT),
        "platform_audit_events",
        schema="iam",
        type_="check",
    )
    op.drop_constraint(
        op.f(EVENT_SCOPE_CONSTRAINT),
        "platform_audit_events",
        schema="iam",
        type_="check",
    )
    op.drop_constraint(
        op.f(EVENT_TYPE_CONSTRAINT),
        "platform_audit_events",
        schema="iam",
        type_="check",
    )
    op.drop_column("platform_audit_events", "details", schema="iam")
    op.create_check_constraint(
        "event_type",
        "platform_audit_events",
        "event_type IN ('PLATFORM_ADMIN_GRANTED','TENANT_ACCESSED','TENANT_CREATED',"
        "'TENANT_STATUS_CHANGED','SOURCE_INSTANCE_CREATED','SOURCE_INSTANCE_STATUS_CHANGED')",
        schema="iam",
    )
    op.create_check_constraint(
        "scope_matches_event_type",
        "platform_audit_events",
        "(event_type='PLATFORM_ADMIN_GRANTED' AND tenant_id IS NULL) OR "
        "(event_type<>'PLATFORM_ADMIN_GRANTED' AND tenant_id IS NOT NULL)",
        schema="iam",
    )
