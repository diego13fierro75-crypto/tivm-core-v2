# ruff: noqa: E501
"""Añade autorización global explícita de plataforma.

Revision ID: 20260828_0031
Revises: 20260828_0030
Create Date: 2026-08-28 18:00:00
"""

import importlib.util
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType

from alembic import op

revision: str = "20260828_0031"
down_revision: str | Sequence[str] | None = "20260828_0030"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "tivm_core_app"
MIGRATOR_ROLE = "tivm_core_migrator"

PLATFORM_AUTHORIZATION_ID = "14a70603-0124-5b18-b98e-f0f981aaea44"
CLASSIFICATION_RULES_ID = "e9f72ed1-462b-5406-9a3f-4df5fbb0f8ae"

# Contrato estable: 0x5449564D ("TIVM"), 0x474C4F42 ("GLOB").
ADMIN_LOCK_SQL = "PERFORM pg_catalog.pg_advisory_xact_lock(1414092365,1196183362);"

TENANT_CODES = (
    "tenant.memberships.read",
    "tenant.memberships.invite",
    "tenant.memberships.activate",
    "tenant.memberships.suspend",
    "tenant.memberships.revoke",
    "tenant.memberships.reinvite",
    "tenant.roles.read",
    "tenant.roles.assign",
    "tenant.roles.revoke",
    "tenant.authorization.audit.read",
    "tenant.owners.manage",
    "assets.read",
    "assets.manage",
    "assets.classify",
    "vulnerabilities.read",
    "vulnerabilities.evidence.read",
    "imports.read",
    "imports.upload",
    "imports.original.download",
    "imports.mapping.manage",
    "imports.publish",
    "imports.reconcile",
)
PLATFORM_CODES = ("platform.authorization.manage", "imports.classification_rules.manage")


def _catalog(values: tuple[str, ...]) -> str:
    return ",".join(f"'{value}'" for value in values)


def _profiling_revision() -> ModuleType:
    path = Path(__file__).with_name("20260817_0021_import_profiling_foundation.py")
    spec = importlib.util.spec_from_file_location("tivm_core_alembic_0021_for_0031", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("0031 cannot load the canonical tenant authorization contract")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _tenant_role_functions(*, platform_aware: bool) -> tuple[str, ...]:
    definitions = tuple(
        sql for _signature, sql in _profiling_revision()._affected_functions(upgraded=True)
    )
    if not platform_aware:
        return definitions
    result: list[str] = []
    for definition in definitions:
        definition = definition.replace(
            "FROM iam.capabilities AS counted_capability) <> 22",
            "FROM iam.capabilities AS counted_capability WHERE counted_capability.scope='TENANT') <> 22",
        ).replace(
            "FROM iam.capabilities AS stored_capability\n         WHERE (",
            "FROM iam.capabilities AS stored_capability\n         WHERE stored_capability.scope='TENANT' AND (",
        )
        definition = definition.replace(
            "SELECT v_owner AS role_id, code FROM iam.capabilities\n        UNION ALL",
            "SELECT v_owner AS role_id, code FROM iam.capabilities WHERE scope='TENANT'\n        UNION ALL",
        ).replace(
            "SELECT v_admin, code FROM iam.capabilities WHERE code <> 'tenant.owners.manage'",
            "SELECT v_admin, code FROM iam.capabilities WHERE scope='TENANT' AND code <> 'tenant.owners.manage'",
        )
        result.append(definition)
    return tuple(result)


BEGIN_TENANT_ACCESS = r"""
CREATE OR REPLACE FUNCTION iam.begin_tenant_access(p_session_token_digest bytea,p_tenant_id uuid)
RETURNS TABLE(principal_id uuid,tenant_id uuid,tenant_slug varchar(63),tenant_display_name varchar(200),
 membership_id uuid,authorization_version bigint,capability_codes text[])
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_now timestamptz; v_principal_id uuid; v_platform_role text; v_principal_version bigint;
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
   FROM iam.capabilities c WHERE c.status='ACTIVE' AND c.scope='TENANT';
   v_authorization_version:=v_principal_version;
 ELSE
   SELECT m.id INTO v_membership_id FROM iam.memberships m
   WHERE m.principal_id=v_principal_id AND m.tenant_id=p_tenant_id AND m.status='ACTIVE';
   IF NOT FOUND THEN RETURN; END IF;
   SELECT r.authorization_version,r.capability_codes INTO v_authorization_version,v_codes
   FROM iam.internal_resolve_membership_capabilities(p_tenant_id,v_membership_id) r;
   IF NOT FOUND THEN RETURN; END IF;
 END IF;
 IF v_authorization_version IS NULL OR v_authorization_version<1 OR v_codes IS NULL THEN RETURN; END IF;
 PERFORM pg_catalog.set_config('app.tenant_id',p_tenant_id::text,true);
 IF v_platform_role='PLATFORM_ADMIN' THEN
   INSERT INTO iam.platform_audit_events(actor_principal_id,tenant_id,event_type,correlation_id)
   VALUES(v_principal_id,p_tenant_id,'TENANT_ACCESSED',uuidv7());
 END IF;
 RETURN QUERY SELECT v_principal_id,p_tenant_id,v_tenant_slug,v_tenant_name,
   v_membership_id,v_authorization_version,v_codes;
END $function$
"""


def upgrade() -> None:
    op.execute("LOCK TABLE iam.capabilities,iam.tenant_role_capabilities IN ACCESS EXCLUSIVE MODE")
    op.execute("ALTER TABLE iam.capabilities DROP CONSTRAINT ck_capabilities_scope")
    op.execute("ALTER TABLE iam.capabilities DROP CONSTRAINT ck_capabilities_code_catalog")
    op.execute(
        "ALTER TABLE iam.capabilities ADD CONSTRAINT ck_capabilities_scope CHECK ((scope IN ('TENANT','PLATFORM')) IS TRUE)"
    )
    op.execute(
        "ALTER TABLE iam.capabilities ADD CONSTRAINT ck_capabilities_code_catalog CHECK "
        f"((code IN ({_catalog(TENANT_CODES + PLATFORM_CODES)})) IS TRUE)"
    )
    op.execute(
        "ALTER TABLE iam.capabilities ADD CONSTRAINT uq_capabilities_id_scope UNIQUE(id,scope)"
    )
    op.execute(
        "ALTER TABLE iam.tenant_role_capabilities ADD COLUMN capability_scope varchar(16) NOT NULL DEFAULT 'TENANT'"
    )
    op.execute(
        "ALTER TABLE iam.tenant_role_capabilities ADD CONSTRAINT ck_tenant_role_capabilities_capability_scope CHECK (capability_scope='TENANT')"
    )
    op.execute(
        "ALTER TABLE iam.tenant_role_capabilities DROP CONSTRAINT fk_tenant_role_caps_capability_capabilities"
    )
    op.execute(
        "ALTER TABLE iam.tenant_role_capabilities ADD CONSTRAINT fk_tenant_role_caps_capability_capabilities FOREIGN KEY(capability_id,capability_scope) REFERENCES iam.capabilities(id,scope) ON DELETE RESTRICT"
    )
    op.execute(
        "INSERT INTO iam.capabilities(id,code,description,scope,is_system,status,version_no) VALUES "
        f"('{PLATFORM_AUTHORIZATION_ID}','platform.authorization.manage','Administra concesiones globales de plataforma','PLATFORM',true,'ACTIVE',1),"
        f"('{CLASSIFICATION_RULES_ID}','imports.classification_rules.manage','Administra reglas universales de clasificación','PLATFORM',true,'ACTIVE',1)"
    )
    for definition in _tenant_role_functions(platform_aware=True):
        op.execute(definition)

    op.execute(r"""
CREATE TABLE iam.principal_platform_capabilities(
 id uuid DEFAULT uuidv7() NOT NULL,
 principal_id uuid NOT NULL,
 capability_id uuid NOT NULL,
 capability_scope varchar(16) DEFAULT 'PLATFORM' NOT NULL,
 status varchar(16) DEFAULT 'ACTIVE' NOT NULL,
 version_no bigint DEFAULT 1 NOT NULL,
 grant_actor_kind varchar(16) NOT NULL,
 granted_by_principal_id uuid,
 grant_system_authority varchar(32),
 granted_at timestamptz DEFAULT pg_catalog.clock_timestamp() NOT NULL,
 grant_reason text NOT NULL,
 grant_correlation_id uuid NOT NULL,
 revoke_actor_kind varchar(16),
 revoked_by_principal_id uuid,
 revoke_system_authority varchar(32),
 revoked_at timestamptz,
 revoke_reason text,
 revoke_correlation_id uuid,
 CONSTRAINT pk_principal_platform_capabilities PRIMARY KEY(id),
 CONSTRAINT fk_platform_capability_principal FOREIGN KEY(principal_id) REFERENCES iam.principals(id) ON DELETE RESTRICT,
 CONSTRAINT fk_platform_capability_catalog FOREIGN KEY(capability_id,capability_scope) REFERENCES iam.capabilities(id,scope) ON DELETE RESTRICT,
 CONSTRAINT fk_platform_capability_granted_by FOREIGN KEY(granted_by_principal_id) REFERENCES iam.principals(id) ON DELETE RESTRICT,
 CONSTRAINT fk_platform_capability_revoked_by FOREIGN KEY(revoked_by_principal_id) REFERENCES iam.principals(id) ON DELETE RESTRICT,
 CONSTRAINT ck_principal_platform_capabilities_scope CHECK(capability_scope='PLATFORM'),
 CONSTRAINT ck_principal_platform_capabilities_status CHECK(status IN ('ACTIVE','REVOKED')),
 CONSTRAINT ck_principal_platform_capabilities_version CHECK(version_no>=1),
 CONSTRAINT ck_principal_platform_capabilities_grant_actor CHECK(
   (grant_actor_kind='HUMAN' AND granted_by_principal_id IS NOT NULL AND grant_system_authority IS NULL) OR
   (grant_actor_kind='SYSTEM' AND granted_by_principal_id IS NULL AND grant_system_authority='DEPLOYMENT_MIGRATOR')),
 CONSTRAINT ck_principal_platform_capabilities_revoke_state CHECK(
   (status='ACTIVE' AND revoke_actor_kind IS NULL AND revoked_by_principal_id IS NULL AND revoke_system_authority IS NULL AND revoked_at IS NULL AND revoke_reason IS NULL AND revoke_correlation_id IS NULL) OR
   (status='REVOKED' AND revoked_at IS NOT NULL AND revoke_reason IS NOT NULL AND revoke_correlation_id IS NOT NULL AND
    ((revoke_actor_kind='HUMAN' AND revoked_by_principal_id IS NOT NULL AND revoke_system_authority IS NULL) OR
     (revoke_actor_kind='SYSTEM' AND revoked_by_principal_id IS NULL AND revoke_system_authority='DEPLOYMENT_MIGRATOR')))),
 CONSTRAINT ck_principal_platform_capabilities_grant_reason CHECK(char_length(btrim(grant_reason)) BETWEEN 1 AND 1000),
 CONSTRAINT ck_principal_platform_capabilities_revoke_reason CHECK(revoke_reason IS NULL OR char_length(btrim(revoke_reason)) BETWEEN 1 AND 1000),
 CONSTRAINT ck_principal_platform_capabilities_revoked_after_grant CHECK(revoked_at IS NULL OR revoked_at>=granted_at)
)
""")
    op.execute(
        "CREATE UNIQUE INDEX uq_platform_capability_active ON iam.principal_platform_capabilities(principal_id,capability_id) WHERE status='ACTIVE'"
    )
    op.execute(
        "CREATE INDEX ix_platform_capability_resolution ON iam.principal_platform_capabilities(principal_id,capability_id,status)"
    )
    op.execute(
        "CREATE INDEX ix_platform_capability_grant_correlation ON iam.principal_platform_capabilities(grant_correlation_id)"
    )
    op.execute(
        "CREATE INDEX ix_platform_capability_revoke_correlation ON iam.principal_platform_capabilities(revoke_correlation_id) WHERE revoke_correlation_id IS NOT NULL"
    )

    op.execute(r"""
CREATE TABLE iam.platform_command_receipts(
 correlation_id uuid NOT NULL,
 command_type varchar(48) NOT NULL,
 command_version bigint DEFAULT 1 NOT NULL,
 payload_fingerprint bytea NOT NULL,
 actor_kind varchar(16) NOT NULL,
 actor_principal_id uuid,
 system_authority varchar(32),
 target_principal_id uuid NOT NULL,
 capability_id uuid NOT NULL,
 capability_scope varchar(16) DEFAULT 'PLATFORM' NOT NULL,
 result varchar(16) NOT NULL,
 assignment_id uuid NOT NULL,
 completed_at timestamptz DEFAULT pg_catalog.clock_timestamp() NOT NULL,
 CONSTRAINT pk_platform_command_receipts PRIMARY KEY(correlation_id),
 CONSTRAINT fk_platform_receipt_actor FOREIGN KEY(actor_principal_id) REFERENCES iam.principals(id) ON DELETE RESTRICT,
 CONSTRAINT fk_platform_receipt_target FOREIGN KEY(target_principal_id) REFERENCES iam.principals(id) ON DELETE RESTRICT,
 CONSTRAINT fk_platform_receipt_capability FOREIGN KEY(capability_id,capability_scope) REFERENCES iam.capabilities(id,scope) ON DELETE RESTRICT,
 CONSTRAINT fk_platform_receipt_assignment FOREIGN KEY(assignment_id) REFERENCES iam.principal_platform_capabilities(id) ON DELETE RESTRICT,
 CONSTRAINT ck_platform_command_receipts_command CHECK(command_type IN ('GRANT_PLATFORM_CAPABILITY','REVOKE_PLATFORM_CAPABILITY')),
 CONSTRAINT ck_platform_command_receipts_version CHECK(command_version=1),
 CONSTRAINT ck_platform_command_receipts_fingerprint CHECK(octet_length(payload_fingerprint)=32),
 CONSTRAINT ck_platform_command_receipts_scope CHECK(capability_scope='PLATFORM'),
 CONSTRAINT ck_platform_command_receipts_result CHECK(result IN ('APPLIED','NO_CHANGE')),
 CONSTRAINT ck_platform_command_receipts_actor CHECK(
  (actor_kind='HUMAN' AND actor_principal_id IS NOT NULL AND system_authority IS NULL) OR
  (actor_kind='SYSTEM' AND actor_principal_id IS NULL AND system_authority='DEPLOYMENT_MIGRATOR'))
)
""")
    op.execute(
        "ALTER TABLE iam.principal_platform_capabilities ADD CONSTRAINT fk_platform_assignment_grant_receipt FOREIGN KEY(grant_correlation_id) REFERENCES iam.platform_command_receipts(correlation_id) DEFERRABLE INITIALLY DEFERRED"
    )
    op.execute(
        "ALTER TABLE iam.principal_platform_capabilities ADD CONSTRAINT fk_platform_assignment_revoke_receipt FOREIGN KEY(revoke_correlation_id) REFERENCES iam.platform_command_receipts(correlation_id) DEFERRABLE INITIALLY DEFERRED"
    )

    # El ledger histórico conserva sus filas; solo se amplía para los dos eventos globales.
    op.execute(
        "ALTER TABLE iam.platform_audit_events DROP CONSTRAINT ck_platform_audit_events_event_type"
    )
    op.execute(
        "ALTER TABLE iam.platform_audit_events DROP CONSTRAINT ck_platform_audit_events_scope_matches_event_type"
    )
    op.execute(
        "ALTER TABLE iam.platform_audit_events DROP CONSTRAINT ck_platform_audit_events_details"
    )
    op.execute(
        "ALTER TABLE iam.platform_audit_events ALTER COLUMN actor_principal_id DROP NOT NULL"
    )
    op.execute("ALTER TABLE iam.platform_audit_events ADD COLUMN actor_kind varchar(16)")
    op.execute("ALTER TABLE iam.platform_audit_events ADD COLUMN system_authority varchar(32)")
    op.execute("ALTER TABLE iam.platform_audit_events ADD COLUMN capability_id uuid")
    op.execute("ALTER TABLE iam.platform_audit_events ADD COLUMN assignment_id uuid")
    op.execute("ALTER TABLE iam.platform_audit_events ADD COLUMN reason text")
    op.execute("UPDATE iam.platform_audit_events SET actor_kind='HUMAN' WHERE actor_kind IS NULL")
    op.execute("ALTER TABLE iam.platform_audit_events ALTER COLUMN actor_kind SET NOT NULL")
    op.execute("ALTER TABLE iam.platform_audit_events ALTER COLUMN actor_kind SET DEFAULT 'HUMAN'")
    op.execute(
        "ALTER TABLE iam.platform_audit_events ADD CONSTRAINT fk_platform_audit_capability FOREIGN KEY(capability_id) REFERENCES iam.capabilities(id) ON DELETE RESTRICT"
    )
    op.execute(
        "ALTER TABLE iam.platform_audit_events ADD CONSTRAINT fk_platform_audit_assignment FOREIGN KEY(assignment_id) REFERENCES iam.principal_platform_capabilities(id) ON DELETE RESTRICT"
    )
    op.execute(
        "ALTER TABLE iam.platform_audit_events ADD CONSTRAINT ck_platform_audit_events_event_type CHECK(event_type IN ('PLATFORM_ADMIN_GRANTED','TENANT_ACCESSED','TENANT_CREATED','TENANT_STATUS_CHANGED','SOURCE_INSTANCE_CREATED','SOURCE_INSTANCE_STATUS_CHANGED','TENANT_DELETED','PLATFORM_CAPABILITY_GRANTED','PLATFORM_CAPABILITY_REVOKED'))"
    )
    op.execute(
        "ALTER TABLE iam.platform_audit_events ADD CONSTRAINT ck_platform_audit_events_scope_matches_event_type CHECK((event_type IN ('PLATFORM_ADMIN_GRANTED','TENANT_DELETED','PLATFORM_CAPABILITY_GRANTED','PLATFORM_CAPABILITY_REVOKED') AND tenant_id IS NULL) OR (event_type NOT IN ('PLATFORM_ADMIN_GRANTED','TENANT_DELETED','PLATFORM_CAPABILITY_GRANTED','PLATFORM_CAPABILITY_REVOKED') AND tenant_id IS NOT NULL))"
    )
    op.execute(
        "ALTER TABLE iam.platform_audit_events ADD CONSTRAINT ck_platform_audit_events_details CHECK((event_type='TENANT_DELETED' AND subject_id IS NOT NULL AND previous_status IS NOT NULL AND new_status='DELETED' AND jsonb_typeof(details)='object' AND octet_length(details::text)<=65536) OR (event_type<>'TENANT_DELETED' AND details IS NULL))"
    )
    op.execute(
        "ALTER TABLE iam.platform_audit_events ADD CONSTRAINT ck_platform_audit_events_actor CHECK((actor_kind='HUMAN' AND actor_principal_id IS NOT NULL AND system_authority IS NULL) OR (actor_kind='SYSTEM' AND actor_principal_id IS NULL AND system_authority='DEPLOYMENT_MIGRATOR'))"
    )
    op.execute(
        "ALTER TABLE iam.platform_audit_events ADD CONSTRAINT ck_platform_audit_events_capability_shape CHECK((event_type IN ('PLATFORM_CAPABILITY_GRANTED','PLATFORM_CAPABILITY_REVOKED') AND capability_id IS NOT NULL AND assignment_id IS NOT NULL AND reason IS NOT NULL AND subject_id IS NOT NULL) OR (event_type NOT IN ('PLATFORM_CAPABILITY_GRANTED','PLATFORM_CAPABILITY_REVOKED') AND capability_id IS NULL AND assignment_id IS NULL AND reason IS NULL))"
    )

    op.execute(r"""
CREATE FUNCTION iam.guard_platform_authorization_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $function$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'platform authorization history is append-only'; END IF;
 IF OLD.id<>NEW.id OR OLD.principal_id<>NEW.principal_id OR OLD.capability_id<>NEW.capability_id
    OR OLD.capability_scope<>NEW.capability_scope OR OLD.grant_actor_kind<>NEW.grant_actor_kind
    OR OLD.granted_by_principal_id IS DISTINCT FROM NEW.granted_by_principal_id
    OR OLD.grant_system_authority IS DISTINCT FROM NEW.grant_system_authority
    OR OLD.granted_at<>NEW.granted_at OR OLD.grant_reason<>NEW.grant_reason
    OR OLD.grant_correlation_id<>NEW.grant_correlation_id
    OR OLD.status<>'ACTIVE' OR NEW.status<>'REVOKED' OR NEW.version_no<>OLD.version_no+1
 THEN RAISE EXCEPTION 'invalid platform capability lifecycle'; END IF;
 RETURN NEW;
END $function$;
CREATE TRIGGER guard_platform_authorization_immutable BEFORE UPDATE OR DELETE
ON iam.principal_platform_capabilities FOR EACH ROW EXECUTE FUNCTION iam.guard_platform_authorization_immutable();

CREATE FUNCTION iam.reject_platform_receipt_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $function$
BEGIN RAISE EXCEPTION 'platform command receipts are append-only'; END $function$;
CREATE TRIGGER reject_platform_receipt_mutation BEFORE UPDATE OR DELETE ON iam.platform_command_receipts
FOR EACH ROW EXECUTE FUNCTION iam.reject_platform_receipt_mutation();

CREATE FUNCTION iam.reject_platform_capability_event_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $function$
BEGIN
 IF OLD.event_type IN ('PLATFORM_CAPABILITY_GRANTED','PLATFORM_CAPABILITY_REVOKED') THEN
   RAISE EXCEPTION 'platform capability audit events are append-only';
 END IF;
 RETURN CASE WHEN TG_OP='DELETE' THEN OLD ELSE NEW END;
END $function$;
CREATE TRIGGER reject_platform_capability_event_mutation BEFORE UPDATE OR DELETE ON iam.platform_audit_events
FOR EACH ROW EXECUTE FUNCTION iam.reject_platform_capability_event_mutation();
""")

    op.execute(r"""
CREATE FUNCTION iam.internal_effective_platform_admin_count() RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $function$
 SELECT pg_catalog.count(*) FROM iam.principal_platform_capabilities a
 JOIN iam.capabilities c ON c.id=a.capability_id AND c.scope=a.capability_scope
 JOIN iam.principals p ON p.id=a.principal_id
 WHERE a.status='ACTIVE' AND p.status='ACTIVE' AND c.status='ACTIVE'
   AND c.code='platform.authorization.manage' AND c.scope='PLATFORM'
$function$;

CREATE FUNCTION iam.guard_effective_platform_admin() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $function$
BEGIN
 PERFORM pg_catalog.pg_advisory_xact_lock(1414092365,1196183362);
 IF EXISTS(SELECT 1 FROM iam.principal_platform_capabilities a JOIN iam.capabilities c
   ON c.id=a.capability_id AND c.scope=a.capability_scope
   WHERE c.code='platform.authorization.manage')
   AND iam.internal_effective_platform_admin_count()=0
 THEN RAISE EXCEPTION 'last effective platform authorization administrator required'; END IF;
 RETURN NULL;
END $function$;
CREATE CONSTRAINT TRIGGER guard_effective_admin_assignment AFTER INSERT OR UPDATE OR DELETE
ON iam.principal_platform_capabilities DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
EXECUTE FUNCTION iam.guard_effective_platform_admin();
CREATE CONSTRAINT TRIGGER guard_effective_admin_principal AFTER UPDATE OF status
ON iam.principals DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
EXECUTE FUNCTION iam.guard_effective_platform_admin();
""")

    op.execute(r"""
CREATE FUNCTION iam.resolve_global_access(p_session_token_digest bytea)
RETURNS TABLE(session_id uuid,principal_id uuid,security_epoch bigint,capability_codes text[])
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $function$
 SELECT s.id,p.id,p.security_epoch,COALESCE(pg_catalog.array_agg(c.code ORDER BY c.code)
   FILTER(WHERE c.code IS NOT NULL),ARRAY[]::text[])
 FROM iam.auth_sessions s JOIN iam.principals p ON p.id=s.principal_id
 JOIN iam.password_credentials pc ON pc.principal_id=p.id
 LEFT JOIN iam.principal_platform_capabilities a ON a.principal_id=p.id AND a.status='ACTIVE'
 LEFT JOIN iam.capabilities c ON c.id=a.capability_id AND c.scope=a.capability_scope
   AND c.scope='PLATFORM' AND c.status='ACTIVE'
 WHERE p_session_token_digest IS NOT NULL AND octet_length(p_session_token_digest)=32
   AND s.session_token_digest=p_session_token_digest AND s.revoked_at IS NULL
   AND s.idle_expires_at>statement_timestamp() AND s.absolute_expires_at>statement_timestamp()
   AND s.session_kind='NORMAL' AND s.security_epoch_snapshot=p.security_epoch
   AND p.status='ACTIVE' AND pc.must_change_password=false
 GROUP BY s.id,p.id,p.security_epoch
$function$;

CREATE FUNCTION iam.internal_global_actor(p_digest bytea,p_required_code text) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $function$
 SELECT g.principal_id FROM iam.resolve_global_access(p_digest) g
 WHERE p_required_code=ANY(g.capability_codes)
$function$;
""")

    op.execute(r"""
CREATE FUNCTION iam.grant_platform_capability(p_session_digest bytea,p_target uuid,p_code text,
 p_correlation uuid,p_fingerprint bytea,p_reason text)
RETURNS TABLE(result text,assignment_id uuid,version_no bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_actor uuid; v_cap uuid; v_assignment uuid; v_receipt record; v_version bigint;
BEGIN
 v_actor:=iam.internal_global_actor(p_session_digest,'platform.authorization.manage');
 IF v_actor IS NULL THEN RAISE EXCEPTION 'global capability denied'; END IF;
 IF p_correlation IS NULL OR octet_length(p_fingerprint)<>32 OR char_length(btrim(p_reason)) NOT BETWEEN 1 AND 1000 THEN RAISE EXCEPTION 'invalid command'; END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(1414092365,1196183362);
 SELECT * INTO v_receipt FROM iam.platform_command_receipts WHERE correlation_id=p_correlation;
 IF FOUND THEN
  IF v_receipt.command_type='GRANT_PLATFORM_CAPABILITY' AND v_receipt.actor_principal_id=v_actor
   AND v_receipt.target_principal_id=p_target AND v_receipt.payload_fingerprint=p_fingerprint THEN
   RETURN QUERY SELECT v_receipt.result::text,v_receipt.assignment_id,a.version_no FROM iam.principal_platform_capabilities a WHERE a.id=v_receipt.assignment_id; RETURN;
  END IF; RAISE EXCEPTION 'correlation conflict';
 END IF;
 SELECT c.id INTO v_cap FROM iam.capabilities c WHERE c.code=p_code AND c.scope='PLATFORM' AND c.status='ACTIVE';
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM iam.principals p WHERE p.id=p_target AND p.status='ACTIVE') THEN RAISE EXCEPTION 'invalid target or capability'; END IF;
 SELECT a.id,a.version_no INTO v_assignment,v_version FROM iam.principal_platform_capabilities a WHERE a.principal_id=p_target AND a.capability_id=v_cap AND a.status='ACTIVE';
 IF FOUND THEN
  INSERT INTO iam.platform_command_receipts VALUES(p_correlation,'GRANT_PLATFORM_CAPABILITY',1,p_fingerprint,'HUMAN',v_actor,NULL,p_target,v_cap,'PLATFORM','NO_CHANGE',v_assignment,clock_timestamp());
  RETURN QUERY SELECT 'NO_CHANGE',v_assignment,v_version; RETURN;
 END IF;
 INSERT INTO iam.principal_platform_capabilities(principal_id,capability_id,grant_actor_kind,granted_by_principal_id,grant_reason,grant_correlation_id)
 VALUES(p_target,v_cap,'HUMAN',v_actor,p_reason,p_correlation) RETURNING id,principal_platform_capabilities.version_no INTO v_assignment,v_version;
 INSERT INTO iam.platform_command_receipts VALUES(p_correlation,'GRANT_PLATFORM_CAPABILITY',1,p_fingerprint,'HUMAN',v_actor,NULL,p_target,v_cap,'PLATFORM','APPLIED',v_assignment,clock_timestamp());
 INSERT INTO iam.platform_audit_events(actor_principal_id,tenant_id,subject_id,event_type,new_status,correlation_id,actor_kind,capability_id,assignment_id,reason)
 VALUES(v_actor,NULL,p_target,'PLATFORM_CAPABILITY_GRANTED','ACTIVE',p_correlation,'HUMAN',v_cap,v_assignment,p_reason);
 RETURN QUERY SELECT 'APPLIED',v_assignment,v_version;
END $function$;

CREATE FUNCTION iam.revoke_platform_capability(p_session_digest bytea,p_assignment uuid,p_expected_version bigint,
 p_correlation uuid,p_fingerprint bytea,p_reason text)
RETURNS TABLE(result text,assignment_id uuid,version_no bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_actor uuid; v_a record; v_receipt record;
BEGIN
 v_actor:=iam.internal_global_actor(p_session_digest,'platform.authorization.manage');
 IF v_actor IS NULL THEN RAISE EXCEPTION 'global capability denied'; END IF;
 IF p_correlation IS NULL OR octet_length(p_fingerprint)<>32 OR char_length(btrim(p_reason)) NOT BETWEEN 1 AND 1000 THEN RAISE EXCEPTION 'invalid command'; END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(1414092365,1196183362);
 SELECT * INTO v_receipt FROM iam.platform_command_receipts WHERE correlation_id=p_correlation;
 IF FOUND THEN
  IF v_receipt.command_type='REVOKE_PLATFORM_CAPABILITY' AND v_receipt.actor_principal_id=v_actor AND v_receipt.assignment_id=p_assignment AND v_receipt.payload_fingerprint=p_fingerprint THEN
   RETURN QUERY SELECT v_receipt.result::text,v_receipt.assignment_id,a.version_no FROM iam.principal_platform_capabilities a WHERE a.id=v_receipt.assignment_id; RETURN;
  END IF; RAISE EXCEPTION 'correlation conflict';
 END IF;
 SELECT a.*,c.code INTO v_a FROM iam.principal_platform_capabilities a JOIN iam.capabilities c ON c.id=a.capability_id WHERE a.id=p_assignment FOR UPDATE OF a;
 IF NOT FOUND THEN RAISE EXCEPTION 'assignment not found'; END IF;
 IF v_a.status<>'ACTIVE' OR v_a.version_no<>p_expected_version THEN RAISE EXCEPTION 'stale assignment'; END IF;
 IF v_a.code='platform.authorization.manage' AND iam.internal_effective_platform_admin_count()<=1 THEN RAISE EXCEPTION 'last effective platform authorization administrator required'; END IF;
 UPDATE iam.principal_platform_capabilities AS target SET status='REVOKED',version_no=target.version_no+1,revoke_actor_kind='HUMAN',revoked_by_principal_id=v_actor,revoked_at=clock_timestamp(),revoke_reason=p_reason,revoke_correlation_id=p_correlation WHERE target.id=p_assignment;
 INSERT INTO iam.platform_command_receipts VALUES(p_correlation,'REVOKE_PLATFORM_CAPABILITY',1,p_fingerprint,'HUMAN',v_actor,NULL,v_a.principal_id,v_a.capability_id,'PLATFORM','APPLIED',p_assignment,clock_timestamp());
 INSERT INTO iam.platform_audit_events(actor_principal_id,tenant_id,subject_id,event_type,previous_status,new_status,correlation_id,actor_kind,capability_id,assignment_id,reason)
 VALUES(v_actor,NULL,v_a.principal_id,'PLATFORM_CAPABILITY_REVOKED','ACTIVE','REVOKED',p_correlation,'HUMAN',v_a.capability_id,p_assignment,p_reason);
 RETURN QUERY SELECT 'APPLIED',p_assignment,v_a.version_no+1;
END $function$;
""")

    op.execute(r"""
CREATE FUNCTION iam.internal_system_platform_grant(p_target uuid,p_correlation uuid,p_fingerprint bytea,p_reason text,p_recovery boolean)
RETURNS TABLE(result text,assignment_id uuid,version_no bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_cap uuid; v_assignment uuid; v_receipt record; v_history boolean;
BEGIN
 IF session_user<>'tivm_core_migrator' THEN RAISE EXCEPTION 'deployment authority required'; END IF;
 IF p_correlation IS NULL OR octet_length(p_fingerprint)<>32 OR char_length(btrim(p_reason)) NOT BETWEEN 1 AND 1000 THEN RAISE EXCEPTION 'invalid command'; END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(1414092365,1196183362);
 SELECT * INTO v_receipt FROM iam.platform_command_receipts WHERE correlation_id=p_correlation;
 IF FOUND THEN
  IF v_receipt.command_type='GRANT_PLATFORM_CAPABILITY' AND v_receipt.actor_kind='SYSTEM' AND v_receipt.target_principal_id=p_target AND v_receipt.payload_fingerprint=p_fingerprint THEN
   RETURN QUERY SELECT v_receipt.result::text,v_receipt.assignment_id,a.version_no FROM iam.principal_platform_capabilities a WHERE a.id=v_receipt.assignment_id; RETURN;
  END IF; RAISE EXCEPTION 'correlation conflict';
 END IF;
 SELECT c.id INTO v_cap FROM iam.capabilities c WHERE c.code='platform.authorization.manage' AND c.scope='PLATFORM' AND c.status='ACTIVE';
 SELECT EXISTS(SELECT 1 FROM iam.principal_platform_capabilities a WHERE a.capability_id=v_cap) INTO v_history;
 IF p_recovery THEN
   IF NOT v_history OR iam.internal_effective_platform_admin_count()<>0 THEN RAISE EXCEPTION 'recovery not permitted'; END IF;
 ELSE
   IF v_history OR iam.internal_effective_platform_admin_count()<>0 THEN RAISE EXCEPTION 'bootstrap closed'; END IF;
 END IF;
 IF NOT EXISTS(SELECT 1 FROM iam.principals p WHERE p.id=p_target AND p.status='ACTIVE') THEN RAISE EXCEPTION 'target principal must be active'; END IF;
 INSERT INTO iam.principal_platform_capabilities(principal_id,capability_id,grant_actor_kind,grant_system_authority,grant_reason,grant_correlation_id)
 VALUES(p_target,v_cap,'SYSTEM','DEPLOYMENT_MIGRATOR',p_reason,p_correlation) RETURNING id,principal_platform_capabilities.version_no INTO v_assignment,version_no;
 INSERT INTO iam.platform_command_receipts VALUES(p_correlation,'GRANT_PLATFORM_CAPABILITY',1,p_fingerprint,'SYSTEM',NULL,'DEPLOYMENT_MIGRATOR',p_target,v_cap,'PLATFORM','APPLIED',v_assignment,clock_timestamp());
 INSERT INTO iam.platform_audit_events(actor_principal_id,tenant_id,subject_id,event_type,new_status,correlation_id,actor_kind,system_authority,capability_id,assignment_id,reason)
 VALUES(NULL,NULL,p_target,'PLATFORM_CAPABILITY_GRANTED','ACTIVE',p_correlation,'SYSTEM','DEPLOYMENT_MIGRATOR',v_cap,v_assignment,p_reason);
 result:='APPLIED'; assignment_id:=v_assignment; RETURN NEXT;
END $function$;
CREATE FUNCTION iam.bootstrap_platform_authorization(p_target uuid,p_correlation uuid,p_fingerprint bytea,p_reason text)
RETURNS TABLE(result text,assignment_id uuid,version_no bigint) LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
 SELECT * FROM iam.internal_system_platform_grant(p_target,p_correlation,p_fingerprint,p_reason,false)
$function$;
CREATE FUNCTION iam.recover_platform_authorization(p_target uuid,p_correlation uuid,p_fingerprint bytea,p_reason text)
RETURNS TABLE(result text,assignment_id uuid,version_no bigint) LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
 SELECT * FROM iam.internal_system_platform_grant(p_target,p_correlation,p_fingerprint,p_reason,true)
$function$;
""")

    # Conserva una sola ruta de disable y la serializa con grant/revoke/recovery.
    op.execute(r"""
CREATE OR REPLACE FUNCTION iam.disable_principal(p_target_principal_id uuid,p_expected_version bigint,
 p_actor_principal_id uuid,p_correlation_id uuid,p_reason text) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_p record; v_count integer; v_existing record;
BEGIN
 PERFORM pg_catalog.pg_advisory_xact_lock(1414092365,1196183362);
 SELECT * INTO v_p FROM iam.principals p WHERE p.id=p_target_principal_id FOR UPDATE;
 IF NOT FOUND THEN RETURN 'NOT_FOUND'; END IF;
 SELECT * INTO v_existing FROM iam.security_events e WHERE e.target_principal_id=p_target_principal_id AND e.correlation_id=p_correlation_id AND e.event_type='PRINCIPAL_DISABLED';
 IF FOUND THEN
  IF v_existing.actor_principal_id IS NOT DISTINCT FROM p_actor_principal_id AND v_existing.reason=p_reason THEN RETURN 'NO_CHANGE'; END IF;
  RETURN 'CORRELATION_CONFLICT';
 END IF;
 IF v_p.status<>'ACTIVE' OR v_p.version_no<>p_expected_version THEN RETURN 'STALE_PRECONDITION'; END IF;
 IF EXISTS(SELECT 1 FROM iam.principal_platform_capabilities a JOIN iam.capabilities c ON c.id=a.capability_id WHERE a.principal_id=v_p.id AND a.status='ACTIVE' AND c.code='platform.authorization.manage')
    AND iam.internal_effective_platform_admin_count()<=1 THEN RAISE EXCEPTION 'last effective platform authorization administrator required'; END IF;
 UPDATE iam.principals SET status='DISABLED',security_epoch=v_p.security_epoch+1,version_no=v_p.version_no+1,updated_at=clock_timestamp() WHERE id=v_p.id;
 v_count:=iam.internal_invalidate_principal_sessions(v_p.id,v_p.security_epoch,'PRINCIPAL_DISABLED');
 INSERT INTO iam.security_events(event_type,actor_principal_id,target_principal_id,reason,correlation_id,source,previous_security_epoch,new_security_epoch,previous_principal_version_no,new_principal_version_no)
 VALUES('PRINCIPAL_DISABLED',p_actor_principal_id,v_p.id,p_reason,p_correlation_id,'SYSTEM',v_p.security_epoch,v_p.security_epoch+1,v_p.version_no,v_p.version_no+1);
 RETURN 'APPLIED';
END $function$
""")
    op.execute(BEGIN_TENANT_ACCESS)

    # Funciones controladas y tablas sin escritura directa de la aplicación.
    for table in ("principal_platform_capabilities", "platform_command_receipts"):
        op.execute(f"ALTER TABLE iam.{table} OWNER TO {MIGRATOR_ROLE}")
        op.execute(f"REVOKE ALL ON TABLE iam.{table} FROM PUBLIC,{APP_ROLE}")
    for function in (
        "iam.guard_platform_authorization_immutable()",
        "iam.reject_platform_receipt_mutation()",
        "iam.reject_platform_capability_event_mutation()",
        "iam.internal_effective_platform_admin_count()",
        "iam.guard_effective_platform_admin()",
        "iam.resolve_global_access(bytea)",
        "iam.internal_global_actor(bytea,text)",
        "iam.grant_platform_capability(bytea,uuid,text,uuid,bytea,text)",
        "iam.revoke_platform_capability(bytea,uuid,bigint,uuid,bytea,text)",
        "iam.internal_system_platform_grant(uuid,uuid,bytea,text,boolean)",
        "iam.bootstrap_platform_authorization(uuid,uuid,bytea,text)",
        "iam.recover_platform_authorization(uuid,uuid,bytea,text)",
    ):
        op.execute(f"ALTER FUNCTION {function} OWNER TO {MIGRATOR_ROLE}")
        op.execute(f"REVOKE ALL ON FUNCTION {function} FROM PUBLIC,{APP_ROLE}")
    for function in (
        "iam.resolve_global_access(bytea)",
        "iam.grant_platform_capability(bytea,uuid,text,uuid,bytea,text)",
        "iam.revoke_platform_capability(bytea,uuid,bigint,uuid,bytea,text)",
    ):
        op.execute(f"GRANT EXECUTE ON FUNCTION {function} TO {APP_ROLE}")
    for function in (
        "iam.bootstrap_platform_authorization(uuid,uuid,bytea,text)",
        "iam.recover_platform_authorization(uuid,uuid,bytea,text)",
    ):
        op.execute(f"GRANT EXECUTE ON FUNCTION {function} TO {MIGRATOR_ROLE}")


def downgrade() -> None:
    op.execute(r"""
DO $block$ BEGIN
 IF EXISTS(SELECT 1 FROM iam.principal_platform_capabilities) OR
    EXISTS(SELECT 1 FROM iam.platform_command_receipts) OR
    EXISTS(SELECT 1 FROM iam.platform_audit_events WHERE event_type IN ('PLATFORM_CAPABILITY_GRANTED','PLATFORM_CAPABILITY_REVOKED'))
 THEN RAISE EXCEPTION '0031 downgrade refused: global authorization history exists'; END IF;
 IF (SELECT count(*) FROM iam.capabilities WHERE scope='PLATFORM')<>2 OR
    EXISTS(SELECT 1 FROM iam.capabilities WHERE scope='PLATFORM' AND
   (id,code,description,scope,is_system,status,version_no) NOT IN (
    ('14a70603-0124-5b18-b98e-f0f981aaea44'::uuid,'platform.authorization.manage','Administra concesiones globales de plataforma','PLATFORM',true,'ACTIVE',1),
    ('e9f72ed1-462b-5406-9a3f-4df5fbb0f8ae'::uuid,'imports.classification_rules.manage','Administra reglas universales de clasificación','PLATFORM',true,'ACTIVE',1)))
 THEN RAISE EXCEPTION '0031 downgrade refused: non-canonical platform capability exists'; END IF;
END $block$
""")
    for definition in _tenant_role_functions(platform_aware=False):
        op.execute(definition)
    for function in (
        "iam.recover_platform_authorization(uuid,uuid,bytea,text)",
        "iam.bootstrap_platform_authorization(uuid,uuid,bytea,text)",
        "iam.internal_system_platform_grant(uuid,uuid,bytea,text,boolean)",
        "iam.revoke_platform_capability(bytea,uuid,bigint,uuid,bytea,text)",
        "iam.grant_platform_capability(bytea,uuid,text,uuid,bytea,text)",
        "iam.internal_global_actor(bytea,text)",
        "iam.resolve_global_access(bytea)",
    ):
        op.execute(f"DROP FUNCTION {function}")
    op.execute("DROP TRIGGER guard_effective_admin_principal ON iam.principals")
    op.execute(
        "DROP TRIGGER guard_effective_admin_assignment ON iam.principal_platform_capabilities"
    )
    op.execute("DROP FUNCTION iam.guard_effective_platform_admin()")
    op.execute("DROP FUNCTION iam.internal_effective_platform_admin_count()")
    op.execute(
        "DROP TRIGGER reject_platform_capability_event_mutation ON iam.platform_audit_events"
    )
    op.execute("DROP FUNCTION iam.reject_platform_capability_event_mutation()")
    op.execute("DROP TRIGGER reject_platform_receipt_mutation ON iam.platform_command_receipts")
    op.execute("DROP FUNCTION iam.reject_platform_receipt_mutation()")
    op.execute(
        "DROP TRIGGER guard_platform_authorization_immutable ON iam.principal_platform_capabilities"
    )
    op.execute("DROP FUNCTION iam.guard_platform_authorization_immutable()")
    op.execute(
        "ALTER TABLE iam.principal_platform_capabilities DROP CONSTRAINT fk_platform_assignment_revoke_receipt"
    )
    op.execute(
        "ALTER TABLE iam.principal_platform_capabilities DROP CONSTRAINT fk_platform_assignment_grant_receipt"
    )

    op.execute(
        "ALTER TABLE iam.platform_audit_events DROP CONSTRAINT ck_platform_audit_events_capability_shape"
    )
    op.execute(
        "ALTER TABLE iam.platform_audit_events DROP CONSTRAINT ck_platform_audit_events_actor"
    )
    op.execute(
        "ALTER TABLE iam.platform_audit_events DROP CONSTRAINT ck_platform_audit_events_details"
    )
    op.execute(
        "ALTER TABLE iam.platform_audit_events DROP CONSTRAINT ck_platform_audit_events_scope_matches_event_type"
    )
    op.execute(
        "ALTER TABLE iam.platform_audit_events DROP CONSTRAINT ck_platform_audit_events_event_type"
    )
    op.execute("ALTER TABLE iam.platform_audit_events DROP CONSTRAINT fk_platform_audit_assignment")
    op.execute("ALTER TABLE iam.platform_audit_events DROP CONSTRAINT fk_platform_audit_capability")
    for column in ("reason", "assignment_id", "capability_id", "system_authority", "actor_kind"):
        op.execute(f"ALTER TABLE iam.platform_audit_events DROP COLUMN {column}")
    op.execute("ALTER TABLE iam.platform_audit_events ALTER COLUMN actor_principal_id SET NOT NULL")
    op.execute(
        "ALTER TABLE iam.platform_audit_events ADD CONSTRAINT ck_platform_audit_events_event_type CHECK(event_type IN ('PLATFORM_ADMIN_GRANTED','TENANT_ACCESSED','TENANT_CREATED','TENANT_STATUS_CHANGED','SOURCE_INSTANCE_CREATED','SOURCE_INSTANCE_STATUS_CHANGED','TENANT_DELETED'))"
    )
    op.execute(
        "ALTER TABLE iam.platform_audit_events ADD CONSTRAINT ck_platform_audit_events_scope_matches_event_type CHECK((event_type IN ('PLATFORM_ADMIN_GRANTED','TENANT_DELETED') AND tenant_id IS NULL) OR (event_type NOT IN ('PLATFORM_ADMIN_GRANTED','TENANT_DELETED') AND tenant_id IS NOT NULL))"
    )
    op.execute(
        "ALTER TABLE iam.platform_audit_events ADD CONSTRAINT ck_platform_audit_events_details CHECK((event_type='TENANT_DELETED' AND subject_id IS NOT NULL AND previous_status IS NOT NULL AND new_status='DELETED' AND jsonb_typeof(details)='object' AND octet_length(details::text)<=65536) OR (event_type<>'TENANT_DELETED' AND details IS NULL))"
    )

    op.execute("DROP TABLE iam.platform_command_receipts")
    op.execute("DROP TABLE iam.principal_platform_capabilities")
    op.execute(
        f"DELETE FROM iam.capabilities WHERE id IN ('{PLATFORM_AUTHORIZATION_ID}'::uuid,'{CLASSIFICATION_RULES_ID}'::uuid)"
    )
    op.execute(
        "ALTER TABLE iam.tenant_role_capabilities DROP CONSTRAINT fk_tenant_role_caps_capability_capabilities"
    )
    op.execute(
        "ALTER TABLE iam.tenant_role_capabilities DROP CONSTRAINT ck_tenant_role_capabilities_capability_scope"
    )
    op.execute("ALTER TABLE iam.tenant_role_capabilities DROP COLUMN capability_scope")
    op.execute(
        "ALTER TABLE iam.tenant_role_capabilities ADD CONSTRAINT fk_tenant_role_caps_capability_capabilities FOREIGN KEY(capability_id) REFERENCES iam.capabilities(id) ON DELETE RESTRICT"
    )
    op.execute("ALTER TABLE iam.capabilities DROP CONSTRAINT uq_capabilities_id_scope")
    op.execute("ALTER TABLE iam.capabilities DROP CONSTRAINT ck_capabilities_scope")
    op.execute("ALTER TABLE iam.capabilities DROP CONSTRAINT ck_capabilities_code_catalog")
    op.execute(
        "ALTER TABLE iam.capabilities ADD CONSTRAINT ck_capabilities_scope CHECK((scope='TENANT') IS TRUE)"
    )
    op.execute(
        f"ALTER TABLE iam.capabilities ADD CONSTRAINT ck_capabilities_code_catalog CHECK((code IN ({_catalog(TENANT_CODES)})) IS TRUE)"
    )
    # La restauración completa de las funciones 0025 se realiza antes de exponer 0030.
    op.execute(BEGIN_TENANT_ACCESS.replace(" AND c.scope='TENANT'", ""))
    # disable_principal vuelve a la definición pre-0031 mediante el cuerpo equivalente sin lock/guard.
    op.execute(r"""
CREATE OR REPLACE FUNCTION iam.disable_principal(p_target_principal_id uuid,p_expected_version bigint,p_actor_principal_id uuid,p_correlation_id uuid,p_reason text) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $function$
DECLARE v_p record; v_count integer; v_existing record;
BEGIN
 SELECT * INTO v_p FROM iam.principals p WHERE p.id=p_target_principal_id FOR UPDATE;
 IF NOT FOUND THEN RETURN 'NOT_FOUND'; END IF;
 SELECT * INTO v_existing FROM iam.security_events e WHERE e.target_principal_id=p_target_principal_id AND e.correlation_id=p_correlation_id AND e.event_type='PRINCIPAL_DISABLED';
 IF FOUND THEN IF v_existing.actor_principal_id IS NOT DISTINCT FROM p_actor_principal_id AND v_existing.reason=p_reason THEN RETURN 'NO_CHANGE'; END IF; RETURN 'CORRELATION_CONFLICT'; END IF;
 IF v_p.status<>'ACTIVE' OR v_p.version_no<>p_expected_version THEN RETURN 'STALE_PRECONDITION'; END IF;
 UPDATE iam.principals SET status='DISABLED',security_epoch=v_p.security_epoch+1,version_no=v_p.version_no+1,updated_at=clock_timestamp() WHERE id=v_p.id;
 v_count:=iam.internal_invalidate_principal_sessions(v_p.id,v_p.security_epoch,'PRINCIPAL_DISABLED');
 INSERT INTO iam.security_events(event_type,actor_principal_id,target_principal_id,reason,correlation_id,source,previous_security_epoch,new_security_epoch,previous_principal_version_no,new_principal_version_no)
 VALUES('PRINCIPAL_DISABLED',p_actor_principal_id,v_p.id,p_reason,p_correlation_id,'SYSTEM',v_p.security_epoch,v_p.security_epoch+1,v_p.version_no,v_p.version_no+1);
 RETURN 'APPLIED';
END $function$
""")
