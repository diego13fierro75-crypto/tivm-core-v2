"""Crea memberships tenant y auditoría base de autorización.

Revision ID: 20260801_0008
Revises: 20260731_0007
Create Date: 2026-08-01 00:00:01
"""

import re
from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
from sqlalchemy.engine import Connection

from alembic import context, op

revision: str = "20260801_0008"
down_revision: str | Sequence[str] | None = "20260731_0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
APP_ROLE = "tivm_core_app"
MEMBERSHIPS_TABLE = "memberships"
EVENTS_TABLE = "authorization_events"

INVITE_SIGNATURE = "iam.internal_invite_membership(uuid, uuid, uuid, text, text, uuid)"
ACTIVATE_SIGNATURE = (
    "iam.internal_activate_membership(uuid, uuid, uuid, bigint, uuid, text, text, uuid)"
)
SUSPEND_SIGNATURE = (
    "iam.internal_suspend_membership(uuid, uuid, uuid, bigint, uuid, text, text, uuid)"
)
REACTIVATE_SIGNATURE = (
    "iam.internal_reactivate_membership(uuid, uuid, uuid, bigint, uuid, text, text, uuid)"
)
REVOKE_SIGNATURE = (
    "iam.internal_revoke_membership(uuid, uuid, uuid, bigint, uuid, text, text, uuid)"
)
REINVITE_SIGNATURE = (
    "iam.internal_reinvite_membership(uuid, uuid, uuid, bigint, uuid, text, text, uuid)"
)
FUNCTION_SIGNATURES = (
    INVITE_SIGNATURE,
    ACTIVATE_SIGNATURE,
    SUSPEND_SIGNATURE,
    REACTIVATE_SIGNATURE,
    REVOKE_SIGNATURE,
    REINVITE_SIGNATURE,
)

MEMBERSHIP_CONSTRAINT_NAMES = {
    "ck_memberships_activated_not_before_invited",
    "ck_memberships_active_state",
    "ck_memberships_authorization_version_gte_1",
    "ck_memberships_invited_state",
    "ck_memberships_non_revoked_has_no_revocation",
    "ck_memberships_revoke_reason",
    "ck_memberships_revoked_not_before_activated",
    "ck_memberships_revoked_not_before_invited",
    "ck_memberships_revoked_state",
    "ck_memberships_status",
    "ck_memberships_suspended_not_before_activated",
    "ck_memberships_suspended_state",
    "ck_memberships_updated_not_before_created",
    "ck_memberships_version_no_gte_1",
    "fk_memberships_created_by_principal_id_principals",
    "fk_memberships_principal_id_principals",
    "fk_memberships_revoked_by_principal_id_principals",
    "fk_memberships_tenant_id_tenants",
    "fk_memberships_updated_by_principal_id_principals",
    "pk_memberships",
    "uq_memberships_id_tenant_id",
    "uq_memberships_principal_id_tenant_id",
}
EVENT_CONSTRAINT_NAMES = {
    "ck_authorization_events_event_transition",
    "ck_authorization_events_event_type",
    "ck_authorization_events_new_authorization_version_gte_1",
    "ck_authorization_events_new_status",
    "ck_authorization_events_new_version_no_gte_1",
    "ck_authorization_events_previous_status",
    "ck_authorization_events_previous_versions_pair",
    "ck_authorization_events_reason",
    "ck_authorization_events_source",
    "ck_authorization_events_version_progression",
    "fk_authorization_events_actor_principal_id_principals",
    "fk_authorization_events_membership_id_tenant_id_memberships",
    "fk_authorization_events_tenant_id_tenants",
    "pk_authorization_events",
    "uq_authorization_events_correlation_id",
}
MEMBERSHIP_INDEX_NAMES = {
    "ix_memberships_principal_id_status",
    "ix_memberships_tenant_id_status",
    "pk_memberships",
    "uq_memberships_id_tenant_id",
    "uq_memberships_principal_id_tenant_id",
}
EVENT_INDEX_NAMES = {
    "ix_authorization_events_actor_principal_id_occurred_at",
    "ix_authorization_events_membership_id_occurred_at",
    "ix_authorization_events_tenant_id_occurred_at",
    "pk_authorization_events",
    "uq_authorization_events_correlation_id",
}

EXPLICIT_CONSTRAINT_TYPES = {"c", "f", "p", "u"}
CRITICAL_EVENT_CHECK_EXPRESSIONS = {
    "ck_authorization_events_previous_versions_pair": (
        "((previous_version_no IS NULL "
        "AND previous_authorization_version IS NULL) OR "
        "(previous_version_no IS NOT NULL AND previous_version_no >= 1 "
        "AND previous_authorization_version IS NOT NULL "
        "AND previous_authorization_version >= 1)) IS TRUE"
    ),
    "ck_authorization_events_version_progression": (
        "((event_type = 'MEMBERSHIP_INVITED' "
        "AND previous_version_no IS NULL "
        "AND previous_authorization_version IS NULL "
        "AND new_version_no = 1 AND new_authorization_version = 1) OR "
        "(event_type <> 'MEMBERSHIP_INVITED' "
        "AND previous_version_no IS NOT NULL "
        "AND previous_authorization_version IS NOT NULL "
        "AND new_version_no = previous_version_no + 1 "
        "AND new_authorization_version = previous_authorization_version + 1)) IS TRUE"
    ),
    "ck_authorization_events_event_transition": (
        "(CASE event_type "
        "WHEN 'MEMBERSHIP_INVITED' THEN "
        "previous_status IS NULL AND new_status = 'INVITED' "
        "WHEN 'MEMBERSHIP_ACTIVATED' THEN "
        "previous_status IS NOT NULL "
        "AND previous_status = 'INVITED' AND new_status = 'ACTIVE' "
        "WHEN 'MEMBERSHIP_SUSPENDED' THEN "
        "previous_status IS NOT NULL "
        "AND previous_status = 'ACTIVE' AND new_status = 'SUSPENDED' "
        "WHEN 'MEMBERSHIP_REACTIVATED' THEN "
        "previous_status IS NOT NULL "
        "AND previous_status = 'SUSPENDED' AND new_status = 'ACTIVE' "
        "WHEN 'MEMBERSHIP_REVOKED' THEN "
        "previous_status IS NOT NULL "
        "AND previous_status IN ('INVITED', 'ACTIVE', 'SUSPENDED') "
        "AND new_status = 'REVOKED' "
        "WHEN 'MEMBERSHIP_REINVITED' THEN "
        "previous_status IS NOT NULL "
        "AND previous_status = 'REVOKED' AND new_status = 'INVITED' "
        "ELSE FALSE END) IS TRUE"
    ),
}


def _normalize_check_definition(value: str) -> str:
    """Normaliza el deparser de PostgreSQL sin perder operadores ni operandos."""
    normalized = value.upper()
    normalized = re.sub(r"::(?:CHARACTER VARYING|TEXT\[\]|TEXT)", "", normalized)
    normalized = re.sub(
        r"=\s*ANY\s*\(\s*ARRAY\[(.*?)\]\s*\)",
        r" IN (\1)",
        normalized,
        flags=re.DOTALL,
    )
    normalized = re.sub(r"^\s*CHECK\s*", "", normalized)
    return re.sub(r"[\s()]", "", normalized)


def _explicit_constraints_by_table(
    constraint_rows: Sequence[tuple[str, str, str, str]],
) -> dict[str, set[str]]:
    """Excluye los NOT NULL catalogados por PostgreSQL 18 como contype=n."""
    return {
        table_name: {
            name
            for row_table, name, constraint_type, _definition in constraint_rows
            if row_table == table_name and constraint_type in EXPLICIT_CONSTRAINT_TYPES
        }
        for table_name in (MEMBERSHIPS_TABLE, EVENTS_TABLE)
    }


def _critical_event_check_definitions_match(
    constraint_rows: Sequence[tuple[str, str, str, str]],
) -> bool:
    actual = {
        name: definition
        for table_name, name, constraint_type, definition in constraint_rows
        if table_name == EVENTS_TABLE
        and constraint_type == "c"
        and name in CRITICAL_EVENT_CHECK_EXPRESSIONS
    }
    return set(actual) == set(CRITICAL_EVENT_CHECK_EXPRESSIONS) and all(
        _normalize_check_definition(actual[name]) == _normalize_check_definition(expected)
        for name, expected in CRITICAL_EVENT_CHECK_EXPRESSIONS.items()
    )


def _require_migrator(connection: Connection, operation: str) -> None:
    current_user = connection.execute(sa.text("SELECT current_user")).scalar_one()
    if current_user != MIGRATOR_ROLE:
        raise RuntimeError(f"I1C.1 {operation} requires the dedicated migrator role")


def _require_upgrade_preconditions(connection: Connection) -> None:
    current_revision = connection.execute(
        sa.text("SELECT version_num FROM alembic_version")
    ).scalar_one()
    if current_revision != down_revision:
        raise RuntimeError("I1C.1 Alembic revision precondition failed")

    base_tables = connection.execute(
        sa.text(
            """
            SELECT stored_table.relname,
                   pg_catalog.pg_get_userbyid(stored_table.relowner) AS owner
            FROM pg_catalog.pg_class AS stored_table
            JOIN pg_catalog.pg_namespace AS stored_schema
              ON stored_schema.oid = stored_table.relnamespace
            WHERE stored_schema.nspname = 'iam'
              AND stored_table.relname IN ('tenants', 'principals')
              AND stored_table.relkind = 'r'
            ORDER BY stored_table.relname
            """
        )
    ).all()
    if base_tables != [("principals", MIGRATOR_ROLE), ("tenants", MIGRATOR_ROLE)]:
        raise RuntimeError("I1C.1 base table precondition failed")

    base_constraints = set(
        connection.execute(
            sa.text(
                """
                SELECT stored_table.relname, stored_constraint.conname
                FROM pg_catalog.pg_constraint AS stored_constraint
                JOIN pg_catalog.pg_class AS stored_table
                  ON stored_table.oid = stored_constraint.conrelid
                JOIN pg_catalog.pg_namespace AS stored_schema
                  ON stored_schema.oid = stored_table.relnamespace
                WHERE stored_schema.nspname = 'iam'
                  AND (
                    (stored_table.relname = 'tenants'
                     AND stored_constraint.conname IN ('pk_tenants', 'ck_tenants_status'))
                    OR
                    (stored_table.relname = 'principals'
                     AND stored_constraint.conname IN ('pk_principals', 'ck_principals_status'))
                  )
                """
            )
        ).all()
    )
    if base_constraints != {
        ("principals", "ck_principals_status"),
        ("principals", "pk_principals"),
        ("tenants", "ck_tenants_status"),
        ("tenants", "pk_tenants"),
    }:
        raise RuntimeError("I1C.1 base constraint precondition failed")

    uuidv7_exists = connection.execute(
        sa.text("SELECT pg_catalog.to_regprocedure('uuidv7()') IS NOT NULL")
    ).scalar_one()
    if uuidv7_exists is not True:
        raise RuntimeError("I1C.1 uuidv7 precondition failed")

    existing_objects = connection.execute(
        sa.text(
            """
            SELECT
                pg_catalog.to_regclass('iam.memberships') IS NOT NULL
                OR pg_catalog.to_regclass('iam.authorization_events') IS NOT NULL
                OR EXISTS (
                    SELECT 1
                    FROM pg_catalog.unnest(CAST(:signatures AS text[])) AS signature
                    WHERE pg_catalog.to_regprocedure(signature) IS NOT NULL
                )
            """
        ),
        {"signatures": list(FUNCTION_SIGNATURES)},
    ).scalar_one()
    if existing_objects is True:
        raise RuntimeError("I1C.1 objects already exist")

    app_state = connection.execute(
        sa.text(
            """
            SELECT stored_role.rolsuper,
                   stored_role.rolbypassrls,
                   stored_role.rolcreaterole,
                   stored_role.rolcreatedb,
                   stored_role.rolreplication,
                   (
                       SELECT pg_catalog.count(*)
                       FROM pg_catalog.pg_auth_members AS membership
                       WHERE membership.member = stored_role.oid
                   ) AS inherited_role_count
            FROM pg_catalog.pg_roles AS stored_role
            WHERE stored_role.rolname = :app_role
            """
        ),
        {"app_role": APP_ROLE},
    ).one_or_none()
    if app_state is None or tuple(app_state) != (False, False, False, False, False, 0):
        raise RuntimeError("I1C.1 application role precondition failed")

    default_table_privileges = set(
        connection.execute(
            sa.text(
                """
                SELECT privilege.privilege_type
                FROM pg_catalog.pg_default_acl AS defaults
                JOIN pg_catalog.pg_namespace AS stored_schema
                  ON stored_schema.oid = defaults.defaclnamespace
                CROSS JOIN LATERAL pg_catalog.aclexplode(defaults.defaclacl) AS privilege
                JOIN pg_catalog.pg_roles AS grantee
                  ON grantee.oid = privilege.grantee
                JOIN pg_catalog.pg_roles AS owner_role
                  ON owner_role.oid = defaults.defaclrole
                WHERE stored_schema.nspname = 'iam'
                  AND owner_role.rolname = :migrator_role
                  AND grantee.rolname = :app_role
                  AND defaults.defaclobjtype = 'r'
                """
            ),
            {"app_role": APP_ROLE, "migrator_role": MIGRATOR_ROLE},
        ).scalars()
    )
    if default_table_privileges != {"SELECT", "INSERT", "UPDATE", "DELETE"}:
        raise RuntimeError("I1C.1 default table privilege precondition failed")

    public_function_execute = connection.execute(
        sa.text(
            """
            SELECT pg_catalog.count(*)
            FROM pg_catalog.pg_default_acl AS defaults
            JOIN pg_catalog.pg_namespace AS stored_schema
              ON stored_schema.oid = defaults.defaclnamespace
            CROSS JOIN LATERAL pg_catalog.aclexplode(defaults.defaclacl) AS privilege
            JOIN pg_catalog.pg_roles AS owner_role
              ON owner_role.oid = defaults.defaclrole
            WHERE stored_schema.nspname = 'iam'
              AND owner_role.rolname = :migrator_role
              AND defaults.defaclobjtype = 'f'
              AND privilege.grantee = 0
              AND privilege.privilege_type = 'EXECUTE'
            """
        ),
        {"migrator_role": MIGRATOR_ROLE},
    ).scalar_one()
    if public_function_execute != 0:
        raise RuntimeError("I1C.1 default function privilege precondition failed")


def _validate_created_objects(connection: Connection) -> None:
    table_states = connection.execute(
        sa.text(
            """
            SELECT stored_table.relname,
                   pg_catalog.pg_get_userbyid(stored_table.relowner) AS owner,
                   stored_table.relrowsecurity,
                   stored_table.relforcerowsecurity,
                   (
                       SELECT pg_catalog.count(*)
                       FROM pg_catalog.aclexplode(
                           COALESCE(
                               stored_table.relacl,
                               pg_catalog.acldefault('r', stored_table.relowner)
                           )
                       ) AS privilege
                       WHERE privilege.grantee = 0
                          OR privilege.grantee = (
                              SELECT oid FROM pg_catalog.pg_roles WHERE rolname = :app_role
                          )
                   ) AS external_privileges,
                   (
                       SELECT pg_catalog.count(*)
                       FROM pg_catalog.pg_attribute AS stored_column
                       WHERE stored_column.attrelid = stored_table.oid
                         AND stored_column.attnum > 0
                         AND NOT stored_column.attisdropped
                         AND stored_column.attacl IS NOT NULL
                         AND pg_catalog.cardinality(stored_column.attacl) > 0
                   ) AS column_grants
            FROM pg_catalog.pg_class AS stored_table
            JOIN pg_catalog.pg_namespace AS stored_schema
              ON stored_schema.oid = stored_table.relnamespace
            WHERE stored_schema.nspname = 'iam'
              AND stored_table.relname = ANY(:table_names)
              AND stored_table.relkind = 'r'
            ORDER BY stored_table.relname
            """
        ),
        {"app_role": APP_ROLE, "table_names": [EVENTS_TABLE, MEMBERSHIPS_TABLE]},
    ).all()
    expected_states = [
        (EVENTS_TABLE, MIGRATOR_ROLE, False, False, 0, 0),
        (MEMBERSHIPS_TABLE, MIGRATOR_ROLE, False, False, 0, 0),
    ]
    if table_states != expected_states:
        raise RuntimeError("I1C.1 table security postcondition failed")

    constraint_rows = connection.execute(
        sa.text(
            """
            SELECT stored_table.relname,
                   stored_constraint.conname,
                   stored_constraint.contype,
                   pg_catalog.pg_get_constraintdef(stored_constraint.oid, true)
            FROM pg_catalog.pg_constraint AS stored_constraint
            JOIN pg_catalog.pg_class AS stored_table
              ON stored_table.oid = stored_constraint.conrelid
            JOIN pg_catalog.pg_namespace AS stored_schema
              ON stored_schema.oid = stored_table.relnamespace
            WHERE stored_schema.nspname = 'iam'
              AND stored_table.relname = ANY(:table_names)
            """
        ),
        {"table_names": [EVENTS_TABLE, MEMBERSHIPS_TABLE]},
    ).all()
    constraints_by_table = _explicit_constraints_by_table(constraint_rows)
    if constraints_by_table != {
        MEMBERSHIPS_TABLE: MEMBERSHIP_CONSTRAINT_NAMES,
        EVENTS_TABLE: EVENT_CONSTRAINT_NAMES,
    }:
        raise RuntimeError("I1C.1 constraint postcondition failed")
    if not _critical_event_check_definitions_match(constraint_rows):
        raise RuntimeError("I1C.1 critical CHECK definition postcondition failed")

    index_rows = connection.execute(
        sa.text(
            """
            SELECT stored_table.relname, stored_index.relname
            FROM pg_catalog.pg_index AS index_definition
            JOIN pg_catalog.pg_class AS stored_table
              ON stored_table.oid = index_definition.indrelid
            JOIN pg_catalog.pg_class AS stored_index
              ON stored_index.oid = index_definition.indexrelid
            JOIN pg_catalog.pg_namespace AS stored_schema
              ON stored_schema.oid = stored_table.relnamespace
            WHERE stored_schema.nspname = 'iam'
              AND stored_table.relname = ANY(:table_names)
            """
        ),
        {"table_names": [EVENTS_TABLE, MEMBERSHIPS_TABLE]},
    ).all()
    indexes_by_table = {
        table_name: {name for row_table, name in index_rows if row_table == table_name}
        for table_name in (MEMBERSHIPS_TABLE, EVENTS_TABLE)
    }
    if indexes_by_table != {
        MEMBERSHIPS_TABLE: MEMBERSHIP_INDEX_NAMES,
        EVENTS_TABLE: EVENT_INDEX_NAMES,
    }:
        raise RuntimeError("I1C.1 index postcondition failed")

    for signature in FUNCTION_SIGNATURES:
        function_state = connection.execute(
            sa.text(
                """
                SELECT pg_catalog.pg_get_userbyid(stored_function.proowner),
                       stored_function.prosecdef,
                       stored_function.provolatile,
                       function_language.lanname,
                       stored_function.proconfig,
                       pg_catalog.has_function_privilege(
                           :app_role, stored_function.oid, 'EXECUTE'
                       ),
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
                       )
                FROM pg_catalog.pg_proc AS stored_function
                JOIN pg_catalog.pg_language AS function_language
                  ON function_language.oid = stored_function.prolang
                WHERE stored_function.oid = pg_catalog.to_regprocedure(:signature)
                """
            ),
            {"app_role": APP_ROLE, "signature": signature},
        ).one_or_none()
        if function_state is None or tuple(function_state) != (
            MIGRATOR_ROLE,
            True,
            "v",
            "plpgsql",
            ["search_path=pg_catalog"],
            False,
            False,
        ):
            raise RuntimeError("I1C.1 function security postcondition failed")


INVITE_FUNCTION_SQL = """
CREATE FUNCTION iam.internal_invite_membership(
    p_tenant_id uuid,
    p_target_principal_id uuid,
    p_actor_principal_id uuid,
    p_source text,
    p_reason text,
    p_correlation_id uuid
) RETURNS TABLE (
    result_code text,
    membership_id uuid,
    status text,
    version_no bigint,
    authorization_version bigint,
    event_id uuid
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    v_reason text;
    v_now timestamp with time zone;
    v_tenant_status text;
    v_target_status text;
    v_membership_id uuid;
    v_event_id uuid;
    v_event_type text;
    v_event_tenant_id uuid;
    v_event_membership_id uuid;
    v_event_target_principal_id uuid;
    v_event_actor_principal_id uuid;
    v_event_source text;
    v_event_reason text;
    v_event_new_status text;
    v_event_new_version_no bigint;
    v_event_new_authorization_version bigint;
BEGIN
    IF p_tenant_id IS NULL OR p_target_principal_id IS NULL
       OR p_correlation_id IS NULL THEN
        RAISE EXCEPTION 'invalid membership lifecycle input' USING ERRCODE = '22023';
    END IF;
    IF p_source IS NULL OR p_source NOT IN ('BOOTSTRAP', 'MIGRATION', 'SYSTEM') THEN
        RAISE EXCEPTION 'invalid membership lifecycle source' USING ERRCODE = '22023';
    END IF;
    v_reason := pg_catalog.btrim(p_reason);
    IF v_reason IS NULL OR pg_catalog.char_length(v_reason) NOT BETWEEN 1 AND 500 THEN
        RAISE EXCEPTION 'invalid membership lifecycle reason' USING ERRCODE = '22023';
    END IF;

    -- Serializa replays; una colisión solo añade serialización y no identifica filas.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(p_correlation_id::text, 0)
    );

    SELECT stored_event.event_id,
           stored_event.event_type,
           stored_event.tenant_id,
           stored_event.membership_id,
           stored_membership.principal_id,
           stored_event.actor_principal_id,
           stored_event.source,
           stored_event.reason,
           stored_event.new_status,
           stored_event.new_version_no,
           stored_event.new_authorization_version
    INTO v_event_id,
         v_event_type,
         v_event_tenant_id,
         v_event_membership_id,
         v_event_target_principal_id,
         v_event_actor_principal_id,
         v_event_source,
         v_event_reason,
         v_event_new_status,
         v_event_new_version_no,
         v_event_new_authorization_version
    FROM iam.authorization_events AS stored_event
    JOIN iam.memberships AS stored_membership
      ON stored_membership.id = stored_event.membership_id
     AND stored_membership.tenant_id = stored_event.tenant_id
    WHERE stored_event.correlation_id = p_correlation_id;

    IF FOUND THEN
        IF v_event_type = 'MEMBERSHIP_INVITED'
           AND v_event_tenant_id = p_tenant_id
           AND v_event_target_principal_id = p_target_principal_id
           AND v_event_actor_principal_id IS NOT DISTINCT FROM p_actor_principal_id
           AND v_event_source = p_source
           AND v_event_reason = v_reason THEN
            RETURN QUERY SELECT 'NO_CHANGE'::text,
                                v_event_membership_id,
                                v_event_new_status,
                                v_event_new_version_no,
                                v_event_new_authorization_version,
                                v_event_id;
        ELSE
            RETURN QUERY SELECT 'CORRELATION_CONFLICT'::text,
                                NULL::uuid, NULL::text, NULL::bigint,
                                NULL::bigint, NULL::uuid;
        END IF;
        RETURN;
    END IF;

    SELECT stored_tenant.status
    INTO v_tenant_status
    FROM iam.tenants AS stored_tenant
    WHERE stored_tenant.id = p_tenant_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'NOT_FOUND'::text, NULL::uuid, NULL::text,
                            NULL::bigint, NULL::bigint, NULL::uuid;
        RETURN;
    END IF;

    PERFORM stored_principal.id
    FROM iam.principals AS stored_principal
    WHERE stored_principal.id = p_target_principal_id
       OR (p_actor_principal_id IS NOT NULL
           AND stored_principal.id = p_actor_principal_id)
    ORDER BY stored_principal.id
    FOR UPDATE;

    SELECT stored_principal.status
    INTO v_target_status
    FROM iam.principals AS stored_principal
    WHERE stored_principal.id = p_target_principal_id;
    IF NOT FOUND OR (
        p_actor_principal_id IS NOT NULL
        AND NOT EXISTS (
            SELECT 1 FROM iam.principals AS actor_principal
            WHERE actor_principal.id = p_actor_principal_id
        )
    ) THEN
        RETURN QUERY SELECT 'NOT_FOUND'::text, NULL::uuid, NULL::text,
                            NULL::bigint, NULL::bigint, NULL::uuid;
        RETURN;
    END IF;
    IF v_tenant_status <> 'ACTIVE' THEN
        RETURN QUERY SELECT 'TENANT_INACTIVE'::text, NULL::uuid, NULL::text,
                            NULL::bigint, NULL::bigint, NULL::uuid;
        RETURN;
    END IF;
    IF v_target_status <> 'ACTIVE' THEN
        RETURN QUERY SELECT 'PRINCIPAL_INACTIVE'::text, NULL::uuid, NULL::text,
                            NULL::bigint, NULL::bigint, NULL::uuid;
        RETURN;
    END IF;

    SELECT stored_membership.id
    INTO v_membership_id
    FROM iam.memberships AS stored_membership
    WHERE stored_membership.tenant_id = p_tenant_id
      AND stored_membership.principal_id = p_target_principal_id
    FOR UPDATE;
    IF FOUND THEN
        RETURN QUERY SELECT 'INVALID_STATE'::text, v_membership_id,
                            NULL::text, NULL::bigint, NULL::bigint, NULL::uuid;
        RETURN;
    END IF;

    v_now := pg_catalog.clock_timestamp();
    INSERT INTO iam.memberships (
        principal_id,
        tenant_id,
        status,
        authorization_version,
        invited_at,
        created_at,
        updated_at,
        created_by_principal_id,
        updated_by_principal_id,
        version_no
    ) VALUES (
        p_target_principal_id,
        p_tenant_id,
        'INVITED',
        1,
        v_now,
        v_now,
        v_now,
        p_actor_principal_id,
        p_actor_principal_id,
        1
    ) RETURNING id INTO v_membership_id;

    INSERT INTO iam.authorization_events (
        occurred_at,
        actor_principal_id,
        tenant_id,
        membership_id,
        event_type,
        reason,
        previous_status,
        new_status,
        previous_version_no,
        new_version_no,
        previous_authorization_version,
        new_authorization_version,
        correlation_id,
        source
    ) VALUES (
        v_now,
        p_actor_principal_id,
        p_tenant_id,
        v_membership_id,
        'MEMBERSHIP_INVITED',
        v_reason,
        NULL,
        'INVITED',
        NULL,
        1,
        NULL,
        1,
        p_correlation_id,
        p_source
    ) RETURNING authorization_events.event_id INTO v_event_id;

    RETURN QUERY SELECT 'APPLIED'::text, v_membership_id, 'INVITED'::text,
                        1::bigint, 1::bigint, v_event_id;
END
$function$
"""


def _transition_function_sql(
    *,
    function_name: str,
    event_type: str,
    allowed_statuses: tuple[str, ...],
    new_status: str,
    require_active: bool,
    update_assignments: str,
) -> str:
    allowed_sql = ", ".join(f"'{status}'" for status in allowed_statuses)
    active_checks = ""
    if require_active:
        active_checks = """
    IF v_tenant_status <> 'ACTIVE' THEN
        RETURN QUERY SELECT 'TENANT_INACTIVE'::text, NULL::uuid, NULL::text,
                            NULL::bigint, NULL::bigint, NULL::uuid;
        RETURN;
    END IF;
    IF v_target_status <> 'ACTIVE' THEN
        RETURN QUERY SELECT 'PRINCIPAL_INACTIVE'::text, NULL::uuid, NULL::text,
                            NULL::bigint, NULL::bigint, NULL::uuid;
        RETURN;
    END IF;
"""
    return f"""
CREATE FUNCTION iam.{function_name}(
    p_tenant_id uuid,
    p_target_principal_id uuid,
    p_membership_id uuid,
    p_expected_version bigint,
    p_actor_principal_id uuid,
    p_source text,
    p_reason text,
    p_correlation_id uuid
) RETURNS TABLE (
    result_code text,
    membership_id uuid,
    status text,
    version_no bigint,
    authorization_version bigint,
    event_id uuid
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    v_reason text;
    v_now timestamp with time zone;
    v_tenant_status text;
    v_target_status text;
    v_status text;
    v_previous_version_no bigint;
    v_previous_authorization_version bigint;
    v_new_version_no bigint;
    v_new_authorization_version bigint;
    v_event_id uuid;
    v_event_type text;
    v_event_tenant_id uuid;
    v_event_membership_id uuid;
    v_event_target_principal_id uuid;
    v_event_actor_principal_id uuid;
    v_event_source text;
    v_event_reason text;
    v_event_previous_version_no bigint;
    v_event_new_status text;
    v_event_new_version_no bigint;
    v_event_new_authorization_version bigint;
BEGIN
    IF p_tenant_id IS NULL OR p_target_principal_id IS NULL
       OR p_membership_id IS NULL OR p_expected_version IS NULL
       OR p_expected_version < 1 OR p_correlation_id IS NULL THEN
        RAISE EXCEPTION 'invalid membership lifecycle input' USING ERRCODE = '22023';
    END IF;
    IF p_source IS NULL OR p_source NOT IN ('BOOTSTRAP', 'MIGRATION', 'SYSTEM') THEN
        RAISE EXCEPTION 'invalid membership lifecycle source' USING ERRCODE = '22023';
    END IF;
    v_reason := pg_catalog.btrim(p_reason);
    IF v_reason IS NULL OR pg_catalog.char_length(v_reason) NOT BETWEEN 1 AND 500 THEN
        RAISE EXCEPTION 'invalid membership lifecycle reason' USING ERRCODE = '22023';
    END IF;

    -- Serializa replays; una colisión solo añade serialización y no identifica filas.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(p_correlation_id::text, 0)
    );

    SELECT stored_event.event_id,
           stored_event.event_type,
           stored_event.tenant_id,
           stored_event.membership_id,
           stored_membership.principal_id,
           stored_event.actor_principal_id,
           stored_event.source,
           stored_event.reason,
           stored_event.previous_version_no,
           stored_event.new_status,
           stored_event.new_version_no,
           stored_event.new_authorization_version
    INTO v_event_id,
         v_event_type,
         v_event_tenant_id,
         v_event_membership_id,
         v_event_target_principal_id,
         v_event_actor_principal_id,
         v_event_source,
         v_event_reason,
         v_event_previous_version_no,
         v_event_new_status,
         v_event_new_version_no,
         v_event_new_authorization_version
    FROM iam.authorization_events AS stored_event
    JOIN iam.memberships AS stored_membership
      ON stored_membership.id = stored_event.membership_id
     AND stored_membership.tenant_id = stored_event.tenant_id
    WHERE stored_event.correlation_id = p_correlation_id;

    IF FOUND THEN
        IF v_event_type = '{event_type}'
           AND v_event_tenant_id = p_tenant_id
           AND v_event_membership_id = p_membership_id
           AND v_event_target_principal_id = p_target_principal_id
           AND v_event_actor_principal_id IS NOT DISTINCT FROM p_actor_principal_id
           AND v_event_source = p_source
           AND v_event_reason = v_reason
           AND v_event_previous_version_no = p_expected_version THEN
            RETURN QUERY SELECT 'NO_CHANGE'::text,
                                v_event_membership_id,
                                v_event_new_status,
                                v_event_new_version_no,
                                v_event_new_authorization_version,
                                v_event_id;
        ELSE
            RETURN QUERY SELECT 'CORRELATION_CONFLICT'::text,
                                NULL::uuid, NULL::text, NULL::bigint,
                                NULL::bigint, NULL::uuid;
        END IF;
        RETURN;
    END IF;

    SELECT stored_tenant.status
    INTO v_tenant_status
    FROM iam.tenants AS stored_tenant
    WHERE stored_tenant.id = p_tenant_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'NOT_FOUND'::text, NULL::uuid, NULL::text,
                            NULL::bigint, NULL::bigint, NULL::uuid;
        RETURN;
    END IF;

    PERFORM stored_principal.id
    FROM iam.principals AS stored_principal
    WHERE stored_principal.id = p_target_principal_id
       OR (p_actor_principal_id IS NOT NULL
           AND stored_principal.id = p_actor_principal_id)
    ORDER BY stored_principal.id
    FOR UPDATE;

    SELECT stored_principal.status
    INTO v_target_status
    FROM iam.principals AS stored_principal
    WHERE stored_principal.id = p_target_principal_id;
    IF NOT FOUND OR (
        p_actor_principal_id IS NOT NULL
        AND NOT EXISTS (
            SELECT 1 FROM iam.principals AS actor_principal
            WHERE actor_principal.id = p_actor_principal_id
        )
    ) THEN
        RETURN QUERY SELECT 'NOT_FOUND'::text, NULL::uuid, NULL::text,
                            NULL::bigint, NULL::bigint, NULL::uuid;
        RETURN;
    END IF;
{active_checks}
    SELECT stored_membership.status,
           stored_membership.version_no,
           stored_membership.authorization_version
    INTO v_status,
         v_previous_version_no,
         v_previous_authorization_version
    FROM iam.memberships AS stored_membership
    WHERE stored_membership.id = p_membership_id
      AND stored_membership.tenant_id = p_tenant_id
      AND stored_membership.principal_id = p_target_principal_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'NOT_FOUND'::text, NULL::uuid, NULL::text,
                            NULL::bigint, NULL::bigint, NULL::uuid;
        RETURN;
    END IF;
    IF v_previous_version_no <> p_expected_version THEN
        RETURN QUERY SELECT 'VERSION_CONFLICT'::text, p_membership_id, v_status,
                            v_previous_version_no, v_previous_authorization_version,
                            NULL::uuid;
        RETURN;
    END IF;
    IF v_status NOT IN ({allowed_sql}) THEN
        RETURN QUERY SELECT 'INVALID_STATE'::text, p_membership_id, v_status,
                            v_previous_version_no, v_previous_authorization_version,
                            NULL::uuid;
        RETURN;
    END IF;

    v_now := pg_catalog.clock_timestamp();
    v_new_version_no := v_previous_version_no + 1;
    v_new_authorization_version := v_previous_authorization_version + 1;
    UPDATE iam.memberships AS stored_membership
    SET {update_assignments},
        updated_at = v_now,
        updated_by_principal_id = p_actor_principal_id,
        version_no = v_new_version_no,
        authorization_version = v_new_authorization_version
    WHERE stored_membership.id = p_membership_id;

    INSERT INTO iam.authorization_events (
        occurred_at,
        actor_principal_id,
        tenant_id,
        membership_id,
        event_type,
        reason,
        previous_status,
        new_status,
        previous_version_no,
        new_version_no,
        previous_authorization_version,
        new_authorization_version,
        correlation_id,
        source
    ) VALUES (
        v_now,
        p_actor_principal_id,
        p_tenant_id,
        p_membership_id,
        '{event_type}',
        v_reason,
        v_status,
        '{new_status}',
        v_previous_version_no,
        v_new_version_no,
        v_previous_authorization_version,
        v_new_authorization_version,
        p_correlation_id,
        p_source
    ) RETURNING authorization_events.event_id INTO v_event_id;

    RETURN QUERY SELECT 'APPLIED'::text, p_membership_id, '{new_status}'::text,
                        v_new_version_no, v_new_authorization_version, v_event_id;
END
$function$
"""


FUNCTION_SQL = (
    INVITE_FUNCTION_SQL,
    _transition_function_sql(
        function_name="internal_activate_membership",
        event_type="MEMBERSHIP_ACTIVATED",
        allowed_statuses=("INVITED",),
        new_status="ACTIVE",
        require_active=True,
        update_assignments=(
            "status = 'ACTIVE', activated_at = v_now, suspended_at = NULL, "
            "revoked_at = NULL, revoked_by_principal_id = NULL, revoke_reason = NULL"
        ),
    ),
    _transition_function_sql(
        function_name="internal_suspend_membership",
        event_type="MEMBERSHIP_SUSPENDED",
        allowed_statuses=("ACTIVE",),
        new_status="SUSPENDED",
        require_active=False,
        update_assignments="status = 'SUSPENDED', suspended_at = v_now",
    ),
    _transition_function_sql(
        function_name="internal_reactivate_membership",
        event_type="MEMBERSHIP_REACTIVATED",
        allowed_statuses=("SUSPENDED",),
        new_status="ACTIVE",
        require_active=True,
        update_assignments="status = 'ACTIVE', activated_at = v_now, suspended_at = NULL",
    ),
    _transition_function_sql(
        function_name="internal_revoke_membership",
        event_type="MEMBERSHIP_REVOKED",
        allowed_statuses=("INVITED", "ACTIVE", "SUSPENDED"),
        new_status="REVOKED",
        require_active=False,
        update_assignments=(
            "status = 'REVOKED', suspended_at = NULL, revoked_at = v_now, "
            "revoked_by_principal_id = p_actor_principal_id, revoke_reason = v_reason"
        ),
    ),
    _transition_function_sql(
        function_name="internal_reinvite_membership",
        event_type="MEMBERSHIP_REINVITED",
        allowed_statuses=("REVOKED",),
        new_status="INVITED",
        require_active=True,
        update_assignments=(
            "status = 'INVITED', invited_at = v_now, activated_at = NULL, "
            "suspended_at = NULL, revoked_at = NULL, "
            "revoked_by_principal_id = NULL, revoke_reason = NULL"
        ),
    ),
)


def upgrade() -> None:
    """Crea la frontera migrator-only de memberships y auditoría."""
    connection = op.get_bind()
    preparer = connection.dialect.identifier_preparer
    quoted_migrator_role = preparer.quote(MIGRATOR_ROLE)
    quoted_app_role = preparer.quote(APP_ROLE)

    if not context.is_offline_mode():
        _require_migrator(connection, "upgrade")
        _require_upgrade_preconditions(connection)

    op.create_table(
        MEMBERSHIPS_TABLE,
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("uuidv7()"),
            nullable=False,
        ),
        sa.Column("principal_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column(
            "authorization_version",
            sa.BigInteger(),
            server_default=sa.text("1"),
            nullable=False,
        ),
        sa.Column("invited_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("activated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("suspended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column("created_by_principal_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by_principal_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("revoked_by_principal_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("revoke_reason", sa.String(length=500), nullable=True),
        sa.Column(
            "version_no",
            sa.BigInteger(),
            server_default=sa.text("1"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["principal_id"],
            ["iam.principals.id"],
            name="fk_memberships_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_memberships_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_principal_id"],
            ["iam.principals.id"],
            name="fk_memberships_created_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["updated_by_principal_id"],
            ["iam.principals.id"],
            name="fk_memberships_updated_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["revoked_by_principal_id"],
            ["iam.principals.id"],
            name="fk_memberships_revoked_by_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_memberships"),
        sa.UniqueConstraint(
            "principal_id", "tenant_id", name="uq_memberships_principal_id_tenant_id"
        ),
        sa.UniqueConstraint("id", "tenant_id", name="uq_memberships_id_tenant_id"),
        sa.CheckConstraint(
            "status IN ('INVITED', 'ACTIVE', 'SUSPENDED', 'REVOKED')",
            name="status",
        ),
        sa.CheckConstraint("version_no >= 1", name="version_no_gte_1"),
        sa.CheckConstraint("authorization_version >= 1", name="authorization_version_gte_1"),
        sa.CheckConstraint("updated_at >= created_at", name="updated_not_before_created"),
        sa.CheckConstraint(
            "revoke_reason IS NULL OR char_length(btrim(revoke_reason)) BETWEEN 1 AND 500",
            name="revoke_reason",
        ),
        sa.CheckConstraint(
            "status <> 'INVITED' OR "
            "(invited_at IS NOT NULL AND activated_at IS NULL "
            "AND suspended_at IS NULL AND revoked_at IS NULL "
            "AND revoked_by_principal_id IS NULL AND revoke_reason IS NULL)",
            name="invited_state",
        ),
        sa.CheckConstraint(
            "status <> 'ACTIVE' OR "
            "(invited_at IS NOT NULL AND activated_at IS NOT NULL "
            "AND suspended_at IS NULL AND revoked_at IS NULL "
            "AND revoked_by_principal_id IS NULL AND revoke_reason IS NULL)",
            name="active_state",
        ),
        sa.CheckConstraint(
            "status <> 'SUSPENDED' OR "
            "(invited_at IS NOT NULL AND activated_at IS NOT NULL "
            "AND suspended_at IS NOT NULL AND revoked_at IS NULL "
            "AND revoked_by_principal_id IS NULL AND revoke_reason IS NULL)",
            name="suspended_state",
        ),
        sa.CheckConstraint(
            "status <> 'REVOKED' OR "
            "(invited_at IS NOT NULL AND suspended_at IS NULL "
            "AND revoked_at IS NOT NULL AND revoke_reason IS NOT NULL "
            "AND char_length(btrim(revoke_reason)) BETWEEN 1 AND 500)",
            name="revoked_state",
        ),
        sa.CheckConstraint(
            "activated_at IS NULL OR activated_at >= invited_at",
            name="activated_not_before_invited",
        ),
        sa.CheckConstraint(
            "suspended_at IS NULL OR suspended_at >= activated_at",
            name="suspended_not_before_activated",
        ),
        sa.CheckConstraint(
            "revoked_at IS NULL OR revoked_at >= invited_at",
            name="revoked_not_before_invited",
        ),
        sa.CheckConstraint(
            "revoked_at IS NULL OR activated_at IS NULL OR revoked_at >= activated_at",
            name="revoked_not_before_activated",
        ),
        sa.CheckConstraint(
            "status = 'REVOKED' OR (revoked_by_principal_id IS NULL AND revoke_reason IS NULL)",
            name="non_revoked_has_no_revocation",
        ),
        schema="iam",
    )
    op.create_index(
        "ix_memberships_principal_id_status",
        MEMBERSHIPS_TABLE,
        ["principal_id", "status"],
        schema="iam",
    )
    op.create_index(
        "ix_memberships_tenant_id_status",
        MEMBERSHIPS_TABLE,
        ["tenant_id", "status"],
        schema="iam",
    )

    op.create_table(
        EVENTS_TABLE,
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
        sa.Column("actor_principal_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("membership_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_type", sa.String(length=32), nullable=False),
        sa.Column("reason", sa.String(length=500), nullable=False),
        sa.Column("previous_status", sa.String(length=16), nullable=True),
        sa.Column("new_status", sa.String(length=16), nullable=False),
        sa.Column("previous_version_no", sa.BigInteger(), nullable=True),
        sa.Column("new_version_no", sa.BigInteger(), nullable=False),
        sa.Column("previous_authorization_version", sa.BigInteger(), nullable=True),
        sa.Column("new_authorization_version", sa.BigInteger(), nullable=False),
        sa.Column("correlation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source", sa.String(length=16), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_authorization_events_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["membership_id", "tenant_id"],
            ["iam.memberships.id", "iam.memberships.tenant_id"],
            name="fk_authorization_events_membership_id_tenant_id_memberships",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["actor_principal_id"],
            ["iam.principals.id"],
            name="fk_authorization_events_actor_principal_id_principals",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("event_id", name="pk_authorization_events"),
        sa.UniqueConstraint("correlation_id", name="uq_authorization_events_correlation_id"),
        sa.CheckConstraint(
            "event_type IN ('MEMBERSHIP_INVITED', 'MEMBERSHIP_ACTIVATED', "
            "'MEMBERSHIP_SUSPENDED', 'MEMBERSHIP_REACTIVATED', "
            "'MEMBERSHIP_REVOKED', 'MEMBERSHIP_REINVITED')",
            name="event_type",
        ),
        sa.CheckConstraint("source IN ('BOOTSTRAP', 'MIGRATION', 'SYSTEM')", name="source"),
        sa.CheckConstraint("char_length(btrim(reason)) BETWEEN 1 AND 500", name="reason"),
        sa.CheckConstraint(
            "previous_status IS NULL OR "
            "previous_status IN ('INVITED', 'ACTIVE', 'SUSPENDED', 'REVOKED')",
            name="previous_status",
        ),
        sa.CheckConstraint(
            "new_status IN ('INVITED', 'ACTIVE', 'SUSPENDED', 'REVOKED')",
            name="new_status",
        ),
        sa.CheckConstraint("new_version_no >= 1", name="new_version_no_gte_1"),
        sa.CheckConstraint(
            "new_authorization_version >= 1",
            name="new_authorization_version_gte_1",
        ),
        sa.CheckConstraint(
            "((previous_version_no IS NULL "
            "AND previous_authorization_version IS NULL) OR "
            "(previous_version_no IS NOT NULL AND previous_version_no >= 1 "
            "AND previous_authorization_version IS NOT NULL "
            "AND previous_authorization_version >= 1)) IS TRUE",
            name="previous_versions_pair",
        ),
        sa.CheckConstraint(
            "((event_type = 'MEMBERSHIP_INVITED' "
            "AND previous_version_no IS NULL "
            "AND previous_authorization_version IS NULL "
            "AND new_version_no = 1 AND new_authorization_version = 1) OR "
            "(event_type <> 'MEMBERSHIP_INVITED' "
            "AND previous_version_no IS NOT NULL "
            "AND previous_authorization_version IS NOT NULL "
            "AND new_version_no = previous_version_no + 1 "
            "AND new_authorization_version = previous_authorization_version + 1)) IS TRUE",
            name="version_progression",
        ),
        sa.CheckConstraint(
            "(CASE event_type "
            "WHEN 'MEMBERSHIP_INVITED' THEN "
            "previous_status IS NULL AND new_status = 'INVITED' "
            "WHEN 'MEMBERSHIP_ACTIVATED' THEN "
            "previous_status IS NOT NULL "
            "AND previous_status = 'INVITED' AND new_status = 'ACTIVE' "
            "WHEN 'MEMBERSHIP_SUSPENDED' THEN "
            "previous_status IS NOT NULL "
            "AND previous_status = 'ACTIVE' AND new_status = 'SUSPENDED' "
            "WHEN 'MEMBERSHIP_REACTIVATED' THEN "
            "previous_status IS NOT NULL "
            "AND previous_status = 'SUSPENDED' AND new_status = 'ACTIVE' "
            "WHEN 'MEMBERSHIP_REVOKED' THEN "
            "previous_status IS NOT NULL "
            "AND previous_status IN ('INVITED', 'ACTIVE', 'SUSPENDED') "
            "AND new_status = 'REVOKED' "
            "WHEN 'MEMBERSHIP_REINVITED' THEN "
            "previous_status IS NOT NULL "
            "AND previous_status = 'REVOKED' AND new_status = 'INVITED' "
            "ELSE FALSE END) IS TRUE",
            name="event_transition",
        ),
        schema="iam",
    )
    op.create_index(
        "ix_authorization_events_membership_id_occurred_at",
        EVENTS_TABLE,
        ["membership_id", "occurred_at"],
        schema="iam",
    )
    op.create_index(
        "ix_authorization_events_tenant_id_occurred_at",
        EVENTS_TABLE,
        ["tenant_id", "occurred_at"],
        schema="iam",
    )
    op.create_index(
        "ix_authorization_events_actor_principal_id_occurred_at",
        EVENTS_TABLE,
        ["actor_principal_id", "occurred_at"],
        schema="iam",
    )

    for table_name in (MEMBERSHIPS_TABLE, EVENTS_TABLE):
        op.execute(f"ALTER TABLE iam.{table_name} OWNER TO {quoted_migrator_role}")
        op.execute(f"REVOKE ALL ON TABLE iam.{table_name} FROM PUBLIC")
        op.execute(f"REVOKE ALL ON TABLE iam.{table_name} FROM {quoted_app_role}")

    for function_sql in FUNCTION_SQL:
        op.execute(function_sql)
    for signature in FUNCTION_SIGNATURES:
        op.execute(f"ALTER FUNCTION {signature} OWNER TO {quoted_migrator_role}")
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM {quoted_app_role}")

    if not context.is_offline_mode():
        _validate_created_objects(connection)


def downgrade() -> None:
    """Revierte I1C.1 únicamente cuando ambas tablas están vacías."""
    connection = op.get_bind()
    preparer = connection.dialect.identifier_preparer
    quoted_app_role = preparer.quote(APP_ROLE)

    if not context.is_offline_mode():
        _require_migrator(connection, "downgrade")
        current_revision = connection.execute(
            sa.text("SELECT version_num FROM alembic_version")
        ).scalar_one()
        if current_revision != revision:
            raise RuntimeError("I1C.1 downgrade revision precondition failed")
        _validate_created_objects(connection)

    op.execute("LOCK TABLE iam.memberships, iam.authorization_events IN ACCESS EXCLUSIVE MODE")
    op.execute(
        """
DO $guard$
BEGIN
    IF EXISTS (SELECT 1 FROM iam.authorization_events)
       OR EXISTS (SELECT 1 FROM iam.memberships) THEN
        RAISE EXCEPTION 'I1C.1 contains rows; downgrade rejected';
    END IF;
END
$guard$
"""
    )

    for signature in reversed(FUNCTION_SIGNATURES):
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM {quoted_app_role}")
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
        op.execute(f"DROP FUNCTION {signature}")

    op.execute(f"REVOKE ALL ON TABLE iam.{EVENTS_TABLE} FROM {quoted_app_role}")
    op.execute(f"REVOKE ALL ON TABLE iam.{EVENTS_TABLE} FROM PUBLIC")
    op.drop_index(
        "ix_authorization_events_actor_principal_id_occurred_at",
        table_name=EVENTS_TABLE,
        schema="iam",
    )
    op.drop_index(
        "ix_authorization_events_tenant_id_occurred_at",
        table_name=EVENTS_TABLE,
        schema="iam",
    )
    op.drop_index(
        "ix_authorization_events_membership_id_occurred_at",
        table_name=EVENTS_TABLE,
        schema="iam",
    )
    op.drop_table(EVENTS_TABLE, schema="iam")

    op.execute(f"REVOKE ALL ON TABLE iam.{MEMBERSHIPS_TABLE} FROM {quoted_app_role}")
    op.execute(f"REVOKE ALL ON TABLE iam.{MEMBERSHIPS_TABLE} FROM PUBLIC")
    op.drop_index(
        "ix_memberships_tenant_id_status",
        table_name=MEMBERSHIPS_TABLE,
        schema="iam",
    )
    op.drop_index(
        "ix_memberships_principal_id_status",
        table_name=MEMBERSHIPS_TABLE,
        schema="iam",
    )
    op.drop_table(MEMBERSHIPS_TABLE, schema="iam")
