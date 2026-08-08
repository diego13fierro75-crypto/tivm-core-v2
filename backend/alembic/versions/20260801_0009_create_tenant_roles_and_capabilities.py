"""Crea roles tenant, capabilities y asignaciones auditadas.

Revision ID: 20260801_0009
Revises: 20260801_0008
Create Date: 2026-08-01 00:00:02
"""

import re
from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
from sqlalchemy.engine import Connection

from alembic import context, op

revision: str = "20260801_0009"
down_revision: str | Sequence[str] | None = "20260801_0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
APP_ROLE = "tivm_core_app"
TABLE_NAMES = (
    "capabilities",
    "tenant_roles",
    "tenant_role_capabilities",
    "membership_roles",
    "authorization_role_events",
)
EXPLICIT_CONSTRAINT_NAMES = {
    "capabilities": {
        "pk_capabilities",
        "uq_capabilities_code",
        "ck_capabilities_code_catalog",
        "ck_capabilities_code_format",
        "ck_capabilities_description",
        "ck_capabilities_scope",
        "ck_capabilities_is_system",
        "ck_capabilities_status",
        "ck_capabilities_version_no",
        "ck_capabilities_updated_not_before_created",
    },
    "tenant_roles": {
        "pk_tenant_roles",
        "fk_tenant_roles_tenant_id_tenants",
        "uq_tenant_roles_tenant_id_code",
        "uq_tenant_roles_id_tenant_id",
        "ck_tenant_roles_code",
        "ck_tenant_roles_display_name",
        "ck_tenant_roles_description",
        "ck_tenant_roles_is_system",
        "ck_tenant_roles_status",
        "ck_tenant_roles_version_no",
        "ck_tenant_roles_updated_not_before_created",
    },
    "tenant_role_capabilities": {
        "pk_tenant_role_capabilities",
        "fk_tenant_role_caps_role_tenant_roles",
        "fk_tenant_role_caps_capability_capabilities",
        "fk_tenant_role_caps_created_by_principals",
    },
    "membership_roles": {
        "pk_membership_roles",
        "fk_membership_roles_membership_tenant_memberships",
        "fk_membership_roles_role_tenant_tenant_roles",
        "fk_membership_roles_assigned_by_principals",
        "fk_membership_roles_revoked_by_principals",
        "uq_membership_roles_membership_id_role_id",
        "uq_membership_roles_event_identity",
        "ck_membership_roles_status",
        "ck_membership_roles_version_no",
        "ck_membership_roles_revoke_reason",
        "ck_membership_roles_assigned_not_before_created",
        "ck_membership_roles_updated_not_before_created",
        "ck_membership_roles_revoked_not_before_assigned",
        "ck_membership_roles_state",
    },
    "authorization_role_events": {
        "pk_authorization_role_events",
        "fk_auth_role_events_tenant_tenants",
        "fk_auth_role_events_actor_principals",
        "fk_auth_role_events_assignment_identity",
        "uq_authorization_role_events_correlation_id",
        "ck_authorization_role_events_event_type",
        "ck_authorization_role_events_source",
        "ck_authorization_role_events_reason",
        "ck_authorization_role_events_assignment_statuses",
        "ck_authorization_role_events_event_family",
        "ck_authorization_role_events_version_values",
        "ck_authorization_role_events_event_transition",
    },
}

CAPABILITY_SEED = (
    ("2dfc6def-eae4-599a-9932-60847b5bbf05", "tenant.memberships.read", "Read tenant memberships."),
    (
        "a6238c9f-9564-595a-900f-ca798aca0d16",
        "tenant.memberships.invite",
        "Invite principals to the tenant.",
    ),
    (
        "3e3f6258-ad37-5422-b1ce-083d01c0208a",
        "tenant.memberships.activate",
        "Activate invited tenant memberships.",
    ),
    (
        "37c5ec0d-17aa-5c8f-9ac9-a6f022f89eb1",
        "tenant.memberships.suspend",
        "Suspend active tenant memberships.",
    ),
    (
        "a9acb4e7-2294-5bcb-88bf-07d1faaafcd0",
        "tenant.memberships.revoke",
        "Revoke tenant memberships.",
    ),
    (
        "77dcd5e4-3425-5d39-b2ce-373919db71a9",
        "tenant.memberships.reinvite",
        "Reinvite revoked tenant memberships.",
    ),
    (
        "4edb8eb9-9cdb-5f5f-b928-8e37d89fea8a",
        "tenant.roles.read",
        "Read tenant roles and assignments.",
    ),
    (
        "11acba0c-dca2-53bf-a2fd-9a5be8b1bf52",
        "tenant.roles.assign",
        "Assign non-OWNER tenant roles.",
    ),
    (
        "cf41188f-d844-5a20-832c-a880ce11d25b",
        "tenant.roles.revoke",
        "Revoke non-OWNER tenant role assignments.",
    ),
    (
        "06837b71-4c2c-524a-b79d-91065d3c4f00",
        "tenant.authorization.audit.read",
        "Read tenant authorization audit events.",
    ),
    (
        "0c2e1512-f3f8-5651-82f5-6a5b4a04bce0",
        "tenant.owners.manage",
        "Assign and revoke OWNER role assignments.",
    ),
)
CAPABILITY_CODES = tuple(item[1] for item in CAPABILITY_SEED)

CANONICAL_CAPABILITY_ROWS_SQL = ",\n".join(
    "("
    + ",".join(
        (
            f"'{identifier}'",
            f"'{code}'",
            f"'{description}'",
            "'TENANT'",
            "true",
            "'ACTIVE'",
            "1",
        )
    )
    + ")"
    for identifier, code, description in CAPABILITY_SEED
)
CANONICAL_CAPABILITY_DRIFT_SQL = f"""
    (SELECT pg_catalog.count(*) FROM iam.capabilities AS counted_capability) <> 11
    OR EXISTS (
        SELECT 1
          FROM iam.capabilities AS stored_capability
         WHERE (
             stored_capability.id::text,
             stored_capability.code,
             stored_capability.description,
             stored_capability.scope,
             stored_capability.is_system,
             stored_capability.status,
             stored_capability.version_no
         ) NOT IN (
             {CANONICAL_CAPABILITY_ROWS_SQL}
         )
    )
""".strip()
CANONICAL_TENANT_PROVISIONING_DRIFT_SQL = f"""
    ({CANONICAL_CAPABILITY_DRIFT_SQL})
    OR (SELECT pg_catalog.count(*)
          FROM iam.tenant_roles AS counted_role
         WHERE counted_role.tenant_id=p_tenant_id) <> 3
    OR EXISTS (
        SELECT 1
          FROM iam.tenant_roles AS stored_role
         WHERE stored_role.tenant_id=p_tenant_id
           AND (
               stored_role.code,
               stored_role.display_name,
               stored_role.description,
               stored_role.is_system,
               stored_role.status,
               stored_role.version_no
           ) NOT IN (
               ('OWNER','Owner',
                'Full tenant authorization, including OWNER management.',true,'ACTIVE',1),
               ('TENANT_ADMIN','Tenant administrator',
                'Manages memberships and non-OWNER role assignments.',true,'ACTIVE',1),
               ('AUDITOR','Auditor',
                'Read-only access to memberships, roles, and authorization audit.',
                true,'ACTIVE',1)
           )
    )
    OR (SELECT pg_catalog.count(*)
          FROM iam.tenant_role_capabilities AS counted_mapping
         WHERE counted_mapping.tenant_id=p_tenant_id) <> 24
    OR EXISTS (
        SELECT 1
          FROM iam.tenant_role_capabilities AS stored_mapping
          LEFT JOIN iam.tenant_roles AS mapped_role
            ON mapped_role.id=stored_mapping.role_id
           AND mapped_role.tenant_id=stored_mapping.tenant_id
         LEFT JOIN iam.capabilities AS mapped_capability
            ON mapped_capability.id=stored_mapping.capability_id
         WHERE stored_mapping.tenant_id=p_tenant_id
           AND (
               mapped_role.code='OWNER'
               OR (mapped_role.code='TENANT_ADMIN'
                   AND mapped_capability.code<>'tenant.owners.manage')
               OR (mapped_role.code='AUDITOR' AND mapped_capability.code IN (
                   'tenant.memberships.read',
                   'tenant.roles.read',
                   'tenant.authorization.audit.read'
               ))
           ) IS NOT TRUE
    )
    OR (SELECT pg_catalog.count(*)
          FROM iam.authorization_role_events AS provisioning_event
         WHERE provisioning_event.tenant_id=p_tenant_id
           AND provisioning_event.event_type='SYSTEM_ROLES_PROVISIONED') <> 1
    OR EXISTS (
        SELECT 1
          FROM iam.tenant_role_capabilities AS stored_mapping
          JOIN iam.authorization_role_events AS provisioning_event
            ON provisioning_event.tenant_id=stored_mapping.tenant_id
           AND provisioning_event.event_type='SYSTEM_ROLES_PROVISIONED'
         WHERE stored_mapping.tenant_id=p_tenant_id
           AND stored_mapping.created_by_principal_id
               IS DISTINCT FROM provisioning_event.actor_principal_id
    )
""".strip()

PROVISION_SIGNATURE = "iam.internal_provision_tenant_system_roles(uuid, uuid, text, text, uuid)"
ASSIGN_SIGNATURE = (
    "iam.internal_assign_membership_role(uuid, uuid, uuid, uuid, bigint, uuid, text, text, uuid)"
)
REVOKE_ROLE_SIGNATURE = (
    "iam.internal_revoke_membership_role(uuid, uuid, uuid, uuid, uuid, bigint, bigint, "
    "uuid, text, text, uuid)"
)
REASSIGN_SIGNATURE = (
    "iam.internal_reassign_membership_role(uuid, uuid, uuid, uuid, uuid, bigint, bigint, "
    "uuid, text, text, uuid)"
)
RESOLVE_SIGNATURE = "iam.internal_resolve_membership_capabilities(uuid, uuid)"
SUSPEND_SIGNATURE = (
    "iam.internal_suspend_membership(uuid, uuid, uuid, bigint, uuid, text, text, uuid)"
)
REVOKE_MEMBERSHIP_SIGNATURE = (
    "iam.internal_revoke_membership(uuid, uuid, uuid, bigint, uuid, text, text, uuid)"
)
NEW_FUNCTION_SIGNATURES = (
    PROVISION_SIGNATURE,
    ASSIGN_SIGNATURE,
    REVOKE_ROLE_SIGNATURE,
    REASSIGN_SIGNATURE,
    RESOLVE_SIGNATURE,
)
ALL_FUNCTION_SIGNATURES = NEW_FUNCTION_SIGNATURES + (
    SUSPEND_SIGNATURE,
    REVOKE_MEMBERSHIP_SIGNATURE,
)


def _quoted(values: Sequence[str]) -> str:
    return ", ".join(f"'{value}'" for value in values)


def _normalize_definition(value: str) -> str:
    """Normaliza solo diferencias conocidas del deparser de PostgreSQL."""
    normalized = value.upper()
    normalized = re.sub(r"::(?:CHARACTER VARYING|TEXT\[\]|TEXT)", "", normalized)
    normalized = re.sub(
        r"=\s*ANY\s*\(\s*ARRAY\[(.*?)\]\s*\)",
        r" IN (\1)",
        normalized,
        flags=re.DOTALL,
    )
    normalized = re.sub(r"^\s*CHECK\s*", "", normalized)
    return re.sub(r"\s+", "", normalized)


def _function_body(definition: str) -> str:
    """Extrae el cuerpo PL/pgSQL/SQL sin debilitar operadores ni literales."""
    marker = "AS $function$"
    if definition.count(marker) != 1 or not definition.rstrip().endswith("$function$"):
        raise RuntimeError("I1C.2 internal function definition is malformed")
    return definition.split(marker, maxsplit=1)[1].rsplit("$function$", maxsplit=1)[0]


def _normalize_function_body(value: str) -> str:
    return re.sub(r"\s+", "", value)


def _validate_function_body(
    connection: Connection, signature: str, expected_definition: str
) -> None:
    stored_body = connection.execute(
        sa.text(
            "SELECT stored_function.prosrc FROM pg_catalog.pg_proc AS stored_function "
            "WHERE stored_function.oid=pg_catalog.to_regprocedure(:signature)"
        ),
        {"signature": signature},
    ).scalar_one_or_none()
    if stored_body is None or _normalize_function_body(stored_body) != _normalize_function_body(
        _function_body(expected_definition)
    ):
        raise RuntimeError("I1C.2 internal function body postcondition failed")


def _require_migrator(connection: Connection, operation: str) -> None:
    if connection.execute(sa.text("SELECT current_user")).scalar_one() != MIGRATOR_ROLE:
        raise RuntimeError(f"I1C.2 {operation} requires the dedicated migrator role")


def _require_upgrade_preconditions(connection: Connection) -> None:
    if (
        connection.execute(sa.text("SELECT version_num FROM alembic_version")).scalar_one()
        != down_revision
    ):
        raise RuntimeError("I1C.2 Alembic revision precondition failed")

    base_objects = connection.execute(
        sa.text(
            """
            SELECT stored_table.relname,
                   pg_catalog.pg_get_userbyid(stored_table.relowner)
            FROM pg_catalog.pg_class AS stored_table
            JOIN pg_catalog.pg_namespace AS stored_schema
              ON stored_schema.oid = stored_table.relnamespace
            WHERE stored_schema.nspname = 'iam'
              AND stored_table.relname IN (
                  'tenants','principals','memberships','authorization_events'
              )
              AND stored_table.relkind = 'r'
            ORDER BY stored_table.relname
            """
        )
    ).all()
    if base_objects != [
        ("authorization_events", MIGRATOR_ROLE),
        ("memberships", MIGRATOR_ROLE),
        ("principals", MIGRATOR_ROLE),
        ("tenants", MIGRATOR_ROLE),
    ]:
        raise RuntimeError("I1C.2 base object precondition failed")

    if (
        connection.execute(
            sa.text("SELECT pg_catalog.to_regprocedure('uuidv7()') IS NOT NULL")
        ).scalar_one()
        is not True
    ):
        raise RuntimeError("I1C.2 uuidv7 precondition failed")

    app_state = connection.execute(
        sa.text(
            """
            SELECT stored_role.rolsuper, stored_role.rolbypassrls,
                   stored_role.rolcreaterole, stored_role.rolcreatedb,
                   stored_role.rolreplication,
                   (SELECT pg_catalog.count(*)
                      FROM pg_catalog.pg_auth_members AS membership
                     WHERE membership.member = stored_role.oid)
            FROM pg_catalog.pg_roles AS stored_role
            WHERE stored_role.rolname = :app_role
            """
        ),
        {"app_role": APP_ROLE},
    ).one_or_none()
    if app_state is None or tuple(app_state) != (False, False, False, False, False, 0):
        raise RuntimeError("I1C.2 application role precondition failed")

    default_table_privileges = set(
        connection.execute(
            sa.text(
                """
                SELECT privilege.privilege_type
                FROM pg_catalog.pg_default_acl AS defaults
                JOIN pg_catalog.pg_namespace AS stored_schema
                  ON stored_schema.oid = defaults.defaclnamespace
                CROSS JOIN LATERAL pg_catalog.aclexplode(defaults.defaclacl) AS privilege
                JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = privilege.grantee
                JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid = defaults.defaclrole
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
        raise RuntimeError("I1C.2 default privilege precondition failed")

    if connection.execute(
        sa.text(
            """
            SELECT EXISTS (
                SELECT 1 FROM pg_catalog.unnest(CAST(:tables AS text[])) AS table_name
                WHERE pg_catalog.to_regclass('iam.' || table_name) IS NOT NULL
            ) OR EXISTS (
                SELECT 1 FROM pg_catalog.unnest(CAST(:functions AS text[])) AS signature
                WHERE pg_catalog.to_regprocedure(signature) IS NOT NULL
            )
            """
        ),
        {"tables": list(TABLE_NAMES), "functions": list(NEW_FUNCTION_SIGNATURES)},
    ).scalar_one():
        raise RuntimeError("I1C.2 objects already exist")

    row_counts = connection.execute(
        sa.text(
            """
            SELECT (SELECT pg_catalog.count(*) FROM iam.tenants),
                   (SELECT pg_catalog.count(*) FROM iam.memberships),
                   (SELECT pg_catalog.count(*) FROM iam.authorization_events)
            """
        )
    ).one()
    if tuple(row_counts) != (0, 0, 0):
        raise RuntimeError("I1C.2 requires an empty pre-bootstrap tenant domain")

    for signature in (SUSPEND_SIGNATURE, REVOKE_MEMBERSHIP_SIGNATURE):
        state = connection.execute(
            sa.text(
                """
                SELECT pg_catalog.pg_get_userbyid(stored_function.proowner),
                       stored_function.prosecdef, stored_function.provolatile,
                       stored_function.proconfig,
                       pg_catalog.has_function_privilege(:app_role, stored_function.oid, 'EXECUTE')
                FROM pg_catalog.pg_proc AS stored_function
                WHERE stored_function.oid = pg_catalog.to_regprocedure(:signature)
                """
            ),
            {"app_role": APP_ROLE, "signature": signature},
        ).one_or_none()
        if state is None or tuple(state) != (
            MIGRATOR_ROLE,
            True,
            "v",
            ["search_path=pg_catalog"],
            False,
        ):
            raise RuntimeError("I1C.2 membership function precondition failed")


def _validate_created_objects(connection: Connection) -> None:
    tables = connection.execute(
        sa.text(
            """
            SELECT stored_table.relname,
                   pg_catalog.pg_get_userbyid(stored_table.relowner),
                   stored_table.relrowsecurity, stored_table.relforcerowsecurity,
                   (SELECT pg_catalog.count(*)
                      FROM pg_catalog.aclexplode(COALESCE(
                          stored_table.relacl,
                          pg_catalog.acldefault('r', stored_table.relowner)
                      )) AS privilege
                     WHERE privilege.grantee = 0 OR privilege.grantee = (
                         SELECT oid FROM pg_catalog.pg_roles WHERE rolname = :app_role
                     )),
                   (SELECT pg_catalog.count(*)
                      FROM pg_catalog.pg_attribute AS stored_column
                     WHERE stored_column.attrelid = stored_table.oid
                       AND stored_column.attnum > 0
                       AND NOT stored_column.attisdropped
                       AND stored_column.attacl IS NOT NULL)
            FROM pg_catalog.pg_class AS stored_table
            JOIN pg_catalog.pg_namespace AS stored_schema
              ON stored_schema.oid = stored_table.relnamespace
            WHERE stored_schema.nspname = 'iam'
              AND stored_table.relname = ANY(:tables)
              AND stored_table.relkind = 'r'
            ORDER BY stored_table.relname
            """
        ),
        {"app_role": APP_ROLE, "tables": list(TABLE_NAMES)},
    ).all()
    if tables != [(name, MIGRATOR_ROLE, False, False, 0, 0) for name in sorted(TABLE_NAMES)]:
        raise RuntimeError("I1C.2 table security postcondition failed")

    explicit_constraint_count = connection.execute(
        sa.text(
            """
            SELECT pg_catalog.count(*)
            FROM pg_catalog.pg_constraint AS stored_constraint
            JOIN pg_catalog.pg_class AS stored_table
              ON stored_table.oid = stored_constraint.conrelid
            JOIN pg_catalog.pg_namespace AS stored_schema
              ON stored_schema.oid = stored_table.relnamespace
            WHERE stored_schema.nspname = 'iam'
              AND stored_table.relname = ANY(:tables)
              AND stored_constraint.contype IN ('c','f','p','u')
            """
        ),
        {"tables": list(TABLE_NAMES)},
    ).scalar_one()
    if explicit_constraint_count != 51:
        raise RuntimeError("I1C.2 explicit constraint postcondition failed")
    stored_constraint_names = connection.execute(
        sa.text(
            """
            SELECT stored_table.relname, stored_constraint.conname
            FROM pg_catalog.pg_constraint AS stored_constraint
            JOIN pg_catalog.pg_class AS stored_table
              ON stored_table.oid=stored_constraint.conrelid
            JOIN pg_catalog.pg_namespace AS stored_schema
              ON stored_schema.oid=stored_table.relnamespace
            WHERE stored_schema.nspname='iam'
              AND stored_table.relname=ANY(:tables)
              AND stored_constraint.contype IN ('c','f','p','u')
            """
        ),
        {"tables": list(TABLE_NAMES)},
    ).all()
    expected_constraint_names = {
        (table_name, constraint_name)
        for table_name, constraint_names in EXPLICIT_CONSTRAINT_NAMES.items()
        for constraint_name in constraint_names
    }
    if set(stored_constraint_names) != expected_constraint_names:
        raise RuntimeError("I1C.2 named constraint postcondition failed")

    not_null_columns = connection.execute(
        sa.text(
            """
            SELECT stored_table.relname, stored_column.attname
            FROM pg_catalog.pg_attribute AS stored_column
            JOIN pg_catalog.pg_class AS stored_table
              ON stored_table.oid = stored_column.attrelid
            JOIN pg_catalog.pg_namespace AS stored_schema
              ON stored_schema.oid = stored_table.relnamespace
            WHERE stored_schema.nspname = 'iam'
              AND stored_table.relname = ANY(:tables)
              AND stored_column.attnum > 0
              AND NOT stored_column.attisdropped
              AND stored_column.attnotnull
            """
        ),
        {"tables": list(TABLE_NAMES)},
    ).all()
    if len(not_null_columns) != 39:
        raise RuntimeError("I1C.2 NOT NULL postcondition failed")

    index_count = connection.execute(
        sa.text(
            """
            SELECT pg_catalog.count(*)
            FROM pg_catalog.pg_indexes
            WHERE schemaname = 'iam'
              AND indexname IN (
                'ix_tenant_roles_tenant_id_status',
                'ix_tenant_role_caps_capability_id',
                'ix_membership_roles_membership_id_status',
                'ix_membership_roles_tenant_id_role_id_status',
                'ix_auth_role_events_tenant_occurred',
                'ix_auth_role_events_membership_occurred',
                'ix_auth_role_events_role_occurred',
                'ix_auth_role_events_assignment_occurred',
                'ix_auth_role_events_actor_occurred',
                'uq_auth_role_events_system_provisioned_tenant'
              )
            """
        )
    ).scalar_one()
    if index_count != 10:
        raise RuntimeError("I1C.2 index postcondition failed")

    seed = connection.execute(
        sa.text(
            """
            SELECT id::text, code, description, scope, is_system, status, version_no
            FROM iam.capabilities ORDER BY code
            """
        )
    ).all()
    expected_seed = sorted(
        (
            (identifier, code, description, "TENANT", True, "ACTIVE", 1)
            for identifier, code, description in CAPABILITY_SEED
        ),
        key=lambda item: item[1],
    )
    if seed != expected_seed:
        raise RuntimeError("I1C.2 capability seed postcondition failed")

    for signature in ALL_FUNCTION_SIGNATURES:
        state = connection.execute(
            sa.text(
                """
                SELECT pg_catalog.pg_get_userbyid(stored_function.proowner),
                       stored_function.prosecdef, stored_function.provolatile,
                       stored_function.proconfig,
                       pg_catalog.has_function_privilege(:app_role, stored_function.oid, 'EXECUTE'),
                       EXISTS (
                           SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
                               stored_function.proacl,
                               pg_catalog.acldefault('f', stored_function.proowner)
                           )) AS privilege
                           WHERE privilege.grantee = 0
                             AND privilege.privilege_type = 'EXECUTE'
                       )
                FROM pg_catalog.pg_proc AS stored_function
                WHERE stored_function.oid = pg_catalog.to_regprocedure(:signature)
                """
            ),
            {"app_role": APP_ROLE, "signature": signature},
        ).one_or_none()
        expected_volatility = "s" if signature == RESOLVE_SIGNATURE else "v"
        if state is None or tuple(state) != (
            MIGRATOR_ROLE,
            True,
            expected_volatility,
            ["search_path=pg_catalog"],
            False,
            False,
        ):
            raise RuntimeError("I1C.2 function security postcondition failed")

    expected_functions = dict(NEW_FUNCTIONS)
    expected_functions[SUSPEND_SIGNATURE] = SUSPEND_MEMBERSHIP_0009_SQL
    expected_functions[REVOKE_MEMBERSHIP_SIGNATURE] = REVOKE_MEMBERSHIP_0009_SQL
    for signature, expected_definition in expected_functions.items():
        _validate_function_body(connection, signature, expected_definition)


PROVISION_FUNCTION_SQL = rf"""
CREATE FUNCTION iam.internal_provision_tenant_system_roles(
    p_tenant_id uuid, p_actor_principal_id uuid, p_source text,
    p_reason text, p_correlation_id uuid
) RETURNS TABLE (
    result_code text, tenant_id uuid, owner_role_id uuid,
    tenant_admin_role_id uuid, auditor_role_id uuid, event_id uuid
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    v_reason text; v_now timestamptz; v_tenant_status text;
    v_owner uuid; v_admin uuid; v_auditor uuid; v_event uuid;
    v_rows bigint; v_existing_event uuid; v_event_actor uuid;
    v_event_source text; v_event_reason text;
BEGIN
    IF p_tenant_id IS NULL OR p_correlation_id IS NULL THEN
        RAISE EXCEPTION 'invalid role provisioning input' USING ERRCODE='22023';
    END IF;
    IF p_source IS NULL OR p_source NOT IN ('BOOTSTRAP','MIGRATION','SYSTEM') THEN
        RAISE EXCEPTION 'invalid role provisioning source' USING ERRCODE='22023';
    END IF;
    v_reason := pg_catalog.btrim(p_reason);
    IF v_reason IS NULL OR pg_catalog.char_length(v_reason) NOT BETWEEN 1 AND 500 THEN
        RAISE EXCEPTION 'invalid role provisioning reason' USING ERRCODE='22023';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(p_correlation_id::text, 0)
    );
    IF {CANONICAL_CAPABILITY_DRIFT_SQL} THEN
        RAISE EXCEPTION 'canonical capability provisioning drift';
    END IF;
    SELECT stored_event.event_id, stored_event.actor_principal_id,
           stored_event.source, stored_event.reason
      INTO v_existing_event, v_event_actor, v_event_source, v_event_reason
      FROM iam.authorization_role_events AS stored_event
     WHERE stored_event.correlation_id = p_correlation_id;
    IF FOUND THEN
        IF v_event_actor IS NOT DISTINCT FROM p_actor_principal_id
           AND v_event_source = p_source AND v_event_reason = v_reason
           AND EXISTS (
               SELECT 1 FROM iam.authorization_role_events AS replay_event
                WHERE replay_event.event_id = v_existing_event
                  AND replay_event.event_type = 'SYSTEM_ROLES_PROVISIONED'
                  AND replay_event.tenant_id = p_tenant_id
           ) THEN
            SELECT replay_role.id INTO v_owner FROM iam.tenant_roles AS replay_role
             WHERE replay_role.tenant_id=p_tenant_id AND replay_role.code='OWNER';
            SELECT replay_role.id INTO v_admin FROM iam.tenant_roles AS replay_role
             WHERE replay_role.tenant_id=p_tenant_id AND replay_role.code='TENANT_ADMIN';
            SELECT replay_role.id INTO v_auditor FROM iam.tenant_roles AS replay_role
             WHERE replay_role.tenant_id=p_tenant_id AND replay_role.code='AUDITOR';
            IF v_owner IS NULL OR v_admin IS NULL OR v_auditor IS NULL
               OR ({CANONICAL_TENANT_PROVISIONING_DRIFT_SQL}) THEN
                RAISE EXCEPTION 'tenant system role provisioning drift';
            END IF;
            RETURN QUERY SELECT 'NO_CHANGE'::text,p_tenant_id,v_owner,v_admin,v_auditor,
                                v_existing_event;
        ELSE
            RETURN QUERY SELECT 'CORRELATION_CONFLICT'::text,NULL::uuid,NULL::uuid,
                                NULL::uuid,NULL::uuid,NULL::uuid;
        END IF;
        RETURN;
    END IF;

    SELECT stored_tenant.status INTO v_tenant_status FROM iam.tenants AS stored_tenant
     WHERE stored_tenant.id=p_tenant_id FOR UPDATE;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'NOT_FOUND'::text,NULL::uuid,NULL::uuid,NULL::uuid,
                            NULL::uuid,NULL::uuid; RETURN;
    END IF;
    IF p_actor_principal_id IS NOT NULL THEN
        PERFORM stored_principal.id FROM iam.principals AS stored_principal
         WHERE stored_principal.id=p_actor_principal_id FOR UPDATE;
        IF NOT FOUND THEN
            RETURN QUERY SELECT 'NOT_FOUND'::text,NULL::uuid,NULL::uuid,NULL::uuid,
                                NULL::uuid,NULL::uuid; RETURN;
        END IF;
    END IF;
    IF v_tenant_status <> 'ACTIVE' THEN
        RETURN QUERY SELECT 'TENANT_INACTIVE'::text,NULL::uuid,NULL::uuid,NULL::uuid,
                            NULL::uuid,NULL::uuid; RETURN;
    END IF;

    SELECT pg_catalog.count(*) INTO v_rows FROM iam.tenant_roles AS stored_role
     WHERE stored_role.tenant_id=p_tenant_id;
    IF v_rows <> 0 THEN
        IF NOT ({CANONICAL_TENANT_PROVISIONING_DRIFT_SQL}) THEN
            SELECT stored_role.id INTO v_owner FROM iam.tenant_roles AS stored_role
             WHERE stored_role.tenant_id=p_tenant_id AND stored_role.code='OWNER';
            SELECT stored_role.id INTO v_admin FROM iam.tenant_roles AS stored_role
             WHERE stored_role.tenant_id=p_tenant_id AND stored_role.code='TENANT_ADMIN';
            SELECT stored_role.id INTO v_auditor FROM iam.tenant_roles AS stored_role
             WHERE stored_role.tenant_id=p_tenant_id AND stored_role.code='AUDITOR';
            RETURN QUERY SELECT 'ROLES_ALREADY_PROVISIONED'::text,p_tenant_id,
                                v_owner,v_admin,v_auditor,NULL::uuid; RETURN;
        END IF;
        RAISE EXCEPTION 'tenant system role provisioning drift';
    END IF;
    IF EXISTS (
        SELECT 1 FROM iam.tenant_role_capabilities AS stored_mapping
         WHERE stored_mapping.tenant_id=p_tenant_id
    ) OR EXISTS (
        SELECT 1 FROM iam.authorization_role_events AS stored_event
         WHERE stored_event.tenant_id=p_tenant_id
           AND stored_event.event_type='SYSTEM_ROLES_PROVISIONED'
    ) THEN
        RAISE EXCEPTION 'tenant system role provisioning drift';
    END IF;

    v_now := pg_catalog.clock_timestamp();
    INSERT INTO iam.tenant_roles (
        tenant_id,code,display_name,description,is_system,status,version_no,
        created_at,updated_at
    ) VALUES (p_tenant_id,'OWNER','Owner',
              'Full tenant authorization, including OWNER management.',true,'ACTIVE',1,
              v_now,v_now) RETURNING id INTO v_owner;
    INSERT INTO iam.tenant_roles (
        tenant_id,code,display_name,description,is_system,status,version_no,
        created_at,updated_at
    ) VALUES (p_tenant_id,'TENANT_ADMIN','Tenant administrator',
              'Manages memberships and non-OWNER role assignments.',true,'ACTIVE',1,
              v_now,v_now) RETURNING id INTO v_admin;
    INSERT INTO iam.tenant_roles (
        tenant_id,code,display_name,description,is_system,status,version_no,
        created_at,updated_at
    ) VALUES (p_tenant_id,'AUDITOR','Auditor',
              'Read-only access to memberships, roles, and authorization audit.',true,
              'ACTIVE',1,v_now,v_now) RETURNING id INTO v_auditor;

    INSERT INTO iam.tenant_role_capabilities (
        tenant_id,role_id,capability_id,created_at,created_by_principal_id
    )
    SELECT p_tenant_id, selected_role.role_id, capability.id, v_now,
           p_actor_principal_id
      FROM (
        SELECT v_owner AS role_id, code FROM iam.capabilities
        UNION ALL
        SELECT v_admin, code FROM iam.capabilities WHERE code <> 'tenant.owners.manage'
        UNION ALL
        SELECT v_auditor, code FROM iam.capabilities
         WHERE code IN ('tenant.memberships.read','tenant.roles.read',
                        'tenant.authorization.audit.read')
      ) AS selected_role
      JOIN iam.capabilities AS capability ON capability.code=selected_role.code
     ORDER BY selected_role.role_id, capability.code;
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows <> 24 THEN RAISE EXCEPTION 'canonical role mapping drift'; END IF;

    INSERT INTO iam.authorization_role_events (
        occurred_at,actor_principal_id,tenant_id,event_type,reason,correlation_id,source
    ) VALUES (
        v_now,p_actor_principal_id,p_tenant_id,'SYSTEM_ROLES_PROVISIONED',v_reason,
        p_correlation_id,p_source
    ) RETURNING authorization_role_events.event_id INTO v_event;
    IF {CANONICAL_TENANT_PROVISIONING_DRIFT_SQL} THEN
        RAISE EXCEPTION 'tenant system role provisioning drift';
    END IF;
    RETURN QUERY SELECT 'APPLIED'::text,p_tenant_id,v_owner,v_admin,v_auditor,v_event;
END
$function$
"""


ASSIGN_FUNCTION_SQL = rf"""
CREATE FUNCTION iam.internal_assign_membership_role(
    p_tenant_id uuid, p_target_principal_id uuid, p_membership_id uuid,
    p_role_id uuid, p_expected_membership_version bigint,
    p_actor_principal_id uuid, p_source text, p_reason text, p_correlation_id uuid
) RETURNS TABLE (
    result_code text, membership_id uuid, role_id uuid, assignment_id uuid,
    assignment_status text, assignment_version_no bigint,
    membership_version_no bigint, authorization_version bigint, event_id uuid
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    v_reason text; v_now timestamptz; v_tenant_status text; v_target_status text;
    v_membership_status text; v_membership_version bigint; v_auth_version bigint;
    v_assignment uuid; v_event uuid; v_event_type text; v_event_tenant uuid;
    v_event_membership uuid; v_event_role uuid; v_event_assignment uuid;
    v_event_actor uuid; v_event_source text; v_event_reason text;
    v_event_prev_membership bigint; v_event_assignment_version bigint;
    v_event_membership_version bigint; v_event_auth_version bigint;
BEGIN
    IF p_tenant_id IS NULL OR p_target_principal_id IS NULL OR p_membership_id IS NULL
       OR p_role_id IS NULL OR p_expected_membership_version IS NULL
       OR p_expected_membership_version < 1 OR p_correlation_id IS NULL THEN
        RAISE EXCEPTION 'invalid role assignment input' USING ERRCODE='22023';
    END IF;
    IF p_source IS NULL OR p_source NOT IN ('BOOTSTRAP','MIGRATION','SYSTEM') THEN
        RAISE EXCEPTION 'invalid role assignment source' USING ERRCODE='22023';
    END IF;
    v_reason := pg_catalog.btrim(p_reason);
    IF v_reason IS NULL OR pg_catalog.char_length(v_reason) NOT BETWEEN 1 AND 500 THEN
        RAISE EXCEPTION 'invalid role assignment reason' USING ERRCODE='22023';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(p_correlation_id::text,0)
    );
    SELECT e.event_id,e.event_type,e.tenant_id,e.membership_id,e.role_id,e.assignment_id,
           e.actor_principal_id,e.source,e.reason,e.previous_membership_version,
           e.new_assignment_version,e.new_membership_version,e.new_authorization_version
      INTO v_event,v_event_type,v_event_tenant,v_event_membership,v_event_role,
           v_event_assignment,v_event_actor,v_event_source,v_event_reason,
           v_event_prev_membership,v_event_assignment_version,v_event_membership_version,
           v_event_auth_version
      FROM iam.authorization_role_events AS e
     WHERE e.correlation_id=p_correlation_id;
    IF FOUND THEN
        IF v_event_type='ROLE_ASSIGNED' AND v_event_tenant=p_tenant_id
           AND v_event_membership=p_membership_id AND v_event_role=p_role_id
           AND v_event_actor IS NOT DISTINCT FROM p_actor_principal_id
           AND v_event_source=p_source AND v_event_reason=v_reason
           AND v_event_prev_membership=p_expected_membership_version
           AND EXISTS (SELECT 1 FROM iam.memberships
                        WHERE id=v_event_membership AND tenant_id=v_event_tenant
                          AND principal_id=p_target_principal_id) THEN
            RETURN QUERY SELECT 'NO_CHANGE'::text,v_event_membership,v_event_role,
                                v_event_assignment,'ACTIVE'::text,
                                v_event_assignment_version,v_event_membership_version,
                                v_event_auth_version,v_event; RETURN;
        END IF;
        RETURN QUERY SELECT 'CORRELATION_CONFLICT'::text,NULL::uuid,NULL::uuid,NULL::uuid,
                            NULL::text,NULL::bigint,NULL::bigint,NULL::bigint,NULL::uuid;
        RETURN;
    END IF;
    SELECT status INTO v_tenant_status FROM iam.tenants WHERE id=p_tenant_id FOR UPDATE;
    IF NOT FOUND THEN RETURN QUERY SELECT 'NOT_FOUND',NULL::uuid,NULL::uuid,NULL::uuid,
        NULL::text,NULL::bigint,NULL::bigint,NULL::bigint,NULL::uuid; RETURN; END IF;
    PERFORM id FROM iam.principals
     WHERE id=p_target_principal_id OR (p_actor_principal_id IS NOT NULL
       AND id=p_actor_principal_id) ORDER BY id FOR UPDATE;
    SELECT status INTO v_target_status FROM iam.principals WHERE id=p_target_principal_id;
    IF NOT FOUND OR (p_actor_principal_id IS NOT NULL AND NOT EXISTS(
        SELECT 1 FROM iam.principals WHERE id=p_actor_principal_id)) THEN
        RETURN QUERY SELECT 'NOT_FOUND',NULL::uuid,NULL::uuid,NULL::uuid,NULL::text,
            NULL::bigint,NULL::bigint,NULL::bigint,NULL::uuid; RETURN;
    END IF;
    SELECT stored_membership.status, stored_membership.version_no,
           stored_membership.authorization_version
      INTO v_membership_status,v_membership_version,v_auth_version
      FROM iam.memberships AS stored_membership
     WHERE stored_membership.id=p_membership_id
       AND stored_membership.tenant_id=p_tenant_id
       AND stored_membership.principal_id=p_target_principal_id FOR UPDATE;
    IF NOT FOUND THEN RETURN QUERY SELECT 'NOT_FOUND',NULL::uuid,NULL::uuid,NULL::uuid,
        NULL::text,NULL::bigint,NULL::bigint,NULL::bigint,NULL::uuid; RETURN; END IF;
    IF v_membership_version<>p_expected_membership_version THEN
        RETURN QUERY SELECT 'VERSION_CONFLICT',p_membership_id,NULL::uuid,NULL::uuid,
            NULL::text,NULL::bigint,v_membership_version,v_auth_version,NULL::uuid; RETURN;
    END IF;
    IF {CANONICAL_TENANT_PROVISIONING_DRIFT_SQL} THEN
        RETURN QUERY SELECT 'ROLES_NOT_PROVISIONED',p_membership_id,NULL::uuid,NULL::uuid,
            NULL::text,NULL::bigint,v_membership_version,v_auth_version,NULL::uuid; RETURN;
    END IF;
    PERFORM id FROM iam.tenant_roles WHERE id=p_role_id AND tenant_id=p_tenant_id
      AND status='ACTIVE' AND is_system IS TRUE FOR UPDATE;
    IF NOT FOUND THEN RETURN QUERY SELECT 'NOT_FOUND',NULL::uuid,NULL::uuid,NULL::uuid,
        NULL::text,NULL::bigint,NULL::bigint,NULL::bigint,NULL::uuid; RETURN; END IF;
    IF v_membership_status<>'ACTIVE' THEN
        RETURN QUERY SELECT 'INVALID_STATE',p_membership_id,p_role_id,NULL::uuid,
            NULL::text,NULL::bigint,v_membership_version,v_auth_version,NULL::uuid; RETURN;
    END IF;
    IF v_tenant_status<>'ACTIVE' THEN RETURN QUERY SELECT 'TENANT_INACTIVE',
        p_membership_id,p_role_id,NULL::uuid,NULL::text,NULL::bigint,v_membership_version,
        v_auth_version,NULL::uuid; RETURN; END IF;
    IF v_target_status<>'ACTIVE' THEN RETURN QUERY SELECT 'PRINCIPAL_INACTIVE',
        p_membership_id,p_role_id,NULL::uuid,NULL::text,NULL::bigint,v_membership_version,
        v_auth_version,NULL::uuid; RETURN; END IF;
    SELECT stored_assignment.id INTO v_assignment FROM iam.membership_roles AS stored_assignment
     WHERE stored_assignment.membership_id=p_membership_id
       AND stored_assignment.role_id=p_role_id FOR UPDATE;
    IF FOUND THEN RETURN QUERY SELECT 'INVALID_STATE',p_membership_id,p_role_id,v_assignment,
        NULL::text,NULL::bigint,v_membership_version,v_auth_version,NULL::uuid; RETURN; END IF;
    v_now:=pg_catalog.clock_timestamp();
    INSERT INTO iam.membership_roles (
        membership_id,tenant_id,role_id,status,assigned_at,assigned_by_principal_id,
        version_no,created_at,updated_at
    ) VALUES (p_membership_id,p_tenant_id,p_role_id,'ACTIVE',v_now,
              p_actor_principal_id,1,v_now,v_now) RETURNING id INTO v_assignment;
    UPDATE iam.memberships SET version_no=v_membership_version+1,
        authorization_version=v_auth_version+1,updated_at=v_now,
        updated_by_principal_id=p_actor_principal_id WHERE id=p_membership_id;
    INSERT INTO iam.authorization_role_events (
        occurred_at,actor_principal_id,tenant_id,membership_id,role_id,assignment_id,
        event_type,reason,previous_assignment_status,new_assignment_status,
        previous_assignment_version,new_assignment_version,previous_membership_version,
        new_membership_version,previous_authorization_version,new_authorization_version,
        correlation_id,source
    ) VALUES (v_now,p_actor_principal_id,p_tenant_id,p_membership_id,p_role_id,v_assignment,
        'ROLE_ASSIGNED',v_reason,NULL,'ACTIVE',NULL,1,v_membership_version,
        v_membership_version+1,v_auth_version,v_auth_version+1,p_correlation_id,p_source)
        RETURNING authorization_role_events.event_id INTO v_event;
    RETURN QUERY SELECT 'APPLIED',p_membership_id,p_role_id,v_assignment,'ACTIVE'::text,1::bigint,
        v_membership_version+1,v_auth_version+1,v_event;
END
$function$
"""


def _assignment_transition_sql(*, function_name: str, event_type: str) -> str:
    reassign = event_type == "ROLE_REASSIGNED"
    expected_status = "REVOKED" if reassign else "ACTIVE"
    new_status = "ACTIVE" if reassign else "REVOKED"
    active_checks = (
        """
    IF v_tenant_status<>'ACTIVE' THEN RETURN QUERY SELECT 'TENANT_INACTIVE',
        p_membership_id,p_role_id,p_assignment_id,v_assignment_status,v_assignment_version,
        v_membership_version,v_auth_version,NULL::uuid; RETURN; END IF;
    IF v_target_status<>'ACTIVE' THEN RETURN QUERY SELECT 'PRINCIPAL_INACTIVE',
        p_membership_id,p_role_id,p_assignment_id,v_assignment_status,v_assignment_version,
        v_membership_version,v_auth_version,NULL::uuid; RETURN; END IF;
    IF v_membership_status<>'ACTIVE' THEN RETURN QUERY SELECT 'INVALID_STATE',
        p_membership_id,p_role_id,p_assignment_id,v_assignment_status,v_assignment_version,
        v_membership_version,v_auth_version,NULL::uuid; RETURN; END IF;
"""
        if reassign
        else ""
    )
    provisioning_guard = (
        f"""
    IF {CANONICAL_TENANT_PROVISIONING_DRIFT_SQL} THEN
        RETURN QUERY SELECT 'ROLES_NOT_PROVISIONED',p_membership_id,NULL::uuid,
            NULL::uuid,NULL::text,NULL::bigint,v_membership_version,v_auth_version,
            NULL::uuid; RETURN;
    END IF;
"""
        if reassign
        else ""
    )
    last_owner = (
        ""
        if reassign
        else """
    IF v_role_code='OWNER' AND v_membership_status='ACTIVE'
       AND NOT EXISTS (
        SELECT 1 FROM iam.memberships AS owner_membership
        JOIN iam.membership_roles AS owner_assignment
          ON owner_assignment.membership_id=owner_membership.id
         AND owner_assignment.tenant_id=owner_membership.tenant_id
        JOIN iam.tenant_roles AS owner_role
          ON owner_role.id=owner_assignment.role_id
         AND owner_role.tenant_id=owner_assignment.tenant_id
        WHERE owner_membership.tenant_id=p_tenant_id
          AND owner_membership.id<>p_membership_id
          AND owner_membership.status='ACTIVE'
          AND owner_assignment.status='ACTIVE'
          AND owner_role.status='ACTIVE' AND owner_role.code='OWNER'
       ) THEN
        RETURN QUERY SELECT 'LAST_OWNER_REQUIRED',p_membership_id,p_role_id,
            p_assignment_id,v_assignment_status,v_assignment_version,v_membership_version,
            v_auth_version,NULL::uuid; RETURN;
    END IF;
"""
    )
    update_sql = (
        "status='ACTIVE',assigned_at=v_now,assigned_by_principal_id=p_actor_principal_id,"
        "revoked_at=NULL,revoked_by_principal_id=NULL,revoke_reason=NULL"
        if reassign
        else "status='REVOKED',revoked_at=v_now,revoked_by_principal_id=p_actor_principal_id,"
        "revoke_reason=v_reason"
    )
    return f"""
CREATE FUNCTION iam.{function_name}(
    p_tenant_id uuid,p_target_principal_id uuid,p_membership_id uuid,p_role_id uuid,
    p_assignment_id uuid,p_expected_membership_version bigint,
    p_expected_assignment_version bigint,p_actor_principal_id uuid,p_source text,
    p_reason text,p_correlation_id uuid
) RETURNS TABLE (
    result_code text,membership_id uuid,role_id uuid,assignment_id uuid,
    assignment_status text,assignment_version_no bigint,membership_version_no bigint,
    authorization_version bigint,event_id uuid
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    v_reason text; v_now timestamptz; v_tenant_status text; v_target_status text;
    v_membership_status text; v_membership_version bigint; v_auth_version bigint;
    v_role_code text; v_assignment_status text; v_assignment_version bigint;
    v_event record; v_event_id uuid;
BEGIN
    IF p_tenant_id IS NULL OR p_target_principal_id IS NULL OR p_membership_id IS NULL
       OR p_role_id IS NULL OR p_assignment_id IS NULL
       OR p_expected_membership_version IS NULL OR p_expected_membership_version<1
       OR p_expected_assignment_version IS NULL OR p_expected_assignment_version<1
       OR p_correlation_id IS NULL THEN
        RAISE EXCEPTION 'invalid role assignment transition input' USING ERRCODE='22023';
    END IF;
    IF p_source IS NULL OR p_source NOT IN ('BOOTSTRAP','MIGRATION','SYSTEM') THEN
        RAISE EXCEPTION 'invalid role assignment source' USING ERRCODE='22023'; END IF;
    v_reason:=pg_catalog.btrim(p_reason);
    IF v_reason IS NULL OR pg_catalog.char_length(v_reason) NOT BETWEEN 1 AND 500 THEN
        RAISE EXCEPTION 'invalid role assignment reason' USING ERRCODE='22023'; END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(p_correlation_id::text,0));
    SELECT e.*,m.principal_id AS target_principal INTO v_event
      FROM iam.authorization_role_events AS e
      LEFT JOIN iam.memberships AS m ON m.id=e.membership_id AND m.tenant_id=e.tenant_id
     WHERE e.correlation_id=p_correlation_id;
    IF FOUND THEN
        IF v_event.event_type='{event_type}' AND v_event.tenant_id=p_tenant_id
           AND v_event.membership_id=p_membership_id AND v_event.role_id=p_role_id
           AND v_event.assignment_id=p_assignment_id
           AND v_event.target_principal=p_target_principal_id
           AND v_event.actor_principal_id IS NOT DISTINCT FROM p_actor_principal_id
           AND v_event.source=p_source AND v_event.reason=v_reason
           AND v_event.previous_membership_version=p_expected_membership_version
           AND v_event.previous_assignment_version=p_expected_assignment_version THEN
            RETURN QUERY SELECT 'NO_CHANGE',p_membership_id,p_role_id,p_assignment_id,
                v_event.new_assignment_status::text,v_event.new_assignment_version,
                v_event.new_membership_version,v_event.new_authorization_version,
                v_event.event_id; RETURN;
        END IF;
        RETURN QUERY SELECT 'CORRELATION_CONFLICT',NULL::uuid,NULL::uuid,NULL::uuid,
            NULL::text,NULL::bigint,NULL::bigint,NULL::bigint,NULL::uuid; RETURN;
    END IF;
    SELECT status INTO v_tenant_status FROM iam.tenants WHERE id=p_tenant_id FOR UPDATE;
    IF NOT FOUND THEN RETURN QUERY SELECT 'NOT_FOUND',NULL::uuid,NULL::uuid,NULL::uuid,
        NULL::text,NULL::bigint,NULL::bigint,NULL::bigint,NULL::uuid; RETURN; END IF;
    PERFORM id FROM iam.principals WHERE id=p_target_principal_id OR
      (p_actor_principal_id IS NOT NULL AND id=p_actor_principal_id) ORDER BY id FOR UPDATE;
    SELECT status INTO v_target_status FROM iam.principals WHERE id=p_target_principal_id;
    IF NOT FOUND OR (p_actor_principal_id IS NOT NULL AND NOT EXISTS(
        SELECT 1 FROM iam.principals WHERE id=p_actor_principal_id)) THEN
        RETURN QUERY SELECT 'NOT_FOUND',NULL::uuid,NULL::uuid,NULL::uuid,NULL::text,
            NULL::bigint,NULL::bigint,NULL::bigint,NULL::uuid; RETURN; END IF;
    SELECT stored_membership.status, stored_membership.version_no,
           stored_membership.authorization_version
      INTO v_membership_status, v_membership_version, v_auth_version
      FROM iam.memberships AS stored_membership
     WHERE stored_membership.id=p_membership_id
       AND stored_membership.tenant_id=p_tenant_id
       AND stored_membership.principal_id=p_target_principal_id FOR UPDATE;
    IF NOT FOUND THEN RETURN QUERY SELECT 'NOT_FOUND',NULL::uuid,NULL::uuid,NULL::uuid,
        NULL::text,NULL::bigint,NULL::bigint,NULL::bigint,NULL::uuid; RETURN; END IF;
    IF v_membership_version<>p_expected_membership_version THEN RETURN QUERY SELECT
        'VERSION_CONFLICT',p_membership_id,NULL::uuid,NULL::uuid,NULL::text,NULL::bigint,
        v_membership_version,v_auth_version,NULL::uuid; RETURN; END IF;
{provisioning_guard}
    SELECT code INTO v_role_code FROM iam.tenant_roles
     WHERE id=p_role_id AND tenant_id=p_tenant_id AND status='ACTIVE' FOR UPDATE;
    IF NOT FOUND THEN RETURN QUERY SELECT 'NOT_FOUND',NULL::uuid,NULL::uuid,NULL::uuid,
        NULL::text,NULL::bigint,NULL::bigint,NULL::bigint,NULL::uuid; RETURN; END IF;
    SELECT stored_assignment.status, stored_assignment.version_no
      INTO v_assignment_status,v_assignment_version
      FROM iam.membership_roles AS stored_assignment
     WHERE stored_assignment.id=p_assignment_id
       AND stored_assignment.membership_id=p_membership_id
       AND stored_assignment.role_id=p_role_id
       AND stored_assignment.tenant_id=p_tenant_id FOR UPDATE;
    IF NOT FOUND THEN RETURN QUERY SELECT 'NOT_FOUND',NULL::uuid,NULL::uuid,NULL::uuid,
        NULL::text,NULL::bigint,NULL::bigint,NULL::bigint,NULL::uuid; RETURN; END IF;
    IF v_assignment_version<>p_expected_assignment_version THEN RETURN QUERY SELECT
        'VERSION_CONFLICT',p_membership_id,p_role_id,p_assignment_id,v_assignment_status,
        v_assignment_version,v_membership_version,v_auth_version,NULL::uuid; RETURN; END IF;
    IF v_assignment_status<>'{expected_status}' THEN RETURN QUERY SELECT 'INVALID_STATE',
        p_membership_id,p_role_id,p_assignment_id,v_assignment_status,v_assignment_version,
        v_membership_version,v_auth_version,NULL::uuid; RETURN; END IF;
{active_checks}
{last_owner}
    v_now:=pg_catalog.clock_timestamp();
    UPDATE iam.membership_roles SET {update_sql},version_no=v_assignment_version+1,
        updated_at=v_now WHERE id=p_assignment_id;
    UPDATE iam.memberships SET version_no=v_membership_version+1,
        authorization_version=v_auth_version+1,updated_at=v_now,
        updated_by_principal_id=p_actor_principal_id WHERE id=p_membership_id;
    INSERT INTO iam.authorization_role_events (
        occurred_at,actor_principal_id,tenant_id,membership_id,role_id,assignment_id,
        event_type,reason,previous_assignment_status,new_assignment_status,
        previous_assignment_version,new_assignment_version,previous_membership_version,
        new_membership_version,previous_authorization_version,new_authorization_version,
        correlation_id,source
    ) VALUES (v_now,p_actor_principal_id,p_tenant_id,p_membership_id,p_role_id,
      p_assignment_id,'{event_type}',v_reason,v_assignment_status,'{new_status}',
      v_assignment_version,v_assignment_version+1,v_membership_version,
      v_membership_version+1,v_auth_version,v_auth_version+1,p_correlation_id,p_source)
      RETURNING authorization_role_events.event_id INTO v_event_id;
    RETURN QUERY SELECT 'APPLIED',p_membership_id,p_role_id,p_assignment_id,
      '{new_status}',v_assignment_version+1,v_membership_version+1,v_auth_version+1,v_event_id;
END
$function$
"""


REVOKE_ROLE_FUNCTION_SQL = _assignment_transition_sql(
    function_name="internal_revoke_membership_role", event_type="ROLE_REVOKED"
)
REASSIGN_FUNCTION_SQL = _assignment_transition_sql(
    function_name="internal_reassign_membership_role", event_type="ROLE_REASSIGNED"
)


RESOLVE_FUNCTION_SQL = r"""
CREATE FUNCTION iam.internal_resolve_membership_capabilities(
    p_tenant_id uuid, p_membership_id uuid
) RETURNS TABLE (authorization_version bigint, capability_codes text[])
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT stored_membership.authorization_version,
           COALESCE(
               pg_catalog.array_agg(DISTINCT capability.code ORDER BY capability.code)
                   FILTER (WHERE capability.code IS NOT NULL),
               ARRAY[]::text[]
           )
    FROM iam.tenants AS stored_tenant
    JOIN iam.memberships AS stored_membership
      ON stored_membership.tenant_id=stored_tenant.id
    LEFT JOIN iam.membership_roles AS assignment
      ON assignment.membership_id=stored_membership.id
     AND assignment.tenant_id=stored_membership.tenant_id
     AND assignment.status='ACTIVE'
    LEFT JOIN iam.tenant_roles AS stored_role
      ON stored_role.id=assignment.role_id
     AND stored_role.tenant_id=assignment.tenant_id
     AND stored_role.status='ACTIVE'
    LEFT JOIN iam.tenant_role_capabilities AS mapping
      ON mapping.role_id=stored_role.id AND mapping.tenant_id=stored_role.tenant_id
    LEFT JOIN iam.capabilities AS capability
      ON capability.id=mapping.capability_id AND capability.status='ACTIVE'
    WHERE stored_tenant.id=p_tenant_id AND stored_tenant.status='ACTIVE'
      AND stored_membership.id=p_membership_id
      AND stored_membership.tenant_id=p_tenant_id
      AND stored_membership.status='ACTIVE'
    GROUP BY stored_membership.authorization_version
$function$
"""


def _membership_reduction_sql(*, function_name: str, event_type: str, restore_0008: bool) -> str:
    revoke = event_type == "MEMBERSHIP_REVOKED"
    allowed = "'INVITED','ACTIVE','SUSPENDED'" if revoke else "'ACTIVE'"
    new_status = "REVOKED" if revoke else "SUSPENDED"
    replay_status = "v_event.new_status" if restore_0008 else "v_event.new_status::text"
    role_guards = (
        ""
        if restore_0008
        else """
    PERFORM stored_role.id FROM iam.tenant_roles AS stored_role
     WHERE stored_role.tenant_id=p_tenant_id AND stored_role.code='OWNER'
     ORDER BY stored_role.id FOR UPDATE;
    PERFORM stored_assignment.id FROM iam.membership_roles AS stored_assignment
     WHERE stored_assignment.membership_id=p_membership_id
     ORDER BY stored_assignment.id FOR UPDATE;
    IF v_status='ACTIVE' AND EXISTS (
        SELECT 1 FROM iam.membership_roles AS target_assignment
        JOIN iam.tenant_roles AS target_role
          ON target_role.id=target_assignment.role_id
         AND target_role.tenant_id=target_assignment.tenant_id
        WHERE target_assignment.membership_id=p_membership_id
          AND target_assignment.tenant_id=p_tenant_id
          AND target_assignment.status='ACTIVE'
          AND target_role.status='ACTIVE' AND target_role.code='OWNER'
    ) AND NOT EXISTS (
        SELECT 1 FROM iam.memberships AS owner_membership
        JOIN iam.membership_roles AS owner_assignment
          ON owner_assignment.membership_id=owner_membership.id
         AND owner_assignment.tenant_id=owner_membership.tenant_id
        JOIN iam.tenant_roles AS owner_role
          ON owner_role.id=owner_assignment.role_id
         AND owner_role.tenant_id=owner_assignment.tenant_id
        WHERE owner_membership.tenant_id=p_tenant_id
          AND owner_membership.id<>p_membership_id
          AND owner_membership.status='ACTIVE'
          AND owner_assignment.status='ACTIVE'
          AND owner_role.status='ACTIVE' AND owner_role.code='OWNER'
    ) THEN
        RETURN QUERY SELECT 'LAST_OWNER_REQUIRED',p_membership_id,v_status,
            v_version,v_auth_version,NULL::uuid; RETURN;
    END IF;
"""
    )
    active_roles = (
        ""
        if restore_0008 or not revoke
        else """
    IF EXISTS (SELECT 1 FROM iam.membership_roles AS active_assignment
                WHERE active_assignment.membership_id=p_membership_id
                  AND active_assignment.status='ACTIVE') THEN
        RETURN QUERY SELECT 'ACTIVE_ROLES_PRESENT',p_membership_id,v_status,
            v_version,v_auth_version,NULL::uuid; RETURN;
    END IF;
"""
    )
    update = (
        "status='REVOKED',suspended_at=NULL,revoked_at=v_now,"
        "revoked_by_principal_id=p_actor_principal_id,revoke_reason=v_reason"
        if revoke
        else "status='SUSPENDED',suspended_at=v_now"
    )
    return f"""
CREATE OR REPLACE FUNCTION iam.{function_name}(
    p_tenant_id uuid,p_target_principal_id uuid,p_membership_id uuid,
    p_expected_version bigint,p_actor_principal_id uuid,p_source text,
    p_reason text,p_correlation_id uuid
) RETURNS TABLE (result_code text,membership_id uuid,status text,version_no bigint,
                   authorization_version bigint,event_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    v_reason text; v_now timestamptz; v_status text; v_version bigint;
    v_auth_version bigint; v_event record; v_event_id uuid;
BEGIN
    IF p_tenant_id IS NULL OR p_target_principal_id IS NULL OR p_membership_id IS NULL
       OR p_expected_version IS NULL OR p_expected_version<1 OR p_correlation_id IS NULL THEN
        RAISE EXCEPTION 'invalid membership lifecycle input' USING ERRCODE='22023'; END IF;
    IF p_source IS NULL OR p_source NOT IN ('BOOTSTRAP','MIGRATION','SYSTEM') THEN
        RAISE EXCEPTION 'invalid membership lifecycle source' USING ERRCODE='22023'; END IF;
    v_reason:=pg_catalog.btrim(p_reason);
    IF v_reason IS NULL OR pg_catalog.char_length(v_reason) NOT BETWEEN 1 AND 500 THEN
        RAISE EXCEPTION 'invalid membership lifecycle reason' USING ERRCODE='22023'; END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(p_correlation_id::text,0));
    SELECT e.*,m.principal_id AS target_principal INTO v_event
      FROM iam.authorization_events AS e JOIN iam.memberships AS m
        ON m.id=e.membership_id AND m.tenant_id=e.tenant_id
     WHERE e.correlation_id=p_correlation_id;
    IF FOUND THEN
        IF v_event.event_type='{event_type}' AND v_event.tenant_id=p_tenant_id
           AND v_event.membership_id=p_membership_id
           AND v_event.target_principal=p_target_principal_id
           AND v_event.actor_principal_id IS NOT DISTINCT FROM p_actor_principal_id
           AND v_event.source=p_source AND v_event.reason=v_reason
           AND v_event.previous_version_no=p_expected_version THEN
            RETURN QUERY SELECT 'NO_CHANGE',p_membership_id,{replay_status},
                v_event.new_version_no,v_event.new_authorization_version,v_event.event_id;
        ELSE RETURN QUERY SELECT 'CORRELATION_CONFLICT',NULL::uuid,NULL::text,
            NULL::bigint,NULL::bigint,NULL::uuid; END IF; RETURN;
    END IF;
    PERFORM id FROM iam.tenants WHERE id=p_tenant_id FOR UPDATE;
    IF NOT FOUND THEN RETURN QUERY SELECT 'NOT_FOUND',NULL::uuid,NULL::text,
        NULL::bigint,NULL::bigint,NULL::uuid; RETURN; END IF;
    PERFORM id FROM iam.principals WHERE id=p_target_principal_id OR
      (p_actor_principal_id IS NOT NULL AND id=p_actor_principal_id) ORDER BY id FOR UPDATE;
    IF NOT EXISTS(SELECT 1 FROM iam.principals WHERE id=p_target_principal_id)
       OR (p_actor_principal_id IS NOT NULL AND NOT EXISTS(
           SELECT 1 FROM iam.principals WHERE id=p_actor_principal_id)) THEN
        RETURN QUERY SELECT 'NOT_FOUND',NULL::uuid,NULL::text,NULL::bigint,
            NULL::bigint,NULL::uuid; RETURN; END IF;
    SELECT stored_membership.status, stored_membership.version_no,
           stored_membership.authorization_version
      INTO v_status,v_version,v_auth_version
      FROM iam.memberships AS stored_membership
     WHERE stored_membership.id=p_membership_id
       AND stored_membership.tenant_id=p_tenant_id
       AND stored_membership.principal_id=p_target_principal_id FOR UPDATE;
    IF NOT FOUND THEN RETURN QUERY SELECT 'NOT_FOUND',NULL::uuid,NULL::text,
        NULL::bigint,NULL::bigint,NULL::uuid; RETURN; END IF;
    IF v_version<>p_expected_version THEN RETURN QUERY SELECT 'VERSION_CONFLICT',
        p_membership_id,v_status,v_version,v_auth_version,NULL::uuid; RETURN; END IF;
    IF v_status NOT IN ({allowed}) THEN RETURN QUERY SELECT 'INVALID_STATE',
        p_membership_id,v_status,v_version,v_auth_version,NULL::uuid; RETURN; END IF;
{role_guards}
{active_roles}
    v_now:=pg_catalog.clock_timestamp();
    UPDATE iam.memberships SET {update},updated_at=v_now,
      updated_by_principal_id=p_actor_principal_id,version_no=v_version+1,
      authorization_version=v_auth_version+1 WHERE id=p_membership_id;
    INSERT INTO iam.authorization_events (
      occurred_at,actor_principal_id,tenant_id,membership_id,event_type,reason,
      previous_status,new_status,previous_version_no,new_version_no,
      previous_authorization_version,new_authorization_version,correlation_id,source
    ) VALUES (v_now,p_actor_principal_id,p_tenant_id,p_membership_id,'{event_type}',
      v_reason,v_status,'{new_status}',v_version,v_version+1,v_auth_version,
      v_auth_version+1,p_correlation_id,p_source)
      RETURNING authorization_events.event_id INTO v_event_id;
    RETURN QUERY SELECT 'APPLIED',p_membership_id,'{new_status}',v_version+1,
      v_auth_version+1,v_event_id;
END
$function$
"""


SUSPEND_MEMBERSHIP_0008_SQL = _membership_reduction_sql(
    function_name="internal_suspend_membership",
    event_type="MEMBERSHIP_SUSPENDED",
    restore_0008=True,
)
REVOKE_MEMBERSHIP_0008_SQL = _membership_reduction_sql(
    function_name="internal_revoke_membership",
    event_type="MEMBERSHIP_REVOKED",
    restore_0008=True,
)
SUSPEND_MEMBERSHIP_0009_SQL = _membership_reduction_sql(
    function_name="internal_suspend_membership",
    event_type="MEMBERSHIP_SUSPENDED",
    restore_0008=False,
)
REVOKE_MEMBERSHIP_0009_SQL = _membership_reduction_sql(
    function_name="internal_revoke_membership",
    event_type="MEMBERSHIP_REVOKED",
    restore_0008=False,
)

NEW_FUNCTIONS = (
    (PROVISION_SIGNATURE, PROVISION_FUNCTION_SQL),
    (ASSIGN_SIGNATURE, ASSIGN_FUNCTION_SQL),
    (REVOKE_ROLE_SIGNATURE, REVOKE_ROLE_FUNCTION_SQL),
    (REASSIGN_SIGNATURE, REASSIGN_FUNCTION_SQL),
    (RESOLVE_SIGNATURE, RESOLVE_FUNCTION_SQL),
)


def _create_tables() -> None:
    codes = _quoted(CAPABILITY_CODES)
    op.create_table(
        "capabilities",
        sa.Column(
            "id", postgresql.UUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
        ),
        sa.Column("code", sa.String(128), nullable=False),
        sa.Column("description", sa.String(500), nullable=False),
        sa.Column("scope", sa.String(16), server_default=sa.text("'TENANT'"), nullable=False),
        sa.Column("is_system", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("status", sa.String(16), server_default=sa.text("'ACTIVE'"), nullable=False),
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
        sa.Column("version_no", sa.BigInteger(), server_default=sa.text("1"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_capabilities"),
        sa.UniqueConstraint("code", name="uq_capabilities_code"),
        sa.CheckConstraint(f"(code IN ({codes})) IS TRUE", name="code_catalog"),
        sa.CheckConstraint(
            "(char_length(code) BETWEEN 3 AND 128 AND code=lower(code) "
            "AND code ~ '^[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)+$') IS TRUE",
            name="code_format",
        ),
        sa.CheckConstraint(
            "(char_length(btrim(description)) BETWEEN 1 AND 500) IS TRUE", name="description"
        ),
        sa.CheckConstraint("(scope='TENANT') IS TRUE", name="scope"),
        sa.CheckConstraint("(is_system IS TRUE) IS TRUE", name="is_system"),
        sa.CheckConstraint("(status='ACTIVE') IS TRUE", name="status"),
        sa.CheckConstraint("(version_no=1) IS TRUE", name="version_no"),
        sa.CheckConstraint("(updated_at>=created_at) IS TRUE", name="updated_not_before_created"),
        schema="iam",
    )
    op.create_table(
        "tenant_roles",
        sa.Column(
            "id", postgresql.UUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
        ),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("code", sa.String(32), nullable=False),
        sa.Column("display_name", sa.String(100), nullable=False),
        sa.Column("description", sa.String(500), nullable=False),
        sa.Column("is_system", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("status", sa.String(16), server_default=sa.text("'ACTIVE'"), nullable=False),
        sa.Column("version_no", sa.BigInteger(), server_default=sa.text("1"), nullable=False),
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
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_tenant_roles_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_tenant_roles"),
        sa.UniqueConstraint("tenant_id", "code", name="uq_tenant_roles_tenant_id_code"),
        sa.UniqueConstraint("id", "tenant_id", name="uq_tenant_roles_id_tenant_id"),
        sa.CheckConstraint("(code IN ('OWNER','TENANT_ADMIN','AUDITOR')) IS TRUE", name="code"),
        sa.CheckConstraint(
            "(char_length(btrim(display_name)) BETWEEN 1 AND 100) IS TRUE", name="display_name"
        ),
        sa.CheckConstraint(
            "(char_length(btrim(description)) BETWEEN 1 AND 500) IS TRUE", name="description"
        ),
        sa.CheckConstraint("(is_system IS TRUE) IS TRUE", name="is_system"),
        sa.CheckConstraint("(status='ACTIVE') IS TRUE", name="status"),
        sa.CheckConstraint("(version_no=1) IS TRUE", name="version_no"),
        sa.CheckConstraint("(updated_at>=created_at) IS TRUE", name="updated_not_before_created"),
        schema="iam",
    )
    op.create_index(
        "ix_tenant_roles_tenant_id_status", "tenant_roles", ["tenant_id", "status"], schema="iam"
    )
    op.create_table(
        "tenant_role_capabilities",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("role_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("capability_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column("created_by_principal_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.PrimaryKeyConstraint(
            "tenant_id", "role_id", "capability_id", name="pk_tenant_role_capabilities"
        ),
        sa.ForeignKeyConstraint(
            ["role_id", "tenant_id"],
            ["iam.tenant_roles.id", "iam.tenant_roles.tenant_id"],
            name="fk_tenant_role_caps_role_tenant_roles",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["capability_id"],
            ["iam.capabilities.id"],
            name="fk_tenant_role_caps_capability_capabilities",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_principal_id"],
            ["iam.principals.id"],
            name="fk_tenant_role_caps_created_by_principals",
            ondelete="RESTRICT",
        ),
        schema="iam",
    )
    op.create_index(
        "ix_tenant_role_caps_capability_id",
        "tenant_role_capabilities",
        ["capability_id"],
        schema="iam",
    )
    op.create_table(
        "membership_roles",
        sa.Column(
            "id", postgresql.UUID(as_uuid=True), server_default=sa.text("uuidv7()"), nullable=False
        ),
        sa.Column("membership_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("role_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("assigned_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("assigned_by_principal_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("revoked_by_principal_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("revoke_reason", sa.String(500), nullable=True),
        sa.Column("version_no", sa.BigInteger(), server_default=sa.text("1"), nullable=False),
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
        sa.PrimaryKeyConstraint("id", name="pk_membership_roles"),
        sa.ForeignKeyConstraint(
            ["membership_id", "tenant_id"],
            ["iam.memberships.id", "iam.memberships.tenant_id"],
            name="fk_membership_roles_membership_tenant_memberships",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["role_id", "tenant_id"],
            ["iam.tenant_roles.id", "iam.tenant_roles.tenant_id"],
            name="fk_membership_roles_role_tenant_tenant_roles",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["assigned_by_principal_id"],
            ["iam.principals.id"],
            name="fk_membership_roles_assigned_by_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["revoked_by_principal_id"],
            ["iam.principals.id"],
            name="fk_membership_roles_revoked_by_principals",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "membership_id", "role_id", name="uq_membership_roles_membership_id_role_id"
        ),
        sa.UniqueConstraint(
            "id", "membership_id", "role_id", "tenant_id", name="uq_membership_roles_event_identity"
        ),
        sa.CheckConstraint("(status IN ('ACTIVE','REVOKED')) IS TRUE", name="status"),
        sa.CheckConstraint("(version_no>=1) IS TRUE", name="version_no"),
        sa.CheckConstraint(
            "(revoke_reason IS NULL OR "
            "char_length(btrim(revoke_reason)) BETWEEN 1 AND 500) IS TRUE",
            name="revoke_reason",
        ),
        sa.CheckConstraint("(assigned_at>=created_at) IS TRUE", name="assigned_not_before_created"),
        sa.CheckConstraint("(updated_at>=created_at) IS TRUE", name="updated_not_before_created"),
        sa.CheckConstraint(
            "(revoked_at IS NULL OR revoked_at>=assigned_at) IS TRUE",
            name="revoked_not_before_assigned",
        ),
        sa.CheckConstraint(
            "(CASE status WHEN 'ACTIVE' THEN assigned_at IS NOT NULL "
            "AND revoked_at IS NULL AND revoked_by_principal_id IS NULL "
            "AND revoke_reason IS NULL WHEN 'REVOKED' THEN assigned_at IS NOT NULL "
            "AND revoked_at IS NOT NULL AND revoke_reason IS NOT NULL "
            "AND char_length(btrim(revoke_reason)) BETWEEN 1 AND 500 "
            "ELSE FALSE END) IS TRUE",
            name="state",
        ),
        schema="iam",
    )
    op.create_index(
        "ix_membership_roles_membership_id_status",
        "membership_roles",
        ["membership_id", "status"],
        schema="iam",
    )
    op.create_index(
        "ix_membership_roles_tenant_id_role_id_status",
        "membership_roles",
        ["tenant_id", "role_id", "status"],
        schema="iam",
    )
    op.create_table(
        "authorization_role_events",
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
        sa.Column("membership_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("role_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("assignment_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("event_type", sa.String(32), nullable=False),
        sa.Column("reason", sa.String(500), nullable=False),
        sa.Column("previous_assignment_status", sa.String(16), nullable=True),
        sa.Column("new_assignment_status", sa.String(16), nullable=True),
        sa.Column("previous_assignment_version", sa.BigInteger(), nullable=True),
        sa.Column("new_assignment_version", sa.BigInteger(), nullable=True),
        sa.Column("previous_membership_version", sa.BigInteger(), nullable=True),
        sa.Column("new_membership_version", sa.BigInteger(), nullable=True),
        sa.Column("previous_authorization_version", sa.BigInteger(), nullable=True),
        sa.Column("new_authorization_version", sa.BigInteger(), nullable=True),
        sa.Column("correlation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source", sa.String(16), nullable=False),
        sa.PrimaryKeyConstraint("event_id", name="pk_authorization_role_events"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["iam.tenants.id"],
            name="fk_auth_role_events_tenant_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["actor_principal_id"],
            ["iam.principals.id"],
            name="fk_auth_role_events_actor_principals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["assignment_id", "membership_id", "role_id", "tenant_id"],
            [
                "iam.membership_roles.id",
                "iam.membership_roles.membership_id",
                "iam.membership_roles.role_id",
                "iam.membership_roles.tenant_id",
            ],
            name="fk_auth_role_events_assignment_identity",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("correlation_id", name="uq_authorization_role_events_correlation_id"),
        sa.CheckConstraint(
            "(event_type IN ('SYSTEM_ROLES_PROVISIONED','ROLE_ASSIGNED',"
            "'ROLE_REVOKED','ROLE_REASSIGNED')) IS TRUE",
            name="event_type",
        ),
        sa.CheckConstraint("(source IN ('BOOTSTRAP','MIGRATION','SYSTEM')) IS TRUE", name="source"),
        sa.CheckConstraint("(char_length(btrim(reason)) BETWEEN 1 AND 500) IS TRUE", name="reason"),
        sa.CheckConstraint(
            "((previous_assignment_status IS NULL OR "
            "previous_assignment_status IN ('ACTIVE','REVOKED')) AND "
            "(new_assignment_status IS NULL OR "
            "new_assignment_status IN ('ACTIVE','REVOKED'))) IS TRUE",
            name="assignment_statuses",
        ),
        sa.CheckConstraint(
            "(((event_type='SYSTEM_ROLES_PROVISIONED') AND membership_id IS NULL "
            "AND role_id IS NULL AND assignment_id IS NULL) OR "
            "((event_type IN ('ROLE_ASSIGNED','ROLE_REVOKED','ROLE_REASSIGNED')) "
            "AND membership_id IS NOT NULL AND role_id IS NOT NULL "
            "AND assignment_id IS NOT NULL)) IS TRUE",
            name="event_family",
        ),
        sa.CheckConstraint(
            "(((event_type='SYSTEM_ROLES_PROVISIONED') "
            "AND previous_assignment_version IS NULL "
            "AND new_assignment_version IS NULL "
            "AND previous_membership_version IS NULL "
            "AND new_membership_version IS NULL "
            "AND previous_authorization_version IS NULL "
            "AND new_authorization_version IS NULL) OR "
            "((event_type='ROLE_ASSIGNED') "
            "AND previous_assignment_version IS NULL "
            "AND new_assignment_version=1 "
            "AND previous_membership_version IS NOT NULL "
            "AND previous_membership_version>=1 "
            "AND new_membership_version=previous_membership_version+1 "
            "AND previous_authorization_version IS NOT NULL "
            "AND previous_authorization_version>=1 "
            "AND new_authorization_version=previous_authorization_version+1) OR "
            "((event_type IN ('ROLE_REVOKED','ROLE_REASSIGNED')) "
            "AND previous_assignment_version IS NOT NULL "
            "AND previous_assignment_version>=1 "
            "AND new_assignment_version=previous_assignment_version+1 "
            "AND previous_membership_version IS NOT NULL "
            "AND previous_membership_version>=1 "
            "AND new_membership_version=previous_membership_version+1 "
            "AND previous_authorization_version IS NOT NULL "
            "AND previous_authorization_version>=1 "
            "AND new_authorization_version=previous_authorization_version+1)) IS TRUE",
            name="version_values",
        ),
        sa.CheckConstraint(
            "(CASE event_type WHEN 'SYSTEM_ROLES_PROVISIONED' THEN "
            "previous_assignment_status IS NULL AND new_assignment_status IS NULL "
            "WHEN 'ROLE_ASSIGNED' THEN previous_assignment_status IS NULL "
            "AND new_assignment_status='ACTIVE' WHEN 'ROLE_REVOKED' THEN "
            "previous_assignment_status='ACTIVE' AND new_assignment_status='REVOKED' "
            "WHEN 'ROLE_REASSIGNED' THEN previous_assignment_status='REVOKED' "
            "AND new_assignment_status='ACTIVE' ELSE FALSE END) IS TRUE",
            name="event_transition",
        ),
        schema="iam",
    )
    op.create_index(
        "ix_auth_role_events_tenant_occurred",
        "authorization_role_events",
        ["tenant_id", "occurred_at"],
        schema="iam",
    )
    op.create_index(
        "ix_auth_role_events_membership_occurred",
        "authorization_role_events",
        ["membership_id", "occurred_at"],
        schema="iam",
    )
    op.create_index(
        "ix_auth_role_events_role_occurred",
        "authorization_role_events",
        ["role_id", "occurred_at"],
        schema="iam",
    )
    op.create_index(
        "ix_auth_role_events_assignment_occurred",
        "authorization_role_events",
        ["assignment_id", "occurred_at"],
        schema="iam",
    )
    op.create_index(
        "ix_auth_role_events_actor_occurred",
        "authorization_role_events",
        ["actor_principal_id", "occurred_at"],
        schema="iam",
    )
    op.create_index(
        "uq_auth_role_events_system_provisioned_tenant",
        "authorization_role_events",
        ["tenant_id"],
        unique=True,
        schema="iam",
        postgresql_where=sa.text("event_type = 'SYSTEM_ROLES_PROVISIONED'"),
    )


def upgrade() -> None:
    connection = op.get_bind()
    preparer = connection.dialect.identifier_preparer
    quoted_migrator = preparer.quote(MIGRATOR_ROLE)
    quoted_app = preparer.quote(APP_ROLE)
    if not context.is_offline_mode():
        _require_migrator(connection, "upgrade")
        _require_upgrade_preconditions(connection)
    _create_tables()
    values = ",\n".join(
        f"('{identifier}'::uuid,'{code}','{description}','TENANT',true,'ACTIVE',1)"
        for identifier, code, description in CAPABILITY_SEED
    )
    op.execute(
        "INSERT INTO iam.capabilities "
        "(id,code,description,scope,is_system,status,version_no) VALUES\n" + values
    )
    for table in TABLE_NAMES:
        op.execute(f"ALTER TABLE iam.{table} OWNER TO {quoted_migrator}")
        op.execute(f"REVOKE ALL ON TABLE iam.{table} FROM PUBLIC")
        op.execute(f"REVOKE ALL ON TABLE iam.{table} FROM {quoted_app}")
    function_sql = tuple(sql for _signature, sql in NEW_FUNCTIONS) + (
        SUSPEND_MEMBERSHIP_0009_SQL,
        REVOKE_MEMBERSHIP_0009_SQL,
    )
    for sql in function_sql:
        op.execute(sql)
    for signature in ALL_FUNCTION_SIGNATURES:
        op.execute(f"ALTER FUNCTION {signature} OWNER TO {quoted_migrator}")
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM {quoted_app}")
    if not context.is_offline_mode():
        _validate_created_objects(connection)


def downgrade() -> None:
    connection = op.get_bind()
    preparer = connection.dialect.identifier_preparer
    quoted_migrator = preparer.quote(MIGRATOR_ROLE)
    quoted_app = preparer.quote(APP_ROLE)
    if not context.is_offline_mode():
        _require_migrator(connection, "downgrade")
        if (
            connection.execute(sa.text("SELECT version_num FROM alembic_version")).scalar_one()
            != revision
        ):
            raise RuntimeError("I1C.2 downgrade revision precondition failed")
        _validate_created_objects(connection)
    op.execute(
        "LOCK TABLE iam.tenants, iam.memberships, iam.capabilities, iam.tenant_roles, "
        "iam.tenant_role_capabilities, iam.membership_roles, "
        "iam.authorization_role_events IN ACCESS EXCLUSIVE MODE"
    )
    op.execute(
        f"""
DO $guard$
BEGIN
    IF EXISTS (SELECT 1 FROM iam.tenant_roles)
       OR EXISTS (SELECT 1 FROM iam.tenant_role_capabilities)
       OR EXISTS (SELECT 1 FROM iam.membership_roles)
       OR EXISTS (SELECT 1 FROM iam.authorization_role_events) THEN
        RAISE EXCEPTION 'I1C.2 contains functional rows; downgrade rejected';
    END IF;
    IF {CANONICAL_CAPABILITY_DRIFT_SQL} THEN
        RAISE EXCEPTION 'I1C.2 canonical capability seed drift; downgrade rejected';
    END IF;
END
$guard$
"""
    )
    for signature in reversed(NEW_FUNCTION_SIGNATURES):
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM {quoted_app}")
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
        op.execute(f"DROP FUNCTION {signature}")
    for sql, signature in (
        (SUSPEND_MEMBERSHIP_0008_SQL, SUSPEND_SIGNATURE),
        (REVOKE_MEMBERSHIP_0008_SQL, REVOKE_MEMBERSHIP_SIGNATURE),
    ):
        op.execute(sql)
        op.execute(f"ALTER FUNCTION {signature} OWNER TO {quoted_migrator}")
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM {quoted_app}")
    if not context.is_offline_mode():
        _validate_function_body(connection, SUSPEND_SIGNATURE, SUSPEND_MEMBERSHIP_0008_SQL)
        _validate_function_body(connection, REVOKE_MEMBERSHIP_SIGNATURE, REVOKE_MEMBERSHIP_0008_SQL)
    index_tables = (
        ("uq_auth_role_events_system_provisioned_tenant", "authorization_role_events"),
        ("ix_auth_role_events_actor_occurred", "authorization_role_events"),
        ("ix_auth_role_events_assignment_occurred", "authorization_role_events"),
        ("ix_auth_role_events_role_occurred", "authorization_role_events"),
        ("ix_auth_role_events_membership_occurred", "authorization_role_events"),
        ("ix_auth_role_events_tenant_occurred", "authorization_role_events"),
        ("ix_membership_roles_tenant_id_role_id_status", "membership_roles"),
        ("ix_membership_roles_membership_id_status", "membership_roles"),
        ("ix_tenant_role_caps_capability_id", "tenant_role_capabilities"),
        ("ix_tenant_roles_tenant_id_status", "tenant_roles"),
    )
    for index_name, table_name in index_tables:
        op.drop_index(index_name, table_name=table_name, schema="iam")
    for table in reversed(TABLE_NAMES):
        op.execute(f"REVOKE ALL ON TABLE iam.{table} FROM {quoted_app}")
        op.execute(f"REVOKE ALL ON TABLE iam.{table} FROM PUBLIC")
        op.drop_table(table, schema="iam")
