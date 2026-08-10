"""Valida el contrato IAM/Core publicado por I1C.4 sin modificarlo.

Revision ID: 20260809_0012
Revises: 20260801_0011
Create Date: 2026-08-09 00:00:01

Esta revisión solo puede afirmar sus postcondiciones en modo online. En modo
offline no emite DDL/DML ni pretende validar un catálogo inexistente.
"""

import re
from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.engine import Connection

from alembic import context, op

revision: str = "20260809_0012"
down_revision: str | Sequence[str] | None = "20260801_0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATOR_ROLE = "tivm_core_migrator"
APP_ROLE = "tivm_core_app"
CRITICAL_TABLES = (
    "auth_sessions",
    "password_credentials",
    "principals",
    "security_events",
)
TABLE_PRIVILEGES = (
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
)

APP_FUNCTIONS = {
    "iam.finish_password_authentication_and_issue(uuid, boolean, text, text, bytea, bytea)": (
        "plpgsql",
        "v",
    ),
    "iam.resolve_auth_session(bytea)": ("sql", "s"),
    "iam.resolve_credential_remediation_session(bytea)": ("sql", "s"),
    "iam.validate_auth_session_csrf(bytea, bytea)": ("sql", "s"),
    "iam.touch_auth_session(bytea)": ("plpgsql", "v"),
    "iam.logout_auth_session(bytea, uuid)": ("plpgsql", "v"),
    "iam.snapshot_password_change(bytea, bytea, text)": ("sql", "s"),
    (
        "iam.apply_password_change(uuid, bytea, bytea, text, bigint, bigint, "
        "text, boolean, text, uuid)"
    ): (
        "plpgsql",
        "v",
    ),
    "iam.issue_post_password_change_session(uuid, uuid, bytea, bytea)": ("plpgsql", "v"),
    "iam.begin_tenant_access(bytea, uuid)": ("plpgsql", "v"),
    "iam.list_accessible_tenants(bytea)": ("sql", "s"),
}
INTERNAL_FUNCTIONS = {
    "iam.internal_issue_auth_session(uuid, bytea, bytea, text, uuid, text)": (
        "plpgsql",
        "v",
    ),
    "iam.internal_invalidate_principal_sessions(uuid, bigint, text)": ("plpgsql", "v"),
    "iam.revoke_one_auth_session(uuid, uuid, text, uuid, text)": ("plpgsql", "v"),
    "iam.revoke_all_auth_sessions(uuid, uuid, text, uuid, text)": ("plpgsql", "v"),
    "iam.disable_principal(uuid, bigint, uuid, uuid, text)": ("plpgsql", "v"),
    "iam.require_credential_remediation(uuid, bigint, bigint, uuid, uuid, text)": (
        "plpgsql",
        "v",
    ),
}
LEGACY_FUNCTIONS = {
    "iam.issue_auth_session(uuid, bytea, bytea, integer, integer)": ("plpgsql", "v"),
    "iam.touch_auth_session(bytea, integer)": ("plpgsql", "v"),
    "iam.revoke_auth_session(bytea, text)": ("plpgsql", "v"),
    "iam.finish_password_authentication(uuid, boolean, text, text)": ("plpgsql", "v"),
}

REQUIRED_CONSTRAINTS = {
    "principals": {
        "pk_principals",
        "ck_principals_status",
        "ck_principals_security_epoch_gte_1",
    },
    "password_credentials": {
        "pk_password_credentials",
        "fk_password_credentials_principal_id_principals",
        "ck_password_credentials_password_hash_argon2id",
        "ck_password_credentials_failed_attempts_nonnegative",
    },
    "auth_sessions": {
        "pk_auth_sessions",
        "fk_auth_sessions_principal_id_principals",
        "uq_auth_sessions_session_token_digest",
        "ck_auth_sessions_session_token_digest_length",
        "ck_auth_sessions_csrf_token_digest_length",
        "ck_auth_sessions_last_seen_not_before_created",
        "ck_auth_sessions_idle_after_last_seen",
        "ck_auth_sessions_absolute_expires_after_created",
        "ck_auth_sessions_idle_not_after_absolute",
        "ck_auth_sessions_idle_within_maximum",
        "ck_auth_sessions_absolute_within_maximum",
        "ck_auth_sessions_revoked_not_before_created",
        "ck_auth_sessions_revocation_pair",
        "ck_auth_sessions_revoke_reason",
        "ck_auth_sessions_session_kind",
        "ck_auth_sessions_security_epoch_snapshot_gte_1",
    },
    "security_events": {
        "pk_security_events",
        "fk_security_events_actor_principal_id_principals",
        "fk_security_events_target_principal_id_principals",
        "fk_security_events_target_session_id_auth_sessions",
        "uq_security_events_target_correlation_type",
        "ck_security_events_event_type",
        "ck_security_events_source",
        "ck_security_events_reason",
    },
}

CHECK_FRAGMENTS = {
    "ck_principals_status": "statusin('ACTIVE','DISABLED')",
    "ck_principals_security_epoch_gte_1": "security_epoch>=1",
    "ck_password_credentials_password_hash_argon2id": (
        "char_length(password_hash)>=32andchar_length(password_hash)<=1024"
        "andpassword_hash~~'$argon2id$%'"
    ),
    "ck_password_credentials_failed_attempts_nonnegative": "failed_attempts>=0",
    "ck_auth_sessions_session_token_digest_length": "octet_length(session_token_digest)=32",
    "ck_auth_sessions_csrf_token_digest_length": "octet_length(csrf_token_digest)=32",
    "ck_auth_sessions_last_seen_not_before_created": "last_seen_at>=created_at",
    "ck_auth_sessions_idle_after_last_seen": "idle_expires_at>last_seen_at",
    "ck_auth_sessions_absolute_expires_after_created": "absolute_expires_at>created_at",
    "ck_auth_sessions_idle_not_after_absolute": "idle_expires_at<=absolute_expires_at",
    "ck_auth_sessions_idle_within_maximum": ("idle_expires_at<=last_seen_at+'00:30:00'"),
    "ck_auth_sessions_absolute_within_maximum": ("absolute_expires_at<=created_at+'12:00:00'"),
    "ck_auth_sessions_revoked_not_before_created": "revoked_atisnullorrevoked_at>=created_at",
    "ck_auth_sessions_revocation_pair": (
        "revoked_atisnullandrevoke_reasonisnullorrevoked_atisnotnullandrevoke_reasonisnotnull"
    ),
    "ck_auth_sessions_revoke_reason": (
        "revokereasonisnullorrevokereasonin('LOGOUT','REPLACED','PASSWORDCHANGE','ADMIN',"
        "'EXPIRED','PASSWORDRESET','PRINCIPALDISABLED','CREDENTIALREMEDIATION','REVOKEONE',"
        "'REVOKEALL','SECURITYUPGRADE')"
    ),
    "ck_auth_sessions_session_kind": "session_kindin('NORMAL','CREDENTIAL_REMEDIATION')",
    "ck_auth_sessions_security_epoch_snapshot_gte_1": "security_epoch_snapshot>=1",
    "ck_security_events_event_type": (
        "event_typein('SESSION_ISSUED','SESSION_LOGOUT','SESSION_REVOKED',"
        "'SESSION_REVOKE_ALL','PASSWORD_CHANGED','CREDENTIAL_REMEDIATION_REQUIRED',"
        "'PRINCIPAL_DISABLED','PRINCIPAL_REENABLED')"
    ),
    "ck_security_events_source": "sourcein('HTTP','SYSTEM','MIGRATION')",
    "ck_security_events_reason": (
        "event_type='SESSION_ISSUED'andreasonisnullor"
        "event_type<>'SESSION_ISSUED'andreasonisnotnulland"
        "char_length(btrim(reason))>=1andchar_length(btrim(reason))<=500"
    ),
}

REQUIRED_INDEXES = {
    "ix_auth_sessions_principal_id": ("auth_sessions", ("principal_id",), False),
    "ix_auth_sessions_principal_epoch": (
        "auth_sessions",
        ("principal_id", "security_epoch_snapshot"),
        False,
    ),
    "ix_auth_sessions_idle_expires_at": ("auth_sessions", ("idle_expires_at",), False),
    "ix_auth_sessions_absolute_expires_at": (
        "auth_sessions",
        ("absolute_expires_at",),
        False,
    ),
    "ix_auth_sessions_revoked_at": ("auth_sessions", ("revoked_at",), False),
    "uq_auth_sessions_session_token_digest": (
        "auth_sessions",
        ("session_token_digest",),
        True,
    ),
    "ix_security_events_target_principal_occurred": (
        "security_events",
        ("target_principal_id", "occurred_at"),
        False,
    ),
    "ix_security_events_target_session": (
        "security_events",
        ("target_session_id",),
        False,
    ),
    "ix_security_events_correlation": ("security_events", ("correlation_id",), False),
    "uq_security_events_target_correlation_type": (
        "security_events",
        ("target_principal_id", "correlation_id", "event_type"),
        True,
    ),
}


def _normalize_definition(value: str) -> str:
    normalized = value.upper().replace("_", "")
    normalized = re.sub(r"\s+", "", normalized)
    normalized = re.sub(
        r"::(?:CHARACTERVARYING\[\]|CHARACTERVARYING|TEXT\[\]|TEXT|INTERVAL)",
        "",
        normalized,
    )
    normalized = re.sub(
        r"=ANY\(ARRAY\[(.*?)\]\)",
        r"IN(\1)",
        normalized,
        flags=re.DOTALL,
    )
    normalized = normalized.replace("PASSWORD_CHANGE", "PASSWORDCHANGE")
    normalized = normalized.replace("PASSWORD_RESET", "PASSWORDRESET")
    normalized = normalized.replace("PRINCIPAL_DISABLED", "PRINCIPALDISABLED")
    normalized = normalized.replace("CREDENTIAL_REMEDIATION", "CREDENTIALREMEDIATION")
    normalized = normalized.replace("REVOKE_ONE", "REVOKEONE")
    normalized = normalized.replace("REVOKE_ALL", "REVOKEALL")
    normalized = normalized.replace("SECURITY_UPGRADE", "SECURITYUPGRADE")
    return re.sub(r"[()]", "", normalized)


def _require_online_preflight(connection: Connection, expected_revision: str) -> None:
    current_user, current_revision = connection.execute(
        sa.text("SELECT current_user,(SELECT version_num FROM alembic_version)")
    ).one()
    if current_user != MIGRATOR_ROLE or current_revision != expected_revision:
        raise RuntimeError("IAM contract validation precondition failed")


def _validate_role(connection: Connection) -> None:
    state = connection.execute(
        sa.text(
            "SELECT role.rolsuper,role.rolbypassrls,"
            "(SELECT count(*) FROM pg_catalog.pg_auth_members membership "
            "WHERE membership.member=role.oid) "
            "FROM pg_catalog.pg_roles role WHERE role.rolname=:app_role"
        ),
        {"app_role": APP_ROLE},
    ).one_or_none()
    if state is None or tuple(state) != (False, False, 0):
        raise RuntimeError("IAM application role contract drift")


def _validate_tables(connection: Connection) -> None:
    privilege_columns = ",".join(
        f"pg_catalog.has_table_privilege(:app_role,stored_table.oid,'{privilege}')"
        for privilege in TABLE_PRIVILEGES
    )
    rows = connection.execute(
        sa.text(
            "SELECT stored_table.relname,"
            "pg_catalog.pg_get_userbyid(stored_table.relowner),"
            "stored_table.relrowsecurity,stored_table.relforcerowsecurity,"
            f"{privilege_columns},"
            "(SELECT count(*) FROM pg_catalog.pg_attribute column_state "
            "WHERE column_state.attrelid=stored_table.oid AND column_state.attnum>0 "
            "AND NOT column_state.attisdropped AND column_state.attacl IS NOT NULL "
            "AND pg_catalog.cardinality(column_state.attacl)>0),"
            "(SELECT count(*) FROM pg_catalog.pg_policy policy "
            "WHERE policy.polrelid=stored_table.oid),"
            "EXISTS(SELECT 1 FROM pg_catalog.aclexplode(COALESCE(stored_table.relacl,"
            "pg_catalog.acldefault('r',stored_table.relowner))) privilege "
            "WHERE privilege.grantee=0) "
            "FROM pg_catalog.pg_class stored_table "
            "JOIN pg_catalog.pg_namespace stored_schema "
            "ON stored_schema.oid=stored_table.relnamespace "
            "WHERE stored_schema.nspname='iam' "
            "AND stored_table.relname=ANY(:tables) AND stored_table.relkind='r' "
            "ORDER BY stored_table.relname"
        ),
        {"app_role": APP_ROLE, "tables": list(CRITICAL_TABLES)},
    ).all()
    expected = tuple(
        (table, MIGRATOR_ROLE, False, False, *(False for _ in TABLE_PRIVILEGES), 0, 0, False)
        for table in sorted(CRITICAL_TABLES)
    )
    if tuple(tuple(row) for row in rows) != expected:
        raise RuntimeError("IAM critical table contract drift")


def _validate_constraints(connection: Connection) -> None:
    rows = connection.execute(
        sa.text(
            "SELECT stored_table.relname,stored_constraint.conname,"
            "stored_constraint.contype,stored_constraint.confdeltype,"
            "pg_catalog.pg_get_constraintdef(stored_constraint.oid,true) "
            "FROM pg_catalog.pg_constraint stored_constraint "
            "JOIN pg_catalog.pg_class stored_table "
            "ON stored_table.oid=stored_constraint.conrelid "
            "JOIN pg_catalog.pg_namespace stored_schema "
            "ON stored_schema.oid=stored_table.relnamespace "
            "WHERE stored_schema.nspname='iam' AND stored_table.relname=ANY(:tables)"
        ),
        {"tables": list(CRITICAL_TABLES)},
    ).all()
    by_table = {
        table: {row.conname for row in rows if row.relname == table} for table in CRITICAL_TABLES
    }
    if any(
        not required.issubset(by_table[table]) for table, required in REQUIRED_CONSTRAINTS.items()
    ):
        raise RuntimeError("IAM required constraint contract drift")
    required_types = {name: "c" for name in CHECK_FRAGMENTS} | {
        "pk_principals": "p",
        "pk_password_credentials": "p",
        "pk_auth_sessions": "p",
        "pk_security_events": "p",
        "uq_auth_sessions_session_token_digest": "u",
        "uq_security_events_target_correlation_type": "u",
    }
    actual_types = {row.conname: row.contype for row in rows}
    if any(actual_types.get(name) != expected for name, expected in required_types.items()):
        raise RuntimeError("IAM constraint type contract drift")
    required_foreign_keys = {
        "fk_password_credentials_principal_id_principals",
        "fk_auth_sessions_principal_id_principals",
        "fk_security_events_actor_principal_id_principals",
        "fk_security_events_target_principal_id_principals",
        "fk_security_events_target_session_id_auth_sessions",
    }
    foreign_keys = {row.conname: row.confdeltype for row in rows if row.contype == "f"}
    if any(foreign_keys.get(name) != "r" for name in required_foreign_keys):
        raise RuntimeError("IAM foreign key delete contract drift")
    definitions = {row.conname: _normalize_definition(row.pg_get_constraintdef) for row in rows}
    for name, expected_fragment in CHECK_FRAGMENTS.items():
        if _normalize_definition(expected_fragment) not in definitions.get(name, ""):
            raise RuntimeError(f"IAM check constraint definition drift: {name}")


def _validate_indexes(connection: Connection) -> None:
    rows = connection.execute(
        sa.text(
            "SELECT stored_index.relname,stored_table.relname,index_definition.indisunique,"
            "index_definition.indisvalid,index_definition.indisready,"
            "ARRAY(SELECT stored_column.attname FROM unnest(index_definition.indkey) "
            "WITH ORDINALITY AS indexed_column(attnum,position) "
            "JOIN pg_catalog.pg_attribute stored_column "
            "ON stored_column.attrelid=stored_table.oid "
            "AND stored_column.attnum=indexed_column.attnum "
            "ORDER BY indexed_column.position) "
            "FROM pg_catalog.pg_index index_definition "
            "JOIN pg_catalog.pg_class stored_table "
            "ON stored_table.oid=index_definition.indrelid "
            "JOIN pg_catalog.pg_class stored_index "
            "ON stored_index.oid=index_definition.indexrelid "
            "JOIN pg_catalog.pg_namespace stored_schema "
            "ON stored_schema.oid=stored_table.relnamespace "
            "WHERE stored_schema.nspname='iam' AND stored_table.relname=ANY(:tables)"
        ),
        {"tables": list(CRITICAL_TABLES)},
    ).all()
    indexes = {row[0]: (row[1], tuple(row[5]), row[2], row[3], row[4]) for row in rows}
    expected = {
        name: (table, columns, unique, True, True)
        for name, (table, columns, unique) in REQUIRED_INDEXES.items()
    }
    if any(indexes.get(name) != state for name, state in expected.items()):
        raise RuntimeError("IAM required index contract drift")


def _function_state(connection: Connection, signature: str) -> tuple[object, ...] | None:
    row = connection.execute(
        sa.text(
            "SELECT pg_catalog.pg_get_userbyid(stored_function.proowner),"
            "stored_function.prosecdef,function_language.lanname,"
            "stored_function.provolatile,stored_function.proconfig,"
            "pg_catalog.has_function_privilege(:app_role,stored_function.oid,'EXECUTE'),"
            "EXISTS(SELECT 1 FROM pg_catalog.aclexplode(COALESCE(stored_function.proacl,"
            "pg_catalog.acldefault('f',stored_function.proowner))) privilege "
            "WHERE privilege.grantee=0 AND privilege.privilege_type='EXECUTE') "
            "FROM pg_catalog.pg_proc stored_function "
            "JOIN pg_catalog.pg_language function_language "
            "ON function_language.oid=stored_function.prolang "
            "WHERE stored_function.oid=pg_catalog.to_regprocedure(:signature)"
        ),
        {"app_role": APP_ROLE, "signature": signature},
    ).one_or_none()
    return tuple(row) if row is not None else None


def _validate_functions(connection: Connection) -> None:
    groups = (
        (APP_FUNCTIONS, True),
        (INTERNAL_FUNCTIONS, False),
        (LEGACY_FUNCTIONS, False),
    )
    for functions, app_execute in groups:
        for signature, (language, volatility) in functions.items():
            expected = (
                MIGRATOR_ROLE,
                True,
                language,
                volatility,
                ["search_path=pg_catalog"],
                app_execute,
                False,
            )
            if _function_state(connection, signature) != expected:
                raise RuntimeError(f"IAM function contract drift: {signature}")


def _validate_contract(connection: Connection) -> None:
    _validate_role(connection)
    _validate_tables(connection)
    _validate_constraints(connection)
    _validate_indexes(connection)
    _validate_functions(connection)


def upgrade() -> None:
    """Valida online el contrato 0011 y no modifica objetos funcionales."""
    if context.is_offline_mode():
        return
    connection = op.get_bind()
    _require_online_preflight(connection, str(down_revision))
    _validate_contract(connection)


def downgrade() -> None:
    """Valida compatibilidad antes de volver el marcador a 0011, sin DDL/DML."""
    if context.is_offline_mode():
        return
    connection = op.get_bind()
    _require_online_preflight(connection, revision)
    _validate_contract(connection)
