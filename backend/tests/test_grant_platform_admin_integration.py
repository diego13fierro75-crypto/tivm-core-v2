"""Focused PostgreSQL coverage for the global PLATFORM_ADMIN grant."""

from dataclasses import replace
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, text

from tivm_core.admin.bootstrap_tenant import (
    BootstrapArguments,
    BootstrapConflict,
    InitialPassword,
    bootstrap,
)
from tivm_core.admin.grant_platform_admin import GrantArguments, grant_platform_admin
from tivm_core.modules.iam.session_tokens import generate_csrf_token, generate_session_token

pytestmark = pytest.mark.integration
PASSWORD = "correct horse battery staple"


def _owner(connection, label: str) -> BootstrapArguments:
    principal_id, tenant_id = connection.execute(text("SELECT uuidv7(),uuidv7() ")).one()
    suffix = uuid4().hex[:12]
    values = BootstrapArguments(
        operation_id=uuid4(),
        principal_id=principal_id,
        principal_email=f"global-grant-{label}-{suffix}@example.test",
        principal_display_name=f"Global grant {label}",
        tenant_id=tenant_id,
        tenant_slug=f"global-grant-{label}-{suffix}",
        tenant_display_name=f"Global grant {label}",
        tenant_legal_name=None,
        reason="focused global grant validation",
    )
    bootstrap(connection, values, InitialPassword(PASSWORD))
    return values


def _membership_state(connection, values: BootstrapArguments) -> tuple[object, ...]:
    membership = connection.execute(
        text(
            "SELECT id,status,version_no FROM iam.memberships "
            "WHERE tenant_id=:tenant_id AND principal_id=:principal_id"
        ),
        {"tenant_id": values.tenant_id, "principal_id": values.principal_id},
    ).one()
    roles = tuple(
        connection.scalars(
            text(
                "SELECT role_id FROM iam.membership_roles "
                "WHERE tenant_id=:tenant_id AND membership_id=:membership_id "
                "ORDER BY role_id"
            ),
            {"tenant_id": values.tenant_id, "membership_id": membership.id},
        )
    )
    return (*membership, roles)


def _session(connection, principal_id: UUID) -> bytes:
    session_token = generate_session_token()
    csrf_token = generate_csrf_token()
    connection.execute(
        text(
            "INSERT INTO iam.auth_sessions("
            "principal_id,security_epoch_snapshot,session_kind,session_token_digest,"
            "csrf_token_digest,idle_expires_at,absolute_expires_at) "
            "SELECT id,security_epoch,'NORMAL',:session_digest,:csrf_digest,"
            "CURRENT_TIMESTAMP + INTERVAL '30 minutes',"
            "CURRENT_TIMESTAMP + INTERVAL '12 hours' "
            "FROM iam.principals WHERE id=:principal_id"
        ),
        {
            "principal_id": principal_id,
            "session_digest": session_token.digest,
            "csrf_digest": csrf_token.digest,
        },
    )
    return session_token.digest


def _cleanup(connection, values: BootstrapArguments) -> None:
    parameters = {"tenant_id": values.tenant_id, "principal_id": values.principal_id}
    connection.execute(
        text("DELETE FROM iam.platform_audit_events WHERE subject_id=:principal_id"), parameters
    )
    connection.execute(
        text("DELETE FROM iam.auth_sessions WHERE principal_id=:principal_id"), parameters
    )
    connection.execute(
        text("DELETE FROM iam.authorization_role_events WHERE tenant_id=:tenant_id"), parameters
    )
    connection.execute(
        text("DELETE FROM iam.membership_roles WHERE tenant_id=:tenant_id"), parameters
    )
    connection.execute(
        text("DELETE FROM iam.tenant_role_capabilities WHERE tenant_id=:tenant_id"), parameters
    )
    connection.execute(text("DELETE FROM iam.tenant_roles WHERE tenant_id=:tenant_id"), parameters)
    connection.execute(
        text("DELETE FROM iam.authorization_events WHERE tenant_id=:tenant_id"), parameters
    )
    connection.execute(text("DELETE FROM iam.memberships WHERE tenant_id=:tenant_id"), parameters)
    connection.execute(
        text("DELETE FROM iam.password_credentials WHERE principal_id=:principal_id"), parameters
    )
    connection.execute(text("DELETE FROM iam.principals WHERE id=:principal_id"), parameters)
    connection.execute(text("DELETE FROM iam.tenants WHERE id=:tenant_id"), parameters)


def test_existing_owner_receives_one_global_idempotent_grant(
    database_engines: tuple[Engine, Engine],
) -> None:
    app_engine, migration_engine = database_engines
    with migration_engine.begin() as connection:
        target = _owner(connection, "target")
        normal = _owner(connection, "normal")
        membership_before = _membership_state(connection, target)
        normal_session_digest = _session(connection, normal.principal_id)

    try:
        with (
            pytest.raises(BootstrapConflict, match="dedicated platform admin grant"),
            migration_engine.begin() as connection,
        ):
            bootstrap(
                connection,
                replace(target, operation_id=uuid4(), platform_admin=True),
                InitialPassword(PASSWORD),
            )
        with migration_engine.connect() as connection:
            assert (
                connection.scalar(
                    text("SELECT platform_role FROM iam.principals WHERE id=:principal_id"),
                    {"principal_id": target.principal_id},
                )
                == "NONE"
            )
            assert _membership_state(connection, target) == membership_before

        with migration_engine.begin() as connection:
            applied = grant_platform_admin(
                connection,
                GrantArguments(operation_id=uuid4(), principal_id=target.principal_id),
            )
        with migration_engine.connect() as connection:
            role = connection.scalar(
                text("SELECT platform_role FROM iam.principals WHERE id=:principal_id"),
                {"principal_id": target.principal_id},
            )
            membership_after = _membership_state(connection, target)
            audit = connection.execute(
                text(
                    "SELECT actor_principal_id,tenant_id,subject_id,event_type,"
                    "previous_status,new_status FROM iam.platform_audit_events "
                    "WHERE subject_id=:principal_id"
                ),
                {"principal_id": target.principal_id},
            ).all()
        with migration_engine.begin() as connection:
            replay = grant_platform_admin(
                connection,
                GrantArguments(operation_id=uuid4(), principal_id=target.principal_id),
            )
        with migration_engine.connect() as connection:
            audit_count = connection.scalar(
                text(
                    "SELECT count(*) FROM iam.platform_audit_events "
                    "WHERE subject_id=:principal_id AND event_type='PLATFORM_ADMIN_GRANTED'"
                ),
                {"principal_id": target.principal_id},
            )
        with app_engine.connect() as connection:
            normal_global_tenants = connection.execute(
                text("SELECT * FROM iam.list_platform_tenants(:session_digest)"),
                {"session_digest": normal_session_digest},
            ).all()

        assert applied["result"] == "APPLIED"
        assert role == "PLATFORM_ADMIN"
        assert membership_after == membership_before
        assert replay["result"] == "NO_CHANGE"
        assert audit_count == 1
        assert len(audit) == 1
        assert tuple(audit[0]) == (
            target.principal_id,
            None,
            target.principal_id,
            "PLATFORM_ADMIN_GRANTED",
            "NONE",
            "PLATFORM_ADMIN",
        )
        assert normal_global_tenants == []
    finally:
        with migration_engine.begin() as connection:
            _cleanup(connection, target)
            _cleanup(connection, normal)
