"""PostgreSQL integration coverage prepared for the offline bootstrap command."""

from uuid import uuid4

import pytest
from sqlalchemy import Engine, text

from tivm_core.admin.bootstrap_tenant import BootstrapArguments, bootstrap

pytestmark = pytest.mark.integration


def _values(connection, suffix: str) -> BootstrapArguments:
    principal_id, tenant_id = connection.execute(text("SELECT uuidv7(), uuidv7()")).one()
    return BootstrapArguments(
        operation_id=uuid4(),
        principal_id=principal_id,
        principal_email=f"bootstrap-{suffix}@example.test",
        principal_display_name="Bootstrap Owner",
        tenant_id=tenant_id,
        tenant_slug=f"bootstrap-{suffix}",
        tenant_display_name="Bootstrap Tenant",
        tenant_legal_name=None,
        reason="audited integration bootstrap",
    )


def _cleanup(connection, values: BootstrapArguments) -> None:
    parameters = {
        "tenant_id": values.tenant_id,
        "principal_id": values.principal_id,
    }
    connection.execute(
        text("DELETE FROM iam.authorization_role_events WHERE tenant_id=:tenant_id"),
        parameters,
    )
    connection.execute(
        text("DELETE FROM iam.membership_roles WHERE tenant_id=:tenant_id"), parameters
    )
    connection.execute(
        text("DELETE FROM iam.tenant_role_capabilities WHERE tenant_id=:tenant_id"),
        parameters,
    )
    connection.execute(text("DELETE FROM iam.tenant_roles WHERE tenant_id=:tenant_id"), parameters)
    connection.execute(
        text("DELETE FROM iam.authorization_events WHERE tenant_id=:tenant_id"),
        parameters,
    )
    connection.execute(text("DELETE FROM iam.memberships WHERE tenant_id=:tenant_id"), parameters)
    connection.execute(text("DELETE FROM iam.principals WHERE id=:principal_id"), parameters)
    connection.execute(text("DELETE FROM iam.tenants WHERE id=:tenant_id"), parameters)


def test_bootstrap_applies_and_exact_replay_is_no_change(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration_engine = database_engines
    suffix = uuid4().hex[:16]
    with migration_engine.begin() as connection:
        values = _values(connection, suffix)
    try:
        with migration_engine.begin() as connection:
            applied = bootstrap(connection, values)
        with migration_engine.begin() as connection:
            replay = bootstrap(connection, values)
        assert applied["result"] == "APPLIED"
        assert replay["result"] == "NO_CHANGE"
        assert replay["membership_id"] == applied["membership_id"]
        with migration_engine.connect() as connection:
            counts = connection.execute(
                text(
                    "SELECT "
                    "(SELECT count(*) FROM iam.tenant_roles WHERE tenant_id=:tenant_id),"
                    "(SELECT count(*) FROM iam.tenant_role_capabilities "
                    " WHERE tenant_id=:tenant_id),"
                    "(SELECT count(*) FROM iam.membership_roles WHERE tenant_id=:tenant_id),"
                    "(SELECT count(*) FROM iam.authorization_role_events "
                    " WHERE tenant_id=:tenant_id)"
                ),
                {"tenant_id": values.tenant_id},
            ).one()
        assert counts == (3, 24, 1, 2)
    finally:
        with migration_engine.begin() as connection:
            _cleanup(connection, values)


def test_bootstrap_rollback_leaves_no_partial_state(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration_engine = database_engines
    suffix = uuid4().hex[:16]
    with migration_engine.begin() as connection:
        values = _values(connection, suffix)
    with (
        pytest.raises(RuntimeError, match="induced rollback"),
        migration_engine.begin() as connection,
    ):
        bootstrap(connection, values)
        raise RuntimeError("induced rollback")
    with migration_engine.connect() as connection:
        assert (
            connection.scalar(
                text("SELECT count(*) FROM iam.tenants WHERE id=:tenant_id"),
                {"tenant_id": values.tenant_id},
            )
            == 0
        )
        assert (
            connection.scalar(
                text("SELECT count(*) FROM iam.principals WHERE id=:principal_id"),
                {"principal_id": values.principal_id},
            )
            == 0
        )
