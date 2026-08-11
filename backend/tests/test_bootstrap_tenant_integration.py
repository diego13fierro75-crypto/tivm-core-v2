"""PostgreSQL integration coverage prepared for the offline bootstrap command."""

import json
from uuid import uuid4

import pytest
from sqlalchemy import Engine, text

from tivm_core.admin.bootstrap_tenant import (
    BootstrapArguments,
    BootstrapConflict,
    InitialPassword,
    bootstrap,
)
from tivm_core.modules.iam.passwords import verify_password

pytestmark = pytest.mark.integration
PASSWORD = "correct horse battery staple"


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
    connection.execute(
        text("DELETE FROM iam.password_credentials WHERE principal_id=:principal_id"), parameters
    )
    connection.execute(text("DELETE FROM iam.principals WHERE id=:principal_id"), parameters)
    connection.execute(text("DELETE FROM iam.tenants WHERE id=:tenant_id"), parameters)


def test_bootstrap_applies_and_exact_replay_is_no_change(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration_engine = database_engines
    suffix = uuid4().hex[:16]
    with migration_engine.begin() as connection:
        values = _values(connection, suffix)
    initial_password = InitialPassword(PASSWORD)
    try:
        with migration_engine.begin() as connection:
            applied = bootstrap(connection, values, initial_password)
        with migration_engine.connect() as connection:
            credential_before = connection.execute(
                text(
                    "SELECT password_hash,must_change_password,failed_attempts,locked_until,"
                    "version_no FROM iam.password_credentials WHERE principal_id=:principal_id"
                ),
                {"principal_id": values.principal_id},
            ).one()
        with migration_engine.begin() as connection:
            replay = bootstrap(connection, values, initial_password)
        with migration_engine.connect() as connection:
            credential_after = connection.execute(
                text(
                    "SELECT password_hash,must_change_password,failed_attempts,locked_until,"
                    "version_no FROM iam.password_credentials WHERE principal_id=:principal_id"
                ),
                {"principal_id": values.principal_id},
            ).one()
        assert applied["result"] == "APPLIED"
        assert applied["credential_result"] == "APPLIED"
        serialized_result = json.dumps(applied, sort_keys=True)
        assert PASSWORD not in serialized_result
        assert "$argon2id$" not in serialized_result
        assert replay["result"] == "NO_CHANGE"
        assert replay["credential_result"] == "NO_CHANGE"
        assert replay["membership_id"] == applied["membership_id"]
        assert credential_before == credential_after
        assert credential_after.must_change_password is False
        assert credential_after.failed_attempts == 0
        assert credential_after.locked_until is None
        assert credential_after.version_no == 1
        assert verify_password(credential_after.password_hash, PASSWORD).valid is True

        with (
            pytest.raises(BootstrapConflict, match="credential conflicts"),
            migration_engine.begin() as connection,
        ):
            bootstrap(
                connection,
                values,
                InitialPassword("a different valid password"),
            )
        with migration_engine.connect() as connection:
            credential_after_conflict = connection.execute(
                text(
                    "SELECT password_hash,must_change_password,failed_attempts,locked_until,"
                    "version_no FROM iam.password_credentials WHERE principal_id=:principal_id"
                ),
                {"principal_id": values.principal_id},
            ).one()
        assert credential_after_conflict == credential_after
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
        assert counts == (3, 37, 1, 2)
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
        bootstrap(connection, values, InitialPassword(PASSWORD))
        raise RuntimeError("induced rollback")
    with migration_engine.connect() as connection:
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM iam.password_credentials WHERE principal_id=:principal_id"
                ),
                {"principal_id": values.principal_id},
            )
            == 0
        )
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
