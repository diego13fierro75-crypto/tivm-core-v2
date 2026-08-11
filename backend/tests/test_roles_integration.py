"""PostgreSQL integrations prepared for I1C.2 / revision 0009."""

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DBAPIError

pytestmark = pytest.mark.integration


@dataclass(frozen=True)
class RoleCase:
    tenant_id: UUID
    target_principal_id: UUID
    actor_principal_id: UUID
    membership_id: UUID
    owner_role_id: UUID
    admin_role_id: UUID
    auditor_role_id: UUID


@pytest.fixture
def role_case(database_engines: tuple[Engine, Engine]) -> Iterator[RoleCase]:
    """Create one active membership and remove dependent authorization rows first."""
    _, migration_engine = database_engines
    suffix = uuid4().hex
    with migration_engine.begin() as connection:
        tenant_id = connection.scalar(
            text(
                "INSERT INTO iam.tenants (slug,display_name) "
                "VALUES (:slug,'I1C.2 Tenant') RETURNING id"
            ),
            {"slug": f"i1c2-{suffix}"},
        )
        target_id = connection.scalar(
            text(
                "INSERT INTO iam.principals (email,display_name) "
                "VALUES (:email,'I1C.2 Target') RETURNING id"
            ),
            {"email": f"i1c2-target-{suffix}@example.test"},
        )
        actor_id = connection.scalar(
            text(
                "INSERT INTO iam.principals (email,display_name) "
                "VALUES (:email,'I1C.2 Actor') RETURNING id"
            ),
            {"email": f"i1c2-actor-{suffix}@example.test"},
        )
        provision = (
            connection.execute(
                text(
                    "SELECT * FROM iam.internal_provision_tenant_system_roles("
                    ":tenant_id,:actor_id,'SYSTEM','test provisioning',:correlation_id)"
                ),
                {"tenant_id": tenant_id, "actor_id": actor_id, "correlation_id": uuid4()},
            )
            .mappings()
            .one()
        )
        invitation = (
            connection.execute(
                text(
                    "SELECT * FROM iam.internal_invite_membership("
                    ":tenant_id,:target_id,:actor_id,'SYSTEM','test invitation',:correlation_id)"
                ),
                {
                    "tenant_id": tenant_id,
                    "target_id": target_id,
                    "actor_id": actor_id,
                    "correlation_id": uuid4(),
                },
            )
            .mappings()
            .one()
        )
        active = (
            connection.execute(
                text(
                    "SELECT * FROM iam.internal_activate_membership("
                    ":tenant_id,:target_id,:membership_id,:version,:actor_id,'SYSTEM',"
                    "'test activation',:correlation_id)"
                ),
                {
                    "tenant_id": tenant_id,
                    "target_id": target_id,
                    "membership_id": invitation.membership_id,
                    "version": invitation.version_no,
                    "actor_id": actor_id,
                    "correlation_id": uuid4(),
                },
            )
            .mappings()
            .one()
        )
        assert provision.result_code == active.result_code == "APPLIED"
    case = RoleCase(
        tenant_id=tenant_id,
        target_principal_id=target_id,
        actor_principal_id=actor_id,
        membership_id=active.membership_id,
        owner_role_id=provision.owner_role_id,
        admin_role_id=provision.tenant_admin_role_id,
        auditor_role_id=provision.auditor_role_id,
    )
    yield case
    with migration_engine.begin() as connection:
        connection.execute(
            text("DELETE FROM iam.authorization_role_events WHERE tenant_id=:tenant_id"),
            {"tenant_id": case.tenant_id},
        )
        connection.execute(
            text("DELETE FROM iam.membership_roles WHERE tenant_id=:tenant_id"),
            {"tenant_id": case.tenant_id},
        )
        connection.execute(
            text("DELETE FROM iam.tenant_role_capabilities WHERE tenant_id=:tenant_id"),
            {"tenant_id": case.tenant_id},
        )
        connection.execute(
            text("DELETE FROM iam.tenant_roles WHERE tenant_id=:tenant_id"),
            {"tenant_id": case.tenant_id},
        )
        connection.execute(
            text("DELETE FROM iam.authorization_events WHERE tenant_id=:tenant_id"),
            {"tenant_id": case.tenant_id},
        )
        connection.execute(
            text("DELETE FROM iam.memberships WHERE tenant_id=:tenant_id"),
            {"tenant_id": case.tenant_id},
        )
        connection.execute(
            text("DELETE FROM iam.principals WHERE id IN (:target_id,:actor_id)"),
            {"target_id": case.target_principal_id, "actor_id": case.actor_principal_id},
        )
        connection.execute(
            text("DELETE FROM iam.tenants WHERE id=:tenant_id"),
            {"tenant_id": case.tenant_id},
        )


def _assign(
    connection: Connection,
    case: RoleCase,
    role_id: UUID,
    expected_version: int = 2,
    correlation_id: UUID | None = None,
):
    return (
        connection.execute(
            text(
                "SELECT * FROM iam.internal_assign_membership_role("
                ":tenant_id,:target_id,:membership_id,:role_id,:expected_version,"
                ":actor_id,'SYSTEM','assign role',:correlation_id)"
            ),
            {
                "tenant_id": case.tenant_id,
                "target_id": case.target_principal_id,
                "membership_id": case.membership_id,
                "role_id": role_id,
                "expected_version": expected_version,
                "actor_id": case.actor_principal_id,
                "correlation_id": correlation_id or uuid4(),
            },
        )
        .mappings()
        .one()
    )


def _change_assignment(
    connection: Connection,
    function: str,
    case: RoleCase,
    role_id: UUID,
    assignment_id: UUID,
    membership_version: int,
    assignment_version: int,
    correlation_id: UUID | None = None,
):
    assert function in {
        "internal_revoke_membership_role",
        "internal_reassign_membership_role",
    }
    return (
        connection.execute(
            text(
                f"SELECT * FROM iam.{function}("
                ":tenant_id,:target_id,:membership_id,:role_id,:assignment_id,"
                ":membership_version,:assignment_version,:actor_id,'SYSTEM',"
                "'change role assignment',:correlation_id)"
            ),
            {
                "tenant_id": case.tenant_id,
                "target_id": case.target_principal_id,
                "membership_id": case.membership_id,
                "role_id": role_id,
                "assignment_id": assignment_id,
                "membership_version": membership_version,
                "assignment_version": assignment_version,
                "actor_id": case.actor_principal_id,
                "correlation_id": correlation_id or uuid4(),
            },
        )
        .mappings()
        .one()
    )


def test_catalog_seed_tables_indexes_and_acl(
    database_engines: tuple[Engine, Engine],
) -> None:
    app_engine, migration_engine = database_engines
    with migration_engine.connect() as connection:
        assert connection.scalar(text("SELECT count(*) FROM iam.capabilities")) == 20
        assert (
            connection.scalar(text("SELECT count(*) FROM iam.capabilities WHERE status='ACTIVE'"))
            == 20
        )
        explicit_indexes = connection.scalar(
            text(
                "SELECT count(*) FROM pg_indexes WHERE schemaname='iam' AND indexname = ANY(:names)"
            ),
            {
                "names": [
                    "ix_tenant_roles_tenant_id_status",
                    "ix_tenant_role_caps_capability_id",
                    "ix_membership_roles_membership_id_status",
                    "ix_membership_roles_tenant_id_role_id_status",
                    "ix_auth_role_events_tenant_occurred",
                    "ix_auth_role_events_membership_occurred",
                    "ix_auth_role_events_role_occurred",
                    "ix_auth_role_events_assignment_occurred",
                    "ix_auth_role_events_actor_occurred",
                    "uq_auth_role_events_system_provisioned_tenant",
                ]
            },
        )
        assert explicit_indexes == 10
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM information_schema.column_privileges "
                    "WHERE table_schema='iam' AND table_name = ANY(:tables) "
                    "AND grantee='tivm_core_app'"
                ),
                {
                    "tables": [
                        "capabilities",
                        "tenant_roles",
                        "tenant_role_capabilities",
                        "membership_roles",
                        "authorization_role_events",
                    ]
                },
            )
            == 0
        )
        function_acl = connection.execute(
            text(
                "SELECT signature,"
                "has_function_privilege('tivm_core_app',signature,'EXECUTE'),"
                "EXISTS (SELECT 1 FROM pg_proc stored_function "
                "CROSS JOIN LATERAL aclexplode(COALESCE(stored_function.proacl,"
                "acldefault('f',stored_function.proowner))) privilege "
                "WHERE stored_function.oid=to_regprocedure(signature) "
                "AND privilege.grantee=0 AND privilege.privilege_type='EXECUTE') "
                "FROM unnest(CAST(:signatures AS text[])) AS signature"
            ),
            {
                "signatures": [
                    "iam.internal_provision_tenant_system_roles(uuid,uuid,text,text,uuid)",
                    "iam.internal_assign_membership_role(uuid,uuid,uuid,uuid,bigint,uuid,text,text,uuid)",
                    "iam.internal_revoke_membership_role(uuid,uuid,uuid,uuid,uuid,bigint,bigint,uuid,text,text,uuid)",
                    "iam.internal_reassign_membership_role(uuid,uuid,uuid,uuid,uuid,bigint,bigint,uuid,text,text,uuid)",
                    "iam.internal_resolve_membership_capabilities(uuid,uuid)",
                    "iam.internal_suspend_membership(uuid,uuid,uuid,bigint,uuid,text,text,uuid)",
                    "iam.internal_revoke_membership(uuid,uuid,uuid,bigint,uuid,text,text,uuid)",
                ]
            },
        ).all()
        assert all(
            app_execute is False and public_execute is False
            for _, app_execute, public_execute in function_acl
        )
    with app_engine.connect() as connection:
        with pytest.raises(DBAPIError):
            connection.execute(text("SELECT count(*) FROM iam.capabilities"))
        connection.rollback()


def test_provisioning_creates_exact_system_roles_mappings_and_replays(
    database_engines: tuple[Engine, Engine], role_case: RoleCase
) -> None:
    _, migration_engine = database_engines
    with migration_engine.begin() as connection:
        roles = (
            connection.execute(
                text("SELECT code FROM iam.tenant_roles WHERE tenant_id=:tenant_id ORDER BY code"),
                {"tenant_id": role_case.tenant_id},
            )
            .scalars()
            .all()
        )
        mappings = connection.execute(
            text(
                "SELECT role.code,count(*) FROM iam.tenant_roles role "
                "JOIN iam.tenant_role_capabilities mapping ON "
                "mapping.role_id=role.id AND mapping.tenant_id=role.tenant_id "
                "WHERE role.tenant_id=:tenant_id GROUP BY role.code ORDER BY role.code"
            ),
            {"tenant_id": role_case.tenant_id},
        ).all()
    assert roles == ["AUDITOR", "OWNER", "TENANT_ADMIN"]
    assert mappings == [("AUDITOR", 7), ("OWNER", 20), ("TENANT_ADMIN", 19)]


def test_provisioning_partial_drift_raises_without_repair(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration_engine = database_engines
    suffix = uuid4().hex
    with migration_engine.begin() as connection:
        tenant_id = connection.scalar(
            text(
                "INSERT INTO iam.tenants (slug,display_name) "
                "VALUES (:slug,'Drift Tenant') RETURNING id"
            ),
            {"slug": f"drift-{suffix}"},
        )
        connection.execute(
            text(
                "INSERT INTO iam.tenant_roles "
                "(tenant_id,code,display_name,description) "
                "VALUES (:tenant_id,'OWNER','Owner','Partial owner role.')"
            ),
            {"tenant_id": tenant_id},
        )
    try:
        with (
            pytest.raises(DBAPIError, match="provisioning drift"),
            migration_engine.begin() as connection,
        ):
            connection.execute(
                text(
                    "SELECT * FROM iam.internal_provision_tenant_system_roles("
                    ":tenant_id,NULL,'SYSTEM','drift probe',:correlation_id)"
                ),
                {"tenant_id": tenant_id, "correlation_id": uuid4()},
            ).one()
        with migration_engine.connect() as connection:
            assert (
                connection.scalar(
                    text("SELECT count(*) FROM iam.tenant_roles WHERE tenant_id=:tenant_id"),
                    {"tenant_id": tenant_id},
                )
                == 1
            )
    finally:
        with migration_engine.begin() as connection:
            connection.execute(
                text("DELETE FROM iam.tenant_roles WHERE tenant_id=:tenant_id"),
                {"tenant_id": tenant_id},
            )
            connection.execute(
                text("DELETE FROM iam.tenants WHERE id=:tenant_id"),
                {"tenant_id": tenant_id},
            )


def test_provisioning_rejects_exact_role_drift_without_repair(
    database_engines: tuple[Engine, Engine], role_case: RoleCase
) -> None:
    _, migration_engine = database_engines
    drifted_description = "Drifted canonical auditor description."
    with migration_engine.connect() as connection:
        transaction = connection.begin()
        try:
            drifted_rows = connection.execute(
                text(
                    "UPDATE iam.tenant_roles SET description=:description "
                    "WHERE id=:role_id AND tenant_id=:tenant_id"
                ),
                {
                    "description": drifted_description,
                    "role_id": role_case.auditor_role_id,
                    "tenant_id": role_case.tenant_id,
                },
            ).rowcount
            assert drifted_rows == 1
            with pytest.raises(DBAPIError, match="provisioning drift"), connection.begin_nested():
                connection.execute(
                    text(
                        "SELECT * FROM iam.internal_provision_tenant_system_roles("
                        ":tenant_id,:actor_id,'SYSTEM','role drift probe',:correlation_id)"
                    ),
                    {
                        "tenant_id": role_case.tenant_id,
                        "actor_id": role_case.actor_principal_id,
                        "correlation_id": uuid4(),
                    },
                ).one()
            stored_description = connection.scalar(
                text(
                    "SELECT stored_role.description FROM iam.tenant_roles AS stored_role "
                    "WHERE stored_role.id=:role_id AND stored_role.tenant_id=:tenant_id"
                ),
                {"role_id": role_case.auditor_role_id, "tenant_id": role_case.tenant_id},
            )
            assert stored_description == drifted_description
        finally:
            transaction.rollback()


def test_provisioning_rejects_mapping_actor_drift_without_repair(
    database_engines: tuple[Engine, Engine], role_case: RoleCase
) -> None:
    _, migration_engine = database_engines
    with migration_engine.connect() as connection:
        transaction = connection.begin()
        try:
            capability_id = connection.scalar(
                text(
                    "SELECT stored_capability.id FROM iam.capabilities AS stored_capability "
                    "WHERE stored_capability.code='tenant.roles.read'"
                )
            )
            drifted_rows = connection.execute(
                text(
                    "UPDATE iam.tenant_role_capabilities AS stored_mapping "
                    "SET created_by_principal_id=:drifted_actor_id "
                    "WHERE stored_mapping.tenant_id=:tenant_id "
                    "AND stored_mapping.role_id=:role_id "
                    "AND stored_mapping.capability_id=:capability_id"
                ),
                {
                    "drifted_actor_id": role_case.target_principal_id,
                    "tenant_id": role_case.tenant_id,
                    "role_id": role_case.auditor_role_id,
                    "capability_id": capability_id,
                },
            ).rowcount
            assert drifted_rows == 1
            with pytest.raises(DBAPIError, match="provisioning drift"), connection.begin_nested():
                connection.execute(
                    text(
                        "SELECT * FROM iam.internal_provision_tenant_system_roles("
                        ":tenant_id,:actor_id,'SYSTEM','actor drift probe',:correlation_id)"
                    ),
                    {
                        "tenant_id": role_case.tenant_id,
                        "actor_id": role_case.actor_principal_id,
                        "correlation_id": uuid4(),
                    },
                ).one()
            stored_actor = connection.scalar(
                text(
                    "SELECT stored_mapping.created_by_principal_id "
                    "FROM iam.tenant_role_capabilities AS stored_mapping "
                    "WHERE stored_mapping.tenant_id=:tenant_id "
                    "AND stored_mapping.role_id=:role_id "
                    "AND stored_mapping.capability_id=:capability_id"
                ),
                {
                    "tenant_id": role_case.tenant_id,
                    "role_id": role_case.auditor_role_id,
                    "capability_id": capability_id,
                },
            )
            assert stored_actor == role_case.target_principal_id
        finally:
            transaction.rollback()


@pytest.mark.parametrize(
    "drift_kind",
    (
        "capability_description",
        "role_description",
        "mapping_created_by",
    ),
)
def test_assign_rejects_provisioning_drift_without_reserving_correlation(
    database_engines: tuple[Engine, Engine], role_case: RoleCase, drift_kind: str
) -> None:
    _, migration_engine = database_engines
    correlation_id = uuid4()
    with migration_engine.connect() as connection:
        transaction = connection.begin()
        try:
            if drift_kind == "capability_description":
                drifted_rows = connection.execute(
                    text(
                        "UPDATE iam.capabilities AS stored_capability "
                        "SET description='Drifted capability description.' "
                        "WHERE stored_capability.code='tenant.roles.read'"
                    )
                ).rowcount
            elif drift_kind == "role_description":
                drifted_rows = connection.execute(
                    text(
                        "UPDATE iam.tenant_roles AS stored_role "
                        "SET description='Drifted tenant administrator description.' "
                        "WHERE stored_role.id=:role_id AND stored_role.tenant_id=:tenant_id"
                    ),
                    {"role_id": role_case.admin_role_id, "tenant_id": role_case.tenant_id},
                ).rowcount
            else:
                drifted_rows = connection.execute(
                    text(
                        "UPDATE iam.tenant_role_capabilities AS stored_mapping "
                        "SET created_by_principal_id=:drifted_actor_id "
                        "WHERE stored_mapping.tenant_id=:tenant_id "
                        "AND stored_mapping.role_id=:role_id "
                        "AND stored_mapping.capability_id=("
                        "SELECT stored_capability.id FROM iam.capabilities AS stored_capability "
                        "WHERE stored_capability.code='tenant.roles.read')"
                    ),
                    {
                        "drifted_actor_id": role_case.target_principal_id,
                        "tenant_id": role_case.tenant_id,
                        "role_id": role_case.admin_role_id,
                    },
                ).rowcount
            assert drifted_rows == 1
            versions_before = connection.execute(
                text(
                    "SELECT stored_membership.version_no, "
                    "stored_membership.authorization_version "
                    "FROM iam.memberships AS stored_membership "
                    "WHERE stored_membership.id=:membership_id "
                    "AND stored_membership.tenant_id=:tenant_id"
                ),
                {"membership_id": role_case.membership_id, "tenant_id": role_case.tenant_id},
            ).one()
            result = _assign(
                connection,
                role_case,
                role_case.admin_role_id,
                expected_version=versions_before.version_no,
                correlation_id=correlation_id,
            )
            versions_after = connection.execute(
                text(
                    "SELECT stored_membership.version_no, "
                    "stored_membership.authorization_version "
                    "FROM iam.memberships AS stored_membership "
                    "WHERE stored_membership.id=:membership_id "
                    "AND stored_membership.tenant_id=:tenant_id"
                ),
                {"membership_id": role_case.membership_id, "tenant_id": role_case.tenant_id},
            ).one()
            assert result.result_code == "ROLES_NOT_PROVISIONED"
            assert result.event_id is None
            assert versions_after == versions_before
            assert (
                connection.scalar(
                    text(
                        "SELECT count(*) FROM iam.membership_roles AS stored_assignment "
                        "WHERE stored_assignment.membership_id=:membership_id "
                        "AND stored_assignment.role_id=:role_id"
                    ),
                    {"membership_id": role_case.membership_id, "role_id": role_case.admin_role_id},
                )
                == 0
            )
            assert (
                connection.scalar(
                    text(
                        "SELECT count(*) FROM iam.authorization_role_events AS stored_event "
                        "WHERE stored_event.correlation_id=:correlation_id"
                    ),
                    {"correlation_id": correlation_id},
                )
                == 0
            )
        finally:
            transaction.rollback()


def test_assign_and_reassign_require_system_roles_provisioned_event(
    database_engines: tuple[Engine, Engine], role_case: RoleCase
) -> None:
    _, migration_engine = database_engines
    assign_correlation_id = uuid4()
    reassign_correlation_id = uuid4()
    with migration_engine.connect() as connection:
        transaction = connection.begin()
        try:
            assigned = _assign(connection, role_case, role_case.auditor_role_id)
            revoked = _change_assignment(
                connection,
                "internal_revoke_membership_role",
                role_case,
                role_case.auditor_role_id,
                assigned.assignment_id,
                assigned.membership_version_no,
                assigned.assignment_version_no,
            )
            deleted_events = connection.execute(
                text(
                    "DELETE FROM iam.authorization_role_events AS provisioning_event "
                    "WHERE provisioning_event.tenant_id=:tenant_id "
                    "AND provisioning_event.event_type='SYSTEM_ROLES_PROVISIONED'"
                ),
                {"tenant_id": role_case.tenant_id},
            ).rowcount
            rejected_assign = _assign(
                connection,
                role_case,
                role_case.admin_role_id,
                expected_version=revoked.membership_version_no,
                correlation_id=assign_correlation_id,
            )
            rejected_reassign = _change_assignment(
                connection,
                "internal_reassign_membership_role",
                role_case,
                role_case.auditor_role_id,
                assigned.assignment_id,
                revoked.membership_version_no,
                revoked.assignment_version_no,
                correlation_id=reassign_correlation_id,
            )
            assert deleted_events == 1
            assert rejected_assign.result_code == "ROLES_NOT_PROVISIONED"
            assert rejected_reassign.result_code == "ROLES_NOT_PROVISIONED"
            assert rejected_assign.event_id is None
            assert rejected_reassign.event_id is None
            for correlation_id in (assign_correlation_id, reassign_correlation_id):
                assert (
                    connection.scalar(
                        text(
                            "SELECT count(*) "
                            "FROM iam.authorization_role_events AS stored_event "
                            "WHERE stored_event.correlation_id=:correlation_id"
                        ),
                        {"correlation_id": correlation_id},
                    )
                    == 0
                )
        finally:
            transaction.rollback()


def test_revoke_role_reduces_access_despite_provisioning_drift(
    database_engines: tuple[Engine, Engine], role_case: RoleCase
) -> None:
    _, migration_engine = database_engines
    with migration_engine.connect() as connection:
        transaction = connection.begin()
        try:
            assigned = _assign(connection, role_case, role_case.auditor_role_id)
            drifted_description = "Drifted canonical auditor description."
            drifted_rows = connection.execute(
                text(
                    "UPDATE iam.tenant_roles AS stored_role SET description=:description "
                    "WHERE stored_role.id=:role_id AND stored_role.tenant_id=:tenant_id"
                ),
                {
                    "description": drifted_description,
                    "role_id": role_case.auditor_role_id,
                    "tenant_id": role_case.tenant_id,
                },
            ).rowcount
            assert drifted_rows == 1
            revoked = _change_assignment(
                connection,
                "internal_revoke_membership_role",
                role_case,
                role_case.auditor_role_id,
                assigned.assignment_id,
                assigned.membership_version_no,
                assigned.assignment_version_no,
            )
            stored_description = connection.scalar(
                text(
                    "SELECT stored_role.description FROM iam.tenant_roles AS stored_role "
                    "WHERE stored_role.id=:role_id AND stored_role.tenant_id=:tenant_id"
                ),
                {"role_id": role_case.auditor_role_id, "tenant_id": role_case.tenant_id},
            )
            assert revoked.result_code == "APPLIED"
            assert revoked.assignment_status == "REVOKED"
            assert stored_description == drifted_description
        finally:
            transaction.rollback()


def test_assign_resolve_revoke_and_reassign_increment_versions_once(
    database_engines: tuple[Engine, Engine], role_case: RoleCase
) -> None:
    _, migration_engine = database_engines
    with migration_engine.begin() as connection:
        assigned = _assign(connection, role_case, role_case.auditor_role_id)
        resolved = (
            connection.execute(
                text(
                    "SELECT * FROM iam.internal_resolve_membership_capabilities("
                    ":tenant_id,:membership_id)"
                ),
                {"tenant_id": role_case.tenant_id, "membership_id": role_case.membership_id},
            )
            .mappings()
            .one()
        )
        revoked = _change_assignment(
            connection,
            "internal_revoke_membership_role",
            role_case,
            role_case.auditor_role_id,
            assigned.assignment_id,
            assigned.membership_version_no,
            assigned.assignment_version_no,
        )
        reassigned = _change_assignment(
            connection,
            "internal_reassign_membership_role",
            role_case,
            role_case.auditor_role_id,
            assigned.assignment_id,
            revoked.membership_version_no,
            revoked.assignment_version_no,
        )
    assert assigned.result_code == revoked.result_code == reassigned.result_code == "APPLIED"
    assert assigned.assignment_version_no == 1
    assert revoked.assignment_version_no == 2
    assert reassigned.assignment_version_no == 3
    assert (
        assigned.membership_version_no,
        revoked.membership_version_no,
        reassigned.membership_version_no,
    ) == (3, 4, 5)
    assert resolved.capability_codes == [
        "assets.read",
        "imports.read",
        "tenant.authorization.audit.read",
        "tenant.memberships.read",
        "tenant.roles.read",
        "vulnerabilities.evidence.read",
        "vulnerabilities.read",
    ]


def test_exact_replay_and_correlation_conflict_do_not_mutate(
    database_engines: tuple[Engine, Engine], role_case: RoleCase
) -> None:
    _, migration_engine = database_engines
    correlation_id = uuid4()
    with migration_engine.begin() as connection:
        applied = _assign(
            connection, role_case, role_case.admin_role_id, correlation_id=correlation_id
        )
        replay = _assign(
            connection, role_case, role_case.admin_role_id, correlation_id=correlation_id
        )
        conflict = _assign(
            connection, role_case, role_case.auditor_role_id, correlation_id=correlation_id
        )
        count = connection.scalar(
            text(
                "SELECT count(*) FROM iam.authorization_role_events "
                "WHERE correlation_id=:correlation_id"
            ),
            {"correlation_id": correlation_id},
        )
    assert applied.result_code == "APPLIED"
    assert replay.result_code == "NO_CHANGE"
    assert replay.event_id == applied.event_id
    assert conflict.result_code == "CORRELATION_CONFLICT"
    assert conflict.event_id is None
    assert count == 1


def test_last_owner_and_active_roles_are_fail_closed(
    database_engines: tuple[Engine, Engine], role_case: RoleCase
) -> None:
    _, migration_engine = database_engines
    with migration_engine.begin() as connection:
        owner = _assign(connection, role_case, role_case.owner_role_id)
        rejected = _change_assignment(
            connection,
            "internal_revoke_membership_role",
            role_case,
            role_case.owner_role_id,
            owner.assignment_id,
            owner.membership_version_no,
            owner.assignment_version_no,
        )
        revoke_membership = (
            connection.execute(
                text(
                    "SELECT * FROM iam.internal_revoke_membership("
                    ":tenant_id,:target_id,:membership_id,:version,:actor_id,'SYSTEM',"
                    "'revoke membership',:correlation_id)"
                ),
                {
                    "tenant_id": role_case.tenant_id,
                    "target_id": role_case.target_principal_id,
                    "membership_id": role_case.membership_id,
                    "version": owner.membership_version_no,
                    "actor_id": role_case.actor_principal_id,
                    "correlation_id": uuid4(),
                },
            )
            .mappings()
            .one()
        )
    assert rejected.result_code == "LAST_OWNER_REQUIRED"
    assert revoke_membership.result_code == "LAST_OWNER_REQUIRED"


def test_revoke_membership_rejects_active_non_owner_assignments(
    database_engines: tuple[Engine, Engine], role_case: RoleCase
) -> None:
    _, migration_engine = database_engines
    with migration_engine.begin() as connection:
        auditor = _assign(connection, role_case, role_case.auditor_role_id)
        result = (
            connection.execute(
                text(
                    "SELECT * FROM iam.internal_revoke_membership("
                    ":tenant_id,:target_id,:membership_id,:version,:actor_id,'SYSTEM',"
                    "'revoke membership',:correlation_id)"
                ),
                {
                    "tenant_id": role_case.tenant_id,
                    "target_id": role_case.target_principal_id,
                    "membership_id": role_case.membership_id,
                    "version": auditor.membership_version_no,
                    "actor_id": role_case.actor_principal_id,
                    "correlation_id": uuid4(),
                },
            )
            .mappings()
            .one()
        )
    assert result.result_code == "ACTIVE_ROLES_PRESENT"


def test_concurrent_owner_reductions_are_serialized_by_tenant_lock(
    database_engines: tuple[Engine, Engine], role_case: RoleCase
) -> None:
    _, migration_engine = database_engines
    with migration_engine.begin() as connection:
        owner = _assign(connection, role_case, role_case.owner_role_id)

    def reduce_access(operation: str) -> str:
        with migration_engine.begin() as connection:
            connection.execute(text("SET LOCAL lock_timeout='5s'"))
            if operation == "assignment":
                result = _change_assignment(
                    connection,
                    "internal_revoke_membership_role",
                    role_case,
                    role_case.owner_role_id,
                    owner.assignment_id,
                    owner.membership_version_no,
                    owner.assignment_version_no,
                )
            else:
                result = (
                    connection.execute(
                        text(
                            "SELECT * FROM iam.internal_suspend_membership("
                            ":tenant_id,:target_id,:membership_id,:version,:actor_id,'SYSTEM',"
                            "'concurrent suspension',:correlation_id)"
                        ),
                        {
                            "tenant_id": role_case.tenant_id,
                            "target_id": role_case.target_principal_id,
                            "membership_id": role_case.membership_id,
                            "version": owner.membership_version_no,
                            "actor_id": role_case.actor_principal_id,
                            "correlation_id": uuid4(),
                        },
                    )
                    .mappings()
                    .one()
                )
            return result.result_code

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(reduce_access, ("assignment", "membership")))
    assert results == ["LAST_OWNER_REQUIRED", "LAST_OWNER_REQUIRED"]


def test_downgrade_row_guard_preserves_data(
    database_engines: tuple[Engine, Engine], role_case: RoleCase
) -> None:
    _, migration_engine = database_engines
    with migration_engine.connect() as connection:
        transaction = connection.begin()
        try:
            connection.execute(
                text(
                    "LOCK TABLE iam.authorization_role_events, iam.membership_roles, "
                    "iam.tenant_role_capabilities, iam.tenant_roles, iam.capabilities "
                    "IN ACCESS EXCLUSIVE MODE"
                )
            )
            with pytest.raises(DBAPIError):
                connection.execute(
                    text(
                        "DO $guard$ BEGIN IF EXISTS (SELECT 1 FROM iam.tenant_roles) "
                        "THEN RAISE EXCEPTION 'I1C.2 functional rows prevent downgrade'; "
                        "END IF; END $guard$"
                    )
                )
        finally:
            transaction.rollback()
    with migration_engine.connect() as connection:
        assert (
            connection.scalar(
                text("SELECT count(*) FROM iam.tenant_roles WHERE tenant_id=:tenant_id"),
                {"tenant_id": role_case.tenant_id},
            )
            == 3
        )
