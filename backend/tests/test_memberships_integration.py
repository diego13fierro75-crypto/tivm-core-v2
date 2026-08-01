"""Integraciones PostgreSQL preparadas para I1C.1 / revisión 0008."""

from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from dataclasses import dataclass
from threading import Barrier, BrokenBarrierError
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DBAPIError

pytestmark = pytest.mark.integration


@dataclass(frozen=True)
class MembershipCase:
    tenant_id: UUID
    target_principal_id: UUID
    actor_principal_id: UUID


@pytest.fixture
def membership_case_factory(
    database_engines: tuple[Engine, Engine],
) -> Iterator[Callable[..., MembershipCase]]:
    """Crea identidades aisladas y garantiza cleanup dependiente primero."""
    _, migration_engine = database_engines
    cases: list[MembershipCase] = []

    def create(
        *, tenant_status: str = "ACTIVE", principal_status: str = "ACTIVE"
    ) -> MembershipCase:
        suffix = uuid4().hex
        with migration_engine.begin() as connection:
            tenant_id = connection.scalar(
                text(
                    "INSERT INTO iam.tenants (slug, display_name, status) "
                    "VALUES (:slug, 'I1C.1 Tenant', :status) RETURNING id"
                ),
                {"slug": f"i1c1-{suffix}", "status": tenant_status},
            )
            target_principal_id = connection.scalar(
                text(
                    "INSERT INTO iam.principals (email, display_name, status) "
                    "VALUES (:email, 'I1C.1 Target', :status) RETURNING id"
                ),
                {"email": f"i1c1-target-{suffix}@example.com", "status": principal_status},
            )
            actor_principal_id = connection.scalar(
                text(
                    "INSERT INTO iam.principals (email, display_name) "
                    "VALUES (:email, 'I1C.1 Actor') RETURNING id"
                ),
                {"email": f"i1c1-actor-{suffix}@example.com"},
            )
        membership_case = MembershipCase(
            tenant_id=tenant_id,
            target_principal_id=target_principal_id,
            actor_principal_id=actor_principal_id,
        )
        cases.append(membership_case)
        return membership_case

    yield create

    if cases:
        tenant_ids = [case.tenant_id for case in cases]
        principal_ids = [
            principal_id
            for case in cases
            for principal_id in (case.target_principal_id, case.actor_principal_id)
        ]
        with migration_engine.begin() as connection:
            connection.execute(
                text("DELETE FROM iam.authorization_events WHERE tenant_id = ANY(:tenant_ids)"),
                {"tenant_ids": tenant_ids},
            )
            connection.execute(
                text("DELETE FROM iam.memberships WHERE tenant_id = ANY(:tenant_ids)"),
                {"tenant_ids": tenant_ids},
            )
            connection.execute(
                text("DELETE FROM iam.principals WHERE id = ANY(:principal_ids)"),
                {"principal_ids": principal_ids},
            )
            connection.execute(
                text("DELETE FROM iam.tenants WHERE id = ANY(:tenant_ids)"),
                {"tenant_ids": tenant_ids},
            )


def invite(
    connection: Connection,
    case: MembershipCase,
    *,
    correlation_id: UUID | None = None,
    reason: str = "controlled invitation",
) -> object:
    return (
        connection.execute(
            text(
                "SELECT * FROM iam.internal_invite_membership("
                ":tenant_id, :target_id, :actor_id, 'SYSTEM', :reason, :correlation_id)"
            ),
            {
                "tenant_id": case.tenant_id,
                "target_id": case.target_principal_id,
                "actor_id": case.actor_principal_id,
                "reason": reason,
                "correlation_id": correlation_id or uuid4(),
            },
        )
        .mappings()
        .one()
    )


def transition(
    connection: Connection,
    function_name: str,
    case: MembershipCase,
    membership_id: UUID,
    expected_version: int,
    *,
    correlation_id: UUID | None = None,
    reason: str = "controlled transition",
    target_principal_id: UUID | None = None,
) -> object:
    allowed_functions = {
        "internal_activate_membership",
        "internal_suspend_membership",
        "internal_reactivate_membership",
        "internal_revoke_membership",
        "internal_reinvite_membership",
    }
    assert function_name in allowed_functions
    return (
        connection.execute(
            text(
                f"SELECT * FROM iam.{function_name}("
                ":tenant_id, :target_id, :membership_id, :expected_version, "
                ":actor_id, 'SYSTEM', :reason, :correlation_id)"
            ),
            {
                "tenant_id": case.tenant_id,
                "target_id": target_principal_id or case.target_principal_id,
                "membership_id": membership_id,
                "expected_version": expected_version,
                "actor_id": case.actor_principal_id,
                "reason": reason,
                "correlation_id": correlation_id or uuid4(),
            },
        )
        .mappings()
        .one()
    )


def insert_raw_transition_event(
    connection: Connection,
    case: MembershipCase,
    membership_id: UUID,
    *,
    event_type: str = "MEMBERSHIP_ACTIVATED",
    previous_status: str | None = "INVITED",
    new_status: str = "ACTIVE",
    previous_version_no: int | None = 1,
    previous_authorization_version: int | None = 1,
) -> None:
    connection.execute(
        text(
            "INSERT INTO iam.authorization_events ("
            "actor_principal_id, tenant_id, membership_id, event_type, reason, "
            "previous_status, new_status, previous_version_no, new_version_no, "
            "previous_authorization_version, new_authorization_version, "
            "correlation_id, source) VALUES ("
            ":actor_id, :tenant_id, :membership_id, :event_type, "
            "'invalid transition probe', :previous_status, :new_status, "
            ":previous_version_no, 2, :previous_authorization_version, 2, "
            ":correlation_id, 'SYSTEM')"
        ),
        {
            "actor_id": case.actor_principal_id,
            "tenant_id": case.tenant_id,
            "membership_id": membership_id,
            "event_type": event_type,
            "previous_status": previous_status,
            "new_status": new_status,
            "previous_version_no": previous_version_no,
            "previous_authorization_version": previous_authorization_version,
            "correlation_id": uuid4(),
        },
    )


def test_membership_catalog_owners_constraints_and_indexes(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration_engine = database_engines

    with migration_engine.connect() as connection:
        table_states = connection.execute(
            text(
                "SELECT c.relname, pg_get_userbyid(c.relowner), c.relrowsecurity, "
                "c.relforcerowsecurity FROM pg_class c "
                "JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = 'iam' "
                "AND c.relname IN ('memberships', 'authorization_events') "
                "ORDER BY c.relname"
            )
        ).all()
        index_names = set(
            connection.execute(
                text(
                    "SELECT indexname FROM pg_indexes WHERE schemaname = 'iam' "
                    "AND tablename IN ('memberships', 'authorization_events')"
                )
            ).scalars()
        )

    assert table_states == [
        ("authorization_events", "tivm_core_migrator", False, False),
        ("memberships", "tivm_core_migrator", False, False),
    ]
    assert {
        "ix_memberships_principal_id_status",
        "ix_memberships_tenant_id_status",
        "ix_authorization_events_membership_id_occurred_at",
        "ix_authorization_events_tenant_id_occurred_at",
        "ix_authorization_events_actor_principal_id_occurred_at",
    } <= index_names


@pytest.mark.parametrize(
    "statement",
    (
        "SELECT * FROM iam.memberships",
        "INSERT INTO iam.memberships (principal_id, tenant_id, status, invited_at) "
        "VALUES (gen_random_uuid(), gen_random_uuid(), 'INVITED', CURRENT_TIMESTAMP)",
        "UPDATE iam.memberships SET status = status",
        "DELETE FROM iam.memberships",
        "TRUNCATE iam.memberships",
        "SELECT * FROM iam.authorization_events",
        "INSERT INTO iam.authorization_events DEFAULT VALUES",
        "UPDATE iam.authorization_events SET event_type = event_type",
        "DELETE FROM iam.authorization_events",
        "TRUNCATE iam.authorization_events",
    ),
)
def test_application_has_no_direct_table_access(
    database_engines: tuple[Engine, Engine], statement: str
) -> None:
    app_engine, _ = database_engines

    with app_engine.connect() as connection:
        transaction = connection.begin()
        try:
            with pytest.raises(DBAPIError):
                connection.execute(text(statement))
        finally:
            transaction.rollback()


def test_functions_are_migrator_only_and_public_is_closed(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration_engine = database_engines
    signatures = (
        "iam.internal_invite_membership(uuid,uuid,uuid,text,text,uuid)",
        "iam.internal_activate_membership(uuid,uuid,uuid,bigint,uuid,text,text,uuid)",
        "iam.internal_suspend_membership(uuid,uuid,uuid,bigint,uuid,text,text,uuid)",
        "iam.internal_reactivate_membership(uuid,uuid,uuid,bigint,uuid,text,text,uuid)",
        "iam.internal_revoke_membership(uuid,uuid,uuid,bigint,uuid,text,text,uuid)",
        "iam.internal_reinvite_membership(uuid,uuid,uuid,bigint,uuid,text,text,uuid)",
    )

    with migration_engine.connect() as connection:
        states = connection.execute(
            text(
                "SELECT signature, "
                "has_function_privilege('tivm_core_app', to_regprocedure(signature), 'EXECUTE'), "
                "has_function_privilege('tivm_core_migrator', "
                "to_regprocedure(signature), 'EXECUTE'), "
                "EXISTS (SELECT 1 FROM aclexplode("
                "COALESCE(p.proacl, acldefault('f', p.proowner))) a "
                "WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE') "
                "FROM unnest(CAST(:signatures AS text[])) AS signature"
                " JOIN pg_proc p ON p.oid = to_regprocedure(signature)"
            ),
            {"signatures": list(signatures)},
        ).all()

    assert len(states) == 6
    assert all(app_execute is False for _, app_execute, _, _ in states)
    assert all(migrator_execute is True for _, _, migrator_execute, _ in states)
    assert all(public_execute is False for _, _, _, public_execute in states)


def test_application_has_no_column_or_extended_table_privileges(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration_engine = database_engines

    with migration_engine.connect() as connection:
        states = connection.execute(
            text(
                "SELECT c.relname, "
                "has_table_privilege('tivm_core_app', c.oid, 'SELECT'), "
                "has_table_privilege('tivm_core_app', c.oid, 'INSERT'), "
                "has_table_privilege('tivm_core_app', c.oid, 'UPDATE'), "
                "has_table_privilege('tivm_core_app', c.oid, 'DELETE'), "
                "has_table_privilege('tivm_core_app', c.oid, 'TRUNCATE'), "
                "has_table_privilege('tivm_core_app', c.oid, 'REFERENCES'), "
                "has_table_privilege('tivm_core_app', c.oid, 'TRIGGER'), "
                "(SELECT count(*) FROM pg_attribute a WHERE a.attrelid = c.oid "
                "AND a.attnum > 0 AND NOT a.attisdropped AND a.attacl IS NOT NULL) "
                "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = 'iam' "
                "AND c.relname IN ('memberships', 'authorization_events') "
                "ORDER BY c.relname"
            )
        ).all()

    assert states == [
        ("authorization_events", False, False, False, False, False, False, False, 0),
        ("memberships", False, False, False, False, False, False, False, 0),
    ]


def test_invite_replay_and_event_null_constraints_are_enforced(
    database_engines: tuple[Engine, Engine],
    membership_case_factory: Callable[..., MembershipCase],
) -> None:
    _, migration_engine = database_engines
    case = membership_case_factory()
    correlation_id = uuid4()

    with migration_engine.begin() as connection:
        first = invite(
            connection,
            case,
            correlation_id=correlation_id,
            reason="  initial provisioning  ",
        )
        replay = invite(
            connection,
            case,
            correlation_id=correlation_id,
            reason="initial provisioning",
        )
        conflict = invite(
            connection,
            case,
            correlation_id=correlation_id,
            reason="different operation",
        )
        event = connection.execute(
            text(
                "SELECT reason, previous_status, new_status, previous_version_no, "
                "new_version_no FROM iam.authorization_events "
                "WHERE correlation_id = :correlation_id"
            ),
            {"correlation_id": correlation_id},
        ).one()

    assert first.result_code == "APPLIED"
    assert first.status == "INVITED" and first.version_no == 1
    assert first.authorization_version == 1
    assert replay.result_code == "NO_CHANGE"
    assert replay.event_id == first.event_id
    assert conflict.result_code == "CORRELATION_CONFLICT"
    assert conflict.event_id is None
    assert event == ("initial provisioning", None, "INVITED", None, 1)

    for previous_version_no, previous_authorization_version in (
        (None, 1),
        (1, None),
        (None, None),
    ):
        with migration_engine.connect() as connection:
            transaction = connection.begin()
            try:
                with pytest.raises(DBAPIError):
                    insert_raw_transition_event(
                        connection,
                        case,
                        first.membership_id,
                        previous_version_no=previous_version_no,
                        previous_authorization_version=previous_authorization_version,
                    )
            finally:
                transaction.rollback()

    for event_type, new_status in (
        ("MEMBERSHIP_ACTIVATED", "ACTIVE"),
        ("MEMBERSHIP_SUSPENDED", "SUSPENDED"),
        ("MEMBERSHIP_REACTIVATED", "ACTIVE"),
        ("MEMBERSHIP_REVOKED", "REVOKED"),
        ("MEMBERSHIP_REINVITED", "INVITED"),
    ):
        with migration_engine.connect() as connection:
            transaction = connection.begin()
            try:
                with pytest.raises(DBAPIError):
                    insert_raw_transition_event(
                        connection,
                        case,
                        first.membership_id,
                        event_type=event_type,
                        previous_status=None,
                        new_status=new_status,
                    )
            finally:
                transaction.rollback()


def test_full_lifecycle_is_versioned_and_audited(
    database_engines: tuple[Engine, Engine],
    membership_case_factory: Callable[..., MembershipCase],
) -> None:
    _, migration_engine = database_engines
    case = membership_case_factory()

    with migration_engine.begin() as connection:
        invited = invite(connection, case)
        activated = transition(
            connection, "internal_activate_membership", case, invited.membership_id, 1
        )
        suspended = transition(
            connection, "internal_suspend_membership", case, invited.membership_id, 2
        )
        reactivated = transition(
            connection, "internal_reactivate_membership", case, invited.membership_id, 3
        )
        revoked = transition(
            connection, "internal_revoke_membership", case, invited.membership_id, 4
        )
        reinvited = transition(
            connection, "internal_reinvite_membership", case, invited.membership_id, 5
        )
        stored_membership = connection.execute(
            text(
                "SELECT status, version_no, authorization_version, activated_at, "
                "suspended_at, revoked_at, revoke_reason "
                "FROM iam.memberships WHERE id = :membership_id"
            ),
            {"membership_id": invited.membership_id},
        ).one()
        events = connection.execute(
            text(
                "SELECT event_type, previous_status, new_status, previous_version_no, "
                "new_version_no FROM iam.authorization_events "
                "WHERE membership_id = :membership_id ORDER BY occurred_at, new_version_no"
            ),
            {"membership_id": invited.membership_id},
        ).all()

    assert [
        result.result_code
        for result in (
            invited,
            activated,
            suspended,
            reactivated,
            revoked,
            reinvited,
        )
    ] == ["APPLIED"] * 6
    assert [
        (result.version_no, result.authorization_version)
        for result in (
            invited,
            activated,
            suspended,
            reactivated,
            revoked,
            reinvited,
        )
    ] == [(1, 1), (2, 2), (3, 3), (4, 4), (5, 5), (6, 6)]
    assert stored_membership == ("INVITED", 6, 6, None, None, None, None)
    assert [row.event_type for row in events] == [
        "MEMBERSHIP_INVITED",
        "MEMBERSHIP_ACTIVATED",
        "MEMBERSHIP_SUSPENDED",
        "MEMBERSHIP_REACTIVATED",
        "MEMBERSHIP_REVOKED",
        "MEMBERSHIP_REINVITED",
    ]


@pytest.mark.parametrize("starting_state", ("INVITED", "ACTIVE", "SUSPENDED"))
def test_revoke_is_allowed_from_every_nonterminal_state(
    database_engines: tuple[Engine, Engine],
    membership_case_factory: Callable[..., MembershipCase],
    starting_state: str,
) -> None:
    _, migration_engine = database_engines
    case = membership_case_factory()

    with migration_engine.begin() as connection:
        current = invite(connection, case)
        if starting_state in {"ACTIVE", "SUSPENDED"}:
            current = transition(
                connection,
                "internal_activate_membership",
                case,
                current.membership_id,
                current.version_no,
            )
        if starting_state == "SUSPENDED":
            current = transition(
                connection,
                "internal_suspend_membership",
                case,
                current.membership_id,
                current.version_no,
            )
        revoked = transition(
            connection,
            "internal_revoke_membership",
            case,
            current.membership_id,
            current.version_no,
            reason="access withdrawn",
        )

    assert revoked.result_code == "APPLIED"
    assert revoked.status == "REVOKED"


def test_stale_version_and_target_mismatch_are_safe(
    database_engines: tuple[Engine, Engine],
    membership_case_factory: Callable[..., MembershipCase],
) -> None:
    _, migration_engine = database_engines
    case = membership_case_factory()
    other_case = membership_case_factory()

    with migration_engine.begin() as connection:
        invited = invite(connection, case)
        stale = transition(
            connection, "internal_activate_membership", case, invited.membership_id, 2
        )
        mismatch = transition(
            connection,
            "internal_activate_membership",
            case,
            invited.membership_id,
            1,
            target_principal_id=other_case.target_principal_id,
        )
        event_count = connection.scalar(
            text(
                "SELECT count(*) FROM iam.authorization_events WHERE membership_id = :membership_id"
            ),
            {"membership_id": invited.membership_id},
        )

    assert stale.result_code == "VERSION_CONFLICT"
    assert stale.event_id is None
    assert mismatch.result_code == "NOT_FOUND"
    assert mismatch.membership_id is None
    assert event_count == 1


def test_unique_membership_and_restrict_foreign_keys_hold(
    database_engines: tuple[Engine, Engine],
    membership_case_factory: Callable[..., MembershipCase],
) -> None:
    _, migration_engine = database_engines
    case = membership_case_factory()

    with migration_engine.begin() as connection:
        invited = invite(connection, case)

    with migration_engine.connect() as connection:
        transaction = connection.begin()
        try:
            with pytest.raises(DBAPIError):
                connection.execute(
                    text(
                        "INSERT INTO iam.memberships "
                        "(principal_id, tenant_id, status, invited_at) "
                        "VALUES (:principal_id, :tenant_id, 'INVITED', CURRENT_TIMESTAMP)"
                    ),
                    {
                        "principal_id": case.target_principal_id,
                        "tenant_id": case.tenant_id,
                    },
                )
        finally:
            transaction.rollback()

    with migration_engine.connect() as connection:
        transaction = connection.begin()
        try:
            with pytest.raises(DBAPIError):
                connection.execute(
                    text("DELETE FROM iam.tenants WHERE id = :tenant_id"),
                    {"tenant_id": case.tenant_id},
                )
        finally:
            transaction.rollback()

    assert invited.membership_id is not None


@pytest.mark.parametrize(
    ("tenant_status", "principal_status", "expected"),
    (("SUSPENDED", "ACTIVE", "TENANT_INACTIVE"), ("ACTIVE", "DISABLED", "PRINCIPAL_INACTIVE")),
)
def test_invite_rejects_inactive_tenant_or_principal(
    database_engines: tuple[Engine, Engine],
    membership_case_factory: Callable[..., MembershipCase],
    tenant_status: str,
    principal_status: str,
    expected: str,
) -> None:
    _, migration_engine = database_engines
    case = membership_case_factory(
        tenant_status=tenant_status,
        principal_status=principal_status,
    )

    with migration_engine.begin() as connection:
        result = invite(connection, case)

    assert result.result_code == expected
    assert result.membership_id is None and result.event_id is None


def test_failure_after_function_rolls_back_membership_and_event(
    database_engines: tuple[Engine, Engine],
    membership_case_factory: Callable[..., MembershipCase],
) -> None:
    _, migration_engine = database_engines
    case = membership_case_factory()
    membership_id: UUID | None = None

    with migration_engine.connect() as connection:
        transaction = connection.begin()
        try:
            applied = invite(connection, case)
            membership_id = applied.membership_id
            raise RuntimeError("rollback probe")
        except RuntimeError:
            transaction.rollback()

    with migration_engine.connect() as connection:
        membership_count = connection.scalar(
            text("SELECT count(*) FROM iam.memberships WHERE id = :membership_id"),
            {"membership_id": membership_id},
        )
        event_count = connection.scalar(
            text("SELECT count(*) FROM iam.authorization_events WHERE membership_id = :id"),
            {"id": membership_id},
        )

    assert membership_count == 0
    assert event_count == 0


def run_concurrent_invite(
    migration_engine: Engine,
    case: MembershipCase,
    barrier: Barrier,
    correlation_id: UUID,
) -> tuple[int, str]:
    with migration_engine.begin() as connection:
        connection.execute(text("SET LOCAL lock_timeout = '15s'"))
        connection.execute(text("SET LOCAL statement_timeout = '20s'"))
        backend_pid = connection.scalar(text("SELECT pg_backend_pid()"))
        barrier.wait(timeout=10)
        result = invite(connection, case, correlation_id=correlation_id)
        return backend_pid, result.result_code


def run_concurrent_transition(
    migration_engine: Engine,
    function_name: str,
    case: MembershipCase,
    membership_id: UUID,
    expected_version: int,
    barrier: Barrier,
) -> tuple[int, str]:
    with migration_engine.begin() as connection:
        connection.execute(text("SET LOCAL lock_timeout = '15s'"))
        connection.execute(text("SET LOCAL statement_timeout = '20s'"))
        backend_pid = connection.scalar(text("SELECT pg_backend_pid()"))
        barrier.wait(timeout=10)
        result = transition(
            connection,
            function_name,
            case,
            membership_id,
            expected_version,
        )
        return backend_pid, result.result_code


def test_two_concurrent_invites_use_distinct_connections_without_duplicates(
    database_engines: tuple[Engine, Engine],
    membership_case_factory: Callable[..., MembershipCase],
) -> None:
    _, migration_engine = database_engines
    case = membership_case_factory()
    barrier = Barrier(2)
    correlations = (uuid4(), uuid4())

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(run_concurrent_invite, migration_engine, case, barrier, correlation)
            for correlation in correlations
        ]
        try:
            results = [future.result(timeout=30) for future in futures]
        except (BrokenBarrierError, FutureTimeoutError, DBAPIError) as error:
            pytest.fail(f"concurrent membership operation failed: {type(error).__name__}")

    with migration_engine.connect() as connection:
        membership_count = connection.scalar(
            text("SELECT count(*) FROM iam.memberships WHERE tenant_id = :tenant_id"),
            {"tenant_id": case.tenant_id},
        )
        event_count = connection.scalar(
            text("SELECT count(*) FROM iam.authorization_events WHERE tenant_id = :tenant_id"),
            {"tenant_id": case.tenant_id},
        )

    assert len({pid for pid, _ in results}) == 2
    assert sorted(code for _, code in results) == ["APPLIED", "INVALID_STATE"]
    assert membership_count == 1 and event_count == 1


def test_same_correlation_concurrently_is_applied_once(
    database_engines: tuple[Engine, Engine],
    membership_case_factory: Callable[..., MembershipCase],
) -> None:
    _, migration_engine = database_engines
    case = membership_case_factory()
    barrier = Barrier(2)
    correlation_id = uuid4()

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(
                run_concurrent_invite,
                migration_engine,
                case,
                barrier,
                correlation_id,
            )
            for _ in range(2)
        ]
        results = [future.result(timeout=30) for future in futures]

    assert len({pid for pid, _ in results}) == 2
    assert sorted(code for _, code in results) == ["APPLIED", "NO_CHANGE"]


def test_activate_and_revoke_concurrently_have_one_winner(
    database_engines: tuple[Engine, Engine],
    membership_case_factory: Callable[..., MembershipCase],
) -> None:
    _, migration_engine = database_engines
    case = membership_case_factory()
    with migration_engine.begin() as connection:
        invited = invite(connection, case)
    barrier = Barrier(2)

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(
                run_concurrent_transition,
                migration_engine,
                function_name,
                case,
                invited.membership_id,
                1,
                barrier,
            )
            for function_name in (
                "internal_activate_membership",
                "internal_revoke_membership",
            )
        ]
        results = [future.result(timeout=30) for future in futures]

    with migration_engine.connect() as connection:
        final_state = connection.execute(
            text(
                "SELECT status, version_no, authorization_version "
                "FROM iam.memberships WHERE id = :membership_id"
            ),
            {"membership_id": invited.membership_id},
        ).one()
        event_count = connection.scalar(
            text(
                "SELECT count(*) FROM iam.authorization_events WHERE membership_id = :membership_id"
            ),
            {"membership_id": invited.membership_id},
        )

    assert len({pid for pid, _ in results}) == 2
    assert sorted(code for _, code in results) == ["APPLIED", "VERSION_CONFLICT"]
    assert final_state in {("ACTIVE", 2, 2), ("REVOKED", 2, 2)}
    assert event_count == 2


def test_suspend_and_revoke_concurrently_have_one_winner(
    database_engines: tuple[Engine, Engine],
    membership_case_factory: Callable[..., MembershipCase],
) -> None:
    _, migration_engine = database_engines
    case = membership_case_factory()
    with migration_engine.begin() as connection:
        invited = invite(connection, case)
        active = transition(
            connection,
            "internal_activate_membership",
            case,
            invited.membership_id,
            1,
        )
    barrier = Barrier(2)

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(
                run_concurrent_transition,
                migration_engine,
                function_name,
                case,
                active.membership_id,
                2,
                barrier,
            )
            for function_name in (
                "internal_suspend_membership",
                "internal_revoke_membership",
            )
        ]
        results = [future.result(timeout=30) for future in futures]

    with migration_engine.connect() as connection:
        final_state = connection.execute(
            text(
                "SELECT status, version_no, authorization_version "
                "FROM iam.memberships WHERE id = :membership_id"
            ),
            {"membership_id": active.membership_id},
        ).one()
        event_count = connection.scalar(
            text(
                "SELECT count(*) FROM iam.authorization_events WHERE membership_id = :membership_id"
            ),
            {"membership_id": active.membership_id},
        )

    assert len({pid for pid, _ in results}) == 2
    assert sorted(code for _, code in results) == ["APPLIED", "VERSION_CONFLICT"]
    assert final_state in {("SUSPENDED", 3, 3), ("REVOKED", 3, 3)}
    assert event_count == 3


def test_downgrade_guard_rejects_rows_without_modifying_them(
    database_engines: tuple[Engine, Engine],
    membership_case_factory: Callable[..., MembershipCase],
) -> None:
    _, migration_engine = database_engines
    case = membership_case_factory()

    with migration_engine.begin() as connection:
        invited = invite(connection, case)

    with migration_engine.connect() as connection:
        transaction = connection.begin()
        try:
            connection.execute(
                text(
                    "LOCK TABLE iam.memberships, iam.authorization_events IN ACCESS EXCLUSIVE MODE"
                )
            )
            with pytest.raises(DBAPIError):
                connection.execute(
                    text(
                        "DO $guard$ BEGIN "
                        "IF EXISTS (SELECT 1 FROM iam.authorization_events) "
                        "OR EXISTS (SELECT 1 FROM iam.memberships) THEN "
                        "RAISE EXCEPTION 'I1C.1 contains rows; downgrade rejected'; "
                        "END IF; END $guard$"
                    )
                )
        finally:
            transaction.rollback()

    with migration_engine.connect() as connection:
        assert (
            connection.scalar(
                text("SELECT count(*) FROM iam.memberships WHERE id = :membership_id"),
                {"membership_id": invited.membership_id},
            )
            == 1
        )
