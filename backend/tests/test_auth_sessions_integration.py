"""Integraciones preparadas para sesiones opacas endurecidas de I1B.2A."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from tivm_core.modules.iam.session_models import SessionRevokeReason
from tivm_core.modules.iam.session_tokens import digest_token, generate_session_token
from tivm_core.modules.iam.sessions import (
    SessionPersistenceError,
    SessionPolicy,
    issue_session,
    resolve_session,
    revoke_session,
    touch_session,
)

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def session_principal(database_engines: tuple[Engine, Engine]) -> Iterator[UUID]:
    """Crea un principal temporal y elimina todas sus sesiones en finally."""
    _, migration_engine = database_engines
    principal_id: UUID | None = None
    try:
        with migration_engine.begin() as connection:
            principal_id = connection.scalar(
                text(
                    "INSERT INTO iam.principals (email, display_name) "
                    "VALUES (:email, 'I1B.2A Temporary Principal') RETURNING id"
                ),
                {"email": f"i1b2a-{uuid4().hex}@example.com"},
            )
        yield principal_id
    finally:
        if principal_id is not None:
            with migration_engine.begin() as connection:
                connection.execute(
                    text("DELETE FROM iam.auth_sessions WHERE principal_id = :principal_id"),
                    {"principal_id": principal_id},
                )
                connection.execute(
                    text("DELETE FROM iam.principals WHERE id = :principal_id"),
                    {"principal_id": principal_id},
                )


def emit_session(app_engine: Engine, principal_id: UUID):
    with app_engine.begin() as connection:
        return issue_session(connection, principal_id, SessionPolicy())


def test_issue_function_uses_uuidv7_digests_and_postgresql_clock(
    database_engines: tuple[Engine, Engine],
    session_principal: UUID,
) -> None:
    app_engine, migration_engine = database_engines
    issued = emit_session(app_engine, session_principal)

    with migration_engine.connect() as connection:
        row = connection.execute(
            text(
                "SELECT session_token_digest, csrf_token_digest, "
                "octet_length(session_token_digest) AS session_length, "
                "octet_length(csrf_token_digest) AS csrf_length, "
                "created_at, last_seen_at, idle_expires_at, absolute_expires_at "
                "FROM iam.auth_sessions WHERE id = :session_id"
            ),
            {"session_id": issued.session_id},
        ).one()

    assert issued.session_id.version == 7
    assert row.session_token_digest == digest_token(issued.session_token)
    assert row.csrf_token_digest == digest_token(issued.csrf_token)
    assert row.session_length == row.csrf_length == 32
    assert issued.session_token.encode() != row.session_token_digest
    assert issued.csrf_token.encode() != row.csrf_token_digest
    assert row.created_at == row.last_seen_at
    assert row.idle_expires_at - row.last_seen_at <= timedelta(minutes=30)
    assert row.absolute_expires_at - row.created_at <= timedelta(hours=12)
    assert issued.idle_expires_at == row.idle_expires_at
    assert issued.absolute_expires_at == row.absolute_expires_at


def test_policy_above_security_maximum_is_rejected_before_sql(
    database_engines: tuple[Engine, Engine],
    session_principal: UUID,
) -> None:
    app_engine, _ = database_engines

    with pytest.raises(ValueError, match="30 minutes"), app_engine.begin() as connection:
        issue_session(
            connection,
            session_principal,
            SessionPolicy(idle_timeout=timedelta(minutes=31)),
        )
    with pytest.raises(ValueError, match="12 hours"), app_engine.begin() as connection:
        issue_session(
            connection,
            session_principal,
            SessionPolicy(absolute_timeout=timedelta(hours=13)),
        )


def test_resolve_by_token_and_wrong_token(
    database_engines: tuple[Engine, Engine],
    session_principal: UUID,
) -> None:
    app_engine, _ = database_engines
    issued = emit_session(app_engine, session_principal)

    with app_engine.connect() as connection:
        resolved = resolve_session(connection, issued.session_token)
        missing = resolve_session(connection, generate_session_token().value)

    assert resolved is not None
    assert resolved.session_id == issued.session_id
    assert resolved.principal_id == session_principal
    assert missing is None


def test_expired_session_does_not_resolve_or_touch(
    database_engines: tuple[Engine, Engine],
    session_principal: UUID,
) -> None:
    _, migration_engine = database_engines
    token = generate_session_token()
    csrf = generate_session_token()
    now = datetime.now(UTC)

    with migration_engine.connect() as connection:
        transaction = connection.begin()
        try:
            connection.execute(
                text(
                    "INSERT INTO iam.auth_sessions "
                    "(principal_id, session_token_digest, csrf_token_digest, created_at, "
                    "last_seen_at, idle_expires_at, absolute_expires_at, updated_at) "
                    "VALUES (:principal_id, :session_digest, :csrf_digest, :created_at, "
                    ":last_seen_at, :idle_expires_at, :absolute_expires_at, :updated_at)"
                ),
                {
                    "principal_id": session_principal,
                    "session_digest": token.digest,
                    "csrf_digest": csrf.digest,
                    "created_at": now - timedelta(hours=2),
                    "last_seen_at": now - timedelta(hours=1, minutes=30),
                    "idle_expires_at": now - timedelta(hours=1),
                    "absolute_expires_at": now + timedelta(hours=1),
                    "updated_at": now - timedelta(hours=2),
                },
            )
            resolved = connection.execute(
                text("SELECT * FROM iam.resolve_auth_session(:digest)"),
                {"digest": token.digest},
            ).one_or_none()
            touched = connection.scalar(
                text("SELECT iam.touch_auth_session(:digest, 1800)"),
                {"digest": token.digest},
            )
            assert resolved is None
            assert touched is False
        finally:
            transaction.rollback()


def test_touch_by_token_updates_clock_and_version_without_exceeding_absolute(
    database_engines: tuple[Engine, Engine],
    session_principal: UUID,
) -> None:
    app_engine, migration_engine = database_engines
    policy = SessionPolicy(idle_timeout=timedelta(minutes=5), absolute_timeout=timedelta(minutes=6))
    with app_engine.begin() as connection:
        issued = issue_session(connection, session_principal, policy)

    with migration_engine.connect() as connection:
        initial = connection.execute(
            text("SELECT last_seen_at, version_no FROM iam.auth_sessions WHERE id = :session_id"),
            {"session_id": issued.session_id},
        ).one()

    with app_engine.begin() as connection:
        updated = touch_session(connection, issued.session_token)
        missing = touch_session(connection, generate_session_token().value)

    with migration_engine.connect() as connection:
        current = connection.execute(
            text(
                "SELECT last_seen_at, idle_expires_at, absolute_expires_at, version_no "
                "FROM iam.auth_sessions WHERE id = :session_id"
            ),
            {"session_id": issued.session_id},
        ).one()

    assert updated is True
    assert missing is False
    assert current.last_seen_at >= initial.last_seen_at
    assert current.idle_expires_at <= current.absolute_expires_at
    assert current.idle_expires_at - current.last_seen_at <= timedelta(minutes=30)
    assert current.version_no == initial.version_no + 1


def test_revoke_by_token_is_idempotent_and_prevents_resolution(
    database_engines: tuple[Engine, Engine],
    session_principal: UUID,
) -> None:
    app_engine, _ = database_engines
    issued = emit_session(app_engine, session_principal)

    with app_engine.begin() as connection:
        first = revoke_session(connection, issued.session_token, SessionRevokeReason.LOGOUT)
    with app_engine.begin() as connection:
        second = revoke_session(connection, issued.session_token, SessionRevokeReason.ADMIN)
    with app_engine.connect() as connection:
        resolved = resolve_session(connection, issued.session_token)

    assert first is True
    assert second is False
    assert resolved is None


def test_resolve_function_definition_filters_idle_absolute_and_revoked(
    database_engines: tuple[Engine, Engine],
) -> None:
    """Revisa ambos filtros; absolute-only es imposible por idle <= absolute."""
    _, migration_engine = database_engines

    with migration_engine.connect() as connection:
        definition = connection.scalar(
            text("SELECT pg_get_functiondef('iam.resolve_auth_session(bytea)'::regprocedure)")
        )

    normalized = " ".join(definition.lower().split())
    assert "stored_session.revoked_at is null" in normalized
    assert "stored_session.idle_expires_at > v_now" in normalized
    assert "stored_session.absolute_expires_at > v_now" in normalized


def test_revoke_persists_timestamp_reason_and_version(
    database_engines: tuple[Engine, Engine],
    session_principal: UUID,
) -> None:
    app_engine, migration_engine = database_engines
    issued = emit_session(app_engine, session_principal)

    with migration_engine.connect() as connection:
        initial_version = connection.scalar(
            text("SELECT version_no FROM iam.auth_sessions WHERE id = :session_id"),
            {"session_id": issued.session_id},
        )
        before_revoke = connection.scalar(text("SELECT pg_catalog.clock_timestamp()"))

    with app_engine.begin() as connection:
        revoked = revoke_session(
            connection,
            issued.session_token,
            SessionRevokeReason.LOGOUT,
        )

    with migration_engine.connect() as connection:
        after_revoke = connection.scalar(text("SELECT pg_catalog.clock_timestamp()"))
        persisted = connection.execute(
            text(
                "SELECT revoked_at, revoke_reason, version_no, updated_at "
                "FROM iam.auth_sessions WHERE id = :session_id"
            ),
            {"session_id": issued.session_id},
        ).one()
    with app_engine.connect() as connection:
        resolved = resolve_session(connection, issued.session_token)

    assert revoked is True
    assert persisted.revoke_reason == SessionRevokeReason.LOGOUT.value
    assert persisted.revoked_at is not None
    assert before_revoke <= persisted.revoked_at <= after_revoke
    assert before_revoke <= persisted.updated_at <= after_revoke
    assert persisted.version_no == initial_version + 1
    assert resolved is None


def test_touch_revoked_session_returns_false_without_mutation(
    database_engines: tuple[Engine, Engine],
    session_principal: UUID,
) -> None:
    app_engine, migration_engine = database_engines
    issued = emit_session(app_engine, session_principal)

    with app_engine.begin() as connection:
        assert (
            revoke_session(
                connection,
                issued.session_token,
                SessionRevokeReason.LOGOUT,
            )
            is True
        )

    state_query = text(
        "SELECT last_seen_at, idle_expires_at, updated_at, version_no, "
        "revoked_at, revoke_reason FROM iam.auth_sessions WHERE id = :session_id"
    )
    parameters = {"session_id": issued.session_id}
    with migration_engine.connect() as connection:
        before_touch = connection.execute(state_query, parameters).one()

    with app_engine.begin() as connection:
        touched = touch_session(connection, issued.session_token)

    with migration_engine.connect() as connection:
        after_touch = connection.execute(state_query, parameters).one()
    with app_engine.connect() as connection:
        resolved = resolve_session(connection, issued.session_token)

    assert touched is False
    assert tuple(after_touch) == tuple(before_touch)
    assert after_touch.revoked_at is not None
    assert after_touch.revoke_reason == SessionRevokeReason.LOGOUT.value
    assert resolved is None


@pytest.mark.parametrize(
    "statement",
    [
        "SELECT * FROM iam.auth_sessions",
        (
            "INSERT INTO iam.auth_sessions "
            "(principal_id, session_token_digest, csrf_token_digest, "
            "idle_expires_at, absolute_expires_at) "
            "VALUES (:principal_id, :session_digest, :csrf_digest, "
            ":idle_expires_at, :absolute_expires_at)"
        ),
        "UPDATE iam.auth_sessions SET last_seen_at = CURRENT_TIMESTAMP WHERE id = :session_id",
        "DELETE FROM iam.auth_sessions WHERE id = :session_id",
        "TRUNCATE iam.auth_sessions",
    ],
)
def test_app_has_no_direct_table_privileges(
    database_engines: tuple[Engine, Engine],
    session_principal: UUID,
    statement: str,
) -> None:
    app_engine, _ = database_engines
    issued = emit_session(app_engine, session_principal)
    now = datetime.now(UTC)
    parameters = {
        "principal_id": session_principal,
        "session_digest": b"s" * 32,
        "csrf_digest": b"c" * 32,
        "idle_expires_at": now + timedelta(minutes=30),
        "absolute_expires_at": now + timedelta(hours=12),
        "session_id": issued.session_id,
    }

    with app_engine.connect() as connection:
        transaction = connection.begin()
        try:
            with pytest.raises(DBAPIError):
                connection.execute(text(statement), parameters)
        finally:
            transaction.rollback()


def test_issue_rejects_nonexistent_principal_without_exposing_identifier(
    database_engines: tuple[Engine, Engine],
) -> None:
    app_engine, _ = database_engines
    missing_principal = uuid4()

    with app_engine.begin() as connection, pytest.raises(SessionPersistenceError) as captured:
        issue_session(connection, missing_principal, SessionPolicy())

    assert str(missing_principal) not in str(captured.value)


def test_foreign_key_rejects_nonexistent_principal_for_migrator(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration_engine = database_engines
    now = datetime.now(UTC)
    session_token = generate_session_token()
    csrf_token = generate_session_token()

    with migration_engine.connect() as connection:
        transaction = connection.begin()
        try:
            with pytest.raises(DBAPIError):
                connection.execute(
                    text(
                        "INSERT INTO iam.auth_sessions "
                        "(principal_id, session_token_digest, csrf_token_digest, created_at, "
                        "last_seen_at, idle_expires_at, absolute_expires_at, updated_at) "
                        "VALUES (:principal_id, :session_digest, :csrf_digest, :created_at, "
                        ":last_seen_at, :idle_expires_at, :absolute_expires_at, :updated_at)"
                    ),
                    {
                        "principal_id": uuid4(),
                        "session_digest": session_token.digest,
                        "csrf_digest": csrf_token.digest,
                        "created_at": now,
                        "last_seen_at": now,
                        "idle_expires_at": now + timedelta(minutes=30),
                        "absolute_expires_at": now + timedelta(hours=12),
                        "updated_at": now,
                    },
                )
        finally:
            transaction.rollback()


def test_auth_session_catalog_security(database_engines: tuple[Engine, Engine]) -> None:
    _, migration_engine = database_engines

    with migration_engine.connect() as connection:
        table_state = connection.execute(
            text(
                "SELECT pg_get_userbyid(c.relowner), c.relrowsecurity, c.relforcerowsecurity, "
                "EXISTS (SELECT 1 FROM aclexplode(coalesce(c.relacl, "
                "acldefault('r', c.relowner))) acl WHERE acl.grantee = 0) "
                "FROM pg_class c WHERE c.oid = 'iam.auth_sessions'::regclass"
            )
        ).one()
        table_privileges = connection.execute(
            text(
                "SELECT privilege_type FROM information_schema.role_table_grants "
                "WHERE grantee = 'tivm_core_app' AND table_schema = 'iam' "
                "AND table_name = 'auth_sessions'"
            )
        ).all()
        column_privileges = connection.execute(
            text(
                "SELECT privilege_type, column_name "
                "FROM information_schema.role_column_grants "
                "WHERE grantee = 'tivm_core_app' AND table_schema = 'iam' "
                "AND table_name = 'auth_sessions'"
            )
        ).all()
        policies = connection.execute(
            text(
                "SELECT policyname FROM pg_policies "
                "WHERE schemaname = 'iam' AND tablename = 'auth_sessions'"
            )
        ).all()
        functions = connection.execute(
            text(
                "SELECT p.proname, pg_get_userbyid(p.proowner), p.prosecdef, "
                "p.provolatile, p.proconfig, p.proargnames, "
                "has_function_privilege('tivm_core_app', p.oid, 'EXECUTE'), "
                "EXISTS (SELECT 1 FROM aclexplode(coalesce(p.proacl, "
                "acldefault('f', p.proowner))) acl WHERE acl.grantee = 0 "
                "AND acl.privilege_type = 'EXECUTE') "
                "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
                "WHERE n.nspname = 'iam' "
                "AND p.proname IN ('issue_auth_session', 'resolve_auth_session', "
                "'touch_auth_session', 'revoke_auth_session') "
                "ORDER BY p.proname"
            )
        ).all()

    assert tuple(table_state) == ("tivm_core_migrator", False, False, False)
    assert table_privileges == []
    assert column_privileges == []
    assert policies == []
    assert {
        (row.proname, row.pg_get_userbyid, row.prosecdef, row.provolatile) for row in functions
    } == {
        ("issue_auth_session", "tivm_core_migrator", True, "v"),
        ("resolve_auth_session", "tivm_core_migrator", True, "v"),
        ("revoke_auth_session", "tivm_core_migrator", True, "v"),
        ("touch_auth_session", "tivm_core_migrator", True, "v"),
    }
    assert all(row.proconfig == ["search_path=pg_catalog"] for row in functions)
    assert all(row.has_function_privilege is True for row in functions)
    assert all(row.exists is False for row in functions)
    assert all("p_session_id" not in (row.proargnames or []) for row in functions)
