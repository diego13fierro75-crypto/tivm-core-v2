"""Integración PostgreSQL aislada del lifecycle I1C.4."""

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, text

from tivm_core.modules.iam.authentication import authenticate_principal_and_issue
from tivm_core.modules.iam.passwords import hash_password
from tivm_core.modules.iam.security_lifecycle import revoke_all, revoke_one
from tivm_core.modules.iam.session_models import SessionKind
from tivm_core.modules.iam.session_tokens import generate_csrf_token, generate_session_token
from tivm_core.modules.iam.sessions import resolve_session, touch_session

pytestmark = pytest.mark.integration
PASSWORD = "correct horse battery staple"


@dataclass(frozen=True)
class PrincipalFixture:
    principal_id: UUID
    email: str


@pytest.fixture
def lifecycle_principal(database_engines: tuple[Engine, Engine]) -> Iterator[PrincipalFixture]:
    _, migrator = database_engines
    principal_id: UUID | None = None
    email = f"i1c4-{uuid4().hex}@example.com"
    try:
        with migrator.begin() as connection:
            principal_id = connection.scalar(
                text(
                    "INSERT INTO iam.principals(email,display_name) "
                    "VALUES(:email,'I1C.4') RETURNING id"
                ),
                {"email": email},
            )
            connection.execute(
                text(
                    "INSERT INTO iam.password_credentials(principal_id,password_hash) "
                    "VALUES(:id,:hash)"
                ),
                {"id": principal_id, "hash": hash_password(PASSWORD)},
            )
        assert principal_id is not None
        yield PrincipalFixture(principal_id, email)
    finally:
        if principal_id is not None:
            with migrator.begin() as connection:
                connection.execute(
                    text("DELETE FROM iam.security_events WHERE target_principal_id=:id"),
                    {"id": principal_id},
                )
                connection.execute(
                    text("DELETE FROM iam.authentication_attempts WHERE principal_id=:id"),
                    {"id": principal_id},
                )
                connection.execute(
                    text("DELETE FROM iam.auth_sessions WHERE principal_id=:id"),
                    {"id": principal_id},
                )
                connection.execute(
                    text("DELETE FROM iam.password_credentials WHERE principal_id=:id"),
                    {"id": principal_id},
                )
                connection.execute(
                    text("DELETE FROM iam.principals WHERE id=:id"), {"id": principal_id}
                )


def _internal_issue(connection, principal_id: UUID, correlation: UUID | None = None):
    session = generate_session_token()
    csrf = generate_csrf_token()
    correlation = correlation or uuid4()
    row = (
        connection.execute(
            text(
                "SELECT * FROM iam.internal_issue_auth_session("
                ":id,:session,:csrf,'NORMAL',:correlation,'SYSTEM')"
            ),
            {
                "id": principal_id,
                "session": session.digest,
                "csrf": csrf.digest,
                "correlation": correlation,
            },
        )
        .mappings()
        .one()
    )
    return session.value, row


def test_login_captures_epoch_kind_and_audits_once(
    database_engines: tuple[Engine, Engine], lifecycle_principal: PrincipalFixture
) -> None:
    app, migrator = database_engines
    with app.begin() as connection:
        result = authenticate_principal_and_issue(connection, lifecycle_principal.email, PASSWORD)
    assert result.authentication.authenticated
    assert result.session_kind is SessionKind.NORMAL
    assert result.issued_session is not None
    with migrator.connect() as connection:
        stored = connection.execute(
            text(
                "SELECT s.security_epoch_snapshot,s.session_kind,p.security_epoch "
                "FROM iam.auth_sessions s JOIN iam.principals p ON p.id=s.principal_id "
                "WHERE s.id=:id"
            ),
            {"id": result.issued_session.session_id},
        ).one()
        count = connection.scalar(
            text(
                "SELECT count(*) FROM iam.security_events WHERE target_principal_id=:id "
                "AND event_type='SESSION_ISSUED'"
            ),
            {"id": lifecycle_principal.principal_id},
        )
    assert stored.security_epoch_snapshot == stored.security_epoch == 1
    assert stored.session_kind == "NORMAL"
    assert count == 1


def test_revoke_all_advances_once_and_does_not_revoke_expired(
    database_engines: tuple[Engine, Engine], lifecycle_principal: PrincipalFixture
) -> None:
    _, migrator = database_engines
    correlation = uuid4()
    with migrator.begin() as connection:
        _token, issued = _internal_issue(connection, lifecycle_principal.principal_id)
        connection.execute(
            text(
                "UPDATE iam.auth_sessions SET created_at=clock_timestamp()-interval '2 hours',"
                "last_seen_at=clock_timestamp()-interval '1 hour',"
                "idle_expires_at=clock_timestamp()-interval '30 minutes',"
                "absolute_expires_at=clock_timestamp()+interval '1 hour' WHERE id=:id"
            ),
            {"id": issued["session_id"]},
        )
    with migrator.begin() as connection:
        result = revoke_all(
            connection,
            lifecycle_principal.principal_id,
            lifecycle_principal.principal_id,
            "TEST_REVOKE_ALL",
            correlation,
        )
    assert result.result == "APPLIED" and result.old_epoch == 1 and result.new_epoch == 2
    with migrator.connect() as connection:
        row = connection.execute(
            text("SELECT revoked_at,revoke_reason,version_no FROM iam.auth_sessions WHERE id=:id"),
            {"id": issued["session_id"]},
        ).one()
    assert row.revoked_at is None and row.revoke_reason is None and row.version_no == 1


def test_same_correlation_revoke_all_is_exactly_once_under_concurrency(
    database_engines: tuple[Engine, Engine], lifecycle_principal: PrincipalFixture
) -> None:
    _, migrator = database_engines
    correlation = uuid4()
    barrier = Barrier(2)

    def worker() -> str:
        barrier.wait(timeout=10)
        with migrator.begin() as connection:
            return revoke_all(
                connection,
                lifecycle_principal.principal_id,
                lifecycle_principal.principal_id,
                "CONCURRENT_TEST",
                correlation,
            ).result

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = {
            future.result(timeout=20)
            for future in [executor.submit(worker), executor.submit(worker)]
        }
    assert outcomes == {"APPLIED", "NO_CHANGE"}
    with migrator.connect() as connection:
        epoch = connection.scalar(
            text("SELECT security_epoch FROM iam.principals WHERE id=:id"),
            {"id": lifecycle_principal.principal_id},
        )
        events = connection.scalar(
            text(
                "SELECT count(*) FROM iam.security_events WHERE target_principal_id=:id "
                "AND event_type='SESSION_REVOKE_ALL'"
            ),
            {"id": lifecycle_principal.principal_id},
        )
    assert epoch == 2 and events == 1


def test_different_correlation_revoke_all_serializes_two_epochs(
    database_engines: tuple[Engine, Engine], lifecycle_principal: PrincipalFixture
) -> None:
    _, migrator = database_engines
    barrier = Barrier(2)

    def worker(correlation: UUID) -> str:
        barrier.wait(timeout=10)
        with migrator.begin() as connection:
            return revoke_all(
                connection,
                lifecycle_principal.principal_id,
                lifecycle_principal.principal_id,
                "CONCURRENT_TEST",
                correlation,
            ).result

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = [executor.submit(worker, uuid4()), executor.submit(worker, uuid4())]
        assert [future.result(timeout=20) for future in results].count("APPLIED") == 2
    with migrator.connect() as connection:
        epoch = connection.scalar(
            text("SELECT security_epoch FROM iam.principals WHERE id=:id"),
            {"id": lifecycle_principal.principal_id},
        )
    assert epoch == 3


def test_touch_never_revives_stale_epoch(
    database_engines: tuple[Engine, Engine], lifecycle_principal: PrincipalFixture
) -> None:
    app, migrator = database_engines
    with migrator.begin() as connection:
        token, _issued = _internal_issue(connection, lifecycle_principal.principal_id)
        revoke_all(
            connection,
            lifecycle_principal.principal_id,
            lifecycle_principal.principal_id,
            "STALE_TOUCH",
            uuid4(),
        )
    with app.begin() as connection:
        assert touch_session(connection, token) == "INVALID"
        assert resolve_session(connection, token) is None


def test_revoke_one_duplicate_concurrency_audits_once(
    database_engines: tuple[Engine, Engine], lifecycle_principal: PrincipalFixture
) -> None:
    _, migrator = database_engines
    with migrator.begin() as connection:
        _token, issued = _internal_issue(connection, lifecycle_principal.principal_id)
    correlation = uuid4()
    barrier = Barrier(2)

    def worker() -> str:
        barrier.wait(timeout=10)
        with migrator.begin() as connection:
            return revoke_one(
                connection,
                lifecycle_principal.principal_id,
                issued["session_id"],
                "DUPLICATE_TEST",
                correlation,
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = [executor.submit(worker), executor.submit(worker)]
        outcomes = {future.result(timeout=20) for future in results}
    assert outcomes == {"APPLIED", "NO_CHANGE"}
    with migrator.connect() as connection:
        events = connection.scalar(
            text(
                "SELECT count(*) FROM iam.security_events WHERE target_session_id=:id "
                "AND event_type='SESSION_REVOKED'"
            ),
            {"id": issued["session_id"]},
        )
    assert events == 1


def test_app_cannot_execute_internal_lifecycle_boundaries(
    database_engines: tuple[Engine, Engine], lifecycle_principal: PrincipalFixture
) -> None:
    app, _ = database_engines
    with app.connect() as connection:
        assert not connection.scalar(
            text(
                "SELECT has_function_privilege(current_user,"
                "'iam.internal_issue_auth_session(uuid,bytea,bytea,text,uuid,text)','EXECUTE')"
            )
        )
        assert not connection.scalar(
            text("SELECT has_table_privilege(current_user,'iam.security_events','SELECT')")
        )
