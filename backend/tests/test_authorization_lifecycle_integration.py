"""Integración PostgreSQL aislada del lifecycle I1C.4."""

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from threading import Barrier, Event
from time import monotonic
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from tivm_core.modules.iam.authentication import authenticate_principal_and_issue
from tivm_core.modules.iam.authentication_models import AuthenticationOutcome
from tivm_core.modules.iam.passwords import hash_password
from tivm_core.modules.iam.security_lifecycle import (
    LifecycleConflict,
    apply_password_change,
    disable_principal,
    prepare_password_change,
    require_credential_remediation,
    revoke_all,
    revoke_one,
    snapshot_password_change,
)
from tivm_core.modules.iam.session_models import SessionKind
from tivm_core.modules.iam.session_tokens import generate_csrf_token, generate_session_token
from tivm_core.modules.iam.sessions import (
    resolve_remediation_session,
    resolve_session,
    touch_session,
)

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


def test_require_remediation_is_atomic_idempotent_and_enforced_on_login(
    database_engines: tuple[Engine, Engine], lifecycle_principal: PrincipalFixture
) -> None:
    app, migrator = database_engines
    correlation = uuid4()
    reason = "SECURITY_POLICY"
    with migrator.begin() as connection:
        active_token, active = _internal_issue(connection, lifecycle_principal.principal_id)
        _expired_token, expired = _internal_issue(connection, lifecycle_principal.principal_id)
        connection.execute(
            text(
                "UPDATE iam.auth_sessions SET "
                "created_at=statement_timestamp()-interval '2 hours',"
                "last_seen_at=statement_timestamp()-interval '1 hour',"
                "idle_expires_at=statement_timestamp()-interval '30 minutes',"
                "absolute_expires_at=statement_timestamp()+interval '1 hour' WHERE id=:id"
            ),
            {"id": expired["session_id"]},
        )
        before = connection.execute(
            text(
                "SELECT p.version_no principal_version,p.security_epoch,c.version_no "
                "credential_version FROM iam.principals p JOIN iam.password_credentials c "
                "ON c.principal_id=p.id WHERE p.id=:id"
            ),
            {"id": lifecycle_principal.principal_id},
        ).one()

    def invoke(correlation_id: UUID, actor: UUID, request_reason: str) -> str:
        with migrator.begin() as connection:
            return require_credential_remediation(
                connection,
                lifecycle_principal.principal_id,
                before.principal_version,
                before.credential_version,
                actor,
                correlation_id,
                request_reason,
            )

    assert invoke(correlation, lifecycle_principal.principal_id, reason) == "APPLIED"
    assert invoke(correlation, lifecycle_principal.principal_id, reason) == "NO_CHANGE"
    assert invoke(correlation, uuid4(), "DIFFERENT") == "CORRELATION_CONFLICT"
    assert invoke(uuid4(), lifecycle_principal.principal_id, reason) == "STALE_PRECONDITION"

    with migrator.connect() as connection:
        principal = connection.execute(
            text(
                "SELECT p.version_no principal_version,p.security_epoch,c.version_no "
                "credential_version,c.must_change_password FROM iam.principals p "
                "JOIN iam.password_credentials c ON c.principal_id=p.id WHERE p.id=:id"
            ),
            {"id": lifecycle_principal.principal_id},
        ).one()
        sessions = {
            row.id: row
            for row in connection.execute(
                text(
                    "SELECT id,revoked_at,revoke_reason FROM iam.auth_sessions "
                    "WHERE id IN (:active,:expired)"
                ),
                {"active": active["session_id"], "expired": expired["session_id"]},
            )
        }
        events = connection.execute(
            text(
                "SELECT * FROM iam.security_events WHERE target_principal_id=:id "
                "AND event_type='CREDENTIAL_REMEDIATION_REQUIRED'"
            ),
            {"id": lifecycle_principal.principal_id},
        ).all()
    assert principal.must_change_password
    assert principal.principal_version == before.principal_version + 1
    assert principal.credential_version == before.credential_version + 1
    assert principal.security_epoch == 2
    assert sessions[active["session_id"]].revoked_at is not None
    assert sessions[active["session_id"]].revoke_reason == "CREDENTIAL_REMEDIATION"
    assert sessions[expired["session_id"]].revoked_at is None
    assert len(events) == 1
    event = events[0]
    assert event.actor_principal_id == event.target_principal_id == lifecycle_principal.principal_id
    assert event.reason == reason and event.correlation_id == correlation
    assert (event.previous_security_epoch, event.new_security_epoch) == (1, 2)
    assert (event.previous_principal_version_no, event.new_principal_version_no) == (
        before.principal_version,
        before.principal_version + 1,
    )
    assert (event.previous_credential_version_no, event.new_credential_version_no) == (
        before.credential_version,
        before.credential_version + 1,
    )
    with app.begin() as connection:
        assert resolve_session(connection, active_token) is None
        login = authenticate_principal_and_issue(connection, lifecycle_principal.email, PASSWORD)
    assert login.authentication.authenticated
    assert login.session_kind is SessionKind.CREDENTIAL_REMEDIATION
    assert login.issued_session is not None
    with app.connect() as connection:
        assert resolve_session(connection, login.issued_session.session_token) is None
        assert (
            resolve_remediation_session(connection, login.issued_session.session_token) is not None
        )


def test_disable_principal_is_atomic_idempotent_and_fails_closed(
    database_engines: tuple[Engine, Engine], lifecycle_principal: PrincipalFixture
) -> None:
    app, migrator = database_engines
    correlation = uuid4()
    reason = "SECURITY_RESPONSE"
    with migrator.begin() as connection:
        active_token, active = _internal_issue(connection, lifecycle_principal.principal_id)
        before = connection.execute(
            text("SELECT version_no,security_epoch FROM iam.principals WHERE id=:id"),
            {"id": lifecycle_principal.principal_id},
        ).one()
        sessions_before = connection.scalar(
            text("SELECT count(*) FROM iam.auth_sessions WHERE principal_id=:id"),
            {"id": lifecycle_principal.principal_id},
        )

    def invoke(correlation_id: UUID, actor: UUID, request_reason: str) -> str:
        with migrator.begin() as connection:
            return disable_principal(
                connection,
                lifecycle_principal.principal_id,
                before.version_no,
                actor,
                correlation_id,
                request_reason,
            )

    assert invoke(correlation, lifecycle_principal.principal_id, reason) == "APPLIED"
    assert invoke(correlation, lifecycle_principal.principal_id, reason) == "NO_CHANGE"
    assert invoke(correlation, uuid4(), "DIFFERENT") == "CORRELATION_CONFLICT"
    assert invoke(uuid4(), lifecycle_principal.principal_id, reason) == "STALE_PRECONDITION"

    with migrator.connect() as connection:
        principal = connection.execute(
            text("SELECT status,version_no,security_epoch FROM iam.principals WHERE id=:id"),
            {"id": lifecycle_principal.principal_id},
        ).one()
        session = connection.execute(
            text("SELECT revoked_at,revoke_reason FROM iam.auth_sessions WHERE id=:id"),
            {"id": active["session_id"]},
        ).one()
        events = connection.execute(
            text(
                "SELECT * FROM iam.security_events WHERE target_principal_id=:id "
                "AND event_type='PRINCIPAL_DISABLED'"
            ),
            {"id": lifecycle_principal.principal_id},
        ).all()
    assert (principal.status, principal.version_no, principal.security_epoch) == (
        "DISABLED",
        before.version_no + 1,
        before.security_epoch + 1,
    )
    assert session.revoked_at is not None and session.revoke_reason == "PRINCIPAL_DISABLED"
    assert len(events) == 1
    event = events[0]
    assert event.actor_principal_id == event.target_principal_id == lifecycle_principal.principal_id
    assert event.reason == reason and event.correlation_id == correlation
    assert (event.previous_security_epoch, event.new_security_epoch) == (1, 2)
    assert (event.previous_principal_version_no, event.new_principal_version_no) == (
        before.version_no,
        before.version_no + 1,
    )
    with app.begin() as connection:
        assert resolve_session(connection, active_token) is None
        assert touch_session(connection, active_token) == "INVALID"
        login = authenticate_principal_and_issue(connection, lifecycle_principal.email, PASSWORD)
    assert not login.authentication.authenticated
    assert login.authentication.outcome is AuthenticationOutcome.DISABLED
    assert login.issued_session is None
    with migrator.connect() as connection:
        assert (
            connection.scalar(
                text("SELECT count(*) FROM iam.auth_sessions WHERE principal_id=:id"),
                {"id": lifecycle_principal.principal_id},
            )
            == sessions_before
        )
        attempt = connection.execute(
            text(
                "SELECT outcome,finished_at FROM iam.authentication_attempts "
                "WHERE principal_id=:id ORDER BY started_at DESC LIMIT 1"
            ),
            {"id": lifecycle_principal.principal_id},
        ).one()
    assert attempt.outcome == "DISABLED" and attempt.finished_at is not None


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


def test_security_event_session_fk_restricts_historical_session_delete(
    database_engines: tuple[Engine, Engine], lifecycle_principal: PrincipalFixture
) -> None:
    _, migrator = database_engines
    with migrator.begin() as connection:
        _token, issued = _internal_issue(connection, lifecycle_principal.principal_id)

    with migrator.connect() as connection:
        transaction = connection.begin()
        try:
            with pytest.raises(DBAPIError):
                connection.execute(
                    text("DELETE FROM iam.auth_sessions WHERE id=:id"),
                    {"id": issued["session_id"]},
                )
        finally:
            transaction.rollback()

    with migrator.connect() as connection:
        session_count, event_count = connection.execute(
            text(
                "SELECT "
                "(SELECT count(*) FROM iam.auth_sessions WHERE id=:id), "
                "(SELECT count(*) FROM iam.security_events WHERE target_session_id=:id)"
            ),
            {"id": issued["session_id"]},
        ).one()
    assert session_count == event_count == 1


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


def test_login_issue_vs_revoke_all_cannot_survive_old_epoch(
    database_engines: tuple[Engine, Engine], lifecycle_principal: PrincipalFixture
) -> None:
    app, migrator = database_engines
    barrier = Barrier(2)
    issued: dict[str, object] = {}

    def login_worker() -> None:
        session = generate_session_token()
        csrf = generate_csrf_token()
        with app.begin() as connection:
            start = (
                connection.execute(
                    text("SELECT * FROM iam.begin_password_authentication(:email)"),
                    {"email": lifecycle_principal.email},
                )
                .mappings()
                .one()
            )
            barrier.wait(timeout=10)
            row = (
                connection.execute(
                    text(
                        "SELECT * FROM iam.finish_password_authentication_and_issue("
                        ":attempt,true,:hash,NULL,:session,:csrf)"
                    ),
                    {
                        "attempt": start["attempt_id"],
                        "hash": start["password_hash"],
                        "session": session.digest,
                        "csrf": csrf.digest,
                    },
                )
                .mappings()
                .one()
            )
            issued.update(row)

    def revoke_worker() -> None:
        barrier.wait(timeout=10)
        with migrator.begin() as connection:
            revoke_all(
                connection,
                lifecycle_principal.principal_id,
                lifecycle_principal.principal_id,
                "LOGIN_RACE",
                uuid4(),
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(login_worker), executor.submit(revoke_worker)]
        for future in futures:
            future.result(timeout=20)
    with migrator.connect() as connection:
        row = connection.execute(
            text(
                "SELECT s.security_epoch_snapshot,s.revoked_at,p.security_epoch "
                "FROM iam.auth_sessions s JOIN iam.principals p ON p.id=s.principal_id "
                "WHERE s.id=:id"
            ),
            {"id": issued["session_id"]},
        ).one()
    assert row.security_epoch_snapshot == 1 and row.security_epoch == 2
    assert row.revoked_at is not None


def test_issue_vs_revoke_all_uses_principal_serialization_anchor(
    database_engines: tuple[Engine, Engine], lifecycle_principal: PrincipalFixture
) -> None:
    _, migrator = database_engines
    barrier = Barrier(2)
    state: dict[str, object] = {}

    def issue_worker() -> None:
        with migrator.begin() as connection:
            connection.execute(
                text("SELECT 1 FROM iam.principals WHERE id=:id FOR UPDATE"),
                {"id": lifecycle_principal.principal_id},
            )
            barrier.wait(timeout=10)
            _token, row = _internal_issue(connection, lifecycle_principal.principal_id)
            state.update(row)

    def revoke_worker() -> None:
        barrier.wait(timeout=10)
        with migrator.begin() as connection:
            revoke_all(
                connection,
                lifecycle_principal.principal_id,
                lifecycle_principal.principal_id,
                "ISSUE_RACE",
                uuid4(),
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(issue_worker), executor.submit(revoke_worker)]
        for future in futures:
            future.result(timeout=20)
    with migrator.connect() as connection:
        row = connection.execute(
            text("SELECT security_epoch_snapshot,revoked_at FROM iam.auth_sessions WHERE id=:id"),
            {"id": state["session_id"]},
        ).one()
    assert row.security_epoch_snapshot == 1 and row.revoked_at is not None


def test_password_change_vs_login_rejects_stale_credential_snapshot(
    database_engines: tuple[Engine, Engine], lifecycle_principal: PrincipalFixture
) -> None:
    app, _ = database_engines
    with app.begin() as connection:
        initial = authenticate_principal_and_issue(connection, lifecycle_principal.email, PASSWORD)
    assert initial.issued_session is not None
    with app.begin() as connection:
        snapshot = snapshot_password_change(
            connection,
            initial.issued_session.session_token,
            initial.issued_session.csrf_token,
            SessionKind.NORMAL,
        )
    assert snapshot is not None
    prepared = prepare_password_change(snapshot, PASSWORD, "new password after race")
    barrier = Barrier(2)
    outcomes: list[str] = []

    def login_worker() -> None:
        with app.begin() as connection:
            start = (
                connection.execute(
                    text("SELECT * FROM iam.begin_password_authentication(:email)"),
                    {"email": lifecycle_principal.email},
                )
                .mappings()
                .one()
            )
            barrier.wait(timeout=10)
            token = generate_session_token()
            csrf = generate_csrf_token()
            connection.execute(
                text(
                    "SELECT * FROM iam.finish_password_authentication_and_issue("
                    ":attempt,true,:hash,NULL,:session,:csrf)"
                ),
                {
                    "attempt": start["attempt_id"],
                    "hash": start["password_hash"],
                    "session": token.digest,
                    "csrf": csrf.digest,
                },
            ).one()
            outcomes.append("LOGIN")

    def password_worker() -> None:
        barrier.wait(timeout=10)
        try:
            with app.begin() as connection:
                apply_password_change(
                    connection,
                    prepared,
                    initial.issued_session.session_token,
                    initial.issued_session.csrf_token,
                    SessionKind.NORMAL,
                    uuid4(),
                )
        except LifecycleConflict:
            outcomes.append("STALE_PRECONDITION")

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(login_worker), executor.submit(password_worker)]
        for future in futures:
            future.result(timeout=25)
    assert set(outcomes) == {"LOGIN", "STALE_PRECONDITION"}


def test_principal_disable_vs_issue_fails_closed(
    database_engines: tuple[Engine, Engine], lifecycle_principal: PrincipalFixture
) -> None:
    _, migrator = database_engines
    barrier = Barrier(2)

    def disable_worker() -> str:
        with migrator.begin() as connection:
            principal = connection.execute(
                text("SELECT version_no FROM iam.principals WHERE id=:id FOR UPDATE"),
                {"id": lifecycle_principal.principal_id},
            ).one()
            barrier.wait(timeout=10)
            return connection.scalar(
                text("SELECT iam.disable_principal(:id,:version,:id,:correlation,'RACE_DISABLE')"),
                {
                    "id": lifecycle_principal.principal_id,
                    "version": principal.version_no,
                    "correlation": uuid4(),
                },
            )

    def issue_worker() -> str:
        barrier.wait(timeout=10)
        try:
            with migrator.begin() as connection:
                _internal_issue(connection, lifecycle_principal.principal_id)
        except DBAPIError:
            return "DENIED"
        return "ISSUED"

    with ThreadPoolExecutor(max_workers=2) as executor:
        disabled = executor.submit(disable_worker)
        issued = executor.submit(issue_worker)
        assert disabled.result(timeout=20) == "APPLIED"
        assert issued.result(timeout=20) == "DENIED"


def test_password_change_vs_issue_captures_only_committed_new_epoch(
    database_engines: tuple[Engine, Engine], lifecycle_principal: PrincipalFixture
) -> None:
    app, migrator = database_engines
    with app.begin() as connection:
        initial = authenticate_principal_and_issue(connection, lifecycle_principal.email, PASSWORD)
    assert initial.issued_session is not None
    with app.begin() as connection:
        snapshot = snapshot_password_change(
            connection,
            initial.issued_session.session_token,
            initial.issued_session.csrf_token,
            SessionKind.NORMAL,
        )
    assert snapshot is not None
    prepared = prepare_password_change(snapshot, PASSWORD, "password changed before issue")
    state: dict[str, object] = {}
    password_ready = Event()
    issue_ready = Event()

    with migrator.connect() as connection:
        before = connection.execute(
            text("SELECT security_epoch,version_no FROM iam.principals WHERE id=:id"),
            {"id": lifecycle_principal.principal_id},
        ).one()

    def password_worker() -> None:
        with app.begin() as connection:
            connection.execute(text("SET LOCAL lock_timeout = '15s'"))
            state["password_pid"] = connection.scalar(text("SELECT pg_backend_pid()"))
            password_ready.set()
            result = apply_password_change(
                connection,
                prepared,
                initial.issued_session.session_token,
                initial.issued_session.csrf_token,
                SessionKind.NORMAL,
                uuid4(),
            )
            assert result[0] == "APPLIED"

    def issue_worker() -> None:
        with migrator.begin() as connection:
            connection.execute(text("SET LOCAL lock_timeout = '15s'"))
            state["issue_pid"] = connection.scalar(text("SELECT pg_backend_pid()"))
            issue_ready.set()
            _token, row = _internal_issue(connection, lifecycle_principal.principal_id)
            state.update(row)

    def wait_until_blocked(
        observer, waiting_pid: int, expected_blocker_pid: int | None = None
    ) -> tuple[int, ...]:
        deadline = monotonic() + 10
        poll = Event()
        while monotonic() < deadline:
            blockers = observer.scalar(text("SELECT pg_blocking_pids(:pid)"), {"pid": waiting_pid})
            if blockers and (expected_blocker_pid is None or expected_blocker_pid in blockers):
                return tuple(blockers)
            poll.wait(0.01)
        raise AssertionError(f"backend {waiting_pid} did not enter the principal lock queue")

    with migrator.connect() as coordinator, ThreadPoolExecutor(max_workers=2) as executor:
        transaction = coordinator.begin()
        coordinator_pid = coordinator.scalar(text("SELECT pg_backend_pid()"))
        coordinator.execute(
            text("SELECT 1 FROM iam.principals WHERE id=:id FOR UPDATE"),
            {"id": lifecycle_principal.principal_id},
        )
        try:
            password_future = executor.submit(password_worker)
            assert password_ready.wait(timeout=10)
            wait_until_blocked(coordinator, int(state["password_pid"]), coordinator_pid)
            assert not password_future.done()

            issue_future = executor.submit(issue_worker)
            assert issue_ready.wait(timeout=10)
            wait_until_blocked(coordinator, int(state["issue_pid"]))
            assert not issue_future.done()
        finally:
            transaction.commit()

        password_future.result(timeout=25)
        issue_future.result(timeout=25)

    with migrator.connect() as connection:
        principal = connection.execute(
            text("SELECT security_epoch,version_no FROM iam.principals WHERE id=:id"),
            {"id": lifecycle_principal.principal_id},
        ).one()
        sessions = connection.execute(
            text(
                "SELECT id,security_epoch_snapshot,revoked_at,revoke_reason "
                "FROM iam.auth_sessions WHERE principal_id=:id ORDER BY created_at,id"
            ),
            {"id": lifecycle_principal.principal_id},
        ).all()
        events = dict(
            connection.execute(
                text(
                    "SELECT event_type,count(*) FROM iam.security_events "
                    "WHERE target_principal_id=:id GROUP BY event_type"
                ),
                {"id": lifecycle_principal.principal_id},
            ).all()
        )
    assert principal.security_epoch == before.security_epoch + 1
    assert principal.version_no == before.version_no + 1
    assert len(sessions) == 2
    old_session = next(row for row in sessions if row.id == initial.issued_session.session_id)
    new_session = next(row for row in sessions if row.id == state["session_id"])
    assert old_session.security_epoch_snapshot == before.security_epoch
    assert old_session.revoked_at is not None
    assert old_session.revoke_reason == "PASSWORD_CHANGE"
    assert new_session.security_epoch_snapshot == principal.security_epoch
    assert new_session.revoked_at is None
    assert new_session.revoke_reason is None
    assert events == {"PASSWORD_CHANGED": 1, "SESSION_ISSUED": 2}


def test_touch_vs_revoke_never_resurrects_session(
    database_engines: tuple[Engine, Engine], lifecycle_principal: PrincipalFixture
) -> None:
    app, migrator = database_engines
    with migrator.begin() as connection:
        token, issued = _internal_issue(connection, lifecycle_principal.principal_id)
        connection.execute(
            text(
                "UPDATE iam.auth_sessions SET created_at=clock_timestamp()-interval '7 minutes',"
                "last_seen_at=clock_timestamp()-interval '6 minutes',"
                "idle_expires_at=clock_timestamp()+interval '10 minutes',"
                "absolute_expires_at=clock_timestamp()+interval '11 hours' WHERE id=:id"
            ),
            {"id": issued["session_id"]},
        )
    barrier = Barrier(2)

    def touch_worker() -> str:
        barrier.wait(timeout=10)
        with app.begin() as connection:
            return touch_session(connection, token)

    def revoke_worker() -> str:
        barrier.wait(timeout=10)
        with migrator.begin() as connection:
            return revoke_one(
                connection,
                lifecycle_principal.principal_id,
                issued["session_id"],
                "TOUCH_RACE",
                uuid4(),
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        touched = executor.submit(touch_worker)
        revoked = executor.submit(revoke_worker)
        assert touched.result(timeout=20) in {"TOUCHED", "INVALID"}
        assert revoked.result(timeout=20) == "APPLIED"
    with app.connect() as connection:
        assert resolve_session(connection, token) is None


def test_conflicting_correlation_does_not_advance_epoch_twice(
    database_engines: tuple[Engine, Engine], lifecycle_principal: PrincipalFixture
) -> None:
    _, migrator = database_engines
    correlation = uuid4()
    with migrator.begin() as connection:
        first = revoke_all(
            connection,
            lifecycle_principal.principal_id,
            lifecycle_principal.principal_id,
            "FIRST",
            correlation,
        )
        conflict = revoke_all(
            connection,
            lifecycle_principal.principal_id,
            lifecycle_principal.principal_id,
            "DIFFERENT",
            correlation,
        )
    assert first.result == "APPLIED" and conflict.result == "CORRELATION_CONFLICT"
    assert conflict.new_epoch == first.new_epoch
