"""Integraciones I1B.2C.1 preparadas para ejecutarse después del upgrade 0006."""

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from dataclasses import dataclass
from threading import Barrier, BrokenBarrierError
from uuid import UUID, uuid4

import pytest
from argon2 import PasswordHasher
from argon2.low_level import Type
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from tivm_core.modules.iam.authentication import (
    AuthenticationPersistenceError,
    authenticate_principal_and_issue,
)
from tivm_core.modules.iam.authentication_models import AuthenticationOutcome
from tivm_core.modules.iam.passwords import hash_password, verify_password

pytestmark = pytest.mark.integration

PASSWORD = "correct horse battery staple"
WRONG_PASSWORD = "incorrect password value"
BARRIER_TIMEOUT_SECONDS = 10
LOCK_TIMEOUT_MILLISECONDS = 15_000
STATEMENT_TIMEOUT_MILLISECONDS = 20_000
FUTURE_TIMEOUT_SECONDS = 30


@dataclass(frozen=True, slots=True)
class TemporaryAuthenticationPrincipal:
    principal_id: UUID
    email: str
    password: str


@pytest.fixture
def authentication_principal(
    database_engines: tuple[Engine, Engine],
) -> Iterator[TemporaryAuthenticationPrincipal]:
    """Crea una identidad temporal y limpia ledger, sesiones y credencial."""
    _, migration_engine = database_engines
    principal_id: UUID | None = None
    email = f"i1b2c-{uuid4().hex}@example.com"
    try:
        with migration_engine.begin() as connection:
            principal_id = connection.scalar(
                text(
                    "INSERT INTO iam.principals (email, display_name) "
                    "VALUES (:email, 'I1B.2C Temporary Principal') RETURNING id"
                ),
                {"email": email},
            )
            connection.execute(
                text(
                    "INSERT INTO iam.password_credentials (principal_id, password_hash) "
                    "VALUES (:principal_id, :password_hash)"
                ),
                {"principal_id": principal_id, "password_hash": hash_password(PASSWORD)},
            )
        assert principal_id is not None
        yield TemporaryAuthenticationPrincipal(principal_id, email, PASSWORD)
    finally:
        if principal_id is not None:
            with migration_engine.begin() as connection:
                # This fixture owns the principal and its complete isolated audit graph.
                connection.execute(
                    text(
                        "DELETE FROM iam.security_events WHERE target_principal_id = :principal_id"
                    ),
                    {"principal_id": principal_id},
                )
                connection.execute(
                    text(
                        "DELETE FROM iam.authentication_attempts WHERE principal_id = :principal_id"
                    ),
                    {"principal_id": principal_id},
                )
                connection.execute(
                    text("DELETE FROM iam.auth_sessions WHERE principal_id = :principal_id"),
                    {"principal_id": principal_id},
                )
                connection.execute(
                    text("DELETE FROM iam.password_credentials WHERE principal_id = :principal_id"),
                    {"principal_id": principal_id},
                )
                connection.execute(
                    text("DELETE FROM iam.principals WHERE id = :principal_id"),
                    {"principal_id": principal_id},
                )


def authenticate(
    app_engine: Engine,
    principal: TemporaryAuthenticationPrincipal,
    password: str,
):
    with app_engine.begin() as connection:
        return authenticate_principal_and_issue(
            connection, principal.email, password
        ).authentication


def session_digests() -> dict[str, bytes]:
    return {
        "session_digest": uuid4().bytes + uuid4().bytes,
        "csrf_digest": uuid4().bytes + uuid4().bytes,
    }


def credential_state(migration_engine: Engine, principal_id: UUID):
    with migration_engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT failed_attempts, locked_until, password_hash, password_changed_at, "
                "version_no FROM iam.password_credentials WHERE principal_id = :principal_id"
            ),
            {"principal_id": principal_id},
        ).one()


def test_five_failures_lock_and_locked_attempt_does_not_extend(
    database_engines: tuple[Engine, Engine],
    authentication_principal: TemporaryAuthenticationPrincipal,
) -> None:
    app_engine, migration_engine = database_engines

    for expected_count in range(1, 5):
        result = authenticate(app_engine, authentication_principal, WRONG_PASSWORD)
        state = credential_state(migration_engine, authentication_principal.principal_id)
        assert result.outcome is AuthenticationOutcome.FAILURE
        assert state.failed_attempts == expected_count
        assert state.locked_until is None

    fifth = authenticate(app_engine, authentication_principal, WRONG_PASSWORD)
    locked_state = credential_state(migration_engine, authentication_principal.principal_id)
    assert fifth.outcome is AuthenticationOutcome.LOCKED
    assert locked_state.failed_attempts == 5
    assert locked_state.locked_until is not None

    during_lock = authenticate(app_engine, authentication_principal, PASSWORD)
    after = credential_state(migration_engine, authentication_principal.principal_id)
    assert during_lock.authenticated is False
    assert during_lock.outcome is AuthenticationOutcome.LOCKED
    assert tuple(after) == tuple(locked_state)


def test_inconsistent_active_lock_fails_without_mutating_credential(
    database_engines: tuple[Engine, Engine],
    authentication_principal: TemporaryAuthenticationPrincipal,
) -> None:
    app_engine, migration_engine = database_engines
    with migration_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE iam.password_credentials SET failed_attempts = 4, "
                "locked_until = clock_timestamp() + INTERVAL '15 minutes' "
                "WHERE principal_id = :principal_id"
            ),
            {"principal_id": authentication_principal.principal_id},
        )
    before = credential_state(migration_engine, authentication_principal.principal_id)

    with pytest.raises(AuthenticationPersistenceError):
        authenticate(app_engine, authentication_principal, PASSWORD)

    after = credential_state(migration_engine, authentication_principal.principal_id)
    with migration_engine.connect() as connection:
        ledger_count = connection.scalar(
            text(
                "SELECT count(*) FROM iam.authentication_attempts "
                "WHERE principal_id = :principal_id"
            ),
            {"principal_id": authentication_principal.principal_id},
        )
    assert tuple(after) == tuple(before)
    assert ledger_count == 0


def test_expired_lock_restarts_failure_series_and_success_resets_state(
    database_engines: tuple[Engine, Engine],
    authentication_principal: TemporaryAuthenticationPrincipal,
) -> None:
    app_engine, migration_engine = database_engines
    with migration_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE iam.password_credentials SET failed_attempts = 5, "
                "locked_until = clock_timestamp() - INTERVAL '1 second' "
                "WHERE principal_id = :principal_id"
            ),
            {"principal_id": authentication_principal.principal_id},
        )

    failure = authenticate(app_engine, authentication_principal, WRONG_PASSWORD)
    assert failure.outcome is AuthenticationOutcome.FAILURE
    assert (
        credential_state(migration_engine, authentication_principal.principal_id).failed_attempts
        == 1
    )

    success = authenticate(app_engine, authentication_principal, PASSWORD)
    state = credential_state(migration_engine, authentication_principal.principal_id)
    with migration_engine.connect() as connection:
        last_authenticated_at = connection.scalar(
            text("SELECT last_authenticated_at FROM iam.principals WHERE id = :principal_id"),
            {"principal_id": authentication_principal.principal_id},
        )

    assert success.authenticated is True
    assert success.outcome is AuthenticationOutcome.SUCCESS
    assert state.failed_attempts == 0
    assert state.locked_until is None
    assert last_authenticated_at is not None


def test_disabled_missing_and_malformed_credentials_are_finalized_safely(
    database_engines: tuple[Engine, Engine],
    authentication_principal: TemporaryAuthenticationPrincipal,
) -> None:
    app_engine, migration_engine = database_engines
    original = credential_state(migration_engine, authentication_principal.principal_id)
    with migration_engine.begin() as connection:
        connection.execute(
            text("UPDATE iam.principals SET status = 'DISABLED' WHERE id = :principal_id"),
            {"principal_id": authentication_principal.principal_id},
        )
    disabled = authenticate(app_engine, authentication_principal, PASSWORD)
    assert disabled.outcome is AuthenticationOutcome.DISABLED
    assert tuple(
        credential_state(migration_engine, authentication_principal.principal_id)
    ) == tuple(original)

    with migration_engine.begin() as connection:
        connection.execute(
            text("UPDATE iam.principals SET status = 'ACTIVE' WHERE id = :principal_id"),
            {"principal_id": authentication_principal.principal_id},
        )
        connection.execute(
            text("DELETE FROM iam.password_credentials WHERE principal_id = :principal_id"),
            {"principal_id": authentication_principal.principal_id},
        )
    missing = authenticate(app_engine, authentication_principal, PASSWORD)
    assert missing.outcome is AuthenticationOutcome.NO_CREDENTIAL

    malformed_hash = "$argon2id$" + "malformed" * 8
    with migration_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO iam.password_credentials (principal_id, password_hash) "
                "VALUES (:principal_id, :password_hash)"
            ),
            {
                "principal_id": authentication_principal.principal_id,
                "password_hash": malformed_hash,
            },
        )
    malformed = authenticate(app_engine, authentication_principal, PASSWORD)
    assert malformed.authenticated is False
    assert malformed.outcome is AuthenticationOutcome.FAILURE


def test_rehash_is_atomic_and_does_not_change_password_changed_at(
    database_engines: tuple[Engine, Engine],
    authentication_principal: TemporaryAuthenticationPrincipal,
) -> None:
    app_engine, migration_engine = database_engines
    legacy_hasher = PasswordHasher(
        time_cost=2,
        memory_cost=32_768,
        parallelism=2,
        hash_len=32,
        salt_len=16,
        type=Type.ID,
    )
    legacy_hash = legacy_hasher.hash(PASSWORD)
    with migration_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE iam.password_credentials SET password_hash = :password_hash "
                "WHERE principal_id = :principal_id"
            ),
            {
                "principal_id": authentication_principal.principal_id,
                "password_hash": legacy_hash,
            },
        )
    before = credential_state(migration_engine, authentication_principal.principal_id)

    result = authenticate(app_engine, authentication_principal, PASSWORD)
    after = credential_state(migration_engine, authentication_principal.principal_id)
    with migration_engine.connect() as connection:
        ledger_rehashed = connection.scalar(
            text(
                "SELECT rehashed FROM iam.authentication_attempts "
                "WHERE principal_id = :principal_id ORDER BY started_at DESC LIMIT 1"
            ),
            {"principal_id": authentication_principal.principal_id},
        )

    assert result.authenticated is True
    assert after.password_hash != legacy_hash
    assert after.password_hash.startswith("$argon2id$")
    assert after.password_changed_at == before.password_changed_at
    assert ledger_rehashed is True


def test_distinct_rehash_increments_credential_version_exactly_once(
    database_engines: tuple[Engine, Engine],
    authentication_principal: TemporaryAuthenticationPrincipal,
) -> None:
    app_engine, migration_engine = database_engines
    legacy_hash = PasswordHasher(
        time_cost=2,
        memory_cost=32_768,
        parallelism=2,
        hash_len=32,
        salt_len=16,
        type=Type.ID,
    ).hash(PASSWORD)
    with migration_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE iam.password_credentials SET password_hash = :password_hash "
                "WHERE principal_id = :principal_id"
            ),
            {
                "principal_id": authentication_principal.principal_id,
                "password_hash": legacy_hash,
            },
        )
    before_credential = credential_state(migration_engine, authentication_principal.principal_id)
    with migration_engine.connect() as connection:
        before_principal_version = connection.scalar(
            text("SELECT version_no FROM iam.principals WHERE id = :principal_id"),
            {"principal_id": authentication_principal.principal_id},
        )

    with app_engine.begin() as connection:
        login_result = authenticate_principal_and_issue(
            connection,
            authentication_principal.email,
            PASSWORD,
        )
        result = login_result.authentication
        assert result.authenticated is True
        assert result.principal_id is not None
        assert login_result.issued_session is not None
        issued = login_result.issued_session

    after_credential = credential_state(migration_engine, authentication_principal.principal_id)
    with migration_engine.connect() as connection:
        after_principal = connection.execute(
            text(
                "SELECT version_no, last_authenticated_at FROM iam.principals "
                "WHERE id = :principal_id"
            ),
            {"principal_id": authentication_principal.principal_id},
        ).one()
        ledger = connection.execute(
            text(
                "SELECT outcome, rehashed, finished_at FROM iam.authentication_attempts "
                "WHERE principal_id = :principal_id"
            ),
            {"principal_id": authentication_principal.principal_id},
        ).one()
        session_ids = (
            connection.execute(
                text("SELECT id FROM iam.auth_sessions WHERE principal_id = :principal_id"),
                {"principal_id": authentication_principal.principal_id},
            )
            .scalars()
            .all()
        )
        pending_count = connection.scalar(
            text(
                "SELECT count(*) FROM iam.authentication_attempts "
                "WHERE principal_id = :principal_id AND outcome = 'PENDING'"
            ),
            {"principal_id": authentication_principal.principal_id},
        )

    assert result.outcome is AuthenticationOutcome.SUCCESS
    assert ledger.outcome == "SUCCESS"
    assert ledger.rehashed is True
    assert ledger.finished_at is not None
    assert after_credential.password_hash != legacy_hash
    assert verify_password(after_credential.password_hash, PASSWORD).valid is True
    assert after_credential.version_no == before_credential.version_no + 1
    assert after_principal.version_no == before_principal_version + 1
    assert after_credential.password_changed_at == before_credential.password_changed_at
    assert after_credential.failed_attempts == 0
    assert after_credential.locked_until is None
    assert after_principal.last_authenticated_at is not None
    assert session_ids == [issued.session_id]
    assert pending_count == 0


def test_identical_replacement_hash_is_not_recorded_as_rehash(
    database_engines: tuple[Engine, Engine],
    authentication_principal: TemporaryAuthenticationPrincipal,
) -> None:
    app_engine, migration_engine = database_engines
    before = credential_state(migration_engine, authentication_principal.principal_id)

    with app_engine.begin() as connection:
        started = (
            connection.execute(
                text("SELECT * FROM iam.begin_password_authentication(:email_normalized)"),
                {"email_normalized": authentication_principal.email},
            )
            .mappings()
            .one()
        )
        statement = text(
            "SELECT * FROM iam.finish_password_authentication_and_issue("
            ":attempt_id, true, :expected_hash, :new_hash, :session_digest, :csrf_digest)"
        )
        first = connection.execute(
            statement,
            {
                "attempt_id": started["attempt_id"],
                "expected_hash": started["password_hash"],
                "new_hash": started["password_hash"],
                **session_digests(),
            },
        ).one()
        second = connection.execute(
            statement,
            {
                "attempt_id": started["attempt_id"],
                "expected_hash": started["password_hash"],
                "new_hash": hash_password("a different valid replacement"),
                **session_digests(),
            },
        ).one()

    after = credential_state(migration_engine, authentication_principal.principal_id)
    with migration_engine.connect() as connection:
        rehashed = connection.scalar(
            text("SELECT rehashed FROM iam.authentication_attempts WHERE id=:attempt_id"),
            {"attempt_id": started["attempt_id"]},
        )
    assert first.authenticated is True
    assert second.authenticated is False
    assert second.outcome == "STALE_CREDENTIAL"
    assert rehashed is False
    assert after.password_hash == before.password_hash
    assert after.password_changed_at == before.password_changed_at
    assert after.version_no == before.version_no + 1


@pytest.mark.parametrize(
    "replacement_hash",
    [
        "$argon2id$arbitrary-content-that-is-long-enough-to-look-like-a-hash",
        "$argon2i$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$"
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        "$argon2d$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$"
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        "$argon2id$v=16$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$"
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        "$argon2id$v=19$m=32768,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$"
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAA$"
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAAA$"
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$"
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$"
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        "$argon2id$v=19$m=65536,t=3,p=4$!AAAAAAAAAAAAAAAAAAAAA$"
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$"
        "!BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        " $argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$"
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$"
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBsuffix",
        "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA=$"
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
    ],
    ids=[
        "arbitrary",
        "wrong-algorithm",
        "wrong-algorithm-d",
        "wrong-version",
        "wrong-parameters",
        "short-salt",
        "long-salt",
        "short-digest",
        "long-digest",
        "invalid-salt-base64",
        "invalid-digest-base64",
        "whitespace",
        "suffix",
        "padding",
    ],
)
def test_finish_rejects_noncanonical_replacement_hashes(
    database_engines: tuple[Engine, Engine],
    authentication_principal: TemporaryAuthenticationPrincipal,
    replacement_hash: str,
) -> None:
    app_engine, _ = database_engines
    with app_engine.connect() as connection:
        transaction = connection.begin()
        try:
            started = (
                connection.execute(
                    text("SELECT * FROM iam.begin_password_authentication(:email_normalized)"),
                    {"email_normalized": authentication_principal.email},
                )
                .mappings()
                .one()
            )
            with pytest.raises(DBAPIError):
                connection.execute(
                    text(
                        "SELECT * FROM iam.finish_password_authentication_and_issue("
                        ":attempt_id, true, :expected_hash, :new_hash, "
                        ":session_digest, :csrf_digest)"
                    ),
                    {
                        "attempt_id": started["attempt_id"],
                        "expected_hash": started["password_hash"],
                        "new_hash": replacement_hash,
                        **session_digests(),
                    },
                )
        finally:
            transaction.rollback()


def test_changed_hash_is_reported_as_stale_and_not_overwritten(
    database_engines: tuple[Engine, Engine],
    authentication_principal: TemporaryAuthenticationPrincipal,
) -> None:
    app_engine, migration_engine = database_engines
    with app_engine.begin() as connection:
        started = (
            connection.execute(
                text("SELECT * FROM iam.begin_password_authentication(:email_normalized)"),
                {"email_normalized": authentication_principal.email},
            )
            .mappings()
            .one()
        )
    replacement_hash = hash_password("replacement password value")
    with migration_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE iam.password_credentials SET password_hash = :password_hash, "
                "version_no = version_no + 1 WHERE principal_id = :principal_id"
            ),
            {
                "principal_id": authentication_principal.principal_id,
                "password_hash": replacement_hash,
            },
        )

    with app_engine.begin() as connection:
        finalized = (
            connection.execute(
                text(
                    "SELECT * FROM iam.finish_password_authentication_and_issue("
                    ":attempt_id, true, :expected_hash, :new_hash, "
                    ":session_digest, :csrf_digest)"
                ),
                {
                    "attempt_id": started["attempt_id"],
                    "expected_hash": started["password_hash"],
                    "new_hash": hash_password(PASSWORD),
                    **session_digests(),
                },
            )
            .mappings()
            .one()
        )

    assert finalized["authenticated"] is False
    assert finalized["outcome"] == "STALE_CREDENTIAL"
    assert (
        credential_state(migration_engine, authentication_principal.principal_id).password_hash
        == replacement_hash
    )


def test_finalization_is_idempotent(
    database_engines: tuple[Engine, Engine],
    authentication_principal: TemporaryAuthenticationPrincipal,
) -> None:
    app_engine, migration_engine = database_engines
    with app_engine.begin() as connection:
        started = (
            connection.execute(
                text("SELECT * FROM iam.begin_password_authentication(:email_normalized)"),
                {"email_normalized": authentication_principal.email},
            )
            .mappings()
            .one()
        )
        statement = text(
            "SELECT * FROM iam.finish_password_authentication_and_issue("
            ":attempt_id, false, :expected_hash, NULL, :session_digest, :csrf_digest)"
        )
        parameters = {
            "attempt_id": started["attempt_id"],
            "expected_hash": started["password_hash"],
            **session_digests(),
        }
        first = connection.execute(statement, parameters).one()
        second = connection.execute(statement, parameters).one()

    assert first.outcome == "FAILURE"
    assert second.outcome == "STALE_CREDENTIAL"
    assert (
        credential_state(migration_engine, authentication_principal.principal_id).failed_attempts
        == 1
    )


@pytest.mark.parametrize(
    (
        "passwords",
        "expected_successes",
        "expected_failed_counts",
        "expected_principal_version_delta",
    ),
    [
        ([WRONG_PASSWORD, WRONG_PASSWORD], 0, {2}, 0),
        ([PASSWORD, WRONG_PASSWORD], 1, {0, 1}, 1),
        ([PASSWORD, PASSWORD], 2, {0}, 2),
    ],
)
def test_concurrent_attempts_are_serialized_without_lost_updates(
    database_engines: tuple[Engine, Engine],
    authentication_principal: TemporaryAuthenticationPrincipal,
    passwords: list[str],
    expected_successes: int,
    expected_failed_counts: set[int],
    expected_principal_version_delta: int,
) -> None:
    app_engine, migration_engine = database_engines
    barrier = Barrier(len(passwords))
    before_credential = credential_state(migration_engine, authentication_principal.principal_id)
    with migration_engine.connect() as connection:
        before_principal = connection.execute(
            text(
                "SELECT last_authenticated_at, version_no FROM iam.principals "
                "WHERE id = :principal_id"
            ),
            {"principal_id": authentication_principal.principal_id},
        ).one()

    def attempt(password: str):
        with app_engine.begin() as connection:
            connection.execute(
                text("SELECT set_config('lock_timeout', :timeout, true)"),
                {"timeout": f"{LOCK_TIMEOUT_MILLISECONDS}ms"},
            )
            connection.execute(
                text("SELECT set_config('statement_timeout', :timeout, true)"),
                {"timeout": f"{STATEMENT_TIMEOUT_MILLISECONDS}ms"},
            )
            backend_pid = connection.scalar(text("SELECT pg_backend_pid()"))
            barrier.wait(timeout=BARRIER_TIMEOUT_SECONDS)
            login_result = authenticate_principal_and_issue(
                connection,
                authentication_principal.email,
                password,
            )
            session_id = (
                login_result.issued_session.session_id
                if login_result.issued_session is not None
                else None
            )
            return backend_pid, login_result.authentication, session_id

    with ThreadPoolExecutor(max_workers=len(passwords)) as executor:
        futures = [executor.submit(attempt, password) for password in passwords]
        worker_results = []
        failure_name = None
        try:
            worker_results = [future.result(timeout=FUTURE_TIMEOUT_SECONDS) for future in futures]
        except (BrokenBarrierError, FutureTimeoutError, DBAPIError) as error:
            failure_name = type(error).__name__
            for future in futures:
                future.cancel()

    if failure_name is not None:
        pytest.fail(
            f"concurrent authentication failed safely: {failure_name}",
            pytrace=False,
        )

    backend_pids = [backend_pid for backend_pid, _, _ in worker_results]
    results = [result for _, result, _ in worker_results]
    issued_session_ids = [session_id for _, _, session_id in worker_results if session_id]
    state = credential_state(migration_engine, authentication_principal.principal_id)
    assert sum(result.authenticated for result in results) == expected_successes
    assert len(issued_session_ids) == expected_successes
    assert len(set(backend_pids)) == len(passwords)
    assert state.failed_attempts in expected_failed_counts
    assert state.locked_until is None
    assert state.version_no == before_credential.version_no + len(passwords)
    with migration_engine.connect() as connection:
        after_principal = connection.execute(
            text(
                "SELECT last_authenticated_at, version_no FROM iam.principals "
                "WHERE id = :principal_id"
            ),
            {"principal_id": authentication_principal.principal_id},
        ).one()
        ledger = (
            connection.execute(
                text(
                    "SELECT outcome FROM iam.authentication_attempts "
                    "WHERE principal_id = :principal_id ORDER BY started_at"
                ),
                {"principal_id": authentication_principal.principal_id},
            )
            .scalars()
            .all()
        )
        session_count = connection.scalar(
            text("SELECT count(*) FROM iam.auth_sessions WHERE principal_id = :principal_id"),
            {"principal_id": authentication_principal.principal_id},
        )
    assert len(ledger) == len(passwords)
    assert AuthenticationOutcome.PENDING.value not in ledger
    assert after_principal.version_no == (
        before_principal.version_no + expected_principal_version_delta
    )
    assert (after_principal.last_authenticated_at is not None) is (expected_successes > 0)
    assert session_count == expected_successes


def test_unknown_identity_has_no_ledger_and_app_cannot_read_ledger(
    database_engines: tuple[Engine, Engine],
) -> None:
    app_engine, migration_engine = database_engines
    with migration_engine.connect() as connection:
        before = connection.scalar(text("SELECT count(*) FROM iam.authentication_attempts"))
    with app_engine.begin() as connection:
        result = authenticate_principal_and_issue(
            connection,
            f"missing-{uuid4().hex}@example.com",
            WRONG_PASSWORD,
        ).authentication
    with migration_engine.connect() as connection:
        after = connection.scalar(text("SELECT count(*) FROM iam.authentication_attempts"))

    rejected = False
    with app_engine.connect() as connection:
        transaction = connection.begin()
        try:
            connection.execute(text("SELECT id FROM iam.authentication_attempts"))
        except DBAPIError:
            rejected = True
        finally:
            transaction.rollback()

    assert result.authenticated is False
    assert result.outcome is None
    assert after == before
    assert rejected is True


def test_authentication_state_catalog_security(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration_engine = database_engines
    with migration_engine.connect() as connection:
        table = connection.execute(
            text(
                "SELECT pg_get_userbyid(c.relowner), c.relrowsecurity, c.relforcerowsecurity "
                "FROM pg_class c WHERE c.oid = 'iam.authentication_attempts'::regclass"
            )
        ).one()
        functions = connection.execute(
            text(
                "SELECT p.oid::regprocedure::text, pg_get_userbyid(p.proowner), p.prosecdef, "
                "p.provolatile, p.proconfig, "
                "has_function_privilege('tivm_core_app', p.oid, 'EXECUTE'), "
                "EXISTS (SELECT 1 FROM aclexplode(coalesce(p.proacl, "
                "acldefault('f', p.proowner))) acl WHERE acl.grantee = 0 "
                "AND acl.privilege_type = 'EXECUTE') "
                "FROM pg_proc p WHERE p.oid IN ("
                "'iam.begin_password_authentication(text)'::regprocedure, "
                "'iam.finish_password_authentication(uuid,boolean,text,text)'::regprocedure, "
                "'iam.finish_password_authentication_and_issue"
                "(uuid,boolean,text,text,bytea,bytea)'::regprocedure) "
                "ORDER BY 1"
            )
        ).all()
        credential_select = connection.scalar(
            text(
                "SELECT has_table_privilege('tivm_core_app', 'iam.password_credentials', 'SELECT')"
            )
        )

    assert tuple(table) == ("tivm_core_migrator", False, False)
    by_signature = {row[0]: tuple(row)[1:] for row in functions}
    common = ("tivm_core_migrator", True, "v", ["search_path=pg_catalog"])
    assert by_signature["iam.begin_password_authentication(text)"] == common + (True, False)
    assert by_signature[
        "iam.finish_password_authentication_and_issue(uuid,boolean,text,text,bytea,bytea)"
    ] == common + (True, False)
    assert by_signature["iam.finish_password_authentication(uuid,boolean,text,text)"] == common + (
        False,
        False,
    )
    assert credential_select is False
