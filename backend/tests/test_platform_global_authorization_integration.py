"""Integración PostgreSQL focalizada de autorización global 0031."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from tivm_core.modules.iam.global_access import resolve_global_access
from tivm_core.modules.iam.passwords import hash_password
from tivm_core.modules.iam.platform_authorization_service import (
    PlatformAuthorizationPersistenceError,
    grant_platform_capability,
    revoke_platform_capability,
)
from tivm_core.modules.iam.session_tokens import generate_csrf_token, generate_session_token

pytestmark = pytest.mark.integration
PASSWORD = "Disposable integration password 0031!"


def _principal(connection, label: str, *, platform_role: str = "NONE") -> UUID:
    principal_id = connection.scalar(
        text(
            "INSERT INTO iam.principals(email,display_name,platform_role) "
            "VALUES(:email,:label,:platform_role) RETURNING id"
        ),
        {
            "email": f"platform-0031-{label}-{uuid4().hex}@example.invalid",
            "label": label,
            "platform_role": platform_role,
        },
    )
    connection.execute(
        text(
            "INSERT INTO iam.password_credentials(principal_id,password_hash) "
            "VALUES(:principal,:password_hash)"
        ),
        {"principal": principal_id, "password_hash": hash_password(PASSWORD)},
    )
    return principal_id


def _session(connection, principal_id: UUID) -> str:
    session = generate_session_token()
    csrf = generate_csrf_token()
    connection.execute(
        text(
            "SELECT * FROM iam.internal_issue_auth_session("
            ":principal,:session,:csrf,'NORMAL',:correlation,'SYSTEM')"
        ),
        {
            "principal": principal_id,
            "session": session.digest,
            "csrf": csrf.digest,
            "correlation": uuid4(),
        },
    ).one()
    return session.value


def _system_fingerprint(target: UUID, mode: str, reason: str) -> bytes:
    import hashlib
    import json

    payload = {
        "command": "GRANT_PLATFORM_CAPABILITY",
        "mode": mode,
        "version": 1,
        "target_principal_id": str(target),
        "capability": "platform.authorization.manage",
        "reason": reason,
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).digest()


def test_platform_authorization_end_to_end(database_engines: tuple[Engine, Engine]) -> None:
    app, migrator = database_engines
    with migrator.begin() as connection:
        assert connection.scalar(text("SELECT iam.internal_effective_platform_admin_count()")) == 0
        candidate_a = _principal(connection, "candidate-a")
        candidate_b = _principal(connection, "candidate-b")
        prebootstrap_disabled = _principal(connection, "prebootstrap-disabled")
        rules_only = _principal(connection, "rules-only")
        legacy_only = _principal(connection, "legacy-only", platform_role="PLATFORM_ADMIN")
        candidate_tokens = {
            candidate_a: _session(connection, candidate_a),
            candidate_b: _session(connection, candidate_b),
        }
        rules_only_token = _session(connection, rules_only)
        legacy_token = _session(connection, legacy_only)

    # El estado inicial sin assignments es válido: la resolución devuelve una
    # proyección vacía y el guardrail no bloquea lifecycle ajeno a la capability.
    with app.begin() as connection:
        empty_access = resolve_global_access(connection, candidate_tokens[candidate_a])
        assert empty_access is not None
        assert empty_access.capability_codes == frozenset()
    with migrator.begin() as connection:
        assert (
            connection.execute(
                text("SELECT iam.disable_principal(:target,1,:actor,:correlation,:reason)"),
                {
                    "target": prebootstrap_disabled,
                    "actor": candidate_a,
                    "correlation": uuid4(),
                    "reason": "ordinary lifecycle before global bootstrap",
                },
            ).scalar_one()
            == "APPLIED"
        )
    with migrator.connect() as connection:
        assert connection.scalar(text("SELECT iam.internal_effective_platform_admin_count()")) == 0

    reason = "initial disposable authorization"
    bootstrap_inputs = {
        candidate_a: uuid4(),
        candidate_b: uuid4(),
    }
    first_grant_barrier = Barrier(2)

    def first_grant(target: UUID) -> tuple[str, object | None]:
        first_grant_barrier.wait()
        try:
            with migrator.begin() as connection:
                row = connection.execute(
                    text(
                        "SELECT * FROM iam.bootstrap_platform_authorization("
                        ":target,:correlation,:fingerprint,:reason)"
                    ),
                    {
                        "target": target,
                        "correlation": bootstrap_inputs[target],
                        "fingerprint": _system_fingerprint(target, "BOOTSTRAP", reason),
                        "reason": reason,
                    },
                ).one()
            return "APPLIED", row
        except DBAPIError:
            return "REJECTED", None

    with ThreadPoolExecutor(max_workers=2) as executor:
        candidates = (candidate_a, candidate_b)
        first_grant_results = dict(
            zip(candidates, executor.map(first_grant, candidates), strict=True)
        )
    assert sorted(result[0] for result in first_grant_results.values()) == [
        "APPLIED",
        "REJECTED",
    ]
    first = next(target for target, result in first_grant_results.items() if result[0] == "APPLIED")
    second = next(
        target for target, result in first_grant_results.items() if result[0] == "REJECTED"
    )
    first_token = candidate_tokens[first]
    second_token = candidate_tokens[second]
    bootstrap_correlation = bootstrap_inputs[first]
    bootstrap = first_grant_results[first][1]

    with migrator.begin() as connection:
        replay = connection.execute(
            text(
                "SELECT * FROM iam.bootstrap_platform_authorization("
                ":target,:correlation,:fingerprint,:reason)"
            ),
            {
                "target": first,
                "correlation": bootstrap_correlation,
                "fingerprint": _system_fingerprint(first, "BOOTSTRAP", reason),
                "reason": reason,
            },
        ).one()
        assert bootstrap is not None
        assert bootstrap == replay
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM iam.platform_command_receipts "
                    "WHERE correlation_id=:correlation"
                ),
                {"correlation": bootstrap_correlation},
            )
            == 1
        )
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM iam.platform_audit_events "
                    "WHERE correlation_id=:correlation"
                ),
                {"correlation": bootstrap_correlation},
            )
            == 1
        )

    with app.begin() as connection:
        first_access = resolve_global_access(connection, first_token)
        legacy_access = resolve_global_access(connection, legacy_token)
        assert first_access is not None
        assert first_access.capability_codes == frozenset({"platform.authorization.manage"})
        assert legacy_access is not None
        assert legacy_access.capability_codes == frozenset()

        ordinary_signatures = (
            connection.execute(
                text(
                    "SELECT pg_get_function_identity_arguments(p.oid) "
                    "FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace "
                    "WHERE n.nspname='iam' AND p.proname IN "
                    "('grant_platform_capability','revoke_platform_capability') "
                    "ORDER BY p.proname"
                )
            )
            .scalars()
            .all()
        )
        assert ordinary_signatures == [
            "p_session_digest bytea, p_target uuid, p_code text, p_correlation uuid, "
            "p_fingerprint bytea, p_reason text",
            "p_session_digest bytea, p_assignment uuid, p_expected_version bigint, "
            "p_correlation uuid, p_fingerprint bytea, p_reason text",
        ]

    # Conocer el UUID del administrador no permite presentarlo como actor: la
    # frontera SQL exige el digest de una sesión real, no un principal_id.
    with pytest.raises(DBAPIError, match="global capability denied"), app.begin() as connection:
        connection.execute(
            text(
                "SELECT * FROM iam.grant_platform_capability("
                ":forged_digest,:target,:code,:correlation,:fingerprint,:reason)"
            ),
            {
                "forged_digest": first.bytes + first.bytes,
                "target": second,
                "code": "platform.authorization.manage",
                "correlation": uuid4(),
                "fingerprint": b"x" * 32,
                "reason": "forged actor must be rejected",
            },
        ).all()

    with app.begin() as connection:
        classification_correlation = uuid4()
        classification = grant_platform_capability(
            connection,
            first_token,
            first,
            "imports.classification_rules.manage",
            classification_correlation,
            "approved classification administration",
        )
        assert (
            grant_platform_capability(
                connection,
                first_token,
                first,
                "imports.classification_rules.manage",
                classification_correlation,
                "approved classification administration",
            )
            == classification
        )
        second_admin = grant_platform_capability(
            connection,
            first_token,
            second,
            "platform.authorization.manage",
            uuid4(),
            "second effective administrator",
        )
        grant_platform_capability(
            connection,
            first_token,
            rules_only,
            "imports.classification_rules.manage",
            uuid4(),
            "classification administration does not administer IAM",
        )

    with pytest.raises(PlatformAuthorizationPersistenceError), app.begin() as connection:
        grant_platform_capability(
            connection,
            rules_only_token,
            legacy_only,
            "platform.authorization.manage",
            uuid4(),
            "must be denied without IAM authority",
        )

    with pytest.raises(PlatformAuthorizationPersistenceError), app.begin() as connection:
        revoke_platform_capability(
            connection,
            first_token,
            classification.assignment_id,
            classification.version_no + 1,
            uuid4(),
            "stale version rejected",
        )

    with app.begin() as connection:
        revoked_classification = revoke_platform_capability(
            connection,
            first_token,
            classification.assignment_id,
            classification.version_no,
            uuid4(),
            "replace assignment",
        )
        assert revoked_classification.version_no == 2
        replacement = grant_platform_capability(
            connection,
            first_token,
            first,
            "imports.classification_rules.manage",
            uuid4(),
            "re-grant creates new assignment",
        )
        assert replacement.assignment_id != classification.assignment_id

    with migrator.connect() as connection:
        first_admin_assignment = connection.scalar(
            text(
                "SELECT a.id FROM iam.principal_platform_capabilities a "
                "JOIN iam.capabilities c ON c.id=a.capability_id "
                "WHERE a.principal_id=:principal AND a.status='ACTIVE' "
                "AND c.code='platform.authorization.manage'"
            ),
            {"principal": first},
        )

    with app.begin() as connection:
        revoke_platform_capability(
            connection,
            first_token,
            first_admin_assignment,
            1,
            uuid4(),
            "second administrator remains",
        )

    with pytest.raises(PlatformAuthorizationPersistenceError), app.begin() as connection:
        revoke_platform_capability(
            connection,
            second_token,
            second_admin.assignment_id,
            second_admin.version_no,
            uuid4(),
            "cannot revoke last administrator",
        )

    with migrator.connect() as connection:
        second_version = connection.scalar(
            text("SELECT version_no FROM iam.principals WHERE id=:id"), {"id": second}
        )
    with pytest.raises(DBAPIError, match="last effective"), migrator.begin() as connection:
        connection.execute(
            text("SELECT iam.disable_principal(:target,:version,:actor,:correlation,:reason)"),
            {
                "target": second,
                "version": second_version,
                "actor": first,
                "correlation": uuid4(),
                "reason": "cannot disable last administrator",
            },
        ).scalar_one()

    with app.begin() as connection:
        assert (
            connection.execute(
                text("SELECT * FROM iam.begin_tenant_access(:digest,:tenant)"),
                {"digest": generate_session_token().digest, "tenant": uuid4()},
            ).all()
            == []
        )
    with pytest.raises(DBAPIError), app.begin() as connection:
        connection.execute(
            text("UPDATE iam.principals SET status='DISABLED' WHERE id=:id"),
            {"id": second},
        )

    # Recuperación local: el estado cero es transitorio dentro de la misma transacción
    # migrator-only y el trigger diferido comprueba el estado final recuperado.
    with migrator.begin() as connection:
        connection.execute(
            text("UPDATE iam.principals SET status='DISABLED' WHERE id=:id"), {"id": second}
        )
        recovery_reason = "recover after effective administrator loss"
        recovered = connection.execute(
            text(
                "SELECT * FROM iam.recover_platform_authorization("
                ":target,:correlation,:fingerprint,:reason)"
            ),
            {
                "target": first,
                "correlation": uuid4(),
                "fingerprint": _system_fingerprint(first, "RECOVER", recovery_reason),
                "reason": recovery_reason,
            },
        ).one()
        assert recovered.result == "APPLIED"

    with migrator.connect() as connection:
        assert connection.scalar(text("SELECT iam.internal_effective_platform_admin_count()")) == 1
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM iam.principal_platform_capabilities "
                    "WHERE principal_id=:principal AND status='REVOKED'"
                ),
                {"principal": first},
            )
            >= 2
        )
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM iam.principal_platform_capabilities "
                    "WHERE principal_id=:principal AND status='ACTIVE'"
                ),
                {"principal": first},
            )
            == 2
        )


def test_catalog_acl_and_scope_contract(database_engines: tuple[Engine, Engine]) -> None:
    app, migrator = database_engines
    with migrator.connect() as connection:
        assert connection.execute(
            text("SELECT code,scope FROM iam.capabilities WHERE scope='PLATFORM' ORDER BY code")
        ).all() == [
            ("imports.classification_rules.manage", "PLATFORM"),
            ("platform.authorization.manage", "PLATFORM"),
        ]
        assert (
            connection.scalar(
                text(
                    "SELECT has_function_privilege('tivm_core_app',"
                    "'iam.bootstrap_platform_authorization(uuid,uuid,bytea,text)','EXECUTE')"
                )
            )
            is False
        )
        assert (
            connection.scalar(
                text(
                    "SELECT has_table_privilege('tivm_core_app',"
                    "'iam.principal_platform_capabilities','INSERT')"
                )
            )
            is False
        )
        assert (
            connection.scalar(
                text(
                    "SELECT count(*)=0 FROM information_schema.table_privileges "
                    "WHERE table_schema='iam' AND table_name='platform_command_receipts' "
                    "AND grantee='PUBLIC'"
                )
            )
            is True
        )
        security = connection.execute(
            text(
                "SELECT p.prosecdef,p.proconfig,"
                "position('session_user' in pg_get_functiondef(p.oid))>0,"
                "position('current_user' in pg_get_functiondef(p.oid))=0 "
                "FROM pg_proc p WHERE p.oid='iam.internal_system_platform_grant("
                "uuid,uuid,bytea,text,boolean)'::regprocedure"
            )
        ).one()
        assert security == (True, ["search_path=pg_catalog"], True, True)

    with migrator.begin() as connection:
        principal = connection.scalar(
            text("SELECT id FROM iam.principals WHERE status='ACTIVE' ORDER BY id LIMIT 1")
        )
        tenant = connection.scalar(
            text(
                "INSERT INTO iam.tenants(slug,display_name) "
                "VALUES(:slug,'Scope negative') RETURNING id"
            ),
            {"slug": f"scope-negative-{uuid4().hex[:12]}"},
        )
        role = connection.scalar(
            text(
                "INSERT INTO iam.tenant_roles(tenant_id,code,display_name,description) "
                "VALUES(:tenant,'OWNER','Owner','Scope enforcement') RETURNING id"
            ),
            {"tenant": tenant},
        )
        platform_capability = connection.scalar(
            text("SELECT id FROM iam.capabilities WHERE code='platform.authorization.manage'")
        )
        tenant_capability = connection.scalar(
            text("SELECT id FROM iam.capabilities WHERE code='imports.read'")
        )
    with pytest.raises(DBAPIError), migrator.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO iam.tenant_role_capabilities("
                "tenant_id,role_id,capability_id,created_by_principal_id) "
                "VALUES(:tenant,:role,:capability,:principal)"
            ),
            {
                "tenant": tenant,
                "role": role,
                "capability": platform_capability,
                "principal": principal,
            },
        )
    with pytest.raises(DBAPIError), migrator.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO iam.principal_platform_capabilities("
                "principal_id,capability_id,grant_actor_kind,granted_by_principal_id,"
                "grant_reason,grant_correlation_id) VALUES("
                ":principal,:capability,'HUMAN',:principal,'invalid scope',:correlation)"
            ),
            {"principal": principal, "capability": tenant_capability, "correlation": uuid4()},
        )
    with pytest.raises(DBAPIError), migrator.begin() as connection:
        recovery_reason = "recovery forbidden while administrator exists"
        connection.execute(
            text(
                "SELECT * FROM iam.recover_platform_authorization("
                ":target,:correlation,:fingerprint,:reason)"
            ),
            {
                "target": principal,
                "correlation": uuid4(),
                "fingerprint": _system_fingerprint(principal, "RECOVER", recovery_reason),
                "reason": recovery_reason,
            },
        ).all()

    with pytest.raises(DBAPIError), app.begin() as connection:
        connection.execute(
            text(
                "SELECT * FROM iam.bootstrap_platform_authorization("
                ":target,:correlation,:fingerprint,:reason)"
            ),
            {
                "target": uuid4(),
                "correlation": uuid4(),
                "fingerprint": b"x" * 32,
                "reason": "forbidden",
            },
        ).all()
    with app.begin() as connection:
        connection.execute(text("SET LOCAL search_path=pg_temp,public"))
        assert resolve_global_access(connection, generate_session_token().value) is None


def test_last_administrator_guard_serializes_concurrent_mutations(
    database_engines: tuple[Engine, Engine],
) -> None:
    app, migrator = database_engines

    def active_admins(connection):
        return connection.execute(
            text(
                "SELECT a.id,a.principal_id,a.version_no FROM "
                "iam.principal_platform_capabilities a JOIN iam.capabilities c "
                "ON c.id=a.capability_id JOIN iam.principals p ON p.id=a.principal_id "
                "WHERE a.status='ACTIVE' AND p.status='ACTIVE' "
                "AND c.code='platform.authorization.manage' ORDER BY a.id"
            )
        ).all()

    with migrator.begin() as connection:
        anchor = active_admins(connection)[0]
        anchor_token = _session(connection, anchor.principal_id)
        first = _principal(connection, "concurrent-first")
        second = _principal(connection, "concurrent-second")
        first_token = _session(connection, first)
        second_token = _session(connection, second)

    with app.begin() as connection:
        first_assignment = grant_platform_capability(
            connection,
            anchor_token,
            first,
            "platform.authorization.manage",
            uuid4(),
            "concurrency first administrator",
        )
        second_assignment = grant_platform_capability(
            connection,
            anchor_token,
            second,
            "platform.authorization.manage",
            uuid4(),
            "concurrency second administrator",
        )
    with migrator.connect() as connection:
        extras = [
            row for row in active_admins(connection) if row.principal_id not in {first, second}
        ]
    for extra in extras:
        with app.begin() as connection:
            revoke_platform_capability(
                connection,
                anchor_token,
                extra.id,
                extra.version_no,
                uuid4(),
                "isolate two-admin concurrency case",
            )

    barrier = Barrier(2)

    def concurrent_revoke(token: str, assignment_id: UUID) -> str:
        barrier.wait()
        try:
            with app.begin() as connection:
                revoke_platform_capability(
                    connection,
                    token,
                    assignment_id,
                    1,
                    uuid4(),
                    "concurrent last-admin revoke",
                )
            return "APPLIED"
        except PlatformAuthorizationPersistenceError:
            return "REJECTED"

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = tuple(
            executor.map(
                lambda args: concurrent_revoke(*args),
                (
                    (first_token, first_assignment.assignment_id),
                    (second_token, second_assignment.assignment_id),
                ),
            )
        )
    assert sorted(outcomes) == ["APPLIED", "REJECTED"]
    with migrator.connect() as connection:
        assert len(active_admins(connection)) == 1
        survivor = active_admins(connection)[0]
    survivor_token = first_token if survivor.principal_id == first else second_token

    with migrator.begin() as connection:
        third = _principal(connection, "concurrent-third")
        _session(connection, third)
    with app.begin() as connection:
        third_assignment = grant_platform_capability(
            connection,
            survivor_token,
            third,
            "platform.authorization.manage",
            uuid4(),
            "two-disable concurrency case",
        )
    with migrator.connect() as connection:
        survivor_version = connection.scalar(
            text("SELECT version_no FROM iam.principals WHERE id=:id"),
            {"id": survivor.principal_id},
        )
        third_version = connection.scalar(
            text("SELECT version_no FROM iam.principals WHERE id=:id"), {"id": third}
        )
    barrier = Barrier(2)

    def concurrent_disable(target: UUID, version: int) -> str:
        barrier.wait()
        try:
            with migrator.begin() as connection:
                connection.execute(
                    text(
                        "SELECT iam.disable_principal(:target,:version,:actor,:correlation,:reason)"
                    ),
                    {
                        "target": target,
                        "version": version,
                        "actor": target,
                        "correlation": uuid4(),
                        "reason": "concurrent last-admin disable",
                    },
                ).scalar_one()
            return "APPLIED"
        except DBAPIError:
            return "REJECTED"

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = tuple(
            executor.map(
                lambda args: concurrent_disable(*args),
                ((survivor.principal_id, survivor_version), (third, third_version)),
            )
        )
    assert sorted(outcomes) == ["APPLIED", "REJECTED"]
    with migrator.begin() as connection:
        remaining = active_admins(connection)[0]
        remaining_token = _session(connection, remaining.principal_id)
        fourth = _principal(connection, "concurrent-fourth")
        fourth_token = _session(connection, fourth)
    with app.begin() as connection:
        fourth_assignment = grant_platform_capability(
            connection,
            remaining_token,
            fourth,
            "platform.authorization.manage",
            uuid4(),
            "revoke-disable concurrency case",
        )
    with migrator.connect() as connection:
        fourth_version = connection.scalar(
            text("SELECT version_no FROM iam.principals WHERE id=:id"), {"id": fourth}
        )
    barrier = Barrier(2)

    def revoke_remaining() -> str:
        return concurrent_revoke(remaining_token, remaining.id)

    def disable_fourth() -> str:
        return concurrent_disable(fourth, fourth_version)

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = (executor.submit(revoke_remaining), executor.submit(disable_fourth))
        outcomes = tuple(future.result() for future in futures)
    assert sorted(outcomes) == ["APPLIED", "REJECTED"]
    with migrator.connect() as connection:
        assert len(active_admins(connection)) == 1
        assert third_assignment.assignment_id != fourth_assignment.assignment_id

        direct_anchor = active_admins(connection)[0]
    direct_anchor_token = (
        remaining_token if direct_anchor.principal_id == remaining.principal_id else fourth_token
    )
    with migrator.begin() as connection:
        direct_first = _principal(connection, "direct-first")
        direct_second = _principal(connection, "direct-second")
        direct_first_token = _session(connection, direct_first)
        _session(connection, direct_second)
    with app.begin() as connection:
        direct_first_assignment = grant_platform_capability(
            connection,
            direct_anchor_token,
            direct_first,
            "platform.authorization.manage",
            uuid4(),
            "direct SQL guard first administrator",
        )
        direct_second_assignment = grant_platform_capability(
            connection,
            direct_anchor_token,
            direct_second,
            "platform.authorization.manage",
            uuid4(),
            "direct SQL guard second administrator",
        )
        revoke_platform_capability(
            connection,
            direct_first_token,
            direct_anchor.id,
            direct_anchor.version_no,
            uuid4(),
            "isolate direct SQL trigger concurrency",
        )

    barrier = Barrier(2)

    def direct_disable(target: UUID) -> str:
        barrier.wait()
        try:
            with migrator.begin() as connection:
                connection.execute(
                    text("UPDATE iam.principals SET status='DISABLED' WHERE id=:target"),
                    {"target": target},
                )
            return "APPLIED"
        except DBAPIError:
            return "REJECTED"

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = tuple(executor.map(direct_disable, (direct_first, direct_second)))
    assert sorted(outcomes) == ["APPLIED", "REJECTED"]
    with migrator.connect() as connection:
        assert len(active_admins(connection)) == 1
        assert direct_first_assignment.assignment_id != direct_second_assignment.assignment_id
