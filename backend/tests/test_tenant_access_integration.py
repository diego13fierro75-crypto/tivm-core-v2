"""PostgreSQL runtime contracts prepared for I1C.3 / revision 0010."""

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DBAPIError

from tivm_core.main import app
from tivm_core.modules.iam.http_auth import SESSION_COOKIE_NAME
from tivm_core.modules.iam.models import SLUG_PATTERN
from tivm_core.modules.iam.passwords import hash_password
from tivm_core.modules.iam.role_models import CAPABILITY_CODES
from tivm_core.modules.iam.session_tokens import generate_csrf_token, generate_session_token
from tivm_core.modules.iam.tenant_access import begin_tenant_access, list_accessible_tenants
from tivm_core.modules.iam.tenant_context import get_tenant_context

pytestmark = pytest.mark.integration


@dataclass(frozen=True, slots=True)
class TenantAccessCase:
    principal_id: UUID
    one_principal_id: UUID
    zero_principal_id: UUID
    disabled_principal_id: UUID
    session_token: str
    one_session_token: str
    zero_session_token: str
    disabled_session_token: str
    expired_session_token: str
    revoked_session_token: str
    tenants: dict[str, UUID]
    memberships: dict[str, UUID]


def _insert_session(
    connection: Connection,
    principal_id: UUID,
    *,
    expired: bool = False,
    revoked: bool = False,
) -> str:
    session_token = generate_session_token()
    csrf_token = generate_csrf_token()
    now = datetime.now(UTC)
    created_at = now - timedelta(hours=2) if expired else now
    last_seen_at = now - timedelta(minutes=90) if expired else now
    idle_expires_at = now - timedelta(minutes=60) if expired else now + timedelta(minutes=30)
    absolute_expires_at = now + timedelta(hours=1) if expired else now + timedelta(hours=12)
    connection.execute(
        text(
            "INSERT INTO iam.auth_sessions ("
            "principal_id,security_epoch_snapshot,session_kind,"
            "session_token_digest,csrf_token_digest,created_at,last_seen_at,"
            "idle_expires_at,absolute_expires_at,revoked_at,revoke_reason,updated_at) "
            "SELECT p.id,p.security_epoch,'NORMAL',:session_digest,:csrf_digest,"
            ":created_at,:last_seen_at,"
            ":idle_expires_at,:absolute_expires_at,:revoked_at,:revoke_reason,:updated_at"
            " FROM iam.principals p WHERE p.id=:principal_id"
        ),
        {
            "principal_id": principal_id,
            "session_digest": session_token.digest,
            "csrf_digest": csrf_token.digest,
            "created_at": created_at,
            "last_seen_at": last_seen_at,
            "idle_expires_at": idle_expires_at,
            "absolute_expires_at": absolute_expires_at,
            "revoked_at": now if revoked else None,
            "revoke_reason": "ADMIN" if revoked else None,
            "updated_at": now,
        },
    )
    return session_token.value


def _insert_tenant(connection: Connection, suffix: str, label: str, status: str = "ACTIVE") -> UUID:
    slug = f"i1c3-{label.replace('_', '-')}-{suffix}"
    assert 3 <= len(slug) <= 63 and SLUG_PATTERN.fullmatch(slug), (
        f"invalid integration tenant slug: {slug!r}"
    )
    return connection.scalar(
        text(
            "INSERT INTO iam.tenants (slug,display_name,status) "
            "VALUES (:slug,:display_name,:status) RETURNING id"
        ),
        {"slug": slug, "display_name": f"I1C.3 {label}", "status": status},
    )


def _insert_membership(
    connection: Connection,
    principal_id: UUID,
    tenant_id: UUID,
    status: str,
) -> UUID:
    now = datetime.now(UTC)
    return connection.scalar(
        text(
            "INSERT INTO iam.memberships ("
            "principal_id,tenant_id,status,invited_at,activated_at,suspended_at,"
            "revoked_at,revoke_reason) VALUES ("
            ":principal_id,:tenant_id,:status,:invited_at,:activated_at,:suspended_at,"
            ":revoked_at,:revoke_reason) RETURNING id"
        ),
        {
            "principal_id": principal_id,
            "tenant_id": tenant_id,
            "status": status,
            "invited_at": now,
            "activated_at": now if status in {"ACTIVE", "SUSPENDED", "REVOKED"} else None,
            "suspended_at": now if status == "SUSPENDED" else None,
            "revoked_at": now if status == "REVOKED" else None,
            "revoke_reason": "integration state" if status == "REVOKED" else None,
        },
    )


def _create_role_membership(
    connection: Connection,
    principal_id: UUID,
    tenant_id: UUID,
    role_code: str | None,
) -> UUID:
    provision = (
        connection.execute(
            text(
                "SELECT * FROM iam.internal_provision_tenant_system_roles("
                ":tenant_id,:principal_id,'SYSTEM','I1C.3 setup',:correlation_id)"
            ),
            {
                "tenant_id": tenant_id,
                "principal_id": principal_id,
                "correlation_id": uuid4(),
            },
        )
        .mappings()
        .one()
    )
    invitation = (
        connection.execute(
            text(
                "SELECT * FROM iam.internal_invite_membership("
                ":tenant_id,:principal_id,:principal_id,'SYSTEM','I1C.3 setup',:correlation_id)"
            ),
            {
                "tenant_id": tenant_id,
                "principal_id": principal_id,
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
                ":tenant_id,:principal_id,:membership_id,:version,:principal_id,'SYSTEM',"
                "'I1C.3 setup',:correlation_id)"
            ),
            {
                "tenant_id": tenant_id,
                "principal_id": principal_id,
                "membership_id": invitation.membership_id,
                "version": invitation.version_no,
                "correlation_id": uuid4(),
            },
        )
        .mappings()
        .one()
    )
    if role_code is not None:
        role_ids = {
            "OWNER": provision.owner_role_id,
            "TENANT_ADMIN": provision.tenant_admin_role_id,
            "AUDITOR": provision.auditor_role_id,
        }
        assigned = (
            connection.execute(
                text(
                    "SELECT * FROM iam.internal_assign_membership_role("
                    ":tenant_id,:principal_id,:membership_id,:role_id,:version,:principal_id,"
                    "'SYSTEM','I1C.3 setup',:correlation_id)"
                ),
                {
                    "tenant_id": tenant_id,
                    "principal_id": principal_id,
                    "membership_id": active.membership_id,
                    "role_id": role_ids[role_code],
                    "version": active.version_no,
                    "correlation_id": uuid4(),
                },
            )
            .mappings()
            .one()
        )
        assert assigned.result_code == "APPLIED"
    return active.membership_id


@pytest.fixture(scope="module")
def tenant_access_case(database_engines: tuple[Engine, Engine]) -> Iterator[TenantAccessCase]:
    _, migration_engine = database_engines
    suffix = uuid4().hex[:12]
    tenants: dict[str, UUID] = {}
    memberships: dict[str, UUID] = {}
    principal_ids: list[UUID] = []
    with migration_engine.begin() as connection:
        for label in ("primary", "one", "zero", "disabled"):
            principal_ids.append(
                connection.scalar(
                    text(
                        "INSERT INTO iam.principals (email,display_name) "
                        "VALUES (:email,:display_name) RETURNING id"
                    ),
                    {
                        "email": f"i1c3-{label}-{suffix}@example.test",
                        "display_name": f"I1C.3 {label}",
                    },
                )
            )
        principal_id, one_principal_id, zero_principal_id, disabled_principal_id = principal_ids
        password_hash = hash_password("tenant-access-fixture-password")
        connection.execute(
            text(
                "INSERT INTO iam.password_credentials (principal_id,password_hash) "
                "SELECT p_id,:password_hash "
                "FROM unnest(CAST(:principal_ids AS uuid[])) AS p_id"
            ),
            {"principal_ids": principal_ids, "password_hash": password_hash},
        )

        for key, role in (
            ("owner", "OWNER"),
            ("admin", "TENANT_ADMIN"),
            ("auditor", "AUDITOR"),
            ("empty", None),
        ):
            tenants[key] = _insert_tenant(connection, suffix, key)
            memberships[key] = _create_role_membership(connection, principal_id, tenants[key], role)

        tenants["one"] = _insert_tenant(connection, suffix, "one")
        memberships["one"] = _insert_membership(
            connection, one_principal_id, tenants["one"], "ACTIVE"
        )
        for key, tenant_status, membership_status in (
            ("suspended_tenant", "SUSPENDED", "ACTIVE"),
            ("archived_tenant", "ARCHIVED", "ACTIVE"),
            ("invited", "ACTIVE", "INVITED"),
            ("suspended_membership", "ACTIVE", "SUSPENDED"),
            ("revoked_membership", "ACTIVE", "REVOKED"),
        ):
            tenants[key] = _insert_tenant(connection, suffix, key, tenant_status)
            memberships[key] = _insert_membership(
                connection, principal_id, tenants[key], membership_status
            )
        tenants["foreign"] = _insert_tenant(connection, suffix, "foreign")

        session_token = _insert_session(connection, principal_id)
        one_session_token = _insert_session(connection, one_principal_id)
        zero_session_token = _insert_session(connection, zero_principal_id)
        disabled_session_token = _insert_session(connection, disabled_principal_id)
        expired_session_token = _insert_session(connection, principal_id, expired=True)
        revoked_session_token = _insert_session(connection, principal_id, revoked=True)
        connection.execute(
            text("UPDATE iam.principals SET status='DISABLED' WHERE id=:principal_id"),
            {"principal_id": disabled_principal_id},
        )

    case = TenantAccessCase(
        principal_id=principal_id,
        one_principal_id=one_principal_id,
        zero_principal_id=zero_principal_id,
        disabled_principal_id=disabled_principal_id,
        session_token=session_token,
        one_session_token=one_session_token,
        zero_session_token=zero_session_token,
        disabled_session_token=disabled_session_token,
        expired_session_token=expired_session_token,
        revoked_session_token=revoked_session_token,
        tenants=tenants,
        memberships=memberships,
    )
    yield case

    with migration_engine.begin() as connection:
        tenant_ids = list(case.tenants.values())
        connection.execute(
            text("DELETE FROM iam.authorization_role_events WHERE tenant_id=ANY(:tenant_ids)"),
            {"tenant_ids": tenant_ids},
        )
        connection.execute(
            text("DELETE FROM iam.membership_roles WHERE tenant_id=ANY(:tenant_ids)"),
            {"tenant_ids": tenant_ids},
        )
        connection.execute(
            text("DELETE FROM iam.tenant_role_capabilities WHERE tenant_id=ANY(:tenant_ids)"),
            {"tenant_ids": tenant_ids},
        )
        connection.execute(
            text("DELETE FROM iam.tenant_roles WHERE tenant_id=ANY(:tenant_ids)"),
            {"tenant_ids": tenant_ids},
        )
        connection.execute(
            text("DELETE FROM iam.authorization_events WHERE tenant_id=ANY(:tenant_ids)"),
            {"tenant_ids": tenant_ids},
        )
        connection.execute(
            text("DELETE FROM iam.memberships WHERE tenant_id=ANY(:tenant_ids)"),
            {"tenant_ids": tenant_ids},
        )
        connection.execute(
            text("DELETE FROM iam.auth_sessions WHERE principal_id=ANY(:principal_ids)"),
            {"principal_ids": principal_ids},
        )
        connection.execute(
            text("DELETE FROM iam.password_credentials WHERE principal_id=ANY(:principal_ids)"),
            {"principal_ids": principal_ids},
        )
        connection.execute(
            text("DELETE FROM iam.tenants WHERE id=ANY(:tenant_ids)"),
            {"tenant_ids": tenant_ids},
        )
        connection.execute(
            text("DELETE FROM iam.principals WHERE id=ANY(:principal_ids)"),
            {"principal_ids": principal_ids},
        )


def test_current_head_catalog_acl_and_tenant_direct_access_are_exact(
    database_engines: tuple[Engine, Engine],
) -> None:
    app_engine, migration_engine = database_engines
    with migration_engine.connect() as connection:
        functions = connection.execute(
            text(
                "SELECT p.proname,pg_get_userbyid(p.proowner),p.prosecdef,p.provolatile,"
                "l.lanname,p.proconfig,has_function_privilege('tivm_core_app',p.oid,'EXECUTE'),"
                "EXISTS (SELECT 1 FROM aclexplode("
                "coalesce(p.proacl,acldefault('f',p.proowner))) acl "
                "WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE') "
                "FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace "
                "JOIN pg_language l ON l.oid=p.prolang WHERE n.nspname='iam' "
                "AND p.proname IN ('begin_tenant_access','list_accessible_tenants') "
                "ORDER BY p.proname"
            )
        ).all()
        tenant_privileges = connection.execute(
            text(
                "SELECT has_table_privilege('tivm_core_app','iam.tenants','SELECT'),"
                "has_table_privilege('tivm_core_app','iam.tenants','INSERT'),"
                "has_table_privilege('tivm_core_app','iam.tenants','UPDATE'),"
                "has_table_privilege('tivm_core_app','iam.tenants','DELETE'),"
                "has_table_privilege('tivm_core_app','iam.principals','SELECT'),"
                "has_function_privilege('tivm_core_app',"
                "'iam.internal_resolve_membership_capabilities(uuid,uuid)','EXECUTE')"
            )
        ).one()

    assert functions == [
        (
            "begin_tenant_access",
            "tivm_core_migrator",
            True,
            "v",
            "plpgsql",
            ["search_path=pg_catalog"],
            True,
            False,
        ),
        (
            "list_accessible_tenants",
            "tivm_core_migrator",
            True,
            "s",
            "sql",
            ["search_path=pg_catalog"],
            True,
            False,
        ),
    ]
    assert tenant_privileges == (False, False, False, False, False, False)
    for statement in (
        "SELECT count(*) FROM iam.tenants",
        "INSERT INTO iam.tenants (slug,display_name) VALUES ('blocked-i1c3','blocked')",
        "UPDATE iam.tenants SET display_name='blocked' WHERE id=gen_random_uuid()",
        "DELETE FROM iam.tenants WHERE id=gen_random_uuid()",
        "SELECT * FROM iam.internal_resolve_membership_capabilities(gen_random_uuid(),"
        "gen_random_uuid())",
    ):
        with app_engine.connect() as connection, pytest.raises(DBAPIError):
            connection.execute(text(statement))


def test_list_accessible_tenants_handles_zero_one_many_and_invalid_sessions(
    database_engines: tuple[Engine, Engine],
    tenant_access_case: TenantAccessCase,
) -> None:
    app_engine, _ = database_engines
    with app_engine.connect() as connection:
        assert get_tenant_context(connection) is None
        many = list_accessible_tenants(connection, tenant_access_case.session_token)
        one = list_accessible_tenants(connection, tenant_access_case.one_session_token)
        zero = list_accessible_tenants(connection, tenant_access_case.zero_session_token)
        fake = list_accessible_tenants(connection, generate_session_token().value)
        expired = list_accessible_tenants(connection, tenant_access_case.expired_session_token)
        revoked = list_accessible_tenants(connection, tenant_access_case.revoked_session_token)
        disabled = list_accessible_tenants(connection, tenant_access_case.disabled_session_token)
        assert get_tenant_context(connection) is None

    assert [tenant.tenant_id for tenant in many] == [
        tenant_access_case.tenants[key] for key in ("admin", "auditor", "empty", "owner")
    ]
    assert [tenant.tenant_id for tenant in one] == [tenant_access_case.tenants["one"]]
    assert zero == fake == expired == revoked == disabled == ()


@pytest.mark.parametrize(
    "tenant_key",
    (
        "foreign",
        "suspended_tenant",
        "archived_tenant",
        "invited",
        "suspended_membership",
        "revoked_membership",
    ),
)
def test_begin_tenant_access_denies_all_inaccessible_states_and_clears_prior_context(
    database_engines: tuple[Engine, Engine],
    tenant_access_case: TenantAccessCase,
    tenant_key: str,
) -> None:
    app_engine, _ = database_engines
    with app_engine.begin() as connection:
        allowed = begin_tenant_access(
            connection, tenant_access_case.session_token, tenant_access_case.tenants["owner"]
        )
        assert allowed is not None
        assert get_tenant_context(connection) == tenant_access_case.tenants["owner"]
        denied = begin_tenant_access(
            connection, tenant_access_case.session_token, tenant_access_case.tenants[tenant_key]
        )
        assert denied is None
        assert get_tenant_context(connection) is None


def test_begin_tenant_access_denies_nonexistent_and_invalid_session(
    database_engines: tuple[Engine, Engine],
    tenant_access_case: TenantAccessCase,
) -> None:
    app_engine, _ = database_engines
    with app_engine.begin() as connection:
        assert begin_tenant_access(connection, tenant_access_case.session_token, uuid4()) is None
        assert get_tenant_context(connection) is None
        for invalid_token in (
            generate_session_token().value,
            tenant_access_case.expired_session_token,
            tenant_access_case.revoked_session_token,
            tenant_access_case.disabled_session_token,
        ):
            assert (
                begin_tenant_access(
                    connection,
                    invalid_token,
                    tenant_access_case.tenants["owner"],
                )
                is None
            )
            assert get_tenant_context(connection) is None


@pytest.mark.parametrize("invalid_digest", (None, b"short"))
def test_sql_function_rejects_invalid_digest_and_clears_prior_context(
    database_engines: tuple[Engine, Engine],
    tenant_access_case: TenantAccessCase,
    invalid_digest: bytes | None,
) -> None:
    app_engine, _ = database_engines
    with app_engine.begin() as connection:
        assert (
            begin_tenant_access(
                connection, tenant_access_case.session_token, tenant_access_case.tenants["owner"]
            )
            is not None
        )
        assert get_tenant_context(connection) == tenant_access_case.tenants["owner"]
        rows = connection.execute(
            text("SELECT * FROM iam.begin_tenant_access(:digest,:tenant_id)"),
            {"digest": invalid_digest, "tenant_id": tenant_access_case.tenants["owner"]},
        ).all()
        assert rows == []
        assert get_tenant_context(connection) is None


def test_effective_capabilities_are_exact_for_all_canonical_roles_and_no_role(
    database_engines: tuple[Engine, Engine],
    tenant_access_case: TenantAccessCase,
) -> None:
    app_engine, _ = database_engines
    with app_engine.begin() as connection:
        contexts = {
            key: begin_tenant_access(
                connection, tenant_access_case.session_token, tenant_access_case.tenants[key]
            )
            for key in ("owner", "admin", "auditor", "empty")
        }
    assert contexts["owner"] is not None
    assert contexts["owner"].capability_codes == frozenset(CAPABILITY_CODES)
    assert contexts["admin"] is not None
    assert contexts["admin"].capability_codes == frozenset(CAPABILITY_CODES) - {
        "tenant.owners.manage"
    }
    assert contexts["auditor"] is not None
    assert contexts["auditor"].capability_codes == {
        "tenant.authorization.audit.read",
        "tenant.memberships.read",
        "tenant.roles.read",
        "assets.read",
        "imports.read",
        "vulnerabilities.read",
        "vulnerabilities.evidence.read",
    }
    assert contexts["empty"] is not None
    assert contexts["empty"].capability_codes == frozenset()


def test_authorization_version_is_resolved_again_on_next_request(
    database_engines: tuple[Engine, Engine],
    tenant_access_case: TenantAccessCase,
) -> None:
    app_engine, migration_engine = database_engines
    with app_engine.begin() as connection:
        before = begin_tenant_access(
            connection, tenant_access_case.session_token, tenant_access_case.tenants["auditor"]
        )
    assert before is not None
    with migration_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE iam.memberships SET authorization_version=authorization_version+1 "
                "WHERE id=:membership_id"
            ),
            {"membership_id": tenant_access_case.memberships["auditor"]},
        )
    with app_engine.begin() as connection:
        after = begin_tenant_access(
            connection, tenant_access_case.session_token, tenant_access_case.tenants["auditor"]
        )
    assert after is not None
    assert after.authorization_version == before.authorization_version + 1


def test_context_disappears_after_commit_rollback_exception_and_pool_reuse(
    database_engines: tuple[Engine, Engine],
    tenant_access_case: TenantAccessCase,
) -> None:
    app_engine, _ = database_engines
    with app_engine.begin() as connection:
        assert (
            begin_tenant_access(
                connection, tenant_access_case.session_token, tenant_access_case.tenants["owner"]
            )
            is not None
        )
    with app_engine.begin() as connection:
        assert get_tenant_context(connection) is None

    with app_engine.connect() as connection:
        transaction = connection.begin()
        assert (
            begin_tenant_access(
                connection, tenant_access_case.session_token, tenant_access_case.tenants["owner"]
            )
            is not None
        )
        transaction.rollback()
    with app_engine.begin() as connection:
        assert get_tenant_context(connection) is None

    with pytest.raises(RuntimeError, match="induced exception"), app_engine.begin() as connection:
        assert (
            begin_tenant_access(
                connection,
                tenant_access_case.session_token,
                tenant_access_case.tenants["owner"],
            )
            is not None
        )
        raise RuntimeError("induced exception")
    with app_engine.begin() as connection:
        assert get_tenant_context(connection) is None


def test_two_connections_keep_concurrent_tenants_isolated(
    database_engines: tuple[Engine, Engine],
    tenant_access_case: TenantAccessCase,
) -> None:
    app_engine, _ = database_engines
    barrier = Barrier(2)

    def resolve(tenant_id: UUID) -> tuple[UUID, UUID | None]:
        with app_engine.begin() as connection:
            context = begin_tenant_access(connection, tenant_access_case.session_token, tenant_id)
            assert context is not None
            barrier.wait(timeout=10)
            return context.tenant_id, get_tenant_context(connection)

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(resolve, tenant_access_case.tenants["owner"]),
            executor.submit(resolve, tenant_access_case.tenants["auditor"]),
        ]
        results = [future.result(timeout=15) for future in futures]
    assert set(results) == {
        (tenant_access_case.tenants["owner"], tenant_access_case.tenants["owner"]),
        (tenant_access_case.tenants["auditor"], tenant_access_case.tenants["auditor"]),
    }


def test_http_tenant_contract_uses_session_path_and_uniform_errors(
    tenant_access_case: TenantAccessCase,
) -> None:
    with TestClient(app, base_url="https://testserver") as client:
        assert client.get("/api/v1/tenants").status_code == 401
        for invalid_token in (
            generate_session_token().value,
            tenant_access_case.expired_session_token,
            tenant_access_case.revoked_session_token,
            tenant_access_case.disabled_session_token,
        ):
            client.cookies.set(SESSION_COOKIE_NAME, invalid_token)
            invalid = client.get("/api/v1/tenants")
            assert invalid.status_code == 401
            assert invalid.json() == {"detail": "Authentication required"}
        client.cookies.set(SESSION_COOKIE_NAME, tenant_access_case.session_token)
        listing = client.get("/api/v1/tenants")
        allowed = client.get(f"/api/v1/tenants/{tenant_access_case.tenants['auditor']}/access")
        denied = [
            client.get(f"/api/v1/tenants/{tenant_access_case.tenants[key]}/access")
            for key in (
                "foreign",
                "suspended_tenant",
                "archived_tenant",
                "invited",
                "suspended_membership",
                "revoked_membership",
            )
        ]
        denied.append(client.get(f"/api/v1/tenants/{uuid4()}/access"))
        malformed = client.get("/api/v1/tenants/not-a-uuid/access")

    assert listing.status_code == 200
    assert len(listing.json()["items"]) == 4
    assert listing.headers["cache-control"] == "no-store"
    assert listing.headers["pragma"] == "no-cache"
    assert allowed.status_code == 200
    assert allowed.json()["capabilities"] == [
        "assets.read",
        "imports.read",
        "tenant.authorization.audit.read",
        "tenant.memberships.read",
        "tenant.roles.read",
        "vulnerabilities.evidence.read",
        "vulnerabilities.read",
    ]
    assert {(response.status_code, response.text) for response in denied} == {
        (404, '{"detail":"Not found"}')
    }
    assert malformed.status_code == 422
