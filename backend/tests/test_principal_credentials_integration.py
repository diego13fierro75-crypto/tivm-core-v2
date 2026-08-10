"""Pruebas de integración preparadas para la revisión I1B.1."""

from collections.abc import Iterator
from dataclasses import dataclass
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from tivm_core.modules.iam.passwords import hash_password

pytestmark = pytest.mark.integration


@dataclass(frozen=True)
class TemporaryPrincipal:
    """Identidad temporal creada y eliminada por el rol migrator."""

    principal_id: UUID
    email: str
    email_normalized: str
    password_hash: str


@pytest.fixture(scope="module")
def temporary_principal(
    database_engines: tuple[Engine, Engine],
) -> Iterator[TemporaryPrincipal]:
    _, migration_engine = database_engines
    suffix = uuid4().hex
    email = f"I1B-{suffix}@Example.COM"
    password_hash = hash_password("temporary integration password")
    principal_id: UUID | None = None

    try:
        with migration_engine.begin() as connection:
            principal_id, email_normalized = connection.execute(
                text(
                    "INSERT INTO iam.principals (email, display_name) "
                    "VALUES (:email, 'I1B Temporary Principal') "
                    "RETURNING id, email_normalized"
                ),
                {"email": email},
            ).one()
            connection.execute(
                text(
                    "INSERT INTO iam.password_credentials (principal_id, password_hash) "
                    "VALUES (:principal_id, :password_hash)"
                ),
                {"principal_id": principal_id, "password_hash": password_hash},
            )
        yield TemporaryPrincipal(
            principal_id=principal_id,
            email=email,
            email_normalized=email_normalized,
            password_hash=password_hash,
        )
    finally:
        if principal_id is not None:
            with migration_engine.begin() as connection:
                connection.execute(
                    text("DELETE FROM iam.password_credentials WHERE principal_id = :principal_id"),
                    {"principal_id": principal_id},
                )
                connection.execute(
                    text("DELETE FROM iam.principals WHERE id = :principal_id"),
                    {"principal_id": principal_id},
                )


def test_migrator_generated_uuidv7_and_normalized_email(
    temporary_principal: TemporaryPrincipal,
) -> None:
    assert temporary_principal.principal_id.version == 7
    assert temporary_principal.email_normalized == temporary_principal.email.lower()


def test_case_insensitive_duplicate_email_is_rejected(
    database_engines: tuple[Engine, Engine],
    temporary_principal: TemporaryPrincipal,
) -> None:
    _, migration_engine = database_engines

    with migration_engine.connect() as connection:
        transaction = connection.begin()
        try:
            with pytest.raises(DBAPIError):
                connection.execute(
                    text(
                        "INSERT INTO iam.principals (email, display_name) "
                        "VALUES (:email, 'Duplicate Principal')"
                    ),
                    {"email": temporary_principal.email.swapcase()},
                )
        finally:
            transaction.rollback()


@pytest.mark.parametrize(
    "email",
    [
        "not-an-email",
        "@example.com",
        "person@",
        "person@@example.com",
        "person name@example.com",
        "person@.example.com",
        "person@example.com.",
        " person@example.com",
        "person@example.com ",
    ],
)
def test_direct_sql_rejects_invalid_principal_email(
    database_engines: tuple[Engine, Engine],
    email: str,
) -> None:
    _, migration_engine = database_engines

    with migration_engine.connect() as connection:
        transaction = connection.begin()
        try:
            with pytest.raises(DBAPIError):
                connection.execute(
                    text(
                        "INSERT INTO iam.principals (email, display_name) "
                        "VALUES (:email, 'Invalid Email Principal')"
                    ),
                    {"email": email},
                )
        finally:
            transaction.rollback()


@pytest.mark.parametrize(
    "password_hash",
    [
        "",
        "plaintext-password",
        "$argon2i$" + "x" * 32,
        "$argon2id$too-short",
    ],
)
def test_direct_sql_rejects_invalid_password_hash(
    database_engines: tuple[Engine, Engine],
    password_hash: str,
) -> None:
    _, migration_engine = database_engines

    with migration_engine.connect() as connection:
        transaction = connection.begin()
        try:
            principal_id = connection.scalar(
                text(
                    "INSERT INTO iam.principals (email, display_name) "
                    "VALUES (:email, 'Invalid Hash Principal') RETURNING id"
                ),
                {"email": f"invalid-hash-{uuid4().hex}@example.com"},
            )
            with pytest.raises(DBAPIError):
                connection.execute(
                    text(
                        "INSERT INTO iam.password_credentials (principal_id, password_hash) "
                        "VALUES (:principal_id, :password_hash)"
                    ),
                    {"principal_id": principal_id, "password_hash": password_hash},
                )
        finally:
            transaction.rollback()


def test_application_cannot_read_principal_directly(
    database_engines: tuple[Engine, Engine],
    temporary_principal: TemporaryPrincipal,
) -> None:
    app_engine, _ = database_engines

    with app_engine.connect() as connection:
        transaction = connection.begin()
        try:
            with pytest.raises(DBAPIError):
                connection.execute(
                    text("SELECT id FROM iam.principals WHERE id = :principal_id"),
                    {"principal_id": temporary_principal.principal_id},
                )
        finally:
            transaction.rollback()


@pytest.mark.parametrize(
    "statement",
    (
        "SELECT * FROM iam.password_credentials",
        "SELECT password_hash FROM iam.password_credentials",
        "SELECT principal_id FROM iam.password_credentials",
    ),
)
def test_application_cannot_read_password_credentials_directly(
    database_engines: tuple[Engine, Engine],
    statement: str,
) -> None:
    app_engine, _ = database_engines

    with app_engine.connect() as connection:
        transaction = connection.begin()
        try:
            with pytest.raises(DBAPIError):
                connection.execute(text(statement))
        finally:
            transaction.rollback()


def test_application_cannot_insert_valid_password_credential(
    database_engines: tuple[Engine, Engine],
) -> None:
    app_engine, migration_engine = database_engines
    principal_id: UUID | None = None
    password_hash = hash_password("valid app insert probe password")

    try:
        with migration_engine.begin() as connection:
            principal_id = connection.scalar(
                text(
                    "INSERT INTO iam.principals (email, display_name) "
                    "VALUES (:email, 'App Insert Probe') RETURNING id"
                ),
                {"email": f"app-insert-probe-{uuid4().hex}@example.com"},
            )

        with app_engine.connect() as connection:
            transaction = connection.begin()
            try:
                with pytest.raises(DBAPIError):
                    connection.execute(
                        text(
                            "INSERT INTO iam.password_credentials "
                            "(principal_id, password_hash) "
                            "VALUES (:principal_id, :password_hash)"
                        ),
                        {"principal_id": principal_id, "password_hash": password_hash},
                    )
            finally:
                transaction.rollback()

        with migration_engine.connect() as connection:
            credential_count = connection.scalar(
                text(
                    "SELECT count(*) FROM iam.password_credentials "
                    "WHERE principal_id = :principal_id"
                ),
                {"principal_id": principal_id},
            )
        assert credential_count == 0
    finally:
        if principal_id is not None:
            with migration_engine.begin() as connection:
                connection.execute(
                    text("DELETE FROM iam.principals WHERE id = :principal_id"),
                    {"principal_id": principal_id},
                )


@pytest.mark.parametrize(
    ("statement", "parameters"),
    [
        (
            "INSERT INTO iam.principals (email, display_name) VALUES (:email, 'Blocked Principal')",
            {"email": "blocked-principal@example.com"},
        ),
        (
            "UPDATE iam.principals SET display_name = 'Blocked' WHERE id = :principal_id",
            None,
        ),
        (
            "UPDATE iam.password_credentials SET must_change_password = true "
            "WHERE principal_id = :principal_id",
            None,
        ),
        ("DELETE FROM iam.password_credentials WHERE principal_id = :principal_id", None),
        ("DELETE FROM iam.principals WHERE id = :principal_id", None),
        ("TRUNCATE iam.password_credentials", {}),
    ],
)
def test_application_cannot_modify_authentication_tables(
    database_engines: tuple[Engine, Engine],
    temporary_principal: TemporaryPrincipal,
    statement: str,
    parameters: dict[str, object] | None,
) -> None:
    app_engine, _ = database_engines
    bound_parameters = (
        {"principal_id": temporary_principal.principal_id} if parameters is None else parameters
    )

    with app_engine.connect() as connection:
        transaction = connection.begin()
        try:
            with pytest.raises(DBAPIError):
                connection.execute(text(statement), bound_parameters)
        finally:
            transaction.rollback()


def test_foreign_key_rejects_credential_without_principal(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration_engine = database_engines

    with migration_engine.connect() as connection:
        transaction = connection.begin()
        try:
            with pytest.raises(DBAPIError):
                connection.execute(
                    text(
                        "INSERT INTO iam.password_credentials (principal_id, password_hash) "
                        "VALUES (:principal_id, :password_hash)"
                    ),
                    {
                        "principal_id": uuid4(),
                        "password_hash": hash_password("orphan credential password"),
                    },
                )
        finally:
            transaction.rollback()


def test_authentication_table_catalog_security(
    database_engines: tuple[Engine, Engine],
) -> None:
    _, migration_engine = database_engines

    with migration_engine.connect() as connection:
        table_state = connection.execute(
            text(
                "SELECT c.relname, pg_get_userbyid(c.relowner), "
                "c.relrowsecurity, c.relforcerowsecurity, "
                "EXISTS ("
                "SELECT 1 FROM aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) acl "
                "WHERE acl.grantee = 0"
                ") AS public_has_privilege "
                "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = 'iam' "
                "AND c.relname IN ('principals', 'password_credentials') "
                "ORDER BY c.relname"
            )
        ).all()
        app_privileges = connection.execute(
            text(
                "SELECT table_name, privilege_type "
                "FROM information_schema.role_table_grants "
                "WHERE grantee = 'tivm_core_app' AND table_schema = 'iam' "
                "AND table_name IN ('principals', 'password_credentials')"
            )
        ).all()
        credential_privileges = {
            privilege: connection.scalar(
                text(
                    "SELECT has_table_privilege("
                    "'tivm_core_app', 'iam.password_credentials', :privilege)"
                ),
                {"privilege": privilege},
            )
            for privilege in (
                "SELECT",
                "INSERT",
                "UPDATE",
                "DELETE",
                "TRUNCATE",
                "REFERENCES",
                "TRIGGER",
            )
        }
        effective_column_selects = connection.scalar(
            text(
                "SELECT count(*) FROM pg_attribute AS stored_column "
                "WHERE stored_column.attrelid = 'iam.password_credentials'::regclass "
                "AND stored_column.attnum > 0 AND NOT stored_column.attisdropped "
                "AND has_column_privilege('tivm_core_app', stored_column.attrelid, "
                "stored_column.attnum, 'SELECT')"
            )
        )
        explicit_column_grants = connection.scalar(
            text(
                "SELECT count(*) FROM pg_attribute AS stored_column "
                "WHERE stored_column.attrelid = 'iam.password_credentials'::regclass "
                "AND stored_column.attnum > 0 AND NOT stored_column.attisdropped "
                "AND stored_column.attacl IS NOT NULL "
                "AND cardinality(stored_column.attacl) > 0"
            )
        )

    assert {
        (row.relname, row.pg_get_userbyid, row.relrowsecurity, row.relforcerowsecurity)
        for row in table_state
    } == {
        ("password_credentials", "tivm_core_migrator", False, False),
        ("principals", "tivm_core_migrator", False, False),
    }
    assert all(row.public_has_privilege is False for row in table_state)
    assert {(row.table_name, row.privilege_type) for row in app_privileges} == set()
    assert credential_privileges == {
        "SELECT": False,
        "INSERT": False,
        "UPDATE": False,
        "DELETE": False,
        "TRUNCATE": False,
        "REFERENCES": False,
        "TRIGGER": False,
    }
    assert effective_column_selects == 0
    assert explicit_column_grants == 0
