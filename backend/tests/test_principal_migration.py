"""Pruebas estáticas de la revisión I1B.1."""

import os
import subprocess
import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
MIGRATION_FILE = (
    BACKEND_ROOT
    / "alembic"
    / "versions"
    / "20260731_0003_create_principals_and_password_credentials.py"
)


def migration_source() -> str:
    return MIGRATION_FILE.read_text(encoding="utf-8")


def migration_upgrade_sql() -> str:
    env = os.environ.copy()
    env.update(
        {
            "TIVM_APP_DATABASE_URL": (
                "postgresql+psycopg://tivm_core_app:FAKE_APP@127.0.0.1:5432/tivm_core_v2"
            ),
            "TIVM_MIGRATION_DATABASE_URL": (
                "postgresql+psycopg://tivm_core_migrator:FAKE_MIGRATOR@127.0.0.1:5432/tivm_core_v2"
            ),
        }
    )
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "alembic",
            "upgrade",
            "20260731_0002:20260731_0003",
            "--sql",
        ],
        cwd=BACKEND_ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def test_migration_has_expected_parent_and_two_tables() -> None:
    source = migration_source()

    assert 'revision: str = "20260731_0003"' in source
    assert 'down_revision: str | Sequence[str] | None = "20260731_0002"' in source
    assert source.count("op.create_table(") == 2
    assert '"principals"' in source
    assert '"password_credentials"' in source


def test_upgrade_sql_grants_only_select_without_rls() -> None:
    raw_sql = migration_upgrade_sql()
    sql = raw_sql.upper()

    assert sql.count("CREATE TABLE IAM.PRINCIPALS") == 1
    assert sql.count("CREATE TABLE IAM.PASSWORD_CREDENTIALS") == 1
    assert "FOREIGN KEY(PRINCIPAL_ID)" in sql
    assert sql.count("DEFAULT UUIDV7()") == 1
    assert sql.count("REVOKE ALL ON TABLE") == 4
    assert sql.count("GRANT SELECT ON TABLE") == 2
    assert "GRANT INSERT" not in sql
    assert "GRANT UPDATE" not in sql
    assert "GRANT DELETE" not in sql
    assert "ENABLE ROW LEVEL SECURITY" not in sql
    assert "CASCADE" not in sql
    assert "CONSTRAINT CK_PRINCIPALS_EMAIL_STRUCTURE" in sql
    assert "email !~ '[[:space:]]'" in raw_sql
    assert "char_length(email) - char_length(replace(email, '@', '')) = 1" in raw_sql
    assert "CONSTRAINT CK_PASSWORD_CREDENTIALS_PASSWORD_HASH_ARGON2ID" in sql
    assert "char_length(password_hash) BETWEEN 32 AND 1024" in raw_sql
    assert "password_hash LIKE '$argon2id$%'" in raw_sql


def test_downgrade_guards_rows_and_drops_in_dependency_order() -> None:
    source = migration_source()
    downgrade = source.split("def downgrade()", maxsplit=1)[1]

    assert "IF EXISTS (SELECT 1 FROM iam.password_credentials)" in downgrade
    assert "IF EXISTS (SELECT 1 FROM iam.principals)" in downgrade
    assert "RAISE EXCEPTION" in downgrade
    assert 'TABLES = ("principals", "password_credentials")' in source
    assert "reversed(TABLES)" in downgrade
    assert 'op.drop_table(table_name, schema="iam")' in downgrade
    assert "CASCADE" not in source.upper()
    assert "DROP SCHEMA" not in downgrade.upper()
    assert "iam.tenants" not in downgrade
    assert "iam.current_tenant_id" not in downgrade


def test_migration_checks_migrator_online() -> None:
    source = migration_source()

    assert source.count("if not context.is_offline_mode()") == 2
    assert source.count('sa.text("SELECT current_user")') == 2
    assert source.count("current_user != MIGRATOR_ROLE") == 2
