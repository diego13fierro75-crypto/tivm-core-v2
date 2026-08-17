"""Pruebas estáticas de guardrails de PostgreSQL y migraciones."""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from tivm_core.db.base import Base

BACKEND_ROOT = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_ROOT.parent
BOOTSTRAP_SCRIPT = PROJECT_ROOT / "scripts" / "bootstrap_postgres.sh"
MIGRATION_FILE = BACKEND_ROOT / "alembic" / "versions" / "20260731_0001_create_canonical_schemas.py"
CANONICAL_SCHEMAS = (
    "iam",
    "source",
    "ingestion",
    "asset",
    "knowledge",
    "detection",
    "finding",
    "risk",
    "governance",
    "ops",
    "migration",
)


def revision_statements(sql: str) -> str:
    """Excluye únicamente el mantenimiento interno de alembic_version."""
    marker = "-- Running "
    revision_sql = sql[sql.index(marker) :]
    lines: list[str] = []
    for line in revision_sql.splitlines():
        if "alembic_version" in line:
            break
        lines.append(line)
    return "\n".join(lines)


def generate_offline_sql(*arguments: str) -> str:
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
        [sys.executable, "-m", "alembic", *arguments, "--sql"],
        cwd=BACKEND_ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return revision_statements(result.stdout)


@pytest.fixture(scope="module")
def upgrade_sql() -> str:
    return generate_offline_sql("upgrade", "head")


@pytest.fixture(scope="module")
def downgrade_sql() -> str:
    return generate_offline_sql("downgrade", "20260731_0001:base")


def test_bootstrap_rejects_memberships_in_both_directions() -> None:
    script = BOOTSTRAP_SCRIPT.read_text(encoding="utf-8")
    validation_function = script.split("validate_role_if_present()", maxsplit=1)[1].split(
        'validate_role_if_present "${MIGRATOR_ROLE}"', maxsplit=1
    )[0]

    assert "pg_auth_members WHERE member =" in validation_function
    assert "pg_auth_members WHERE roleid =" in validation_function
    assert "memberships_as_member" in validation_function
    assert "memberships_as_role" in validation_function


def test_bootstrap_transfers_passwords_only_through_stdin() -> None:
    script = BOOTSTRAP_SCRIPT.read_text(encoding="utf-8")
    credential_block = script.split('validate_password "${app_password}"', maxsplit=1)[1].split(
        'admin_psql --dbname="${DATABASE_NAME}"', maxsplit=1
    )[0]

    assert "\\getenv" not in script
    assert "sudo --preserve-env" not in script
    assert "TIVM_BOOTSTRAP_MIGRATOR_PASSWORD" not in script
    assert "TIVM_BOOTSTRAP_APP_PASSWORD" not in script
    assert "PGPASSWORD=" not in script
    assert not re.search(r"(?:--set(?:=|\s)|-v\s+).*password", script, flags=re.IGNORECASE)
    assert 'printf "\\\\set migrator_password' in credential_block
    assert 'printf "\\\\set app_password' in credential_block
    assert "} | admin_psql --dbname=postgres --quiet" in credential_block
    assert "\\connect -reuse-previous=off" in script


def test_bootstrap_validates_both_hexadecimal_passwords() -> None:
    script = BOOTSTRAP_SCRIPT.read_text(encoding="utf-8")

    assert "=~ ^[0-9a-f]{64}$" in script
    assert 'validate_password "${migrator_password}"' in script
    assert 'validate_password "${app_password}"' in script
    assert script.index('validate_password "${app_password}"') < script.index(
        "\\set migrator_password"
    )


def test_bootstrap_keeps_psql_stop_and_non_destructive_guards() -> None:
    script = BOOTSTRAP_SCRIPT.read_text(encoding="utf-8")

    assert "--set=ON_ERROR_STOP=1" in script
    assert re.search(r"(?im)^\s*(DROP|TRUNCATE|DELETE)\b", script) is None


def test_bootstrap_supports_env_with_both_roles_absent() -> None:
    script = BOOTSTRAP_SCRIPT.read_text(encoding="utf-8")
    env_branch = script.split('if [[ -e "${ENV_FILE}" ]]', maxsplit=1)[1].split(
        "\nelse\n", maxsplit=1
    )[0]

    assert 'migrator_password="${parsed_credentials[0]}"' in env_branch
    assert 'app_password="${parsed_credentials[1]}"' in env_branch
    assert "los roles ya existen pero .env no" not in env_branch
    assert script.count("WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname =") == 2
    assert "solo uno de los roles dedicados existe" in script


def test_bootstrap_passes_bash_syntax_check() -> None:
    subprocess.run(["bash", "-n", str(BOOTSTRAP_SCRIPT)], check=True)


def test_upgrade_creates_only_the_eleven_schemas(upgrade_sql: str) -> None:
    normalized = upgrade_sql.upper()

    assert normalized.count("CREATE SCHEMA ") == 11
    assert "CREATE TABLE" not in normalized
    assert "DROP " not in normalized
    assert "TRUNCATE" not in normalized
    assert "DELETE FROM" not in normalized


def test_downgrade_uses_restrict_without_cascade(downgrade_sql: str) -> None:
    normalized = downgrade_sql.upper()
    drop_schema_statements = [
        line for line in normalized.splitlines() if line.startswith("DROP SCHEMA ")
    ]

    assert len(drop_schema_statements) == 11
    assert all(line.endswith(" RESTRICT;") for line in drop_schema_statements)
    assert drop_schema_statements == [
        f"DROP SCHEMA {schema.upper()} RESTRICT;" for schema in reversed(CANONICAL_SCHEMAS)
    ]
    assert "CASCADE" not in normalized
    assert "DROP DATABASE" not in normalized
    assert "DROP ROLE" not in normalized
    assert "DROP TABLE" not in normalized


def test_downgrade_reverts_default_privileges(downgrade_sql: str) -> None:
    normalized = " ".join(downgrade_sql.upper().split())

    assert (
        normalized.count("REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM TIVM_CORE_APP") == 11
    )
    assert normalized.count("REVOKE USAGE, SELECT ON SEQUENCES FROM TIVM_CORE_APP") == 11
    assert normalized.count("GRANT EXECUTE ON FUNCTIONS TO PUBLIC") == 11
    assert normalized.count("REVOKE USAGE ON SCHEMA") == 11


def test_downgrade_checks_migrator_role_online() -> None:
    migration = MIGRATION_FILE.read_text(encoding="utf-8")
    downgrade = migration.split("def downgrade()", maxsplit=1)[1]

    assert "if not context.is_offline_mode()" in downgrade
    assert 'sa.text("SELECT current_user")' in downgrade
    assert "current_user != MIGRATOR_ROLE" in downgrade


def test_foundation_has_only_the_authorized_models() -> None:
    assert set(Base.metadata.tables) == {
        "source.source_systems",
        "source.source_contracts",
        "source.source_instances",
        "source.mapping_versions",
        "ingestion.ingestion_artifacts",
        "ingestion.import_batches",
        "ingestion.staging_records",
        "ingestion.staging_issues",
        "ingestion.command_receipts",
        "ingestion.events",
        "ingestion.parser_runs",
        "ingestion.profile_runs",
        "ingestion.profile_fields",
        "iam.authorization_role_events",
        "iam.authorization_events",
        "iam.authentication_attempts",
        "iam.auth_sessions",
        "iam.capabilities",
        "iam.memberships",
        "iam.membership_roles",
        "iam.password_credentials",
        "iam.principals",
        "iam.security_events",
        "iam.tenant_role_capabilities",
        "iam.tenant_roles",
        "iam.tenants",
        "asset.assets",
        "asset.asset_identifiers",
        "asset.asset_command_receipts",
        "asset.asset_events",
        "knowledge.vulnerabilities",
        "knowledge.vulnerability_identifiers",
        "finding.findings",
        "finding.finding_references",
        "finding.command_receipts",
        "detection.observations",
        "finding.finding_events",
    }
