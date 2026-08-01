"""Pruebas estáticas de la fase expand I1B.2C.1."""

import ast
import os
import re
import subprocess
import sys
from pathlib import Path

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from tivm_core.modules.iam.authentication_models import AuthenticationAttempt
from tivm_core.modules.iam.passwords import hash_password

BACKEND_ROOT = Path(__file__).resolve().parents[1]
MIGRATION_FILE = BACKEND_ROOT / "alembic" / "versions" / "20260731_0006_authentication_state.py"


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
                "postgresql+psycopg://tivm_core_migrator:FAKE_DDL@127.0.0.1:5432/tivm_core_v2"
            ),
        }
    )
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "alembic",
            "upgrade",
            "20260731_0005:20260731_0006",
            "--sql",
        ],
        cwd=BACKEND_ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def migration_argon2id_pattern() -> str:
    tree = ast.parse(migration_source())
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "ARGON2ID_PHC_PATTERN"
            for target in node.targets
        ):
            value = ast.literal_eval(node.value)
            assert isinstance(value, str)
            return value
    raise AssertionError("ARGON2ID_PHC_PATTERN is missing")


def normalize_sql(value: str) -> str:
    return " ".join(value.upper().split())


def test_migration_has_expected_parent_and_only_expand_objects() -> None:
    source = migration_source()

    assert 'revision: str = "20260731_0006"' in source
    assert 'down_revision: str | Sequence[str] | None = "20260731_0005"' in source
    assert source.count("op.create_table(") == 1
    assert source.count("CREATE FUNCTION iam.") == 2
    assert "REVOKE SELECT ON TABLE iam.password_credentials" not in source


def test_upgrade_sql_has_one_private_table_and_two_hardened_functions() -> None:
    normalized = migration_upgrade_sql().upper()

    assert normalized.count("CREATE TABLE IAM.AUTHENTICATION_ATTEMPTS") == 1
    assert normalized.count("CREATE FUNCTION IAM.") == 2
    assert normalized.count("SECURITY DEFINER") == 2
    assert normalized.count("SET SEARCH_PATH = PG_CATALOG") == 2
    assert normalized.count("GRANT EXECUTE ON FUNCTION") == 2
    assert normalized.count("REVOKE ALL ON FUNCTION") == 4
    assert "GRANT SELECT ON TABLE IAM.AUTHENTICATION_ATTEMPTS" not in normalized
    assert "GRANT INSERT ON TABLE IAM.AUTHENTICATION_ATTEMPTS" not in normalized
    assert "REVOKE SELECT ON TABLE IAM.PASSWORD_CREDENTIALS" not in normalized
    assert "ENABLE ROW LEVEL SECURITY" not in normalized
    assert "CASCADE" not in normalized


def test_model_and_migration_check_constraints_are_aligned() -> None:
    upgrade_sql = normalize_sql(migration_upgrade_sql())
    checks = [
        constraint
        for constraint in AuthenticationAttempt.__table__.constraints
        if isinstance(constraint, sa.CheckConstraint)
    ]

    for constraint in checks:
        expression = str(constraint.sqltext.compile(dialect=postgresql.dialect()))
        assert f"CONSTRAINT {constraint.name.upper()}" in upgrade_sql
        assert normalize_sql(expression) in upgrade_sql


def test_replacement_hash_pattern_accepts_only_the_approved_phc_structure() -> None:
    pattern = re.compile(migration_argon2id_pattern())
    valid_hash = hash_password("valid replacement password")
    assert pattern.fullmatch(valid_hash) is not None

    valid_salt = "A" * 22
    valid_digest = "B" * 43
    approved_prefix = "$argon2id$v=19$m=65536,t=3,p=4$"
    rejected = (
        "$argon2id$arbitrary-content-that-is-long-enough-to-look-like-a-hash",
        f"$argon2i$v=19$m=65536,t=3,p=4${valid_salt}${valid_digest}",
        f"$argon2d$v=19$m=65536,t=3,p=4${valid_salt}${valid_digest}",
        f"$argon2id$v=16$m=65536,t=3,p=4${valid_salt}${valid_digest}",
        f"$argon2id$v=19$m=32768,t=3,p=4${valid_salt}${valid_digest}",
        f"$argon2id$v=19$m=65536,t=2,p=4${valid_salt}${valid_digest}",
        f"$argon2id$v=19$m=65536,t=3,p=2${valid_salt}${valid_digest}",
        f"{approved_prefix}{'A' * 21}${valid_digest}",
        f"{approved_prefix}{'A' * 23}${valid_digest}",
        f"{approved_prefix}{valid_salt}${'B' * 42}",
        f"{approved_prefix}{valid_salt}${'B' * 44}",
        f"{approved_prefix}{'!' + 'A' * 21}${valid_digest}",
        f"{approved_prefix}{valid_salt}${'!' + 'B' * 42}",
        f"{approved_prefix}{valid_salt}=${valid_digest}",
        f" {approved_prefix}{valid_salt}${valid_digest}",
        f"{approved_prefix}{valid_salt}${valid_digest}suffix",
    )
    assert all(pattern.fullmatch(candidate) is None for candidate in rejected)


def test_begin_function_uses_server_clock_and_principal_then_credential_locks() -> None:
    source = migration_source()
    begin = source.split("CREATE FUNCTION iam.begin_password_authentication", maxsplit=1)[1]
    begin = begin.split("CREATE FUNCTION iam.finish_password_authentication", maxsplit=1)[0]

    assert begin.count("v_now := pg_catalog.clock_timestamp()") == 1
    principal_lock = begin.index("FROM iam.principals AS stored_principal")
    credential_lock = begin.index("FROM iam.password_credentials AS stored_credential")
    ledger_insert = begin.index("INSERT INTO iam.authentication_attempts")
    assert principal_lock < credential_lock < ledger_insert
    assert begin.count("FOR UPDATE") == 2
    assert "IF NOT FOUND THEN" in begin
    assert "NULL::uuid" in begin
    assert "credential_present" in begin
    assert "v_locked_until > v_now" in begin


def test_finish_function_enforces_policy_and_atomic_success() -> None:
    source = migration_source()
    finish = source.split("CREATE FUNCTION iam.finish_password_authentication", maxsplit=1)[1]

    assert "MAX_FAILED_ATTEMPTS = 5" in source
    assert "LOCK_DURATION_SECONDS = 900" in source
    assert "v_current_failed_attempts + 1" in finish
    assert "pg_catalog.make_interval(secs => {LOCK_DURATION_SECONDS})" in finish
    assert "v_current_locked_until <= v_now" in finish
    assert "v_attempt_locked_at_start" in finish
    assert "last_authenticated_at = v_now" in finish
    assert "failed_attempts = 0" in finish
    assert "locked_until = NULL" in finish
    assert "version_no = stored_credential.version_no + 1" in finish
    assert "password_changed_at" not in finish
    assert "v_current_password_hash IS DISTINCT FROM p_expected_password_hash" in finish
    assert "v_attempt_credential_version_no IS DISTINCT FROM" in finish
    assert "p_new_password_hash !~ '{ARGON2ID_PHC_PATTERN}'" in finish
    assert "p_new_password_hash IS DISTINCT FROM v_current_password_hash" in finish
    assert "v_rehashed := v_apply_rehash" in finish


def test_finish_is_idempotent_and_records_all_outcomes() -> None:
    source = migration_source()
    finish = source.split("CREATE FUNCTION iam.finish_password_authentication", maxsplit=1)[1]

    assert "IF v_attempt_outcome <> 'PENDING'" in finish
    assert "UPDATE iam.authentication_attempts AS stored_attempt" in finish
    for outcome in (
        "SUCCESS",
        "FAILURE",
        "LOCKED",
        "DISABLED",
        "NO_CREDENTIAL",
        "STALE_CREDENTIAL",
    ):
        assert f"'{outcome}'" in finish


def test_downgrade_is_guarded_scoped_and_non_destructive() -> None:
    source = migration_source()
    downgrade = source.split("def downgrade()", maxsplit=1)[1]

    lock = downgrade.index("LOCK TABLE iam.authentication_attempts IN ACCESS EXCLUSIVE MODE")
    guard = downgrade.index("IF EXISTS (SELECT 1 FROM iam.authentication_attempts)")
    drop_function = downgrade.index("DROP FUNCTION {signature}")
    drop_table = downgrade.index('op.drop_table(TABLE_NAME, schema="iam")')
    assert lock < guard < drop_function < drop_table
    assert "for signature in reversed(FUNCTION_SIGNATURES)" in downgrade
    assert "DROP FUNCTION {signature}" in downgrade
    assert 'op.drop_table(TABLE_NAME, schema="iam")' in downgrade
    assert "REVOKE SELECT" not in downgrade
    assert "DROP SCHEMA" not in downgrade.upper()
    assert "CASCADE" not in source.upper()


def test_migration_checks_migrator_online() -> None:
    source = migration_source()

    assert source.count("if not context.is_offline_mode()") == 2
    assert source.count('sa.text("SELECT current_user")') == 2
    assert source.count("current_user != MIGRATOR_ROLE") == 2
