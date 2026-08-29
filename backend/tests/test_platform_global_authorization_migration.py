"""Contrato estático focalizado de la revisión IAM 0031."""

from pathlib import Path

MIGRATION = (
    Path(__file__).parents[1] / "alembic/versions/20260828_0031_platform_global_authorization.py"
)


def test_0031_is_independent_and_enforces_platform_scope_relationally() -> None:
    source = MIGRATION.read_text(encoding="utf-8")
    assert 'revision: str = "20260828_0031"' in source
    assert 'down_revision: str | Sequence[str] | None = "20260828_0030"' in source
    assert "FOREIGN KEY(capability_id,capability_scope)" in source
    assert "capability_scope='PLATFORM'" in source
    assert "UNIQUE(id,scope)" in source
    assert "UNIQUE(id,capability_scope)" not in source


def test_0031_contains_stable_lock_guardrails_and_no_new_role_fallback() -> None:
    source = MIGRATION.read_text(encoding="utf-8")
    assert "pg_advisory_xact_lock(1414092365,1196183362)" in source
    assert "hashtext(" not in source
    assert "guard_effective_admin_assignment" in source
    assert "guard_effective_admin_principal" in source
    assert "session_user<>'tivm_core_migrator'" in source
    global_section = source[source.index("CREATE FUNCTION iam.resolve_global_access") :]
    assert "platform_role='PLATFORM_ADMIN'" not in global_section


def test_0031_seeds_only_the_two_approved_platform_capabilities() -> None:
    source = MIGRATION.read_text(encoding="utf-8")
    assert source.count("platform.authorization.manage") >= 2
    assert source.count("imports.classification_rules.manage") >= 2
    assert "imports.classification_rules.read" not in source
    assert "semantic_fingerprint" not in source
