"""Static and unit contracts for the offline tenant bootstrap command."""

import json
from io import StringIO
from pathlib import Path
from unittest.mock import Mock
from uuid import UUID, uuid5

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory

from tivm_core.admin.bootstrap_tenant import (
    ALEMBIC_CONFIG_PATH,
    BootstrapArguments,
    BootstrapConflict,
    InitialPassword,
    _operation_uuid,
    _parser,
    _read_initial_password,
    _require_database_contract,
    _required_database_revision,
    _subcorrelation,
    _validated_arguments,
)

COMMAND_FILE = Path(__file__).resolve().parents[1] / "src/tivm_core/admin/bootstrap_tenant.py"
OPERATION_ID = UUID("018f0000-0000-7000-8000-000000000001")
PRINCIPAL_ID = UUID("018f0000-0000-7000-8000-000000000002")
TENANT_ID = UUID("018f0000-0000-7000-8000-000000000003")
PASSWORD = "correct horse battery staple"


def _arguments() -> list[str]:
    return [
        "--operation-id",
        str(OPERATION_ID),
        "--principal-id",
        str(PRINCIPAL_ID),
        "--principal-email",
        "owner@example.test",
        "--principal-display-name",
        "Initial Owner",
        "--tenant-id",
        str(TENANT_ID),
        "--tenant-slug",
        "initial-tenant",
        "--tenant-display-name",
        "Initial Tenant",
        "--tenant-legal-name",
        "Initial Tenant LLC",
        "--reason",
        "Initial audited bootstrap",
    ]


def test_parser_exposes_exact_required_arguments() -> None:
    parser = _parser()
    destinations = {action.dest for action in parser._actions if action.required}
    assert destinations == {
        "operation_id",
        "principal_id",
        "principal_email",
        "principal_display_name",
        "tenant_id",
        "tenant_slug",
        "tenant_display_name",
        "reason",
    }
    destinations = {action.dest for action in parser._actions}
    assert "tenant_legal_name" in destinations
    assert "initial_password_stdin" in destinations
    assert parser.parse_args(_arguments()).initial_password_stdin is False
    assert parser.parse_args([*_arguments(), "--initial-password-stdin"]).initial_password_stdin


def test_initial_password_repr_never_contains_secret() -> None:
    secret = InitialPassword(PASSWORD)

    assert PASSWORD not in repr(secret)


def test_stdin_password_removes_only_the_line_ending(
    capsys: pytest.CaptureFixture[str],
) -> None:
    expected = "  password with spaces  "

    lf = _read_initial_password(from_stdin=True, stdin=StringIO(f"{expected}\n"))
    crlf = _read_initial_password(from_stdin=True, stdin=StringIO(f"{expected}\r\n"))
    no_newline = _read_initial_password(from_stdin=True, stdin=StringIO(expected))

    assert lf.value == crlf.value == no_newline.value == expected
    captured = capsys.readouterr()
    assert expected not in captured.out
    assert expected not in captured.err


def test_stdin_password_rejects_more_than_one_line() -> None:
    with pytest.raises(ValueError, match="exactly one password line"):
        _read_initial_password(from_stdin=True, stdin=StringIO(f"{PASSWORD}\nsecond line\n"))


def test_interactive_password_requires_matching_confirmation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    prompts: list[str] = []

    def read_secret(prompt: str) -> str:
        prompts.append(prompt)
        return PASSWORD

    monkeypatch.setattr("tivm_core.admin.bootstrap_tenant.getpass.getpass", read_secret)

    secret = _read_initial_password(from_stdin=False)

    assert secret.value == PASSWORD
    assert len(prompts) == 2


def test_interactive_password_rejects_mismatch(monkeypatch: pytest.MonkeyPatch) -> None:
    answers = iter((PASSWORD, "a different valid password"))
    monkeypatch.setattr(
        "tivm_core.admin.bootstrap_tenant.getpass.getpass", lambda _prompt: next(answers)
    )

    with pytest.raises(ValueError, match="passwords do not match"):
        _read_initial_password(from_stdin=False)


@pytest.mark.parametrize("password", ("short", "x" * 129, "valid password\x00bad"))
def test_initial_password_uses_canonical_policy(password: str) -> None:
    with pytest.raises(ValueError):
        InitialPassword(password)


def test_arguments_are_normalized_by_existing_models() -> None:
    namespace = _parser().parse_args(_arguments())
    values = _validated_arguments(namespace)
    assert values == BootstrapArguments(
        operation_id=OPERATION_ID,
        principal_id=PRINCIPAL_ID,
        principal_email="owner@example.test",
        principal_display_name="Initial Owner",
        tenant_id=TENANT_ID,
        tenant_slug="initial-tenant",
        tenant_display_name="Initial Tenant",
        tenant_legal_name="Initial Tenant LLC",
        reason="Initial audited bootstrap",
    )


@pytest.mark.parametrize(
    ("option", "value"),
    [
        ("--principal-id", "00000000-0000-4000-8000-000000000001"),
        ("--tenant-id", "00000000-0000-4000-8000-000000000002"),
    ],
)
def test_entity_ids_must_be_uuidv7(option: str, value: str) -> None:
    arguments = _arguments()
    arguments[arguments.index(option) + 1] = value
    with pytest.raises(SystemExit) as exc_info:
        _parser().parse_args(arguments)
    assert exc_info.value.code == 2


def test_nil_operation_id_is_rejected() -> None:
    with pytest.raises(Exception, match="must not be nil"):
        _operation_uuid("00000000-0000-0000-0000-000000000000")


def test_subcorrelations_are_deterministic_and_distinct() -> None:
    labels = (
        "provision-system-roles",
        "invite-membership",
        "activate-membership",
        "assign-owner",
    )
    actual = {_subcorrelation(OPERATION_ID, label) for label in labels}
    assert actual == {uuid5(OPERATION_ID, label) for label in labels}
    assert len(actual) == 4
    assert OPERATION_ID not in actual


def test_command_uses_one_migrator_transaction_and_no_endpoint() -> None:
    source = COMMAND_FILE.read_text(encoding="utf-8")
    assert source.count("with engine.begin() as connection") == 1
    assert "create_migration_engine" in source
    assert "REQUIRED_DATABASE_REVISION" not in source
    assert "ScriptDirectory.from_config" in source
    assert "get_heads()" in source
    assert "command.upgrade" not in source
    assert "tivm_core_migrator" in source
    assert "commit(" not in source
    assert "FastAPI" not in source
    assert "APIRouter" not in source
    assert "--initial-password-stdin" in source
    assert "--initial-password" not in source.replace("--initial-password-stdin", "")
    assert "os.environ" not in source
    assert "password_credentials" in source
    assert "must_change_password" in source


def test_required_database_revision_uses_the_official_single_alembic_head() -> None:
    scripts = ScriptDirectory.from_config(Config(ALEMBIC_CONFIG_PATH))

    assert scripts.get_heads() == ["20260922_0034"]
    assert _required_database_revision() == scripts.get_heads()[0]


def test_database_contract_accepts_current_head_with_migrator() -> None:
    connection = Mock()
    connection.execute.return_value.one.return_value = (
        _required_database_revision(),
        "tivm_core_migrator",
    )

    _require_database_contract(connection)


@pytest.mark.parametrize(
    ("revision", "user"),
    [
        ("20260824_0029", "tivm_core_migrator"),
        ("unknown_revision", "tivm_core_migrator"),
        (_required_database_revision(), "tivm_core_app"),
    ],
)
def test_database_contract_rejects_incompatible_revision_or_user(revision: str, user: str) -> None:
    connection = Mock()
    connection.execute.return_value.one.return_value = (revision, user)

    with pytest.raises(BootstrapConflict, match="database contract mismatch"):
        _require_database_contract(connection)

    connection.execute.assert_called_once()


def test_database_contract_rejects_multiple_configured_heads_before_database_access(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scripts = Mock()
    scripts.get_heads.return_value = ["head_a", "head_b"]
    monkeypatch.setattr(
        "tivm_core.admin.bootstrap_tenant.ScriptDirectory.from_config",
        Mock(return_value=scripts),
    )
    connection = Mock()

    with pytest.raises(BootstrapConflict, match="database contract mismatch"):
        _require_database_contract(connection)

    connection.execute.assert_not_called()


def test_command_reuses_lifecycle_functions_in_required_order() -> None:
    source = COMMAND_FILE.read_text(encoding="utf-8")
    calls = [
        "internal_provision_tenant_system_roles",
        "internal_invite_membership",
        "internal_activate_membership",
        "internal_assign_membership_role",
    ]
    positions = [source.index(name) for name in calls]
    assert positions == sorted(positions)
    assert "INSERT INTO iam.principals" in source
    assert "INSERT INTO iam.tenants" in source


def test_output_contract_is_sanitized() -> None:
    source = COMMAND_FILE.read_text(encoding="utf-8")
    assert '"operation_id"' in source
    assert '"tenant_id"' in source
    assert '"principal_id"' in source
    assert '"membership_id"' in source
    assert '"credential_result"' in source
    assert '"result": "CONFLICT"' in source
    assert '"result": "INTERNAL_ERROR"' in source
    assert "print(values.principal_email" not in source
    assert "print(values.reason" not in source
    assert "print(exc" not in source
    json.dumps(
        {
            "result": "APPLIED",
            "operation_id": str(OPERATION_ID),
            "tenant_id": str(TENANT_ID),
            "principal_id": str(PRINCIPAL_ID),
            "membership_id": str(PRINCIPAL_ID),
            "credential_result": "APPLIED",
        }
    )
