"""Static and unit contracts for the offline tenant bootstrap command."""

import json
from pathlib import Path
from unittest.mock import Mock
from uuid import UUID, uuid5

import pytest

from tivm_core.admin.bootstrap_tenant import (
    REQUIRED_DATABASE_REVISION,
    BootstrapArguments,
    BootstrapConflict,
    _operation_uuid,
    _parser,
    _require_database_contract,
    _subcorrelation,
    _validated_arguments,
)

COMMAND_FILE = Path(__file__).resolve().parents[1] / "src/tivm_core/admin/bootstrap_tenant.py"
OPERATION_ID = UUID("018f0000-0000-7000-8000-000000000001")
PRINCIPAL_ID = UUID("018f0000-0000-7000-8000-000000000002")
TENANT_ID = UUID("018f0000-0000-7000-8000-000000000003")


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
    assert "tenant_legal_name" in {action.dest for action in parser._actions}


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
    assert REQUIRED_DATABASE_REVISION == "20260801_0011"
    assert "REQUIRED_DATABASE_REVISION" in source
    assert "tivm_core_migrator" in source
    assert "commit(" not in source
    assert "FastAPI" not in source
    assert "APIRouter" not in source
    assert "password_credentials" not in source


def test_database_contract_accepts_current_head_with_migrator() -> None:
    connection = Mock()
    connection.execute.return_value.one.return_value = (
        REQUIRED_DATABASE_REVISION,
        "tivm_core_migrator",
    )

    _require_database_contract(connection)


@pytest.mark.parametrize(
    ("revision", "user"),
    [
        ("20260801_0010", "tivm_core_migrator"),
        (REQUIRED_DATABASE_REVISION, "tivm_core_app"),
    ],
)
def test_database_contract_rejects_stale_head_or_non_migrator(revision: str, user: str) -> None:
    connection = Mock()
    connection.execute.return_value.one.return_value = (revision, user)

    with pytest.raises(BootstrapConflict, match="database contract mismatch"):
        _require_database_contract(connection)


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
        }
    )
