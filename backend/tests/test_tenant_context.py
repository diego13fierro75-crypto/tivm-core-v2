"""Pruebas unitarias del contexto tenant transaccional."""

from pathlib import Path
from unittest.mock import Mock
from uuid import UUID, uuid4

import pytest
from sqlalchemy.engine import Connection

from tivm_core.modules.iam.tenant_context import set_tenant_context

CONTEXT_FILE = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "tivm_core"
    / "modules"
    / "iam"
    / "tenant_context.py"
)


def test_set_tenant_context_uses_parameterized_local_set_config() -> None:
    connection = Mock(spec=Connection)
    connection.in_transaction.return_value = True
    tenant_id = uuid4()

    result = set_tenant_context(connection, tenant_id)

    statement, parameters = connection.execute.call_args.args
    assert result == tenant_id
    assert str(statement) == "SELECT set_config('app.tenant_id', :tenant_id, true)"
    assert parameters == {"tenant_id": str(tenant_id)}


def test_set_tenant_context_rejects_invalid_uuid_without_query() -> None:
    connection = Mock(spec=Connection)

    with pytest.raises(ValueError, match="valid UUID"):
        set_tenant_context(connection, "not-a-uuid")

    connection.execute.assert_not_called()


def test_set_tenant_context_requires_active_transaction() -> None:
    connection = Mock(spec=Connection)
    connection.in_transaction.return_value = False

    with pytest.raises(RuntimeError, match="active transaction"):
        set_tenant_context(connection, uuid4())

    connection.execute.assert_not_called()


def test_context_source_has_no_session_or_global_authorization_state() -> None:
    source = CONTEXT_FILE.read_text(encoding="utf-8")

    assert "SET SESSION" not in source.upper()
    assert "global " not in source
    assert ":tenant_id" in source
    assert "UUID(str(tenant_id))" in source
    assert isinstance(uuid4(), UUID)
