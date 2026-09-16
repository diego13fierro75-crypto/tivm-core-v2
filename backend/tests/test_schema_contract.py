"""Regresión enfocada del guard de compatibilidad física."""

import asyncio
import json
from unittest.mock import patch

from sqlalchemy.exc import OperationalError, SQLAlchemyError

from tivm_core.db import schema_contract
from tivm_core.db.schema_contract import (
    RELEVANT_MODELS,
    REQUIRED_COLUMNS,
    SCHEMA_CONTRACT_ID,
    SchemaIssue,
    SchemaResult,
    SchemaStatus,
    evaluate_metadata,
    inspect_schema_contract,
)
from tivm_core.db.schema_guard import SchemaContractGuardMiddleware


def _compatible_rows() -> list[tuple[str, str, str, str]]:
    rows = [
        (schema, table, column, column_type)
        for (schema, table), columns in REQUIRED_COLUMNS.items()
        for column, column_type in columns.items()
    ]
    rows.append(("ingestion", "technical_snapshots_v2", "id", "uuid"))
    return rows


def test_compatible_contract() -> None:
    rows = _compatible_rows()
    assert evaluate_metadata(rows, rows).status == SchemaStatus.COMPATIBLE


def test_missing_table_is_incompatible() -> None:
    rows = [row for row in _compatible_rows() if row[:2] != ("finding", "findings")]
    result = evaluate_metadata(rows, rows)
    assert SchemaIssue("MISSING_TABLE", "finding.findings") in result.issues


def test_missing_column_is_incompatible() -> None:
    rows = [row for row in _compatible_rows() if row[:3] != ("asset", "assets", "id")]
    result = evaluate_metadata(rows, rows)
    assert SchemaIssue("MISSING_COLUMN", "asset.assets", "id") in result.issues


def test_incompatible_type_is_reported() -> None:
    rows = [
        (*row[:3], "text") if row[:3] == ("asset", "assets", "id") else row
        for row in _compatible_rows()
    ]
    result = evaluate_metadata(rows, rows)
    assert SchemaIssue("INCOMPATIBLE_TYPE", "asset.assets", "id") in result.issues


def test_forbidden_marker_is_reported() -> None:
    rows = _compatible_rows() + [("finding", "findings", "future_marker", "int2")]
    with patch.object(
        schema_contract,
        "FORBIDDEN_COLUMNS",
        frozenset({("finding", "findings", "future_marker")}),
    ):
        result = evaluate_metadata(rows, rows)
    assert (
        SchemaIssue("FORBIDDEN_MARKER_PRESENT", "finding.findings", "future_marker")
        in result.issues
    )


def test_hidden_metadata_is_distinct_from_missing_schema() -> None:
    catalog_rows = _compatible_rows()
    visible_rows = [row for row in catalog_rows if row[:2] != ("finding", "finding_references")]
    result = evaluate_metadata(visible_rows, catalog_rows)
    assert result.status == SchemaStatus.SCHEMA_METADATA_UNAVAILABLE


def test_database_unavailable_is_distinct() -> None:
    with patch(
        "tivm_core.db.schema_contract.get_app_engine",
        side_effect=OperationalError("connect", {}, Exception("offline")),
    ):
        result = inspect_schema_contract()
    assert result.status == SchemaStatus.DATABASE_UNAVAILABLE


def test_metadata_query_error_is_distinct() -> None:
    with patch(
        "tivm_core.db.schema_contract.get_app_engine",
        side_effect=SQLAlchemyError("metadata denied"),
    ):
        result = inspect_schema_contract()
    assert result.status == SchemaStatus.SCHEMA_METADATA_UNAVAILABLE


def test_payload_is_sanitized() -> None:
    payload = SchemaResult(
        SchemaStatus.SCHEMA_CONTRACT_INCOMPATIBLE,
        (SchemaIssue("MISSING_COLUMN", "finding.findings", "id"),),
    ).payload()
    serialized = json.dumps(payload).lower()
    assert payload["schema_contract"] == SCHEMA_CONTRACT_ID
    for secret_marker in ("password", "database_url", "dsn", "postgresql://"):
        assert secret_marker not in serialized


def test_guard_blocks_route_before_business_handler() -> None:
    called = False
    messages: list[dict[str, object]] = []

    async def business(_scope: object, _receive: object, _send: object) -> None:
        nonlocal called
        called = True

    async def receive() -> dict[str, object]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, object]) -> None:
        messages.append(message)

    guarded = SchemaContractGuardMiddleware(business)
    result = SchemaResult(SchemaStatus.SCHEMA_CONTRACT_INCOMPATIBLE)
    scope = {"type": "http", "method": "GET", "path": "/business", "headers": []}
    with patch("tivm_core.db.schema_contract.get_schema_contract_result", return_value=result):
        asyncio.run(guarded(scope, receive, send))
    assert messages[0]["status"] == 503
    assert b"SCHEMA_CONTRACT_INCOMPATIBLE" in messages[1]["body"]
    assert called is False


def test_health_bypasses_schema_guard() -> None:
    called = False

    async def local_health(_scope: object, _receive: object, _send: object) -> None:
        nonlocal called
        called = True

    async def receive() -> dict[str, object]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(_message: dict[str, object]) -> None:
        return None

    guarded = SchemaContractGuardMiddleware(local_health)
    scope = {"type": "http", "method": "GET", "path": "/health", "headers": []}
    with patch("tivm_core.db.schema_contract.get_schema_contract_result") as check:
        asyncio.run(guarded(scope, receive, send))
    assert called is True
    check.assert_not_called()


def test_contract_covers_all_relevant_mapped_columns() -> None:
    for model in RELEVANT_MODELS:
        key = (model.__table__.schema, model.__table__.name)
        assert set(REQUIRED_COLUMNS[key]) == {column.name for column in model.__table__.columns}


def test_contract_never_queries_alembic_version() -> None:
    assert "alembic" not in schema_contract._INFORMATION_SCHEMA_QUERY.text.lower()
    assert "alembic" not in schema_contract._CATALOG_QUERY.text.lower()
