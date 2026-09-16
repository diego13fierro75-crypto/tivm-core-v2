"""Pruebas de liveness y readiness sin depender de PostgreSQL."""

import asyncio
import json
from unittest.mock import patch

from fastapi.exceptions import RequestValidationError
from starlette.requests import Request

from tivm_core.db.schema_contract import SCHEMA_CONTRACT_ID, SchemaResult, SchemaStatus
from tivm_core.main import app, health, readiness, request_validation_error_handler


def test_health_returns_service_status() -> None:
    assert health() == {
        "status": "ok",
        "service": "tivm-core-v2",
        "version": "0.1.0",
    }


def test_health_does_not_check_database() -> None:
    with patch("tivm_core.db.schema_contract.get_schema_contract_result") as database_check:
        response = health()

    assert response["status"] == "ok"
    database_check.assert_not_called()


def test_readiness_returns_503_for_incompatible_contract() -> None:
    result = SchemaResult(SchemaStatus.SCHEMA_CONTRACT_INCOMPATIBLE)
    with patch("tivm_core.db.schema_contract.get_schema_contract_result", return_value=result):
        response = readiness()

    assert response.status_code == 503
    assert json.loads(response.body) == {
        "status": "unavailable",
        "service": "tivm-core-v2",
        "code": "SCHEMA_CONTRACT_INCOMPATIBLE",
        "schema_contract": SCHEMA_CONTRACT_ID,
        "issues": [],
    }
    assert b"database" not in response.body.lower()


def test_readiness_returns_ready_for_compatible_contract() -> None:
    result = SchemaResult(SchemaStatus.COMPATIBLE)
    with patch("tivm_core.db.schema_contract.get_schema_contract_result", return_value=result):
        response = readiness()

    assert response.status_code == 200
    assert json.loads(response.body) == {
        "status": "ready",
        "service": "tivm-core-v2",
        "code": "COMPATIBLE",
        "schema_contract": SCHEMA_CONTRACT_ID,
        "issues": [],
    }


def test_health_routes_are_registered() -> None:
    paths = {route.path for route in app.routes if hasattr(route, "path")}

    assert {"/health", "/ready"} <= paths


def test_openapi_uses_vulnplatform_identity() -> None:
    schema = app.openapi()

    assert schema["info"] == {
        "title": "VulnPlatform",
        "description": "VulnPlatform sobre arquitectura Core v2",
        "version": "0.1.0",
    }


def test_existing_api_urls_are_preserved() -> None:
    assert app.docs_url == "/api/docs"
    assert app.redoc_url == "/api/redoc"
    assert app.openapi_url == "/api/openapi.json"
    assert {"/health", "/ready"} <= set(app.openapi()["paths"])


def test_health_responses_do_not_expose_secrets() -> None:
    result = SchemaResult(SchemaStatus.DATABASE_UNAVAILABLE)
    with patch("tivm_core.db.schema_contract.get_schema_contract_result", return_value=result):
        payloads = [health(), json.loads(readiness().body)]

    serialized = json.dumps(payloads).lower()
    assert "password" not in serialized
    assert "database_url" not in serialized
    assert "postgresql" not in serialized


def test_validation_handler_delegates_non_authentication_routes() -> None:
    request = Request(
        {
            "type": "http",
            "method": "POST",
            "scheme": "https",
            "path": "/outside-authentication",
            "raw_path": b"/outside-authentication",
            "query_string": b"",
            "headers": [],
            "client": ("testclient", 50000),
            "server": ("testserver", 443),
            "root_path": "",
        }
    )
    error = RequestValidationError(
        [
            {
                "type": "missing",
                "loc": ("body", "ordinary_field"),
                "msg": "Field required",
                "input": {},
            }
        ]
    )

    response = asyncio.run(request_validation_error_handler(request, error))
    payload = json.loads(response.body)

    assert response.status_code == 422
    assert payload != {"detail": "Invalid request"}
    assert payload["detail"][0]["loc"] == ["body", "ordinary_field"]
