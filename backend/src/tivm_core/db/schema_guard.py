"""Bloquea rutas dependientes de PostgreSQL antes de sus dependencias."""

from typing import Any

from fastapi.responses import JSONResponse

from tivm_core.db import schema_contract
from tivm_core.db.schema_contract import SchemaStatus

_PUBLIC_PATHS = frozenset({"/health", "/ready", "/api/docs", "/api/redoc", "/api/openapi.json"})


class SchemaContractGuardMiddleware:
    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or scope.get("path") in _PUBLIC_PATHS:
            await self.app(scope, receive, send)
            return
        result = schema_contract.get_schema_contract_result()
        if result.status != SchemaStatus.COMPATIBLE:
            await JSONResponse(status_code=503, content=result.payload())(scope, receive, send)
            return
        await self.app(scope, receive, send)
