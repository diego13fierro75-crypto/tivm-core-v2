"""Punto de entrada ASGI de VulnPlatform — Core v2."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response

from tivm_core.db import schema_contract
from tivm_core.db.schema_contract import SchemaStatus
from tivm_core.db.schema_guard import SchemaContractGuardMiddleware
from tivm_core.modules.asset_identity.http_assets import router as asset_router
from tivm_core.modules.iam.http_auth import (
    NO_STORE_HEADERS,
    AuthenticationRequired,
    CredentialRemediationRequired,
    authentication_required_response,
)
from tivm_core.modules.iam.http_auth import router as iam_auth_router
from tivm_core.modules.iam.http_tenants import platform_router as iam_platform_tenant_router
from tivm_core.modules.iam.http_tenants import router as iam_tenant_router
from tivm_core.modules.iam.session_touch import SlidingSessionTouchMiddleware, _touch
from tivm_core.modules.ingestion.http_imports import router as import_router
from tivm_core.modules.source_management.http_sources import router as source_router
from tivm_core.modules.vulnerability_management.http_findings import router as finding_router


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Calcula el contrato físico antes de atender tráfico; no ejecuta DDL."""
    schema_contract.get_schema_contract_result(refresh=True)
    yield


app = FastAPI(
    title="VulnPlatform",
    description="VulnPlatform sobre arquitectura Core v2",
    version="0.1.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
)
app.add_middleware(SlidingSessionTouchMiddleware)
app.add_middleware(SchemaContractGuardMiddleware)
app.state.session_touch = _touch
app.include_router(iam_auth_router)
app.include_router(iam_tenant_router)
app.include_router(iam_platform_tenant_router)
app.include_router(asset_router)
app.include_router(finding_router)
app.include_router(import_router)
app.include_router(source_router)


@app.exception_handler(AuthenticationRequired)
async def authentication_required_handler(
    _request: Request, _error: AuthenticationRequired
) -> Response:
    """Uniforma sesión inválida y elimina cookies en rutas tenant."""
    return authentication_required_response()


@app.exception_handler(CredentialRemediationRequired)
async def credential_remediation_handler(
    _request: Request, _error: CredentialRemediationRequired
) -> Response:
    """Expone el único estado restringido accionable aprobado."""
    return JSONResponse(
        status_code=403,
        content={
            "detail": "Credential remediation required",
            "code": "CREDENTIAL_REMEDIATION_REQUIRED",
        },
        headers=NO_STORE_HEADERS,
    )


@app.exception_handler(RequestValidationError)
async def request_validation_error_handler(
    request: Request,
    error: RequestValidationError,
) -> Response:
    """Sanea entradas IAM sensibles y delega el resto al handler oficial."""
    if request.url.path.startswith("/api/v1/auth/"):
        return JSONResponse(
            status_code=422,
            content={"detail": "Invalid request"},
            headers=NO_STORE_HEADERS,
        )
    response = await request_validation_exception_handler(request, error)
    if request.url.path.startswith("/api/v1/tenants/"):
        response.headers.update(NO_STORE_HEADERS)
    return response


@app.get("/health", tags=["system"])
def health() -> dict[str, str]:
    """Comprueba que el proceso de la API está disponible."""
    return {
        "status": "ok",
        "service": "tivm-core-v2",
        "version": "0.1.0",
    }


@app.get("/ready", tags=["system"])
def readiness() -> JSONResponse:
    """Comprueba el contrato físico observable por el rol de aplicación."""
    result = schema_contract.get_schema_contract_result(refresh=True)
    return JSONResponse(
        status_code=200 if result.status == SchemaStatus.COMPATIBLE else 503,
        content=result.payload(),
    )
