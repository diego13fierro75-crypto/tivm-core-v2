"""Punto de entrada ASGI de VulnPlatform — Core v2."""

from fastapi import FastAPI
from fastapi.responses import JSONResponse

from tivm_core.db.health import database_is_ready

app = FastAPI(
    title="VulnPlatform",
    description="VulnPlatform sobre arquitectura Core v2",
    version="0.1.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
)


@app.get("/health", tags=["system"])
def health() -> dict[str, str]:
    """Comprueba que el proceso de la API está disponible."""
    return {
        "status": "ok",
        "service": "vulnplatform-core-v2",
        "version": "0.1.0",
    }


@app.get("/ready", tags=["system"])
def readiness() -> JSONResponse:
    """Comprueba que la aplicación puede consultar PostgreSQL."""
    if not database_is_ready():
        return JSONResponse(
            status_code=503,
            content={"status": "unavailable", "service": "vulnplatform-core-v2"},
        )
    return JSONResponse(content={"status": "ready", "service": "vulnplatform-core-v2"})
