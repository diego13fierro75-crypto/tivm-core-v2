"""Inventario y guardrails HTTP del módulo de activos."""

import ast
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from fastapi.routing import APIRoute

from tivm_core.main import app

ASSET_PREFIX = "/api/v1/tenants/{tenant_id}/assets"
SERVICE_FILE = (
    Path(__file__).resolve().parents[1] / "src/tivm_core/modules/asset_identity/service.py"
)


def _routes(routes: Iterable[Any]) -> Iterator[APIRoute]:
    for route in routes:
        if isinstance(route, APIRoute):
            yield route
        nested = getattr(route, "original_router", None)
        if nested is not None:
            yield from _routes(nested.routes)


def test_asset_routes_are_tenant_scoped_and_have_exact_methods() -> None:
    routes = {
        (method, route.path): route
        for route in _routes(app.routes)
        if isinstance(route, APIRoute) and route.path.startswith(ASSET_PREFIX)
        for method in route.methods
    }
    assert set(routes) == {
        ("GET", ASSET_PREFIX),
        ("GET", f"{ASSET_PREFIX}/{{asset_id}}"),
        ("POST", ASSET_PREFIX),
        ("PATCH", f"{ASSET_PREFIX}/{{asset_id}}"),
        ("PATCH", f"{ASSET_PREFIX}/{{asset_id}}/criticality"),
        ("POST", f"{ASSET_PREFIX}/{{asset_id}}/archive"),
        ("POST", f"{ASSET_PREFIX}/{{asset_id}}/restore"),
        ("GET", f"{ASSET_PREFIX}/{{asset_id}}/findings"),
        ("GET", f"{ASSET_PREFIX}/{{asset_id}}/informational-findings"),
    }
    assert not any(
        isinstance(route, APIRoute)
        and (route.path == "/api/v1/assets" or route.path.startswith("/api/v1/assets/"))
        for route in _routes(app.routes)
    )


def test_asset_route_capabilities_and_correlation_headers_are_explicit() -> None:
    schema = app.openapi()["paths"]
    expected = {
        (ASSET_PREFIX, "get"): "assets.read",
        (f"{ASSET_PREFIX}/{{asset_id}}", "get"): "assets.read",
        (ASSET_PREFIX, "post"): "assets.manage",
        (f"{ASSET_PREFIX}/{{asset_id}}", "patch"): "assets.manage",
        (f"{ASSET_PREFIX}/{{asset_id}}/criticality", "patch"): "assets.classify",
        (f"{ASSET_PREFIX}/{{asset_id}}/archive", "post"): "assets.manage",
        (f"{ASSET_PREFIX}/{{asset_id}}/restore", "post"): "assets.manage",
    }
    for (path, method), capability in expected.items():
        route = next(
            route
            for route in _routes(app.routes)
            if isinstance(route, APIRoute)
            and route.path == path
            and method.upper() in route.methods
        )
        marked = [
            dependency.call
            for dependency in route.dependant.dependencies
            if getattr(dependency.call, "__tivm_capability_code__", None) is not None
        ]
        assert [item.__tivm_capability_code__ for item in marked] == [capability]
        parameters = {(item["name"], item["in"]) for item in schema[path][method]["parameters"]}
        if method in {"post", "patch"}:
            assert ("X-Correlation-ID", "header") in parameters
        else:
            assert ("X-Correlation-ID", "header") not in parameters


def test_asset_service_has_no_connection_or_transaction_ownership() -> None:
    source = SERVICE_FILE.read_text(encoding="utf-8")
    tree = ast.parse(source)
    forbidden_names = {"SessionLocal", "create_engine", "get_app_engine", "set_tenant_context"}
    assert forbidden_names.isdisjoint(
        {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    )
    assert not any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in {"commit", "rollback", "begin"}
        for node in ast.walk(tree)
    )


def test_asset_router_does_not_import_orm_entities() -> None:
    router_file = SERVICE_FILE.with_name("http_assets.py")
    tree = ast.parse(router_file.read_text(encoding="utf-8"))
    imported_model_names = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        and node.module == "tivm_core.modules.asset_identity.models"
        for alias in node.names
    }
    assert imported_model_names == {
        "AssetIdentifierType",
        "AssetStatus",
        "AssetType",
    }
