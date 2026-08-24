"""Inventario HTTP I2-I4 y fronteras estáticas de Ingestion."""

import ast
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from fastapi.routing import APIRoute

from tivm_core.main import app

PREFIX = "/api/v1/tenants/{tenant_id}"
ROOT = Path(__file__).resolve().parents[1]


def _routes(routes: Iterable[Any]) -> Iterator[APIRoute]:
    for route in routes:
        if isinstance(route, APIRoute):
            yield route
        nested = getattr(route, "original_router", None)
        if nested is not None:
            yield from _routes(nested.routes)


def test_i4_routes_are_exactly_tenant_scoped_and_have_publish_only_under_import() -> None:
    routes = {
        (method, route.path): route
        for route in _routes(app.routes)
        if route.path.startswith(f"{PREFIX}/imports")
        or route.path.startswith(f"{PREFIX}/scanner-reports")
        or route.path == f"{PREFIX}/sources"
        for method in route.methods
    }
    assert set(routes) == {
        ("GET", f"{PREFIX}/sources"),
        ("GET", f"{PREFIX}/imports"),
        ("POST", f"{PREFIX}/imports"),
        ("GET", f"{PREFIX}/imports/intake-policy"),
        ("GET", f"{PREFIX}/imports/{{import_id}}"),
        ("GET", f"{PREFIX}/imports/{{import_id}}/intake"),
        ("GET", f"{PREFIX}/imports/{{import_id}}/source-candidates"),
        ("POST", f"{PREFIX}/imports/{{import_id}}/source-instance"),
        ("POST", f"{PREFIX}/imports/{{import_id}}/source-selection"),
        ("GET", f"{PREFIX}/imports/{{import_id}}/mapping"),
        ("PUT", f"{PREFIX}/imports/{{import_id}}/mapping"),
        ("POST", f"{PREFIX}/imports/{{import_id}}/mapping/{{mapping_id}}/validate"),
        ("POST", f"{PREFIX}/imports/{{import_id}}/mapping/{{mapping_id}}/activate"),
        ("GET", f"{PREFIX}/imports/{{import_id}}/original"),
        ("POST", f"{PREFIX}/imports/{{import_id}}/profile"),
        ("GET", f"{PREFIX}/imports/{{import_id}}/profile"),
        ("GET", f"{PREFIX}/imports/{{import_id}}/profile/summary"),
        ("GET", f"{PREFIX}/imports/{{import_id}}/profile/fields"),
        ("GET", f"{PREFIX}/imports/{{import_id}}/profile/issues"),
        ("GET", f"{PREFIX}/imports/{{import_id}}/records"),
        ("GET", f"{PREFIX}/imports/{{import_id}}/issues"),
        ("POST", f"{PREFIX}/imports/{{import_id}}/process"),
        ("GET", f"{PREFIX}/imports/{{import_id}}/technical-preview"),
        ("POST", f"{PREFIX}/imports/{{import_id}}/cancel"),
        ("POST", f"{PREFIX}/imports/{{import_id}}/resolve-assets"),
        ("GET", f"{PREFIX}/imports/{{import_id}}/historical-comparison"),
        ("POST", f"{PREFIX}/imports/{{import_id}}/historical-comparison"),
        ("POST", f"{PREFIX}/imports/{{import_id}}/approve"),
        ("POST", f"{PREFIX}/imports/{{import_id}}/publish"),
        ("GET", f"{PREFIX}/imports/{{import_id}}/act"),
        ("POST", f"{PREFIX}/imports/{{import_id}}/act"),
        ("GET", f"{PREFIX}/imports/{{import_id}}/act/download"),
        ("GET", f"{PREFIX}/scanner-reports"),
        ("GET", f"{PREFIX}/scanner-reports/{{import_id}}"),
    }
    assert not any(
        route.path == "/api/v1/imports" or route.path.startswith("/api/v1/imports/")
        for route in _routes(app.routes)
    )


def test_i2_routes_use_exact_capabilities_and_mutations_require_correlation() -> None:
    schema = app.openapi()["paths"]
    expected = {
        (f"{PREFIX}/sources", "get"): "imports.read",
        (f"{PREFIX}/imports", "get"): "imports.read",
        (f"{PREFIX}/imports", "post"): "imports.upload",
        (f"{PREFIX}/imports/intake-policy", "get"): "imports.upload",
        (f"{PREFIX}/imports/{{import_id}}", "get"): "imports.read",
        (f"{PREFIX}/imports/{{import_id}}/intake", "get"): "imports.read",
        (f"{PREFIX}/imports/{{import_id}}/source-candidates", "get"): "imports.read",
        (f"{PREFIX}/imports/{{import_id}}/source-instance", "post"): "imports.upload",
        (f"{PREFIX}/imports/{{import_id}}/source-selection", "post"): "imports.upload",
        (f"{PREFIX}/imports/{{import_id}}/original", "get"): "imports.original.download",
        (f"{PREFIX}/imports/{{import_id}}/profile", "post"): "imports.upload",
        (f"{PREFIX}/imports/{{import_id}}/profile", "get"): "imports.read",
        (f"{PREFIX}/imports/{{import_id}}/profile/summary", "get"): "imports.read",
        (f"{PREFIX}/imports/{{import_id}}/profile/fields", "get"): "imports.read",
        (f"{PREFIX}/imports/{{import_id}}/profile/issues", "get"): "imports.read",
        (f"{PREFIX}/imports/{{import_id}}/records", "get"): "imports.read",
        (f"{PREFIX}/imports/{{import_id}}/issues", "get"): "imports.read",
        (f"{PREFIX}/imports/{{import_id}}/cancel", "post"): "imports.upload",
        (f"{PREFIX}/imports/{{import_id}}/resolve-assets", "post"): "imports.upload",
        (f"{PREFIX}/imports/{{import_id}}/publish", "post"): "imports.publish",
        (f"{PREFIX}/scanner-reports", "get"): "imports.read",
        (f"{PREFIX}/scanner-reports/{{import_id}}", "get"): "imports.read",
    }
    routes = tuple(_routes(app.routes))
    for (path, method), capability in expected.items():
        route = next(
            item for item in routes if item.path == path and method.upper() in item.methods
        )
        marked = [
            dependency.call
            for dependency in route.dependant.dependencies
            if getattr(dependency.call, "__tivm_capability_code__", None) is not None
        ]
        assert [item.__tivm_capability_code__ for item in marked] == [capability]
        parameters = {(item["name"], item["in"]) for item in schema[path][method]["parameters"]}
        if method == "post" or path.endswith("/original"):
            assert ("X-Correlation-ID", "header") in parameters
        else:
            assert ("X-Correlation-ID", "header") not in parameters


def test_ingestion_services_do_not_own_transactions_or_write_canonical_tables() -> None:
    paths = (
        ROOT / "src/tivm_core/modules/ingestion/json_import_service.py",
        ROOT / "src/tivm_core/modules/ingestion/asset_resolution_service.py",
        ROOT / "src/tivm_core/modules/ingestion/asset_resolution.py",
        ROOT / "src/tivm_core/modules/ingestion/json_tivm_v1.py",
        ROOT / "src/tivm_core/modules/ingestion/storage.py",
        ROOT / "src/tivm_core/modules/ingestion/publication_service.py",
        ROOT / "src/tivm_core/modules/ingestion/intake_service.py",
    )
    source = "\n".join(path.read_text(encoding="utf-8") for path in paths)
    tree = ast.parse(source)
    forbidden_names = {"SessionLocal", "create_engine"}
    assert forbidden_names.isdisjoint(
        {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    )
    assert not any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in {"commit", "rollback", "begin"}
        for node in ast.walk(tree)
    )
    assert "asset.assets" not in source
    assert "finding.findings" not in source
    assert "detection.observations" not in source
    assert "knowledge.vulnerabilities" not in source
    for scanner in ("Tenable", "Nessus", "Rapid7", "InsightVM", "OpenVAS", "GVM"):
        assert scanner not in source
