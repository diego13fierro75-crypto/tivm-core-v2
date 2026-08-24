"""Contrato HTTP focal para metadata, generación y descarga protegida del Acta v2."""

from collections.abc import Iterable, Iterator
from typing import Any

from fastapi.routing import APIRoute

from tivm_core.main import app

PREFIX = "/api/v1/tenants/{tenant_id}/imports/{import_id}/act"


def _routes(routes: Iterable[Any]) -> Iterator[APIRoute]:
    for route in routes:
        if isinstance(route, APIRoute):
            yield route
        nested = getattr(route, "original_router", None)
        if nested is not None:
            yield from _routes(nested.routes)


def test_import_act_routes_reuse_exact_import_capabilities() -> None:
    expected = {
        ("POST", PREFIX): "imports.publish",
        ("GET", PREFIX): "imports.read",
        ("GET", f"{PREFIX}/download"): "imports.original.download",
    }
    routes = tuple(_routes(app.routes))
    for (method, path), capability in expected.items():
        route = next(item for item in routes if item.path == path and method in item.methods)
        marked = [
            dependency.call
            for dependency in route.dependant.dependencies
            if getattr(dependency.call, "__tivm_capability_code__", None) is not None
        ]
        assert [item.__tivm_capability_code__ for item in marked] == [capability]

    schema = app.openapi()["paths"]
    post_parameters = {(item["name"], item["in"]) for item in schema[PREFIX]["post"]["parameters"]}
    assert ("X-Correlation-ID", "header") in post_parameters
