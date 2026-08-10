"""Guardrails estáticos y runtime para todo router HTTP productivo."""

import ast
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from fastapi.routing import APIRoute

from tivm_core.main import app
from tivm_core.modules.iam.http_tenants import (
    get_tenant_access_context,
    require_capability,
)

SOURCE_ROOT = Path(__file__).resolve().parents[1] / "src" / "tivm_core"
PUBLIC_ROUTES = {
    ("GET", "/health"),
    ("GET", "/ready"),
    ("POST", "/api/v1/auth/login"),
}
AUTH_ONLY_ROUTES = {
    ("GET", "/api/v1/auth/me"),
    ("POST", "/api/v1/auth/logout"),
    ("POST", "/api/v1/auth/password/change"),
    ("POST", "/api/v1/auth/password/remediate"),
    ("GET", "/api/v1/tenants"),
}
TENANT_ACCESS_EXCEPTION = ("GET", "/api/v1/tenants/{tenant_id}/access")
HTTP_DECORATORS = {
    "api_route",
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "head",
    "options",
    "trace",
}
FORBIDDEN_DB_METHODS = {"execute", "exec_driver_sql", "scalar", "scalars"}


def _registered_api_routes(routes: Iterable[Any]) -> Iterator[APIRoute]:
    """Recorre APIRoute y los routers diferidos de FastAPI sin usar OpenAPI."""
    for route in routes:
        if isinstance(route, APIRoute):
            yield route
        nested_router = getattr(route, "original_router", None)
        if nested_router is not None:
            yield from _registered_api_routes(nested_router.routes)


def _dependency_calls(route: APIRoute) -> Iterator[Any]:
    pending = list(route.dependant.dependencies)
    while pending:
        dependency = pending.pop()
        yield dependency.call
        pending.extend(dependency.dependencies)


def _is_router_source(tree: ast.AST) -> bool:
    router_factories = {"APIRouter"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "fastapi":
            router_factories.update(
                alias.asname or alias.name for alias in node.names if alias.name == "APIRouter"
            )
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            terminal = node.func.attr if isinstance(node.func, ast.Attribute) else None
            name = node.func.id if isinstance(node.func, ast.Name) else terminal
            if name in router_factories:
                return True
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for decorator in node.decorator_list:
                call = decorator if isinstance(decorator, ast.Call) else None
                if (
                    call
                    and isinstance(call.func, ast.Attribute)
                    and call.func.attr in HTTP_DECORATORS
                ):
                    return True
    return False


def _router_ast_violations(source: str, label: str) -> list[str]:
    tree = ast.parse(source, filename=label)
    if not _is_router_source(tree):
        return []
    violations: list[str] = []
    sqlalchemy_aliases: set[str] = set()
    imported_text_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.endswith("tenant_context"):
                    violations.append(f"{label}:{node.lineno} imports tenant_context")
                if alias.name == "sqlalchemy":
                    sqlalchemy_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module.endswith("tenant_context"):
                violations.append(f"{label}:{node.lineno} imports tenant_context")
            if module.startswith("sqlalchemy") and any(
                alias.name == "text" for alias in node.names
            ):
                imported_text_names.update(
                    alias.asname or alias.name for alias in node.names if alias.name == "text"
                )
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute):
                if node.func.attr == "set_tenant_context":
                    violations.append(f"{label}:{node.lineno} calls set_tenant_context")
                if node.func.attr in FORBIDDEN_DB_METHODS:
                    violations.append(f"{label}:{node.lineno} executes SQL directly")
                if (
                    node.func.attr == "text"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in sqlalchemy_aliases
                ):
                    violations.append(f"{label}:{node.lineno} uses sqlalchemy.text")
            elif isinstance(node.func, ast.Name):
                if node.func.id == "set_tenant_context":
                    violations.append(f"{label}:{node.lineno} calls set_tenant_context")
                if node.func.id in imported_text_names:
                    violations.append(f"{label}:{node.lineno} uses sqlalchemy.text")
        elif (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and "app.tenant_id" in "".join(node.value.lower().split())
        ):
            violations.append(f"{label}:{node.lineno} contains direct tenant GUC SQL")
    return violations


def test_runtime_route_inventory_is_complete_and_explicit() -> None:
    routes = tuple(_registered_api_routes(app.routes))
    inventory = {(method, route.path) for route in routes for method in route.methods}
    tenant_routes = {
        item for item in inventory if item[1].startswith("/api/v1/tenants/{tenant_id}/")
    }

    assert inventory == PUBLIC_ROUTES | AUTH_ONLY_ROUTES | tenant_routes
    assert TENANT_ACCESS_EXCEPTION in tenant_routes


def test_every_tenant_route_has_context_and_explicit_capability() -> None:
    routes = tuple(_registered_api_routes(app.routes))
    tenant_routes = [
        route for route in routes if route.path.startswith("/api/v1/tenants/{tenant_id}/")
    ]
    assert tenant_routes
    for route in tenant_routes:
        for method in route.methods:
            calls = tuple(_dependency_calls(route))
            assert get_tenant_access_context in calls, f"{method} {route.path} lacks tenant context"
            marked = [
                call
                for call in calls
                if getattr(call, "__tivm_capability_code__", None) is not None
            ]
            if (method, route.path) == TENANT_ACCESS_EXCEPTION:
                assert not marked
            else:
                assert len(marked) == 1, f"{method} {route.path} lacks one explicit capability"


def test_require_capability_exposes_canonical_inspection_marker() -> None:
    dependency = require_capability("tenant.roles.read")
    assert dependency.__tivm_capability_code__ == "tenant.roles.read"


def test_all_productive_router_sources_respect_http_boundary() -> None:
    discovered: list[Path] = []
    violations: list[str] = []
    for path in sorted(SOURCE_ROOT.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        if _is_router_source(tree):
            discovered.append(path)
            violations.extend(_router_ast_violations(source, str(path.relative_to(SOURCE_ROOT))))
    assert discovered
    assert not violations, "; ".join(violations)


def test_future_router_negative_cases_are_detected_outside_iam() -> None:
    cases = {
        "tenant import": (
            "from fastapi import APIRouter\nfrom x.tenant_context import y\nrouter=APIRouter()\n"
        ),
        "context call": (
            "from fastapi import APIRouter\nrouter=APIRouter()\n"
            "@router.get('/x')\ndef x(): set_tenant_context()\n"
        ),
        "guc": (
            "from fastapi import APIRouter\nrouter=APIRouter()\n"
            "@router.get('/x')\ndef x(): return 'app.tenant_id'\n"
        ),
        "execute": (
            "from fastapi import APIRouter\nrouter=APIRouter()\n"
            "@router.get('/x')\ndef x(db): db.execute('x')\n"
        ),
        "text": (
            "import sqlalchemy as sa\nfrom fastapi import APIRouter\nrouter=APIRouter()\n"
            "@router.get('/x')\ndef x(): sa.text('select 1')\n"
        ),
        "aliased router": (
            "from fastapi import APIRouter as Router\nrouter=Router()\n"
            "@router.get('/x')\ndef x(db): db.execute('x')\n"
        ),
    }
    for label, source in cases.items():
        assert _router_ast_violations(source, f"source_management/{label}.py"), label


def test_non_router_internal_service_is_outside_ast_guard() -> None:
    source = (
        "import sqlalchemy as sa\n"
        "def internal(connection): connection.execute(sa.text('select 1'))\n"
    )
    assert _router_ast_violations(source, "service.py") == []
