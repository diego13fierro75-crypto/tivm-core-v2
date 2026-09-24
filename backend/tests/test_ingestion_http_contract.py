"""Inventario HTTP I2-I4 y fronteras estáticas de Ingestion."""

import ast
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID

from fastapi.routing import APIRoute

from tivm_core.main import app
from tivm_core.modules.ingestion.http_imports import _scanner_summary

PREFIX = "/api/v1/tenants/{tenant_id}"
ROOT = Path(__file__).resolve().parents[1]


def test_scanner_report_summary_serializes_evidence_variants() -> None:
    summary = SimpleNamespace(
        import_id=UUID("00000000-0000-7000-8000-000000000001"),
        original_filename="tenable.csv",
        source_code="TENABLE_NESSUS_CSV",
        source_display_name="Tenable Nessus CSV",
        requested_by_display_name="Importer",
        status="COMPLETED",
        created_at=datetime(2026, 8, 24, tzinfo=UTC),
        completed_at=datetime(2026, 8, 24, tzinfo=UTC),
        total_records=1019,
        valid_records=1019,
        rejected_records=0,
        published_records=1019,
        quarantined_records=0,
        unresolved_records=0,
        ambiguous_records=0,
        conflict_records=0,
        cancelled_records=0,
        resolved_assets_count=3,
        severity_counts=SimpleNamespace(critical=0, high=0, medium=0, low=0, unknown=0),
        records_with_cve=710,
        records_without_cve=309,
        distinct_cve_count=552,
        sensitive_evidence_records=0,
        unsafe_url_not_promoted_count=0,
        informational_records=291,
        new_records=887,
        reobserved_records=0,
        evidence_variant_records=132,
        duplicate_records=0,
        not_processable_records=0,
        findings_published_count=887,
        act_available=True,
    )

    response = _scanner_summary(summary)

    assert response.total_records == 1019
    assert response.new_records == 887
    assert response.evidence_variant_records == 132
    assert response.findings_published_count == 887


def _routes(routes: Iterable[Any]) -> Iterator[APIRoute]:
    for route in routes:
        if isinstance(route, APIRoute):
            yield route
        nested = getattr(route, "original_router", None)
        if nested is not None:
            yield from _routes(nested.routes)


def test_quarantine_import_record_contract_is_read_only_and_capability_guarded() -> None:
    routes = {route.path: route for route in _routes(app.routes)}
    paths = {
        f"{PREFIX}/quarantine-import-records",
        f"{PREFIX}/quarantine-import-records/{{record_id}}",
        f"{PREFIX}/quarantine-import-records/{{record_id}}/evidence",
    }
    assert all(routes[path].methods == {"GET"} for path in paths)
    parameters = {
        item.name for item in routes[f"{PREFIX}/quarantine-import-records"].dependant.query_params
    }
    assert {
        "search",
        "source",
        "status",
        "received_from",
        "received_to",
        "asset_resolved",
        "import_id",
        "reason",
        "sort",
        "cursor",
        "limit",
    } <= parameters
    evidence = routes[f"{PREFIX}/quarantine-import-records/{{record_id}}/evidence"]
    marked = [
        dep.call.__tivm_capability_code__
        for dep in evidence.dependant.dependencies
        if getattr(dep.call, "__tivm_capability_code__", None)
    ]
    assert marked == ["vulnerabilities.evidence.read"]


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
        ("GET", f"{PREFIX}/imports/openvas/sources"),
        ("POST", f"{PREFIX}/imports/openvas/dry-run"),
        ("POST", f"{PREFIX}/imports/openvas/publish"),
        ("GET", f"{PREFIX}/imports/{{import_id}}/openvas"),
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
        ("GET", f"{PREFIX}/imports/{{import_id}}/classification-reviews"),
        ("PUT", f"{PREFIX}/imports/{{import_id}}/classification-reviews/{{review_id}}"),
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
