"""Casos focalizados de la DSL cerrada para JSON/XML genéricos."""

import pytest
from pydantic import ValidationError

from tivm_core.modules.ingestion.tenant_mapping import (
    MappingDescriptorV1,
    extract_generic_records,
    map_generic_records,
)


def test_generic_json_uses_exact_record_and_source_paths() -> None:
    descriptor = MappingDescriptorV1.model_validate(
        {
            "dsl_version": 1,
            "record_path": "$.findings[]",
            "rules": [
                {
                    "source": "$.findings[].oid",
                    "target": "plugin_id",
                    "required": True,
                    "transforms": [{"op": "trim"}],
                },
                {
                    "source": "$.findings[].ip",
                    "target": "asset_ip",
                    "required": True,
                    "transforms": [{"op": "trim"}, {"op": "ip"}],
                },
            ],
        }
    )
    records = extract_generic_records(
        b'{"findings":[{"oid":"one","ip":"192.0.2.1"},{"oid":"two","ip":"192.0.2.2"}]}',
        format_kind="JSON",
        profile_summary={},
        descriptor=descriptor,
    )
    mapped = map_generic_records(
        records,
        descriptor=descriptor,
        normalized_schema_version=1,
        source_system="GENERIC_FILE",
        source_namespace="scanner-a",
        mapping_version=1,
    )
    assert len(mapped) == 2
    assert all(item.normalized is not None for item in mapped)
    assert mapped[0].normalized is not None
    assert mapped[0].normalized.plugin_id.value == "one"


def test_generic_xml_supports_namespace_aware_paths_and_attributes() -> None:
    root = "/{urn:scanner}report"
    record_path = f"{root}/{{urn:scanner}}result"
    descriptor = MappingDescriptorV1.model_validate(
        {
            "dsl_version": 1,
            "record_path": record_path,
            "rules": [
                {
                    "source": f"{record_path}/@oid",
                    "target": "plugin_id",
                    "required": True,
                    "transforms": [{"op": "trim"}],
                },
                {
                    "source": f"{record_path}/{{urn:scanner}}host/#text",
                    "target": "asset_ip",
                    "required": True,
                    "transforms": [{"op": "trim"}, {"op": "ip"}],
                },
            ],
        }
    )
    records = extract_generic_records(
        b'<report xmlns="urn:scanner"><result oid="oid-1">'
        b"<host>192.0.2.10</host></result></report>",
        format_kind="XML",
        profile_summary={},
        descriptor=descriptor,
    )
    mapped = map_generic_records(
        records,
        descriptor=descriptor,
        normalized_schema_version=1,
        source_system="GENERIC_FILE",
        source_namespace="scanner-a",
        mapping_version=1,
    )
    assert len(mapped) == 1
    assert mapped[0].normalized is not None
    assert mapped[0].normalized.plugin_id.value == "oid-1"


def test_mapping_dsl_rejects_executable_or_free_form_operations() -> None:
    with pytest.raises(ValidationError):
        MappingDescriptorV1.model_validate(
            {
                "dsl_version": 1,
                "rules": [
                    {
                        "source": "$[1]",
                        "target": "plugin_id",
                        "transforms": [{"op": "eval", "expression": "value"}],
                    },
                    {"source": "$[2]", "target": "asset_ip", "transforms": []},
                ],
            }
        )
