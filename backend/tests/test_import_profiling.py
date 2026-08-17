"""Profiling puro, determinista y sin persistir contenido fuente."""

import pytest

from tivm_core.modules.ingestion.profiling import (
    MAX_CELL_CHARACTERS,
    MAX_RECORDS,
    ProfilingError,
    profile_artifact,
    profile_csv,
    profile_json,
    profile_xml,
)


def _field(document, source_name: str):
    return next(item for item in document.fields if item.source_name == source_name)


def _path(document, field_path: str):
    return next(item for item in document.fields if item.field_path == field_path)


def test_csv_profiles_exact_absence_categories_types_and_width_issues() -> None:
    document = profile_csv(
        b"severity,port,note,optional\n"
        b"High,443,N/A,\n"
        b"Low,not-a-port, Missing,Unknown\n"
        b"Medium,80,null\n"
        b"Critical,22,None,extra,ignored\n"
        b"High,8080,,\n"
    )

    assert document.record_count == 5
    assert document.summary == {
        "encoding": "UTF-8",
        "delimiter": ",",
        "column_count": 4,
        "record_count": 5,
    }
    assert _field(document, "severity").safe_examples == (
        "High",
        "Low",
        "Medium",
    )
    port = _field(document, "port")
    assert port.inferred_type == "INTEGER"
    assert port.invalid_count == 1
    note = _field(document, "note")
    assert note.not_applicable_count == 1
    assert note.missing_count == 1
    assert note.textual_null_count == 1
    assert note.none_count == 1
    assert note.empty_count == 1
    optional = _field(document, "optional")
    assert optional.empty_count == 2
    assert optional.unknown_count == 1
    assert optional.missing_count == 1
    assert {issue.code for issue in document.issues} == {
        "CSV_ROW_TOO_SHORT",
        "CSV_ROW_TOO_LONG",
    }


def test_csv_examples_are_allowlisted_by_both_column_and_value() -> None:
    document = profile_csv(
        b"password,hostname,severity,protocol,port,cve,cvss,qod\n"
        b"do-not-retain,internal.example,token-value,tcp,443,CVE-2026-1234,9.8,95\n"
    )

    assert _field(document, "password").safe_examples == ()
    assert _field(document, "hostname").safe_examples == ()
    assert _field(document, "severity").safe_examples == ()
    assert _field(document, "protocol").safe_examples == ("tcp",)
    assert _field(document, "port").safe_examples == ("443",)
    assert _field(document, "cve").safe_examples == ("CVE-2026-1234",)
    assert _field(document, "cvss").safe_examples == ("9.8",)
    assert _field(document, "qod").safe_examples == ("95",)


@pytest.mark.parametrize(
    ("content", "code"),
    (
        (b"name\nvalue\n", "CSV_DELIMITER_NOT_DETECTED"),
        (b"a,b;c\n1,2;3\n", "CSV_DELIMITER_AMBIGUOUS"),
        (b"a,a\n1,2\n", None),
        (
            "a,b\n\N{LATIN SMALL LETTER N WITH TILDE},2\n".encode("latin-1"),
            "CSV_ENCODING_NOT_SUPPORTED",
        ),
    ),
)
def test_csv_detection_and_encoding_fail_safely(content: bytes, code: str | None) -> None:
    if code is None:
        document = profile_csv(content)
        assert [issue.code for issue in document.issues] == ["CSV_DUPLICATE_COLUMNS"]
        return
    with pytest.raises(ProfilingError) as raised:
        profile_csv(content)
    assert raised.value.code == code


def test_profile_value_limit_applies_to_structural_formats() -> None:
    oversized = "x" * (MAX_CELL_CHARACTERS + 1)
    with pytest.raises(ProfilingError) as json_error:
        profile_json((f'{{"value":"{oversized}"}}').encode(), known_tivm=False)
    assert json_error.value.code == "PROFILE_VALUE_LIMIT_EXCEEDED"

    with pytest.raises(ProfilingError) as xml_error:
        profile_xml((f"<root>{oversized}</root>").encode(), known_greenbone=False)
    assert xml_error.value.code == "PROFILE_VALUE_LIMIT_EXCEEDED"


def test_csv_record_limit_stops_processing_at_the_approved_boundary() -> None:
    content = b"a,b\n" + b"1,2\n" * (MAX_RECORDS + 1)
    with pytest.raises(ProfilingError) as raised:
        profile_csv(content)
    assert raised.value.code == "CSV_RECORD_LIMIT_EXCEEDED"


def test_generic_json_profiles_array_paths_types_cardinality_without_examples() -> None:
    document = profile_json(
        b'{"items":[{"name":"alpha","score":1},{"name":null,"score":2}],"empty":""}',
        known_tivm=False,
    )

    assert _path(document, "$.items").min_cardinality == 2
    assert _path(document, "$.items[].name").null_count == 1
    assert _path(document, "$.empty").empty_count == 1
    assert all(not item.safe_examples for item in document.fields)
    assert [item.field_path for item in document.fields] == sorted(
        item.field_path for item in document.fields
    )


def test_known_tivm_json_marks_missing_contract_paths_as_required() -> None:
    document = profile_json(b'{"format":"TIVM","records":[{}]}', known_tivm=True)

    version = _path(document, "$.version")
    evidence_hash = _path(document, "$.records[].evidence.sha256")
    assert version.requiredness == "REQUIRED" and version.missing_count == 1
    assert evidence_hash.requiredness == "REQUIRED" and evidence_hash.missing_count == 1


def test_generic_xml_is_namespace_aware_and_never_retains_examples() -> None:
    document = profile_xml(
        b'<r xmlns="urn:test"><item status="high">safe-looking text</item></r>',
        known_greenbone=False,
    )

    assert _path(document, "/{urn:test}r/{urn:test}item/@status").field_kind == "ATTRIBUTE"
    assert _path(document, "/{urn:test}r/{urn:test}item/#text").field_kind == "TEXT"
    assert all(not item.safe_examples for item in document.fields)


@pytest.mark.parametrize(
    "content",
    (
        b'<!DOCTYPE root [<!ENTITY x "unsafe">]><root>&x;</root>',
        b'<root xmlns:x="http://www.w3.org/2001/XInclude"><x:include href="a"/></root>',
    ),
)
def test_xml_rejects_external_constructs_before_parsing(content: bytes) -> None:
    with pytest.raises(ProfilingError) as raised:
        profile_xml(content, known_greenbone=False)
    assert raised.value.code == "UNSAFE_XML_CONSTRUCT"


def test_known_greenbone_profiles_result_identity_and_missing_required_fields() -> None:
    document = profile_xml(
        b"<report><results><result id='r1'><host>192.0.2.1</host><nvt/></result>"
        b"<result><nvt oid='1.2.3'/></result></results></report>",
        known_greenbone=True,
    )

    assert document.record_count == 2
    result_path = "/report/results/result"
    assert _path(document, f"{result_path}/@id").missing_count == 1
    assert _path(document, f"{result_path}/host/#text").missing_count == 1
    assert _path(document, f"{result_path}/nvt/@oid").missing_count == 1


def test_xlsx_profiling_remains_explicitly_disabled() -> None:
    with pytest.raises(ProfilingError) as raised:
        profile_artifact(b"PK", format_kind="XLSX", profile_key=None)
    assert raised.value.code == "XLSX_PROFILING_NOT_ENABLED"
