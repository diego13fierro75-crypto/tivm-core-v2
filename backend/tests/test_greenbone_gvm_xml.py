"""Pruebas unitarias del contrato y parser GREENBONE_GVM_XML v1."""

from __future__ import annotations

import ast
import hashlib
import io
from pathlib import Path

import pytest

from tivm_core.modules.ingestion.contracts import ExternalReference, FieldPresence, PresenceState
from tivm_core.modules.ingestion.evidence_sanitizer import sanitize_description
from tivm_core.modules.ingestion.fingerprints import canonical_json_bytes
from tivm_core.modules.ingestion.greenbone_gvm_xml import (
    GreenboneXmlError,
    parse_greenbone_gvm_xml_v1,
)
from tivm_core.modules.ingestion.http_imports import _preview
from tivm_core.modules.ingestion.storage import LocalArtifactStorage, UnsupportedArtifactType
from tivm_core.modules.ingestion.validation_service import validate_record_contract
from tivm_core.modules.source_management.builtin import (
    GREENBONE_GVM_XML_CONTRACT_DESCRIPTOR,
    GREENBONE_GVM_XML_CONTRACT_DESCRIPTOR_SHA256,
    GREENBONE_GVM_XML_MAPPING_DESCRIPTOR,
    GREENBONE_GVM_XML_MAPPING_DESCRIPTOR_SHA256,
)

FIXTURE = Path(__file__).parent / "fixtures" / "greenbone_gvm_minimal.xml"
ROOT = Path(__file__).resolve().parents[1]


def _parsed():
    return parse_greenbone_gvm_xml_v1(
        FIXTURE,
        source_namespace="greenbone-gvm-default",
        maximum_records=10,
    )


def _present(value: object) -> FieldPresence:
    return FieldPresence(state=PresenceState.PRESENT, value=value)


def test_catalog_descriptors_have_stable_hashes() -> None:
    assert (
        hashlib.sha256(canonical_json_bytes(GREENBONE_GVM_XML_CONTRACT_DESCRIPTOR)).digest()
        == GREENBONE_GVM_XML_CONTRACT_DESCRIPTOR_SHA256
    )
    assert (
        hashlib.sha256(canonical_json_bytes(GREENBONE_GVM_XML_MAPPING_DESCRIPTOR)).digest()
        == GREENBONE_GVM_XML_MAPPING_DESCRIPTOR_SHA256
    )


def test_parser_uses_only_direct_results_and_preserves_structured_fields() -> None:
    envelope = _parsed()
    assert len(envelope.records) == 2
    assert envelope.metrics.total_result_nodes == 2
    assert envelope.metrics.result_count_full == 1841
    assert envelope.metrics.result_count_filtered == 2
    assert envelope.metrics.vulns_count_reported == 951
    assert envelope.metrics.detection_details_records == 1

    first = envelope.records[0].normalized
    assert first is not None
    assert first.source_record_id.value == "33333333-3333-4333-8333-333333333333"
    assert first.source_occurrence_id.value == first.source_record_id.value
    assert first.source_asset_id.value == "44444444-4444-4444-8444-444444444444"
    assert first.observed_asset_identifiers[0].identifier_type == "IP_ADDRESS"
    assert first.plugin_id.value == "1.3.6.1.4.1.25623.1.0.100001"
    assert first.qod_value.value == 95
    assert first.cvss_version.value == "3.1"
    assert first.cvss_base_score.value == 9.8
    assert len(first.detection_details) == 1
    assert {item.namespace for item in first.references} == {"CVE", "OSVDB", "URL"}
    serialized = str(validate_record_contract(first).normalized_payload)
    assert "REDACTED_CREDENTIAL_EVIDENCE" not in serialized

    second = envelope.records[1].normalized
    assert second is not None
    assert second.finding_type_candidate == "INFORMATIONAL"
    assert second.normalized_technical_severity_candidate is None
    assert second.description_policy == "EMPTY"


def test_v2_dispatcher_accepts_fixture_and_warns_low_qod() -> None:
    records = [item.normalized for item in _parsed().records]
    results = [validate_record_contract(item) for item in records if item is not None]
    assert all(result.valid for result in results)
    assert "QOD_BELOW_THRESHOLD" in {issue.code for issue in results[1].issues}
    assert all(result.normalized_payload["schema_version"] == 2 for result in results)


def test_greenbone_web_resource_context_is_stable_distinct_and_non_reversible(
    tmp_path: Path,
) -> None:
    base = FIXTURE.read_text(encoding="utf-8")
    original = "A synthetic adverse condition was detected."

    def parsed_context(name: str, description: str) -> tuple[dict[str, object], str]:
        path = tmp_path / f"{name}.xml"
        path.write_text(base.replace(original, description), encoding="utf-8")
        record = (
            parse_greenbone_gvm_xml_v1(
                path,
                source_namespace="greenbone-gvm-default",
                maximum_records=10,
            )
            .records[0]
            .normalized
        )
        assert record is not None and record.affected_resource_context is not None
        payload = validate_record_contract(record).normalized_payload
        context = payload["affected_resource_context"]
        assert isinstance(context, dict)
        return context, repr(payload)

    resource_a = "http://192.168.50.10/admin/login"
    same_set_a, serialized_a = parsed_context(
        "same-a",
        f"Affected resources: {resource_a}\n{resource_a}",
    )
    same_set_b, _ = parsed_context(
        "same-b",
        "Affected resources: HTTP://192.168.50.10:80/admin/login",
    )
    different_set, serialized_b = parsed_context(
        "different",
        "Affected resource: http://192.168.50.10/admin/console",
    )
    ordered_set, _ = parsed_context(
        "ordered",
        "Affected resources: http://192.168.50.10/b\nhttp://192.168.50.10/a",
    )
    reversed_set, _ = parsed_context(
        "reversed",
        "Affected resources: http://192.168.50.10/a\nhttp://192.168.50.10/b",
    )

    assert same_set_a["resource_count"] == 1
    assert same_set_a["fingerprint_sha256"] == same_set_b["fingerprint_sha256"]
    assert same_set_a["fingerprint_sha256"] != different_set["fingerprint_sha256"]
    assert ordered_set["resource_count"] == 2
    assert ordered_set["fingerprint_sha256"] == reversed_set["fingerprint_sha256"]
    assert resource_a not in serialized_a
    assert "/admin/console" not in serialized_b


def test_duplicate_result_ids_reject_every_ambiguous_occurrence(tmp_path: Path) -> None:
    xml = FIXTURE.read_text(encoding="utf-8").replace(
        "55555555-5555-4555-8555-555555555555",
        "33333333-3333-4333-8333-333333333333",
    )
    path = tmp_path / "duplicates.xml"
    path.write_text(xml, encoding="utf-8")
    envelope = parse_greenbone_gvm_xml_v1(
        path,
        source_namespace="greenbone-gvm-default",
        maximum_records=10,
    )
    assert envelope.metrics.duplicate_result_ids == 1
    assert envelope.metrics.valid_parser_records == 0
    assert all(record.normalized is None for record in envelope.records)
    assert all(
        "DUPLICATE_RESULT_ID" in {issue.code for issue in record.issues}
        for record in envelope.records
    )


def test_gmp_22_minor_warns_major_rejects_and_absent_is_structural_warning(
    tmp_path: Path,
) -> None:
    xml = FIXTURE.read_text(encoding="utf-8")
    minor_path = tmp_path / "minor.xml"
    minor_path.write_text(xml.replace("22.7", "22.9"), encoding="utf-8")
    minor = parse_greenbone_gvm_xml_v1(
        minor_path,
        source_namespace="greenbone-gvm-default",
        maximum_records=10,
    )
    assert "UNVALIDATED_GMP_MINOR" in {issue.code for issue in minor.issues}

    absent_path = tmp_path / "absent.xml"
    absent_path.write_text(xml.replace("<gmp><version>22.7</version></gmp>", ""), encoding="utf-8")
    absent = parse_greenbone_gvm_xml_v1(
        absent_path,
        source_namespace="greenbone-gvm-default",
        maximum_records=10,
    )
    assert "GMP_VERSION_ABSENT" in {issue.code for issue in absent.issues}

    major_path = tmp_path / "major.xml"
    major_path.write_text(xml.replace("22.7", "23.0"), encoding="utf-8")
    with pytest.raises(GreenboneXmlError) as caught:
        parse_greenbone_gvm_xml_v1(
            major_path,
            source_namespace="greenbone-gvm-default",
            maximum_records=10,
        )
    assert caught.value.code == "UNSUPPORTED_GMP_MAJOR"


def test_equal_priority_cvss_vectors_are_preserved_as_ambiguous_metadata(
    tmp_path: Path,
) -> None:
    xml = FIXTURE.read_text(encoding="utf-8")
    extra = """
            <severity type="cvss_base_v3">
              <origin><name>GREENBONE_NVT</name></origin>
              <score>8.8</score>
              <value>CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H</value>
            </severity>"""
    xml = xml.replace("          </severities>", f"{extra}\n          </severities>", 1)
    path = tmp_path / "ambiguous-cvss.xml"
    path.write_text(xml, encoding="utf-8")
    first = parse_greenbone_gvm_xml_v1(
        path,
        source_namespace="greenbone-gvm-default",
        maximum_records=10,
    ).records[0]
    assert first.normalized is not None
    assert first.normalized.cvss_vector.state == PresenceState.ABSENT
    assert "AMBIGUOUS_CVSS_VECTOR" in {issue.code for issue in first.issues}


@pytest.mark.parametrize(
    "payload",
    (
        b'<!DOCTYPE report SYSTEM "file:///synthetic"><report/>',
        b'<!ENTITY synthetic SYSTEM "file:///synthetic"><report/>',
        b'<report xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="x"/></report>',
    ),
)
def test_parser_rejects_dtd_entity_and_xinclude(tmp_path: Path, payload: bytes) -> None:
    path = tmp_path / "unsafe.xml"
    path.write_bytes(payload)
    with pytest.raises(GreenboneXmlError) as caught:
        parse_greenbone_gvm_xml_v1(
            path,
            source_namespace="greenbone-gvm-default",
            maximum_records=10,
        )
    assert caught.value.code == "UNSAFE_XML_CONSTRUCT"
    assert "synthetic" not in caught.value.safe_message.lower()


def test_storage_enforces_selected_contract_content_boundary(tmp_path: Path) -> None:
    xml = FIXTURE.read_bytes()
    storage = LocalArtifactStorage(tmp_path / "private", maximum_bytes=len(xml) + 10)
    staged = storage.stage(
        io.BytesIO(xml),
        declared_media_type="application/xml",
        original_filename="report.xml",
        format_kind="XML",
    )
    assert staged.detected_media_type == "application/xml"
    storage.discard(staged)
    with pytest.raises(UnsupportedArtifactType):
        storage.stage(
            io.BytesIO(xml),
            declared_media_type="application/xml",
            original_filename="report.xml",
        )
    with pytest.raises(UnsupportedArtifactType):
        storage.stage(
            io.BytesIO(b'{"format":"TIVM_JSON"}'),
            declared_media_type="application/json",
            original_filename="payload.json",
            format_kind="XML",
        )


def test_cvss_versions_mismatch_and_solution_types() -> None:
    base = _parsed().records[0].normalized
    assert base is not None
    for version, vector in (
        ("2.0", "AV:N/AC:L/Au:N/C:C/I:C/A:C"),
        ("3.0", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
        ("3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    ):
        record = base.model_copy(
            update={"cvss_version": _present(version), "cvss_vector": _present(vector)}
        )
        assert validate_record_contract(record).valid
    mismatch = base.model_copy(
        update={
            "cvss_version": _present("2.0"),
            "cvss_vector": _present("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
        }
    )
    result = validate_record_contract(mismatch)
    assert not result.valid
    assert "CVSS_VERSION_MISMATCH" in {issue.code for issue in result.issues}

    for solution_type in ("VendorFix", "Mitigation", "Workaround", "WillNotFix"):
        record = base.model_copy(update={"solution_type": _present(solution_type)})
        assert validate_record_contract(record).valid
    unknown = base.model_copy(update={"solution_type": _present("FutureDisposition")})
    unknown_result = validate_record_contract(unknown)
    assert unknown_result.valid
    assert "UNKNOWN_SOLUTION_TYPE" in {issue.code for issue in unknown_result.issues}


def test_reference_overflow_is_deterministic_and_bounded() -> None:
    base = _parsed().records[0].normalized
    assert base is not None
    references = tuple(
        ExternalReference(
            identifier_type="ADVISORY",
            namespace="OSVDB",
            value=f"OSVDB-{index:04d}",
        )
        for index in range(129)
    )
    overflow = validate_record_contract(base.model_copy(update={"references": references}))
    assert overflow.valid
    assert len(overflow.normalized_payload["references"]) == 128
    assert "REFERENCE_PROMOTION_OVERFLOW" in {issue.code for issue in overflow.issues}

    too_many = references + tuple(
        ExternalReference(
            identifier_type="ADVISORY",
            namespace="OSVDB",
            value=f"OSVDB-X-{index:04d}",
        )
        for index in range(384)
    )
    rejected = validate_record_contract(base.model_copy(update={"references": too_many}))
    assert not rejected.valid
    assert "REFERENCE_LIMIT_EXCEEDED" in {issue.code for issue in rejected.issues}


def test_empty_long_and_sensitive_description_policies() -> None:
    empty = sanitize_description("")
    assert empty.policy == "EMPTY"
    long = sanitize_description("a" * 5_000)
    assert long.policy == "SANITIZED_TRUNCATED"
    assert len(long.value) <= 4_096
    artifact_only = sanitize_description("a" * 17_000)
    assert artifact_only.policy == "ARTIFACT_ONLY"
    assert artifact_only.value == ""
    sensitive = sanitize_description(
        "Username: synthetic-user\nPassword: synthetic-secret\nCommand output: omitted"
    )
    assert sensitive.flags.credentials
    assert sensitive.flags.command_output
    assert "synthetic-user" not in sensitive.value
    assert "synthetic-secret" not in sensitive.value


def test_v2_preview_is_an_explicit_safe_projection() -> None:
    normalized = _parsed().records[0].normalized
    assert normalized is not None
    payload = validate_record_contract(normalized).normalized_payload
    preview = _preview(payload)
    assert preview["sensitive_evidence"] is False
    assert preview["cves"] == ["CVE-2026-10001"]
    for forbidden in (
        "evidence_payload",
        "evidence_summary_sanitized",
        "evidence_locator",
        "detection_details",
        "solution",
        "scanner_metadata",
        "references",
    ):
        assert forbidden not in preview


def test_adapter_owns_no_transaction_network_or_canonical_dml() -> None:
    paths = (
        ROOT / "src/tivm_core/modules/ingestion/greenbone_gvm_xml.py",
        ROOT / "src/tivm_core/modules/ingestion/greenbone_import_service.py",
        ROOT / "src/tivm_core/modules/ingestion/evidence_sanitizer.py",
        ROOT / "src/tivm_core/modules/ingestion/validation_v2.py",
    )
    source = "\n".join(path.read_text(encoding="utf-8") for path in paths)
    tree = ast.parse(source)
    assert {"SessionLocal", "create_engine"}.isdisjoint(
        {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    )
    assert not any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in {"commit", "rollback", "begin"}
        for node in ast.walk(tree)
    )
    assert "requests." not in source
    for table in (
        "asset.assets",
        "finding.findings",
        "detection.observations",
        "knowledge.vulnerabilities",
    ):
        assert table not in source
