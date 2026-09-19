"""Pruebas focalizadas del adaptador Tenable/Nessus CSV v1."""

from __future__ import annotations

import csv
import hashlib
import io
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.artifact_detection import detect_artifact
from tivm_core.modules.ingestion.fingerprints import canonical_json_bytes
from tivm_core.modules.ingestion.profiling import profile_csv
from tivm_core.modules.ingestion.tenable_nessus_csv import (
    parse_tenable_nessus_csv_v1_content,
)
from tivm_core.modules.ingestion.validation_service import validate_record_contract
from tivm_core.modules.source_management.builtin import (
    TENABLE_NESSUS_CSV_CONTRACT_DESCRIPTOR,
    TENABLE_NESSUS_CSV_CONTRACT_DESCRIPTOR_SHA256,
    TENABLE_NESSUS_CSV_MAPPING_DESCRIPTOR,
    TENABLE_NESSUS_CSV_MAPPING_DESCRIPTOR_SHA256,
    TENABLE_NESSUS_CSV_SOURCE_CONTRACT_ID,
)
from tivm_core.modules.vulnerability_management.identifiers import VulnerabilityIdentifierType
from tivm_core.modules.vulnerability_management.models import FindingType
from tivm_core.modules.vulnerability_management.service import (
    ObservationInput,
    ReferenceInput,
    SourceIdentityContextInput,
    historical_identity_key,
    historical_identity_version,
)

HEADER = (
    "Plugin ID",
    "CVE",
    "Risk",
    "Host",
    "Protocol",
    "Port",
    "Name",
    "Synopsis",
    "Description",
    "Solution",
    "Plugin Output",
    "Risk Factor",
)


def _csv(*rows: dict[str, str], encoding: str = "utf-8") -> bytes:
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=HEADER, lineterminator="\r\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({name: row.get(name, "") for name in HEADER})
    return stream.getvalue().encode(encoding)


def _row(**overrides: str) -> dict[str, str]:
    row = {
        "Plugin ID": "209652",
        "CVE": "CVE-2024-38819",
        "Risk": "High",
        "Host": "host-a.example.test",
        "Protocol": "tcp",
        "Port": "0",
        "Name": "Synthetic Tenable finding",
        "Synopsis": "A bounded synopsis.",
        "Description": "A bounded description.",
        "Solution": "Apply the vendor fix.",
        "Plugin Output": ("Path : /opt/private/a\nInstalled version : 1.0\nFixed version : 2.0"),
        "Risk Factor": "Medium",
    }
    row.update(overrides)
    return row


def _parse(content: bytes):
    return parse_tenable_nessus_csv_v1_content(
        content, source_namespace="tenable-test", maximum_records=100
    )


def _present(field: object) -> object | None:
    return getattr(field, "value", None) if getattr(field, "state", None) == "PRESENT" else None


def _identity(record: object) -> tuple[object, ...]:
    cves = tuple(reference.value for reference in record.references)
    return (
        _present(record.source_asset_id),
        _present(record.plugin_id),
        cves,
        _present(record.service_context.protocol),
        _present(record.service_context.port),
    )


def test_catalog_descriptors_are_stable() -> None:
    assert (
        hashlib.sha256(canonical_json_bytes(TENABLE_NESSUS_CSV_CONTRACT_DESCRIPTOR)).digest()
        == TENABLE_NESSUS_CSV_CONTRACT_DESCRIPTOR_SHA256
    )
    assert (
        hashlib.sha256(canonical_json_bytes(TENABLE_NESSUS_CSV_MAPPING_DESCRIPTOR)).digest()
        == TENABLE_NESSUS_CSV_MAPPING_DESCRIPTOR_SHA256
    )


def test_signature_cp1252_and_multiline_profile_are_exact(tmp_path: Path) -> None:
    content = _csv(_row(Name="Detección Café"), encoding="cp1252")
    path = tmp_path / "nessus.csv"
    path.write_bytes(content)
    detection = detect_artifact(path, path.name)
    profile = profile_csv(content)

    assert detection.outcome == "KNOWN_CONTRACT"
    assert detection.source_contract_id == TENABLE_NESSUS_CSV_SOURCE_CONTRACT_ID
    assert detection.warnings == ("CSV_ENCODING_WINDOWS-1252",)
    assert profile.record_count == 1
    assert len(profile.fields) == len(HEADER)
    assert profile.summary["encoding"] == "WINDOWS-1252"


def test_same_identity_and_path_deduplicates_evidence_safely() -> None:
    envelope = _parse(_csv(_row(), _row()))
    first, second = (item.normalized for item in envelope.records)
    assert first is not None and second is not None
    assert _identity(first) == _identity(second)
    assert first.evidence_sha256 == second.evidence_sha256


def test_port_zero_is_not_applicable_and_raw_zero_is_preserved() -> None:
    envelope = _parse(_csv(_row(Port="0", Protocol="tcp")))
    record = envelope.records[0].normalized
    assert record is not None
    assert record.service_context.port.state == "NOT_APPLICABLE"
    assert record.service_context.port.value is None
    assert record.service_context.protocol.state == "PRESENT"
    assert record.service_context.protocol.value == "tcp"
    assert record.evidence_payload.value["source_port_raw"] == "0"
    assert validate_record_contract(record).valid


def test_different_paths_aggregate_under_one_identity_without_exposing_path() -> None:
    path_a = "/opt/private/a"
    path_b = "/opt/private/b"
    envelope = _parse(
        _csv(
            _row(**{"Plugin Output": f"Path : {path_a}\nInstalled version : 1\nFixed version : 2"}),
            _row(**{"Plugin Output": f"Path : {path_b}\nInstalled version : 1\nFixed version : 2"}),
        )
    )
    first, second = (item.normalized for item in envelope.records)
    assert first is not None and second is not None
    assert _identity(first) == _identity(second)
    assert first.evidence_sha256 != second.evidence_sha256
    first_resource = first.evidence_payload.value["affected_resource"]
    second_resource = second.evidence_payload.value["affected_resource"]
    assert first_resource["fingerprint_sha256"] != second_resource["fingerprint_sha256"]
    serialized = repr((first.evidence_payload.value, second.evidence_payload.value))
    assert path_a not in serialized and path_b not in serialized


def test_asset_and_cve_are_distinct_identity_components() -> None:
    envelope = _parse(
        _csv(
            _row(),
            _row(Host="host-b.example.test"),
            _row(CVE="CVE-2025-0001"),
        )
    )
    records = [item.normalized for item in envelope.records]
    assert all(record is not None for record in records)
    assert len({_identity(record) for record in records}) == 3


def test_tenable_historical_identity_uses_cve_but_not_classification() -> None:
    tenant_id = uuid4()
    access = TenantAccessContext(
        principal_id=uuid4(),
        tenant_id=tenant_id,
        tenant_slug="tenable-test",
        tenant_display_name="Tenable test",
        membership_id=uuid4(),
        authorization_version=1,
        capability_codes=frozenset(),
    )
    cve = ReferenceInput(VulnerabilityIdentifierType.CVE, "CVE", "CVE-2024-38819")
    context = SourceIdentityContextInput(
        policy_key="TENABLE_PLUGIN_CVE_PORT_V1",
        normalization_version=1,
        references=(cve,),
        evidence_aggregation="WITHIN_FINDING",
    )
    item = ObservationInput(
        asset_id=uuid4(),
        source_system="TENABLE_NESSUS_CSV",
        source_namespace="tenable-test",
        source_record_id=None,
        source_record_fingerprint=None,
        source_occurrence_id=None,
        plugin_namespace="TENABLE_NESSUS_PLUGIN",
        plugin_id="209652",
        reported_title="Synthetic",
        reported_classification="High",
        normalized_finding_type=FindingType.ACTIONABLE,
        reported_severity="Medium",
        normalized_technical_severity=None,
        reported_cvss_version=None,
        reported_cvss_vector=None,
        reported_cvss_base_score=None,
        reported_cvss_source=None,
        source_first_seen_at=None,
        source_last_seen_at=None,
        observed_at=None,
        received_at=datetime(2026, 8, 24, tzinfo=UTC),
        evidence_payload=None,
        evidence_reference="tenable-csv:row:1",
        evidence_sha256=b"a" * 32,
        references=(cve,),
        service_port=0,
        service_protocol="tcp",
        source_identity_context=context,
        source_instance_id=uuid4(),
    )
    informational = replace(item, normalized_finding_type=FindingType.INFORMATIONAL)
    another_cve = ReferenceInput(VulnerabilityIdentifierType.CVE, "CVE", "CVE-2025-0001")
    changed_cve = replace(
        item,
        source_identity_context=replace(context, references=(another_cve,)),
        references=(another_cve,),
    )

    assert historical_identity_version(item) == 4
    assert historical_identity_key(access, item) == historical_identity_key(access, informational)
    assert historical_identity_key(access, item) != historical_identity_key(access, changed_cve)


def test_without_cve_is_preserved_and_classified_from_risk_not_cve() -> None:
    envelope = _parse(
        _csv(
            _row(CVE="", Risk="None", **{"Risk Factor": "None"}),
            _row(CVE="", Risk="Medium", **{"Risk Factor": "Medium"}),
            _row(CVE="", Risk="None", **{"Risk Factor": "Medium"}),
        )
    )
    informational, actionable, unresolved = (item.normalized for item in envelope.records)
    assert informational is not None and actionable is not None and unresolved is not None
    assert informational.references == ()
    assert informational.finding_type_candidate == "INFORMATIONAL"
    assert informational.normalized_technical_severity_candidate is None
    assert actionable.references == ()
    assert actionable.finding_type_candidate == "ACTIONABLE"
    assert actionable.normalized_technical_severity_candidate == "MEDIUM"
    assert actionable.evidence_payload.value["risk"] == "Medium"
    assert actionable.evidence_payload.value["risk_factor"] == "Medium"
    assert unresolved.finding_type_candidate is None
    assert [issue.code for issue in envelope.records[2].issues] == [
        "TENABLE_CLASSIFICATION_UNRESOLVED"
    ]
    assert validate_record_contract(informational).valid
    assert validate_record_contract(actionable).valid
