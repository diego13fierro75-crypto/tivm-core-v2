"""Pruebas unitarias del mapper y guardrails de publicación I4."""

import ast
import hashlib
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

from tivm_core.modules.ingestion.models import StagingRecord
from tivm_core.modules.ingestion.publication_service import (
    staging_record_to_observation_input,
)
from tivm_core.modules.vulnerability_management.models import FindingType, TechnicalSeverity

ROOT = Path(__file__).resolve().parents[1]


def _presence(value: object | None = None, *, present: bool = True) -> dict[str, object]:
    return {"state": "PRESENT", "value": value} if present else {"state": "ABSENT"}


def _record(*, informational: bool = False, references: list[dict[str, object]] | None = None):
    payload = {
        "source_system": "TIVM_JSON",
        "source_namespace": "tivm-json-v1",
        "source_record_id": _presence("record-1"),
        "source_occurrence_id": _presence("occurrence-1"),
        "plugin_namespace": _presence("TIVM"),
        "plugin_id": _presence("plugin-1"),
        "plugin_name": _presence("Plugin name"),
        "reported_title": _presence("Finding title"),
        "reported_severity": _presence("info" if informational else "high"),
        "finding_type_candidate": "INFORMATIONAL" if informational else "ACTIONABLE",
        "normalized_technical_severity_candidate": None if informational else "HIGH",
        "references": references or [],
        "observed_at": _presence("2026-08-11T12:00:00Z"),
        "source_first_seen_at": _presence(present=False),
        "source_last_seen_at": _presence(present=False),
        "evidence_payload": _presence({"safe": "evidence"}),
        "evidence_reference": _presence(present=False),
        "evidence_sha256": hashlib.sha256(b"evidence").hexdigest(),
        "mapping_version": 1,
        "parser_version": "1.0.0",
    }
    record = StagingRecord(
        tenant_id=uuid4(),
        batch_id=uuid4(),
        record_sequence=1,
        raw_locator={"row": 1},
        raw_record_sha256=hashlib.sha256(b"raw").digest(),
        normalized_contract_version=1,
        normalized_payload=payload,
        resolved_asset_id=uuid4(),
        source_record_fingerprint=hashlib.sha256(b"record").digest(),
        validation_fingerprint=hashlib.sha256(b"validation").digest(),
        resolution_fingerprint=hashlib.sha256(b"resolution").digest(),
    )
    return record


def _authority():
    return SimpleNamespace(
        artifact=SimpleNamespace(received_at=datetime(2026, 8, 11, 13, tzinfo=UTC)),
        instance=SimpleNamespace(id=uuid4(), namespace="tivm-json-v1"),
        contract=SimpleNamespace(id=uuid4()),
        source_code="TIVM_JSON",
    )


def test_mapper_actionable_with_multiple_cves_and_without_cve() -> None:
    authority = _authority()
    record = _record(
        references=[
            {
                "identifier_type": "CVE",
                "namespace": None,
                "raw_value": "CVE-2026-12345",
                "normalized_value": "CVE-2026-12345",
            },
            {
                "identifier_type": "CVE",
                "namespace": None,
                "raw_value": "CVE-2026-12346",
                "normalized_value": "CVE-2026-12346",
            },
        ]
    )
    mapped = staging_record_to_observation_input(record, authority=authority)
    assert mapped.item.normalized_finding_type is FindingType.ACTIONABLE
    assert mapped.item.normalized_technical_severity is TechnicalSeverity.HIGH
    assert [reference.value for reference in mapped.item.references] == [
        "CVE-2026-12345",
        "CVE-2026-12346",
    ]
    assert mapped.item.observed_at == datetime(2026, 8, 11, 12, tzinfo=UTC)

    without_cve = staging_record_to_observation_input(_record(), authority=authority)
    assert without_cve.item.references == ()
    assert without_cve.item.normalized_finding_type is FindingType.ACTIONABLE


def test_mapper_informational_and_unsupported_advisory_are_conservative() -> None:
    authority = _authority()
    informational = staging_record_to_observation_input(
        _record(informational=True), authority=authority
    )
    assert informational.item.normalized_finding_type is FindingType.INFORMATIONAL
    assert informational.item.normalized_technical_severity is None

    reviewed = _record()
    reviewed.normalized_payload.update(
        {
            "source_system": "PERSISTENT_PENTEST_OCCURRENCE_CSV",
            "source_namespace": "persistent-pentest-test",
            "parser_key": "persistent-pentest-occurrence-csv",
            "reported_severity": _presence("Bajo"),
            "finding_type_candidate": None,
            "normalized_technical_severity_candidate": None,
        }
    )
    reviewed_authority = _authority()
    reviewed_authority.source_code = "PERSISTENT_PENTEST_OCCURRENCE_CSV"
    reviewed_authority.instance.namespace = "persistent-pentest-test"
    actionable = staging_record_to_observation_input(
        reviewed,
        authority=reviewed_authority,
        classification_override="ACTIONABLE",
    )
    assert actionable.item.normalized_finding_type is FindingType.ACTIONABLE
    assert actionable.item.normalized_technical_severity is TechnicalSeverity.LOW
    informational_review = staging_record_to_observation_input(
        reviewed,
        authority=reviewed_authority,
        classification_override="INFORMATIONAL",
    )
    assert informational_review.item.normalized_finding_type is FindingType.INFORMATIONAL
    assert informational_review.item.normalized_technical_severity is None

    advisory = staging_record_to_observation_input(
        _record(
            references=[
                {
                    "identifier_type": "ADVISORY",
                    "namespace": "VENDOR",
                    "raw_value": "ADV-1",
                    "normalized_value": "ADV-1",
                }
            ]
        ),
        authority=authority,
    )
    assert [(item.namespace, item.value) for item in advisory.item.references] == [
        ("VENDOR", "ADV-1")
    ]
    assert advisory.quarantine_issue is None

    unsupported = staging_record_to_observation_input(
        _record(
            references=[
                {
                    "identifier_type": "ADVISORY",
                    "namespace": None,
                    "raw_value": "ADV-1",
                    "normalized_value": "ADV-1",
                }
            ]
        ),
        authority=authority,
    )
    assert unsupported.item.references == ()
    assert unsupported.quarantine_issue == "PUBLISH_REFERENCE_UNSUPPORTED"
    assert unsupported.item.quarantine_reason == "PUBLISH_REFERENCE_UNSUPPORTED"


def test_mapper_fingerprint_is_stable_and_sensitive_to_mapping_version() -> None:
    authority = _authority()
    record = _record()
    first = staging_record_to_observation_input(record, authority=authority)
    second = staging_record_to_observation_input(record, authority=authority)
    assert first.fingerprint == second.fingerprint
    record.normalized_payload = {**record.normalized_payload, "mapping_version": 2}
    changed = staging_record_to_observation_input(record, authority=authority)
    assert changed.fingerprint != first.fingerprint


def test_mapper_v2_populates_reported_cvss_without_raw_evidence() -> None:
    record = _record()
    record.normalized_contract_version = 2
    record.normalized_payload = {
        **record.normalized_payload,
        "schema_version": 2,
        "source_system": "GREENBONE_GVM_XML",
        "source_namespace": "greenbone-gvm-default",
        "cvss_version": _presence("3.1"),
        "cvss_vector": _presence("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
        "cvss_base_score": _presence(9.8),
        "cvss_source": _presence("GREENBONE_NVT"),
        "qod_value": _presence(95),
        "qod_type": _presence("remote_banner"),
        "plugin_family": _presence("SSL and TLS"),
        "solution_type": _presence("VendorFix"),
        "description_policy": "SANITIZED_INLINE",
    }
    authority = SimpleNamespace(
        artifact=SimpleNamespace(received_at=datetime(2026, 8, 11, 13, tzinfo=UTC)),
        instance=SimpleNamespace(id=uuid4(), namespace="greenbone-gvm-default"),
        contract=SimpleNamespace(id=uuid4()),
        source_code="GREENBONE_GVM_XML",
    )
    mapped = staging_record_to_observation_input(record, authority=authority)
    assert mapped.item.reported_cvss_version == "3.1"
    assert mapped.item.reported_cvss_base_score == Decimal("9.8")
    assert mapped.item.reported_cvss_source == "GREENBONE_NVT"
    assert mapped.item.evidence_payload == {"safe": "evidence"}


def test_publication_service_has_no_transaction_ownership_or_direct_canonical_dml() -> None:
    path = ROOT / "src/tivm_core/modules/ingestion/publication_service.py"
    source = path.read_text(encoding="utf-8")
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
    assert "publish_observation" in source
    for table in (
        "finding.findings",
        "finding.finding_references",
        "detection.observations",
        "knowledge.vulnerabilities",
    ):
        assert table not in source
