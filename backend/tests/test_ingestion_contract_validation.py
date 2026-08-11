"""Contrato normalizado v1 y validation engine, sin parser real."""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from tivm_core.modules.ingestion.contracts import (
    ExternalReference,
    FieldPresence,
    FindingTypeCandidate,
    NormalizedRecordV1,
    PresenceState,
    TechnicalSeverityCandidate,
)
from tivm_core.modules.ingestion.validation import validate_normalized_record


def present(value: object) -> FieldPresence:
    return FieldPresence(state=PresenceState.PRESENT, value=value)


def valid_record(**overrides: object) -> NormalizedRecordV1:
    values: dict[str, object] = {
        "source_system": "CONTROLLED_FILE",
        "source_namespace": "tenant-source",
        "source_record_id": present("record-1"),
        "source_occurrence_id": present("occurrence-1"),
        "source_asset_id": FieldPresence(state=PresenceState.ABSENT),
        "observed_at": present(datetime(2026, 8, 11, 12, tzinfo=UTC)),
        "plugin_namespace": present("controlled"),
        "plugin_id": present("plugin-1"),
        "reported_title": present("Finding title"),
        "reported_severity": present("scanner-high"),
        "normalized_technical_severity_candidate": TechnicalSeverityCandidate.HIGH,
        "finding_type_candidate": FindingTypeCandidate.ACTIONABLE,
        "references": (ExternalReference(identifier_type="CVE", value="cve-2026-12345"),),
        "evidence_payload": present({"proof": "synthetic"}),
        "evidence_sha256": b"e" * 32,
        "raw_locator": {"record": 1},
        "parser_key": "controlled-v1",
        "parser_version": "1.0.0",
        "mapping_version": 1,
        "normalized_contract_version": 1,
    }
    values.update(overrides)
    return NormalizedRecordV1(**values)


@pytest.mark.parametrize("value", [False, 0])
def test_present_preserves_false_and_zero(value: object) -> None:
    field = present(value)
    assert field.state == PresenceState.PRESENT and field.value == value


def test_presence_states_are_distinct_and_value_is_only_for_present() -> None:
    states = {
        FieldPresence(state=state).state
        for state in (
            PresenceState.PRESENT_EMPTY,
            PresenceState.ABSENT,
            PresenceState.UNKNOWN,
            PresenceState.UNSUPPORTED,
        )
    }
    assert len(states) == 4
    with pytest.raises(ValidationError, match="only permitted"):
        FieldPresence(state=PresenceState.UNKNOWN, value="not allowed")
    with pytest.raises(ValidationError, match="non-null"):
        FieldPresence(state=PresenceState.PRESENT)


def test_absent_observed_at_remains_explicitly_absent() -> None:
    result = validate_normalized_record(
        valid_record(observed_at=FieldPresence(state=PresenceState.ABSENT))
    )
    assert result.normalized_payload["observed_at"] == {"state": "ABSENT"}


def test_naive_timestamp_and_invalid_cve_generate_stable_issues() -> None:
    result = validate_normalized_record(
        valid_record(
            observed_at=present(datetime(2026, 8, 11, 12)),
            references=(ExternalReference(identifier_type="CVE", value="CVE-invalid"),),
        )
    )
    assert result.valid is False
    assert {issue.code for issue in result.issues} >= {
        "TIMESTAMP_TIMEZONE_REQUIRED",
        "INVALID_CVE",
    }


def test_multiple_references_are_exactly_deduplicated_and_cve_normalizes() -> None:
    reference = ExternalReference(identifier_type="cve", value="cve-2026-12345")
    result = validate_normalized_record(valid_record(references=(reference, reference)))
    assert result.valid is True
    assert result.normalized_payload["references"] == [
        {
            "identifier_type": "CVE",
            "namespace": None,
            "raw_value": "cve-2026-12345",
            "normalized_value": "CVE-2026-12345",
        }
    ]


def test_informational_rejects_technical_severity_but_valid_null_preserves_raw() -> None:
    invalid = validate_normalized_record(
        valid_record(finding_type_candidate=FindingTypeCandidate.INFORMATIONAL)
    )
    assert "INFORMATIONAL_SEVERITY_FORBIDDEN" in {issue.code for issue in invalid.issues}
    valid = validate_normalized_record(
        valid_record(
            finding_type_candidate=FindingTypeCandidate.INFORMATIONAL,
            normalized_technical_severity_candidate=None,
        )
    )
    assert valid.valid is True
    assert valid.normalized_payload["reported_severity"] == {
        "state": "PRESENT",
        "value": "scanner-high",
    }


def test_actionable_without_cve_is_valid_with_source_identity() -> None:
    assert validate_normalized_record(valid_record(references=())).valid is True


def test_plugin_without_namespace_is_weak_but_source_record_keeps_record_valid() -> None:
    result = validate_normalized_record(
        valid_record(plugin_namespace=FieldPresence(state=PresenceState.ABSENT))
    )
    assert result.valid is True
    assert "PLUGIN_NAMESPACE_REQUIRED" in {issue.code for issue in result.issues}


def test_evidence_and_hash_are_required_and_locator_must_be_safe_object() -> None:
    result = validate_normalized_record(
        valid_record(
            evidence_payload=FieldPresence(state=PresenceState.ABSENT),
            evidence_sha256="bad",
            raw_locator={"nested": object()},
        )
    )
    assert result.valid is False
    assert {issue.code for issue in result.issues} >= {
        "EVIDENCE_REQUIRED",
        "INVALID_EVIDENCE_SHA256",
        "INVALID_RAW_LOCATOR",
    }


def test_fingerprint_is_stable_and_versions_change_it() -> None:
    first = validate_normalized_record(valid_record()).fingerprint
    assert first == validate_normalized_record(valid_record()).fingerprint
    assert first != validate_normalized_record(valid_record(parser_version="1.0.1")).fingerprint
    assert first != validate_normalized_record(valid_record(mapping_version=2)).fingerprint


def test_normalized_payload_has_no_tenant_authority() -> None:
    payload = validate_normalized_record(valid_record()).normalized_payload
    assert "tenant_id" not in payload and "client_id" not in payload
