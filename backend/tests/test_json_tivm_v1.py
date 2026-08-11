"""Parser controlado JSON TIVM v1 y storage privado I2."""

import hashlib
import io
import json
from pathlib import Path
from uuid import uuid4

import pytest

from tivm_core.modules.ingestion.fingerprints import canonical_json_bytes
from tivm_core.modules.ingestion.json_tivm_v1 import JsonTivmError, parse_json_tivm_v1
from tivm_core.modules.ingestion.storage import (
    ArtifactTooLarge,
    LocalArtifactStorage,
    UnsupportedArtifactType,
)
from tivm_core.modules.source_management.builtin import (
    TIVM_JSON_CONTRACT_DESCRIPTOR,
    TIVM_JSON_CONTRACT_DESCRIPTOR_SHA256,
    TIVM_JSON_MAPPING_DESCRIPTOR,
    TIVM_JSON_MAPPING_DESCRIPTOR_SHA256,
)


def _presence(state: str, value: object | None = None) -> dict[str, object]:
    result: dict[str, object] = {"state": state}
    if state == "PRESENT":
        result["value"] = value
    return result


def _record(*, informational: bool = False) -> dict[str, object]:
    payload = _presence("PRESENT", {"summary": "controlled evidence"})
    reference = _presence("ABSENT")
    digest = hashlib.sha256(
        canonical_json_bytes({"payload": payload, "reference": reference})
    ).hexdigest()
    return {
        "source_record_id": _presence("PRESENT", "record-1"),
        "source_occurrence_id": _presence("PRESENT", "occurrence-1"),
        "source_asset_id": _presence("PRESENT", "source-asset-1"),
        "asset_identifiers": [{"type": "IP_ADDRESS", "state": "PRESENT", "value": "10.0.0.1"}],
        "title": _presence("PRESENT", "Finding title"),
        "plugin_namespace": _presence("PRESENT", "TIVM"),
        "plugin_id": _presence("PRESENT", "plugin-1"),
        "plugin_name": _presence("PRESENT", "Controlled plugin"),
        "reported_severity": _presence("PRESENT", "info" if informational else "medium"),
        "finding_type": "INFORMATIONAL" if informational else "ACTIONABLE",
        "technical_severity": None if informational else "MEDIUM",
        "references": [{"type": "CVE", "value": "CVE-2026-12345"}],
        "observed_at": _presence("PRESENT", "2026-08-11T12:00:00Z"),
        "service": {
            "port": _presence("PRESENT", 443),
            "protocol": _presence("PRESENT", "tcp"),
            "name": _presence("PRESENT", "https"),
        },
        "evidence": {"payload": payload, "reference": reference, "sha256": digest},
        "raw_locator": {"row": 1},
    }


def _envelope(records: list[object]) -> bytes:
    return json.dumps({"format": "TIVM_JSON", "version": 1, "records": records}).encode()


def test_builtin_descriptor_hashes_are_canonical_and_stable() -> None:
    assert (
        hashlib.sha256(canonical_json_bytes(TIVM_JSON_CONTRACT_DESCRIPTOR)).digest()
        == TIVM_JSON_CONTRACT_DESCRIPTOR_SHA256
    )
    assert (
        hashlib.sha256(canonical_json_bytes(TIVM_JSON_MAPPING_DESCRIPTOR)).digest()
        == TIVM_JSON_MAPPING_DESCRIPTOR_SHA256
    )


def test_valid_actionable_and_informational_parse_without_tenant_authority() -> None:
    parsed = parse_json_tivm_v1(
        _envelope([_record(), _record(informational=True)]),
        source_namespace="tivm-json-v1",
        maximum_records=10,
    )
    assert len(parsed.records) == 2
    actionable, informational = (item.normalized for item in parsed.records)
    assert actionable is not None and actionable.finding_type_candidate == "ACTIONABLE"
    assert informational is not None and informational.finding_type_candidate == "INFORMATIONAL"
    assert informational.normalized_technical_severity_candidate is None
    assert "tenant_id" not in actionable.model_dump()


def test_tenant_fields_are_ignored_with_safe_warning() -> None:
    record = _record()
    record["tenant_id"] = "attacker-tenant"
    envelope = json.loads(_envelope([record]))
    envelope["tenant_id"] = "attacker-envelope"
    parsed = parse_json_tivm_v1(
        json.dumps(envelope).encode(),
        source_namespace="tivm-json-v1",
        maximum_records=10,
    )
    assert parsed.records[0].normalized is not None
    assert {issue.code for issue in (*parsed.issues, *parsed.records[0].issues)} == {
        "TENANT_AUTHORITY_IGNORED"
    }


def test_bad_row_is_preserved_as_parser_issue_without_losing_other_rows() -> None:
    parsed = parse_json_tivm_v1(
        _envelope(["not-an-object", _record()]),
        source_namespace="tivm-json-v1",
        maximum_records=10,
    )
    assert parsed.records[0].normalized is None
    assert parsed.records[0].issues[0].code == "INVALID_RECORD_SHAPE"
    assert parsed.records[1].normalized is not None


@pytest.mark.parametrize(
    ("content", "code"),
    [
        (b"not-json", "INVALID_JSON"),
        (_envelope([]), "EMPTY_RECORDS"),
        (
            json.dumps({"format": "OTHER", "version": 1, "records": [{}]}).encode(),
            "UNSUPPORTED_JSON_CONTRACT",
        ),
    ],
)
def test_invalid_envelopes_have_stable_safe_codes(content: bytes, code: str) -> None:
    with pytest.raises(JsonTivmError) as caught:
        parse_json_tivm_v1(content, source_namespace="tivm-json-v1", maximum_records=10)
    assert caught.value.code == code


def test_evidence_hash_mismatch_invalidates_only_the_record() -> None:
    record = _record()
    evidence = record["evidence"]
    assert isinstance(evidence, dict)
    evidence["sha256"] = "00" * 32
    parsed = parse_json_tivm_v1(
        _envelope([record]), source_namespace="tivm-json-v1", maximum_records=10
    )
    assert parsed.records[0].normalized is None
    assert parsed.records[0].issues[0].code == "EVIDENCE_SHA256_MISMATCH"


def test_storage_streams_hashes_and_never_uses_filename_as_path(tmp_path: Path) -> None:
    content = _envelope([_record()])
    storage = LocalArtifactStorage(tmp_path / "private", maximum_bytes=len(content) + 1)
    staged = storage.stage(
        io.BytesIO(content),
        declared_media_type="application/json",
        original_filename="../../secret.json",
    )
    assert staged.sha256 == hashlib.sha256(content).digest()
    stored = storage.finalize(staged, tenant_id=uuid4())
    assert "secret" not in stored.storage_reference
    assert storage.read_reference(stored.storage_reference) == content
    assert not stored.storage_reference.startswith("/")


def test_storage_rejects_size_and_non_json_formats(tmp_path: Path) -> None:
    storage = LocalArtifactStorage(tmp_path / "private", maximum_bytes=4)
    with pytest.raises(ArtifactTooLarge):
        storage.stage(
            io.BytesIO(b'{"too":"large"}'),
            declared_media_type="application/json",
            original_filename="payload.json",
        )
    for filename, media, content in (
        ("findings.csv", "text/csv", b"a,b"),
        ("findings.xlsx", "application/json", b"PK\x03\x04"),
        ("findings.xml", "application/json", b"<report/>"),
    ):
        with pytest.raises(UnsupportedArtifactType):
            storage.stage(
                io.BytesIO(content), declared_media_type=media, original_filename=filename
            )
