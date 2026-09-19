from __future__ import annotations

import hashlib
import inspect
import json
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from pydantic import ValidationError

from tivm_core.modules.ingestion.universal_contract import (
    CANONICAL_MEMBERS_DOMAIN,
    CLASSIFICATION_MEMBERS_DOMAIN,
    ISSUE_MEMBERS_DOMAIN,
    IdentityField,
    PresenceState,
    UniversalContractError,
    canonical_envelope,
    canonical_header_bytes_v1,
    canonical_json_bytes,
    canonical_record_member_bytes,
    classification_header_bytes_v1,
    classification_materialization_preimage_v1,
    classification_member_bytes,
    compatibility_manifest_bytes_v1,
    definition_identity_preimage_v1,
    exposure_identity_preimage_v1,
    field_value,
    finding_identity_v2,
    issue_header_bytes_v1,
    issue_member_bytes,
    membership_chain_v1,
    qualys_occurrence_fingerprint_preimage_v1,
    qualys_source_asset_identity_preimage_v1,
    require_canonical_json,
    resolution_materialization_fingerprint_v1,
    sha256,
    snapshot_manifest_header_v2,
    source_occurrence_fingerprint_preimage_v2,
    source_occurrence_fingerprint_v2,
    source_occurrence_identity_preimage_v2,
    source_occurrence_identity_v2,
    strict_json_loads,
    strong_occurrence_identity,
    uint16,
    uint32,
    uint64,
)
from tivm_core.modules.ingestion.universal_service import (
    CanonicalSecurityObservationV1,
    ReportedSeverityFieldValueV1,
    SourceTimestampV1,
    TextFieldValueV1,
)

REPO = Path(__file__).resolve().parents[2]
SCENE_PATH = REPO / "tools/ingestion_0032_verifier/scene.json"
EXPECTED_PATH = REPO / "tools/ingestion_0032_verifier/expected.json"


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_bytes())


def _issues(scene: dict[str, Any]) -> list[dict[str, Any]]:
    issues = [dict(issue) for issue in scene["issues"]]
    issues.sort(
        key=lambda item: (
            item["record_sequence"] is not None,
            item["record_sequence"] if item["record_sequence"] is not None else -1,
            item["occurred_at"],
            UUID(item["staging_issue_id"]).bytes,
        )
    )
    for sequence, issue in enumerate(issues, 1):
        issue["issue_sequence"] = sequence
    return issues


def _timestamp(scene: dict[str, Any], name: str) -> dict[str, Any]:
    timestamps = scene["timestamps"]
    return {
        "instant_utc": field_value("ABSENT"),
        "local_datetime": timestamps[name],
        "offset": field_value("ABSENT"),
        "precision": timestamps["precision"],
        "source_text_sha256": field_value(
            "PRESENT", scene["synthetic_literals"]["timestamp_source_text_sha256"]
        ),
        "zone_basis": timestamps["zone_basis"],
        "zone_name": field_value("ABSENT"),
    }


def _envelope(
    scene: dict[str, Any], record: dict[str, Any], issues: list[dict[str, Any]]
) -> CanonicalSecurityObservationV1:
    source = scene["source"]
    definition = scene["definition"]
    asset = scene["asset"]
    evidence = scene["evidence"]
    synthetic = scene["synthetic_literals"]
    if record["raw_record_source"]["kind"] == "UTF8_PREIMAGE":
        raw_hash = hashlib.sha256(record["raw_record_source"]["value"].encode()).hexdigest()
    else:
        raw_hash = synthetic[record["raw_record_source"]["literal_key"]]
    definition_id = (
        field_value("PRESENT", definition["source_definition_id"])
        if record["definition_id_state"] == "PRESENT"
        else field_value(record["definition_id_state"])
    )
    cves = (
        field_value("PRESENT", definition["cve_ids"])
        if record["definition_id_state"] == "PRESENT"
        else field_value("ABSENT")
    )
    identifier = {
        "identifier_namespace": field_value("ABSENT"),
        "identifier_type": asset["identifier_type"],
        "identity_strength": asset["identity_strength"],
        "presence_state": record["asset_state"],
    }
    selected: list[str] = []
    if record["asset_state"] == "PRESENT":
        identifier.update(
            {
                "normalized_value": asset["normalized_value"],
                "normalizer_key": asset["normalizer_key"],
                "normalizer_version": asset["normalizer_version"],
            }
        )
        selected.append(asset["normalized_value"])
    last_seen = (
        field_value("PRESENT", _timestamp(scene, "last_seen_local"))
        if record["last_seen_state"] == "PRESENT"
        else field_value(record["last_seen_state"])
    )
    issue_values = [
        {
            "code": issue["code"],
            "disposition_effect": issue["disposition_effect"],
            "field_path": field_value("PRESENT", issue["field_path"]),
            "issue_sequence": issue["issue_sequence"],
            "phase": issue["phase"],
            "severity": issue["severity"],
        }
        for issue in issues
        if issue["record_sequence"] == record["record_sequence"]
    ]
    return CanonicalSecurityObservationV1.model_validate(
        {
            "assessment_type": "VULNERABILITY_SCAN",
            "asset": {
                "identifiers": [identifier],
                "source_asset_selectors": [
                    {
                        "identifier_type": asset["identifier_type"],
                        "identity_presence_state": record["asset_state"],
                        "selected_values": selected,
                        "selector_key": asset["selector_key"],
                        "selector_sequence": asset["selector_sequence"],
                    }
                ],
            },
            "classification": {
                "evaluation_result": "NOT_EVALUATED",
                "projection_state": record["projection_state"],
                "result_contract_version": 1,
            },
            "definition": {
                "authority_registry_version": source["authority_registry_version"],
                "cve_ids": cves,
                "definition_authority_key": source["authority_key"],
                "definition_kind": source["definition_kind"],
                "normalized_technical_severity": field_value(
                    "PRESENT", definition["normalized_technical_severity"]
                ),
                "reported_severity": field_value("PRESENT", definition["reported_severity"]),
                "source_category": field_value("PRESENT", definition["source_category"]),
                "source_definition_id": definition_id,
                "source_description": field_value("ABSENT"),
                "source_impact": field_value("ABSENT"),
                "source_recommendation": field_value("EMPTY"),
                "source_subcategory": field_value("ABSENT"),
                "source_type": field_value("PRESENT", definition["source_type"]),
                "title": field_value("PRESENT", definition["title"]),
            },
            "evidence": {
                "evidence_sha256": field_value("PRESENT", synthetic["evidence_sha256"]),
                "payload_sanitized": field_value("PRESENT", {"text": evidence["payload_text"]}),
                "private_reference": field_value("PRESENT", evidence["private_reference"]),
                "sensitivity_flags": evidence["sensitivity_flags"],
                "size_bytes": field_value("PRESENT", evidence["size_bytes"]),
                "summary_sanitized": field_value("PRESENT", evidence["summary"]),
            },
            "exposure": {
                "application_service": record["application_service"],
                "port": record["port"],
                "transport_protocol": record["transport_protocol"],
                "transport_security": {
                    "protocol_name": field_value("ABSENT"),
                    "protocol_version": field_value("ABSENT"),
                    "source_indicator": record["source_indicator"],
                    "tls_enabled": field_value("ABSENT"),
                },
                "url": record["url"],
            },
            "integrity": {
                "artifact_sha256": scene["artifact_sha256"],
                "locator": {"kind": "CSV_RECORD", "value": record["locator_value"]},
                "raw_record_sha256": raw_hash,
                "record_sequence": record["record_sequence"],
            },
            "issues": issue_values,
            "occurrence": {
                "first_seen_at": field_value("PRESENT", _timestamp(scene, "first_seen_local")),
                "last_fixed_at": field_value("EMPTY"),
                "last_seen_at": last_seen,
                "observed_at": field_value("ABSENT"),
                "source_occurrence_id": field_value("ABSENT"),
                "source_status": field_value("PRESENT", "ACTIVE"),
                "times_detected": field_value("PRESENT", 1),
            },
            "processability": {
                "basis_codes": record["basis_codes"],
                "state": record["processability_state"],
            },
            "provenance": {
                "definition_authority_registry_version": source["authority_registry_version"],
                "mapping": {
                    "descriptor_sha256": synthetic["mapping_descriptor_sha256"],
                    "key": source["mapping_key"],
                    "version": source["mapping_version"],
                },
                "normalized_schema_version": 1,
                "parser": {"key": source["parser_key"], "version": source["parser_version"]},
                "source_contract": {
                    "descriptor_sha256": synthetic["source_contract_descriptor_sha256"],
                    "family": source["contract_family"],
                    "version": source["contract_version"],
                },
                "source_instance_id": scene["source_instance_id"],
                "source_namespace": scene["source_namespace"],
                "source_tool_key": source["tool_key"],
                "source_tool_version": field_value("PRESENT", source["tool_version"]),
            },
            "schema": {
                "canonicalization": "TIVM_CANONICAL_JSON_V1",
                "name": "CanonicalSecurityObservationV1",
                "version": 1,
            },
            "tenant_scope": {"tenant_id": scene["tenant_id"]},
        }
    )


def _derive_product_values(scene: dict[str, Any]) -> dict[str, bytes]:
    issues = _issues(scene)
    records = scene["records"]
    envelopes = [_envelope(scene, record, issues) for record in records]
    envelope_bytes = [envelope.canonical_bytes() for envelope in envelopes]
    envelope_hashes = [sha256(value) for value in envelope_bytes]

    definition_preimage = definition_identity_preimage_v1(
        scene["source"]["authority_key"], scene["definition"]["source_definition_id"]
    )
    source_asset_preimage = qualys_source_asset_identity_preimage_v1(
        [scene["asset"]["normalized_value"]]
    )
    empty_equivalent = frozenset(
        {
            "port",
            "transport_protocol",
            "application_service",
            "url",
            "tls_enabled",
            "protocol_name",
            "protocol_version",
        }
    )
    first_record = records[0]
    exposure_preimage = exposure_identity_preimage_v1(
        port=IdentityField(PresenceState(first_record["port"]["state"]), 443),
        transport_protocol=IdentityField(
            PresenceState(first_record["transport_protocol"]["state"]), "tcp"
        ),
        application_service=IdentityField(PresenceState.EMPTY),
        url=IdentityField(PresenceState.ABSENT),
        tls_enabled=IdentityField(PresenceState.ABSENT),
        protocol_name=IdentityField(PresenceState.ABSENT),
        protocol_version=IdentityField(PresenceState.ABSENT),
        empty_equals_absent_fields=empty_equivalent,
    )
    identity_hashes = {
        "definition": sha256(definition_preimage),
        "source_asset": sha256(source_asset_preimage),
        "exposure": sha256(exposure_preimage),
    }
    occurrence_preimage = qualys_occurrence_fingerprint_preimage_v1(
        source_instance_id=UUID(scene["source_instance_id"]),
        source_namespace=scene["source_namespace"],
        definition_identity_sha256=identity_hashes["definition"],
        source_asset_identity_sha256=identity_hashes["source_asset"],
        exposure_identity_sha256=identity_hashes["exposure"],
        last_detected_local=scene["timestamps"]["last_seen_local"],
    )
    identity_hashes["occurrence"] = sha256(occurrence_preimage)

    manifests = scene["published_manifests"]
    parser_bytes = canonical_json_bytes(manifests["parser_descriptor"])
    normalizer_bytes = canonical_json_bytes(manifests["normalizer_manifest"])
    result_manifest_bytes = canonical_json_bytes(manifests["classification_result_manifest"])
    compatibility = compatibility_manifest_bytes_v1(
        manifest_key=scene["source"]["manifest_key"],
        manifest_version=scene["source"]["manifest_version"],
        authority_registry_version=scene["source"]["authority_registry_version"],
        source_contract_descriptor_sha256=bytes.fromhex(
            scene["synthetic_literals"]["source_contract_descriptor_sha256"]
        ),
        parser_descriptor_sha256=sha256(parser_bytes),
        mapping_descriptor_sha256=bytes.fromhex(
            scene["synthetic_literals"]["mapping_descriptor_sha256"]
        ),
        normalizer_manifest_sha256=sha256(normalizer_bytes),
    )
    compatibility_hash = sha256(compatibility)

    canonical_members = [
        canonical_record_member_bytes(
            sequence=1,
            staging_record_id=UUID(records[0]["staging_record_id"]),
            envelope_sha256=envelope_hashes[0],
            processability_state="PROCESSABLE",
            definition_identity_version=1,
            definition_identity_sha256=identity_hashes["definition"],
            exposure_identity_version=1,
            exposure_identity_sha256=identity_hashes["exposure"],
            source_asset_identity_version=1,
            source_asset_identity_sha256=identity_hashes["source_asset"],
            occurrence_strategy="FINGERPRINT",
            source_occurrence_fingerprint_version=1,
            source_occurrence_fingerprint_sha256=identity_hashes["occurrence"],
        ),
        canonical_record_member_bytes(
            sequence=2,
            staging_record_id=UUID(records[1]["staging_record_id"]),
            envelope_sha256=envelope_hashes[1],
            processability_state="NOT_PROCESSABLE",
            definition_identity_version=None,
            definition_identity_sha256=None,
            exposure_identity_version=None,
            exposure_identity_sha256=None,
            source_asset_identity_version=None,
            source_asset_identity_sha256=None,
            occurrence_strategy="FINGERPRINT",
        ),
    ]
    classification_preimages = [
        classification_materialization_preimage_v1(
            tenant_id=UUID(scene["tenant_id"]),
            batch_id=UUID(scene["batch_id"]),
            staging_record_id=UUID(record["staging_record_id"]),
            canonical_envelope_sha256=envelope_hash,
            manifest_key=scene["source"]["manifest_key"],
            manifest_version=scene["source"]["manifest_version"],
        )
        for record, envelope_hash in zip(records, envelope_hashes, strict=True)
    ]
    classification_members = [
        classification_member_bytes(
            sequence=record["record_sequence"],
            staging_record_id=UUID(record["staging_record_id"]),
            projection_state=record["projection_state"],
            result_contract_version=1,
            result_manifest_sha256=sha256(result_manifest_bytes),
            materialization_fingerprint_version=1,
            materialization_fingerprint_sha256=sha256(preimage),
        )
        for record, preimage in zip(records, classification_preimages, strict=True)
    ]
    issue_members = [
        issue_member_bytes(
            issue_sequence=issue["issue_sequence"],
            issue_id=UUID(issue["staging_issue_id"]),
            record_sequence=issue["record_sequence"],
            phase=issue["phase"],
            severity=issue["severity"],
            code=issue["code"],
            field_path=issue["field_path"],
            disposition_effect=issue["disposition_effect"],
            safe_message=issue["safe_message"],
        )
        for issue in issues
    ]
    roots = {
        "canonical": membership_chain_v1(
            CANONICAL_MEMBERS_DOMAIN,
            enumerate(canonical_members, 1),
            member_count=len(canonical_members),
        ),
        "classification": membership_chain_v1(
            CLASSIFICATION_MEMBERS_DOMAIN,
            enumerate(classification_members, 1),
            member_count=len(classification_members),
        ),
        "issue": membership_chain_v1(
            ISSUE_MEMBERS_DOMAIN,
            enumerate(issue_members, 1),
            member_count=len(issue_members),
        ),
    }
    headers = {
        "canonical": canonical_header_bytes_v1(
            compatibility_sha256=compatibility_hash,
            membership_root_sha256=roots["canonical"],
            total_records=2,
            canonical_records=2,
            processable_records=1,
            not_processable_records=1,
        ),
        "classification": classification_header_bytes_v1(
            compatibility_sha256=compatibility_hash,
            membership_root_sha256=roots["classification"],
            member_count=2,
            projection_evaluable_records=0,
            not_evaluable_records=2,
            not_evaluated_records=2,
        ),
        "issue": issue_header_bytes_v1(
            compatibility_sha256=compatibility_hash,
            membership_root_sha256=roots["issue"],
            member_count=5,
            warning_count=1,
            error_count=4,
        ),
    }
    headers["snapshot"] = snapshot_manifest_header_v2(
        tenant_id=UUID(scene["tenant_id"]),
        batch_id=UUID(scene["batch_id"]),
        artifact_sha256=bytes.fromhex(scene["artifact_sha256"]),
        manifest_key=scene["source"]["manifest_key"],
        manifest_version=scene["source"]["manifest_version"],
        canonical_header_sha256=sha256(headers["canonical"]),
        classification_header_sha256=sha256(headers["classification"]),
        issue_header_sha256=sha256(headers["issue"]),
        total_records=2,
    )

    values = {
        "envelope.record_1": envelope_bytes[0],
        "envelope.record_2": envelope_bytes[1],
        "identity.definition_v1": definition_preimage,
        "identity.source_asset_v1": source_asset_preimage,
        "identity.exposure_v1": exposure_preimage,
        "identity.qualys_occurrence_v1": occurrence_preimage,
        "classification_fingerprint.record_1": classification_preimages[0],
        "classification_fingerprint.record_2": classification_preimages[1],
        "member.canonical_1": canonical_members[0],
        "member.canonical_2": canonical_members[1],
        "member.classification_1": classification_members[0],
        "member.classification_2": classification_members[1],
        "root.canonical_n2": roots["canonical"],
        "root.classification_n2": roots["classification"],
        "root.issue_n5": roots["issue"],
        "header.canonical": headers["canonical"],
        "header.classification": headers["classification"],
        "header.issue": headers["issue"],
        "header.snapshot": headers["snapshot"],
        "compatibility": compatibility,
        "raw_record.record_2": records[1]["raw_record_source"]["value"].encode(),
        "root.canonical_n0": membership_chain_v1(CANONICAL_MEMBERS_DOMAIN, [], member_count=0),
        "root.classification_n0": membership_chain_v1(
            CLASSIFICATION_MEMBERS_DOMAIN, [], member_count=0
        ),
        "root.issue_n0": membership_chain_v1(ISSUE_MEMBERS_DOMAIN, [], member_count=0),
    }
    values.update(
        {f"member.issue_{index}": member for index, member in enumerate(issue_members, 1)}
    )
    values.update(
        {
            f"safe_message.issue_{index}": issue["safe_message"].encode()
            for index, issue in enumerate(issues, 1)
        }
    )
    assert len(values) == 34
    return values


def test_normative_golden_scene_matches_all_34_frozen_values() -> None:
    actual = _derive_product_values(_load(SCENE_PATH))
    expected = _load(EXPECTED_PATH)
    assert expected["normative_value_count"] == 34
    assert len(expected["values"]) == 34
    for item in expected["values"]:
        value = actual[item["name"]]
        if "length" in item:
            assert len(value) == item["length"], item["name"]
        if item["kind"] == "sha256":
            assert hashlib.sha256(value).hexdigest() == item["sha256"], item["name"]
        else:
            assert value.hex() == item["hex"], item["name"]
        if "hex" in item:
            assert value.hex() == item["hex"], item["name"]


def test_unsigned_big_endian_boundaries() -> None:
    assert uint16(1) == b"\x00\x01"
    assert uint32(256) == b"\x00\x00\x01\x00"
    assert uint64(1) == b"\x00" * 7 + b"\x01"
    with pytest.raises(UniversalContractError):
        uint16(-1)


def test_canonicalizer_does_not_normalize_unicode_and_uses_utf16_key_order() -> None:
    assert canonical_json_bytes({"title": "Ａ"}) != canonical_json_bytes({"title": "A"})
    assert canonical_json_bytes({"\ue000": 1, "\U00010000": 2}) == (
        b'{"\xf0\x90\x80\x80":2,"\xee\x80\x80":1}'
    )


def test_strict_json_rejects_duplicates_null_floats_bom_and_noncanonical_bytes() -> None:
    for raw in (
        b'{"a":1,"a":2}',
        b'{"a":null}',
        b'{"a":1.0}',
        b'\xef\xbb\xbf{"a":1}',
    ):
        with pytest.raises(UniversalContractError):
            strict_json_loads(raw)
    with pytest.raises(UniversalContractError, match="not TIVM_CANONICAL_JSON_V1"):
        require_canonical_json(b'{ "a":1}')
    assert require_canonical_json(b'{"a":1}') == {"a": 1}


def test_canonicalizer_utf8_limits_exact_and_plus_one() -> None:
    canonical_json_bytes("é" * 8_192)
    with pytest.raises(UniversalContractError, match="16384 UTF-8 bytes"):
        canonical_json_bytes("é" * 8_193)
    canonical_json_bytes(list(range(64)))
    with pytest.raises(UniversalContractError, match="64 elements"):
        canonical_json_bytes(list(range(65)))


def test_canonicalizer_depth_keys_and_integer_boundaries() -> None:
    assert canonical_json_bytes({f"k{index:03d}": index for index in range(256)})
    with pytest.raises(UniversalContractError, match="256 keys"):
        canonical_json_bytes({f"k{index:03d}": index for index in range(257)})
    nested: object = 0
    for _ in range(16):
        nested = [nested]
    assert canonical_json_bytes(nested)
    with pytest.raises(UniversalContractError, match="depth exceeds 16"):
        canonical_json_bytes([nested])
    assert canonical_json_bytes(9_007_199_254_740_991)
    with pytest.raises(UniversalContractError, match="normative range"):
        canonical_json_bytes(9_007_199_254_740_992)


def test_five_closed_field_value_forms_and_forbidden_null() -> None:
    for state in PresenceState:
        value = field_value(state, 0) if state is PresenceState.PRESENT else field_value(state)
        assert set(value) == ({"state", "value"} if state is PresenceState.PRESENT else {"state"})
    with pytest.raises(UniversalContractError):
        field_value(PresenceState.ABSENT, 0)
    with pytest.raises(UniversalContractError):
        canonical_envelope({"field": None})


def test_reported_severity_numeric_and_textual_produce_same_canonical_value() -> None:
    numeric = ReportedSeverityFieldValueV1.model_validate({"state": "PRESENT", "value": 3})
    textual = ReportedSeverityFieldValueV1.model_validate({"state": "PRESENT", "value": "3"})
    assert numeric == textual
    assert canonical_json_bytes(numeric.model_dump()) == b'{"state":"PRESENT","value":"3"}'


def test_contract_declared_is_accepted_and_contract_zone_rejected() -> None:
    payload = {
        "local_datetime": "2026-09-01T00:00:01",
        "precision": "SECOND",
        "zone_basis": "CONTRACT_DECLARED",
        "offset": {"state": "PRESENT", "value": "+00:00"},
        "zone_name": {"state": "ABSENT"},
        "instant_utc": {"state": "PRESENT", "value": "2026-09-01T00:00:01Z"},
        "source_text_sha256": {"state": "ABSENT"},
    }
    SourceTimestampV1.model_validate(payload)
    payload["zone_basis"] = "CONTRACT_ZONE"
    with pytest.raises(ValidationError):
        SourceTimestampV1.model_validate(payload)


def test_invalid_never_enters_exposure_identity() -> None:
    with pytest.raises(UniversalContractError, match="INVALID"):
        exposure_identity_preimage_v1(
            port=IdentityField(PresenceState.INVALID),
            transport_protocol=IdentityField(PresenceState.PRESENT, "tcp"),
            application_service=IdentityField(PresenceState.ABSENT),
            url=IdentityField(PresenceState.ABSENT),
            tls_enabled=IdentityField(PresenceState.ABSENT),
            protocol_name=IdentityField(PresenceState.ABSENT),
            protocol_version=IdentityField(PresenceState.ABSENT),
        )


def test_finding_identity_is_scoped_by_tenant_and_resolved_asset() -> None:
    definition = sha256(b"definition")
    exposure = sha256(b"exposure")
    tenants = [UUID(int=1), UUID(int=2)]
    assets = [UUID(int=3), UUID(int=4)]
    values = {
        finding_identity_v2(tenant, asset, definition, exposure)
        for tenant in tenants
        for asset in assets
    }
    assert len(values) == 4


def test_strong_occurrence_scope_is_complete() -> None:
    common = {
        "source_instance_id": UUID(int=1),
        "source_namespace": "scanner-a",
        "manifest_key": "QUALYS_SCAN_REPORT_CSV_V1",
        "manifest_version": 1,
        "normalized_source_occurrence_id": "occurrence-1",
    }
    baseline = strong_occurrence_identity(**common)
    assert baseline != strong_occurrence_identity(**(common | {"manifest_version": 2}))
    assert baseline != strong_occurrence_identity(**(common | {"source_namespace": "scanner-b"}))


def test_occurrence_v2_excludes_technical_contract_and_versions_semantics() -> None:
    common = {
        "source_instance_id": UUID("00000000-0000-7000-8000-00000000004a"),
        "source_namespace": "synthetic-scanner",
        "occurrence_semantics_key": "SYNTHETIC_RESULT_ID",
        "occurrence_semantics_version": 7,
        "normalized_source_occurrence_id": "result-0001",
        "occurrence_identity_version": 2,
    }
    expected = bytes.fromhex(
        "5449564d2f534f555243455f4f4343555252454e43455f4944454e544954595f5632"
        "0000020000000000007000800000000000004a0000001173796e7468657469632d7363"
        "616e6e65720000001353594e5448455449435f524553554c545f494400070000000b72"
        "6573756c742d30303031"
    )
    assert source_occurrence_identity_preimage_v2(**common) == expected
    assert source_occurrence_identity_v2(**common) == sha256(expected)
    assert source_occurrence_identity_v2(**common) != source_occurrence_identity_v2(
        **(common | {"occurrence_semantics_version": 8})
    )
    assert (
        "contract_version"
        not in inspect.signature(source_occurrence_identity_preimage_v2).parameters
    )


def test_occurrence_fingerprint_v2_prefixes_semantic_octet_length() -> None:
    semantic = bytes.fromhex("00112233445566778899aabbccddeeff")
    common = {
        "source_instance_id": UUID("00000000-0000-7000-8000-00000000004a"),
        "source_namespace": "synthetic-scanner",
        "occurrence_semantics_key": "SYNTHETIC_OBSERVED_AT",
        "occurrence_semantics_version": 3,
        "occurrence_semantic_bytes": semantic,
        "occurrence_fingerprint_version": 2,
    }
    preimage = source_occurrence_fingerprint_preimage_v2(**common)
    assert len(preimage) == 124
    assert preimage[-20:-16] == uint32(len(semantic))
    assert source_occurrence_fingerprint_v2(**common) == sha256(preimage)
    assert (
        "manifest_key"
        not in inspect.signature(source_occurrence_fingerprint_preimage_v2).parameters
    )


def test_membership_chain_detects_tampering_and_gaps() -> None:
    members = [(1, b"first"), (2, b"middle"), (3, b"last")]
    expected = membership_chain_v1(CANONICAL_MEMBERS_DOMAIN, members, member_count=3)
    for position in range(3):
        changed = list(members)
        changed[position] = (position + 1, b"changed")
        assert membership_chain_v1(CANONICAL_MEMBERS_DOMAIN, changed, member_count=3) != expected
    with pytest.raises(UniversalContractError, match="continuous"):
        membership_chain_v1(CANONICAL_MEMBERS_DOMAIN, [(2, b"gap")], member_count=1)


def test_resolution_fingerprint_has_no_caller_hash_parameter() -> None:
    assert (
        "materialization_hash"
        not in inspect.signature(resolution_materialization_fingerprint_v1).parameters
    )


def test_closed_envelope_rejects_extra_member_and_basis_without_issue() -> None:
    scene = _load(SCENE_PATH)
    envelope = _envelope(scene, scene["records"][0], _issues(scene))
    payload = envelope.model_dump(mode="python", exclude_none=True, by_alias=True)
    payload["schema_version"] = 1
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        CanonicalSecurityObservationV1.model_validate(payload)
    payload.pop("schema_version")
    payload["processability"] = {
        "state": "NOT_PROCESSABLE",
        "basis_codes": ["SOURCE_TIMESTAMP_INCONSISTENT"],
    }
    with pytest.raises(ValidationError, match="requires an issue"):
        CanonicalSecurityObservationV1.model_validate(payload)


def test_text_limit_is_measured_in_utf8_bytes() -> None:
    TextFieldValueV1.model_validate({"state": "PRESENT", "value": "é" * 8_192})
    with pytest.raises(ValidationError, match="UTF-8 bytes"):
        TextFieldValueV1.model_validate({"state": "PRESENT", "value": "é" * 8_193})
