from __future__ import annotations

import csv
import hashlib
import io
import json
from dataclasses import replace
from pathlib import Path
from uuid import UUID

import pytest

from tivm_core.modules.ingestion.multiscanner_csv import (
    CSV_CONTRACTS,
    MAX_SEMANTIC_BYTES,
    OPENVAS_CSV_V1,
    QUALYS_SCAN_RESULTS_CSV_V1,
    QUALYS_TECHNICAL_REPORT_CSV_V1,
    TENABLE_CSV_V1,
    CsvContract,
    CsvContractError,
    OccurrenceStrategy,
    PresenceState,
    ScopeCompleteness,
    SupportLevel,
    _frame_csv_records,
    descriptor_hashes,
    detect_csv_contract,
    parse_csv_artifact,
    summarize_csv_artifact,
)
from tivm_core.modules.ingestion.states import IssuePhase, IssueSeverity, UniversalIssueCode
from tivm_core.modules.ingestion.universal_contract import (
    IdentityField,
    exposure_identity_v1,
    source_occurrence_fingerprint_preimage_v2,
    source_occurrence_fingerprint_v2,
    source_occurrence_identity_preimage_v2,
    source_occurrence_identity_v2,
    strong_occurrence_identity_preimage,
)

FIXTURES = Path(__file__).parent / "fixtures"
GOLDEN = json.loads((FIXTURES / "multiscanner_csv_golden_vectors.json").read_text())
SOURCE_INSTANCE = UUID("00000000-0000-7000-8000-00000000004a")
SOURCE_NAMESPACE = "synthetic-scanner"
CONTRACTS_BY_KEY = {contract.key: contract for contract in CSV_CONTRACTS}


def _row(contract: CsvContract, **values: str) -> dict[str, str]:
    row = dict.fromkeys(contract.header, "")
    if contract is TENABLE_CSV_V1:
        row.update(
            {
                "Plugin ID": "1001",
                "Risk": "High",
                "Host": "192.0.2.10",
                "Protocol": "tcp",
                "Port": "443",
                "Name": "Synthetic Tenable definition",
                "Synopsis": "Synthetic summary",
                "Description": "Synthetic description",
                "Solution": "Synthetic remediation",
                "Risk Factor": "High",
            }
        )
    elif contract is OPENVAS_CSV_V1:
        row.update(
            {
                "IP": "192.0.2.20",
                "Hostname": "host.example.invalid",
                "Port": "443",
                "Port Protocol": "tcp",
                "Severity": "8.0",
                "NVT Name": "Synthetic OpenVAS definition",
                "Summary": "Synthetic summary",
                "NVT OID": "1.3.6.1.4.1.25623.1.0.1001",
                "Timestamp": "2026-09-01T10:11:12Z",
                "Result ID": "00000000-0000-4000-8000-000000000101",
                "Specific Result": "Synthetic evidence",
            }
        )
    else:
        row.update(
            {
                "IP": "192.0.2.30",
                "DNS": "host.example.invalid",
                "QID": "1001",
                "Title": "Synthetic Qualys definition",
                "Type": "Vuln",
                "Severity": "4",
                "Port": "443",
                "Protocol": "tcp",
                "Threat": "Synthetic threat",
                "Impact": "Synthetic impact",
                "Solution": "Synthetic remediation",
                "Results": "Synthetic evidence",
                "Category": "Synthetic category",
            }
        )
        if contract is QUALYS_TECHNICAL_REPORT_CSV_V1:
            row.update(
                {
                    "First Detected": "09/01/2026 10:00:00",
                    "Last Detected": "09/01/2026 10:11:12",
                    "Times Detected": "1",
                }
            )
    row.update(values)
    return row


def _artifact(
    contract: CsvContract,
    rows: list[dict[str, str]],
    *,
    final_newline: bool = True,
    preamble_widths: tuple[int, ...] | None = None,
    trailer_widths: tuple[int, ...] | None = None,
) -> bytes:
    output = io.StringIO(newline="")
    terminator = "\r\n" if contract.record_terminator == "CRLF" else "\n"
    writer = csv.writer(output, lineterminator=terminator)
    if preamble_widths is None:
        preamble_widths = () if contract.header_search_end == 1 else (2, 9, 1)
    for row_index, width in enumerate(preamble_widths, 1):
        writer.writerow([f"synthetic-meta-{row_index}-{column}" for column in range(width)])
    writer.writerow(contract.header)
    for row in rows:
        writer.writerow([row.get(column, "") for column in contract.header])
    if trailer_widths is None:
        trailer_widths = tuple(range(2, 2 + contract.trailer_record_count))
    assert len(trailer_widths) == contract.trailer_record_count
    for row_index, width in enumerate(trailer_widths, 1):
        writer.writerow([f"synthetic-footer-{row_index}-{column}" for column in range(width)])
    encoded = output.getvalue().encode()
    return encoded if final_newline else encoded[: -len(terminator)]


def _parse(contract: CsvContract, rows: list[dict[str, str]], **artifact_options: object):
    return parse_csv_artifact(
        _artifact(contract, rows, **artifact_options),
        source_instance_id=SOURCE_INSTANCE,
        source_namespace=SOURCE_NAMESPACE,
        contracts=(contract,),
    )


def _issue_codes(record: object) -> list[str]:
    return [issue.code.value for issue in record.issues]


def test_ms_l2_l3_l5_contract_key_metadata_and_scope_are_explicit() -> None:
    assert len(CSV_CONTRACTS) == len(descriptor_hashes()) == 4
    assert len(set(descriptor_hashes().values())) == 4
    for contract in CSV_CONTRACTS:
        descriptor = contract.descriptor()
        assert descriptor["source_contract_key"] == {
            "artifact_format": "CSV",
            "contract_version": 1,
            "export_profile": contract.export_profile,
            "scanner_family": contract.scanner_family,
        }
        assert contract.assessment_type == "VULNERABILITY_SCAN"
        assert contract.definition_kind == "SCANNER_VULNERABILITY_DEFINITION"
        assert contract.definition_authority_registry_version == 1
        assert contract.scope_completeness is ScopeCompleteness.UNKNOWN
    assert OPENVAS_CSV_V1.support_level is SupportLevel.CANONICALIZABLE
    assert OPENVAS_CSV_V1.support_level is not SupportLevel.PUBLISHABLE


def test_ms_m6_descriptors_are_derived_from_effective_contract_configuration() -> None:
    openvas = OPENVAS_CSV_V1.descriptor()
    assert openvas["transport"]["not_applicable_port_tokens"] == ["general"]
    assert openvas["transport"]["not_applicable_port_protocol_pairs"] == [
        ["general", "icmp"],
        ["general", "tcp"],
    ]
    assert openvas["transport"]["allowed_protocols"] == ["icmp", "tcp", "udp"]
    assert openvas["cve"]["separators"] == [","]
    assert openvas["occurrence_strategy"] == "NONE"
    assert TENABLE_CSV_V1.descriptor()["transport"]["not_applicable_port_tokens"] == ["0"]
    assert all("tenable_zero_is_not_applicable" not in item.descriptor() for item in CSV_CONTRACTS)


def test_ms_c1_strong_occurrence_v2_matches_independent_golden_and_v1_is_unchanged() -> None:
    vector = GOLDEN["identity_vectors"]["strong_occurrence_v2"]
    inputs = dict(vector["input"])
    inputs["source_instance_id"] = UUID(inputs["source_instance_id"])
    preimage = source_occurrence_identity_preimage_v2(**inputs)
    assert len(preimage) == vector["length"]
    assert preimage.hex() == vector["preimage_hex"]
    assert hashlib.sha256(preimage).hexdigest() == vector["sha256"]
    assert source_occurrence_identity_v2(**inputs).hex() == vector["sha256"]

    historical = GOLDEN["identity_vectors"]["historical_strong_occurrence_v1"]
    old_inputs = dict(historical["input"])
    old_inputs["source_instance_id"] = UUID(old_inputs["source_instance_id"])
    old_preimage = strong_occurrence_identity_preimage(**old_inputs)
    assert len(old_preimage) == historical["length"]
    assert old_preimage.hex() == historical["preimage_hex"]
    assert hashlib.sha256(old_preimage).hexdigest() == historical["sha256"]


def test_ms_c2_fallback_occurrence_v2_has_normative_length_prefix() -> None:
    vector = GOLDEN["identity_vectors"]["fallback_occurrence_v2"]
    inputs = dict(vector["input"])
    inputs["source_instance_id"] = UUID(inputs["source_instance_id"])
    inputs["occurrence_semantic_bytes"] = bytes.fromhex(inputs.pop("occurrence_semantic_bytes_hex"))
    preimage = source_occurrence_fingerprint_preimage_v2(**inputs)
    assert len(preimage) == vector["length"]
    assert preimage.hex() == vector["preimage_hex"]
    assert preimage[-20:-16] == b"\x00\x00\x00\x10"
    assert hashlib.sha256(preimage).hexdigest() == vector["sha256"]
    assert source_occurrence_fingerprint_v2(**inputs).hex() == vector["sha256"]


def test_ms_c1_contract_version_preserves_and_semantics_change_changes_occurrence() -> None:
    baseline = _parse(
        QUALYS_TECHNICAL_REPORT_CSV_V1,
        [_row(QUALYS_TECHNICAL_REPORT_CSV_V1)],
    ).records[0]
    technical_v2 = replace(
        QUALYS_TECHNICAL_REPORT_CSV_V1,
        key="QUALYS_TECHNICAL_REPORT_CSV_V2_TEST",
        version=2,
    )
    changed_technical = _parse(technical_v2, [_row(QUALYS_TECHNICAL_REPORT_CSV_V1)]).records[0]
    changed_semantics_contract = replace(
        QUALYS_TECHNICAL_REPORT_CSV_V1,
        key="QUALYS_TECHNICAL_DIFFERENT_SEMANTICS_TEST",
        occurrence_semantics_version=2,
    )
    changed_semantics = _parse(
        changed_semantics_contract, [_row(QUALYS_TECHNICAL_REPORT_CSV_V1)]
    ).records[0]
    assert (
        baseline.identities.occurrence_fingerprint_sha256
        == changed_technical.identities.occurrence_fingerprint_sha256
    )
    assert (
        baseline.identities.occurrence_fingerprint_sha256
        != changed_semantics.identities.occurrence_fingerprint_sha256
    )


def test_ms_c3_openvas_result_id_is_raw_provenance_only_and_row_is_not_processable() -> None:
    record = _parse(OPENVAS_CSV_V1, [_row(OPENVAS_CSV_V1)]).records[0]
    assert record.raw_values["Result ID"].state is PresenceState.PRESENT
    assert record.raw_values["Timestamp"].state is PresenceState.PRESENT
    assert record.source_occurrence_id.state is PresenceState.ABSENT
    assert record.occurrence_strategy is OccurrenceStrategy.NONE
    assert record.identities.source_occurrence_sha256 is None
    assert record.identities.occurrence_fingerprint_sha256 is None
    assert record.processability.state == "NOT_PROCESSABLE"
    assert record.processability.basis_codes == (
        UniversalIssueCode.OCCURRENCE_REPLAY_IDENTITY_UNAVAILABLE,
    )


@pytest.mark.parametrize(
    "vector",
    [item for item in GOLDEN["presence_vectors"] if item["name"] != "missing_transport_columns"],
    ids=lambda item: item["name"],
)
def test_ms_h3_l4_presence_vectors_are_frozen(vector: dict[str, object]) -> None:
    contract = CONTRACTS_BY_KEY[str(vector["contract"])]
    port_column = contract.port_column
    protocol_column = contract.protocol_column
    assert port_column is not None and protocol_column is not None
    record = _parse(
        contract,
        [
            _row(
                contract,
                **{
                    port_column: str(vector["port"]),
                    protocol_column: str(vector["protocol"]),
                },
            )
        ],
    ).records[0]
    assert record.port.state.value == vector["port_state"]
    assert record.port.normalized == vector["port_normalized"]
    assert record.protocol.state.value == vector["protocol_state"]
    assert record.protocol.normalized == vector["protocol_normalized"]
    if "processability" in vector:
        assert record.processability.state == vector["processability"]
        assert [code.value for code in record.processability.basis_codes] == vector["basis_codes"]
        assert set(vector["issues"]).issubset(_issue_codes(record))


def test_ms_h3_general_is_not_global_and_dash_na_remain_invalid() -> None:
    tenable = _parse(TENABLE_CSV_V1, [_row(TENABLE_CSV_V1, Port="general")]).records[0]
    assert tenable.port.state is PresenceState.INVALID
    for token in ("N/A", "-"):
        openvas = _parse(
            OPENVAS_CSV_V1,
            [_row(OPENVAS_CSV_V1, Port=token, **{"Port Protocol": "tcp"})],
        ).records[0]
        assert openvas.port.state is PresenceState.INVALID
        assert openvas.port.raw_bytes == token.encode()
    general_udp = _parse(
        OPENVAS_CSV_V1,
        [_row(OPENVAS_CSV_V1, Port="general", **{"Port Protocol": "udp"})],
    ).records[0]
    assert general_udp.port.state is PresenceState.INVALID


def test_ms_h3_missing_columns_are_absent_not_empty() -> None:
    header = tuple(
        item for item in QUALYS_TECHNICAL_REPORT_CSV_V1.header if item not in {"Port", "Protocol"}
    )
    contract = replace(
        QUALYS_TECHNICAL_REPORT_CSV_V1,
        key="QUALYS_WITHOUT_TRANSPORT_TEST",
        header=header,
        required_headers=header,
        port_column=None,
        protocol_column=None,
        required_markers=("Last Detected",),
    )
    record = _parse(contract, [_row(QUALYS_TECHNICAL_REPORT_CSV_V1)]).records[0]
    vector = next(
        item for item in GOLDEN["presence_vectors"] if item["name"] == "missing_transport_columns"
    )
    assert record.port.state.value == vector["port_state"]
    assert record.protocol.state.value == vector["protocol_state"]
    assert record.processability.state == "PROCESSABLE"


@pytest.mark.parametrize(
    "contract,expected_processability",
    [
        (QUALYS_TECHNICAL_REPORT_CSV_V1, "PROCESSABLE"),
        (QUALYS_SCAN_RESULTS_CSV_V1, "NOT_PROCESSABLE"),
    ],
)
def test_ms_h1_optional_oversized_text_is_referenced_and_nonblocking(
    contract: CsvContract, expected_processability: str
) -> None:
    raw = "x" * (MAX_SEMANTIC_BYTES + 1)
    record = _parse(contract, [_row(contract, Solution=raw)]).records[0]
    recommendation = record.semantic_fields["source_recommendation"]
    assert recommendation.state is PresenceState.INVALID
    assert recommendation.raw_reference is not None
    assert recommendation.raw_reference.size_bytes == len(raw)
    assert recommendation.raw_reference.sha256 == hashlib.sha256(raw.encode()).digest()
    matching = [
        issue
        for issue in record.issues
        if issue.field_path.value == "definition.source_recommendation"
    ]
    assert len(matching) == 1
    assert matching[0].code is UniversalIssueCode.CLASSIFICATION_PROJECTION_NOT_EVALUABLE
    assert matching[0].phase == IssuePhase.CLASSIFY
    assert matching[0].severity == IssueSeverity.WARNING
    assert matching[0].disposition_effect == "PROJECTION_NOT_EVALUABLE"
    assert UniversalIssueCode.REQUIRED_FIELD_INVALID not in {issue.code for issue in record.issues}
    assert record.processability.state == expected_processability


@pytest.mark.parametrize("vector", GOLDEN["cve_vectors"], ids=lambda item: item["name"])
def test_ms_m2_cve_tokens_use_contractual_fullmatch(vector: dict[str, object]) -> None:
    record = _parse(
        QUALYS_TECHNICAL_REPORT_CSV_V1,
        [_row(QUALYS_TECHNICAL_REPORT_CSV_V1, **{"CVE ID": str(vector["input"])})],
    ).records[0]
    assert list(record.cve_ids) == vector["expected"]
    assert set(vector["issues"]).issubset(_issue_codes(record))
    assert record.processability.state == "PROCESSABLE"


def test_ms_m2_cve_count_limit_is_nonblocking_and_never_truncated() -> None:
    raw = ",".join(f"CVE-2024-{1000 + index}" for index in range(65))
    record = _parse(
        QUALYS_TECHNICAL_REPORT_CSV_V1,
        [_row(QUALYS_TECHNICAL_REPORT_CSV_V1, **{"CVE ID": raw})],
    ).records[0]
    assert record.cve_ids == ()
    assert record.raw_values["CVE ID"].raw_bytes == raw.encode()
    assert _issue_codes(record).count("CLASSIFICATION_PROJECTION_NOT_EVALUABLE") == 1
    assert record.processability.state == "PROCESSABLE"


def test_ms_m5_timestamps_materialize_every_normative_member() -> None:
    without_zone, with_offset = GOLDEN["timestamp_vectors"]
    qualys = (
        _parse(
            QUALYS_TECHNICAL_REPORT_CSV_V1,
            [
                _row(
                    QUALYS_TECHNICAL_REPORT_CSV_V1,
                    **{"Last Detected": without_zone["input"]},
                )
            ],
        )
        .records[0]
        .timestamps["Last Detected"]
    )
    openvas = (
        _parse(
            OPENVAS_CSV_V1,
            [_row(OPENVAS_CSV_V1, Timestamp=with_offset["input"])],
        )
        .records[0]
        .timestamps["Timestamp"]
    )
    for actual, expected in ((qualys, without_zone), (openvas, with_offset)):
        assert actual.field.state is PresenceState.PRESENT
        assert actual.local_datetime == expected["local_datetime"]
        assert actual.precision == expected["precision"]
        assert actual.zone_basis == expected["zone_basis"]
        assert actual.offset == expected["offset"]
        assert actual.zone_name is None
        assert actual.instant_utc == expected["instant_utc"]
        assert actual.source_text_sha256 == hashlib.sha256(expected["input"].encode()).digest()
    assert (
        _issue_codes(
            _parse(
                QUALYS_TECHNICAL_REPORT_CSV_V1,
                [_row(QUALYS_TECHNICAL_REPORT_CSV_V1)],
            ).records[0]
        ).count("SOURCE_TIMEZONE_UNSPECIFIED")
        == 1
    )


@pytest.mark.parametrize("contract", [TENABLE_CSV_V1, OPENVAS_CSV_V1])
@pytest.mark.parametrize("final_newline", [True, False])
def test_ms_m3_lf_crlf_with_or_without_final_newline(
    contract: CsvContract, final_newline: bool
) -> None:
    content = _artifact(contract, [_row(contract)], final_newline=final_newline)
    parsed = parse_csv_artifact(
        content,
        source_instance_id=SOURCE_INSTANCE,
        source_namespace=SOURCE_NAMESPACE,
    )
    assert len(parsed.records) == 1
    record = parsed.records[0]
    start = int(record.raw_locator["byte_start"])
    length = int(record.raw_locator["byte_length"])
    raw_slice = content[start : start + length]
    assert record.raw_record_sha256 == hashlib.sha256(raw_slice).digest()
    assert not raw_slice.endswith((b"\n", b"\r"))


def test_ms_l1_multiline_and_escaped_quotes_keep_one_exact_raw_slice() -> None:
    evidence = 'line one\nline "two"'
    content = _artifact(
        OPENVAS_CSV_V1,
        [_row(OPENVAS_CSV_V1, **{"Specific Result": evidence})],
    )
    record = parse_csv_artifact(
        content,
        source_instance_id=SOURCE_INSTANCE,
        source_namespace=SOURCE_NAMESPACE,
    ).records[0]
    start = int(record.raw_locator["byte_start"])
    length = int(record.raw_locator["byte_length"])
    exact = content[start : start + length]
    assert b'line one\nline ""two""' in exact
    assert record.raw_record_sha256 == hashlib.sha256(exact).digest()
    assert record.evidence.raw_bytes == evidence.encode()


@pytest.mark.parametrize(
    "malformed",
    [
        b'a,b\r\nvalue,bad"quote\r\n',
        b'a,b\r\n"unterminated,b\r\n',
        b'a,b\r\n"closed"junk,b\r\n',
    ],
)
def test_ms_l1_malformed_quotes_fail_closed(malformed: bytes) -> None:
    with pytest.raises(CsvContractError) as error:
        detect_csv_contract(malformed)
    assert error.value.code == "MALFORMED_CSV"


def test_ms_m4_qualys_recognition_ignores_free_preamble_and_trailer_widths() -> None:
    for contract in (QUALYS_TECHNICAL_REPORT_CSV_V1, QUALYS_SCAN_RESULTS_CSV_V1):
        first = _artifact(
            contract,
            [_row(contract)],
            preamble_widths=(1, 12, 3, 7),
            trailer_widths=tuple(20 + index for index in range(contract.trailer_record_count)),
        )
        second = _artifact(
            contract,
            [_row(contract)],
            preamble_widths=(9,),
            trailer_widths=tuple(2 + index for index in range(contract.trailer_record_count)),
        )
        assert detect_csv_contract(first) is contract
        assert detect_csv_contract(second) is contract


def test_ms_m4_ambiguous_and_incompatible_contracts_abstain() -> None:
    content = _artifact(TENABLE_CSV_V1, [_row(TENABLE_CSV_V1)])
    duplicate = replace(TENABLE_CSV_V1, key="TENABLE_DUPLICATE_TEST")
    with pytest.raises(CsvContractError) as ambiguous:
        detect_csv_contract(content, contracts=(TENABLE_CSV_V1, duplicate))
    vector = GOLDEN["behavior_vectors"]["ambiguous_contract"]
    assert vector["candidate_count"] == 2
    assert ambiguous.value.code == vector["error_code"]
    incompatible = replace(TENABLE_CSV_V1, header=(*TENABLE_CSV_V1.header, "Unknown"))
    with pytest.raises(CsvContractError) as unsupported:
        detect_csv_contract(_artifact(incompatible, [_row(incompatible)]))
    assert unsupported.value.code == "UNSUPPORTED_SOURCE_CONTRACT"


def test_ms_m1_issues_are_closed_typed_sequenced_and_processability_uses_basis() -> None:
    parsed = _parse(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1, Port="65536"), _row(TENABLE_CSV_V1)],
    )
    sequences = [issue.issue_sequence for row in parsed.records for issue in row.issues]
    assert sequences == list(range(1, len(sequences) + 1))
    first = parsed.records[0]
    assert all(isinstance(issue.code, UniversalIssueCode) for issue in first.issues)
    assert all(issue.phase in IssuePhase for issue in first.issues)
    assert all(issue.severity in IssueSeverity for issue in first.issues)
    assert [item.value for item in first.processability.basis_codes] == [
        "OCCURRENCE_REPLAY_IDENTITY_UNAVAILABLE",
        "REQUIRED_FIELD_INVALID",
    ]
    assert "SOURCE_ASSET_SELECTOR_INVALID" not in _issue_codes(first)
    assert "SOURCE_TEXT_DECODING_INVALID" not in _issue_codes(first)


def test_ms_h2_replay_evidence_variant_and_occurrence_impossible_are_frozen() -> None:
    first = _row(QUALYS_TECHNICAL_REPORT_CSV_V1, Results="evidence-a")
    replay = _parse(QUALYS_TECHNICAL_REPORT_CSV_V1, [first]).records[0]
    exact_replay = _parse(QUALYS_TECHNICAL_REPORT_CSV_V1, [first]).records[0]
    variant = _parse(
        QUALYS_TECHNICAL_REPORT_CSV_V1,
        [first | {"Results": "evidence-b"}],
    ).records[0]
    impossible = _parse(
        QUALYS_SCAN_RESULTS_CSV_V1,
        [_row(QUALYS_SCAN_RESULTS_CSV_V1)],
    ).records[0]
    replay_vector = GOLDEN["behavior_vectors"]["replay_exact"]
    variant_vector = GOLDEN["behavior_vectors"]["evidence_variant"]
    impossible_vector = GOLDEN["behavior_vectors"]["occurrence_impossible"]
    assert (replay.raw_record_sha256 == exact_replay.raw_record_sha256) is replay_vector[
        "raw_record_sha256_equal"
    ]
    occurrence_equal = (
        replay.identities.occurrence_fingerprint_sha256
        == exact_replay.identities.occurrence_fingerprint_sha256
    )
    assert occurrence_equal is replay_vector["occurrence_equal"]
    assert (replay.canonical_sha256 == exact_replay.canonical_sha256) is replay_vector[
        "canonical_sha256_equal"
    ]
    assert (
        replay.identities.occurrence_fingerprint_sha256
        == variant.identities.occurrence_fingerprint_sha256
    ) is variant_vector["occurrence_equal"]
    assert (replay.raw_record_sha256 == variant.raw_record_sha256) is variant_vector[
        "raw_record_sha256_equal"
    ]
    assert (replay.canonical_sha256 == variant.canonical_sha256) is variant_vector[
        "canonical_sha256_equal"
    ]
    assert impossible.identities.source_occurrence_sha256 is None
    assert impossible.identities.occurrence_fingerprint_sha256 is None
    assert impossible_vector["identity_state"] == "ABSENT"
    assert impossible_vector["fingerprint_state"] == "ABSENT"
    assert impossible.processability.state == impossible_vector["processability"]
    assert [code.value for code in impossible.processability.basis_codes] == impossible_vector[
        "basis_codes"
    ]


def test_ms_h2_raw_golden_vectors_freeze_bytes_lengths_and_hashes() -> None:
    for name, vector in GOLDEN["raw_vectors"].items():
        raw = bytes.fromhex(vector["raw_hex"])
        assert len(raw) == vector["length"], name
        assert hashlib.sha256(raw).hexdigest() == vector["sha256"], name
        framed = _frame_csv_records(raw)
        assert len(framed) == 1, name
        assert framed[0].data == raw, name
        assert framed[0].terminator == b"", name


def test_ms_h2_expected_invariants_are_explicit_and_true() -> None:
    assert GOLDEN["expected_invariants"] == {
        "ARTIFACT_WITHOUT_FINAL_NEWLINE_ACCEPTED": True,
        "OCCURRENCE_SEMANTICS_CHANGE_CHANGES_OCCURRENCE": True,
        "OPENVAS_RESULT_ID_USED_AS_STRONG_ID": False,
        "OPENVAS_WITHOUT_PROVEN_OCCURRENCE_IS_PROCESSABLE": False,
        "OPTIONAL_OVERSIZED_TEXT_BLOCKS_OBSERVATION": False,
        "TECHNICAL_CONTRACT_VERSION_CHANGE_PRESERVES_OCCURRENCE": True,
        "TENABLE_PORT_ZERO_IS_NOT_APPLICABLE": True,
        "TENABLE_PORT_ZERO_IS_VALUE_ZERO": False,
        "ZERO_ROWS_LOST": True,
    }


def test_zero_rows_lost_and_summary_uses_normative_occurrence_names() -> None:
    rows = [_row(OPENVAS_CSV_V1), _row(OPENVAS_CSV_V1, Port="general")]
    parsed = _parse(OPENVAS_CSV_V1, rows)
    summary = summarize_csv_artifact(parsed)
    assert summary.logical_records == summary.accepted == len(rows)
    assert summary.processable == 0
    assert summary.not_processable == len(rows)
    assert summary.strong_occurrences == 0
    assert summary.fallback_occurrences == 0
    assert summary.unsafe_occurrences == len(rows)


def test_empty_absent_equivalence_is_identity_only() -> None:
    common = {
        "transport_protocol": IdentityField(PresenceState.EMPTY),
        "application_service": IdentityField(PresenceState.ABSENT),
        "url": IdentityField(PresenceState.ABSENT),
        "tls_enabled": IdentityField(PresenceState.ABSENT),
        "protocol_name": IdentityField(PresenceState.ABSENT),
        "protocol_version": IdentityField(PresenceState.ABSENT),
        "empty_equals_absent_fields": frozenset({"port", "transport_protocol"}),
    }
    empty = exposure_identity_v1(port=IdentityField(PresenceState.EMPTY), **common)
    absent = exposure_identity_v1(port=IdentityField(PresenceState.ABSENT), **common)
    not_applicable = exposure_identity_v1(
        port=IdentityField(PresenceState.NOT_APPLICABLE), **common
    )
    assert empty == absent
    assert not_applicable != empty


def test_no_real_or_private_values_are_present_in_golden_fixture() -> None:
    serialized = json.dumps(GOLDEN)
    assert "/home/" not in serialized
    assert GOLDEN["schema"] == "TIVM_MULTISCANNER_CSV_GOLDEN_V2"
