from __future__ import annotations

import csv
import hashlib
import inspect
import io
import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from uuid import UUID

import pytest

from tivm_core.modules.ingestion.contract_keys import (
    CSV_CONTRACT_KEYS,
    OPENVAS_CSV_V1_KEY,
    QUALYS_SCAN_RESULTS_CSV_V1_KEY,
    QUALYS_TECHNICAL_REPORT_CSV_V1_KEY,
    TENABLE_CSV_V1_KEY,
    CsvContractKey,
)
from tivm_core.modules.ingestion.csv_dispatch import (
    CSV_CANONICAL_ADAPTERS,
    CsvSourceContext,
)
from tivm_core.modules.ingestion.csv_occurrence import (
    functional_occurrence_preimage_v1,
    inline_evidence_fingerprint_preimage_v1,
    inline_evidence_fingerprint_v1,
    private_evidence_fingerprint_v1,
    strong_occurrence_preimage_v1,
)
from tivm_core.modules.ingestion.csv_recognition import CSV_RECOGNITION_SIGNATURES
from tivm_core.modules.ingestion.csv_replay import ReplayState, compare_csv_replay
from tivm_core.modules.ingestion.multiscanner_csv import (
    CSV_CONTRACTS,
    MAX_FIELD_BYTES,
    OPENVAS_CSV_V1,
    QUALYS_SCAN_RESULTS_CSV_V1,
    QUALYS_TECHNICAL_REPORT_CSV_V1,
    TENABLE_CSV_V1,
    CanonicalField,
    CsvContract,
    OccurrenceStrategy,
    PresenceState,
    parse_csv_artifact,
)
from tivm_core.modules.ingestion.states import UniversalIssueCode
from tivm_core.modules.ingestion.universal_contract import (
    IdentityField,
    exposure_identity_preimage_v1,
)

SOURCE_INSTANCE = UUID("00000000-0000-7000-8000-00000000004c")
OTHER_SOURCE_INSTANCE = UUID("00000000-0000-7000-8000-00000000004d")
NAMESPACE = "synthetic-4c"
FIXTURE = Path(__file__).parent / "fixtures" / "csv_occurrence_replay_golden_vectors.json"


def _row(contract: CsvContract, **values: str) -> dict[str, str]:
    row = dict.fromkeys(contract.header, "")
    if contract.scanner_family == "TENABLE":
        row.update(
            {
                "Plugin ID": "1001",
                "Host": "192.0.2.10",
                "Protocol": "tcp",
                "Port": "443",
                "Name": "Synthetic Tenable definition",
                "Risk Factor": "High",
                "Plugin Output": "Synthetic evidence",
            }
        )
    elif contract.scanner_family == "GREENBONE_OPENVAS":
        row.update(
            {
                "IP": "192.0.2.20",
                "Port": "443",
                "Port Protocol": "tcp",
                "NVT Name": "Synthetic OpenVAS definition",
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
                "QID": "1001",
                "Title": "Synthetic Qualys definition",
                "Severity": "4",
                "Port": "443",
                "Protocol": "tcp",
                "Results": "Synthetic evidence",
            }
        )
        if contract.export_profile == "TECHNICAL_REPORT_TRENDING":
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
    preamble_token: str = "synthetic-meta",
) -> bytes:
    output = io.StringIO(newline="")
    terminator = "\r\n" if contract.record_terminator == "CRLF" else "\n"
    writer = csv.writer(output, lineterminator=terminator)
    if contract.header_search_end != 1:
        writer.writerows(((preamble_token, "metadata"), ("metadata",), ()))
    writer.writerow(contract.header)
    for row in rows:
        writer.writerow([row.get(column, "") for column in contract.header])
    for index in range(contract.trailer_record_count):
        writer.writerow((f"synthetic-footer-{index}",))
    return output.getvalue().encode()


def _parse(
    contract: CsvContract,
    rows: list[dict[str, str]],
    *,
    source_instance: UUID = SOURCE_INSTANCE,
    namespace: str = NAMESPACE,
    source_run_id: str | None = None,
    source_observed_at: str | None = None,
    preamble_token: str = "synthetic-meta",
):
    return parse_csv_artifact(
        _artifact(contract, rows, preamble_token=preamble_token),
        source_instance_id=source_instance,
        source_namespace=namespace,
        source_run_id=source_run_id,
        source_observed_at=source_observed_at,
        contracts=(contract,),
    )


def _issues(row: object) -> tuple[str, ...]:
    return tuple(issue.code.value for issue in row.issues)


def test_contract_keys_have_one_authoritative_definition_and_shared_identity() -> None:
    expected = (
        "TENABLE_CSV_V1",
        "OPENVAS_CSV_V1",
        "QUALYS_TECHNICAL_REPORT_CSV_V1",
        "QUALYS_SCAN_RESULTS_CSV_V1",
    )
    aliases = (
        TENABLE_CSV_V1_KEY,
        OPENVAS_CSV_V1_KEY,
        QUALYS_TECHNICAL_REPORT_CSV_V1_KEY,
        QUALYS_SCAN_RESULTS_CSV_V1_KEY,
    )
    assert tuple(item.value for item in CSV_CONTRACT_KEYS) == expected
    assert aliases == CSV_CONTRACT_KEYS == tuple(CsvContractKey)
    assert tuple(contract.key for contract in CSV_CONTRACTS) == aliases
    assert tuple(signature.contract_key for signature in CSV_RECOGNITION_SIGNATURES) == aliases
    assert tuple(CSV_CANONICAL_ADAPTERS) == aliases
    assert all(
        contract.key is alias for contract, alias in zip(CSV_CONTRACTS, aliases, strict=True)
    )


def test_contract_key_module_and_pure_path_have_no_forbidden_imports() -> None:
    source_root = Path(__file__).resolve().parents[1] / "src"
    probe = f"""
import sys
sys.path.insert(0, {str(source_root)!r})
from tivm_core.modules.ingestion.contract_keys import CSV_CONTRACT_KEYS
from tivm_core.modules.ingestion.csv_recognition import recognize_csv_contract
from tivm_core.modules.ingestion.multiscanner_csv import parse_csv_artifact
from tivm_core.modules.ingestion.csv_dispatch import run_csv_dry_run
from tivm_core.modules.ingestion.csv_replay import compare_csv_replay
assert len(CSV_CONTRACT_KEYS) == 4
public = (recognize_csv_contract, parse_csv_artifact, run_csv_dry_run, compare_csv_replay)
assert all(callable(item) for item in public)
forbidden = ('sqlalchemy', 'alembic', 'psycopg', 'fastapi', 'tivm_core.db', 'universal_service')
loaded = sorted(
    name
    for name in sys.modules
    if any(name == item or name.startswith(item + '.') for item in forbidden)
)
if loaded:
    raise SystemExit(','.join(loaded))
"""
    completed = subprocess.run(
        [sys.executable, "-B", "-c", probe],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr


@pytest.mark.parametrize(
    ("port", "state", "normalized"),
    [
        ("0", PresenceState.PRESENT, 0),
        ("443", PresenceState.PRESENT, 443),
        ("", PresenceState.EMPTY, None),
        ("invalid", PresenceState.INVALID, None),
    ],
)
def test_port_presence_states(port: str, state: PresenceState, normalized: int | None) -> None:
    row = _parse(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1, Port=port)],
        source_run_id="run-001",
    ).records[0]
    assert row.port.state is state
    assert row.port.normalized == normalized
    if state is PresenceState.INVALID:
        assert row.identities.exposure_sha256 is None


@pytest.mark.parametrize(
    ("protocol", "state", "normalized"),
    [
        ("TCP", PresenceState.PRESENT, "tcp"),
        ("", PresenceState.EMPTY, None),
        ("invalid", PresenceState.INVALID, None),
    ],
)
def test_protocol_presence_states(
    protocol: str, state: PresenceState, normalized: str | None
) -> None:
    row = _parse(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1, Protocol=protocol)],
        source_run_id="run-001",
    ).records[0]
    assert row.protocol.state is state
    assert row.protocol.normalized == normalized
    if state is PresenceState.INVALID:
        assert row.identities.exposure_sha256 is None


def test_absent_transport_is_distinct_and_non_specific_row_can_be_processable() -> None:
    header = tuple(
        item for item in QUALYS_TECHNICAL_REPORT_CSV_V1.header if item not in {"Port", "Protocol"}
    )
    contract = replace(
        QUALYS_TECHNICAL_REPORT_CSV_V1,
        key="SYNTHETIC_QUALYS_WITHOUT_TRANSPORT",
        header=header,
        required_headers=header,
        port_column=None,
        protocol_column=None,
    )
    row = _parse(contract, [_row(QUALYS_TECHNICAL_REPORT_CSV_V1)]).records[0]
    assert row.port.state is row.protocol.state is PresenceState.ABSENT
    assert row.identities.exposure_sha256 is not None
    assert row.processability.state == "PROCESSABLE"


def test_openvas_strong_id_is_canonical_uuid_and_has_absolute_priority() -> None:
    raw = "00000000-0000-4000-8000-000000000ABC"
    row = _parse(
        OPENVAS_CSV_V1,
        [_row(OPENVAS_CSV_V1, **{"Result ID": raw})],
        source_run_id="ignored-run",
        source_observed_at="2026-09-02T10:11:12",
    ).records[0]
    assert row.source_occurrence_id.raw_bytes == raw.encode()
    assert row.source_occurrence_id.normalized == raw.lower()
    assert row.occurrence_strategy is OccurrenceStrategy.STRONG_ID
    assert row.identities.source_occurrence_sha256 is not None
    assert row.identities.occurrence_fingerprint_sha256 is None
    assert row.processability.state == "PROCESSABLE"


@pytest.mark.parametrize("value", ["", "not-a-uuid"])
def test_openvas_missing_or_invalid_strong_id_is_not_substituted(value: str) -> None:
    row = _parse(
        OPENVAS_CSV_V1,
        [_row(OPENVAS_CSV_V1, **{"Result ID": value})],
        source_run_id="must-not-substitute",
    ).records[0]
    expected = (
        UniversalIssueCode.MISSING_OCCURRENCE_BASIS
        if value == ""
        else UniversalIssueCode.INVALID_SOURCE_OCCURRENCE_ID
    )
    assert row.occurrence_strategy is OccurrenceStrategy.NONE
    assert row.processability.state == "NOT_PROCESSABLE"
    assert expected.value in _issues(row)


def test_qualys_contract_timestamp_has_priority_and_preserves_unspecified_zone() -> None:
    row = _parse(
        QUALYS_TECHNICAL_REPORT_CSV_V1,
        [_row(QUALYS_TECHNICAL_REPORT_CSV_V1)],
        source_run_id="ignored-run",
        source_observed_at="2026-09-02T10:11:12Z",
    ).records[0]
    timestamp = row.timestamps["Last Detected"]
    assert timestamp.zone_basis == "UNSPECIFIED"
    assert timestamp.instant_utc is None
    assert row.occurrence_strategy is OccurrenceStrategy.CONTRACT_TIMESTAMP
    assert row.identities.source_occurrence_sha256 is None
    assert row.identities.occurrence_fingerprint_sha256 is not None


@pytest.mark.parametrize("contract", [TENABLE_CSV_V1, QUALYS_SCAN_RESULTS_CSV_V1])
def test_external_run_and_observed_at_strategies(contract: CsvContract) -> None:
    run = _parse(contract, [_row(contract)], source_run_id="run-001").records[0]
    observed = _parse(
        contract,
        [_row(contract)],
        source_observed_at="2026-09-01T10:11:12",
    ).records[0]
    both = _parse(
        contract,
        [_row(contract)],
        source_run_id="run-001",
        source_observed_at="2026-09-01T10:11:12Z",
    ).records[0]
    assert run.occurrence_strategy is both.occurrence_strategy is OccurrenceStrategy.SOURCE_RUN_ID
    assert observed.occurrence_strategy is OccurrenceStrategy.SOURCE_OBSERVED_AT
    assert observed.source_observed_at.zone_basis == "UNSPECIFIED"
    assert observed.source_observed_at.instant_utc is None
    assert (
        run.identities.occurrence_fingerprint_sha256
        == both.identities.occurrence_fingerprint_sha256
    )
    assert all(row.processability.state == "PROCESSABLE" for row in (run, observed, both))
    assert all(
        not (
            row.identities.source_occurrence_sha256 is not None
            and row.identities.occurrence_fingerprint_sha256 is not None
        )
        for row in (run, observed, both)
    )


def test_missing_and_invalid_external_context_are_precise_and_types_are_strict() -> None:
    missing = _parse(TENABLE_CSV_V1, [_row(TENABLE_CSV_V1)]).records[0]
    invalid_run = _parse(TENABLE_CSV_V1, [_row(TENABLE_CSV_V1)], source_run_id="").records[0]
    invalid_observed = _parse(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1)],
        source_observed_at="not-a-timestamp",
    ).records[0]
    assert UniversalIssueCode.MISSING_OCCURRENCE_BASIS.value in _issues(missing)
    assert UniversalIssueCode.INVALID_SOURCE_RUN_ID.value in _issues(invalid_run)
    assert UniversalIssueCode.INVALID_SOURCE_OBSERVED_AT.value in _issues(invalid_observed)
    assert all(
        row.processability.state == "NOT_PROCESSABLE"
        for row in (missing, invalid_run, invalid_observed)
    )
    with pytest.raises(TypeError, match="source_run_id"):
        CsvSourceContext(SOURCE_INSTANCE, NAMESPACE, source_run_id=7)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="source_observed_at"):
        CsvSourceContext(SOURCE_INSTANCE, NAMESPACE, source_observed_at=object())  # type: ignore[arg-type]


def test_processability_matrix_has_explicit_blocking_issue_for_every_row() -> None:
    rows = (
        _parse(TENABLE_CSV_V1, [_row(TENABLE_CSV_V1)]).records[0],
        _parse(
            OPENVAS_CSV_V1,
            [_row(OPENVAS_CSV_V1, **{"Result ID": "invalid"})],
        ).records[0],
        _parse(
            QUALYS_TECHNICAL_REPORT_CSV_V1,
            [_row(QUALYS_TECHNICAL_REPORT_CSV_V1, **{"Last Detected": ""})],
        ).records[0],
        _parse(
            QUALYS_SCAN_RESULTS_CSV_V1,
            [_row(QUALYS_SCAN_RESULTS_CSV_V1)],
            source_observed_at="invalid",
        ).records[0],
        _parse(
            TENABLE_CSV_V1,
            [_row(TENABLE_CSV_V1, Port="invalid")],
            source_run_id="run-001",
        ).records[0],
    )
    for row in rows:
        issue_codes = {issue.code for issue in row.issues}
        assert row.processability.state == "NOT_PROCESSABLE"
        assert row.processability.basis_codes
        assert set(row.processability.basis_codes) <= issue_codes
        assert row.identities.source_occurrence_sha256 is None
        assert row.identities.occurrence_fingerprint_sha256 is None


def test_occurrence_scope_includes_source_namespace_contract_and_version() -> None:
    base = _parse(OPENVAS_CSV_V1, [_row(OPENVAS_CSV_V1)]).records[0]
    other_source = _parse(
        OPENVAS_CSV_V1,
        [_row(OPENVAS_CSV_V1)],
        source_instance=OTHER_SOURCE_INSTANCE,
    ).records[0]
    other_namespace = _parse(
        OPENVAS_CSV_V1,
        [_row(OPENVAS_CSV_V1)],
        namespace="other-namespace",
    ).records[0]
    other_contract = replace(OPENVAS_CSV_V1, key="SYNTHETIC_OPENVAS_V2", version=2)
    other_version = _parse(other_contract, [_row(OPENVAS_CSV_V1)]).records[0]
    identities = {
        row.identities.source_occurrence_sha256
        for row in (base, other_source, other_namespace, other_version)
    }
    assert len(identities) == 4


def test_identity_is_stable_across_rename_reorder_split_and_combine() -> None:
    first = _row(TENABLE_CSV_V1, **{"Plugin ID": "1001"})
    second = _row(TENABLE_CSV_V1, **{"Plugin ID": "1002"})
    combined = _parse(TENABLE_CSV_V1, [first, second], source_run_id="run-001")
    reordered = _parse(TENABLE_CSV_V1, [second, first], source_run_id="run-001")
    split = (
        *_parse(TENABLE_CSV_V1, [first], source_run_id="run-001").records,
        *_parse(TENABLE_CSV_V1, [second], source_run_id="run-001").records,
    )
    renamed = parse_csv_artifact(
        _artifact(TENABLE_CSV_V1, [first, second]),
        source_instance_id=SOURCE_INSTANCE,
        source_namespace=NAMESPACE,
        source_run_id="run-001",
    )

    def keyed(rows: object) -> dict[str, object]:
        return {str(row.definition_id.normalized): row.identities for row in rows}

    expected = keyed(combined.records)
    assert keyed(reordered.records) == expected
    assert keyed(split) == expected
    assert keyed(renamed.records) == expected


def test_openvas_strong_id_is_stable_across_artifact_layout_and_scoped_inputs() -> None:
    first_id = "00000000-0000-4000-8000-000000000101"
    second_id = "00000000-0000-4000-8000-000000000202"
    third_id = "00000000-0000-4000-8000-000000000303"
    first = _row(OPENVAS_CSV_V1, **{"Result ID": first_id})
    second = _row(
        OPENVAS_CSV_V1,
        IP="192.0.2.21",
        **{
            "NVT Name": "Second synthetic OpenVAS definition",
            "NVT OID": "1.3.6.1.4.1.25623.1.0.1002",
            "Result ID": second_id,
        },
    )
    third = _row(
        OPENVAS_CSV_V1,
        IP="192.0.2.22",
        **{
            "NVT Name": "Third synthetic OpenVAS definition",
            "NVT OID": "1.3.6.1.4.1.25623.1.0.1003",
            "Result ID": third_id,
        },
    )

    def adapt(
        rows: list[dict[str, str]],
        *,
        source_instance: UUID = SOURCE_INSTANCE,
        namespace: str = NAMESPACE,
    ):
        content = _artifact(OPENVAS_CSV_V1, rows)
        parsed = CSV_CANONICAL_ADAPTERS[OPENVAS_CSV_V1.key](
            content,
            CsvSourceContext(source_instance, namespace),
        )
        return content, parsed

    original_content, original = adapt([first, second])
    reversed_content, reversed_rows = adapt([second, first])
    first_only_content, first_only = adapt([first])
    second_only_content, second_only = adapt([second])
    combined_content, combined = adapt([third, first, second])
    repeated_content, repeated = adapt([first, first.copy(), second])

    assert [len(result.records) for result in (original, reversed_rows, combined, repeated)] == [
        2,
        2,
        3,
        3,
    ]
    assert len(first_only.records) == len(second_only.records) == 1
    assert (
        len(
            {
                hashlib.sha256(content).digest()
                for content in (
                    original_content,
                    reversed_content,
                    first_only_content,
                    second_only_content,
                    combined_content,
                    repeated_content,
                )
            }
        )
        == 6
    )

    observed = {
        first_id: [
            original.records[0],
            reversed_rows.records[1],
            first_only.records[0],
            combined.records[1],
            repeated.records[0],
            repeated.records[1],
        ],
        second_id: [
            original.records[1],
            reversed_rows.records[0],
            second_only.records[0],
            combined.records[2],
            repeated.records[2],
        ],
    }
    for expected_id, records in observed.items():
        assert {row.source_occurrence_id.normalized for row in records} == {expected_id}
        assert {row.occurrence_strategy for row in records} == {OccurrenceStrategy.STRONG_ID}
        assert {row.processability.state for row in records} == {"PROCESSABLE"}
        assert len({row.identities.source_occurrence_sha256 for row in records}) == 1
    assert {row.record_sequence for row in observed[first_id]} == {1, 2}
    assert len({row.artifact_sha256 for row in observed[first_id]}) > 1
    assert (
        repeated.records[0].identities.source_occurrence_sha256
        == repeated.records[1].identities.source_occurrence_sha256
    )

    base_identity = original.records[0].identities.source_occurrence_sha256
    changed_id = adapt(
        [
            _row(
                OPENVAS_CSV_V1,
                **{"Result ID": "00000000-0000-4000-8000-000000000404"},
            )
        ]
    )[1].records[0]
    other_source = adapt([first], source_instance=OTHER_SOURCE_INSTANCE)[1].records[0]
    other_namespace = adapt([first], namespace="other-namespace")[1].records[0]
    other_key = _parse(
        replace(OPENVAS_CSV_V1, key="SYNTHETIC_OPENVAS_CSV_V1"),
        [first],
    ).records[0]
    other_version = _parse(replace(OPENVAS_CSV_V1, version=2), [first]).records[0]
    assert (
        len(
            {
                base_identity,
                changed_id.identities.source_occurrence_sha256,
                other_source.identities.source_occurrence_sha256,
                other_namespace.identities.source_occurrence_sha256,
                other_key.identities.source_occurrence_sha256,
                other_version.identities.source_occurrence_sha256,
            }
        )
        == 6
    )


def test_replay_distinguishes_all_states_and_preserves_one_decision_per_row() -> None:
    baseline_row = _row(TENABLE_CSV_V1)
    baseline = _parse(TENABLE_CSV_V1, [baseline_row], source_run_id="run-001").records
    duplicate = _parse(
        TENABLE_CSV_V1,
        [baseline_row, baseline_row.copy(), baseline_row.copy()],
        source_run_id="run-001",
    ).records
    reobserved = _parse(TENABLE_CSV_V1, [baseline_row], source_run_id="run-002").records
    new = _parse(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1, **{"Plugin ID": "2002"})],
        source_run_id="run-001",
    ).records
    variant = _parse(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1, **{"Plugin Output": "different evidence"})],
        source_run_id="run-001",
    ).records
    unsafe = _parse(TENABLE_CSV_V1, [baseline_row]).records
    assert [item.state for item in compare_csv_replay(baseline, duplicate)] == [
        ReplayState.DUPLICATE,
        ReplayState.DUPLICATE,
        ReplayState.DUPLICATE,
    ]
    assert compare_csv_replay(baseline, reobserved)[0].state is ReplayState.REOBSERVED
    assert compare_csv_replay(baseline, new)[0].state is ReplayState.NEW
    variant_decision = compare_csv_replay(baseline, variant)[0]
    assert variant_decision.state is ReplayState.EVIDENCE_VARIANT
    assert UniversalIssueCode.EVIDENCE_VARIANT in {issue.code for issue in variant_decision.issues}
    assert compare_csv_replay(baseline, unsafe)[0].state is ReplayState.NOT_PROCESSABLE
    assert compare_csv_replay((), new)[0].state is ReplayState.NEW


def test_replay_is_reproducible_and_baseline_order_independent() -> None:
    first = _row(TENABLE_CSV_V1, **{"Plugin ID": "1001"})
    second = _row(TENABLE_CSV_V1, **{"Plugin ID": "1002"})
    baseline = _parse(TENABLE_CSV_V1, [first, second], source_run_id="run-001").records
    current = _parse(TENABLE_CSV_V1, [second, first], source_run_id="run-001").records
    expected = compare_csv_replay(baseline, current)
    assert compare_csv_replay(tuple(reversed(baseline)), current) == expected
    assert compare_csv_replay(baseline, current) == expected
    assert len(expected) == len(current) == 2


def test_replay_decision_is_orthogonal_to_functional_classification() -> None:
    original = _parse(TENABLE_CSV_V1, [_row(TENABLE_CSV_V1)], source_run_id="run-001").records[0]
    baseline = (
        replace(original, classification="ACTIONABLE"),
        replace(original, classification="INFORMATIONAL"),
    )
    current = (
        replace(original, classification="REVIEW_REQUIRED"),
        replace(original, classification="INFORMATIONAL"),
    )
    decisions = compare_csv_replay(baseline, current)
    assert [item.record.classification for item in decisions] == [
        "REVIEW_REQUIRED",
        "INFORMATIONAL",
    ]
    assert [item.state for item in decisions] == [ReplayState.DUPLICATE] * 2


def test_evidence_absence_equivalence_variants_multiline_and_private_hash() -> None:
    empty = _parse(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1, **{"Plugin Output": ""})],
        source_run_id="run-001",
    ).records[0]
    empty_again = _parse(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1, **{"Plugin Output": ""})],
        source_run_id="run-001",
    ).records[0]
    present = _parse(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1, **{"Plugin Output": "line one\nline two"})],
        source_run_id="run-001",
    ).records[0]
    same_present = _parse(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1, **{"Plugin Output": "line one\nline two"})],
        source_run_id="run-001",
    ).records[0]
    different = _parse(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1, **{"Plugin Output": "different"})],
        source_run_id="run-001",
    ).records[0]
    assert empty.identities.evidence_fingerprint_sha256 is None
    absent = replace(empty, evidence=CanonicalField(PresenceState.ABSENT))
    assert compare_csv_replay((absent,), (empty_again,))[0].state is ReplayState.DUPLICATE
    assert compare_csv_replay((empty,), (empty_again,))[0].state is ReplayState.DUPLICATE
    assert compare_csv_replay((empty,), (present,))[0].state is ReplayState.EVIDENCE_VARIANT
    assert compare_csv_replay((present,), (same_present,))[0].state is ReplayState.DUPLICATE
    assert compare_csv_replay((present,), (different,))[0].state is ReplayState.EVIDENCE_VARIANT

    oversized = "x" * (MAX_FIELD_BYTES + 1)
    private = _parse(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1, **{"Plugin Output": oversized})],
        source_run_id="run-001",
    ).records[0]
    reference = private.evidence.raw_reference
    assert reference is not None
    assert reference.sha256 == hashlib.sha256(oversized.encode()).digest()
    assert private.identities.evidence_fingerprint_sha256 == private_evidence_fingerprint_v1(
        digest=reference.sha256,
        size_bytes=reference.size_bytes,
    )


def test_canonical_material_change_never_disappears_as_duplicate() -> None:
    baseline = _parse(TENABLE_CSV_V1, [_row(TENABLE_CSV_V1)], source_run_id="run-001").records
    changed = _parse(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1, Name="Changed title")],
        source_run_id="run-001",
    ).records
    decision = compare_csv_replay(baseline, changed)[0]
    assert decision.state is ReplayState.EVIDENCE_VARIANT
    assert UniversalIssueCode.CANONICAL_VARIANT in {issue.code for issue in decision.issues}


def test_mutation_guards_cover_forbidden_inputs_scope_zone_zero_and_cardinality() -> None:
    forbidden = {
        "row_number",
        "position",
        "filename",
        "path",
        "extension",
        "artifact_sha256",
        "import_id",
        "batch_id",
        "received_at",
        "tenant_id",
    }
    signatures = (
        inspect.signature(strong_occurrence_preimage_v1),
        inspect.signature(functional_occurrence_preimage_v1),
    )
    assert all(forbidden.isdisjoint(signature.parameters) for signature in signatures)

    row = _row(TENABLE_CSV_V1, Port="0")
    naive = _parse(TENABLE_CSV_V1, [row], source_observed_at="2026-09-01T10:11:12").records[0]
    utc = _parse(TENABLE_CSV_V1, [row], source_observed_at="2026-09-01T10:11:12+00:00").records[0]
    assert naive.port.state is PresenceState.PRESENT and naive.port.normalized == 0
    assert (
        naive.identities.occurrence_fingerprint_sha256
        != utc.identities.occurrence_fingerprint_sha256
    )

    different_run = _parse(TENABLE_CSV_V1, [row], source_observed_at="2026-09-02T10:11:12").records
    assert compare_csv_replay((naive,), different_run)[0].state is ReplayState.REOBSERVED
    triplicate = _parse(TENABLE_CSV_V1, [row, row.copy(), row.copy()], source_run_id="run-x")
    assert len(triplicate.records) == 3


def test_golden_vectors_freeze_preimages_hashes_processability_replay_and_issues() -> None:
    vectors = json.loads(FIXTURE.read_text())
    assert vectors["schema"] == "TIVM_CSV_OCCURRENCE_REPLAY_GOLDEN_V1"
    assert {item["name"] for item in vectors["vectors"]} == {
        "openvas_strong_id",
        "qualys_timestamp_fallback",
        "run_id_fallback",
        "observed_at_fallback_without_zone",
        "port_zero",
        "duplicate",
        "reobserved",
        "evidence_variant",
        "not_processable",
    }
    by_name = {item["name"]: item for item in vectors["vectors"]}
    definition_identity = b"\x11" * 32
    source_asset_identity = b"\x22" * 32
    exposure_identity = b"\x33" * 32

    def assert_product_output(
        name: str,
        *,
        preimage: bytes,
        row: object,
        decision: object,
        issues: list[str] | None = None,
    ) -> None:
        vector = by_name[name]
        assert preimage == bytes.fromhex(vector["preimage_hex"])
        assert len(preimage) == vector["length"]
        assert hashlib.sha256(preimage).hexdigest() == vector["sha256"]
        assert row.occurrence_strategy.value == vector["selected_basis"]
        assert row.processability.state == vector["processability"]
        assert decision.state.value == vector["replay_decision"]
        assert (issues if issues is not None else list(_issues(row))) == vector["issues"]

    strong_vector = by_name["openvas_strong_id"]
    strong_input = strong_vector["logical_input"]
    strong_row = _parse(
        OPENVAS_CSV_V1,
        [_row(OPENVAS_CSV_V1, **{"Result ID": strong_input["result_id"]})],
    ).records[0]
    strong_preimage = strong_occurrence_preimage_v1(
        contract_key=strong_input["contract"],
        contract_version=OPENVAS_CSV_V1.version,
        source_instance_id=SOURCE_INSTANCE,
        source_namespace=NAMESPACE,
        normalized_source_occurrence_id=strong_row.source_occurrence_id.normalized,
    )
    assert strong_row.source_occurrence_id.raw_bytes == strong_input["result_id"].encode()
    assert strong_row.source_occurrence_id.normalized == strong_input["result_id"].lower()
    assert (
        strong_row.identities.source_occurrence_sha256 == hashlib.sha256(strong_preimage).digest()
    )
    assert_product_output(
        "openvas_strong_id",
        preimage=strong_preimage,
        row=strong_row,
        decision=compare_csv_replay((), (strong_row,))[0],
    )

    timestamp_vector = by_name["qualys_timestamp_fallback"]
    timestamp_input = timestamp_vector["logical_input"]
    timestamp_row = _parse(
        QUALYS_TECHNICAL_REPORT_CSV_V1,
        [_row(QUALYS_TECHNICAL_REPORT_CSV_V1)],
    ).records[0]
    timestamp = timestamp_row.timestamps["Last Detected"]
    timestamp_preimage = functional_occurrence_preimage_v1(
        contract_key=timestamp_input["contract"],
        contract_version=QUALYS_TECHNICAL_REPORT_CSV_V1.version,
        source_instance_id=SOURCE_INSTANCE,
        source_namespace=NAMESPACE,
        definition_identity_sha256=definition_identity,
        source_asset_identity_sha256=source_asset_identity,
        exposure_identity_sha256=exposure_identity,
        basis=timestamp_row.occurrence_strategy.value,
        basis_value=timestamp.local_datetime,
        zone_basis=timestamp.zone_basis,
    )
    assert timestamp.local_datetime == timestamp_input["last_detected_local"]
    assert timestamp.zone_basis == timestamp_input["zone_basis"]
    assert timestamp.instant_utc is None
    assert_product_output(
        "qualys_timestamp_fallback",
        preimage=timestamp_preimage,
        row=timestamp_row,
        decision=compare_csv_replay((), (timestamp_row,))[0],
    )

    run_vector = by_name["run_id_fallback"]
    run_input = run_vector["logical_input"]
    run_row = _parse(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1)],
        source_run_id=run_input["source_run_id"],
    ).records[0]
    run_preimage = functional_occurrence_preimage_v1(
        contract_key=run_input["contract"],
        contract_version=TENABLE_CSV_V1.version,
        source_instance_id=SOURCE_INSTANCE,
        source_namespace=NAMESPACE,
        definition_identity_sha256=definition_identity,
        source_asset_identity_sha256=source_asset_identity,
        exposure_identity_sha256=exposure_identity,
        basis=run_row.occurrence_strategy.value,
        basis_value=run_row.source_run_id.normalized,
    )
    assert run_row.source_run_id.raw_bytes == run_input["source_run_id"].encode()
    assert run_row.source_run_id.normalized == run_input["source_run_id"]
    assert_product_output(
        "run_id_fallback",
        preimage=run_preimage,
        row=run_row,
        decision=compare_csv_replay((), (run_row,))[0],
    )

    observed_vector = by_name["observed_at_fallback_without_zone"]
    observed_input = observed_vector["logical_input"]
    observed_row = _parse(
        QUALYS_SCAN_RESULTS_CSV_V1,
        [_row(QUALYS_SCAN_RESULTS_CSV_V1)],
        source_observed_at=observed_input["source_observed_at"],
    ).records[0]
    observed = observed_row.source_observed_at
    observed_preimage = functional_occurrence_preimage_v1(
        contract_key=observed_input["contract"],
        contract_version=QUALYS_SCAN_RESULTS_CSV_V1.version,
        source_instance_id=SOURCE_INSTANCE,
        source_namespace=NAMESPACE,
        definition_identity_sha256=definition_identity,
        source_asset_identity_sha256=source_asset_identity,
        exposure_identity_sha256=exposure_identity,
        basis=observed_row.occurrence_strategy.value,
        basis_value=observed.local_datetime,
        zone_basis=observed.zone_basis,
    )
    assert observed.local_datetime == observed_input["source_observed_at"]
    assert observed.zone_basis == observed_input["zone_basis"]
    assert observed.instant_utc == observed_input["instant_utc"]
    assert_product_output(
        "observed_at_fallback_without_zone",
        preimage=observed_preimage,
        row=observed_row,
        decision=compare_csv_replay((), (observed_row,))[0],
    )

    port_vector = by_name["port_zero"]
    port_input = port_vector["logical_input"]
    port_row = _parse(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1, Port=port_input["port_raw"])],
        source_run_id="run-001",
    ).records[0]
    port_preimage = exposure_identity_preimage_v1(
        port=IdentityField(PresenceState.PRESENT, port_input["port_value"]),
        transport_protocol=IdentityField(PresenceState.PRESENT, port_input["protocol"]),
        application_service=IdentityField(PresenceState.ABSENT),
        url=IdentityField(PresenceState.ABSENT),
        tls_enabled=IdentityField(PresenceState.ABSENT),
        protocol_name=IdentityField(PresenceState.ABSENT),
        protocol_version=IdentityField(PresenceState.ABSENT),
        empty_equals_absent_fields=TENABLE_CSV_V1.empty_equals_absent_fields,
    )
    assert port_row.port.state.value == port_input["port_state"]
    assert port_row.port.normalized == port_input["port_value"]
    assert port_row.protocol.normalized == port_input["protocol"]
    assert port_row.identities.exposure_sha256 == hashlib.sha256(port_preimage).digest()
    assert_product_output(
        "port_zero",
        preimage=port_preimage,
        row=port_row,
        decision=compare_csv_replay((), (port_row,))[0],
    )

    duplicate_vector = by_name["duplicate"]
    duplicate_input = duplicate_vector["logical_input"]
    duplicate_baseline = _parse(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1, **{"Plugin Output": duplicate_input["evidence"]})],
        source_run_id="run-001",
    ).records[0]
    duplicate_row = _parse(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1, **{"Plugin Output": duplicate_input["evidence"]})],
        source_run_id="run-001",
    ).records[0]
    duplicate_preimage = inline_evidence_fingerprint_preimage_v1(
        duplicate_input["evidence"].encode()
    )
    duplicate_decision = compare_csv_replay((duplicate_baseline,), (duplicate_row,))[0]
    assert duplicate_row.evidence.raw_bytes == duplicate_input["evidence"].encode()
    assert (
        duplicate_row.identities.evidence_fingerprint_sha256
        == hashlib.sha256(duplicate_preimage).digest()
    )
    assert_product_output(
        "duplicate",
        preimage=duplicate_preimage,
        row=duplicate_row,
        decision=duplicate_decision,
        issues=[issue.code.value for issue in duplicate_decision.issues],
    )

    reobserved_vector = by_name["reobserved"]
    reobserved_input = reobserved_vector["logical_input"]
    reobserved_baseline = _parse(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1)],
        source_run_id=reobserved_input["baseline_source_run_id"],
    ).records[0]
    reobserved_row = _parse(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1)],
        source_run_id=reobserved_input["source_run_id"],
    ).records[0]
    reobserved_preimage = functional_occurrence_preimage_v1(
        contract_key=TENABLE_CSV_V1.key,
        contract_version=TENABLE_CSV_V1.version,
        source_instance_id=SOURCE_INSTANCE,
        source_namespace=NAMESPACE,
        definition_identity_sha256=definition_identity,
        source_asset_identity_sha256=source_asset_identity,
        exposure_identity_sha256=exposure_identity,
        basis=reobserved_row.occurrence_strategy.value,
        basis_value=reobserved_input["source_run_id"],
    )
    assert_product_output(
        "reobserved",
        preimage=reobserved_preimage,
        row=reobserved_row,
        decision=compare_csv_replay((reobserved_baseline,), (reobserved_row,))[0],
    )

    variant_vector = by_name["evidence_variant"]
    variant_input = variant_vector["logical_input"]
    variant_baseline = _parse(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1, **{"Plugin Output": variant_input["baseline_evidence"]})],
        source_run_id="run-001",
    ).records[0]
    variant_row = _parse(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1, **{"Plugin Output": variant_input["evidence"]})],
        source_run_id="run-001",
    ).records[0]
    variant_preimage = inline_evidence_fingerprint_preimage_v1(variant_input["evidence"].encode())
    variant_decision = compare_csv_replay((variant_baseline,), (variant_row,))[0]
    assert variant_row.evidence.raw_bytes == variant_input["evidence"].encode()
    assert (
        variant_row.identities.evidence_fingerprint_sha256
        == hashlib.sha256(variant_preimage).digest()
    )
    assert_product_output(
        "evidence_variant",
        preimage=variant_preimage,
        row=variant_row,
        decision=variant_decision,
        issues=[issue.code.value for issue in variant_decision.issues],
    )

    not_processable = by_name["not_processable"]
    assert not_processable["logical_input"]
    assert not_processable["selected_basis"] == OccurrenceStrategy.NONE.value
    assert not_processable["processability"] == "NOT_PROCESSABLE"
    assert not_processable["replay_decision"] == ReplayState.NOT_PROCESSABLE.value
    assert not_processable["issues"] == [UniversalIssueCode.MISSING_OCCURRENCE_BASIS.value]


def test_inline_evidence_fingerprint_is_domain_separated_from_plain_sha256() -> None:
    raw = b"synthetic evidence"
    assert inline_evidence_fingerprint_v1(raw) != hashlib.sha256(raw).digest()
