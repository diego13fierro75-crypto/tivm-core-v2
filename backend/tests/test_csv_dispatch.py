from __future__ import annotations

import csv
import hashlib
import io
import subprocess
import sys
from collections import Counter
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from uuid import UUID

import pytest

from tivm_core.modules.ingestion import csv_dispatch
from tivm_core.modules.ingestion.csv_dispatch import (
    CSV_CANONICAL_ADAPTERS,
    CsvDispatchSummary,
    CsvDryRunResult,
    CsvSourceContext,
    CsvValidationStatus,
    _canonical_sequence_digest,
    run_csv_dry_run,
)
from tivm_core.modules.ingestion.csv_recognition import (
    CSV_RECOGNITION_SIGNATURES,
    CsvRecognitionStatus,
)
from tivm_core.modules.ingestion.multiscanner_csv import (
    OPENVAS_CSV_V1,
    QUALYS_TECHNICAL_REPORT_CSV_V1,
    TENABLE_CSV_V1,
    CsvContract,
    CsvContractError,
    ParsedCsvArtifact,
)

SOURCE_CONTEXT = CsvSourceContext(
    source_instance_id=UUID("00000000-0000-7000-8000-00000000004b"),
    source_namespace="synthetic-dispatch",
)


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
    header: tuple[str, ...] | None = None,
) -> bytes:
    output = io.StringIO(newline="")
    terminator = "\r\n" if contract.record_terminator == "CRLF" else "\n"
    writer = csv.writer(output, lineterminator=terminator)
    if contract.header_search_end != 1:
        writer.writerows((("synthetic-meta-1", "synthetic-meta-2"), ("meta",), ("meta",)))
    effective_header = header or contract.header
    writer.writerow(effective_header)
    for row in rows:
        writer.writerow([row.get(column, "") for column in effective_header])
    for trailer_index in range(contract.trailer_record_count):
        writer.writerow((f"synthetic-footer-{trailer_index}",))
    return output.getvalue().encode()


class _SpyAdapter:
    def __init__(self, parsed: ParsedCsvArtifact) -> None:
        self.parsed = parsed
        self.calls: list[tuple[bytes, CsvSourceContext]] = []

    def __call__(self, content: bytes, source_context: CsvSourceContext) -> ParsedCsvArtifact:
        self.calls.append((content, source_context))
        return self.parsed


class _RaisingAdapter:
    def __init__(self, error: Exception) -> None:
        self.error = error
        self.calls = 0

    def __call__(self, content: bytes, source_context: CsvSourceContext) -> ParsedCsvArtifact:
        self.calls += 1
        raise self.error


def _direct(content: bytes, contract: CsvContract) -> ParsedCsvArtifact:
    return CSV_CANONICAL_ADAPTERS[contract.key](content, SOURCE_CONTEXT)


def test_source_context_is_required_keyword_only() -> None:
    content = _artifact(TENABLE_CSV_V1, [_row(TENABLE_CSV_V1)])
    with pytest.raises(TypeError):
        run_csv_dry_run(content)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        run_csv_dry_run(content, SOURCE_CONTEXT)  # type: ignore[misc]


def test_registry_is_immutable_complete_and_not_bound_to_context() -> None:
    expected_keys = (
        "TENABLE_CSV_V1",
        "OPENVAS_CSV_V1",
        "QUALYS_TECHNICAL_REPORT_CSV_V1",
        "QUALYS_SCAN_RESULTS_CSV_V1",
    )
    assert len(CSV_CANONICAL_ADAPTERS) == 4
    assert tuple(CSV_CANONICAL_ADAPTERS) == expected_keys
    assert set(CSV_CANONICAL_ADAPTERS) == set(expected_keys)
    with pytest.raises(TypeError):
        CSV_CANONICAL_ADAPTERS["OTHER"] = CSV_CANONICAL_ADAPTERS[TENABLE_CSV_V1.key]  # type: ignore[index]
    assert all(
        not hasattr(adapter, "source_context") for adapter in CSV_CANONICAL_ADAPTERS.values()
    )


def test_source_context_validates_types_without_normalizing_values() -> None:
    source_id = UUID("00000000-0000-7000-8000-00000000004d")
    context = CsvSourceContext(source_id, "  Mixed Case ñ  ")
    assert context.source_instance_id is source_id
    assert context.source_namespace == "  Mixed Case ñ  "

    with pytest.raises(TypeError, match="UUID"):
        CsvSourceContext(str(source_id), "synthetic")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="string"):
        CsvSourceContext(source_id, 7)  # type: ignore[arg-type]

    content = _artifact(TENABLE_CSV_V1, [_row(TENABLE_CSV_V1)])
    spy = _SpyAdapter(_direct(content, TENABLE_CSV_V1))
    run_csv_dry_run(
        content,
        source_context=context,
        adapters={TENABLE_CSV_V1.key: spy},
    )
    assert spy.calls == [(content, context)]
    assert spy.calls[0][1].source_namespace == "  Mixed Case ñ  "


def test_matched_adapter_receives_exact_bytes_and_context_once() -> None:
    content = _artifact(TENABLE_CSV_V1, [_row(TENABLE_CSV_V1)])
    spy = _SpyAdapter(_direct(content, TENABLE_CSV_V1))

    result = run_csv_dry_run(
        content,
        source_context=SOURCE_CONTEXT,
        adapters={TENABLE_CSV_V1.key: spy},
    )

    assert result.validation_status is CsvValidationStatus.ACCEPTED
    assert spy.calls == [(content, SOURCE_CONTEXT)]
    assert spy.calls[0][1] is SOURCE_CONTEXT
    assert result.canonical_records == spy.parsed.records
    assert result.canonical_records is not None
    assert result.canonical_records[0].source_instance_id == SOURCE_CONTEXT.source_instance_id
    assert result.canonical_records[0].source_namespace == SOURCE_CONTEXT.source_namespace


@pytest.mark.parametrize(
    ("content", "signatures", "expected_status", "expected_reason"),
    [
        (b"", CSV_RECOGNITION_SIGNATURES, CsvRecognitionStatus.INVALID_INPUT, "EMPTY_CONTENT"),
        (
            b"\xff\xfe\x80",
            CSV_RECOGNITION_SIGNATURES,
            CsvRecognitionStatus.INVALID_INPUT,
            "INVALID_ENCODING",
        ),
        (
            b'Plugin ID,"unterminated',
            CSV_RECOGNITION_SIGNATURES,
            CsvRecognitionStatus.INVALID_INPUT,
            "MALFORMED_CSV",
        ),
        (
            b"Synthetic A,Synthetic B\r\n",
            CSV_RECOGNITION_SIGNATURES,
            CsvRecognitionStatus.UNKNOWN,
            "NO_SIGNATURE_MATCH",
        ),
    ],
)
def test_nonmatched_recognition_never_runs_adapter(
    content: bytes,
    signatures: tuple[object, ...],
    expected_status: CsvRecognitionStatus,
    expected_reason: str,
) -> None:
    adapter = _RaisingAdapter(AssertionError("adapter must not run"))
    result = run_csv_dry_run(
        content,
        source_context=SOURCE_CONTEXT,
        signatures=signatures,  # type: ignore[arg-type]
        adapters={TENABLE_CSV_V1.key: adapter},
    )
    assert result.recognition.status is expected_status
    assert result.recognition.reason_code == expected_reason
    assert result.validation_status is CsvValidationStatus.NOT_RUN
    assert result.validation_reason_code is None
    assert result.canonical_records is None
    assert result.summary is None
    assert adapter.calls == 0


def test_ambiguous_and_duplicate_recognition_never_run_adapter() -> None:
    content = _artifact(TENABLE_CSV_V1, [_row(TENABLE_CSV_V1)])
    tenable = CSV_RECOGNITION_SIGNATURES[0]
    ambiguous_signatures = (
        tenable,
        replace(tenable, contract_key=OPENVAS_CSV_V1.key),
    )
    adapter = _RaisingAdapter(AssertionError("adapter must not run"))
    ambiguous = run_csv_dry_run(
        content,
        source_context=SOURCE_CONTEXT,
        signatures=ambiguous_signatures,
        adapters={TENABLE_CSV_V1.key: adapter},
    )
    duplicate_header = (*TENABLE_CSV_V1.header, TENABLE_CSV_V1.header[0])
    duplicate = run_csv_dry_run(
        _artifact(TENABLE_CSV_V1, [], header=duplicate_header),
        source_context=SOURCE_CONTEXT,
        adapters={TENABLE_CSV_V1.key: adapter},
    )
    assert ambiguous.recognition.status is CsvRecognitionStatus.AMBIGUOUS
    assert ambiguous.recognition.candidate_keys == tuple(
        sorted((TENABLE_CSV_V1.key, OPENVAS_CSV_V1.key))
    )
    assert duplicate.recognition.status is CsvRecognitionStatus.INVALID_INPUT
    assert duplicate.recognition.reason_code == "DUPLICATE_COLUMNS"
    assert ambiguous.validation_status is duplicate.validation_status is CsvValidationStatus.NOT_RUN
    assert adapter.calls == 0


def test_missing_adapter_rejects_without_fallback() -> None:
    content = _artifact(TENABLE_CSV_V1, [_row(TENABLE_CSV_V1)])
    unrelated = _RaisingAdapter(AssertionError("fallback must not run"))
    result = run_csv_dry_run(
        content,
        source_context=SOURCE_CONTEXT,
        adapters={OPENVAS_CSV_V1.key: unrelated},
    )
    assert result.recognition.status is CsvRecognitionStatus.MATCHED
    assert result.validation_status is CsvValidationStatus.REJECTED
    assert result.validation_reason_code == "ADAPTER_NOT_REGISTERED"
    assert result.canonical_records is result.summary is None
    assert unrelated.calls == 0


def test_contract_error_is_rejected_and_unexpected_error_propagates() -> None:
    content = _artifact(TENABLE_CSV_V1, [_row(TENABLE_CSV_V1)])
    contractual = _RaisingAdapter(CsvContractError("SYNTHETIC_CONTRACT_CODE", "safe"))
    rejected = run_csv_dry_run(
        content,
        source_context=SOURCE_CONTEXT,
        adapters={TENABLE_CSV_V1.key: contractual},
    )
    assert rejected.validation_status is CsvValidationStatus.REJECTED
    assert rejected.validation_reason_code == "SYNTHETIC_CONTRACT_CODE"
    assert contractual.calls == 1

    unexpected = _RaisingAdapter(RuntimeError("programming error"))
    with pytest.raises(RuntimeError, match="programming error"):
        run_csv_dry_run(
            content,
            source_context=SOURCE_CONTEXT,
            adapters={TENABLE_CSV_V1.key: unexpected},
        )
    assert unexpected.calls == 1


@pytest.mark.parametrize(
    "content",
    [
        _artifact(TENABLE_CSV_V1, []),
        _artifact(
            TENABLE_CSV_V1,
            [_row(TENABLE_CSV_V1)],
            header=(*TENABLE_CSV_V1.header, "Synthetic Additional"),
        ),
    ],
)
def test_recognized_but_contractually_incomplete_artifact_is_rejected(content: bytes) -> None:
    result = run_csv_dry_run(content, source_context=SOURCE_CONTEXT)
    assert result.recognition.status is CsvRecognitionStatus.MATCHED
    assert result.validation_status is CsvValidationStatus.REJECTED
    assert result.validation_reason_code == "UNSUPPORTED_SOURCE_CONTRACT"
    assert result.canonical_records is result.summary is None


def test_accepted_mixed_processability_preserves_rows_order_and_issues() -> None:
    contract = QUALYS_TECHNICAL_REPORT_CSV_V1
    rows = [_row(contract), _row(contract, QID="")]
    content = _artifact(contract, rows)
    direct = _direct(content, contract)

    result = run_csv_dry_run(content, source_context=SOURCE_CONTEXT)

    assert result.recognition.status is CsvRecognitionStatus.MATCHED
    assert result.validation_status is CsvValidationStatus.ACCEPTED
    assert result.canonical_records == direct.records
    assert result.canonical_records is not None
    assert [record.record_sequence for record in result.canonical_records] == [1, 2]
    assert [record.processability.state for record in result.canonical_records] == [
        "PROCESSABLE",
        "NOT_PROCESSABLE",
    ]
    assert result.summary is not None
    assert result.summary.canonical_count == 2
    assert result.summary.processable_count == 1
    assert result.summary.not_processable_count == 1
    assert result.summary.canonical_count == (
        result.summary.processable_count + result.summary.not_processable_count
    )
    expected_issues = Counter(
        issue.code.value for record in direct.records for issue in record.issues
    )
    assert result.summary.issue_count == sum(expected_issues.values())
    assert result.summary.issue_code_counts == tuple(
        sorted(expected_issues.items(), key=lambda item: item[0].encode("utf-8"))
    )
    assert any(count > 1 for _code, count in result.summary.issue_code_counts)


def test_public_digest_matches_independent_end_to_end_preimage_and_literal() -> None:
    contract = QUALYS_TECHNICAL_REPORT_CSV_V1
    content = _artifact(
        contract,
        [
            _row(contract),
            _row(
                contract,
                QID="1002",
                Title="Synthetic Qualys definition with a deliberately longer title",
            ),
        ],
    )
    result = run_csv_dry_run(content, source_context=SOURCE_CONTEXT)
    assert result.canonical_records is not None
    assert result.summary is not None

    record_bytes = tuple(record.canonical_bytes() for record in result.canonical_records)
    assert len(record_bytes) == 2
    assert len(record_bytes[0]) != len(record_bytes[1])
    preimage = bytearray(b"TIVM_CSV_DRY_RUN_CANONICAL_SEQUENCE_V1\x00")
    for value in record_bytes:
        preimage.extend(len(value).to_bytes(8, byteorder="big", signed=False))
        preimage.extend(value)
    independent_digest = hashlib.sha256(preimage).hexdigest()
    expected = "ba2689a4bf34ff6fd8854d1dd3f85d0a32cdf63002e60509e667023321b4d865"

    assert independent_digest == expected
    assert result.summary.canonical_digest_sha256 == expected


def test_three_byte_identical_rows_are_preserved_without_deduplication() -> None:
    row = _row(TENABLE_CSV_V1)
    content = _artifact(TENABLE_CSV_V1, [row, row.copy(), row.copy()])
    direct = _direct(content, TENABLE_CSV_V1)
    spy = _SpyAdapter(direct)

    result = run_csv_dry_run(
        content,
        source_context=SOURCE_CONTEXT,
        adapters={TENABLE_CSV_V1.key: spy},
    )

    assert spy.calls == [(content, SOURCE_CONTEXT)]
    assert result.canonical_records == direct.records
    assert result.canonical_records is not None
    assert result.summary is not None
    assert result.summary.canonical_count == len(result.canonical_records) == 3
    assert [record.record_sequence for record in result.canonical_records] == [1, 2, 3]
    assert len({record.raw_record_sha256 for record in result.canonical_records}) == 1
    first_issue_codes = tuple(issue.code.value for issue in result.canonical_records[0].issues)
    assert first_issue_codes
    assert all(
        tuple(issue.code.value for issue in record.issues) == first_issue_codes
        for record in result.canonical_records
    )
    assert result.summary.issue_count == 3 * len(first_issue_codes)
    assert result.summary.issue_code_counts == tuple(
        sorted(
            Counter(code for code in first_issue_codes for _index in range(3)).items(),
            key=lambda item: item[0].encode("utf-8"),
        )
    )
    first_state = result.canonical_records[0].processability.state
    assert all(record.processability.state == first_state for record in result.canonical_records)


def test_accepted_all_not_processable_remains_accepted_and_repeatable() -> None:
    content = _artifact(
        TENABLE_CSV_V1,
        [_row(TENABLE_CSV_V1), _row(TENABLE_CSV_V1, **{"Plugin ID": "1002"})],
    )
    results = tuple(run_csv_dry_run(content, source_context=SOURCE_CONTEXT) for _index in range(3))
    assert results[0] == results[1] == results[2]
    result = results[0]
    assert result.validation_status is CsvValidationStatus.ACCEPTED
    assert result.summary is not None
    assert result.summary.canonical_count == 2
    assert result.summary.processable_count == 0
    assert result.summary.not_processable_count == 2
    assert result.canonical_records is not None
    assert tuple(record.record_sequence for record in result.canonical_records) == (1, 2)


def test_explicit_context_change_preserves_recognition_but_can_change_canonical_bytes() -> None:
    contract = QUALYS_TECHNICAL_REPORT_CSV_V1
    content = _artifact(contract, [_row(contract)])
    other_context = CsvSourceContext(
        UUID("00000000-0000-7000-8000-00000000004c"),
        "synthetic-dispatch-other",
    )
    first = run_csv_dry_run(content, source_context=SOURCE_CONTEXT)
    second = run_csv_dry_run(content, source_context=other_context)
    assert first.recognition == second.recognition
    assert first.canonical_records is not None and second.canonical_records is not None
    assert (
        first.canonical_records[0].canonical_bytes()
        != second.canonical_records[0].canonical_bytes()
    )
    assert first.canonical_records[0].identities != second.canonical_records[0].identities
    assert first.summary is not None and second.summary is not None
    assert first.summary.canonical_digest_sha256 != second.summary.canonical_digest_sha256


def test_public_types_are_immutable_and_have_no_ambiguous_boolean_state() -> None:
    content = _artifact(TENABLE_CSV_V1, [_row(TENABLE_CSV_V1)])
    result = run_csv_dry_run(content, source_context=SOURCE_CONTEXT)
    with pytest.raises(FrozenInstanceError):
        SOURCE_CONTEXT.source_namespace = "changed"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        result.validation_status = CsvValidationStatus.REJECTED  # type: ignore[misc]
    assert result.summary is not None
    with pytest.raises(FrozenInstanceError):
        result.summary.canonical_count = 0  # type: ignore[misc]
    for name in ("success", "valid", "accepted", "processable", "published"):
        assert not hasattr(CsvDryRunResult, name)
        assert not hasattr(result, name)


def test_dispatch_summary_has_an_unambiguous_public_name() -> None:
    assert CsvDispatchSummary.__name__ == "CsvDispatchSummary"
    assert not hasattr(csv_dispatch, "Csv" + "DryRun" + "Summary")


def test_accepted_direct_construction_rejects_every_summary_contradiction() -> None:
    contract = QUALYS_TECHNICAL_REPORT_CSV_V1
    content = _artifact(contract, [_row(contract), _row(contract, QID="")])
    accepted = run_csv_dry_run(content, source_context=SOURCE_CONTEXT)
    assert accepted.canonical_records is not None
    assert accepted.summary is not None
    records = accepted.canonical_records
    summary = accepted.summary

    exact = CsvDryRunResult(
        recognition=accepted.recognition,
        validation_status=CsvValidationStatus.ACCEPTED,
        validation_reason_code=None,
        canonical_records=records,
        summary=summary,
    )
    assert exact == accepted

    wrong_processability = replace(
        summary,
        processable_count=summary.canonical_count,
        not_processable_count=0,
    )
    extra_issue_counts = tuple(
        sorted(
            (*summary.issue_code_counts, ("SYNTHETIC_EXTRA_ISSUE", 1)),
            key=lambda item: item[0].encode("utf-8"),
        )
    )
    wrong_issue_count = replace(
        summary,
        issue_count=summary.issue_count + 1,
        issue_code_counts=extra_issue_counts,
    )
    renamed_issue_counts = tuple(
        sorted(
            (
                ("SYNTHETIC_RENAMED_ISSUE", count) if index == 0 else (code, count)
                for index, (code, count) in enumerate(summary.issue_code_counts)
            ),
            key=lambda item: item[0].encode("utf-8"),
        )
    )
    wrong_issue_codes = replace(summary, issue_code_counts=renamed_issue_counts)
    wrong_digest = replace(summary, canonical_digest_sha256="0" * 64)
    wrong_canonical_count = replace(
        summary,
        canonical_count=summary.canonical_count + 1,
        processable_count=summary.processable_count + 1,
    )

    for contradictory_summary in (
        wrong_processability,
        wrong_issue_count,
        wrong_issue_codes,
        wrong_digest,
        wrong_canonical_count,
    ):
        with pytest.raises(ValueError, match="does not match canonical records"):
            CsvDryRunResult(
                recognition=accepted.recognition,
                validation_status=CsvValidationStatus.ACCEPTED,
                validation_reason_code=None,
                canonical_records=records,
                summary=contradictory_summary,
            )

    with pytest.raises(TypeError, match="exactly a tuple"):
        CsvDryRunResult(
            recognition=accepted.recognition,
            validation_status=CsvValidationStatus.ACCEPTED,
            validation_reason_code=None,
            canonical_records=list(records),  # type: ignore[arg-type]
            summary=summary,
        )


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        ((), "955a84aac3fc9935c207efa426538f15dae63351a583bd1be10afd50f899ca37"),
        ((b"a",), "5291ec17aa52bc4f24496be8f56f18575a4f21aece86ef1cf25f6c9b8b2fa895"),
        (
            (b"a", b"bc"),
            "841863cdbf01ae8d85ca3225ff49c25ae440c08894d0ed10149ece00d7c16a3c",
        ),
        (
            (b"bc", b"a"),
            "b7fb9161a25fbb58e6959a78ac6c5a970d274c460eaed4d6a4334188580d5a9d",
        ),
        ((b"b",), "1a2cc7f8e01bb2802f9f75ded09d17290f19889aef409377e61510a07d30598a"),
    ],
)
def test_canonical_sequence_digest_independent_golden_vectors(
    values: tuple[bytes, ...], expected: str
) -> None:
    assert _canonical_sequence_digest(values) == expected
    assert len(expected) == 64 and expected == expected.lower()


def test_canonical_sequence_digest_exact_repetition() -> None:
    expected = "5291ec17aa52bc4f24496be8f56f18575a4f21aece86ef1cf25f6c9b8b2fa895"
    assert _canonical_sequence_digest((b"a",)) == expected
    assert _canonical_sequence_digest((b"a",)) == expected


def test_summary_rejects_invalid_counts_and_issue_order() -> None:
    digest = "0" * 64
    with pytest.raises(ValueError, match="do not balance"):
        CsvDispatchSummary(2, 1, 0, 0, (), digest)
    with pytest.raises(ValueError, match="UTF-8 byte ordered"):
        CsvDispatchSummary(0, 0, 0, 2, (("Z", 1), ("A", 1)), digest)


def test_pure_dispatch_import_does_not_load_persistence_modules() -> None:
    source_root = Path(__file__).resolve().parents[1] / "src"
    probe = f"""
import sys
sys.path.insert(0, {str(source_root)!r})
import tivm_core.modules.ingestion.csv_dispatch
forbidden = (
    "sqlalchemy",
    "alembic",
    "psycopg",
    "tivm_core.db",
    "tivm_core.modules.asset_identity.models",
    "tivm_core.modules.iam.models",
    "tivm_core.modules.ingestion.models",
    "tivm_core.modules.ingestion.universal_service",
    "tivm_core.modules.source_management.models",
    "tivm_core.modules.vulnerability_management.models",
)
loaded = sorted(
    name
    for name in sys.modules
    if any(name == blocked or name.startswith(blocked + ".") for blocked in forbidden)
)
if loaded:
    raise SystemExit("forbidden modules loaded: " + ",".join(loaded))
"""
    completed = subprocess.run(
        [sys.executable, "-B", "-c", probe],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr
