from __future__ import annotations

import csv
import io
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from uuid import UUID

import pytest

from tivm_core.modules.ingestion.csv_recognition import (
    CSV_RECOGNITION_SIGNATURES,
    CsvRecognitionStatus,
    recognize_csv_contract,
)
from tivm_core.modules.ingestion.multiscanner_csv import (
    CSV_CONTRACTS,
    OPENVAS_CSV_V1,
    QUALYS_SCAN_RESULTS_CSV_V1,
    QUALYS_TECHNICAL_REPORT_CSV_V1,
    TENABLE_CSV_V1,
    CsvContract,
    CsvContractError,
    parse_csv_artifact,
)

REVERSED_SIGNATURES = tuple(reversed(CSV_RECOGNITION_SIGNATURES))
SOURCE_INSTANCE_ID = UUID("00000000-0000-7000-8000-00000000004b")


def _content(
    contract: CsvContract,
    *,
    header: tuple[str, ...] | None = None,
    preamble: tuple[tuple[str, ...], ...] | None = None,
    rows: tuple[tuple[str, ...], ...] = (),
) -> bytes:
    if preamble is None:
        preamble = () if contract.header_search_start == 1 else (("synthetic preamble",),)
    output = io.StringIO(newline="")
    writer = csv.writer(
        output,
        delimiter=contract.delimiter,
        quotechar=contract.quotechar,
        lineterminator="\r\n" if contract.record_terminator == "CRLF" else "\n",
    )
    writer.writerows(preamble)
    writer.writerow(header or contract.header)
    writer.writerows(rows)
    return output.getvalue().encode("utf-8")


def _recognize_in_both_signature_orders(content: bytes):
    normal = recognize_csv_contract(content)
    reversed_result = recognize_csv_contract(content, signatures=REVERSED_SIGNATURES)
    assert reversed_result == normal
    return normal


@pytest.mark.parametrize("contract", CSV_CONTRACTS, ids=lambda contract: contract.key)
def test_each_approved_contract_is_matched_by_its_observed_header(contract: CsvContract) -> None:
    result = recognize_csv_contract(_content(contract))
    assert result.status is CsvRecognitionStatus.MATCHED
    assert result.contract_key == contract.key
    assert result.candidate_keys == ()


def test_filename_and_extension_cannot_influence_recognition(tmp_path: Path) -> None:
    content = _content(OPENVAS_CSV_V1)
    misleading = tmp_path / "qualys-technical-report.csv"
    unrelated_extension = tmp_path / "artifact.bin"
    misleading.write_bytes(content)
    unrelated_extension.write_bytes(content)

    first = recognize_csv_contract(misleading.read_bytes())
    second = recognize_csv_contract(unrelated_extension.read_bytes())
    assert first == second
    assert first.contract_key == OPENVAS_CSV_V1.key


@pytest.mark.parametrize(
    ("content", "reason_code"),
    [
        (b"", "EMPTY_CONTENT"),
        (b"\xff\xfe\x80", "INVALID_ENCODING"),
        (b'Plugin ID,"unterminated', "MALFORMED_CSV"),
    ],
)
def test_invalid_inputs_fail_closed(content: bytes, reason_code: str) -> None:
    result = recognize_csv_contract(content)
    assert result.status is CsvRecognitionStatus.INVALID_INPUT
    assert result.contract_key is None
    assert result.reason_code == reason_code


def test_data_row_encoding_cannot_override_a_valid_header_match() -> None:
    content = _content(TENABLE_CSV_V1) + b"\xff\r\n"
    result = recognize_csv_contract(content)
    assert result.status is CsvRecognitionStatus.MATCHED
    assert result.contract_key == TENABLE_CSV_V1.key


def test_unknown_and_incomplete_headers_abstain() -> None:
    unknown = recognize_csv_contract(b"Synthetic A,Synthetic B\r\n")
    incomplete_header = tuple(column for column in TENABLE_CSV_V1.header if column != "Description")
    incomplete = recognize_csv_contract(_content(TENABLE_CSV_V1, header=incomplete_header))

    assert unknown.status is CsvRecognitionStatus.UNKNOWN
    assert incomplete.status is CsvRecognitionStatus.UNKNOWN
    assert unknown.contract_key is incomplete.contract_key is None


@pytest.mark.parametrize("contract", CSV_CONTRACTS, ids=lambda contract: contract.key)
def test_removing_each_contract_discriminant_prevents_recognition(contract: CsvContract) -> None:
    removed = contract.required_markers[0]
    mutated = tuple(column for column in contract.header if column != removed)
    result = recognize_csv_contract(_content(contract, header=mutated))
    assert result.status is CsvRecognitionStatus.UNKNOWN
    assert result.contract_key is None


def test_ambiguous_candidates_are_complete_sorted_and_stable() -> None:
    tenable = CSV_RECOGNITION_SIGNATURES[0]
    second = replace(tenable, contract_key=OPENVAS_CSV_V1.key)
    signatures = (tenable, second)
    expected = tuple(sorted((TENABLE_CSV_V1.key, OPENVAS_CSV_V1.key)))

    results = tuple(
        recognize_csv_contract(_content(TENABLE_CSV_V1), signatures=signatures) for _ in range(3)
    )
    assert all(result.status is CsvRecognitionStatus.AMBIGUOUS for result in results)
    assert all(result.contract_key is None for result in results)
    assert all(result.candidate_keys == expected for result in results)
    assert results[0] == results[1] == results[2]


def test_additional_columns_and_embedded_delimiters_are_innocuous() -> None:
    extra = "Synthetic, quoted column"
    header = (*TENABLE_CSV_V1.header, extra)
    result = recognize_csv_contract(_content(TENABLE_CSV_V1, header=header))
    assert result.status is CsvRecognitionStatus.MATCHED
    assert result.contract_key == TENABLE_CSV_V1.key


def test_required_column_order_is_enforced() -> None:
    canonical = recognize_csv_contract(_content(OPENVAS_CSV_V1))
    reordered = list(OPENVAS_CSV_V1.header)
    reordered[0], reordered[1] = reordered[1], reordered[0]
    changed = recognize_csv_contract(_content(OPENVAS_CSV_V1, header=tuple(reordered)))
    assert canonical.status is CsvRecognitionStatus.MATCHED
    assert changed.status is CsvRecognitionStatus.UNKNOWN


def test_duplicate_known_columns_are_invalid() -> None:
    duplicated = (*TENABLE_CSV_V1.header, TENABLE_CSV_V1.header[0])
    result = _recognize_in_both_signature_orders(_content(TENABLE_CSV_V1, header=duplicated))
    assert result.status is CsvRecognitionStatus.INVALID_INPUT
    assert result.reason_code == "DUPLICATE_COLUMNS"


@pytest.mark.parametrize(
    ("contract", "foreign_column"),
    [
        (QUALYS_TECHNICAL_REPORT_CSV_V1, "Result Errors"),
        (QUALYS_SCAN_RESULTS_CSV_V1, "First Detected"),
    ],
    ids=("technical_ignores_scan_preamble", "scan_ignores_technical_preamble"),
)
def test_foreign_duplicate_preamble_cannot_invalidate_valid_qualys_header(
    contract: CsvContract, foreign_column: str
) -> None:
    content = _content(
        contract,
        preamble=(("synthetic preamble",), (foreign_column, foreign_column)),
    )
    result = _recognize_in_both_signature_orders(content)
    assert result.status is CsvRecognitionStatus.MATCHED
    assert result.contract_key == contract.key


@pytest.mark.parametrize(
    "contract",
    (QUALYS_TECHNICAL_REPORT_CSV_V1, QUALYS_SCAN_RESULTS_CSV_V1),
    ids=lambda contract: contract.key,
)
def test_duplicate_required_column_is_invalid_for_each_qualys_family(
    contract: CsvContract,
) -> None:
    duplicated = (*contract.header, contract.header[0])
    result = _recognize_in_both_signature_orders(_content(contract, header=duplicated))
    assert result.status is CsvRecognitionStatus.INVALID_INPUT
    assert result.reason_code == "DUPLICATE_COLUMNS"


def test_duplicate_unknown_additional_column_remains_allowed() -> None:
    header = (*TENABLE_CSV_V1.header, "Synthetic Additional", "Synthetic Additional")
    result = _recognize_in_both_signature_orders(_content(TENABLE_CSV_V1, header=header))
    assert result.status is CsvRecognitionStatus.MATCHED
    assert result.contract_key == TENABLE_CSV_V1.key


def test_repeated_header_in_search_range_is_invalid() -> None:
    content = _content(
        QUALYS_TECHNICAL_REPORT_CSV_V1,
        preamble=(("synthetic preamble",), QUALYS_TECHNICAL_REPORT_CSV_V1.header),
    )
    result = _recognize_in_both_signature_orders(content)
    assert result.status is CsvRecognitionStatus.INVALID_INPUT
    assert result.reason_code == "MULTIPLE_HEADERS"


def test_recognition_with_unknown_column_does_not_replace_canonical_validation() -> None:
    header = (*TENABLE_CSV_V1.header, "Synthetic Additional")
    content = _content(
        TENABLE_CSV_V1,
        header=header,
        rows=(tuple("" for _column in header),),
    )
    result = _recognize_in_both_signature_orders(content)
    assert result.status is CsvRecognitionStatus.MATCHED
    assert result.contract_key == TENABLE_CSV_V1.key
    with pytest.raises(CsvContractError) as adapter_rejection:
        parse_csv_artifact(
            content,
            source_instance_id=SOURCE_INSTANCE_ID,
            source_namespace="synthetic-recognition-boundary",
            contracts=(TENABLE_CSV_V1,),
        )
    assert adapter_rejection.value.code == "UNSUPPORTED_SOURCE_CONTRACT"


def test_header_only_recognition_does_not_replace_canonical_validation() -> None:
    content = _content(TENABLE_CSV_V1)
    result = _recognize_in_both_signature_orders(content)
    assert result.status is CsvRecognitionStatus.MATCHED
    assert result.contract_key == TENABLE_CSV_V1.key
    with pytest.raises(CsvContractError) as adapter_rejection:
        parse_csv_artifact(
            content,
            source_instance_id=SOURCE_INSTANCE_ID,
            source_namespace="synthetic-recognition-boundary",
            contracts=(TENABLE_CSV_V1,),
        )
    assert adapter_rejection.value.code == "UNSUPPORTED_SOURCE_CONTRACT"


@pytest.mark.parametrize("contract", CSV_CONTRACTS, ids=lambda contract: contract.key)
def test_matched_result_never_implies_processability(contract: CsvContract) -> None:
    result = _recognize_in_both_signature_orders(_content(contract))
    assert result.status is CsvRecognitionStatus.MATCHED
    assert not hasattr(result, "processability")


def test_universal_service_reexports_shared_types_with_object_identity() -> None:
    from tivm_core.modules.ingestion import universal_service, universal_types

    for name in (
        "CanonicalIssueV1",
        "CanonicalProcessabilityV1",
        "StrictFrozenModel",
        "TextFieldValueV1",
    ):
        assert getattr(universal_service, name) is getattr(universal_types, name)


def test_qualys_header_requires_an_authorized_preamble_position() -> None:
    too_short = recognize_csv_contract(_content(QUALYS_TECHNICAL_REPORT_CSV_V1, preamble=()))
    too_long = recognize_csv_contract(
        _content(
            QUALYS_SCAN_RESULTS_CSV_V1,
            preamble=tuple((f"synthetic preamble {index}",) for index in range(16)),
        )
    )
    assert too_short.status is CsvRecognitionStatus.UNKNOWN
    assert too_long.status is CsvRecognitionStatus.UNKNOWN


def test_header_like_preamble_at_an_unauthorized_position_does_not_match() -> None:
    content = _content(
        TENABLE_CSV_V1,
        preamble=(("synthetic preamble",),),
    )
    result = recognize_csv_contract(content)
    assert result.status is CsvRecognitionStatus.UNKNOWN
    assert result.contract_key is None


def test_pure_csv_import_route_does_not_load_persistence_modules() -> None:
    source_root = Path(__file__).resolve().parents[1] / "src"
    probe = f"""
import sys
sys.path.insert(0, {str(source_root)!r})
import tivm_core.modules.ingestion.csv_recognition
import tivm_core.modules.ingestion.multiscanner_csv
import tivm_core.modules.ingestion.tenable_nessus_csv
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
