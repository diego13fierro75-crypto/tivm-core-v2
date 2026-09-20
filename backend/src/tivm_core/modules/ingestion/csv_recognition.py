"""Reconocimiento CSV puro, determinista y cerrado para contratos aprobados."""

from __future__ import annotations

import csv
import io
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from tivm_core.modules.ingestion.multiscanner_csv import (
    CSV_CONTRACTS,
    MAX_ARTIFACT_BYTES,
    CsvContract,
)


class CsvRecognitionStatus(StrEnum):
    MATCHED = "MATCHED"
    UNKNOWN = "UNKNOWN"
    AMBIGUOUS = "AMBIGUOUS"
    INVALID_INPUT = "INVALID_INPUT"


@dataclass(frozen=True, slots=True)
class CsvRecognitionSignature:
    contract_key: str
    required_columns: frozenset[str]
    discriminant_columns: frozenset[str]
    forbidden_columns: frozenset[str]
    column_order: tuple[str, ...]
    header_search_start: int
    header_search_end: int
    encoding: str
    delimiter: str
    quotechar: str

    def __post_init__(self) -> None:
        if (
            not self.contract_key
            or not self.required_columns
            or set(self.column_order) != self.required_columns
            or len(self.column_order) != len(self.required_columns)
            or not self.discriminant_columns
            or not self.discriminant_columns <= self.required_columns
            or self.forbidden_columns & self.required_columns
            or not 1 <= self.header_search_start <= self.header_search_end
            or self.encoding != "UTF-8_FIELD_STRICT"
            or len(self.delimiter) != 1
            or len(self.quotechar) != 1
        ):
            raise ValueError("invalid CSV recognition signature")


@dataclass(frozen=True, slots=True)
class CsvRecognitionResult:
    """Resultado cerrado de reconocimiento estructural de encabezados.

    ``MATCHED`` solo afirma que se reconocio una unica familia contractual por
    un encabezado situado en su rango permitido. No valida que el artifact sea
    importable, aceptable por el adapter canonico o procesable. El consumidor
    debe ejecutar despues el adapter canonico y conservar fail-closed cualquier
    rechazo que este produzca.
    """

    status: CsvRecognitionStatus
    contract_key: str | None = None
    candidate_keys: tuple[str, ...] = ()
    reason_code: str | None = None

    def __post_init__(self) -> None:
        matched = self.status is CsvRecognitionStatus.MATCHED
        ambiguous = self.status is CsvRecognitionStatus.AMBIGUOUS
        if matched != (self.contract_key is not None):
            raise ValueError("MATCHED must select exactly one contract")
        if matched and (self.candidate_keys or self.reason_code is not None):
            raise ValueError("MATCHED cannot expose candidates or an error reason")
        if ambiguous != (len(self.candidate_keys) >= 2):
            raise ValueError("AMBIGUOUS must expose at least two candidates")
        if self.candidate_keys != tuple(sorted(set(self.candidate_keys))):
            raise ValueError("candidate keys must be unique and sorted")
        if not ambiguous and self.candidate_keys:
            raise ValueError("only AMBIGUOUS may expose candidate keys")
        if self.status in {CsvRecognitionStatus.UNKNOWN, CsvRecognitionStatus.INVALID_INPUT} and (
            self.contract_key is not None or self.reason_code is None
        ):
            raise ValueError("closed recognition result has an invalid shape")


def _signature(contract: CsvContract) -> CsvRecognitionSignature:
    return CsvRecognitionSignature(
        contract_key=contract.key,
        required_columns=frozenset(contract.required_headers),
        discriminant_columns=frozenset(contract.required_markers),
        forbidden_columns=frozenset(contract.forbidden_markers),
        column_order=contract.required_headers,
        header_search_start=contract.header_search_start,
        header_search_end=contract.header_search_end,
        encoding=contract.encoding,
        delimiter=contract.delimiter,
        quotechar=contract.quotechar,
    )


CSV_RECOGNITION_SIGNATURES = tuple(_signature(contract) for contract in CSV_CONTRACTS)


def _invalid(reason_code: str) -> CsvRecognitionResult:
    return CsvRecognitionResult(CsvRecognitionStatus.INVALID_INPUT, reason_code=reason_code)


def _prefix_rows(
    content: bytes,
    *,
    limit: int,
    delimiter: str,
    quotechar: str,
) -> tuple[tuple[str, ...], ...] | CsvRecognitionResult:
    if not isinstance(content, bytes):
        return _invalid("CONTENT_NOT_BYTES")
    if not content:
        return _invalid("EMPTY_CONTENT")
    if len(content) > MAX_ARTIFACT_BYTES:
        return _invalid("CONTENT_TOO_LARGE")
    if content.startswith(b"\xef\xbb\xbf"):
        return _invalid("INVALID_ENCODING")
    text = content.decode("utf-8", errors="surrogateescape")

    reader = csv.reader(
        io.StringIO(text, newline=""),
        delimiter=delimiter,
        quotechar=quotechar,
        doublequote=True,
        strict=True,
    )
    rows: list[tuple[str, ...]] = []
    try:
        for _index in range(limit):
            try:
                row = next(reader)
            except StopIteration:
                break
            rows.append(tuple(row))
    except csv.Error:
        return _invalid("MALFORMED_CSV")
    return tuple(rows)


def _matches(row: tuple[str, ...], signature: CsvRecognitionSignature) -> bool:
    observed = set(row)
    if not signature.discriminant_columns <= observed:
        return False
    if signature.forbidden_columns & observed:
        return False
    if not signature.required_columns <= observed:
        return False
    required_in_observed_order = tuple(
        column for column in row if column in signature.required_columns
    )
    return required_in_observed_order == signature.column_order


def _collapse_repetitions(row: tuple[str, ...]) -> tuple[str, ...]:
    observed: set[str] = set()
    collapsed: list[str] = []
    for column in row:
        if column in observed:
            continue
        observed.add(column)
        collapsed.append(column)
    return tuple(collapsed)


def _has_governed_duplicate_candidate(
    row: tuple[str, ...], signature: CsvRecognitionSignature
) -> bool:
    counts = Counter(column for column in row if column)
    duplicated_governed = {
        column
        for column, count in counts.items()
        if count > 1 and column in signature.required_columns
    }
    return bool(duplicated_governed) and _matches(_collapse_repetitions(row), signature)


def _has_surrogate(row: tuple[str, ...]) -> bool:
    return any(0xDC80 <= ord(character) <= 0xDCFF for column in row for character in column)


def recognize_csv_contract(
    content: bytes,
    *,
    signatures: Sequence[CsvRecognitionSignature] = CSV_RECOGNITION_SIGNATURES,
) -> CsvRecognitionResult:
    """Reconoce una unica familia usando solo la estructura de encabezado permitida.

    ``MATCHED`` significa exclusivamente reconocimiento estructural del
    encabezado. No significa que el artifact sea valido para importar, que el
    adapter canonico vaya a aceptarlo, que exista un batch procesable, que una
    observacion sea ``PROCESSABLE`` ni que se autorice publicacion. El consumidor
    debe ejecutar obligatoriamente el adapter canonico correspondiente; cualquier
    rechazo posterior permanece fail-closed.
    """

    configured = tuple(signatures)
    if not configured:
        return _invalid("NO_SIGNATURES")
    dialects = {(item.encoding, item.delimiter, item.quotechar) for item in configured}
    if len(dialects) != 1:
        return _invalid("INCOMPATIBLE_SIGNATURES")
    _encoding, delimiter, quotechar = next(iter(dialects))
    parsed = _prefix_rows(
        content,
        limit=max(item.header_search_end for item in configured),
        delimiter=delimiter,
        quotechar=quotechar,
    )
    if isinstance(parsed, CsvRecognitionResult):
        return parsed

    has_duplicate_candidate = False
    matching_rows_by_signature: list[tuple[str, int]] = []
    for signature in configured:
        start = signature.header_search_start - 1
        stop = min(signature.header_search_end, len(parsed))
        for row in parsed[start:stop]:
            if not _has_surrogate(row) and _has_governed_duplicate_candidate(row, signature):
                has_duplicate_candidate = True
        matching_rows_by_signature.append(
            (
                signature.contract_key,
                sum(
                    not _has_surrogate(row) and _matches(row, signature)
                    for row in parsed[start:stop]
                ),
            )
        )

    if has_duplicate_candidate:
        return _invalid("DUPLICATE_COLUMNS")
    if any(count > 1 for _key, count in matching_rows_by_signature):
        return _invalid("MULTIPLE_HEADERS")

    matches = [key for key, count in matching_rows_by_signature if count]

    candidates = tuple(sorted(set(matches)))
    if not candidates:
        if any(_has_surrogate(row) for row in parsed):
            return _invalid("INVALID_ENCODING")
        return CsvRecognitionResult(CsvRecognitionStatus.UNKNOWN, reason_code="NO_SIGNATURE_MATCH")
    if len(candidates) > 1:
        return CsvRecognitionResult(
            CsvRecognitionStatus.AMBIGUOUS,
            candidate_keys=candidates,
            reason_code="MULTIPLE_SIGNATURE_MATCHES",
        )
    return CsvRecognitionResult(CsvRecognitionStatus.MATCHED, contract_key=candidates[0])
