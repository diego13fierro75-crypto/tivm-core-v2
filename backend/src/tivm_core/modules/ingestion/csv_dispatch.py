"""Orquestación pura de reconocimiento y canonicalización CSV para dry-run."""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Protocol
from uuid import UUID

from tivm_core.modules.ingestion.csv_recognition import (
    CSV_RECOGNITION_SIGNATURES,
    CsvRecognitionResult,
    CsvRecognitionSignature,
    CsvRecognitionStatus,
    recognize_csv_contract,
)
from tivm_core.modules.ingestion.multiscanner_csv import (
    OPENVAS_CSV_V1,
    QUALYS_SCAN_RESULTS_CSV_V1,
    QUALYS_TECHNICAL_REPORT_CSV_V1,
    TENABLE_CSV_V1,
    CanonicalCsvRow,
    CsvContract,
    CsvContractError,
    ParsedCsvArtifact,
    parse_csv_artifact,
)

_CANONICAL_SEQUENCE_DOMAIN = b"TIVM_CSV_DRY_RUN_CANONICAL_SEQUENCE_V1"


@dataclass(frozen=True, slots=True)
class CsvSourceContext:
    """Procedencia explícita requerida por la canonicalización CSV."""

    source_instance_id: UUID
    source_namespace: str
    source_run_id: str | None = None
    source_observed_at: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.source_instance_id, UUID):
            raise TypeError("source_instance_id must be a UUID")
        if not isinstance(self.source_namespace, str):
            raise TypeError("source_namespace must be a string")
        if self.source_run_id is not None and not isinstance(self.source_run_id, str):
            raise TypeError("source_run_id must be a string or None")
        if self.source_observed_at is not None and not isinstance(self.source_observed_at, str):
            raise TypeError("source_observed_at must be a string or None")


class CsvCanonicalAdapter(Protocol):
    """Adapter puro no ligado a un contexto de procedencia concreto."""

    def __call__(
        self, content: bytes, source_context: CsvSourceContext, /
    ) -> ParsedCsvArtifact: ...


@dataclass(frozen=True, slots=True)
class _ContractCsvCanonicalAdapter:
    contract: CsvContract

    def __call__(self, content: bytes, source_context: CsvSourceContext, /) -> ParsedCsvArtifact:
        return parse_csv_artifact(
            content,
            source_instance_id=source_context.source_instance_id,
            source_namespace=source_context.source_namespace,
            source_run_id=source_context.source_run_id,
            source_observed_at=source_context.source_observed_at,
            contracts=(self.contract,),
        )


CSV_CANONICAL_ADAPTERS: Mapping[str, CsvCanonicalAdapter] = MappingProxyType(
    {
        TENABLE_CSV_V1.key: _ContractCsvCanonicalAdapter(TENABLE_CSV_V1),
        OPENVAS_CSV_V1.key: _ContractCsvCanonicalAdapter(OPENVAS_CSV_V1),
        QUALYS_TECHNICAL_REPORT_CSV_V1.key: _ContractCsvCanonicalAdapter(
            QUALYS_TECHNICAL_REPORT_CSV_V1
        ),
        QUALYS_SCAN_RESULTS_CSV_V1.key: _ContractCsvCanonicalAdapter(QUALYS_SCAN_RESULTS_CSV_V1),
    }
)


class CsvValidationStatus(StrEnum):
    NOT_RUN = "NOT_RUN"
    ACCEPTED = "ACCEPTED"
    REJECTED = "REJECTED"


@dataclass(frozen=True, slots=True)
class CsvDispatchSummary:
    canonical_count: int
    processable_count: int
    not_processable_count: int
    issue_count: int
    issue_code_counts: tuple[tuple[str, int], ...]
    canonical_digest_sha256: str

    def __post_init__(self) -> None:
        counts = (
            self.canonical_count,
            self.processable_count,
            self.not_processable_count,
            self.issue_count,
        )
        if any(type(value) is not int or value < 0 for value in counts):
            raise ValueError("dry-run counters must be non-negative integers")
        if self.canonical_count != self.processable_count + self.not_processable_count:
            raise ValueError("canonical processability counts do not balance")
        if any(
            not code or type(count) is not int or count <= 0
            for code, count in self.issue_code_counts
        ):
            raise ValueError("issue code counts must contain positive integer counts")
        ordered = tuple(sorted(self.issue_code_counts, key=lambda item: item[0].encode("utf-8")))
        if ordered != self.issue_code_counts or len({code for code, _count in ordered}) != len(
            ordered
        ):
            raise ValueError("issue code counts must be unique and UTF-8 byte ordered")
        if sum(count for _code, count in ordered) != self.issue_count:
            raise ValueError("issue code counts do not balance")
        if len(self.canonical_digest_sha256) != 64 or any(
            character not in "0123456789abcdef" for character in self.canonical_digest_sha256
        ):
            raise ValueError("canonical digest must be lowercase SHA-256 hexadecimal")


@dataclass(frozen=True, slots=True)
class CsvDryRunResult:
    recognition: CsvRecognitionResult
    validation_status: CsvValidationStatus
    validation_reason_code: str | None
    canonical_records: tuple[CanonicalCsvRow, ...] | None
    summary: CsvDispatchSummary | None

    def __post_init__(self) -> None:
        matched = self.recognition.status is CsvRecognitionStatus.MATCHED
        if matched != (self.validation_status is not CsvValidationStatus.NOT_RUN):
            raise ValueError("recognition and validation states are inconsistent")
        if self.validation_status is CsvValidationStatus.NOT_RUN:
            if (
                self.validation_reason_code is not None
                or self.canonical_records is not None
                or self.summary is not None
            ):
                raise ValueError("NOT_RUN cannot expose validation output")
        elif self.validation_status is CsvValidationStatus.REJECTED:
            if (
                not self.validation_reason_code
                or self.canonical_records is not None
                or self.summary is not None
            ):
                raise ValueError("REJECTED requires only a stable reason code")
        else:
            if type(self.canonical_records) is not tuple:
                raise TypeError("ACCEPTED requires canonical_records to be exactly a tuple")
            if type(self.summary) is not CsvDispatchSummary:
                raise TypeError("ACCEPTED requires a CsvDispatchSummary")
            if self.validation_reason_code is not None:
                raise ValueError("ACCEPTED cannot expose a validation reason")
            authoritative_summary = _summarize(self.canonical_records)
            if self.summary != authoritative_summary:
                raise ValueError("ACCEPTED summary does not match canonical records")


def _canonical_sequence_digest(canonical_bytes: Iterable[bytes]) -> str:
    digest = hashlib.sha256()
    digest.update(_CANONICAL_SEQUENCE_DOMAIN)
    digest.update(b"\x00")
    for value in canonical_bytes:
        digest.update(len(value).to_bytes(8, byteorder="big", signed=False))
        digest.update(value)
    return digest.hexdigest()


def _summarize(records: tuple[CanonicalCsvRow, ...]) -> CsvDispatchSummary:
    processable_count = 0
    not_processable_count = 0
    issue_counts: Counter[str] = Counter()
    canonical_bytes: list[bytes] = []

    for record in records:
        if record.processability.state == "PROCESSABLE":
            processable_count += 1
        elif record.processability.state == "NOT_PROCESSABLE":
            not_processable_count += 1
        else:
            raise RuntimeError("unknown canonical processability state")
        issue_counts.update(issue.code.value for issue in record.issues)
        canonical_bytes.append(record.canonical_bytes())

    if len(records) != processable_count + not_processable_count:
        raise RuntimeError("canonical processability counts do not balance")
    ordered_issue_counts = tuple(
        sorted(issue_counts.items(), key=lambda item: item[0].encode("utf-8"))
    )
    return CsvDispatchSummary(
        canonical_count=len(records),
        processable_count=processable_count,
        not_processable_count=not_processable_count,
        issue_count=sum(issue_counts.values()),
        issue_code_counts=ordered_issue_counts,
        canonical_digest_sha256=_canonical_sequence_digest(canonical_bytes),
    )


def run_csv_dry_run(
    content: bytes,
    *,
    source_context: CsvSourceContext,
    signatures: Sequence[CsvRecognitionSignature] = CSV_RECOGNITION_SIGNATURES,
    adapters: Mapping[str, CsvCanonicalAdapter] = CSV_CANONICAL_ADAPTERS,
) -> CsvDryRunResult:
    """Reconoce y canonicaliza un CSV sin persistencia ni decisión de publicación."""

    recognition = recognize_csv_contract(content, signatures=signatures)
    if recognition.status is not CsvRecognitionStatus.MATCHED:
        return CsvDryRunResult(
            recognition=recognition,
            validation_status=CsvValidationStatus.NOT_RUN,
            validation_reason_code=None,
            canonical_records=None,
            summary=None,
        )

    contract_key = recognition.contract_key
    if contract_key is None:
        raise RuntimeError("MATCHED recognition omitted its contract key")
    adapter = adapters.get(contract_key)
    if adapter is None:
        return CsvDryRunResult(
            recognition=recognition,
            validation_status=CsvValidationStatus.REJECTED,
            validation_reason_code="ADAPTER_NOT_REGISTERED",
            canonical_records=None,
            summary=None,
        )

    try:
        parsed = adapter(content, source_context)
    except CsvContractError as error:
        return CsvDryRunResult(
            recognition=recognition,
            validation_status=CsvValidationStatus.REJECTED,
            validation_reason_code=error.code,
            canonical_records=None,
            summary=None,
        )

    canonical_records = tuple(parsed.records)
    return CsvDryRunResult(
        recognition=recognition,
        validation_status=CsvValidationStatus.ACCEPTED,
        validation_reason_code=None,
        canonical_records=canonical_records,
        summary=_summarize(canonical_records),
    )
