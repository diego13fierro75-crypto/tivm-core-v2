"""Profilers deterministas y seguros de artifacts custodiados de FASE 2B."""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal, InvalidOperation

from tivm_core.modules.ingestion.fingerprints import fingerprint_payload
from tivm_core.modules.ingestion.persistent_pentest_occurrence_csv import (
    detect_persistent_pentest_csv_encoding,
)
from tivm_core.modules.ingestion.tenable_nessus_csv import detect_tenable_csv_encoding

PROFILER_KEY = "tivm-import-profiler"
PROFILER_VERSION = "1.0.0"
STRUCTURAL_SIGNATURE_VERSION = 1
MAX_RECORDS = 10_000
MAX_COLUMNS = 512
MAX_CELLS = 1_000_000
MAX_CELL_CHARACTERS = 32 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_XML_DEPTH = 64
MAX_XML_NODES = 100_000
MAX_PROFILE_FIELDS = 10_000
MAX_FIELD_PATH_CHARACTERS = 2_000
MAX_SAFE_EXAMPLES = 3
MAX_SAFE_EXAMPLE_CHARACTERS = 128
DELIMITERS = (",", ";", "\t", "|")

_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.ASCII | re.IGNORECASE)
_INTEGER = re.compile(r"[+-]?\d+", re.ASCII)
_JSON_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*", re.ASCII)
_SENSITIVE_NAME = re.compile(
    r"(?:password|passwd|pwd|secret|token|credential|authorization|cookie|api[_ -]?key|"
    r"command|banner|evidence|description|url|uri|path|hostname|host|ip|address)",
    re.ASCII | re.IGNORECASE,
)
_SAFE_EXAMPLE_TOKEN = re.compile(r"[a-z0-9]+", re.ASCII)
_SAFE_SEVERITIES = frozenset(
    {"info", "informational", "log", "debug", "low", "medium", "high", "critical"}
)
_SAFE_PROTOCOLS = frozenset({"tcp", "udp", "icmp", "icmpv6", "sctp"})
_FORBIDDEN_XML_MARKERS = (
    b"<!DOCTYPE",
    b"<!ENTITY",
    b"<!ELEMENT",
    b"<!ATTLIST",
    b"<!NOTATION",
    b"HTTP://WWW.W3.ORG/2001/XINCLUDE",
    b"<XI:INCLUDE",
)


class ProfilingError(RuntimeError):
    def __init__(self, code: str, safe_message: str) -> None:
        super().__init__(safe_message)
        self.code = code
        self.safe_message = safe_message


@dataclass(frozen=True, slots=True)
class ProfileIssueData:
    code: str
    severity: str
    safe_message: str
    field_path: str | None = None
    details: dict[str, object] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ProfileFieldData:
    sequence: int
    scope: str
    field_path: str
    source_name: str | None
    ordinal: int | None
    field_kind: str
    inferred_type: str
    requiredness: str
    total_count: int
    present_count: int
    null_count: int
    empty_count: int
    whitespace_count: int
    not_applicable_count: int
    na_count: int
    none_count: int
    textual_null_count: int
    missing_count: int
    unknown_count: int
    invalid_count: int
    distinct_count: int
    distinct_count_is_exact: bool
    min_cardinality: int | None
    max_cardinality: int | None
    type_counts: dict[str, int]
    safe_examples: tuple[str, ...]

    def signature_item(self) -> dict[str, object]:
        return {
            "sequence": self.sequence,
            "scope": self.scope,
            "path": self.field_path,
            "source_name": self.source_name,
            "ordinal": self.ordinal,
            "kind": self.field_kind,
            "inferred_type": self.inferred_type,
            "requiredness": self.requiredness,
        }


@dataclass(frozen=True, slots=True)
class ProfileDocument:
    format_kind: str
    structure_kind: str
    record_count: int
    value_count: int
    fields: tuple[ProfileFieldData, ...]
    issues: tuple[ProfileIssueData, ...]
    summary: dict[str, object]
    structural_signature: bytes


@dataclass(slots=True)
class _FieldAccumulator:
    scope: str
    path: str
    source_name: str | None
    ordinal: int | None
    field_kind: str
    requiredness: str = "UNKNOWN"
    total: int = 0
    present: int = 0
    null: int = 0
    empty: int = 0
    whitespace: int = 0
    not_applicable: int = 0
    na: int = 0
    none: int = 0
    textual_null: int = 0
    missing: int = 0
    unknown: int = 0
    types: Counter[str] = field(default_factory=Counter)
    candidate_types: Counter[str] = field(default_factory=Counter)
    distinct: set[bytes] = field(default_factory=set)
    examples: list[str] = field(default_factory=list)
    cardinalities: list[int] = field(default_factory=list)

    def observe(self, value: object, *, example_name: str | None = None) -> None:
        self.total += 1
        if isinstance(value, str) and len(value) > MAX_CELL_CHARACTERS:
            raise ProfilingError(
                "PROFILE_VALUE_LIMIT_EXCEEDED",
                "Artifact contains a value that exceeds the safe profiling limit.",
            )
        if value is None:
            self.null += 1
            self.types["NULL"] += 1
            return
        if isinstance(value, str):
            if value == "":
                self.empty += 1
                return
            stripped = value.strip()
            if not stripped:
                self.whitespace += 1
                return
            token = stripped.casefold()
            if token == "n/a":
                self.not_applicable += 1
                return
            if token == "na":
                self.na += 1
                return
            if token == "none":
                self.none += 1
                return
            if token == "null":
                self.textual_null += 1
                return
            if token == "missing":
                self.missing += 1
                return
            if token == "unknown":
                self.unknown += 1
                return
            self.present += 1
            self.types["STRING"] += 1
            self._observe_string_candidates(stripped)
            normalized = stripped
        elif isinstance(value, bool):
            self.present += 1
            self.types["BOOLEAN"] += 1
            self.candidate_types["BOOLEAN"] += 1
            normalized = "true" if value else "false"
        elif isinstance(value, int):
            self.present += 1
            self.types["INTEGER"] += 1
            self.candidate_types["INTEGER"] += 1
            self.candidate_types["DECIMAL"] += 1
            normalized = str(value)
        elif isinstance(value, float):
            self.present += 1
            self.types["DECIMAL"] += 1
            self.candidate_types["DECIMAL"] += 1
            normalized = repr(value)
        elif isinstance(value, dict):
            self.present += 1
            self.types["OBJECT"] += 1
            normalized = "OBJECT"
        elif isinstance(value, list):
            self.present += 1
            self.types["ARRAY"] += 1
            self.cardinalities.append(len(value))
            normalized = f"ARRAY:{len(value)}"
        else:
            self.present += 1
            self.types["STRING"] += 1
            normalized = type(value).__name__
        self.distinct.add(hashlib.sha256(normalized.encode("utf-8")).digest())
        if example_name is not None and isinstance(value, str | int | float):
            safe = _safe_example(example_name, str(value))
            if safe and safe not in self.examples and len(self.examples) < MAX_SAFE_EXAMPLES:
                self.examples.append(safe)

    def add_missing(self, amount: int = 1) -> None:
        self.total += amount
        self.missing += amount

    def _observe_string_candidates(self, value: str) -> None:
        lowered = value.casefold()
        if lowered in {"true", "false"}:
            self.candidate_types["BOOLEAN"] += 1
        if _INTEGER.fullmatch(value):
            self.candidate_types["INTEGER"] += 1
            self.candidate_types["DECIMAL"] += 1
        else:
            try:
                Decimal(value)
            except InvalidOperation:
                pass
            else:
                self.candidate_types["DECIMAL"] += 1
        try:
            ipaddress.ip_address(value)
        except ValueError:
            pass
        else:
            self.candidate_types["IP_ADDRESS"] += 1
        if _CVE.fullmatch(value):
            self.candidate_types["CVE"] += 1
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            pass
        else:
            if parsed.tzinfo is not None:
                self.candidate_types["DATETIME"] += 1

    def inferred(self) -> tuple[str, int]:
        if self.present == 0:
            return ("NULL" if self.null else "UNKNOWN"), 0
        if set(self.types) - {"STRING"}:
            observed = {name for name, count in self.types.items() if count}
            if len(observed) == 1:
                return next(iter(observed)), 0
            return "MIXED", 0
        ordered = ("BOOLEAN", "INTEGER", "DECIMAL", "DATETIME", "IP_ADDRESS", "CVE")
        exact = next((name for name in ordered if self.candidate_types[name] == self.present), None)
        if exact is not None:
            return exact, 0
        best = max(ordered, key=lambda name: self.candidate_types[name])
        valid = self.candidate_types[best]
        if valid and valid * 100 >= self.present * 80:
            return best, self.present - valid
        return "STRING", 0

    def freeze(self, sequence: int) -> ProfileFieldData:
        inferred, invalid = self.inferred()
        return ProfileFieldData(
            sequence=sequence,
            scope=self.scope,
            field_path=self.path,
            source_name=self.source_name,
            ordinal=self.ordinal,
            field_kind=self.field_kind,
            inferred_type=inferred,
            requiredness=self.requiredness,
            total_count=self.total,
            present_count=self.present,
            null_count=self.null,
            empty_count=self.empty,
            whitespace_count=self.whitespace,
            not_applicable_count=self.not_applicable,
            na_count=self.na,
            none_count=self.none,
            textual_null_count=self.textual_null,
            missing_count=self.missing,
            unknown_count=self.unknown,
            invalid_count=invalid,
            distinct_count=len(self.distinct),
            distinct_count_is_exact=True,
            min_cardinality=min(self.cardinalities) if self.cardinalities else None,
            max_cardinality=max(self.cardinalities) if self.cardinalities else None,
            type_counts=dict(sorted(self.types.items())),
            safe_examples=tuple(self.examples),
        )


def _safe_example(name: str, value: str) -> str:
    if _SENSITIVE_NAME.search(name) is not None:
        return ""
    normalized = " ".join(value.split())
    if not normalized:
        return ""
    tokens = set(_SAFE_EXAMPLE_TOKEN.findall(name.casefold()))
    if tokens & {"severity", "threat"}:
        if normalized.casefold() not in _SAFE_SEVERITIES:
            return ""
    elif "protocol" in tokens:
        if normalized.casefold() not in _SAFE_PROTOCOLS:
            return ""
    elif "port" in tokens:
        if not _INTEGER.fullmatch(normalized) or not 0 <= int(normalized) <= 65_535:
            return ""
    elif "cve" in tokens:
        if _CVE.fullmatch(normalized) is None:
            return ""
    elif tokens & {"cvss", "qod"}:
        try:
            score = Decimal(normalized)
        except InvalidOperation:
            return ""
        maximum = Decimal(10 if "cvss" in tokens else 100)
        if not Decimal(0) <= score <= maximum:
            return ""
    else:
        return ""
    if len(normalized) > MAX_SAFE_EXAMPLE_CHARACTERS:
        normalized = normalized[: MAX_SAFE_EXAMPLE_CHARACTERS - 1].rstrip() + "…"
    return normalized


def _examples_allowed(name: str) -> bool:
    if _SENSITIVE_NAME.search(name) is not None:
        return False
    return bool(
        set(_SAFE_EXAMPLE_TOKEN.findall(name.casefold()))
        & {"severity", "threat", "protocol", "port", "cve", "cvss", "qod"}
    )


def _freeze_document(
    *,
    format_kind: str,
    structure_kind: str,
    record_count: int,
    value_count: int,
    accumulators: list[_FieldAccumulator],
    issues: list[ProfileIssueData],
    summary: dict[str, object],
) -> ProfileDocument:
    if len(accumulators) > MAX_PROFILE_FIELDS:
        raise ProfilingError(
            "PROFILE_FIELD_LIMIT_EXCEEDED", "Artifact contains too many distinct fields or paths."
        )
    fields = tuple(item.freeze(index) for index, item in enumerate(accumulators, start=1))
    signature = fingerprint_payload(
        {
            "version": STRUCTURAL_SIGNATURE_VERSION,
            "format": format_kind,
            "structure": structure_kind,
            "fields": [item.signature_item() for item in fields],
        }
    )
    return ProfileDocument(
        format_kind,
        structure_kind,
        record_count,
        value_count,
        fields,
        tuple(issues),
        summary,
        signature,
    )


def _csv_rows(content: str, delimiter: str, *, limit: int | None = None) -> list[list[str]]:
    reader = csv.reader(io.StringIO(content, newline=""), delimiter=delimiter, strict=True)
    rows: list[list[str]] = []
    try:
        for row in reader:
            rows.append(row)
            if limit is not None and len(rows) >= limit:
                break
    except csv.Error as exc:
        raise ProfilingError("MALFORMED_CSV", "CSV structure is malformed.") from exc
    return rows


def _detect_delimiter(content: str) -> str:
    scores: dict[str, tuple[int, int, int]] = {}
    for delimiter in DELIMITERS:
        try:
            rows = _csv_rows(content, delimiter, limit=101)
        except ProfilingError:
            continue
        nonempty = [row for row in rows if row]
        if len(nonempty) < 2:
            continue
        widths = Counter(len(row) for row in nonempty)
        modal_width, consistent = max(widths.items(), key=lambda item: (item[1], item[0]))
        if modal_width < 2:
            continue
        scores[delimiter] = (consistent, -len(widths), modal_width)
    if not scores:
        raise ProfilingError("CSV_DELIMITER_NOT_DETECTED", "CSV delimiter could not be detected.")
    best_score = max(scores.values())
    winners = [delimiter for delimiter, score in scores.items() if score == best_score]
    if len(winners) != 1:
        raise ProfilingError("CSV_DELIMITER_AMBIGUOUS", "CSV delimiter is ambiguous.")
    return winners[0]


def profile_csv(content: bytes) -> ProfileDocument:
    try:
        decoded = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        if (
            detect_tenable_csv_encoding(content) != "WINDOWS-1252"
            and detect_persistent_pentest_csv_encoding(content) != "WINDOWS-1252"
        ):
            raise ProfilingError(
                "CSV_ENCODING_NOT_SUPPORTED",
                "CSV must use UTF-8, except for a signed Windows-1252 contract.",
            ) from exc
        decoded = content.decode("cp1252")
    if not decoded or "\x00" in decoded:
        raise ProfilingError("MALFORMED_CSV", "CSV content is empty or invalid.")
    delimiter = _detect_delimiter(decoded)
    reader = csv.reader(io.StringIO(decoded, newline=""), delimiter=delimiter, strict=True)
    try:
        header = next(reader)
    except StopIteration as exc:
        raise ProfilingError("CSV_HEADER_REQUIRED", "CSV requires a non-empty header row.") from exc
    except csv.Error as exc:
        raise ProfilingError("MALFORMED_CSV", "CSV structure is malformed.") from exc
    if not header:
        raise ProfilingError("CSV_HEADER_REQUIRED", "CSV requires a non-empty header row.")
    if len(header) > MAX_COLUMNS:
        raise ProfilingError("CSV_COLUMN_LIMIT_EXCEEDED", "CSV exceeds the column limit.")
    if any(len(value) > MAX_CELL_CHARACTERS for value in header):
        raise ProfilingError("CSV_CELL_LIMIT_EXCEEDED", "CSV contains an oversized header cell.")
    accumulators = [
        _FieldAccumulator("CSV", f"$[{index}]", name, index, "COLUMN")
        for index, name in enumerate(header, start=1)
    ]
    issues: list[ProfileIssueData] = []
    duplicate_names = sorted(name for name, count in Counter(header).items() if count > 1)
    if duplicate_names:
        issues.append(
            ProfileIssueData(
                "CSV_DUPLICATE_COLUMNS",
                "ERROR",
                "CSV contains duplicate column names.",
                details={"duplicate_column_count": len(duplicate_names)},
            )
        )
    empty_headers = sum(not name.strip() for name in header)
    if empty_headers:
        issues.append(
            ProfileIssueData(
                "CSV_EMPTY_COLUMN_NAME",
                "ERROR",
                "CSV contains empty column names.",
                details={"empty_column_count": empty_headers},
            )
        )
    short_rows = 0
    long_rows = 0
    visited_cells = len(header)
    record_count = 0
    try:
        for row in reader:
            record_count += 1
            if record_count > MAX_RECORDS:
                raise ProfilingError("CSV_RECORD_LIMIT_EXCEEDED", "CSV exceeds the record limit.")
            visited_cells += len(row)
            if visited_cells > MAX_CELLS:
                raise ProfilingError("CSV_CELL_COUNT_LIMIT_EXCEEDED", "CSV exceeds the cell limit.")
            if any(len(value) > MAX_CELL_CHARACTERS for value in row):
                raise ProfilingError("CSV_CELL_LIMIT_EXCEEDED", "CSV contains an oversized cell.")
            if len(row) < len(header):
                short_rows += 1
            elif len(row) > len(header):
                long_rows += 1
            for index, accumulator in enumerate(accumulators):
                if index >= len(row):
                    accumulator.add_missing()
                else:
                    accumulator.observe(
                        row[index],
                        example_name=(header[index] if _examples_allowed(header[index]) else None),
                    )
    except csv.Error as exc:
        raise ProfilingError("MALFORMED_CSV", "CSV structure is malformed.") from exc
    if short_rows:
        issues.append(
            ProfileIssueData(
                "CSV_ROW_TOO_SHORT",
                "ERROR",
                "CSV contains rows with fewer fields than the header.",
                details={"row_count": short_rows},
            )
        )
    if long_rows:
        issues.append(
            ProfileIssueData(
                "CSV_ROW_TOO_LONG",
                "ERROR",
                "CSV contains rows with more fields than the header.",
                details={"row_count": long_rows},
            )
        )
    return _freeze_document(
        format_kind="CSV",
        structure_kind="TABULAR",
        record_count=record_count,
        value_count=visited_cells - len(header),
        accumulators=accumulators,
        issues=issues,
        summary={
            "encoding": (
                "UTF-8-SIG"
                if content.startswith(b"\xef\xbb\xbf")
                else "UTF-8"
                if detect_tenable_csv_encoding(content) != "WINDOWS-1252"
                else "WINDOWS-1252"
            ),
            "delimiter": {"\t": "TAB"}.get(delimiter, delimiter),
            "column_count": len(header),
            "record_count": record_count,
        },
    )


def _json_key_path(path: str, key: str) -> str:
    if _JSON_IDENTIFIER.fullmatch(key):
        result = f"{path}.{key}"
    else:
        escaped = key.replace("\\", "\\\\").replace("'", "\\'")
        result = f"{path}['{escaped}']"
    if len(result) > MAX_FIELD_PATH_CHARACTERS:
        raise ProfilingError("PROFILE_PATH_LIMIT_EXCEEDED", "JSON path exceeds the safe limit.")
    return result


def profile_json(content: bytes, *, known_tivm: bool) -> ProfileDocument:
    try:
        decoded = json.loads(content.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProfilingError("MALFORMED_JSON", "JSON artifact is malformed.") from exc
    accumulators: dict[str, _FieldAccumulator] = {}
    nodes = 0

    def accumulator(path: str, kind: str = "PATH") -> _FieldAccumulator:
        item = accumulators.get(path)
        if item is None:
            if len(accumulators) >= MAX_PROFILE_FIELDS:
                raise ProfilingError(
                    "PROFILE_FIELD_LIMIT_EXCEEDED",
                    "Artifact contains too many distinct fields or paths.",
                )
            item = _FieldAccumulator("JSON", path, None, None, kind)
            accumulators[path] = item
        return item

    def visit(value: object, path: str, depth: int) -> None:
        nonlocal nodes
        nodes += 1
        if depth > MAX_JSON_DEPTH or nodes > MAX_JSON_NODES:
            raise ProfilingError(
                "JSON_STRUCTURE_LIMIT_EXCEEDED", "JSON structure exceeds safe limits."
            )
        accumulator(path).observe(value)
        if isinstance(value, dict):
            for key, child in value.items():
                visit(child, _json_key_path(path, key), depth + 1)
        elif isinstance(value, list):
            element_path = f"{path}[]"
            if len(element_path) > MAX_FIELD_PATH_CHARACTERS:
                raise ProfilingError(
                    "PROFILE_PATH_LIMIT_EXCEEDED", "JSON path exceeds the safe limit."
                )
            for child in value:
                visit(child, element_path, depth + 1)

    visit(decoded, "$", 0)
    required = {
        "$",
        "$.format",
        "$.version",
        "$.records",
        "$.records[]",
        "$.records[].evidence",
        "$.records[].evidence.sha256",
    }
    records_value = decoded.get("records") if isinstance(decoded, dict) else None
    record_count = len(records_value) if isinstance(records_value, list) else 1
    if known_tivm:
        for path in required:
            item = accumulator(path)
            item.requiredness = "REQUIRED"
            expected = record_count if path.startswith("$.records[].") else 1
            if item.total < expected:
                item.add_missing(expected - item.total)
        for path, item in accumulators.items():
            if path not in required:
                item.requiredness = "OPTIONAL"
    return _freeze_document(
        format_kind="JSON",
        structure_kind="STRUCTURAL",
        record_count=record_count,
        value_count=nodes,
        accumulators=sorted(accumulators.values(), key=lambda item: item.path),
        issues=[],
        summary={
            "root_type": type(decoded).__name__.upper(),
            "known_contract": known_tivm,
            "record_path": "$.records[]" if known_tivm else None,
            "node_count": nodes,
        },
    )


def _xml_name(value: str) -> str:
    return value


def profile_xml(content: bytes, *, known_greenbone: bool) -> ProfileDocument:
    upper = content.upper()
    if any(marker in upper for marker in _FORBIDDEN_XML_MARKERS):
        raise ProfilingError(
            "UNSAFE_XML_CONSTRUCT", "XML contains a prohibited declaration or inclusion."
        )
    accumulators: dict[str, _FieldAccumulator] = {}
    stack: list[tuple[str, str, bool]] = []
    elements: list[ET.Element] = []
    nodes = 0
    result_paths: Counter[str] = Counter()
    root_path: str | None = None

    def accumulator(path: str, kind: str) -> _FieldAccumulator:
        item = accumulators.get(path)
        if item is None:
            if len(accumulators) >= MAX_PROFILE_FIELDS:
                raise ProfilingError(
                    "PROFILE_FIELD_LIMIT_EXCEEDED",
                    "Artifact contains too many distinct fields or paths.",
                )
            item = _FieldAccumulator("XML", path, None, None, kind)
            accumulators[path] = item
        return item

    try:
        iterator = ET.iterparse(io.BytesIO(content), events=("start", "end"))
        for event, element in iterator:
            if event == "start":
                nodes += 1
                if len(stack) >= MAX_XML_DEPTH or nodes > MAX_XML_NODES:
                    raise ProfilingError(
                        "XML_STRUCTURE_LIMIT_EXCEEDED", "XML structure exceeds safe limits."
                    )
                if stack:
                    parent_tag, parent_path, _ = stack[-1]
                    stack[-1] = (parent_tag, parent_path, True)
                tag = _xml_name(element.tag)
                path = f"{stack[-1][1]}/{tag}" if stack else f"/{tag}"
                if len(path) > MAX_FIELD_PATH_CHARACTERS:
                    raise ProfilingError(
                        "PROFILE_PATH_LIMIT_EXCEEDED", "XML path exceeds the safe limit."
                    )
                if root_path is None:
                    root_path = path
                stack.append((tag, path, False))
                elements.append(element)
                for name, value in sorted(element.attrib.items()):
                    attribute_path = f"{path}/@{_xml_name(name)}"
                    if len(attribute_path) > MAX_FIELD_PATH_CHARACTERS:
                        raise ProfilingError(
                            "PROFILE_PATH_LIMIT_EXCEEDED", "XML path exceeds the safe limit."
                        )
                    accumulator(attribute_path, "ATTRIBUTE").observe(value)
                local_names = [part.rsplit("}", 1)[-1] for part in (item[0] for item in stack)]
                if len(local_names) >= 2 and local_names[-2:] == ["results", "result"]:
                    result_paths[path] += 1
                continue
            tag, path, had_child = stack.pop()
            current = elements.pop()
            accumulator(path, "PATH").observe({} if had_child else (current.text or ""))
            if current.text is not None:
                accumulator(f"{path}/#text", "TEXT").observe(current.text)
            if elements:
                with suppress(ValueError):
                    elements[-1].remove(current)
            current.clear()
    except ET.ParseError as exc:
        raise ProfilingError("MALFORMED_XML", "XML artifact is malformed.") from exc
    if root_path is None:
        raise ProfilingError("MALFORMED_XML", "XML artifact has no root element.")
    record_count = sum(result_paths.values()) if known_greenbone else 1
    if known_greenbone:
        for result_path, count in result_paths.items():
            required_paths = (
                result_path,
                f"{result_path}/@id",
                f"{result_path}/host/#text",
                f"{result_path}/nvt/@oid",
            )
            for path in required_paths:
                kind = "PATH" if path == result_path else "ATTRIBUTE" if "/@" in path else "TEXT"
                item = accumulator(path, kind)
                item.requiredness = "REQUIRED"
                if item.total < count:
                    item.add_missing(count - item.total)
        for item in accumulators.values():
            if item.requiredness == "UNKNOWN":
                item.requiredness = "OPTIONAL"
    return _freeze_document(
        format_kind="XML",
        structure_kind="STRUCTURAL",
        record_count=record_count,
        value_count=nodes,
        accumulators=sorted(accumulators.values(), key=lambda item: item.path),
        issues=[],
        summary={
            "root_path": root_path,
            "known_contract": known_greenbone,
            "record_path_count": len(result_paths),
            "node_count": nodes,
        },
    )


def profile_artifact(
    content: bytes, *, format_kind: str, profile_key: str | None
) -> ProfileDocument:
    if format_kind == "CSV":
        return profile_csv(content)
    if format_kind == "JSON":
        return profile_json(content, known_tivm=profile_key == "TIVM_JSON")
    if format_kind == "XML":
        return profile_xml(content, known_greenbone=profile_key == "GREENBONE_GVM_XML")
    if format_kind == "XLSX":
        raise ProfilingError(
            "XLSX_PROFILING_NOT_ENABLED", "XLSX profiling is not enabled in this phase."
        )
    raise ProfilingError("PROFILING_FORMAT_NOT_SUPPORTED", "Artifact format is not profileable.")
