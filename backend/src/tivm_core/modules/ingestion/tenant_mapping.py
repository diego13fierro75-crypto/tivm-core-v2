"""DSL cerrada y mapper determinista para artifacts genéricos custodiados."""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal, InvalidOperation
from typing import Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from tivm_core.modules.ingestion.contracts import (
    DescriptionPolicy,
    DetectionDetailV2,
    ExternalReference,
    FieldPresence,
    FindingTypeCandidate,
    NormalizedRecordV1,
    NormalizedRecordV2,
    ObservedAssetIdentifier,
    PresenceState,
    ScannerSeverityRaw,
    ServiceContext,
    TechnicalSeverityCandidate,
)
from tivm_core.modules.ingestion.evidence_sanitizer import (
    merge_sensitivity_flags,
    sanitize_description,
)
from tivm_core.modules.ingestion.fingerprints import canonical_json_bytes
from tivm_core.modules.ingestion.profiling import MAX_RECORDS

DSL_VERSION = 1
MAX_DRY_RUN_RECORDS = 100
GENERIC_PARSER_KEY = "generic-declarative"
GENERIC_PARSER_VERSION = "1.0.0"
NORMALIZATION_KEY = "tivm-import-normalization"
NORMALIZATION_VERSION = "1.0.0"
NORMALIZATION_DESCRIPTOR: dict[str, object] = {
    "key": NORMALIZATION_KEY,
    "version": NORMALIZATION_VERSION,
    "absence_tokens": ["", "whitespace", "n/a", "na", "none", "null", "missing", "unknown"],
    "ip": "python-ipaddress-canonical",
    "hostname": "lowercase-trim-trailing-dot",
    "protocol": "lowercase",
    "cve": "uppercase-cve-year-sequence",
    "datetime": "explicit-format-timezone-required",
    "decimal": "decimal-string",
    "sanitizer": "1.0.0",
}
NORMALIZATION_DESCRIPTOR_SHA256 = hashlib.sha256(
    canonical_json_bytes(NORMALIZATION_DESCRIPTOR)
).digest()

CANONICAL_TARGETS = frozenset(
    {
        "scanner_finding_id",
        "plugin_id",
        "scanner_asset_id",
        "asset_ip",
        "hostname",
        "fqdn",
        "mac_address",
        "port",
        "protocol",
        "service",
        "path",
        "url",
        "finding_name",
        "finding_description",
        "cve",
        "scanner_severity",
        "scanner_cvss_score",
        "scanner_cvss_vector",
        "scanner_qod_value",
        "scanner_qod_type",
        "evidence",
        "observed_at",
        "source_first_seen_at",
        "source_last_seen_at",
        "source_observed_at",
        "source_creation_time",
        "source_modification_time",
    }
)
V2_ONLY_TARGETS = frozenset(
    {
        "scanner_cvss_score",
        "scanner_cvss_vector",
        "scanner_qod_value",
        "scanner_qod_type",
        "path",
        "url",
        "source_observed_at",
        "source_creation_time",
        "source_modification_time",
    }
)
IDENTITY_TARGETS = frozenset({"scanner_finding_id", "plugin_id"})
ASSET_TARGETS = frozenset({"scanner_asset_id", "asset_ip", "hostname", "fqdn", "mac_address"})
ABSENCE_TOKENS = frozenset({"", "n/a", "na", "none", "null", "missing", "unknown"})
_MAPPING_KEY = re.compile(r"[A-Z][A-Z0-9_]{0,99}", re.ASCII)
_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.ASCII)
_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_JSON_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]*", re.ASCII)
_FORBIDDEN_XML = (
    b"<!DOCTYPE",
    b"<!ENTITY",
    b"<!ELEMENT",
    b"<!ATTLIST",
    b"<!NOTATION",
    b"HTTP://WWW.W3.ORG/2001/XINCLUDE",
    b"<XI:INCLUDE",
)
_MISSING = object()


class MappingDslError(RuntimeError):
    def __init__(self, code: str, safe_message: str, *, field_path: str | None = None) -> None:
        super().__init__(safe_message)
        self.code = code
        self.safe_message = safe_message
        self.field_path = field_path


class TransformV1(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    op: str
    delimiter: str | None = None
    format: str | None = None

    @model_validator(mode="after")
    def validate_operation(self) -> Self:
        allowed = {
            "trim",
            "absence_to_null",
            "lowercase",
            "uppercase",
            "integer",
            "decimal",
            "ip",
            "hostname",
            "cve",
            "datetime",
            "split",
        }
        if self.op not in allowed:
            raise ValueError("unsupported transform")
        if self.op == "split":
            if self.delimiter is None or not 1 <= len(self.delimiter) <= 8:
                raise ValueError("split requires a bounded literal delimiter")
        elif self.delimiter is not None:
            raise ValueError("delimiter is only valid for split")
        if self.op == "datetime":
            if self.format is None or not 1 <= len(self.format) <= 100:
                raise ValueError("datetime requires an explicit bounded format")
        elif self.format is not None:
            raise ValueError("format is only valid for datetime")
        return self


class MappingRuleV1(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    source: str = Field(min_length=1, max_length=2_000)
    target: str
    required: bool = False
    transforms: tuple[TransformV1, ...] = Field(default=(), max_length=8)

    @model_validator(mode="after")
    def validate_target(self) -> Self:
        if self.target not in CANONICAL_TARGETS:
            raise ValueError("mapping target is not allowlisted")
        return self


class MappingDescriptorV1(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    dsl_version: int = 1
    record_path: str | None = Field(default=None, max_length=2_000)
    rules: tuple[MappingRuleV1, ...] = Field(min_length=1, max_length=64)

    @model_validator(mode="after")
    def validate_descriptor(self) -> Self:
        if self.dsl_version != DSL_VERSION:
            raise ValueError("unsupported mapping DSL version")
        targets = [rule.target for rule in self.rules]
        if len(targets) != len(set(targets)):
            raise ValueError("mapping targets must be unique")
        if not IDENTITY_TARGETS.intersection(targets):
            raise ValueError("mapping requires source finding identity")
        if not ASSET_TARGETS.intersection(targets):
            raise ValueError("mapping requires an observed asset identity")
        return self


@dataclass(frozen=True, slots=True)
class GenericSourceRecord:
    sequence: int
    values: dict[str, object]
    raw_sha256: bytes


@dataclass(frozen=True, slots=True)
class MappingIssue:
    code: str
    field_path: str | None
    safe_message: str
    warning: bool = False


@dataclass(frozen=True, slots=True)
class GenericMappedRecord:
    record_sequence: int
    raw_locator: dict[str, object]
    raw_record_sha256: bytes
    normalized: NormalizedRecordV1 | NormalizedRecordV2 | None
    issues: tuple[MappingIssue, ...]


def canonical_descriptor(descriptor: MappingDescriptorV1) -> dict[str, object]:
    return descriptor.model_dump(mode="json", exclude_none=True)


def descriptor_sha256(descriptor: MappingDescriptorV1) -> bytes:
    return hashlib.sha256(canonical_json_bytes(canonical_descriptor(descriptor))).digest()


def normalize_mapping_key(value: str) -> str:
    result = value.strip().upper()
    if _MAPPING_KEY.fullmatch(result) is None:
        raise MappingDslError("MAPPING_KEY_INVALID", "Mapping key is invalid.")
    return result


def _json_path_tokens(path: str) -> tuple[str | None, ...]:
    if not path.startswith("$"):
        raise MappingDslError("MAPPING_PATH_INVALID", "JSON path is invalid.", field_path=path)
    tokens: list[str | None] = []
    index = 1
    while index < len(path):
        if path.startswith("[]", index):
            tokens.append(None)
            index += 2
            continue
        if path[index] == ".":
            match = _JSON_KEY.match(path, index + 1)
            if match is None:
                raise MappingDslError(
                    "MAPPING_PATH_INVALID", "JSON path is invalid.", field_path=path
                )
            tokens.append(match.group())
            index = match.end()
            continue
        if path.startswith("['", index):
            cursor = index + 2
            escaped = False
            output: list[str] = []
            while cursor < len(path):
                char = path[cursor]
                if escaped:
                    output.append(char)
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif path.startswith("']", cursor):
                    break
                else:
                    output.append(char)
                cursor += 1
            if cursor >= len(path) or not path.startswith("']", cursor):
                raise MappingDslError(
                    "MAPPING_PATH_INVALID", "JSON path is invalid.", field_path=path
                )
            tokens.append("".join(output))
            index = cursor + 2
            continue
        raise MappingDslError("MAPPING_PATH_INVALID", "JSON path is invalid.", field_path=path)
    return tuple(tokens)


def _walk_json(value: object, tokens: tuple[str | None, ...]) -> list[object]:
    current = [value]
    for token in tokens:
        following: list[object] = []
        for item in current:
            if token is None:
                if isinstance(item, list):
                    following.extend(item)
            elif isinstance(item, dict) and token in item:
                following.append(item[token])
        current = following
    return current


def _xml_segments(path: str) -> tuple[str, ...]:
    if not path.startswith("/"):
        raise MappingDslError("MAPPING_PATH_INVALID", "XML path is invalid.", field_path=path)
    segments: list[str] = []
    start = 1
    brace_depth = 0
    for index, char in enumerate(path[1:], start=1):
        if char == "{":
            brace_depth += 1
        elif char == "}":
            brace_depth = max(0, brace_depth - 1)
        elif char == "/" and brace_depth == 0:
            segments.append(path[start:index])
            start = index + 1
    segments.append(path[start:])
    if any(not item for item in segments):
        raise MappingDslError("MAPPING_PATH_INVALID", "XML path is invalid.", field_path=path)
    return tuple(segments)


def _csv_records(content: bytes, summary: dict[str, object]) -> tuple[GenericSourceRecord, ...]:
    try:
        decoded = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise MappingDslError("CSV_ENCODING_NOT_SUPPORTED", "CSV must use UTF-8.") from exc
    delimiter_value = summary.get("delimiter")
    delimiter = "\t" if delimiter_value == "TAB" else delimiter_value
    if delimiter not in {",", ";", "\t", "|"}:
        raise MappingDslError("CSV_DELIMITER_INVALID", "Profile delimiter is unavailable.")
    reader = csv.reader(io.StringIO(decoded, newline=""), delimiter=delimiter, strict=True)
    try:
        header = next(reader)
        rows = list(reader)
    except (StopIteration, csv.Error) as exc:
        raise MappingDslError("MALFORMED_CSV", "CSV structure is malformed.") from exc
    if len(rows) > MAX_RECORDS:
        raise MappingDslError("CSV_RECORD_LIMIT_EXCEEDED", "CSV exceeds the record limit.")
    output: list[GenericSourceRecord] = []
    for sequence, row in enumerate(rows, start=1):
        values = {
            f"$[{index}]": (row[index - 1] if index <= len(row) else _MISSING)
            for index in range(1, len(header) + 1)
        }
        output.append(
            GenericSourceRecord(
                sequence,
                values,
                hashlib.sha256(canonical_json_bytes(row)).digest(),
            )
        )
    return tuple(output)


def _json_records(
    content: bytes, record_path: str, source_paths: tuple[str, ...]
) -> tuple[GenericSourceRecord, ...]:
    try:
        root = json.loads(content.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MappingDslError("MALFORMED_JSON", "JSON artifact is malformed.") from exc
    record_tokens = _json_path_tokens(record_path)
    units = _walk_json(root, record_tokens)
    if len(units) > MAX_RECORDS:
        raise MappingDslError("JSON_RECORD_LIMIT_EXCEEDED", "JSON exceeds the record limit.")
    parsed_sources = {path: _json_path_tokens(path) for path in source_paths}
    for path, tokens in parsed_sources.items():
        if tokens[: len(record_tokens)] != record_tokens:
            raise MappingDslError(
                "MAPPING_SOURCE_OUTSIDE_RECORD",
                "Mapped JSON source is outside record_path.",
                field_path=path,
            )
    output: list[GenericSourceRecord] = []
    for sequence, unit in enumerate(units, start=1):
        values: dict[str, object] = {}
        for path, tokens in parsed_sources.items():
            found = _walk_json(unit, tokens[len(record_tokens) :])
            values[path] = _MISSING if not found else found[0] if len(found) == 1 else found
        output.append(
            GenericSourceRecord(
                sequence,
                values,
                hashlib.sha256(canonical_json_bytes(unit)).digest(),
            )
        )
    return tuple(output)


def _xml_records(
    content: bytes, record_path: str, source_paths: tuple[str, ...]
) -> tuple[GenericSourceRecord, ...]:
    upper = content.upper()
    if any(marker in upper for marker in _FORBIDDEN_XML):
        raise MappingDslError("UNSAFE_XML_CONSTRUCT", "XML contains a prohibited construct.")
    try:
        root = ET.fromstring(content)
    except ET.ParseError as exc:
        raise MappingDslError("MALFORMED_XML", "XML artifact is malformed.") from exc
    record_segments = _xml_segments(record_path)
    if not record_segments or root.tag != record_segments[0]:
        raise MappingDslError("MAPPING_RECORD_PATH_INVALID", "XML record_path is absent.")
    units = [root]
    for segment in record_segments[1:]:
        units = [child for unit in units for child in unit if child.tag == segment]
    if len(units) > MAX_RECORDS:
        raise MappingDslError("XML_RECORD_LIMIT_EXCEEDED", "XML exceeds the record limit.")
    parsed_sources = {path: _xml_segments(path) for path in source_paths}
    for path, segments in parsed_sources.items():
        if segments[: len(record_segments)] != record_segments:
            raise MappingDslError(
                "MAPPING_SOURCE_OUTSIDE_RECORD",
                "Mapped XML source is outside record_path.",
                field_path=path,
            )
    output: list[GenericSourceRecord] = []
    for sequence, unit in enumerate(units, start=1):
        values: dict[str, object] = {}
        for path, segments in parsed_sources.items():
            remaining = segments[len(record_segments) :]
            current = [unit]
            result: object = _MISSING
            for index, segment in enumerate(remaining):
                if segment.startswith("@"):
                    if index != len(remaining) - 1:
                        current = []
                        break
                    found = [
                        item.attrib[segment[1:]] for item in current if segment[1:] in item.attrib
                    ]
                    result = _MISSING if not found else found[0] if len(found) == 1 else found
                    current = []
                    break
                if segment == "#text":
                    if index != len(remaining) - 1:
                        current = []
                        break
                    found = [item.text or "" for item in current]
                    result = _MISSING if not found else found[0] if len(found) == 1 else found
                    current = []
                    break
                current = [child for item in current for child in item if child.tag == segment]
            else:
                if current:
                    found = [item.text or "" for item in current]
                    result = found[0] if len(found) == 1 else found
            values[path] = result
        output.append(
            GenericSourceRecord(
                sequence,
                values,
                hashlib.sha256(ET.tostring(unit, encoding="utf-8")).digest(),
            )
        )
    return tuple(output)


def extract_generic_records(
    content: bytes,
    *,
    format_kind: str,
    profile_summary: dict[str, object],
    descriptor: MappingDescriptorV1,
) -> tuple[GenericSourceRecord, ...]:
    source_paths = tuple(rule.source for rule in descriptor.rules)
    if format_kind == "CSV":
        if descriptor.record_path is not None:
            raise MappingDslError("MAPPING_RECORD_PATH_FORBIDDEN", "CSV record_path is implicit.")
        return _csv_records(content, profile_summary)
    if descriptor.record_path is None:
        raise MappingDslError(
            "MAPPING_RECORD_PATH_REQUIRED", "Structural mapping requires record_path."
        )
    if format_kind == "JSON":
        return _json_records(content, descriptor.record_path, source_paths)
    if format_kind == "XML":
        return _xml_records(content, descriptor.record_path, source_paths)
    raise MappingDslError("MAPPING_FORMAT_NOT_SUPPORTED", "Mapping format is not supported.")


def _map_scalar(value: object, transform: TransformV1) -> object:
    if transform.op == "absence_to_null":
        if value is _MISSING or value is None:
            return None
        if isinstance(value, str) and value.strip().casefold() in ABSENCE_TOKENS:
            return None
        return value
    if value is _MISSING or value is None:
        return value
    if transform.op == "split":
        if not isinstance(value, str):
            raise ValueError("split requires text")
        assert transform.delimiter is not None
        return value.split(transform.delimiter)
    if isinstance(value, list):
        return [_map_scalar(item, transform) for item in value]
    if transform.op == "trim":
        if not isinstance(value, str):
            raise ValueError("trim requires text")
        return value.strip()
    if transform.op == "lowercase":
        if not isinstance(value, str):
            raise ValueError("lowercase requires text")
        return value.lower()
    if transform.op == "uppercase":
        if not isinstance(value, str):
            raise ValueError("uppercase requires text")
        return value.upper()
    if transform.op == "integer":
        if isinstance(value, bool):
            raise ValueError("boolean is not an integer")
        if isinstance(value, int):
            return value
        if not isinstance(value, str) or re.fullmatch(r"[+-]?\d+", value) is None:
            raise ValueError("invalid integer")
        return int(value)
    if transform.op == "decimal":
        if isinstance(value, bool):
            raise ValueError("boolean is not a decimal")
        try:
            return Decimal(str(value))
        except InvalidOperation as exc:
            raise ValueError("invalid decimal") from exc
    if transform.op == "ip":
        if not isinstance(value, str):
            raise ValueError("ip requires text")
        return str(ipaddress.ip_address(value))
    if transform.op == "hostname":
        if not isinstance(value, str):
            raise ValueError("hostname requires text")
        result = value.strip().rstrip(".").lower()
        if (
            len(result) > 253
            or not result
            or any(_HOST_LABEL.fullmatch(label) is None for label in result.split("."))
        ):
            raise ValueError("invalid hostname")
        return result
    if transform.op == "cve":
        if not isinstance(value, str):
            raise ValueError("cve requires text")
        result = value.upper()
        if _CVE.fullmatch(result) is None:
            raise ValueError("invalid CVE")
        return result
    if transform.op == "datetime":
        if not isinstance(value, str):
            raise ValueError("datetime requires text")
        assert transform.format is not None
        parsed = datetime.strptime(value, transform.format)
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("datetime requires timezone")
        return parsed
    return value


def apply_rule(value: object, rule: MappingRuleV1) -> object:
    result = value
    for transform in rule.transforms:
        result = _map_scalar(result, transform)
    if result is _MISSING:
        result = None
    if rule.required and (
        result is None or result == "" or isinstance(result, list) and not result
    ):
        raise ValueError("required mapped value is absent")
    return result


def _presence(value: object) -> FieldPresence:
    if value is None or value is _MISSING:
        return FieldPresence(state=PresenceState.ABSENT)
    if value == "":
        return FieldPresence(state=PresenceState.PRESENT_EMPTY)
    return FieldPresence(state=PresenceState.PRESENT, value=value)


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _flatten_text(value: object) -> tuple[str, ...]:
    values = value if isinstance(value, list) else [value]
    return tuple(item for item in values if isinstance(item, str) and item)


def _technical_severity(
    value: object,
) -> tuple[TechnicalSeverityCandidate | None, FindingTypeCandidate | None]:
    if not isinstance(value, str):
        return None, None
    normalized = value.strip().upper()
    if normalized in {"INFO", "INFORMATIONAL", "LOG", "DEBUG"}:
        return None, FindingTypeCandidate.INFORMATIONAL
    try:
        return TechnicalSeverityCandidate(normalized), FindingTypeCandidate.ACTIONABLE
    except ValueError:
        return None, None


def map_generic_record(
    source: GenericSourceRecord,
    *,
    descriptor: MappingDescriptorV1,
    normalized_schema_version: int,
    source_system: str,
    source_namespace: str,
    mapping_version: int,
) -> GenericMappedRecord:
    mapped: dict[str, object] = {}
    issues: list[MappingIssue] = []
    for rule in descriptor.rules:
        try:
            mapped[rule.target] = apply_rule(source.values.get(rule.source, _MISSING), rule)
        except (ValueError, TypeError, InvalidOperation) as exc:
            issues.append(
                MappingIssue(
                    "MAPPING_TRANSFORM_FAILED",
                    rule.source,
                    "A mapped value is incompatible with its declared transformation.",
                )
            )
            del exc
    if issues:
        return GenericMappedRecord(
            source.sequence,
            {"record_sequence": source.sequence},
            source.raw_sha256,
            None,
            tuple(issues),
        )
    if normalized_schema_version == 1:
        for target in sorted(V2_ONLY_TARGETS.intersection(mapped)):
            if mapped[target] is not None:
                issues.append(
                    MappingIssue(
                        "FIELD_NOT_PROMOTED_BY_SCHEMA",
                        next(rule.source for rule in descriptor.rules if rule.target == target),
                        "A mapped field is not promotable by normalized schema V1.",
                        True,
                    )
                )
    severity, finding_type = _technical_severity(mapped.get("scanner_severity"))
    identifiers = tuple(
        ObservedAssetIdentifier(identifier_type=kind, value=_presence(mapped.get(target)))
        for target, kind in (
            ("asset_ip", "IP_ADDRESS"),
            ("hostname", "HOSTNAME"),
            ("fqdn", "FQDN"),
            ("mac_address", "MAC_ADDRESS"),
        )
        if mapped.get(target) is not None
    )
    cves = tuple(
        ExternalReference(identifier_type="CVE", namespace="CVE", value=value)
        for value in _flatten_text(mapped.get("cve"))
    )
    evidence_parts = tuple(
        value
        for value in (
            _text(mapped.get("finding_description")),
            _text(mapped.get("evidence")),
            _text(mapped.get("path")),
            _text(mapped.get("url")),
        )
        if value is not None
    )
    sanitized_items = tuple(sanitize_description(value) for value in evidence_parts)
    sanitized_text = "\n".join(item.value for item in sanitized_items if item.value)
    flags = merge_sensitivity_flags(*(item.flags for item in sanitized_items))
    policy = (
        DescriptionPolicy.ARTIFACT_ONLY
        if any(item.policy == DescriptionPolicy.ARTIFACT_ONLY for item in sanitized_items)
        else DescriptionPolicy.SANITIZED_TRUNCATED
        if any(item.policy == DescriptionPolicy.SANITIZED_TRUNCATED for item in sanitized_items)
        else DescriptionPolicy.SANITIZED_INLINE
        if sanitized_text
        else DescriptionPolicy.EMPTY
    )
    base: dict[str, object] = {
        "source_system": source_system,
        "source_namespace": source_namespace,
        "source_record_id": _presence(mapped.get("scanner_finding_id")),
        "source_occurrence_id": _presence(
            mapped.get("scanner_finding_id") if normalized_schema_version == 2 else None
        ),
        "source_asset_id": _presence(mapped.get("scanner_asset_id")),
        "observed_asset_identifiers": identifiers,
        "observed_at": _presence(mapped.get("observed_at")),
        "source_first_seen_at": _presence(mapped.get("source_first_seen_at")),
        "source_last_seen_at": _presence(mapped.get("source_last_seen_at")),
        "plugin_namespace": _presence(source_namespace if mapped.get("plugin_id") else None),
        "plugin_id": _presence(mapped.get("plugin_id")),
        "reported_title": _presence(mapped.get("finding_name")),
        "reported_severity": _presence(mapped.get("scanner_severity")),
        "normalized_technical_severity_candidate": severity,
        "finding_type_candidate": finding_type,
        "references": cves,
        "service_context": ServiceContext(
            port=_presence(mapped.get("port")),
            protocol=_presence(mapped.get("protocol")),
            service=_presence(mapped.get("service")),
        ),
        "evidence_payload": _presence(
            {"sanitized_summary": sanitized_text}
            if normalized_schema_version == 1 and sanitized_text
            else None
        ),
        "evidence_reference": _presence(f"artifact-record:{source.sequence}"),
        "evidence_sha256": source.raw_sha256,
        "raw_locator": {"record_sequence": source.sequence},
        "parser_key": GENERIC_PARSER_KEY,
        "parser_version": GENERIC_PARSER_VERSION,
        "mapping_version": mapping_version,
        "normalized_contract_version": normalized_schema_version,
    }
    if normalized_schema_version == 1:
        normalized: NormalizedRecordV1 | NormalizedRecordV2 = NormalizedRecordV1(**base)
    elif normalized_schema_version == 2:
        scanner_id = mapped.get("scanner_finding_id")
        try:
            UUID(str(scanner_id))
        except (ValueError, TypeError, AttributeError):
            return GenericMappedRecord(
                source.sequence,
                {"record_sequence": source.sequence},
                source.raw_sha256,
                None,
                tuple(
                    issues
                    + [
                        MappingIssue(
                            "V2_SOURCE_UUID_REQUIRED",
                            next(
                                (
                                    rule.source
                                    for rule in descriptor.rules
                                    if rule.target == "scanner_finding_id"
                                ),
                                None,
                            ),
                            "Normalized schema V2 requires an authentic source UUID.",
                        )
                    ]
                ),
            )
        vector = _text(mapped.get("scanner_cvss_vector"))
        cvss_version = (
            "3.1"
            if vector and vector.startswith("CVSS:3.1/")
            else "3.0"
            if vector and vector.startswith("CVSS:3.0/")
            else "2.0"
            if vector
            else None
        )
        details = tuple(
            DetectionDetailV2(
                name=name.upper(), value_sanitized=_presence(value), source=_presence("MAPPING")
            )
            for name, value in (("path", mapped.get("path")), ("url", mapped.get("url")))
            if isinstance(value, str) and value
        )
        normalized = NormalizedRecordV2(
            **base,
            scanner_severity_raw=ScannerSeverityRaw(
                threat=_presence(mapped.get("scanner_severity"))
            ),
            cvss_base_score=_presence(mapped.get("scanner_cvss_score")),
            cvss_vector=_presence(vector),
            cvss_version=_presence(cvss_version),
            qod_value=_presence(mapped.get("scanner_qod_value")),
            qod_type=_presence(mapped.get("scanner_qod_type")),
            detection_details=details,
            evidence_summary_sanitized=_presence(sanitized_text),
            evidence_sensitivity_flags=flags,
            description_policy=policy,
            source_observed_at=_presence(mapped.get("source_observed_at")),
            source_creation_time=_presence(mapped.get("source_creation_time")),
            source_modification_time=_presence(mapped.get("source_modification_time")),
        )
    else:
        raise MappingDslError(
            "NORMALIZED_SCHEMA_NOT_SUPPORTED", "Normalized schema version is unsupported."
        )
    return GenericMappedRecord(
        source.sequence,
        {"record_sequence": source.sequence},
        source.raw_sha256,
        normalized,
        tuple(issues),
    )


def map_generic_records(
    records: tuple[GenericSourceRecord, ...],
    *,
    descriptor: MappingDescriptorV1,
    normalized_schema_version: int,
    source_system: str,
    source_namespace: str,
    mapping_version: int,
) -> tuple[GenericMappedRecord, ...]:
    return tuple(
        map_generic_record(
            record,
            descriptor=descriptor,
            normalized_schema_version=normalized_schema_version,
            source_system=source_system,
            source_namespace=source_namespace,
            mapping_version=mapping_version,
        )
        for record in records
    )
