"""Adaptador cerrado Tenable/Nessus CSV v1 hacia NormalizedRecordV2."""

from __future__ import annotations

import csv
import hashlib
import io
import re
from collections import Counter
from dataclasses import dataclass

from pydantic import ValidationError

from tivm_core.modules.ingestion.contracts import (
    ExternalReference,
    FieldPresence,
    FindingTypeCandidate,
    NormalizedRecordV2,
    ObservedAssetIdentifier,
    PresenceState,
    ScannerMetadataV2,
    ScannerSeverityRaw,
    ServiceContext,
    SourceIdentityContextV2,
    TechnicalSeverityCandidate,
)
from tivm_core.modules.ingestion.evidence_sanitizer import (
    merge_sensitivity_flags,
    sanitize_bounded_text,
    sanitize_description,
)
from tivm_core.modules.ingestion.fingerprints import canonical_json_bytes
from tivm_core.modules.source_management.builtin import (
    TENABLE_NESSUS_CSV_MAPPING_VERSION,
    TENABLE_NESSUS_CSV_PARSER_KEY,
    TENABLE_NESSUS_CSV_PARSER_VERSION,
    TENABLE_NESSUS_CSV_SOURCE_CODE,
)

TENABLE_REQUIRED_COLUMNS = frozenset(
    {
        "Plugin ID",
        "CVE",
        "Risk",
        "Host",
        "Protocol",
        "Port",
        "Name",
        "Synopsis",
        "Description",
        "Solution",
        "Plugin Output",
        "Risk Factor",
    }
)
TENABLE_IDENTITY_POLICY = "TENABLE_PLUGIN_CVE_PORT_V1"
TENABLE_PLUGIN_NAMESPACE = "TENABLE_NESSUS_PLUGIN"
MAX_COLUMNS = 128
MAX_CELL_CHARACTERS = 65_536
MAX_RECORDS = 1_000_000

_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.ASCII | re.IGNORECASE)
_PLUGIN_ID = re.compile(r"\d{1,12}", re.ASCII)
_OUTPUT_FIELD = re.compile(
    r"^(Path|Installed version|Fixed version)\s*:\s*(.*?)\s*$", re.ASCII | re.IGNORECASE
)
_SEVERITY = {
    "LOW": TechnicalSeverityCandidate.LOW,
    "MEDIUM": TechnicalSeverityCandidate.MEDIUM,
    "HIGH": TechnicalSeverityCandidate.HIGH,
    "CRITICAL": TechnicalSeverityCandidate.CRITICAL,
}
_DNS_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", re.ASCII)


class TenableCsvError(RuntimeError):
    def __init__(self, code: str, safe_message: str) -> None:
        super().__init__(safe_message)
        self.code = code
        self.safe_message = safe_message


@dataclass(frozen=True, slots=True)
class TenableParserIssue:
    code: str
    field_path: str
    safe_message: str
    warning: bool = False


@dataclass(frozen=True, slots=True)
class ParsedTenableRecord:
    record_sequence: int
    raw_locator: dict[str, object]
    raw_record_sha256: bytes
    normalized: NormalizedRecordV2 | None
    issues: tuple[TenableParserIssue, ...]


@dataclass(frozen=True, slots=True)
class TenableQualityMetrics:
    source_records: int
    valid_parser_records: int
    rejected_parser_records: int
    records_with_cve: int
    records_without_cve: int
    actionable: int
    informational: int
    structured_affected_resources: int
    unstructured_evidence_variants: int
    encoding: str
    risk_distribution: dict[str, int]
    risk_factor_distribution: dict[str, int]


@dataclass(frozen=True, slots=True)
class ParsedTenableEnvelope:
    records: tuple[ParsedTenableRecord, ...]
    issues: tuple[TenableParserIssue, ...]
    metrics: TenableQualityMetrics


def _presence_text(value: str | None, *, empty: bool = False) -> FieldPresence:
    if value is None or not value.strip():
        return FieldPresence(state=PresenceState.PRESENT_EMPTY if empty else PresenceState.ABSENT)
    return FieldPresence(state=PresenceState.PRESENT, value=value.strip())


def _presence_number(value: int | float | None) -> FieldPresence:
    if value is None:
        return FieldPresence(state=PresenceState.ABSENT)
    return FieldPresence(state=PresenceState.PRESENT, value=value)


def _presence_port(value: int) -> FieldPresence:
    if value == 0:
        return FieldPresence(state=PresenceState.NOT_APPLICABLE)
    return _presence_number(value)


def _decode(content: bytes) -> tuple[str, str]:
    try:
        decoded = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            decoded = content.decode("cp1252")
        except UnicodeDecodeError as exc:  # pragma: no cover - cp1252 maps all bytes
            raise TenableCsvError(
                "TENABLE_CSV_ENCODING_NOT_SUPPORTED",
                "Tenable CSV must use UTF-8, UTF-8-SIG, or Windows-1252.",
            ) from exc
        encoding = "WINDOWS-1252"
    else:
        encoding = "UTF-8-SIG" if content.startswith(b"\xef\xbb\xbf") else "UTF-8"
    if not decoded or "\x00" in decoded:
        raise TenableCsvError("MALFORMED_TENABLE_CSV", "Tenable CSV is empty or invalid.")
    return decoded, encoding


def _header(decoded: str) -> tuple[str, ...]:
    try:
        row = next(csv.reader(io.StringIO(decoded, newline=""), strict=True))
    except (StopIteration, csv.Error) as exc:
        raise TenableCsvError("MALFORMED_TENABLE_CSV", "Tenable CSV header is invalid.") from exc
    header = tuple(value.strip() for value in row)
    if (
        not header
        or len(header) > MAX_COLUMNS
        or len(set(header)) != len(header)
        or not TENABLE_REQUIRED_COLUMNS.issubset(header)
    ):
        raise TenableCsvError(
            "TENABLE_CSV_SIGNATURE_MISMATCH",
            "CSV does not match the bounded Tenable/Nessus export signature.",
        )
    return header


def detect_tenable_csv_encoding(content: bytes) -> str | None:
    """Reconoce solo la firma fuerte aprobada; no atribuye CSV genéricos a Tenable."""
    try:
        decoded, encoding = _decode(content)
        _header(decoded)
    except TenableCsvError:
        return None
    return encoding


def _resource(output: str) -> tuple[dict[str, object] | None, str]:
    recognized: dict[str, str] = {}
    unknown_lines: list[str] = []
    for line in output.splitlines():
        if not line.strip():
            continue
        match = _OUTPUT_FIELD.fullmatch(line.strip())
        if match is None:
            unknown_lines.append(line)
            continue
        label = match.group(1).lower()
        value = match.group(2).strip()
        if value:
            recognized[label] = value
    path = recognized.get("path")
    if path is None:
        return None, output
    fingerprint = hashlib.sha256(f"tivm:tenable-path:v1\0{path}".encode()).hexdigest()
    result: dict[str, object] = {
        "kind": "TENABLE_PATH_SHA256",
        "normalization_version": 1,
        "fingerprint_sha256": fingerprint,
    }
    installed = sanitize_bounded_text(recognized.get("installed version"), limit=512)
    fixed = sanitize_bounded_text(recognized.get("fixed version"), limit=512)
    if installed:
        result["installed_version"] = installed
    if fixed:
        result["fixed_version"] = fixed
    return result, "\n".join(unknown_lines).replace(path, "[REDACTED_PATH]")


def _bounded_metadata(row: dict[str, str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for source, target in (
        ("Plugin Family", "plugin_family"),
        ("Plugin Publication Date", "plugin_publication_date"),
        ("Plugin Modification Date", "plugin_modification_date"),
        ("CVSS v2.0 Base Score", "cvss_v2_base_score"),
        ("CVSS v3.0 Base Score", "cvss_v3_base_score"),
        ("CVSS v4.0 Base Score", "cvss_v4_base_score"),
        ("CVSS v4.0 Base+Threat Score", "cvss_v4_base_threat_score"),
        ("VPR Score", "vpr_score"),
        ("EPSS Score", "epss_score"),
        ("STIG Severity", "stig_severity"),
        ("BID", "bid"),
        ("XREF", "xref"),
        ("MSKB", "mskb"),
        ("Metasploit", "metasploit"),
        ("Core Impact", "core_impact"),
        ("CANVAS", "canvas"),
    ):
        value = sanitize_bounded_text(row.get(source), limit=1_000)
        if value:
            result[target] = value
    return result


def _observed_host_identifiers(host: str) -> tuple[ObservedAssetIdentifier, ...]:
    candidate = host[:-1] if host.endswith(".") else host
    labels = candidate.split(".")
    if not labels or any(_DNS_LABEL.fullmatch(label) is None for label in labels):
        return ()
    return (
        ObservedAssetIdentifier(
            identifier_type="FQDN" if len(labels) > 1 else "HOSTNAME",
            value=_presence_text(candidate),
        ),
    )


def _parse_row(
    row: dict[str, str], *, sequence: int, source_namespace: str, encoding: str
) -> ParsedTenableRecord:
    locator = {"record_sequence": sequence, "row_number": sequence + 1}
    raw_hash = hashlib.sha256(canonical_json_bytes(row)).digest()
    issues: list[TenableParserIssue] = []
    plugin_id = row.get("Plugin ID", "").strip()
    cve = row.get("CVE", "").strip().upper()
    host = row.get("Host", "").strip()
    protocol = row.get("Protocol", "").strip().lower()
    port_text = row.get("Port", "").strip()
    risk = row.get("Risk", "").strip()
    risk_factor = row.get("Risk Factor", "").strip()
    try:
        port = int(port_text)
    except ValueError:
        port = -1
    required_invalid = (
        _PLUGIN_ID.fullmatch(plugin_id) is None
        or not host
        or len(host) > 253
        or any(char.isspace() for char in host)
        or not protocol
        or len(protocol) > 32
        or not 0 <= port <= 65535
        or bool(cve)
        and _CVE.fullmatch(cve) is None
    )
    if required_invalid:
        issues.append(
            TenableParserIssue(
                "TENABLE_ROW_REQUIRED_FIELD",
                "row",
                "Tenable row is missing a bounded identity field.",
            )
        )
        return ParsedTenableRecord(sequence, locator, raw_hash, None, tuple(issues))

    risk_upper = risk.upper()
    factor_upper = risk_factor.upper()
    if risk_upper == "NONE" and factor_upper == "NONE":
        finding_type = FindingTypeCandidate.INFORMATIONAL
        technical_severity = None
    elif risk_upper in _SEVERITY and factor_upper in _SEVERITY:
        finding_type = FindingTypeCandidate.ACTIONABLE
        technical_severity = _SEVERITY[factor_upper]
    else:
        issues.append(
            TenableParserIssue(
                "TENABLE_CLASSIFICATION_UNRESOLVED",
                "Risk",
                "Tenable Risk/Risk Factor combination requires review.",
                warning=True,
            )
        )
        finding_type = None
        technical_severity = None
    if risk_upper != factor_upper and risk_upper != "NONE":
        issues.append(
            TenableParserIssue(
                "TENABLE_RISK_FIELDS_DIFFER",
                "Risk Factor",
                "Tenable Risk and Risk Factor differ; both values were preserved.",
                warning=True,
            )
        )

    synopsis = sanitize_description(row.get("Synopsis"))
    description = sanitize_description(row.get("Description"))
    solution = sanitize_description(row.get("Solution"))
    plugin_output = row.get("Plugin Output", "")
    affected_resource, unstructured_output = _resource(plugin_output)
    output_summary = sanitize_description(unstructured_output)
    sensitivity = merge_sensitivity_flags(
        synopsis.flags, description.flags, solution.flags, output_summary.flags
    )
    evidence_payload: dict[str, object] = {
        "adapter": TENABLE_NESSUS_CSV_SOURCE_CODE,
        "encoding": encoding,
        "risk": risk,
        "risk_factor": risk_factor,
        "description_policy": description.policy.value,
        "sensitivity_flags": sensitivity.model_dump(mode="json"),
        "source_metadata": _bounded_metadata(row),
        "source_port_raw": port_text,
    }
    if synopsis.value:
        evidence_payload["synopsis_sanitized"] = synopsis.value
    if description.value:
        evidence_payload["description_summary_sanitized"] = description.value
    if solution.value:
        evidence_payload["solution_sanitized"] = solution.value
    if affected_resource is not None:
        evidence_payload["affected_resource"] = affected_resource
    if unstructured_output.strip() and output_summary.value:
        evidence_payload["plugin_output_summary_sanitized"] = output_summary.value
    evidence_sha = hashlib.sha256(b"tivm:tenable-evidence:v1\0" + raw_hash).digest()
    references = (
        (ExternalReference(identifier_type="CVE", namespace="CVE", value=cve),) if cve else ()
    )
    try:
        normalized = NormalizedRecordV2(
            source_system=TENABLE_NESSUS_CSV_SOURCE_CODE,
            source_namespace=source_namespace,
            source_asset_id=_presence_text(host),
            observed_asset_identifiers=_observed_host_identifiers(host),
            plugin_namespace=_presence_text(TENABLE_PLUGIN_NAMESPACE),
            plugin_id=_presence_text(plugin_id),
            plugin_name=_presence_text(row.get("Name"), empty=True),
            reported_title=_presence_text(row.get("Name"), empty=True),
            reported_severity=_presence_text(risk_factor, empty=True),
            normalized_technical_severity_candidate=technical_severity,
            finding_type_candidate=finding_type,
            references=references,
            service_context=ServiceContext(
                port=_presence_port(port),
                protocol=_presence_text(protocol),
            ),
            evidence_payload=FieldPresence(state=PresenceState.PRESENT, value=evidence_payload),
            evidence_reference=_presence_text(f"tenable-csv:row:{sequence}"),
            evidence_sha256=evidence_sha,
            raw_locator=locator,
            parser_key=TENABLE_NESSUS_CSV_PARSER_KEY,
            parser_version=TENABLE_NESSUS_CSV_PARSER_VERSION,
            mapping_version=TENABLE_NESSUS_CSV_MAPPING_VERSION,
            plugin_family=_presence_text(row.get("Plugin Family"), empty=True),
            scanner_severity_raw=ScannerSeverityRaw(
                threat=_presence_text(risk, empty=True),
                original_threat=_presence_text(risk_factor, empty=True),
            ),
            scanner_metadata=ScannerMetadataV2(
                report_format=_presence_text("TENABLE_NESSUS_CSV"),
                source_reference_count=len(references),
                promoted_reference_count=len(references),
                description_character_count=len(row.get("Description", "")),
            ),
            evidence_summary_sanitized=_presence_text(
                description.value, empty=bool(row.get("Description", ""))
            ),
            evidence_locator=locator,
            evidence_sensitivity_flags=sensitivity,
            source_identity_context=SourceIdentityContextV2(
                policy_key=TENABLE_IDENTITY_POLICY,
                references=references,
            ),
            description_policy=description.policy,
        )
    except (TypeError, ValueError, ValidationError):
        issues.append(
            TenableParserIssue(
                "TENABLE_ROW_SHAPE_INVALID",
                "row",
                "Tenable row could not be normalized safely.",
            )
        )
        normalized = None
    return ParsedTenableRecord(sequence, locator, raw_hash, normalized, tuple(issues))


def parse_tenable_nessus_csv_v1_content(
    content: bytes, *, source_namespace: str, maximum_records: int
) -> ParsedTenableEnvelope:
    decoded, encoding = _decode(content)
    header = _header(decoded)
    if maximum_records < 1:
        raise TenableCsvError("TENABLE_RECORD_LIMIT_INVALID", "Record limit is invalid.")
    reader = csv.DictReader(io.StringIO(decoded, newline=""), strict=True)
    if tuple(reader.fieldnames or ()) != header:
        raise TenableCsvError("MALFORMED_TENABLE_CSV", "Tenable CSV header is invalid.")
    records: list[ParsedTenableRecord] = []
    risk_counts: Counter[str] = Counter()
    factor_counts: Counter[str] = Counter()
    structured = 0
    unstructured_count = 0
    try:
        for sequence, row in enumerate(reader, start=1):
            if sequence > min(maximum_records, MAX_RECORDS):
                raise TenableCsvError(
                    "TENABLE_RECORD_LIMIT_EXCEEDED", "Tenable CSV exceeds the record limit."
                )
            if None in row or any(len(value or "") > MAX_CELL_CHARACTERS for value in row.values()):
                raise TenableCsvError(
                    "MALFORMED_TENABLE_CSV", "Tenable CSV row structure is invalid."
                )
            normalized_row = {key: value or "" for key, value in row.items()}
            parsed = _parse_row(
                normalized_row,
                sequence=sequence,
                source_namespace=source_namespace,
                encoding=encoding,
            )
            records.append(parsed)
            risk_counts[normalized_row["Risk"].strip() or "MISSING"] += 1
            factor_counts[normalized_row["Risk Factor"].strip() or "MISSING"] += 1
            resource, unstructured_text = _resource(normalized_row["Plugin Output"])
            structured += resource is not None
            unstructured_count += bool(unstructured_text.strip())
    except csv.Error as exc:
        raise TenableCsvError("MALFORMED_TENABLE_CSV", "Tenable CSV is malformed.") from exc
    if not records:
        raise TenableCsvError("TENABLE_RECORDS_REQUIRED", "Tenable CSV has no source records.")
    valid = sum(item.normalized is not None for item in records)
    with_cve = sum(bool(row.normalized and row.normalized.references) for row in records)
    actionable = sum(
        bool(
            row.normalized
            and row.normalized.finding_type_candidate is FindingTypeCandidate.ACTIONABLE
        )
        for row in records
    )
    informational = sum(
        bool(
            row.normalized
            and row.normalized.finding_type_candidate is FindingTypeCandidate.INFORMATIONAL
        )
        for row in records
    )
    return ParsedTenableEnvelope(
        records=tuple(records),
        issues=(),
        metrics=TenableQualityMetrics(
            source_records=len(records),
            valid_parser_records=valid,
            rejected_parser_records=len(records) - valid,
            records_with_cve=with_cve,
            records_without_cve=len(records) - with_cve,
            actionable=actionable,
            informational=informational,
            structured_affected_resources=structured,
            unstructured_evidence_variants=unstructured_count,
            encoding=encoding,
            risk_distribution=dict(sorted(risk_counts.items())),
            risk_factor_distribution=dict(sorted(factor_counts.items())),
        ),
    )
