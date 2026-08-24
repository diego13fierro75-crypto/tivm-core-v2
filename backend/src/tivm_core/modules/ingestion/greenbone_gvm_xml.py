"""Parser incremental y seguro Greenbone/GVM XML v1 hacia NormalizedRecordV2."""

from __future__ import annotations

import hashlib
import io
import ipaddress
import re
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import ValidationError

from tivm_core.modules.ingestion.contracts import (
    AffectedResourceContextV2,
    DetectionDetailV2,
    ExternalReference,
    FieldPresence,
    FindingTypeCandidate,
    NormalizedRecordV2,
    ObservedAssetIdentifier,
    PresenceState,
    ScannerMetadataV2,
    ScannerSeverityRaw,
    ServiceContext,
    TechnicalSeverityCandidate,
)
from tivm_core.modules.ingestion.evidence_sanitizer import (
    merge_sensitivity_flags,
    sanitize_bounded_text,
    sanitize_description,
)
from tivm_core.modules.ingestion.fingerprints import canonical_json_bytes
from tivm_core.modules.source_management.builtin import (
    GREENBONE_GVM_XML_MAPPING_VERSION,
    GREENBONE_GVM_XML_PARSER_KEY,
    GREENBONE_GVM_XML_PARSER_VERSION,
    GREENBONE_GVM_XML_SOURCE_CODE,
)

MAX_XML_DEPTH = 64
MAX_SOURCE_REFERENCES = 512
MAX_PROMOTED_REFERENCES = 128
MAX_DETECTION_DETAILS = 256
SECURITY_SCAN_CHUNK = 64 * 1024

_FORBIDDEN_MARKERS = (
    b"<!DOCTYPE",
    b"<!ENTITY",
    b"<!ELEMENT",
    b"<!ATTLIST",
    b"<!NOTATION",
    b"HTTP://WWW.W3.ORG/2001/XINCLUDE",
    b"<XI:INCLUDE",
)
_MIN_QOD = re.compile(r"(?:min_qod|qod)\s*[=:]\s*(\d{1,3})", re.ASCII | re.IGNORECASE)
_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.ASCII | re.IGNORECASE)
_NVT_OID = re.compile(r"1\.3\.6\.1\.4\.1\.25623\.1\.0\.\d+", re.ASCII)
_SUPPORTED_REF_NAMESPACES = {
    "cisa": "CISA",
    "owasp": "OWASP",
    "osvdb": "OSVDB",
    "cert-bund": "CERT-BUND",
    "dfn-cert": "DFN-CERT",
}
_REFERENCE_PRIORITY = {
    ("CVE", "CVE"): 1,
    ("ADVISORY", "CISA"): 2,
    ("ADVISORY", "OWASP"): 3,
    ("ADVISORY", "OSVDB"): 4,
    ("ADVISORY", "CERT-BUND"): 5,
    ("ADVISORY", "DFN-CERT"): 6,
    ("ADVISORY", "URL"): 7,
}
_ACTIONABLE_THREATS = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
_INFORMATIONAL_TERMS = (
    "service detection",
    "product detection",
    "operating system detection",
    "os detection",
    "host details",
    "open tcp ports",
    "traceroute",
    "inventory",
)
_ADVERSE_TERMS = (
    "default credential",
    "end of life",
    "eol",
    "weak cipher",
    "weak tls",
    "weak ssh",
    "expired certificate",
    "dangerous service",
    "remote code execution",
    "rce",
    "backdoor",
    "misconfiguration",
)


class GreenboneXmlError(RuntimeError):
    def __init__(self, code: str, safe_message: str) -> None:
        super().__init__(safe_message)
        self.code = code
        self.safe_message = safe_message


@dataclass(frozen=True, slots=True)
class GreenboneParserIssue:
    code: str
    field_path: str
    safe_message: str
    warning: bool = False


@dataclass(frozen=True, slots=True)
class ParsedGreenboneRecord:
    record_sequence: int
    raw_locator: dict[str, object]
    raw_record_sha256: bytes
    normalized: NormalizedRecordV2 | None
    issues: tuple[GreenboneParserIssue, ...]


@dataclass(frozen=True, slots=True)
class GreenboneQualityMetrics:
    total_result_nodes: int
    valid_parser_records: int
    rejected_parser_records: int
    records_without_cve: int
    actionable: int
    informational: int
    classification_unresolved: int
    missing_asset_id: int
    missing_host_ip: int
    missing_nvt_oid: int
    missing_qod: int
    duplicate_result_ids: int
    sensitive_evidence_records: int
    empty_description_records: int
    long_description_records: int
    extensive_reference_records: int
    detection_details_records: int
    ref_type_distribution: dict[str, int]
    severity_distribution: dict[str, int]
    qod_distribution: dict[str, int]
    cvss_version_distribution: dict[str, int]
    result_count_full: int | None
    result_count_filtered: int | None
    vulns_count_reported: int | None


@dataclass(frozen=True, slots=True)
class ParsedGreenboneEnvelope:
    records: tuple[ParsedGreenboneRecord, ...]
    issues: tuple[GreenboneParserIssue, ...]
    metrics: GreenboneQualityMetrics


@dataclass(slots=True)
class _ReportMetadata:
    outer_report_id: str | None = None
    inner_report_id: str | None = None
    task_id: str | None = None
    task_name: str | None = None
    report_format: str | None = None
    gmp_version: str | None = None
    scan_run_status: str | None = None
    timestamp: str | None = None
    scan_start: str | None = None
    result_count_full: int | None = None
    result_count_filtered: int | None = None
    vulns_count_reported: int | None = None
    hosts_count_reported: int | None = None
    qod_threshold: int | None = None
    inner_reports: int = 0


@dataclass(slots=True)
class _MetricAccumulator:
    total_result_nodes: int = 0
    records_without_cve: int = 0
    actionable: int = 0
    informational: int = 0
    classification_unresolved: int = 0
    missing_asset_id: int = 0
    missing_host_ip: int = 0
    missing_nvt_oid: int = 0
    missing_qod: int = 0
    sensitive_evidence_records: int = 0
    empty_description_records: int = 0
    long_description_records: int = 0
    extensive_reference_records: int = 0
    detection_details_records: int = 0
    ref_type_distribution: Counter[str] = field(default_factory=Counter)
    severity_distribution: Counter[str] = field(default_factory=Counter)
    qod_distribution: Counter[str] = field(default_factory=Counter)
    cvss_version_distribution: Counter[str] = field(default_factory=Counter)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", maxsplit=1)[-1]


def _child(element: ET.Element | None, name: str) -> ET.Element | None:
    if element is None:
        return None
    return next((item for item in element if _local_name(item.tag) == name), None)


def _path(element: ET.Element | None, *names: str) -> ET.Element | None:
    current = element
    for name in names:
        current = _child(current, name)
        if current is None:
            return None
    return current


def _text(element: ET.Element | None) -> str | None:
    if element is None or element.text is None:
        return None
    value = element.text.strip()
    return value or None


def _child_text(element: ET.Element | None, *names: str) -> str | None:
    return _text(_path(element, *names))


def _presence_text(value: str | None, *, empty: bool = False) -> FieldPresence:
    if value is None or not value.strip():
        return FieldPresence(state=PresenceState.PRESENT_EMPTY if empty else PresenceState.ABSENT)
    return FieldPresence(state=PresenceState.PRESENT, value=value.strip())


def _presence_number(value: int | float | None) -> FieldPresence:
    if value is None:
        return FieldPresence(state=PresenceState.ABSENT)
    return FieldPresence(state=PresenceState.PRESENT, value=value)


def _timestamp_presence(value: str | None) -> FieldPresence:
    if value is None:
        return FieldPresence(state=PresenceState.ABSENT)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return FieldPresence(state=PresenceState.PRESENT, value=value)
    return FieldPresence(state=PresenceState.PRESENT, value=parsed)


def _bounded_int(value: str | None) -> int | None:
    try:
        parsed = int(value) if value is not None else None
    except ValueError:
        return None
    return parsed if parsed is not None and parsed >= 0 else None


def _bounded_float(value: str | None, minimum: float, maximum: float) -> float | None:
    try:
        parsed = float(value) if value is not None else None
    except ValueError:
        return None
    return parsed if parsed is not None and minimum <= parsed <= maximum else None


def reject_unsafe_xml(path: Path) -> None:
    """Rechaza construcciones que habilitan expansión o inclusión externa."""
    overlap = b""
    try:
        with path.open("rb") as source:
            while chunk := source.read(SECURITY_SCAN_CHUNK):
                searchable = (overlap + chunk).upper()
                if any(marker in searchable for marker in _FORBIDDEN_MARKERS):
                    raise GreenboneXmlError(
                        "UNSAFE_XML_CONSTRUCT",
                        "XML contains a prohibited declaration or inclusion construct.",
                    )
                overlap = searchable[-128:]
    except OSError as exc:
        raise GreenboneXmlError("XML_READ_FAILED", "XML artifact cannot be read.") from exc


def reject_unsafe_xml_content(content: bytes) -> None:
    """Aplica la misma política a contenido ya verificado por Artifact Storage."""
    searchable = content.upper()
    if any(marker in searchable for marker in _FORBIDDEN_MARKERS):
        raise GreenboneXmlError(
            "UNSAFE_XML_CONSTRUCT",
            "XML contains a prohibited declaration or inclusion construct.",
        )


def _safe_public_url(value: str) -> bool:
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return False
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            return False
        try:
            address = ipaddress.ip_address(parsed.hostname)
        except ValueError:
            hostname = parsed.hostname.rstrip(".").lower()
            return (
                "." in hostname
                and hostname not in {"localhost"}
                and not hostname.endswith((".local", ".internal", ".lan"))
            )
        return not (
            address.is_private
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
            or address.is_unspecified
        )
    except ValueError:
        return False


def _reference_key(reference: ExternalReference) -> tuple[int, str, str, str]:
    kind = reference.identifier_type.upper()
    namespace = (reference.namespace or "").upper()
    return (
        _REFERENCE_PRIORITY.get((kind, namespace), 8),
        kind,
        namespace,
        reference.value.upper(),
    )


def _references(
    result: ET.Element,
) -> tuple[tuple[ExternalReference, ...], Counter[str], list[GreenboneParserIssue], int]:
    refs = _path(result, "nvt", "refs")
    raw_items = [item for item in (() if refs is None else refs) if _local_name(item.tag) == "ref"]
    type_counts: Counter[str] = Counter()
    issues: list[GreenboneParserIssue] = []
    mapped: list[ExternalReference] = []
    for item in raw_items:
        ref_type = item.attrib.get("type", "").strip().lower() or "unknown"
        ref_id = item.attrib.get("id", "").strip()
        type_counts[ref_type] += 1
        if not ref_id:
            issues.append(
                GreenboneParserIssue(
                    "EMPTY_REFERENCE",
                    "result.nvt.refs",
                    "Empty scanner reference was retained only in quality metadata.",
                    warning=True,
                )
            )
            continue
        if ref_type == "cve" and _CVE.fullmatch(ref_id):
            mapped.append(ExternalReference(identifier_type="CVE", namespace="CVE", value=ref_id))
        elif ref_type in _SUPPORTED_REF_NAMESPACES:
            mapped.append(
                ExternalReference(
                    identifier_type="ADVISORY",
                    namespace=_SUPPORTED_REF_NAMESPACES[ref_type],
                    value=ref_id[:500],
                )
            )
        elif ref_type == "url" and _safe_public_url(ref_id):
            mapped.append(
                ExternalReference(identifier_type="ADVISORY", namespace="URL", value=ref_id[:500])
            )
        elif ref_type == "url":
            issues.append(
                GreenboneParserIssue(
                    "SENSITIVE_URL_NOT_PROMOTED",
                    "result.nvt.refs",
                    "A non-public or sensitive URL was retained only as evidence metadata.",
                    warning=True,
                )
            )
        else:
            issues.append(
                GreenboneParserIssue(
                    "UNKNOWN_REFERENCE_TYPE",
                    "result.nvt.refs",
                    "Unknown reference type was retained only in quality metadata.",
                    warning=True,
                )
            )
    unique: dict[tuple[str, str, str], ExternalReference] = {}
    for reference in sorted(mapped, key=_reference_key):
        key = (
            reference.identifier_type.upper(),
            (reference.namespace or "").upper(),
            reference.value.upper(),
        )
        unique.setdefault(key, reference)
    promoted = tuple(unique.values())[:MAX_PROMOTED_REFERENCES]
    if len(unique) > MAX_PROMOTED_REFERENCES:
        issues.append(
            GreenboneParserIssue(
                "REFERENCE_PROMOTION_OVERFLOW",
                "result.nvt.refs",
                "Only the deterministic supported reference subset was promoted.",
                warning=True,
            )
        )
    return promoted, type_counts, issues, len(raw_items)


def _cvss(
    result: ET.Element,
) -> tuple[float | None, str | None, str | None, str | None, list[GreenboneParserIssue]]:
    issues: list[GreenboneParserIssue] = []
    nvt = _child(result, "nvt")
    candidates: list[tuple[int, str, str, float | None, str]] = []
    severities = _path(nvt, "severities")
    for severity in () if severities is None else severities:
        if _local_name(severity.tag) != "severity":
            continue
        vector = _child_text(severity, "value")
        if not vector:
            continue
        version = (
            "3.1"
            if vector.startswith("CVSS:3.1/")
            else "3.0"
            if vector.startswith("CVSS:3.0/")
            else "2.0"
            if vector.startswith("AV:") or vector.startswith("CVSS:2.0/")
            else ""
        )
        if not version:
            continue
        score = _bounded_float(_child_text(severity, "score"), 0, 10)
        source = _child_text(severity, "origin", "name") or "GREENBONE_NVT"
        candidates.append(({"3.1": 3, "3.0": 2, "2.0": 1}[version], version, vector, score, source))
    candidates.sort(key=lambda item: (-item[0], item[2], item[4]))
    if candidates:
        best = candidates[0]
        peers = {(item[2], item[3], item[4]) for item in candidates if item[0] == best[0]}
        if len(peers) > 1:
            issues.append(
                GreenboneParserIssue(
                    "AMBIGUOUS_CVSS_VECTOR",
                    "result.nvt.severities",
                    "Multiple equally preferred CVSS vectors require review.",
                    warning=True,
                )
            )
            return None, None, None, None, issues
        base = _bounded_float(_child_text(nvt, "cvss_base"), 0, 10)
        selected_score = best[3] if best[3] is not None else base
        if base is not None and best[3] is not None and abs(base - best[3]) > 0.05:
            issues.append(
                GreenboneParserIssue(
                    "CVSS_BASE_MISMATCH",
                    "result.nvt.cvss_base",
                    "Scanner CVSS base values differ; the vector-associated score was selected.",
                    warning=True,
                )
            )
        return selected_score, best[2], best[1], best[4][:128], issues
    base = _bounded_float(_child_text(nvt, "cvss_base"), 0, 10)
    if base is not None:
        issues.append(
            GreenboneParserIssue(
                "CVSS_VECTOR_ABSENT",
                "result.nvt.severities",
                "CVSS base score is present without a supported vector.",
                warning=True,
            )
        )
    return base, None, None, "GREENBONE_NVT" if base is not None else None, issues


def _service_context(raw: str | None) -> ServiceContext:
    if not raw:
        return ServiceContext()
    left, separator, right = raw.partition("/")
    port = int(left) if left.isdigit() and 1 <= int(left) <= 65535 else None
    protocol = right.strip().lower() if separator and right.strip() else None
    service = left.strip() if port is None and left.strip().lower() != "general" else None
    return ServiceContext(
        port=_presence_number(port),
        protocol=_presence_text(protocol),
        service=_presence_text(service),
    )


def _classification(
    *,
    title: str | None,
    family: str | None,
    threat: str | None,
    asset_present: bool,
    solution: str | None,
    solution_type: str | None,
) -> tuple[FindingTypeCandidate | None, TechnicalSeverityCandidate | None]:
    text = " ".join(item for item in (title, family) if item).lower()
    normalized_threat = (threat or "").strip().upper()
    adverse = any(term in text for term in _ADVERSE_TERMS)
    informational = normalized_threat in {"LOG", "FALSE POSITIVE"} or any(
        term in text for term in _INFORMATIONAL_TERMS
    )
    if informational and not adverse:
        return FindingTypeCandidate.INFORMATIONAL, None
    severity = (
        TechnicalSeverityCandidate(normalized_threat)
        if normalized_threat in _ACTIONABLE_THREATS
        else None
    )
    corrective = bool((solution or "").strip() or (solution_type or "").strip())
    if asset_present and severity is not None and (corrective or adverse):
        return FindingTypeCandidate.ACTIONABLE, severity
    return None, severity


def _detection_details(
    result: ET.Element,
) -> tuple[tuple[DetectionDetailV2, ...], list[object], int]:
    details = _path(result, "detection", "result", "details")
    raw_details = [
        detail
        for detail in (() if details is None else details)
        if _local_name(detail.tag) == "detail"
    ]
    normalized: list[DetectionDetailV2] = []
    flags: list[object] = []
    for detail in raw_details[:MAX_DETECTION_DETAILS]:
        name = _child_text(detail, "name") or "detail"
        raw_value = _child_text(detail, "value")
        raw_source = _child_text(detail, "source", "name") or _child_text(detail, "source", "oid")
        sanitized_value = sanitize_description(raw_value)
        sanitized_source = sanitize_description(raw_source)
        flags.extend((sanitized_value.flags, sanitized_source.flags))
        normalized.append(
            DetectionDetailV2(
                name=sanitize_bounded_text(name, limit=128) or "detail",
                value_sanitized=_presence_text(sanitize_bounded_text(raw_value)),
                source=_presence_text(sanitize_bounded_text(raw_source, limit=128)),
            )
        )
    return tuple(normalized), flags, len(raw_details)


def _scanner_metadata(
    metadata: _ReportMetadata,
    *,
    scan_nvt_version: str | None,
    source_reference_count: int,
    promoted_reference_count: int,
    reference_type_counts: Counter[str],
    detection_detail_count: int,
    description_character_count: int,
) -> ScannerMetadataV2:
    return ScannerMetadataV2(
        report_id=_presence_text(metadata.inner_report_id or metadata.outer_report_id),
        task_id=_presence_text(metadata.task_id),
        task_name=_presence_text(metadata.task_name),
        report_format=_presence_text(metadata.report_format),
        gmp_version=_presence_text(metadata.gmp_version),
        scan_run_status=_presence_text(metadata.scan_run_status),
        scan_nvt_version=_presence_text(scan_nvt_version),
        qod_threshold=_presence_number(metadata.qod_threshold),
        hosts_count_reported=_presence_number(metadata.hosts_count_reported),
        result_count_full=_presence_number(metadata.result_count_full),
        result_count_filtered=_presence_number(metadata.result_count_filtered),
        vulns_count_reported=_presence_number(metadata.vulns_count_reported),
        source_reference_count=source_reference_count,
        promoted_reference_count=promoted_reference_count,
        omitted_reference_count=max(source_reference_count - promoted_reference_count, 0),
        reference_type_counts=dict(sorted(reference_type_counts.items())),
        detection_detail_count=detection_detail_count,
        description_character_count=description_character_count,
    )


def _parse_result(
    result: ET.Element,
    *,
    sequence: int,
    source_namespace: str,
    metadata: _ReportMetadata,
    metrics: _MetricAccumulator,
) -> ParsedGreenboneRecord:
    result_id = result.attrib.get("id", "").strip()
    locator = {
        "report_id": metadata.inner_report_id or metadata.outer_report_id or "unknown",
        "result_id": result_id or "unknown",
        "record_sequence": sequence,
    }
    raw_hash = hashlib.sha256(ET.tostring(result, encoding="utf-8")).digest()
    issues: list[GreenboneParserIssue] = []
    host = _child(result, "host")
    host_ip = _text(host)
    asset = _child(host, "asset")
    asset_id = asset.attrib.get("asset_id", "").strip() if asset is not None else None
    hostname = _child_text(result, "hostname")
    nvt = _child(result, "nvt")
    nvt_oid = nvt.attrib.get("oid", "").strip() if nvt is not None else None
    title = _child_text(nvt, "name")
    family = _child_text(nvt, "family")
    threat = _child_text(result, "threat")
    scanner_severity = _child_text(result, "severity")
    description_element = _child(result, "description")
    description = _text(description_element)
    description_was_present = description_element is not None
    solution_element = _child(nvt, "solution")
    solution = _text(solution_element)
    solution_type = (
        solution_element.attrib.get("type", "").strip() if solution_element is not None else None
    )
    references, ref_counts, ref_issues, source_reference_count = _references(result)
    issues.extend(ref_issues)
    cvss_score, cvss_vector, cvss_version, cvss_source, cvss_issues = _cvss(result)
    issues.extend(cvss_issues)
    reported_score = _bounded_float(scanner_severity, 0, 10)
    if (
        cvss_score is not None
        and reported_score is not None
        and abs(cvss_score - reported_score) > 0.05
    ):
        issues.append(
            GreenboneParserIssue(
                "SCANNER_SEVERITY_CVSS_MISMATCH",
                "result.severity",
                "Scanner result severity and selected CVSS base score differ.",
                warning=True,
            )
        )
    qod_value = _bounded_int(_child_text(result, "qod", "value"))
    qod_type = _child_text(result, "qod", "type")
    detection_details, detail_flags, source_detection_detail_count = _detection_details(result)
    sanitized_description = sanitize_description(description)
    sanitized_solution = sanitize_description(solution)
    sensitivity = merge_sensitivity_flags(
        sanitized_description.flags,
        sanitized_solution.flags,
        *detail_flags,
    )

    metrics.total_result_nodes += 1
    metrics.ref_type_distribution.update(ref_counts)
    metrics.severity_distribution[(threat or "MISSING").upper()] += 1
    metrics.qod_distribution[
        "MISSING"
        if qod_value is None
        else "0-39"
        if qod_value < 40
        else "40-69"
        if qod_value < 70
        else "70-89"
        if qod_value < 90
        else "90-100"
    ] += 1
    metrics.cvss_version_distribution[cvss_version or "MISSING_OR_UNRESOLVED"] += 1
    if not any(item.identifier_type.upper() == "CVE" for item in references):
        metrics.records_without_cve += 1
    if not asset_id:
        metrics.missing_asset_id += 1
        issues.append(
            GreenboneParserIssue(
                "SOURCE_ASSET_ID_ABSENT",
                "result.host.asset",
                "Greenbone asset identity is absent; conservative resolution is required.",
                warning=True,
            )
        )
    if not host_ip:
        metrics.missing_host_ip += 1
    if not nvt_oid:
        metrics.missing_nvt_oid += 1
    if qod_value is None:
        metrics.missing_qod += 1
        issues.append(
            GreenboneParserIssue(
                "QOD_ABSENT",
                "result.qod",
                "Scanner QoD is absent.",
                warning=True,
            )
        )
    if any(
        (
            sensitivity.credentials,
            sensitivity.command_output,
            sensitivity.long_banner_or_raw_response,
            sensitivity.internal_url,
            sensitivity.internal_path,
        )
    ):
        metrics.sensitive_evidence_records += 1
    if not description:
        metrics.empty_description_records += 1
    if sanitized_description.flags.long_description:
        metrics.long_description_records += 1
    if source_reference_count > MAX_PROMOTED_REFERENCES:
        metrics.extensive_reference_records += 1
    if detection_details:
        metrics.detection_details_records += 1

    required_missing = not result_id or not host_ip or not nvt_oid
    if result_id:
        try:
            UUID(result_id)
        except ValueError:
            required_missing = True
    if nvt_oid and _NVT_OID.fullmatch(nvt_oid) is None:
        required_missing = True
    if source_reference_count > MAX_SOURCE_REFERENCES:
        required_missing = True
        issues.append(
            GreenboneParserIssue(
                "REFERENCE_LIMIT_EXCEEDED",
                "result.nvt.refs",
                "Source reference count exceeds the safe per-record limit.",
            )
        )
    if source_detection_detail_count > MAX_DETECTION_DETAILS:
        required_missing = True
        issues.append(
            GreenboneParserIssue(
                "DETECTION_DETAIL_LIMIT_EXCEEDED",
                "result.detection.result.details",
                "Detection detail count exceeds the safe per-record limit.",
            )
        )
    if required_missing:
        issues.append(
            GreenboneParserIssue(
                "GREENBONE_RESULT_REQUIRED_FIELD",
                "result",
                "Greenbone result is missing a required bounded identity field.",
            )
        )
        return ParsedGreenboneRecord(sequence, locator, raw_hash, None, tuple(issues))

    finding_type, technical_severity = _classification(
        title=title,
        family=family,
        threat=threat,
        asset_present=bool(asset_id or host_ip),
        solution=solution,
        solution_type=solution_type,
    )
    if finding_type == FindingTypeCandidate.ACTIONABLE:
        metrics.actionable += 1
    elif finding_type == FindingTypeCandidate.INFORMATIONAL:
        metrics.informational += 1
    else:
        metrics.classification_unresolved += 1
        issues.append(
            GreenboneParserIssue(
                "CLASSIFICATION_UNRESOLVED",
                "result",
                "Finding classification requires explicit review before publication.",
                warning=True,
            )
        )

    identifiers = [
        ObservedAssetIdentifier(
            identifier_type="IP_ADDRESS",
            value=_presence_text(host_ip),
        )
    ]
    if hostname:
        identifiers.append(
            ObservedAssetIdentifier(
                identifier_type="HOSTNAME",
                value=_presence_text(hostname),
            )
        )
    creation_time = _child_text(result, "creation_time")
    modification_time = _child_text(result, "modification_time")
    observed = creation_time or metadata.timestamp or metadata.scan_start
    evidence_locator = locator.copy()
    evidence_reference = f"greenbone-report:{evidence_locator['report_id']}:result:{result_id}"
    safe_details = [item.model_dump(mode="json", exclude_none=True) for item in detection_details]
    evidence_payload: dict[str, object] = {
        "description_policy": sanitized_description.policy.value,
        "sensitivity_flags": sensitivity.model_dump(mode="json"),
        "reference_type_counts": dict(sorted(ref_counts.items())),
        "source_reference_count": source_reference_count,
        "detection_detail_count": len(detection_details),
    }
    if sanitized_description.value:
        evidence_payload["description_summary_sanitized"] = sanitized_description.value
    if sanitized_solution.value:
        evidence_payload["solution_sanitized"] = sanitize_bounded_text(solution, limit=4_096)
    if safe_details:
        evidence_payload["detection_details_sanitized"] = safe_details
    evidence_sha = hashlib.sha256(
        canonical_json_bytes({"payload": evidence_payload, "reference": evidence_reference})
    ).digest()
    try:
        affected_resource_context = (
            AffectedResourceContextV2(
                fingerprint_sha256=sanitized_description.affected_resource_fingerprint.hex(),
                resource_count=sanitized_description.affected_resource_count,
            )
            if sanitized_description.affected_resource_fingerprint is not None
            else None
        )
        normalized = NormalizedRecordV2(
            source_system=GREENBONE_GVM_XML_SOURCE_CODE,
            source_namespace=source_namespace,
            source_record_id=_presence_text(result_id),
            source_occurrence_id=_presence_text(result_id),
            source_asset_id=_presence_text(asset_id),
            observed_asset_identifiers=tuple(identifiers),
            observed_at=_timestamp_presence(observed),
            source_first_seen_at=FieldPresence(state=PresenceState.ABSENT),
            source_last_seen_at=FieldPresence(state=PresenceState.ABSENT),
            plugin_namespace=_presence_text("GREENBONE_NVT"),
            plugin_id=_presence_text(nvt_oid),
            plugin_name=_presence_text(title),
            reported_title=_presence_text(title),
            reported_severity=_presence_text(threat),
            normalized_technical_severity_candidate=technical_severity,
            finding_type_candidate=finding_type,
            references=references,
            service_context=_service_context(_child_text(result, "port")),
            evidence_payload=FieldPresence(state=PresenceState.PRESENT, value=evidence_payload),
            evidence_reference=_presence_text(evidence_reference),
            evidence_sha256=evidence_sha,
            raw_locator=locator,
            parser_key=GREENBONE_GVM_XML_PARSER_KEY,
            parser_version=GREENBONE_GVM_XML_PARSER_VERSION,
            mapping_version=GREENBONE_GVM_XML_MAPPING_VERSION,
            plugin_family=_presence_text(family),
            scanner_severity_raw=ScannerSeverityRaw(
                threat=_presence_text(threat),
                severity=_presence_text(scanner_severity),
                original_threat=_presence_text(_child_text(result, "original_threat")),
                original_severity=_presence_text(_child_text(result, "original_severity")),
            ),
            cvss_base_score=_presence_number(cvss_score),
            cvss_vector=_presence_text(cvss_vector),
            cvss_version=_presence_text(cvss_version),
            cvss_source=_presence_text(cvss_source),
            qod_value=_presence_number(qod_value),
            qod_type=_presence_text(qod_type),
            solution=_presence_text(
                sanitize_bounded_text(solution, limit=4_096), empty=solution_element is not None
            ),
            solution_type=_presence_text(solution_type),
            scanner_metadata=_scanner_metadata(
                metadata,
                scan_nvt_version=_child_text(result, "scan_nvt_version"),
                source_reference_count=source_reference_count,
                promoted_reference_count=len(references),
                reference_type_counts=ref_counts,
                detection_detail_count=len(detection_details),
                description_character_count=sanitized_description.original_character_count,
            ),
            detection_details=detection_details,
            evidence_summary_sanitized=_presence_text(
                sanitized_description.value,
                empty=description_was_present and not sanitized_description.value,
            ),
            evidence_locator=evidence_locator,
            evidence_sensitivity_flags=sensitivity,
            affected_resource_context=affected_resource_context,
            description_policy=sanitized_description.policy,
            source_observed_at=_timestamp_presence(observed),
            source_creation_time=_timestamp_presence(creation_time),
            source_modification_time=_timestamp_presence(modification_time),
        )
    except (TypeError, ValueError, ValidationError):
        issues.append(
            GreenboneParserIssue(
                "GREENBONE_RESULT_SHAPE_INVALID",
                "result",
                "Greenbone result could not be normalized safely.",
            )
        )
        normalized = None
    return ParsedGreenboneRecord(sequence, locator, raw_hash, normalized, tuple(issues))


def _metadata_value(metadata: _ReportMetadata, path: tuple[str, ...], element: ET.Element) -> None:
    text = _text(element)
    if path == ("report", "task", "name"):
        metadata.task_name = text
    elif path == ("report", "report_format", "name"):
        metadata.report_format = text
    elif path == ("report", "report", "gmp", "version"):
        metadata.gmp_version = text
    elif path == ("report", "report", "scan_run_status"):
        metadata.scan_run_status = text
    elif path == ("report", "report", "timestamp"):
        metadata.timestamp = text
    elif path == ("report", "report", "scan_start"):
        metadata.scan_start = text
    elif path == ("report", "report", "vulns", "count"):
        metadata.vulns_count_reported = _bounded_int(text)
    elif path == ("report", "report", "hosts", "count"):
        metadata.hosts_count_reported = _bounded_int(text)
    elif path == ("report", "report", "result_count", "full"):
        metadata.result_count_full = _bounded_int(text)
    elif path == ("report", "report", "result_count", "filtered"):
        metadata.result_count_filtered = _bounded_int(text)
    elif path[:3] == ("report", "report", "filters") and text:
        match = _MIN_QOD.search(text)
        if match and 0 <= int(match.group(1)) <= 100:
            metadata.qod_threshold = int(match.group(1))


def _validate_envelope(metadata: _ReportMetadata) -> tuple[GreenboneParserIssue, ...]:
    if metadata.inner_reports != 1:
        raise GreenboneXmlError(
            "INVALID_GREENBONE_REPORT_SHAPE",
            "XML must contain exactly one direct nested Greenbone report.",
        )
    if metadata.report_format != "XML":
        raise GreenboneXmlError(
            "UNSUPPORTED_GREENBONE_FORMAT",
            "Greenbone report format must be XML.",
        )
    if metadata.scan_run_status != "Done":
        raise GreenboneXmlError(
            "INCOMPLETE_GREENBONE_SCAN",
            "Greenbone scan must be complete before import.",
        )
    for value in (metadata.outer_report_id, metadata.inner_report_id, metadata.task_id):
        try:
            UUID(value or "")
        except ValueError as exc:
            raise GreenboneXmlError(
                "INVALID_GREENBONE_REPORT_IDENTITY",
                "Greenbone report and task identities must be UUID values.",
            ) from exc
    issues: list[GreenboneParserIssue] = []
    if metadata.gmp_version is None:
        issues.append(
            GreenboneParserIssue(
                "GMP_VERSION_ABSENT",
                "report.report.gmp.version",
                "GMP version is absent; accepted because the report structure is unambiguous.",
                warning=True,
            )
        )
    else:
        major = metadata.gmp_version.split(".", maxsplit=1)[0]
        if major != "22":
            raise GreenboneXmlError(
                "UNSUPPORTED_GMP_MAJOR",
                "Greenbone GMP major version is not supported.",
            )
        if metadata.gmp_version != "22.7":
            issues.append(
                GreenboneParserIssue(
                    "UNVALIDATED_GMP_MINOR",
                    "report.report.gmp.version",
                    "GMP 22.x structure was accepted outside the validated minor version.",
                    warning=True,
                )
            )
    return tuple(issues)


def _quality(
    accumulator: _MetricAccumulator,
    records: tuple[ParsedGreenboneRecord, ...],
    duplicate_count: int,
    metadata: _ReportMetadata,
) -> GreenboneQualityMetrics:
    valid = sum(record.normalized is not None for record in records)
    return GreenboneQualityMetrics(
        total_result_nodes=accumulator.total_result_nodes,
        valid_parser_records=valid,
        rejected_parser_records=len(records) - valid,
        records_without_cve=accumulator.records_without_cve,
        actionable=accumulator.actionable,
        informational=accumulator.informational,
        classification_unresolved=accumulator.classification_unresolved,
        missing_asset_id=accumulator.missing_asset_id,
        missing_host_ip=accumulator.missing_host_ip,
        missing_nvt_oid=accumulator.missing_nvt_oid,
        missing_qod=accumulator.missing_qod,
        duplicate_result_ids=duplicate_count,
        sensitive_evidence_records=accumulator.sensitive_evidence_records,
        empty_description_records=accumulator.empty_description_records,
        long_description_records=accumulator.long_description_records,
        extensive_reference_records=accumulator.extensive_reference_records,
        detection_details_records=accumulator.detection_details_records,
        ref_type_distribution=dict(sorted(accumulator.ref_type_distribution.items())),
        severity_distribution=dict(sorted(accumulator.severity_distribution.items())),
        qod_distribution=dict(sorted(accumulator.qod_distribution.items())),
        cvss_version_distribution=dict(sorted(accumulator.cvss_version_distribution.items())),
        result_count_full=metadata.result_count_full,
        result_count_filtered=metadata.result_count_filtered,
        vulns_count_reported=metadata.vulns_count_reported,
    )


def _parse_greenbone_gvm_xml_v1(
    source: Path | io.BytesIO,
    *,
    source_namespace: str,
    maximum_records: int,
) -> ParsedGreenboneEnvelope:
    """Procesa solo `/report/report/results/result` y libera cada result al terminar."""
    metadata = _ReportMetadata()
    metrics = _MetricAccumulator()
    records: list[ParsedGreenboneRecord] = []
    path_stack: list[str] = []
    element_stack: list[ET.Element] = []
    try:
        for event, element in ET.iterparse(source, events=("start", "end")):
            local = _local_name(element.tag)
            if event == "start":
                path_stack.append(local)
                element_stack.append(element)
                if len(path_stack) > MAX_XML_DEPTH:
                    raise GreenboneXmlError(
                        "XML_DEPTH_EXCEEDED",
                        "XML nesting exceeds the safe parser limit.",
                    )
                current = tuple(path_stack)
                if current == ("report",):
                    metadata.outer_report_id = element.attrib.get("id", "").strip() or None
                elif current == ("report", "task"):
                    metadata.task_id = element.attrib.get("id", "").strip() or None
                elif current == ("report", "report"):
                    metadata.inner_reports += 1
                    metadata.inner_report_id = element.attrib.get("id", "").strip() or None
                continue

            current = tuple(path_stack)
            _metadata_value(metadata, current, element)
            if current == ("report", "report", "results", "result"):
                if len(records) >= maximum_records:
                    raise GreenboneXmlError(
                        "TOO_MANY_RESULTS",
                        "Greenbone report exceeds the configured result limit.",
                    )
                records.append(
                    _parse_result(
                        element,
                        sequence=len(records) + 1,
                        source_namespace=source_namespace,
                        metadata=metadata,
                        metrics=metrics,
                    )
                )
                if len(element_stack) >= 2:
                    element_stack[-2].remove(element)
                element.clear()
            path_stack.pop()
            element_stack.pop()
    except ET.ParseError as exc:
        raise GreenboneXmlError("MALFORMED_XML", "Artifact is not well-formed XML.") from exc

    envelope_issues = list(_validate_envelope(metadata))
    if not records:
        raise GreenboneXmlError(
            "EMPTY_GREENBONE_RESULTS",
            "Greenbone report contains no direct importable result nodes.",
        )
    by_id: Counter[str] = Counter(
        record.raw_locator.get("result_id", "")
        for record in records
        if record.raw_locator.get("result_id") not in {None, "", "unknown"}
    )
    duplicates = {value for value, count in by_id.items() if count > 1}
    duplicate_count = sum(by_id[value] - 1 for value in duplicates)
    if duplicates:
        rebuilt: list[ParsedGreenboneRecord] = []
        for record in records:
            if record.raw_locator.get("result_id") in duplicates:
                rebuilt.append(
                    ParsedGreenboneRecord(
                        record.record_sequence,
                        record.raw_locator,
                        record.raw_record_sha256,
                        None,
                        record.issues
                        + (
                            GreenboneParserIssue(
                                "DUPLICATE_RESULT_ID",
                                "result.id",
                                "Duplicate Greenbone result identity was rejected.",
                            ),
                        ),
                    )
                )
            else:
                rebuilt.append(record)
        records = rebuilt
    frozen_records = tuple(records)
    return ParsedGreenboneEnvelope(
        frozen_records,
        tuple(envelope_issues),
        _quality(metrics, frozen_records, duplicate_count, metadata),
    )


def parse_greenbone_gvm_xml_v1(
    path: Path,
    *,
    source_namespace: str,
    maximum_records: int,
) -> ParsedGreenboneEnvelope:
    reject_unsafe_xml(path)
    return _parse_greenbone_gvm_xml_v1(
        path,
        source_namespace=source_namespace,
        maximum_records=maximum_records,
    )


def parse_greenbone_gvm_xml_v1_content(
    content: bytes,
    *,
    source_namespace: str,
    maximum_records: int,
) -> ParsedGreenboneEnvelope:
    """Parsea el original ya verificado sin crear otra copia custodiada."""
    reject_unsafe_xml_content(content)
    return _parse_greenbone_gvm_xml_v1(
        io.BytesIO(content),
        source_namespace=source_namespace,
        maximum_records=maximum_records,
    )
