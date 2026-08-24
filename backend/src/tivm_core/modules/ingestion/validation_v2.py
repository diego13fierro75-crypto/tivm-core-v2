"""Validación semántica aditiva para NormalizedRecordV2."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from uuid import UUID

from tivm_core.modules.ingestion.contracts import (
    ExternalReference,
    FieldPresence,
    FindingTypeCandidate,
    NormalizedRecordV1,
    NormalizedRecordV2,
    PresenceState,
    SolutionTypeCandidate,
)
from tivm_core.modules.ingestion.fingerprints import canonical_json_bytes, fingerprint_payload
from tivm_core.modules.ingestion.validation import (
    MAX_EVIDENCE_BYTES,
    MAX_LOCATOR_BYTES,
    ValidationIssue,
    ValidationIssueSeverity,
    ValidationResult,
    _canonical_presence,
    _canonical_value,
    _issue,
    _normalize_reference,
    _safe_json,
    _validate_time,
    validate_normalized_record,
)

MAX_SOURCE_REFERENCES = 512
MAX_PROMOTED_REFERENCES = 128
MAX_DETECTION_DETAILS = 256
QOD_WARNING_THRESHOLD = 70

_NVT_OID = re.compile(r"1\.3\.6\.1\.4\.1\.25623\.1\.0\.\d+", re.ASCII)
_CVSS_V2 = re.compile(
    r"(?:CVSS:2\.0/)?AV:[LAN]/AC:[HML]/Au:[MSN]/C:[NPC]/I:[NPC]/A:[NPC]"
    r"(?:/[A-Za-z]{1,8}:[A-Za-z0-9.-]+)*",
    re.ASCII,
)
_CVSS_V3 = re.compile(
    r"CVSS:3\.[01]/AV:[NALP]/AC:[HL]/PR:[NLH]/UI:[NR]/S:[UC]/"
    r"C:[NLH]/I:[NLH]/A:[NLH](?:/[A-Za-z]{1,8}:[A-Za-z0-9.-]+)*",
    re.ASCII,
)
_REFERENCE_PRIORITY = {
    ("CVE", "CVE"): 1,
    ("ADVISORY", "CISA"): 2,
    ("ADVISORY", "OWASP"): 3,
    ("ADVISORY", "OSVDB"): 4,
    ("ADVISORY", "CERT-BUND"): 5,
    ("ADVISORY", "DFN-CERT"): 6,
    ("ADVISORY", "URL"): 7,
}
_SUPPORTED_REFERENCES = frozenset(_REFERENCE_PRIORITY)


def _present(field: FieldPresence) -> object | None:
    return field.value if field.state == PresenceState.PRESENT else None


def _present_text(field: FieldPresence) -> str | None:
    value = _present(field)
    return value.strip() if isinstance(value, str) and value.strip() else None


def _reference_key(reference: ExternalReference) -> tuple[int, str, str, str]:
    kind = reference.identifier_type.upper()
    namespace = (reference.namespace or "").upper()
    return (
        _REFERENCE_PRIORITY.get((kind, namespace), 8),
        kind,
        namespace,
        reference.value.upper(),
    )


def _promote_references(
    references: tuple[ExternalReference, ...],
) -> tuple[ExternalReference, ...]:
    unique: dict[tuple[str, str, str], ExternalReference] = {}
    for reference in sorted(references, key=_reference_key):
        key = (
            reference.identifier_type.upper(),
            (reference.namespace or "").upper(),
            reference.value.strip().upper(),
        )
        unique.setdefault(key, reference)
    return tuple(unique.values())[:MAX_PROMOTED_REFERENCES]


def _supported_reference(reference: ExternalReference) -> bool:
    return (
        reference.identifier_type.upper(),
        (reference.namespace or "").upper(),
    ) in _SUPPORTED_REFERENCES


def _validate_uuid_presence(
    field: FieldPresence,
    path: str,
    issues: list[ValidationIssue],
    *,
    required: bool,
) -> None:
    value = _present_text(field)
    if value is None:
        if required:
            issues.append(
                _issue(
                    "REQUIRED_SOURCE_UUID",
                    path,
                    "Required source identity is not present.",
                    ValidationIssueSeverity.ERROR,
                )
            )
        return
    try:
        UUID(value)
    except ValueError:
        issues.append(
            _issue(
                "INVALID_SOURCE_UUID",
                path,
                "Source identity must be a UUID.",
                ValidationIssueSeverity.ERROR,
            )
        )


def _validate_number(
    field: FieldPresence,
    path: str,
    issues: list[ValidationIssue],
    *,
    minimum: float,
    maximum: float,
    integer: bool = False,
) -> float | None:
    value = _present(field)
    valid_type = isinstance(value, int | float) and not isinstance(value, bool)
    if integer:
        valid_type = isinstance(value, int) and not isinstance(value, bool)
    if field.state != PresenceState.PRESENT:
        return None
    if not valid_type or not minimum <= value <= maximum:
        issues.append(
            _issue(
                "INVALID_NUMERIC_VALUE",
                path,
                "Numeric field is outside its supported range.",
                ValidationIssueSeverity.ERROR,
            )
        )
        return None
    return float(value)


def _validate_text(
    field: FieldPresence,
    path: str,
    issues: list[ValidationIssue],
    *,
    maximum: int,
) -> str | None:
    if field.state != PresenceState.PRESENT:
        return None
    value = field.value
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        issues.append(
            _issue(
                "INVALID_V2_TEXT",
                path,
                "V2 text field must be bounded non-empty text.",
                ValidationIssueSeverity.ERROR,
            )
        )
        return None
    return value.strip()


def _validate_v2_times(record: NormalizedRecordV2, issues: list[ValidationIssue]) -> None:
    for name in ("source_observed_at", "source_creation_time", "source_modification_time"):
        _validate_time(getattr(record, name), name, issues)
    created = _present(record.source_creation_time)
    modified = _present(record.source_modification_time)
    if isinstance(created, datetime) and isinstance(modified, datetime) and created > modified:
        issues.append(
            _issue(
                "INVALID_SOURCE_TIME_RANGE",
                "source_creation_time",
                "Source creation time must not follow modification time.",
                ValidationIssueSeverity.ERROR,
            )
        )


def validate_normalized_record_v2(record: NormalizedRecordV2) -> ValidationResult:
    """Valida V2 y devuelve un payload canónico consumible por I3/I4."""
    promoted = _promote_references(
        tuple(reference for reference in record.references if _supported_reference(reference))
    )
    base = NormalizedRecordV1.model_validate(
        {
            **record.model_dump(
                exclude={
                    "schema_version",
                    "plugin_family",
                    "scanner_severity_raw",
                    "cvss_base_score",
                    "cvss_vector",
                    "cvss_version",
                    "cvss_source",
                    "qod_value",
                    "qod_type",
                    "solution",
                    "solution_type",
                    "scanner_metadata",
                    "detection_details",
                    "evidence_summary_sanitized",
                    "evidence_locator",
                    "evidence_sensitivity_flags",
                    "description_policy",
                    "source_observed_at",
                    "source_creation_time",
                    "source_modification_time",
                    "affected_resource_context",
                    "source_identity_context",
                }
            ),
            "references": promoted,
        }
    )
    base_result = validate_normalized_record(base)
    issues = list(base_result.issues)

    if record.source_system == "GREENBONE_GVM_XML":
        _validate_uuid_presence(record.source_record_id, "source_record_id", issues, required=True)
        _validate_uuid_presence(
            record.source_occurrence_id, "source_occurrence_id", issues, required=True
        )
        _validate_uuid_presence(record.source_asset_id, "source_asset_id", issues, required=False)

    for index, identifier in enumerate(record.observed_asset_identifiers):
        value = _present_text(identifier.value)
        kind = identifier.identifier_type.upper()
        if value is None:
            continue
        if kind in {"IP", "IP_ADDRESS"}:
            try:
                ipaddress.ip_address(value)
            except ValueError:
                issues.append(
                    _issue(
                        "INVALID_IP_IDENTIFIER",
                        f"observed_asset_identifiers.{index}.value",
                        "Observed IP identifier is invalid.",
                        ValidationIssueSeverity.ERROR,
                    )
                )
        elif kind == "HOSTNAME" and (len(value) > 253 or any(char.isspace() for char in value)):
            issues.append(
                _issue(
                    "INVALID_HOSTNAME_IDENTIFIER",
                    f"observed_asset_identifiers.{index}.value",
                    "Observed hostname identifier is invalid.",
                    ValidationIssueSeverity.ERROR,
                )
            )

    plugin_id = _present_text(record.plugin_id)
    if record.source_system == "GREENBONE_GVM_XML" and (
        plugin_id is None or _NVT_OID.fullmatch(plugin_id) is None
    ):
        issues.append(
            _issue(
                "INVALID_GREENBONE_NVT_OID",
                "plugin_id",
                "Greenbone result requires a valid NVT OID.",
                ValidationIssueSeverity.ERROR,
            )
        )

    for path, field, maximum in (
        ("plugin_family", record.plugin_family, 500),
        ("cvss_vector", record.cvss_vector, 512),
        ("cvss_version", record.cvss_version, 16),
        ("cvss_source", record.cvss_source, 128),
        ("qod_type", record.qod_type, 128),
        ("solution", record.solution, 4_096),
        ("solution_type", record.solution_type, 64),
        ("evidence_summary_sanitized", record.evidence_summary_sanitized, 4_096),
    ):
        _validate_text(field, path, issues, maximum=maximum)
    for name in ("threat", "original_threat"):
        value = _validate_text(
            getattr(record.scanner_severity_raw, name),
            f"scanner_severity_raw.{name}",
            issues,
            maximum=64,
        )
        if value is not None and value.upper() not in {
            "LOW",
            "MEDIUM",
            "HIGH",
            "CRITICAL",
            "LOG",
            "NONE",
            "FALSE POSITIVE",
        }:
            issues.append(
                _issue(
                    "UNKNOWN_SCANNER_THREAT",
                    f"scanner_severity_raw.{name}",
                    "Scanner threat value is unknown and requires review.",
                    ValidationIssueSeverity.WARNING,
                )
            )
    for name in ("severity", "original_severity"):
        value = _present(getattr(record.scanner_severity_raw, name))
        if value is None:
            continue
        try:
            numeric = float(value)
        except (TypeError, ValueError):
            numeric = -1
        if not 0 <= numeric <= 10:
            issues.append(
                _issue(
                    "INVALID_SCANNER_SEVERITY",
                    f"scanner_severity_raw.{name}",
                    "Scanner severity must be numeric from zero through ten.",
                    ValidationIssueSeverity.ERROR,
                )
            )

    cvss_score = _validate_number(
        record.cvss_base_score, "cvss_base_score", issues, minimum=0, maximum=10
    )
    vector = _present_text(record.cvss_vector)
    version = _present_text(record.cvss_version)
    if vector is not None:
        vector_version = (
            "3.1"
            if vector.startswith("CVSS:3.1/")
            else "3.0"
            if vector.startswith("CVSS:3.0/")
            else "2.0"
            if _CVSS_V2.fullmatch(vector)
            else None
        )
        vector_valid = (
            _CVSS_V3.fullmatch(vector) is not None or _CVSS_V2.fullmatch(vector) is not None
        )
        if not vector_valid:
            issues.append(
                _issue(
                    "INVALID_CVSS_VECTOR",
                    "cvss_vector",
                    "CVSS vector is not a supported v2 or v3 vector.",
                    ValidationIssueSeverity.ERROR,
                )
            )
        elif version not in {vector_version, f"CVSS:{vector_version}"}:
            issues.append(
                _issue(
                    "CVSS_VERSION_MISMATCH",
                    "cvss_version",
                    "CVSS vector and declared version differ.",
                    ValidationIssueSeverity.ERROR,
                )
            )
    elif version is not None or cvss_score is not None:
        issues.append(
            _issue(
                "CVSS_PARTIAL",
                "cvss_vector",
                "CVSS data is incomplete and was preserved without inference.",
                ValidationIssueSeverity.WARNING,
            )
        )

    qod = _validate_number(
        record.qod_value,
        "qod_value",
        issues,
        minimum=0,
        maximum=100,
        integer=True,
    )
    threshold_value = _present(record.scanner_metadata.qod_threshold)
    threshold = (
        float(threshold_value)
        if isinstance(threshold_value, int | float) and not isinstance(threshold_value, bool)
        else QOD_WARNING_THRESHOLD
    )
    if qod is not None and qod < threshold:
        issues.append(
            _issue(
                "QOD_BELOW_THRESHOLD",
                "qod_value",
                "QoD is below the configured review threshold.",
                ValidationIssueSeverity.WARNING,
            )
        )

    solution_type = _present_text(record.solution_type)
    supported_solution_types = {item.value for item in SolutionTypeCandidate}
    if solution_type is not None and solution_type not in supported_solution_types:
        issues.append(
            _issue(
                "UNKNOWN_SOLUTION_TYPE",
                "solution_type",
                "Solution type is unknown and was preserved for review.",
                ValidationIssueSeverity.WARNING,
            )
        )

    if len(record.references) > MAX_SOURCE_REFERENCES:
        issues.append(
            _issue(
                "REFERENCE_LIMIT_EXCEEDED",
                "references",
                "Source reference count exceeds the safe record limit.",
                ValidationIssueSeverity.ERROR,
            )
        )
    elif len(record.references) > MAX_PROMOTED_REFERENCES:
        issues.append(
            _issue(
                "REFERENCE_PROMOTION_OVERFLOW",
                "references",
                "Only the deterministic supported reference subset was promoted.",
                ValidationIssueSeverity.WARNING,
            )
        )
    if any(not _supported_reference(reference) for reference in record.references):
        issues.append(
            _issue(
                "UNKNOWN_REFERENCE_TYPE",
                "references",
                "Unsupported reference type was retained only as evidence metadata.",
                ValidationIssueSeverity.WARNING,
            )
        )

    if len(record.detection_details) > MAX_DETECTION_DETAILS:
        issues.append(
            _issue(
                "TOO_MANY_DETECTION_DETAILS",
                "detection_details",
                "Detection detail count exceeds the safe record limit.",
                ValidationIssueSeverity.ERROR,
            )
        )
    for index, detail in enumerate(record.detection_details):
        value = _present_text(detail.value_sanitized)
        if value is not None and len(value) > 512:
            issues.append(
                _issue(
                    "DETECTION_DETAIL_TOO_LARGE",
                    f"detection_details.{index}.value_sanitized",
                    "Sanitized detection detail exceeds its limit.",
                    ValidationIssueSeverity.ERROR,
                )
            )

    _validate_v2_times(record, issues)
    locator_safe = _safe_json(record.evidence_locator, depth=0)
    if locator_safe:
        locator_safe = len(canonical_json_bytes(record.evidence_locator)) <= MAX_LOCATOR_BYTES
    if not locator_safe:
        issues.append(
            _issue(
                "INVALID_EVIDENCE_LOCATOR",
                "evidence_locator",
                "Evidence locator must be a bounded safe JSON object.",
                ValidationIssueSeverity.ERROR,
            )
        )
    scanner_metadata = record.scanner_metadata.model_dump(mode="json", exclude_none=True)
    if (
        not _safe_json(scanner_metadata)
        or len(canonical_json_bytes(scanner_metadata)) > MAX_EVIDENCE_BYTES
    ):
        issues.append(
            _issue(
                "INVALID_SCANNER_METADATA",
                "scanner_metadata",
                "Scanner metadata exceeds its safe structured limits.",
                ValidationIssueSeverity.ERROR,
            )
        )

    if (
        record.finding_type_candidate == FindingTypeCandidate.INFORMATIONAL
        and record.normalized_technical_severity_candidate is not None
    ):
        # El error ya fue generado por V1; este bloque documenta la regla V2.
        pass

    payload = dict(base_result.normalized_payload)
    payload.update(
        {
            "schema_version": 2,
            "normalized_contract_version": 2,
            "plugin_family": _canonical_presence(record.plugin_family),
            "scanner_severity_raw": {
                name: _canonical_presence(getattr(record.scanner_severity_raw, name))
                for name in ("threat", "severity", "original_threat", "original_severity")
            },
            "cvss_base_score": _canonical_presence(record.cvss_base_score),
            "cvss_vector": _canonical_presence(record.cvss_vector),
            "cvss_version": _canonical_presence(record.cvss_version),
            "cvss_source": _canonical_presence(record.cvss_source),
            "qod_value": _canonical_presence(record.qod_value),
            "qod_type": _canonical_presence(record.qod_type),
            "solution": _canonical_presence(record.solution),
            "solution_type": _canonical_presence(record.solution_type),
            "scanner_metadata": _canonical_value(scanner_metadata),
            "detection_details": [
                item.model_dump(mode="json", exclude_none=True) for item in record.detection_details
            ],
            "evidence_summary_sanitized": _canonical_presence(record.evidence_summary_sanitized),
            "evidence_locator": (_canonical_value(record.evidence_locator) if locator_safe else {}),
            "evidence_sensitivity_flags": record.evidence_sensitivity_flags.model_dump(mode="json"),
            "description_policy": record.description_policy.value,
            "source_observed_at": _canonical_presence(record.source_observed_at),
            "source_creation_time": _canonical_presence(record.source_creation_time),
            "source_modification_time": _canonical_presence(record.source_modification_time),
        }
    )
    if record.affected_resource_context is not None:
        payload["affected_resource_context"] = record.affected_resource_context.model_dump(
            mode="json"
        )
    if record.source_identity_context is not None:
        identity_references = record.source_identity_context.references
        normalized_identity_references = [
            _normalize_reference(reference)[0] for reference in identity_references
        ]
        promoted_reference_keys = {
            (
                item["identifier_type"],
                item.get("namespace"),
                item.get("normalized_value"),
            )
            for item in payload.get("references", [])
            if isinstance(item, dict)
        }
        if any(
            not valid
            or normalized["identifier_type"] != "CVE"
            or (
                normalized["identifier_type"],
                normalized.get("namespace"),
                normalized.get("normalized_value"),
            )
            not in promoted_reference_keys
            for normalized, valid in (
                _normalize_reference(reference) for reference in identity_references
            )
        ):
            issues.append(
                _issue(
                    "INVALID_SOURCE_IDENTITY_CONTEXT",
                    "source_identity_context",
                    "Source identity references must be promoted valid CVE references.",
                    ValidationIssueSeverity.ERROR,
                )
            )
        payload["source_identity_context"] = {
            "kind": record.source_identity_context.kind,
            "policy_key": record.source_identity_context.policy_key,
            "normalization_version": record.source_identity_context.normalization_version,
            "references": normalized_identity_references,
            "evidence_aggregation": record.source_identity_context.evidence_aggregation,
        }
    return ValidationResult(
        valid=not any(issue.severity == ValidationIssueSeverity.ERROR for issue in issues),
        issues=tuple(issues),
        normalized_payload=payload,
        fingerprint=fingerprint_payload(payload),
    )
