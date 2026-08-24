"""Validación semántica y fingerprint canónico de NormalizedRecordV1."""

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from tivm_core.modules.ingestion.contracts import (
    ExternalReference,
    FieldPresence,
    FindingTypeCandidate,
    NormalizedRecordV1,
    PresenceState,
)
from tivm_core.modules.ingestion.fingerprints import canonical_json_bytes, fingerprint_payload

MAX_IDENTIFIERS = 64
MAX_REFERENCES = 128
MAX_EVIDENCE_BYTES = 65_536
MAX_LOCATOR_BYTES = 8_192
MAX_STRING_LENGTH = 4_096
MAX_JSON_DEPTH = 8

_CVE = re.compile(r"CVE-(\d{4})-(\d{4,})", re.ASCII | re.IGNORECASE)


class ValidationIssueSeverity(StrEnum):
    WARNING = "WARNING"
    ERROR = "ERROR"


@dataclass(frozen=True)
class ValidationIssue:
    code: str
    severity: ValidationIssueSeverity
    field_path: str
    safe_message: str


@dataclass(frozen=True)
class ValidationResult:
    valid: bool
    issues: tuple[ValidationIssue, ...]
    normalized_payload: dict[str, object]
    fingerprint: bytes


def _issue(
    code: str, field_path: str, safe_message: str, severity: ValidationIssueSeverity
) -> ValidationIssue:
    return ValidationIssue(code, severity, field_path, safe_message)


def _canonical_presence(field: FieldPresence) -> dict[str, object]:
    result: dict[str, object] = {"state": field.state.value}
    if field.state == PresenceState.PRESENT:
        result["value"] = _canonical_value(field.value)
    return result


def _canonical_value(value: object) -> object:
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            return value.isoformat()
        return value.astimezone(UTC).isoformat().replace("+00:00", "Z")
    if isinstance(value, dict):
        return {str(key): _canonical_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_canonical_value(item) for item in value]
    return value


def _safe_json(value: object, *, depth: int = 0) -> bool:
    if depth > MAX_JSON_DEPTH:
        return False
    if value is None or isinstance(value, (bool, int, float)):
        return not isinstance(value, float) or value == value and abs(value) != float("inf")
    if isinstance(value, str):
        return len(value) <= MAX_STRING_LENGTH
    if isinstance(value, list):
        return all(_safe_json(item, depth=depth + 1) for item in value)
    if isinstance(value, dict):
        return all(
            isinstance(key, str) and len(key) <= 256 and _safe_json(item, depth=depth + 1)
            for key, item in value.items()
        )
    return False


def _present_text(field: FieldPresence) -> str | None:
    if field.state != PresenceState.PRESENT or not isinstance(field.value, str):
        return None
    value = field.value.strip()
    return value or None


def _normalize_reference(reference: ExternalReference) -> tuple[dict[str, object], bool]:
    identifier_type = reference.identifier_type.upper()
    raw_value = reference.value.strip()
    normalized: str | None = raw_value
    valid = True
    if identifier_type == "CVE":
        match = _CVE.fullmatch(raw_value)
        valid = match is not None
        normalized = raw_value.upper() if valid else None
    return (
        {
            "identifier_type": identifier_type,
            "namespace": reference.namespace,
            "raw_value": raw_value,
            "normalized_value": normalized,
        },
        valid,
    )


def _validate_time(
    field: FieldPresence, path: str, issues: list[ValidationIssue]
) -> datetime | None:
    if field.state != PresenceState.PRESENT:
        return None
    if not isinstance(field.value, datetime):
        issues.append(
            _issue(
                "INVALID_TIMESTAMP",
                path,
                "Timestamp has an invalid value.",
                ValidationIssueSeverity.ERROR,
            )
        )
        return None
    if field.value.tzinfo is None or field.value.utcoffset() is None:
        issues.append(
            _issue(
                "TIMESTAMP_TIMEZONE_REQUIRED",
                path,
                "Timestamp must include a timezone.",
                ValidationIssueSeverity.ERROR,
            )
        )
        return None
    return field.value


def validate_normalized_record(record: NormalizedRecordV1) -> ValidationResult:
    """Valida sin resolver activos ni publicar dominios canónicos."""
    issues: list[ValidationIssue] = []

    if len(record.observed_asset_identifiers) > MAX_IDENTIFIERS:
        issues.append(
            _issue(
                "TOO_MANY_ASSET_IDENTIFIERS",
                "observed_asset_identifiers",
                "The record has too many asset identifiers.",
                ValidationIssueSeverity.ERROR,
            )
        )
    if len(record.references) > MAX_REFERENCES:
        issues.append(
            _issue(
                "TOO_MANY_REFERENCES",
                "references",
                "The record has too many references.",
                ValidationIssueSeverity.ERROR,
            )
        )

    for path, field in (
        ("source_record_id", record.source_record_id),
        ("source_occurrence_id", record.source_occurrence_id),
        ("source_asset_id", record.source_asset_id),
        ("plugin_namespace", record.plugin_namespace),
        ("plugin_id", record.plugin_id),
        ("plugin_name", record.plugin_name),
        ("reported_title", record.reported_title),
        ("reported_severity", record.reported_severity),
        ("evidence_reference", record.evidence_reference),
    ):
        if field.state == PresenceState.PRESENT and (
            not isinstance(field.value, str) or not field.value.strip() or len(field.value) > 500
        ):
            issues.append(
                _issue(
                    "INVALID_PRESENT_TEXT",
                    path,
                    "Present text must be non-empty and within its limit.",
                    ValidationIssueSeverity.ERROR,
                )
            )

    for index, identifier in enumerate(record.observed_asset_identifiers):
        if identifier.value.state == PresenceState.PRESENT and (
            not isinstance(identifier.value.value, str)
            or not identifier.value.value.strip()
            or len(identifier.value.value) > 500
        ):
            issues.append(
                _issue(
                    "INVALID_ASSET_IDENTIFIER",
                    f"observed_asset_identifiers.{index}.value",
                    "Observed asset identifier must be bounded non-empty text.",
                    ValidationIssueSeverity.ERROR,
                )
            )

    if record.service_context.port.state == PresenceState.PRESENT and (
        not isinstance(record.service_context.port.value, int)
        or isinstance(record.service_context.port.value, bool)
        or not 0 <= record.service_context.port.value <= 65535
    ):
        issues.append(
            _issue(
                "INVALID_PORT_CONTEXT",
                "service_context.port",
                "Port context must be an integer between 0 and 65535.",
                ValidationIssueSeverity.ERROR,
            )
        )
    for path, field, limit in (
        ("service_context.protocol", record.service_context.protocol, 32),
        ("service_context.service", record.service_context.service, 128),
    ):
        if field.state == PresenceState.PRESENT and (
            not isinstance(field.value, str) or not field.value.strip() or len(field.value) > limit
        ):
            issues.append(
                _issue(
                    "INVALID_SERVICE_CONTEXT",
                    path,
                    "Service context must be bounded non-empty text.",
                    ValidationIssueSeverity.ERROR,
                )
            )

    observed_at = _validate_time(record.observed_at, "observed_at", issues)
    first_seen = _validate_time(record.source_first_seen_at, "source_first_seen_at", issues)
    last_seen = _validate_time(record.source_last_seen_at, "source_last_seen_at", issues)
    if first_seen is not None and last_seen is not None and first_seen > last_seen:
        issues.append(
            _issue(
                "INVALID_SEEN_RANGE",
                "source_first_seen_at",
                "First-seen timestamp must not follow last-seen timestamp.",
                ValidationIssueSeverity.ERROR,
            )
        )
    del observed_at

    plugin_id = _present_text(record.plugin_id)
    plugin_namespace = _present_text(record.plugin_namespace)
    if plugin_id and not plugin_namespace:
        issues.append(
            _issue(
                "PLUGIN_NAMESPACE_REQUIRED",
                "plugin_namespace",
                "A plugin identifier is weak without its namespace.",
                ValidationIssueSeverity.WARNING,
            )
        )

    if (
        record.finding_type_candidate == FindingTypeCandidate.INFORMATIONAL
        and record.normalized_technical_severity_candidate is not None
    ):
        issues.append(
            _issue(
                "INFORMATIONAL_SEVERITY_FORBIDDEN",
                "normalized_technical_severity_candidate",
                "Informational findings cannot have technical severity.",
                ValidationIssueSeverity.ERROR,
            )
        )

    evidence_payload_present = record.evidence_payload.state == PresenceState.PRESENT
    evidence_reference_present = _present_text(record.evidence_reference) is not None
    if not evidence_payload_present and not evidence_reference_present:
        issues.append(
            _issue(
                "EVIDENCE_REQUIRED",
                "evidence_payload",
                "Evidence payload or durable reference is required.",
                ValidationIssueSeverity.ERROR,
            )
        )
    evidence_payload_safe = False
    if evidence_payload_present:
        if not isinstance(record.evidence_payload.value, dict) or not _safe_json(
            record.evidence_payload.value
        ):
            issues.append(
                _issue(
                    "INVALID_EVIDENCE_PAYLOAD",
                    "evidence_payload",
                    "Evidence payload must be a safe JSON object.",
                    ValidationIssueSeverity.ERROR,
                )
            )
        elif len(canonical_json_bytes(record.evidence_payload.value)) > MAX_EVIDENCE_BYTES:
            issues.append(
                _issue(
                    "EVIDENCE_TOO_LARGE",
                    "evidence_payload",
                    "Evidence payload exceeds the internal limit.",
                    ValidationIssueSeverity.ERROR,
                )
            )
        else:
            evidence_payload_safe = True

    try:
        evidence_sha256 = (
            bytes.fromhex(record.evidence_sha256)
            if isinstance(record.evidence_sha256, str)
            else record.evidence_sha256
        )
    except ValueError:
        evidence_sha256 = b""
    if len(evidence_sha256) != 32:
        issues.append(
            _issue(
                "INVALID_EVIDENCE_SHA256",
                "evidence_sha256",
                "Evidence SHA-256 must contain 32 bytes.",
                ValidationIssueSeverity.ERROR,
            )
        )

    locator_safe = _safe_json(record.raw_locator)
    if locator_safe:
        locator_safe = len(canonical_json_bytes(record.raw_locator)) <= MAX_LOCATOR_BYTES
    if not locator_safe:
        issues.append(
            _issue(
                "INVALID_RAW_LOCATOR",
                "raw_locator",
                "Raw locator must be a bounded safe JSON object.",
                ValidationIssueSeverity.ERROR,
            )
        )

    normalized_references: list[dict[str, object]] = []
    seen_references: set[tuple[object, ...]] = set()
    for index, reference in enumerate(record.references):
        normalized, valid = _normalize_reference(reference)
        key = tuple(
            normalized.get(name)
            for name in ("identifier_type", "namespace", "normalized_value", "raw_value")
        )
        if key in seen_references:
            continue
        seen_references.add(key)
        normalized_references.append(normalized)
        if not valid:
            issues.append(
                _issue(
                    "INVALID_CVE",
                    f"references.{index}.value",
                    "CVE reference is invalid.",
                    ValidationIssueSeverity.ERROR,
                )
            )

    source_identity = any(
        _present_text(field) for field in (record.source_record_id, record.source_occurrence_id)
    ) or bool(plugin_id and plugin_namespace)
    if record.finding_type_candidate == FindingTypeCandidate.ACTIONABLE and not source_identity:
        issues.append(
            _issue(
                "SOURCE_IDENTITY_REQUIRED",
                "source_record_id",
                "Actionable record requires sufficient source identity.",
                ValidationIssueSeverity.ERROR,
            )
        )
    if record.source_asset_id.state != PresenceState.PRESENT:
        issues.append(
            _issue(
                "SOURCE_ASSET_ID_NOT_PRESENT",
                "source_asset_id",
                "Source asset identifier is not present; resolution remains pending.",
                ValidationIssueSeverity.WARNING,
            )
        )

    payload: dict[str, object] = {
        "schema": "tivm.normalized-record",
        "schema_version": 1,
        "source_system": record.source_system,
        "source_namespace": record.source_namespace,
        "source_record_id": _canonical_presence(record.source_record_id),
        "source_occurrence_id": _canonical_presence(record.source_occurrence_id),
        "source_asset_id": _canonical_presence(record.source_asset_id),
        "observed_asset_identifiers": [
            {"identifier_type": item.identifier_type, "value": _canonical_presence(item.value)}
            for item in record.observed_asset_identifiers
        ],
        "observed_at": _canonical_presence(record.observed_at),
        "source_first_seen_at": _canonical_presence(record.source_first_seen_at),
        "source_last_seen_at": _canonical_presence(record.source_last_seen_at),
        "plugin_namespace": _canonical_presence(record.plugin_namespace),
        "plugin_id": _canonical_presence(record.plugin_id),
        "plugin_name": _canonical_presence(record.plugin_name),
        "reported_title": _canonical_presence(record.reported_title),
        "reported_severity": _canonical_presence(record.reported_severity),
        "normalized_technical_severity_candidate": record.normalized_technical_severity_candidate,
        "finding_type_candidate": record.finding_type_candidate,
        "references": normalized_references,
        "service_context": {
            "port": _canonical_presence(record.service_context.port),
            "protocol": _canonical_presence(record.service_context.protocol),
            "service": _canonical_presence(record.service_context.service),
        },
        "evidence_payload": (
            _canonical_presence(record.evidence_payload)
            if not evidence_payload_present or evidence_payload_safe
            else {"state": record.evidence_payload.state.value}
        ),
        "evidence_reference": _canonical_presence(record.evidence_reference),
        "evidence_sha256": evidence_sha256.hex(),
        "raw_locator": _canonical_value(record.raw_locator) if locator_safe else {},
        "parser_key": record.parser_key,
        "parser_version": record.parser_version,
        "mapping_version": record.mapping_version,
        "normalized_contract_version": record.normalized_contract_version,
    }
    return ValidationResult(
        valid=not any(issue.severity == ValidationIssueSeverity.ERROR for issue in issues),
        issues=tuple(issues),
        normalized_payload=payload,
        fingerprint=fingerprint_payload(payload),
    )
