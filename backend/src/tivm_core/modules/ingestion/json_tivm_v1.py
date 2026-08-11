"""Parser controlado JSON TIVM v1 hacia NormalizedRecordV1."""

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime

from pydantic import ValidationError

from tivm_core.modules.ingestion.contracts import (
    ExternalReference,
    FieldPresence,
    FindingTypeCandidate,
    NormalizedRecordV1,
    ObservedAssetIdentifier,
    PresenceState,
    ServiceContext,
    TechnicalSeverityCandidate,
)
from tivm_core.modules.ingestion.fingerprints import canonical_json_bytes
from tivm_core.modules.source_management.builtin import (
    TIVM_JSON_MAPPING_VERSION,
    TIVM_JSON_PARSER_KEY,
    TIVM_JSON_PARSER_VERSION,
    TIVM_JSON_SCHEMA_VERSION,
    TIVM_JSON_SOURCE_CODE,
)


class JsonTivmError(RuntimeError):
    def __init__(self, code: str, safe_message: str) -> None:
        super().__init__(safe_message)
        self.code = code
        self.safe_message = safe_message


@dataclass(frozen=True)
class JsonParserIssue:
    code: str
    field_path: str
    safe_message: str
    warning: bool = False


@dataclass(frozen=True)
class ParsedJsonRecord:
    record_sequence: int
    raw_locator: dict[str, object]
    raw_record_sha256: bytes
    normalized: NormalizedRecordV1 | None
    issues: tuple[JsonParserIssue, ...]


@dataclass(frozen=True)
class ParsedJsonEnvelope:
    records: tuple[ParsedJsonRecord, ...]
    issues: tuple[JsonParserIssue, ...]


def _presence(raw: object, *, timestamp: bool = False) -> FieldPresence:
    field = FieldPresence.model_validate(raw)
    if timestamp and field.state == PresenceState.PRESENT and isinstance(field.value, str):
        try:
            parsed = datetime.fromisoformat(field.value.replace("Z", "+00:00"))
        except ValueError:
            return field
        return FieldPresence(state=PresenceState.PRESENT, value=parsed)
    return field


def _absent() -> FieldPresence:
    return FieldPresence(state=PresenceState.ABSENT)


def _evidence_digest(payload: FieldPresence, reference: FieldPresence) -> bytes:
    material: dict[str, object] = {
        "payload": payload.model_dump(mode="json", exclude_none=True),
        "reference": reference.model_dump(mode="json", exclude_none=True),
    }
    return hashlib.sha256(canonical_json_bytes(material)).digest()


def _parse_record(raw: object, *, sequence: int, source_namespace: str) -> ParsedJsonRecord:
    locator = {"record_sequence": sequence}
    if not isinstance(raw, dict):
        return ParsedJsonRecord(
            sequence,
            locator,
            hashlib.sha256(canonical_json_bytes([raw])).digest(),
            None,
            (
                JsonParserIssue(
                    "INVALID_RECORD_SHAPE",
                    f"records.{sequence - 1}",
                    "Record must be a JSON object.",
                ),
            ),
        )
    raw_hash = hashlib.sha256(canonical_json_bytes(raw)).digest()
    issues: list[JsonParserIssue] = []
    if "tenant_id" in raw or "tenant" in raw or "client_id" in raw:
        issues.append(
            JsonParserIssue(
                "TENANT_AUTHORITY_IGNORED",
                f"records.{sequence - 1}",
                "Tenant-like fields in the record are ignored as authority.",
                warning=True,
            )
        )
    try:
        identifiers = tuple(
            ObservedAssetIdentifier(
                identifier_type=str(item["type"]),
                value=FieldPresence(state=item["state"], value=item.get("value")),
            )
            for item in raw.get("asset_identifiers", ())
        )
        references = tuple(
            ExternalReference(
                identifier_type=str(item["type"]),
                namespace=item.get("namespace"),
                value=str(item["value"]),
            )
            for item in raw.get("references", ())
        )
        service_raw = raw.get("service") or {}
        if not isinstance(service_raw, dict):
            raise ValueError("invalid service")
        evidence = raw.get("evidence")
        if not isinstance(evidence, dict):
            raise ValueError("invalid evidence")
        evidence_payload = _presence(evidence.get("payload", {"state": "ABSENT"}))
        evidence_reference = _presence(evidence.get("reference", {"state": "ABSENT"}))
        declared_evidence_sha = bytes.fromhex(str(evidence.get("sha256", "")))
        if declared_evidence_sha != _evidence_digest(evidence_payload, evidence_reference):
            raise JsonTivmError(
                "EVIDENCE_SHA256_MISMATCH",
                "Evidence SHA-256 does not match its canonical payload/reference.",
            )
        candidate_locator = raw.get("raw_locator", locator)
        if not isinstance(candidate_locator, dict):
            raise ValueError("invalid locator")
        raw_locator = candidate_locator
        normalized = NormalizedRecordV1(
            source_system=TIVM_JSON_SOURCE_CODE,
            source_namespace=source_namespace,
            source_record_id=_presence(raw.get("source_record_id", {"state": "ABSENT"})),
            source_occurrence_id=_presence(raw.get("source_occurrence_id", {"state": "ABSENT"})),
            source_asset_id=_presence(raw.get("source_asset_id", {"state": "ABSENT"})),
            observed_asset_identifiers=identifiers,
            observed_at=_presence(raw.get("observed_at", {"state": "ABSENT"}), timestamp=True),
            source_first_seen_at=_presence(
                raw.get("source_first_seen_at", {"state": "ABSENT"}), timestamp=True
            ),
            source_last_seen_at=_presence(
                raw.get("source_last_seen_at", {"state": "ABSENT"}), timestamp=True
            ),
            plugin_namespace=_presence(raw.get("plugin_namespace", {"state": "ABSENT"})),
            plugin_id=_presence(raw.get("plugin_id", {"state": "ABSENT"})),
            plugin_name=_presence(raw.get("plugin_name", {"state": "ABSENT"})),
            reported_title=_presence(raw.get("title", {"state": "ABSENT"})),
            reported_severity=_presence(raw.get("reported_severity", {"state": "ABSENT"})),
            normalized_technical_severity_candidate=(
                TechnicalSeverityCandidate(raw["technical_severity"])
                if raw.get("technical_severity") is not None
                else None
            ),
            finding_type_candidate=(
                FindingTypeCandidate(raw["finding_type"])
                if raw.get("finding_type") is not None
                else None
            ),
            references=references,
            service_context=ServiceContext(
                port=_presence(service_raw.get("port", {"state": "ABSENT"})),
                protocol=_presence(service_raw.get("protocol", {"state": "ABSENT"})),
                service=_presence(service_raw.get("name", {"state": "ABSENT"})),
            ),
            evidence_payload=evidence_payload,
            evidence_reference=evidence_reference,
            evidence_sha256=declared_evidence_sha,
            raw_locator=raw_locator,
            parser_key=TIVM_JSON_PARSER_KEY,
            parser_version=TIVM_JSON_PARSER_VERSION,
            mapping_version=TIVM_JSON_MAPPING_VERSION,
            normalized_contract_version=TIVM_JSON_SCHEMA_VERSION,
        )
    except JsonTivmError as exc:
        issues.append(JsonParserIssue(exc.code, "evidence.sha256", exc.safe_message))
        normalized = None
    except (KeyError, TypeError, ValueError, ValidationError) as exc:
        del exc
        issues.append(
            JsonParserIssue(
                "INVALID_RECORD_SHAPE",
                f"records.{sequence - 1}",
                "Record does not satisfy JSON TIVM v1 shape.",
            )
        )
        normalized = None
    return ParsedJsonRecord(
        sequence,
        raw_locator if "raw_locator" in locals() else locator,
        raw_hash,
        normalized,
        tuple(issues),
    )


def parse_json_tivm_v1(
    content: bytes, *, source_namespace: str, maximum_records: int
) -> ParsedJsonEnvelope:
    try:
        decoded = json.loads(content)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise JsonTivmError("INVALID_JSON", "Artifact is not valid UTF-8 JSON.") from exc
    if not isinstance(decoded, dict):
        raise JsonTivmError("INVALID_ENVELOPE", "JSON TIVM v1 envelope must be an object.")
    if decoded.get("format") != "TIVM_JSON" or decoded.get("version") != 1:
        raise JsonTivmError("UNSUPPORTED_JSON_CONTRACT", "Unsupported JSON import contract.")
    records = decoded.get("records")
    if not isinstance(records, list):
        raise JsonTivmError("INVALID_RECORDS", "Envelope records must be an array.")
    if not records:
        raise JsonTivmError("EMPTY_RECORDS", "Envelope must contain at least one record.")
    if len(records) > maximum_records:
        raise JsonTivmError("TOO_MANY_RECORDS", "Envelope exceeds the configured record limit.")
    envelope_issues: list[JsonParserIssue] = []
    if "tenant_id" in decoded or "tenant" in decoded or "client_id" in decoded:
        envelope_issues.append(
            JsonParserIssue(
                "TENANT_AUTHORITY_IGNORED",
                "envelope",
                "Tenant-like fields in the envelope are ignored as authority.",
                warning=True,
            )
        )
    return ParsedJsonEnvelope(
        tuple(
            _parse_record(raw, sequence=index, source_namespace=source_namespace)
            for index, raw in enumerate(records, start=1)
        ),
        tuple(envelope_issues),
    )
