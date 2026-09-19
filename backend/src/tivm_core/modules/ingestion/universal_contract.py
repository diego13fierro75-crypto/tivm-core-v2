"""Primitivas puras de TIVM_CANONICAL_JSON_V1 e identidades de Ingestion 0032."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

CANONICAL_JSON_NAME = "TIVM_CANONICAL_JSON_V1"
CANONICAL_JSON_MAX_DEPTH = 16
CANONICAL_JSON_MAX_OBJECT_KEYS = 256
CANONICAL_JSON_MAX_ARRAY_ITEMS = 64
CANONICAL_JSON_MAX_STRING_BYTES = 16_384
CANONICAL_ENVELOPE_MAX_BYTES = 1_048_576
SEMANTIC_DEFINITION_MAX_BYTES = 196_608
INLINE_EVIDENCE_MAX_BYTES = 4_096
PRIVATE_EVIDENCE_MAX_BYTES = 67_108_864
INTEGER_MIN = -9_007_199_254_740_991
INTEGER_MAX = 9_007_199_254_740_991


class PresenceState(StrEnum):
    ABSENT = "ABSENT"
    EMPTY = "EMPTY"
    PRESENT = "PRESENT"
    INVALID = "INVALID"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class IdentityStrength(StrEnum):
    STRONG = "STRONG"
    CONTEXTUAL = "CONTEXTUAL"
    WEAK = "WEAK"


class UniversalContractError(ValueError):
    """El valor no puede representarse bajo el contrato universal V1."""


def uint16(value: int) -> bytes:
    return _uint(value, 2)


def uint32(value: int) -> bytes:
    return _uint(value, 4)


def uint64(value: int) -> bytes:
    return _uint(value, 8)


def _uint(value: int, width: int) -> bytes:
    if not isinstance(value, int) or isinstance(value, bool):
        raise UniversalContractError("unsigned integer must be an int")
    if value < 0 or value >= 1 << (width * 8):
        raise UniversalContractError(f"unsigned integer does not fit uint{width * 8}")
    return value.to_bytes(width, "big", signed=False)


def _strict_utf8(value: str, *, maximum: int = CANONICAL_JSON_MAX_STRING_BYTES) -> bytes:
    if not isinstance(value, str):
        raise UniversalContractError("canonical text must be a string")
    if any(0xD800 <= ord(character) <= 0xDFFF for character in value):
        raise UniversalContractError("isolated Unicode surrogate is forbidden")
    try:
        encoded = value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise UniversalContractError("invalid Unicode scalar value") from exc
    if len(encoded) > maximum:
        raise UniversalContractError(f"string exceeds {maximum} UTF-8 bytes")
    return encoded


def lp_utf8(value: str) -> bytes:
    encoded = _strict_utf8(value)
    return uint32(len(encoded)) + encoded


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise UniversalContractError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_number(value: str) -> None:
    raise UniversalContractError(f"float or non-finite JSON number is forbidden: {value}")


def _parse_int(value: str) -> int:
    if value == "-0":
        raise UniversalContractError("negative zero is forbidden")
    parsed = int(value)
    if not INTEGER_MIN <= parsed <= INTEGER_MAX:
        raise UniversalContractError("integer is outside the normative range")
    return parsed


def strict_json_loads(raw: bytes) -> Any:
    """Parsea JSON textual sin BOM, duplicados, floats, null ni UTF-8 inválido."""

    if not isinstance(raw, bytes):
        raise UniversalContractError("JSON input must be bytes")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise UniversalContractError("UTF-8 BOM is forbidden")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise UniversalContractError("invalid UTF-8") from exc
    try:
        value = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_int=_parse_int,
            parse_float=_reject_number,
            parse_constant=_reject_number,
        )
    except json.JSONDecodeError as exc:
        raise UniversalContractError("invalid JSON") from exc
    _validate_json_value(value)
    return value


def _domain_value(value: Any) -> Any:
    if isinstance(value, StrEnum):
        return value.value
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, bytes):
        if len(value) != 32:
            raise UniversalContractError("binary JSON hash must contain exactly 32 bytes")
        return value.hex()
    if isinstance(value, datetime):
        rendered = value.isoformat(timespec="microseconds")
        return rendered.rstrip("0").rstrip(".") if value.tzinfo is None else rendered
    if isinstance(value, (tuple, list)):
        return [_domain_value(item) for item in value]
    if isinstance(value, Mapping):
        return {key: _domain_value(item) for key, item in value.items()}
    return value


def _validate_json_value(value: Any, depth: int = 0) -> None:
    if depth > CANONICAL_JSON_MAX_DEPTH:
        raise UniversalContractError("JSON depth exceeds 16")
    if value is None:
        raise UniversalContractError("JSON null is forbidden")
    if isinstance(value, bool):
        return
    if isinstance(value, int):
        if not INTEGER_MIN <= value <= INTEGER_MAX:
            raise UniversalContractError("integer is outside the normative range")
        return
    if isinstance(value, float):
        raise UniversalContractError("floating-point values are not canonical")
    if isinstance(value, str):
        _strict_utf8(value)
        return
    if isinstance(value, list):
        if len(value) > CANONICAL_JSON_MAX_ARRAY_ITEMS:
            raise UniversalContractError("array exceeds 64 elements")
        for item in value:
            _validate_json_value(item, depth + 1)
        return
    if isinstance(value, dict):
        if len(value) > CANONICAL_JSON_MAX_OBJECT_KEYS:
            raise UniversalContractError("object exceeds 256 keys")
        for key, item in value.items():
            if not isinstance(key, str):
                raise UniversalContractError("JSON object key is not a string")
            _strict_utf8(key)
            _validate_json_value(item, depth + 1)
        return
    raise UniversalContractError(f"unsupported canonical value: {type(value).__name__}")


def _escape_string(value: str) -> bytes:
    _strict_utf8(value)
    output: list[str] = ['"']
    short = {8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r"}
    for character in value:
        codepoint = ord(character)
        if codepoint in short:
            output.append(short[codepoint])
        elif character == '"':
            output.append('\\"')
        elif character == "\\":
            output.append("\\\\")
        elif codepoint <= 0x1F:
            output.append(f"\\u{codepoint:04x}")
        else:
            output.append(character)
    output.append('"')
    return "".join(output).encode("utf-8")


def _utf16_sort_key(value: str) -> bytes:
    _strict_utf8(value)
    return value.encode("utf-16-be", errors="strict")


def canonical_json_bytes(value: object, *, _depth: int = 0) -> bytes:
    """Serializa exactamente el subset entero de RFC 8785 de TIVM V1."""

    value = _domain_value(value)
    if _depth > CANONICAL_JSON_MAX_DEPTH:
        raise UniversalContractError("JSON depth exceeds 16")
    if value is None:
        raise UniversalContractError("JSON null is forbidden")
    if isinstance(value, bool):
        return b"true" if value else b"false"
    if isinstance(value, int):
        if not INTEGER_MIN <= value <= INTEGER_MAX:
            raise UniversalContractError("integer is outside the normative range")
        return str(value).encode("ascii")
    if isinstance(value, float):
        raise UniversalContractError("floating-point values are not canonical")
    if isinstance(value, str):
        return _escape_string(value)
    if isinstance(value, list):
        if len(value) > CANONICAL_JSON_MAX_ARRAY_ITEMS:
            raise UniversalContractError("array exceeds 64 elements")
        return (
            b"[" + b",".join(canonical_json_bytes(item, _depth=_depth + 1) for item in value) + b"]"
        )
    if isinstance(value, dict):
        if len(value) > CANONICAL_JSON_MAX_OBJECT_KEYS:
            raise UniversalContractError("object exceeds 256 keys")
        return (
            b"{"
            + b",".join(
                _escape_string(key) + b":" + canonical_json_bytes(value[key], _depth=_depth + 1)
                for key in sorted(value, key=_utf16_sort_key)
            )
            + b"}"
        )
    raise UniversalContractError(f"unsupported canonical value: {type(value).__name__}")


def canonical_set(
    values: Sequence[Any], *, allowed: frozenset[str] | None = None
) -> tuple[Any, ...]:
    if len(values) > CANONICAL_JSON_MAX_ARRAY_ITEMS:
        raise UniversalContractError("canonical set exceeds 64 elements")
    encoded = sorted((canonical_json_bytes(value), value) for value in values)
    if any(encoded[index - 1][0] == encoded[index][0] for index in range(1, len(encoded))):
        raise UniversalContractError("duplicate canonical set member")
    result = tuple(value for _, value in encoded)
    if allowed is not None and any(
        not isinstance(value, str) or value not in allowed for value in result
    ):
        raise UniversalContractError("unknown value in closed canonical set")
    return result


def require_canonical_set(
    values: Sequence[Any], *, allowed: frozenset[str] | None = None
) -> tuple[Any, ...]:
    result = canonical_set(values, allowed=allowed)
    if tuple(values) != result:
        raise UniversalContractError("collection is not in canonical byte order")
    return result


def canonical_envelope_bytes(value: object) -> bytes:
    encoded = canonical_json_bytes(value)
    if not 1 <= len(encoded) <= CANONICAL_ENVELOPE_MAX_BYTES:
        raise UniversalContractError("canonical envelope exceeds its V1 size contract")
    return encoded


def canonical_envelope(value: object) -> tuple[bytes, bytes]:
    encoded = canonical_envelope_bytes(value)
    return encoded, sha256(encoded)


def require_canonical_json(raw: bytes) -> Any:
    value = strict_json_loads(raw)
    if canonical_json_bytes(value) != raw:
        raise UniversalContractError("JSON bytes are not TIVM_CANONICAL_JSON_V1")
    return value


def sha256(value: bytes) -> bytes:
    if not isinstance(value, bytes):
        raise UniversalContractError("SHA-256 input must be bytes")
    return hashlib.sha256(value).digest()


def identity_prefix(domain: str, version: int) -> bytes:
    try:
        encoded = domain.encode("ascii", errors="strict")
    except UnicodeEncodeError as exc:
        raise UniversalContractError("identity domain must be ASCII") from exc
    if b"\x00" in encoded:
        raise UniversalContractError("identity domain contains NUL")
    return encoded + b"\x00" + uint16(version)


def presence_token(state: PresenceState | str, *, empty_equals_absent: bool = False) -> bytes:
    state = PresenceState(state)
    if state is PresenceState.INVALID:
        raise UniversalContractError("INVALID never participates in identity")
    if empty_equals_absent and state in {PresenceState.EMPTY, PresenceState.ABSENT}:
        return b"\x06"
    return bytes(
        [
            {
                PresenceState.PRESENT: 0x01,
                PresenceState.EMPTY: 0x02,
                PresenceState.ABSENT: 0x03,
                PresenceState.NOT_APPLICABLE: 0x05,
            }[state]
        ]
    )


def namespace_presence_bytes(namespace: str | None) -> bytes:
    if namespace is None:
        return b"\x00"
    encoded = _strict_utf8(namespace, maximum=128)
    if not encoded:
        raise UniversalContractError("PRESENT namespace must not be empty")
    return b"\x01" + uint32(len(encoded)) + encoded


def definition_identity_preimage_v1(
    authority_key: str, normalized_source_definition_id: str
) -> bytes:
    return (
        identity_prefix("TIVM/DEFINITION_IDENTITY", 1)
        + lp_utf8(authority_key)
        + lp_utf8(normalized_source_definition_id)
    )


def definition_identity_v1(authority_key: str, normalized_source_definition_id: str) -> bytes:
    return sha256(definition_identity_preimage_v1(authority_key, normalized_source_definition_id))


@dataclass(frozen=True)
class IdentityField:
    state: PresenceState
    value: int | str | bool | UUID | bytes | None = None


def _identity_value(value: object, codec: str) -> bytes:
    if codec == "UTF8_STRING":
        if not isinstance(value, str):
            raise UniversalContractError("UTF8_STRING identity value must be a string")
        return _strict_utf8(value)
    if codec == "ENUM":
        if not isinstance(value, str):
            raise UniversalContractError("ENUM identity value must be a string")
        try:
            return value.encode("ascii", errors="strict")
        except UnicodeEncodeError as exc:
            raise UniversalContractError("ENUM identity value must be ASCII") from exc
    if codec == "BOOLEAN":
        if not isinstance(value, bool):
            raise UniversalContractError("BOOLEAN identity value must be bool")
        return b"\x01" if value else b"\x00"
    if codec == "UINT16":
        return uint16(value)  # type: ignore[arg-type]
    if codec == "UUID":
        if not isinstance(value, UUID):
            raise UniversalContractError("UUID identity value must be UUID")
        return value.bytes
    if codec == "SHA256":
        if not isinstance(value, bytes):
            raise UniversalContractError("SHA256 identity value must be bytes")
        _hash32(value, "identity SHA-256")
        return value
    raise UniversalContractError(f"unsupported identity codec: {codec}")


def identity_field_bytes(
    name: str,
    field: IdentityField,
    codec: str,
    *,
    empty_equals_absent: bool = False,
) -> bytes:
    if field.state is PresenceState.PRESENT:
        if field.value is None:
            raise UniversalContractError("PRESENT identity field requires a value")
        value_bytes = _identity_value(field.value, codec)
    else:
        if field.value is not None:
            raise UniversalContractError(f"{field.state.value} identity field forbids a value")
        value_bytes = b""
    return (
        lp_utf8(name)
        + presence_token(field.state, empty_equals_absent=empty_equals_absent)
        + uint32(len(value_bytes))
        + value_bytes
    )


def exposure_identity_preimage_v1(
    *,
    port: IdentityField,
    transport_protocol: IdentityField,
    application_service: IdentityField,
    url: IdentityField,
    tls_enabled: IdentityField,
    protocol_name: IdentityField,
    protocol_version: IdentityField,
    empty_equals_absent_fields: frozenset[str] = frozenset(),
) -> bytes:
    fields = (
        ("port", port, "UINT16"),
        ("transport_protocol", transport_protocol, "UTF8_STRING"),
        ("application_service", application_service, "UTF8_STRING"),
        ("url", url, "UTF8_STRING"),
        ("tls_enabled", tls_enabled, "BOOLEAN"),
        ("protocol_name", protocol_name, "UTF8_STRING"),
        ("protocol_version", protocol_version, "UTF8_STRING"),
    )
    return identity_prefix("TIVM/EXPOSURE_IDENTITY", 1) + b"".join(
        identity_field_bytes(
            name,
            field,
            codec,
            empty_equals_absent=name in empty_equals_absent_fields,
        )
        for name, field, codec in fields
    )


def exposure_identity_v1(**kwargs: Any) -> bytes:
    return sha256(exposure_identity_preimage_v1(**kwargs))


@dataclass(frozen=True)
class SourceAssetIdentifier:
    identifier_type: str
    namespace: str | None
    normalizer_key: str
    normalizer_version: int
    normalized_value: str
    identity_strength: IdentityStrength

    def value_entry(self) -> bytes:
        return (
            namespace_presence_bytes(self.namespace)
            + lp_utf8(self.normalizer_key)
            + uint16(self.normalizer_version)
            + lp_utf8(self.normalized_value)
        )


@dataclass(frozen=True)
class SourceAssetSelector:
    identifier_type: str
    state: PresenceState
    values: tuple[SourceAssetIdentifier, ...]


@dataclass(frozen=True, slots=True)
class SourceAssetSelectorContract:
    identifier_type: str
    allowed_states: frozenset[PresenceState]
    namespace: str | None
    normalizer_key: str
    normalizer_version: int
    minimum: int
    maximum: int
    identity_strength: IdentityStrength
    participates_in_identity: bool
    participates_in_occurrence: bool


@dataclass(frozen=True, slots=True)
class SourceAssetIdentityContract:
    manifest_key: str
    manifest_version: int
    selectors: tuple[SourceAssetSelectorContract, ...]


QUALYS_SOURCE_ASSET_CONTRACT_V1 = SourceAssetIdentityContract(
    manifest_key="QUALYS_SCAN_REPORT_CSV_V1",
    manifest_version=1,
    selectors=(
        SourceAssetSelectorContract(
            identifier_type="IP_ADDRESS",
            allowed_states=frozenset({PresenceState.PRESENT}),
            namespace=None,
            normalizer_key="IP_CANONICAL_V1",
            normalizer_version=1,
            minimum=1,
            maximum=16,
            identity_strength=IdentityStrength.CONTEXTUAL,
            participates_in_identity=True,
            participates_in_occurrence=True,
        ),
    ),
)


def source_asset_identity_preimage_v1(
    selectors: Sequence[SourceAssetSelector], *, contract: SourceAssetIdentityContract
) -> bytes:
    participating = tuple(item for item in contract.selectors if item.participates_in_identity)
    if tuple(selector.identifier_type for selector in selectors) != tuple(
        item.identifier_type for item in participating
    ):
        raise UniversalContractError("selectors do not match the effective manifest")
    encoded = bytearray(identity_prefix("TIVM/SOURCE_ASSET_IDENTITY", 1))
    encoded += uint16(len(selectors))
    for selector, selector_contract in zip(selectors, participating, strict=True):
        if selector.state not in selector_contract.allowed_states:
            raise UniversalContractError("selector presence is not authorized by the manifest")
        if selector.state is PresenceState.INVALID:
            raise UniversalContractError("INVALID selector cannot form source asset identity")
        entries: dict[bytes, SourceAssetIdentifier] = {}
        for value in selector.values:
            if value.identifier_type != selector.identifier_type:
                raise UniversalContractError("selector and identifier types differ")
            if (
                value.namespace != selector_contract.namespace
                or value.normalizer_key != selector_contract.normalizer_key
                or value.normalizer_version != selector_contract.normalizer_version
                or value.identity_strength is not selector_contract.identity_strength
            ):
                raise UniversalContractError(
                    "identifier projection is not authorized by the effective manifest"
                )
            entries[value.value_entry()] = value
        value_entries = sorted(entries)
        if selector.state is PresenceState.PRESENT and not value_entries:
            raise UniversalContractError("PRESENT selector requires values")
        if selector.state is not PresenceState.PRESENT and value_entries:
            raise UniversalContractError("non-PRESENT selector forbids values")
        if not selector_contract.minimum <= len(value_entries) <= selector_contract.maximum:
            raise UniversalContractError("selector cardinality is outside the manifest contract")
        encoded += lp_utf8(selector.identifier_type)
        encoded += presence_token(selector.state)
        encoded += uint16(len(value_entries))
        encoded += b"".join(value_entries)
    return bytes(encoded)


def source_asset_identity_v1(
    selectors: Sequence[SourceAssetSelector], *, contract: SourceAssetIdentityContract
) -> bytes:
    return sha256(source_asset_identity_preimage_v1(selectors, contract=contract))


def qualys_source_asset_identity_preimage_v1(ip_values: Iterable[str]) -> bytes:
    values = tuple(
        SourceAssetIdentifier(
            identifier_type="IP_ADDRESS",
            namespace=None,
            normalizer_key="IP_CANONICAL_V1",
            normalizer_version=1,
            normalized_value=str(ipaddress.ip_address(value)),
            identity_strength=IdentityStrength.CONTEXTUAL,
        )
        for value in ip_values
    )
    return source_asset_identity_preimage_v1(
        (SourceAssetSelector("IP_ADDRESS", PresenceState.PRESENT, values),),
        contract=QUALYS_SOURCE_ASSET_CONTRACT_V1,
    )


def qualys_source_asset_identity_v1(ip_values: Iterable[str]) -> bytes:
    return sha256(qualys_source_asset_identity_preimage_v1(ip_values))


def finding_identity_preimage_v2(
    tenant_id: UUID,
    resolved_asset_id: UUID,
    definition_identity_sha256: bytes,
    exposure_identity_sha256: bytes,
) -> bytes:
    _hash32(definition_identity_sha256, "definition identity")
    _hash32(exposure_identity_sha256, "exposure identity")
    return (
        identity_prefix("TIVM/FINDING_IDENTITY", 2)
        + tenant_id.bytes
        + resolved_asset_id.bytes
        + definition_identity_sha256
        + exposure_identity_sha256
    )


def finding_identity_v2(
    tenant_id: UUID,
    resolved_asset_id: UUID,
    definition_identity_sha256: bytes,
    exposure_identity_sha256: bytes,
) -> bytes:
    return sha256(
        finding_identity_preimage_v2(
            tenant_id,
            resolved_asset_id,
            definition_identity_sha256,
            exposure_identity_sha256,
        )
    )


def strong_occurrence_identity_preimage(
    *,
    source_instance_id: UUID,
    source_namespace: str,
    manifest_key: str,
    manifest_version: int,
    normalized_source_occurrence_id: str,
    version: int = 1,
) -> bytes:
    return (
        identity_prefix("TIVM/SOURCE_OCCURRENCE_IDENTITY", version)
        + source_instance_id.bytes
        + lp_utf8(source_namespace)
        + lp_utf8(manifest_key)
        + uint16(manifest_version)
        + lp_utf8(normalized_source_occurrence_id)
    )


def strong_occurrence_identity(**kwargs: Any) -> bytes:
    return sha256(strong_occurrence_identity_preimage(**kwargs))


def source_occurrence_identity_preimage_v2(
    *,
    source_instance_id: UUID,
    source_namespace: str,
    occurrence_semantics_key: str,
    occurrence_semantics_version: int,
    normalized_source_occurrence_id: str,
    occurrence_identity_version: int = 2,
) -> bytes:
    """Construye exactamente la preimagen strong posterior a D2 §22 / D3 §33.2."""

    return (
        identity_prefix("TIVM/SOURCE_OCCURRENCE_IDENTITY_V2", occurrence_identity_version)
        + source_instance_id.bytes
        + lp_utf8(source_namespace)
        + lp_utf8(occurrence_semantics_key)
        + uint16(occurrence_semantics_version)
        + lp_utf8(normalized_source_occurrence_id)
    )


def source_occurrence_identity_v2(**kwargs: Any) -> bytes:
    return sha256(source_occurrence_identity_preimage_v2(**kwargs))


def source_occurrence_fingerprint_preimage_v2(
    *,
    source_instance_id: UUID,
    source_namespace: str,
    occurrence_semantics_key: str,
    occurrence_semantics_version: int,
    occurrence_semantic_bytes: bytes,
    occurrence_fingerprint_version: int = 2,
) -> bytes:
    """Construye la preimagen fallback V2, incluida su longitud uint32 normativa."""

    if not isinstance(occurrence_semantic_bytes, bytes):
        raise UniversalContractError("occurrence semantic bytes must be bytes")
    return (
        identity_prefix("TIVM/SOURCE_OCCURRENCE_FINGERPRINT_V2", occurrence_fingerprint_version)
        + source_instance_id.bytes
        + lp_utf8(source_namespace)
        + lp_utf8(occurrence_semantics_key)
        + uint16(occurrence_semantics_version)
        + uint32(len(occurrence_semantic_bytes))
        + occurrence_semantic_bytes
    )


def source_occurrence_fingerprint_v2(**kwargs: Any) -> bytes:
    return sha256(source_occurrence_fingerprint_preimage_v2(**kwargs))


def occurrence_fingerprint_preimage(
    manifest_key: str,
    manifest_version: int,
    manifest_defined_occurrence_bytes: bytes,
    *,
    fingerprint_version: int = 1,
) -> bytes:
    return (
        identity_prefix("TIVM/SOURCE_OCCURRENCE_FINGERPRINT", fingerprint_version)
        + lp_utf8(manifest_key)
        + uint16(manifest_version)
        + manifest_defined_occurrence_bytes
    )


def occurrence_fingerprint(*args: Any, **kwargs: Any) -> bytes:
    return sha256(occurrence_fingerprint_preimage(*args, **kwargs))


def qualys_occurrence_fingerprint_preimage_v1(
    *,
    source_instance_id: UUID,
    source_namespace: str,
    definition_identity_sha256: bytes,
    source_asset_identity_sha256: bytes,
    exposure_identity_sha256: bytes,
    last_detected_local: datetime | str,
) -> bytes:
    for label, value in (
        ("definition identity", definition_identity_sha256),
        ("source asset identity", source_asset_identity_sha256),
        ("exposure identity", exposure_identity_sha256),
    ):
        _hash32(value, label)
    if isinstance(last_detected_local, datetime):
        if last_detected_local.tzinfo is not None:
            raise UniversalContractError("Qualys Last Detected V1 must remain timezone-unspecified")
        local = last_detected_local.isoformat(timespec="seconds")
    elif isinstance(last_detected_local, str):
        try:
            parsed = datetime.fromisoformat(last_detected_local)
        except ValueError as exc:
            raise UniversalContractError("invalid local datetime") from exc
        if parsed.tzinfo is not None or parsed.isoformat(timespec="seconds") != last_detected_local:
            raise UniversalContractError("Qualys Last Detected V1 must be canonical local seconds")
        local = last_detected_local
    else:
        raise UniversalContractError("Qualys Last Detected V1 has an invalid type")
    occurrence_bytes = (
        source_instance_id.bytes
        + lp_utf8(source_namespace)
        + definition_identity_sha256
        + source_asset_identity_sha256
        + exposure_identity_sha256
        + presence_token(PresenceState.PRESENT)
        + lp_utf8(local)
        + lp_utf8("UNSPECIFIED")
    )
    return occurrence_fingerprint_preimage(
        "QUALYS_SCAN_REPORT_CSV_V1", 1, occurrence_bytes, fingerprint_version=1
    )


def qualys_occurrence_fingerprint_v1(**kwargs: Any) -> bytes:
    return sha256(qualys_occurrence_fingerprint_preimage_v1(**kwargs))


def validation_fingerprint_v1(canonical_bytes: bytes, validation_manifest_sha256: bytes) -> bytes:
    _hash32(validation_manifest_sha256, "validation manifest")
    return sha256(
        identity_prefix("TIVM/VALIDATION_FINGERPRINT", 1)
        + validation_manifest_sha256
        + uint32(len(canonical_bytes))
        + canonical_bytes
    )


def classification_materialization_preimage_v1(
    *,
    tenant_id: UUID,
    batch_id: UUID,
    staging_record_id: UUID,
    canonical_envelope_sha256: bytes,
    manifest_key: str,
    manifest_version: int,
) -> bytes:
    _hash32(canonical_envelope_sha256, "canonical envelope")
    return (
        identity_prefix("TIVM/CLASSIFICATION_MATERIALIZATION", 1)
        + tenant_id.bytes
        + batch_id.bytes
        + staging_record_id.bytes
        + canonical_envelope_sha256
        + lp_utf8(manifest_key)
        + uint16(manifest_version)
        + lp_utf8("NOT_EVALUATED")
    )


def classification_materialization_fingerprint_v1(**kwargs: Any) -> bytes:
    return sha256(classification_materialization_preimage_v1(**kwargs))


def resolution_materialization_preimage_v1(
    *,
    tenant_id: UUID,
    staging_record_id: UUID,
    technical_snapshot_v2_id: UUID,
    resolved_asset_id: UUID,
    resolution_state: str,
    finding_identity_scheme: str,
    finding_identity_version: int,
    finding_identity_sha256: bytes,
) -> bytes:
    _hash32(finding_identity_sha256, "finding identity")
    return (
        identity_prefix("TIVM/UNIVERSAL_RESOLUTION_MATERIALIZATION", 1)
        + tenant_id.bytes
        + staging_record_id.bytes
        + technical_snapshot_v2_id.bytes
        + resolved_asset_id.bytes
        + lp_utf8(resolution_state)
        + lp_utf8(finding_identity_scheme)
        + uint16(finding_identity_version)
        + finding_identity_sha256
    )


def resolution_materialization_fingerprint_v1(**kwargs: Any) -> bytes:
    return sha256(resolution_materialization_preimage_v1(**kwargs))


def field_value(state: PresenceState | str, value: Any = ...) -> dict[str, Any]:
    state = PresenceState(state)
    if state is PresenceState.PRESENT:
        if value is ...:
            raise UniversalContractError("PRESENT requires a value")
        return {"state": state.value, "value": value}
    if value is not ...:
        raise UniversalContractError(f"{state.value} forbids a value")
    return {"state": state.value}


def _optional_pair(version: int | None, digest: bytes | None) -> dict[str, Any]:
    if version is None and digest is None:
        return field_value(PresenceState.ABSENT)
    if version is None or digest is None:
        raise UniversalContractError("optional identity pair is incomplete")
    _hash32(digest, "optional identity")
    return {"sha256": digest.hex(), "state": "PRESENT", "version": version}


def canonical_record_member_bytes(
    *,
    sequence: int,
    staging_record_id: UUID,
    envelope_sha256: bytes,
    processability_state: str,
    definition_identity_version: int | None,
    definition_identity_sha256: bytes | None,
    exposure_identity_version: int | None,
    exposure_identity_sha256: bytes | None,
    source_asset_identity_version: int | None,
    source_asset_identity_sha256: bytes | None,
    occurrence_strategy: str,
    source_occurrence_identity_version: int | None = None,
    source_occurrence_identity_sha256: bytes | None = None,
    source_occurrence_fingerprint_version: int | None = None,
    source_occurrence_fingerprint_sha256: bytes | None = None,
) -> bytes:
    _hash32(envelope_sha256, "envelope")
    if processability_state not in {"PROCESSABLE", "NOT_PROCESSABLE"}:
        raise UniversalContractError("invalid processability state")
    if occurrence_strategy not in {"STRONG_ID", "FINGERPRINT"}:
        raise UniversalContractError("invalid occurrence strategy")
    if processability_state == "PROCESSABLE":
        required = (
            (definition_identity_version, definition_identity_sha256),
            (exposure_identity_version, exposure_identity_sha256),
            (source_asset_identity_version, source_asset_identity_sha256),
        )
        if any(version is None or digest is None for version, digest in required):
            raise UniversalContractError("processable member requires all base identities")
        strong = source_occurrence_identity_sha256 is not None
        fallback = source_occurrence_fingerprint_sha256 is not None
        if strong == fallback or strong != (occurrence_strategy == "STRONG_ID"):
            raise UniversalContractError("processable member requires its exact occurrence pair")
    return _bounded_canonical(
        {
            "canonical_envelope_sha256": envelope_sha256.hex(),
            "canonical_member_version": 1,
            "definition_identity": _optional_pair(
                definition_identity_version, definition_identity_sha256
            ),
            "domain": "TIVM/SNAPSHOT_V2/CANONICAL_MEMBER",
            "exposure_identity": _optional_pair(
                exposure_identity_version, exposure_identity_sha256
            ),
            "occurrence_strategy": occurrence_strategy,
            "processability_state": processability_state,
            "record_sequence": sequence,
            "source_asset_identity": _optional_pair(
                source_asset_identity_version, source_asset_identity_sha256
            ),
            "source_occurrence_fingerprint": _optional_pair(
                source_occurrence_fingerprint_version,
                source_occurrence_fingerprint_sha256,
            ),
            "source_occurrence_identity": _optional_pair(
                source_occurrence_identity_version,
                source_occurrence_identity_sha256,
            ),
            "source_record_fingerprint": field_value(PresenceState.ABSENT),
            "staging_record_id": str(staging_record_id),
        },
        2_048,
        "canonical member",
    )


def classification_member_bytes(
    *,
    sequence: int,
    staging_record_id: UUID,
    projection_state: str,
    result_contract_version: int,
    result_manifest_sha256: bytes,
    materialization_fingerprint_version: int,
    materialization_fingerprint_sha256: bytes,
) -> bytes:
    _hash32(result_manifest_sha256, "classification result manifest")
    _hash32(materialization_fingerprint_sha256, "classification materialization")
    if projection_state not in {"EVALUABLE", "NOT_EVALUABLE"}:
        raise UniversalContractError("invalid classification projection state")
    return _bounded_canonical(
        {
            "classification_member_version": 1,
            "domain": "TIVM/SNAPSHOT_V2/CLASSIFICATION_MEMBER",
            "evaluation_result": "NOT_EVALUATED",
            "materialization_fingerprint_sha256": materialization_fingerprint_sha256.hex(),
            "materialization_fingerprint_version": materialization_fingerprint_version,
            "projection_state": projection_state,
            "record_sequence": sequence,
            "result_contract_version": result_contract_version,
            "result_manifest_sha256": result_manifest_sha256.hex(),
            "staging_record_id": str(staging_record_id),
        },
        2_048,
        "classification member",
    )


def issue_member_bytes(
    *,
    issue_sequence: int,
    issue_id: UUID,
    record_sequence: int | None,
    phase: str,
    severity: str,
    code: str,
    field_path: str | None,
    disposition_effect: str,
    safe_message: str,
    safe_details: bytes | None = None,
) -> bytes:
    details = (
        field_value(PresenceState.ABSENT)
        if safe_details is None
        else {"sha256": sha256(safe_details).hex(), "state": "PRESENT"}
    )
    return _bounded_canonical(
        {
            "code": code,
            "disposition_effect": disposition_effect,
            "domain": "TIVM/SNAPSHOT_V2/ISSUE_MEMBER",
            "field_path": (
                field_value(PresenceState.ABSENT)
                if field_path is None
                else field_value(PresenceState.PRESENT, field_path)
            ),
            "issue_member_version": 1,
            "issue_sequence": issue_sequence,
            "phase": phase,
            "record_sequence": (
                field_value(PresenceState.ABSENT)
                if record_sequence is None
                else field_value(PresenceState.PRESENT, record_sequence)
            ),
            "safe_details_sha256": details,
            "safe_message_sha256": sha256(_strict_utf8(safe_message)).hex(),
            "severity": severity,
            "staging_issue_id": str(issue_id),
        },
        4_096,
        "issue member",
    )


CANONICAL_MEMBERS_DOMAIN = "TIVM/SNAPSHOT_V2/CANONICAL_MEMBERS"
CLASSIFICATION_MEMBERS_DOMAIN = "TIVM/SNAPSHOT_V2/CLASSIFICATION_MEMBERS"
ISSUE_MEMBERS_DOMAIN = "TIVM/SNAPSHOT_V2/ISSUE_MEMBERS"
MEMBERSHIP_CHAIN_VERSION = 1


def membership_chain_v1(
    domain: str, members: Iterable[tuple[int, bytes]], *, member_count: int
) -> bytes:
    if domain not in {
        CANONICAL_MEMBERS_DOMAIN,
        CLASSIFICATION_MEMBERS_DOMAIN,
        ISSUE_MEMBERS_DOMAIN,
    }:
        raise UniversalContractError("unknown membership chain domain")
    state = sha256(lp_utf8(domain) + uint16(MEMBERSHIP_CHAIN_VERSION) + uint64(member_count))
    expected = 1
    for sequence, member_bytes in members:
        if sequence != expected:
            raise UniversalContractError("membership sequence must be continuous from one")
        state = sha256(state + uint64(sequence) + uint32(len(member_bytes)) + sha256(member_bytes))
        expected += 1
    if expected - 1 != member_count:
        raise UniversalContractError("membership count does not match the declared count")
    return state


def compatibility_manifest_bytes_v1(
    *,
    manifest_key: str,
    manifest_version: int,
    authority_registry_version: int,
    source_contract_descriptor_sha256: bytes,
    parser_descriptor_sha256: bytes,
    mapping_descriptor_sha256: bytes,
    normalizer_manifest_sha256: bytes,
) -> bytes:
    digests = (
        source_contract_descriptor_sha256,
        parser_descriptor_sha256,
        mapping_descriptor_sha256,
        normalizer_manifest_sha256,
    )
    for digest in digests:
        _hash32(digest, "compatibility component")
    return _bounded_canonical(
        {
            "authority_registry_version": authority_registry_version,
            "compatibility_version": 1,
            "domain": "TIVM/SNAPSHOT_V2/COMPATIBILITY",
            "manifest_key": manifest_key,
            "manifest_version": manifest_version,
            "mapping_descriptor_sha256": mapping_descriptor_sha256.hex(),
            "normalizer_manifest_sha256": normalizer_manifest_sha256.hex(),
            "parser_descriptor_sha256": parser_descriptor_sha256.hex(),
            "source_contract_descriptor_sha256": source_contract_descriptor_sha256.hex(),
        },
        65_536,
        "compatibility manifest",
    )


def canonical_header_bytes_v1(
    *,
    compatibility_sha256: bytes,
    membership_root_sha256: bytes,
    total_records: int,
    canonical_records: int,
    processable_records: int,
    not_processable_records: int,
) -> bytes:
    _header_hashes(compatibility_sha256, membership_root_sha256)
    if canonical_records != total_records or (
        processable_records + not_processable_records != canonical_records
    ):
        raise UniversalContractError("canonical header counters are inconsistent")
    return _header(
        {
            "algorithm": "SHA-256",
            "canonical_manifest_version": 1,
            "canonical_records": canonical_records,
            "canonical_schema_version": 1,
            "canonicalization": CANONICAL_JSON_NAME,
            "chain_version": 1,
            "compatibility_sha256": compatibility_sha256.hex(),
            "domain": "TIVM/SNAPSHOT_V2/CANONICAL_HEADER",
            "member_count": canonical_records,
            "membership_root_sha256": membership_root_sha256.hex(),
            "not_processable_records": not_processable_records,
            "processable_records": processable_records,
            "total_records": total_records,
        }
    )


def classification_header_bytes_v1(
    *,
    compatibility_sha256: bytes,
    membership_root_sha256: bytes,
    member_count: int,
    projection_evaluable_records: int,
    not_evaluable_records: int,
    not_evaluated_records: int,
) -> bytes:
    _header_hashes(compatibility_sha256, membership_root_sha256)
    if projection_evaluable_records + not_evaluable_records != member_count or (
        not_evaluated_records != member_count
    ):
        raise UniversalContractError("classification header counters are inconsistent")
    return _header(
        {
            "algorithm": "SHA-256",
            "chain_version": 1,
            "classification_manifest_version": 1,
            "compatibility_sha256": compatibility_sha256.hex(),
            "domain": "TIVM/SNAPSHOT_V2/CLASSIFICATION_HEADER",
            "evaluation_result": "NOT_EVALUATED",
            "member_count": member_count,
            "membership_root_sha256": membership_root_sha256.hex(),
            "not_evaluable_records": not_evaluable_records,
            "not_evaluated_records": not_evaluated_records,
            "projection_evaluable_records": projection_evaluable_records,
            "result_contract_version": 1,
        }
    )


def issue_header_bytes_v1(
    *,
    compatibility_sha256: bytes,
    membership_root_sha256: bytes,
    member_count: int,
    warning_count: int,
    error_count: int,
) -> bytes:
    _header_hashes(compatibility_sha256, membership_root_sha256)
    if member_count < warning_count + error_count:
        raise UniversalContractError("issue header counters are inconsistent")
    return _header(
        {
            "algorithm": "SHA-256",
            "batch_seal_version": 2,
            "chain_version": 1,
            "compatibility_sha256": compatibility_sha256.hex(),
            "domain": "TIVM/SNAPSHOT_V2/ISSUE_HEADER",
            "error_count": error_count,
            "issue_manifest_version": 1,
            "member_count": member_count,
            "membership_root_sha256": membership_root_sha256.hex(),
            "warning_count": warning_count,
        }
    )


def snapshot_manifest_header_v2(
    *,
    tenant_id: UUID,
    batch_id: UUID,
    artifact_sha256: bytes,
    manifest_key: str,
    manifest_version: int,
    canonical_header_sha256: bytes,
    classification_header_sha256: bytes,
    issue_header_sha256: bytes,
    total_records: int,
) -> bytes:
    for digest in (
        artifact_sha256,
        canonical_header_sha256,
        classification_header_sha256,
        issue_header_sha256,
    ):
        _hash32(digest, "snapshot header component")
    return _header(
        {
            "algorithm": "SHA-256",
            "artifact_sha256": artifact_sha256.hex(),
            "batch_id": str(batch_id),
            "canonical_header_sha256": canonical_header_sha256.hex(),
            "classification_header_sha256": classification_header_sha256.hex(),
            "domain": "TIVM/SNAPSHOT_V2/SNAPSHOT_HEADER",
            "issue_header_sha256": issue_header_sha256.hex(),
            "manifest_key": manifest_key,
            "manifest_version": manifest_version,
            "snapshot_manifest_version": 1,
            "snapshot_schema_version": 2,
            "tenant_id": str(tenant_id),
            "total_records": total_records,
        }
    )


def snapshot_sha256(snapshot_manifest_bytes: bytes) -> bytes:
    if not 1 <= len(snapshot_manifest_bytes) <= 65_536:
        raise UniversalContractError("snapshot manifest size is invalid")
    return sha256(snapshot_manifest_bytes)


def _header(value: Mapping[str, Any]) -> bytes:
    return _bounded_canonical(value, 65_536, "snapshot header")


def _header_hashes(*digests: bytes) -> None:
    for digest in digests:
        _hash32(digest, "header digest")


def _bounded_canonical(value: object, maximum: int, label: str) -> bytes:
    encoded = canonical_json_bytes(value)
    if not 1 <= len(encoded) <= maximum:
        raise UniversalContractError(f"{label} exceeds its size contract")
    return encoded


def _hash32(value: bytes, label: str) -> None:
    if not isinstance(value, bytes) or len(value) != 32:
        raise UniversalContractError(f"{label} must contain exactly 32 bytes")
