"""Primitivas puras de identidad de occurrence, finding y evidencia CSV 4C."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from tivm_core.modules.ingestion.universal_contract import (
    UniversalContractError,
    canonical_json_bytes,
    identity_prefix,
    lp_utf8,
    sha256,
    uint16,
    uint32,
    uint64,
)

OCCURRENCE_IDENTITY_VERSION = 1
OCCURRENCE_FINGERPRINT_VERSION = 1
SOURCE_FINDING_IDENTITY_VERSION = 1
EVIDENCE_FINGERPRINT_VERSION = 1
MATERIAL_FINGERPRINT_VERSION = 1


def _hash32(value: bytes, name: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != 32:
        raise UniversalContractError(f"{name} must contain exactly 32 bytes")
    return value


def _scope(
    *,
    contract_key: str,
    contract_version: int,
    source_instance_id: UUID,
    source_namespace: str,
) -> bytes:
    if not isinstance(source_instance_id, UUID):
        raise UniversalContractError("source_instance_id must be UUID")
    if not isinstance(source_namespace, str) or not source_namespace:
        raise UniversalContractError("source_namespace must be non-empty text")
    return (
        lp_utf8(str(contract_key))
        + uint16(contract_version)
        + source_instance_id.bytes
        + lp_utf8(source_namespace)
    )


def strong_occurrence_preimage_v1(
    *,
    contract_key: str,
    contract_version: int,
    source_instance_id: UUID,
    source_namespace: str,
    normalized_source_occurrence_id: str,
) -> bytes:
    return (
        identity_prefix("TIVM/CSV/STRONG_OCCURRENCE", OCCURRENCE_IDENTITY_VERSION)
        + _scope(
            contract_key=contract_key,
            contract_version=contract_version,
            source_instance_id=source_instance_id,
            source_namespace=source_namespace,
        )
        + lp_utf8(normalized_source_occurrence_id)
    )


def strong_occurrence_v1(**kwargs: Any) -> bytes:
    return sha256(strong_occurrence_preimage_v1(**kwargs))


def functional_occurrence_preimage_v1(
    *,
    contract_key: str,
    contract_version: int,
    source_instance_id: UUID,
    source_namespace: str,
    definition_identity_sha256: bytes,
    source_asset_identity_sha256: bytes,
    exposure_identity_sha256: bytes,
    basis: str,
    basis_value: str,
    zone_basis: str | None = None,
) -> bytes:
    if basis not in {"CONTRACT_TIMESTAMP", "SOURCE_RUN_ID", "SOURCE_OBSERVED_AT"}:
        raise UniversalContractError("unknown occurrence basis")
    if basis == "SOURCE_RUN_ID" and zone_basis is not None:
        raise UniversalContractError("source run identity does not have a zone basis")
    if basis != "SOURCE_RUN_ID" and zone_basis is None:
        raise UniversalContractError("timestamp occurrence requires zone_basis")
    timestamp_zone = b"" if zone_basis is None else lp_utf8(zone_basis)
    return (
        identity_prefix("TIVM/CSV/OCCURRENCE_FINGERPRINT", OCCURRENCE_FINGERPRINT_VERSION)
        + _scope(
            contract_key=contract_key,
            contract_version=contract_version,
            source_instance_id=source_instance_id,
            source_namespace=source_namespace,
        )
        + _hash32(definition_identity_sha256, "definition identity")
        + _hash32(source_asset_identity_sha256, "source asset identity")
        + _hash32(exposure_identity_sha256, "exposure identity")
        + lp_utf8(basis)
        + lp_utf8(basis_value)
        + timestamp_zone
    )


def functional_occurrence_v1(**kwargs: Any) -> bytes:
    return sha256(functional_occurrence_preimage_v1(**kwargs))


def source_finding_identity_preimage_v1(
    *,
    contract_key: str,
    contract_version: int,
    source_instance_id: UUID,
    source_namespace: str,
    definition_identity_sha256: bytes,
    source_asset_identity_sha256: bytes,
    exposure_identity_sha256: bytes,
) -> bytes:
    return (
        identity_prefix("TIVM/CSV/SOURCE_FINDING_IDENTITY", SOURCE_FINDING_IDENTITY_VERSION)
        + _scope(
            contract_key=contract_key,
            contract_version=contract_version,
            source_instance_id=source_instance_id,
            source_namespace=source_namespace,
        )
        + _hash32(definition_identity_sha256, "definition identity")
        + _hash32(source_asset_identity_sha256, "source asset identity")
        + _hash32(exposure_identity_sha256, "exposure identity")
    )


def source_finding_identity_v1(**kwargs: Any) -> bytes:
    return sha256(source_finding_identity_preimage_v1(**kwargs))


def inline_evidence_fingerprint_preimage_v1(raw: bytes) -> bytes:
    if not isinstance(raw, bytes):
        raise UniversalContractError("inline evidence must be bytes")
    return (
        identity_prefix("TIVM/CSV/EVIDENCE/INLINE", EVIDENCE_FINGERPRINT_VERSION)
        + uint32(len(raw))
        + raw
    )


def inline_evidence_fingerprint_v1(raw: bytes) -> bytes:
    return sha256(inline_evidence_fingerprint_preimage_v1(raw))


def private_evidence_fingerprint_preimage_v1(*, digest: bytes, size_bytes: int) -> bytes:
    return (
        identity_prefix("TIVM/CSV/EVIDENCE/PRIVATE", EVIDENCE_FINGERPRINT_VERSION)
        + _hash32(digest, "private evidence digest")
        + uint64(size_bytes)
    )


def private_evidence_fingerprint_v1(**kwargs: Any) -> bytes:
    return sha256(private_evidence_fingerprint_preimage_v1(**kwargs))


def material_fingerprint_preimage_v1(payload: object) -> bytes:
    encoded = canonical_json_bytes(payload)
    return (
        identity_prefix("TIVM/CSV/CANONICAL_MATERIAL", MATERIAL_FINGERPRINT_VERSION)
        + uint32(len(encoded))
        + encoded
    )


def material_fingerprint_v1(payload: object) -> bytes:
    return sha256(material_fingerprint_preimage_v1(payload))
