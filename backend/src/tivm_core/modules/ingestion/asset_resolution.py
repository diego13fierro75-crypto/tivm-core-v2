"""Política I3 conservadora para resolver activos existentes."""

from dataclasses import dataclass
from enum import StrEnum
from uuid import UUID

from tivm_core.modules.asset_identity.models import (
    AssetIdentifierStatus,
    AssetIdentifierType,
    AssetStatus,
)
from tivm_core.modules.asset_identity.service import AssetResolutionCandidates
from tivm_core.modules.ingestion.states import ResolutionState


class AssetResolutionIssueCode(StrEnum):
    ASSET_UNRESOLVED = "ASSET_UNRESOLVED"
    ASSET_AMBIGUOUS = "ASSET_AMBIGUOUS"
    ASSET_IDENTITY_CONFLICT = "ASSET_IDENTITY_CONFLICT"
    ASSET_ARCHIVED = "ASSET_ARCHIVED"
    SOURCE_ASSET_ID_RETIRED = "SOURCE_ASSET_ID_RETIRED"
    SOURCE_ASSET_ID_NOT_TRUSTED = "SOURCE_ASSET_ID_NOT_TRUSTED"
    SOURCE_AUTHORITY_MISMATCH = "SOURCE_AUTHORITY_MISMATCH"
    SOURCE_INSTANCE_DISABLED = "SOURCE_INSTANCE_DISABLED"


@dataclass(frozen=True, slots=True)
class AssetResolutionInput:
    source_asset_id: str | None
    weak_identifiers: tuple[tuple[AssetIdentifierType, str], ...]


@dataclass(frozen=True, slots=True)
class AssetResolutionDecision:
    state: ResolutionState
    resolved_asset_id: UUID | None
    issue_code: AssetResolutionIssueCode | None
    safe_message: str | None


def _present_text(value: object) -> str | None:
    if not isinstance(value, dict) or value.get("state") != "PRESENT":
        return None
    raw = value.get("value")
    if not isinstance(raw, str):
        return None
    normalized = raw.strip()
    return normalized or None


def resolution_input_from_payload(payload: dict[str, object]) -> AssetResolutionInput:
    """Extrae solo identidades permitidas; nunca tenant ni asset UUID del payload."""
    source_asset_id = _present_text(payload.get("source_asset_id"))
    weak: list[tuple[AssetIdentifierType, str]] = []
    raw_identifiers = payload.get("observed_asset_identifiers", ())
    if isinstance(raw_identifiers, list):
        for item in raw_identifiers:
            if not isinstance(item, dict):
                continue
            try:
                identifier_type = AssetIdentifierType(str(item.get("identifier_type")))
            except ValueError:
                continue
            if identifier_type is AssetIdentifierType.SOURCE_ASSET_ID:
                continue
            value = _present_text(item.get("value"))
            if value is not None:
                weak.append((identifier_type, value))
    return AssetResolutionInput(source_asset_id, tuple(weak))


def decide_asset_resolution(
    resolution_input: AssetResolutionInput,
    candidates: AssetResolutionCandidates,
    *,
    source_authority_matches: bool,
    source_instance_active: bool,
    supports_strong_source_asset_id: bool,
) -> AssetResolutionDecision:
    if not source_authority_matches:
        return AssetResolutionDecision(
            ResolutionState.QUARANTINED,
            None,
            AssetResolutionIssueCode.SOURCE_AUTHORITY_MISMATCH,
            "Normalized source authority does not match the import source.",
        )
    if not source_instance_active:
        return AssetResolutionDecision(
            ResolutionState.QUARANTINED,
            None,
            AssetResolutionIssueCode.SOURCE_INSTANCE_DISABLED,
            "The source instance is not active for asset resolution.",
        )
    if resolution_input.source_asset_id is not None and not supports_strong_source_asset_id:
        return AssetResolutionDecision(
            ResolutionState.QUARANTINED,
            None,
            AssetResolutionIssueCode.SOURCE_ASSET_ID_NOT_TRUSTED,
            "The source contract does not authorize strong asset identifiers.",
        )
    if len(candidates.strong) > 1:
        return AssetResolutionDecision(
            ResolutionState.CONFLICT,
            None,
            AssetResolutionIssueCode.ASSET_IDENTITY_CONFLICT,
            "The strong source identity has incompatible asset links.",
        )
    if candidates.strong:
        candidate = candidates.strong[0]
        if candidate.identifier_status != AssetIdentifierStatus.ACTIVE:
            return AssetResolutionDecision(
                ResolutionState.QUARANTINED,
                None,
                AssetResolutionIssueCode.SOURCE_ASSET_ID_RETIRED,
                "The strong source identity is retired.",
            )
        if candidate.asset_status is AssetStatus.ARCHIVED:
            return AssetResolutionDecision(
                ResolutionState.QUARANTINED,
                None,
                AssetResolutionIssueCode.ASSET_ARCHIVED,
                "The strongly linked asset is archived.",
            )
        return AssetResolutionDecision(ResolutionState.MATCHED, candidate.asset_id, None, None)
    if len(candidates.weak_asset_ids) > 1:
        return AssetResolutionDecision(
            ResolutionState.AMBIGUOUS,
            None,
            AssetResolutionIssueCode.ASSET_AMBIGUOUS,
            "Multiple weak asset candidates exist; no asset was selected.",
        )
    return AssetResolutionDecision(
        ResolutionState.UNRESOLVED,
        None,
        AssetResolutionIssueCode.ASSET_UNRESOLVED,
        "No confirmed strong asset link exists.",
    )
