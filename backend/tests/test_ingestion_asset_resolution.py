"""Política unitaria I3 sin acceso a DB ni publicación."""

from types import SimpleNamespace
from uuid import uuid4

from tivm_core.modules.asset_identity.models import (
    AssetIdentifierStatus,
    AssetIdentifierType,
    AssetStatus,
)
from tivm_core.modules.asset_identity.service import (
    AssetIdentityCandidate,
    AssetResolutionCandidates,
)
from tivm_core.modules.ingestion.asset_resolution import (
    AssetResolutionIssueCode,
    decide_asset_resolution,
    resolution_input_from_payload,
)
from tivm_core.modules.ingestion.asset_resolution_service import _classification_ready
from tivm_core.modules.ingestion.states import ResolutionState


def _payload(state: str, value: object | None = None) -> dict[str, object]:
    source: dict[str, object] = {"state": state}
    if state == "PRESENT":
        source["value"] = value
    return {
        "source_asset_id": source,
        "observed_asset_identifiers": [
            {
                "identifier_type": "IP_ADDRESS",
                "value": {"state": "PRESENT", "value": "10.0.0.1"},
            }
        ],
    }


def _decide(payload: dict[str, object], candidates: AssetResolutionCandidates, **flags: bool):
    return decide_asset_resolution(
        resolution_input_from_payload(payload),
        candidates,
        source_authority_matches=flags.get("source_authority_matches", True),
        source_instance_active=flags.get("source_instance_active", True),
        supports_strong_source_asset_id=flags.get("supports_strong_source_asset_id", True),
    )


def test_only_present_nonempty_source_asset_id_is_strong() -> None:
    assert resolution_input_from_payload(_payload("PRESENT", " strong-id ")).source_asset_id == (
        "strong-id"
    )
    for state in ("ABSENT", "PRESENT_EMPTY", "UNKNOWN", "UNSUPPORTED"):
        assert resolution_input_from_payload(_payload(state)).source_asset_id is None


def test_v2_unresolved_classification_is_not_ready_but_v1_semantics_remain() -> None:
    review_required = SimpleNamespace(
        normalized_payload={
            "schema_version": 2,
            "finding_type_candidate": None,
            "plugin_id": {"state": "PRESENT", "value": "plugin-1"},
            "reported_title": {"state": "PRESENT", "value": "Finding one"},
        }
    )
    assert not _classification_ready(review_required, {})
    assert not _classification_ready(review_required, {"plugin-2": "ACTIONABLE"})
    for final_classification in ("ACTIONABLE", "INFORMATIONAL"):
        assert _classification_ready(review_required, {"plugin-1": final_classification})

    assert _classification_ready(
        SimpleNamespace(
            normalized_payload={"schema_version": 2, "finding_type_candidate": "ACTIONABLE"}
        ),
        {},
    )
    assert not _classification_ready(
        SimpleNamespace(normalized_payload={"schema_version": 2, "finding_type_candidate": None}),
        {"plugin-1": "ACTIONABLE"},
    )
    assert _classification_ready(SimpleNamespace(normalized_payload={"schema_version": 1}), {})


def test_weak_identifiers_never_match_and_multiple_are_ambiguous() -> None:
    payload = _payload("ABSENT")
    single = _decide(payload, AssetResolutionCandidates((), (uuid4(),)))
    assert single.state is ResolutionState.UNRESOLVED
    assert single.issue_code is AssetResolutionIssueCode.ASSET_UNRESOLVED

    multiple = _decide(payload, AssetResolutionCandidates((), (uuid4(), uuid4())))
    assert multiple.state is ResolutionState.AMBIGUOUS
    assert multiple.resolved_asset_id is None


def test_exact_active_strong_link_matches_and_archived_quarantines() -> None:
    asset_id = uuid4()
    active = AssetIdentityCandidate(asset_id, AssetStatus.ACTIVE, AssetIdentifierStatus.ACTIVE)
    matched = _decide(_payload("PRESENT", "source-1"), AssetResolutionCandidates((active,), ()))
    assert matched.state is ResolutionState.MATCHED
    assert matched.resolved_asset_id == asset_id
    assert matched.issue_code is None

    archived = AssetIdentityCandidate(asset_id, AssetStatus.ARCHIVED, AssetIdentifierStatus.ACTIVE)
    quarantined = _decide(
        _payload("PRESENT", "source-1"), AssetResolutionCandidates((archived,), ())
    )
    assert quarantined.state is ResolutionState.QUARANTINED
    assert quarantined.resolved_asset_id is None
    assert quarantined.issue_code is AssetResolutionIssueCode.ASSET_ARCHIVED


def test_untrusted_retired_conflict_and_authority_fail_closed() -> None:
    candidate = AssetIdentityCandidate(uuid4(), AssetStatus.ACTIVE, AssetIdentifierStatus.RETIRED)
    retired = _decide(_payload("PRESENT", "source-1"), AssetResolutionCandidates((candidate,), ()))
    assert retired.issue_code is AssetResolutionIssueCode.SOURCE_ASSET_ID_RETIRED

    untrusted = _decide(
        _payload("PRESENT", "source-1"),
        AssetResolutionCandidates((), ()),
        supports_strong_source_asset_id=False,
    )
    assert untrusted.state is ResolutionState.QUARANTINED

    conflict = _decide(
        _payload("PRESENT", "source-1"),
        AssetResolutionCandidates((candidate, candidate), ()),
    )
    assert conflict.state is ResolutionState.CONFLICT

    mismatch = _decide(
        _payload("PRESENT", "source-1"),
        AssetResolutionCandidates((), ()),
        source_authority_matches=False,
    )
    assert mismatch.issue_code is AssetResolutionIssueCode.SOURCE_AUTHORITY_MISMATCH
    assert "source-1" not in (mismatch.safe_message or "")


def test_source_asset_identifier_in_weak_list_is_never_promoted() -> None:
    parsed = resolution_input_from_payload(
        {
            "source_asset_id": {"state": "ABSENT"},
            "observed_asset_identifiers": [
                {
                    "identifier_type": AssetIdentifierType.SOURCE_ASSET_ID,
                    "value": {"state": "PRESENT", "value": "not-authoritative"},
                }
            ],
        }
    )
    assert parsed.source_asset_id is None
    assert parsed.weak_identifiers == ()
