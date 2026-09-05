"""Contratos unitarios de identidad, modelos y payloads de activos."""

from uuid import uuid4

import pytest
from pydantic import ValidationError

from tivm_core.modules.asset_identity.http_models import (
    AssetContextUpdateRequest,
    AssetCreateRequest,
    AssetCriticalityRequest,
)
from tivm_core.modules.asset_identity.identity import (
    InvalidAssetIdentifier,
    normalize_identifier,
)
from tivm_core.modules.asset_identity.models import (
    Asset,
    AssetCommandReceipt,
    AssetEvent,
    AssetIdentifier,
    AssetIdentifierType,
)


@pytest.mark.parametrize(
    ("identifier_type", "raw", "expected"),
    [
        (AssetIdentifierType.IP_ADDRESS, " 2001:0DB8::1 ", "2001:db8::1"),
        (AssetIdentifierType.IP_ADDRESS, "192.168.001.1", None),
        (AssetIdentifierType.HOSTNAME, " Host-01. ", "host-01"),
        (AssetIdentifierType.FQDN, "Api.Example.TEST.", "api.example.test"),
        (AssetIdentifierType.SOURCE_ASSET_ID, "  Case-Sensitive-01  ", "Case-Sensitive-01"),
    ],
)
def test_identifier_normalization_is_type_specific(
    identifier_type: AssetIdentifierType, raw: str, expected: str | None
) -> None:
    if expected is None:
        with pytest.raises(InvalidAssetIdentifier):
            normalize_identifier(identifier_type, raw)
    else:
        assert normalize_identifier(identifier_type, raw) == expected


@pytest.mark.parametrize(
    ("identifier_type", "raw"),
    [
        (AssetIdentifierType.HOSTNAME, "bad_label"),
        (AssetIdentifierType.FQDN, "singlelabel"),
        (AssetIdentifierType.IP_ADDRESS, "not-an-ip"),
        (AssetIdentifierType.SOURCE_ASSET_ID, "   "),
    ],
)
def test_invalid_identifiers_are_rejected(identifier_type: AssetIdentifierType, raw: str) -> None:
    with pytest.raises(InvalidAssetIdentifier):
        normalize_identifier(identifier_type, raw)


def test_http_create_accepts_only_manual_weak_identifiers() -> None:
    request = AssetCreateRequest.model_validate(
        {
            "display_name": "host one",
            "identifiers": [
                {"identifier_type": "HOSTNAME", "value": "host-01"},
                {"identifier_type": "IP_ADDRESS", "value": "192.0.2.1"},
            ],
        }
    )
    assert len(request.identifiers) == 2

    with pytest.raises(ValidationError):
        AssetCreateRequest.model_validate(
            {
                "display_name": "host one",
                "identifiers": [{"identifier_type": "SOURCE_ASSET_ID", "value": "scanner-1"}],
            }
        )
    with pytest.raises(ValidationError):
        AssetCreateRequest.model_validate({"display_name": "host one", "tenant_id": str(uuid4())})


def test_context_patch_requires_a_real_field_and_criticality_requires_trio() -> None:
    with pytest.raises(ValidationError):
        AssetContextUpdateRequest.model_validate({"expected_version": 1})
    with pytest.raises(ValidationError):
        AssetContextUpdateRequest.model_validate({"expected_version": 1, "display_name": None})
    assert (
        AssetContextUpdateRequest.model_validate(
            {"expected_version": 1, "environment": None}
        ).environment
        is None
    )

    unknown = AssetCriticalityRequest.model_validate(
        {
            "expected_version": 1,
            "confidentiality": None,
            "integrity": None,
            "availability": None,
        }
    )
    assert unknown.confidentiality is None
    with pytest.raises(ValidationError):
        AssetCriticalityRequest.model_validate(
            {"expected_version": 1, "confidentiality": 4, "integrity": 3}
        )


def _constraint_names(table: object) -> set[str]:
    return {item.name for item in table.constraints if item.name is not None}  # type: ignore[attr-defined]


def test_asset_models_publish_tenant_and_idempotency_constraints() -> None:
    assert {
        "pk_assets",
        "uq_assets_tenant_id_id",
        "ck_assets_criticality_trio",
        "ck_assets_archive_state",
    } <= _constraint_names(Asset.__table__)
    assert "fk_asset_identifiers_tenant_id_asset_id_assets" in _constraint_names(
        AssetIdentifier.__table__
    )
    assert {
        "uq_asset_ids_exact_legacy",
        "uq_asset_ids_exact_v2",
        "uq_asset_ids_strong_legacy",
        "uq_asset_ids_strong_v2",
    } <= {index.name for index in AssetIdentifier.__table__.indexes}
    assert AssetCommandReceipt.__table__.primary_key.columns.keys() == [
        "tenant_id",
        "correlation_id",
    ]
    event_constraints = _constraint_names(AssetEvent.__table__)
    assert "uq_asset_events_tenant_correlation_sequence" in event_constraints
    assert not any(name.endswith("tenant_correlation") for name in event_constraints)


def test_generated_identity_descriptors_are_not_unique() -> None:
    assert Asset.__table__.c.display_name_normalized.computed is not None
    assert Asset.__table__.c.criticality_level.computed is not None
    assert not Asset.__table__.c.display_name.unique
    assert not Asset.__table__.c.display_name_normalized.unique
