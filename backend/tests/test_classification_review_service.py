"""Pruebas unitarias de la resolución agrupada de clasificación."""

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.classification_review_service import (
    _validate_final_classification,
    resolve_classification_review,
)
from tivm_core.modules.ingestion.fingerprints import fingerprint_payload


def _presence(value: str | None) -> dict[str, object]:
    return {"state": "PRESENT", "value": value} if value else {"state": "ABSENT"}


def _record(
    definition: str,
    occurrence: str,
    severity: str | None,
    normalized_severity: str | None = None,
):
    payload = {
        "plugin_id": _presence(definition),
        "reported_title": _presence("Definición agrupada"),
        "reported_severity": _presence(severity),
        "normalized_technical_severity_candidate": normalized_severity,
        "source_occurrence_id": _presence(occurrence),
        "evidence_payload": {"state": "PRESENT", "value": {"retained": occurrence}},
    }
    return SimpleNamespace(
        normalized_payload=payload,
        validation_fingerprint=fingerprint_payload(payload),
        updated_at=datetime(2026, 1, 1, tzinfo=UTC),
        version_no=1,
        raw_record_sha256=fingerprint_payload({"raw": occurrence}),
    )


def test_actionable_group_validates_every_matching_record_without_mutating_evidence() -> None:
    records = tuple(
        _record("DEFINITION-A", f"occurrence-{index}", "Bajo", "LOW") for index in range(3)
    )
    unrelated = _record("DEFINITION-B", "unrelated", "Alto", "HIGH")
    all_records = (*records, unrelated)
    originals = [
        (
            record.normalized_payload["reported_severity"],
            record.normalized_payload["evidence_payload"],
            record.raw_record_sha256,
        )
        for record in all_records
    ]
    matched = _validate_final_classification(
        all_records,
        source_definition_key="DEFINITION-A",
        final_classification="ACTIONABLE",
    )

    assert matched == 3
    for index, record in enumerate(records):
        assert record.normalized_payload["normalized_technical_severity_candidate"] == "LOW"
        assert record.normalized_payload["reported_severity"] == originals[index][0]
        assert record.normalized_payload["evidence_payload"] == originals[index][1]
        assert record.raw_record_sha256 == originals[index][2]
        assert record.version_no == 1
    assert unrelated.normalized_payload == {
        "plugin_id": _presence("DEFINITION-B"),
        "reported_title": _presence("Definición agrupada"),
        "reported_severity": _presence("Alto"),
        "normalized_technical_severity_candidate": "HIGH",
        "source_occurrence_id": _presence("unrelated"),
        "evidence_payload": {"state": "PRESENT", "value": {"retained": "unrelated"}},
    }
    assert unrelated.version_no == 1


def test_final_classification_handles_informational_absent_and_unknown_severity() -> None:
    informational = _record("INFO", "info", "Bajo", "LOW")
    absent = _record("ABSENT", "absent", None)
    unknown = _record("UNKNOWN", "unknown", "Sin equivalencia")

    assert (
        _validate_final_classification(
            (informational,),
            source_definition_key="INFO",
            final_classification="INFORMATIONAL",
        )
        == 1
    )
    assert (
        _validate_final_classification(
            (absent,),
            source_definition_key="ABSENT",
            final_classification="ACTIONABLE",
        )
        == 1
    )
    assert (
        _validate_final_classification(
            (unknown,),
            source_definition_key="UNKNOWN",
            final_classification="ACTIONABLE",
        )
        == 1
    )
    assert informational.normalized_payload["normalized_technical_severity_candidate"] == "LOW"
    assert absent.normalized_payload["normalized_technical_severity_candidate"] is None
    assert unknown.normalized_payload["normalized_technical_severity_candidate"] is None


def test_resolution_replay_returns_persisted_result_without_mutating_records(monkeypatch) -> None:
    tenant_id = uuid4()
    principal_id = uuid4()
    import_id = uuid4()
    review_id = uuid4()
    correlation_id = uuid4()
    record = _record("DEFINITION-A", "occurrence", "Bajo")
    review = SimpleNamespace(
        id=review_id,
        batch_id=import_id,
        source_instance_id=uuid4(),
        source_definition_key="DEFINITION-A",
        source_definition_name="Definición agrupada",
        proposed_classification="REVIEW_REQUIRED",
        final_classification="ACTIONABLE",
        decided_by_principal_id=principal_id,
        decided_at=datetime.now(UTC),
        decision_reason="Decisión ya persistida",
        correlation_id=correlation_id,
        version_no=2,
    )
    replayed_batch = SimpleNamespace(id=import_id)
    session = Mock()
    session.in_transaction.return_value = True
    session.scalar.return_value = review
    monkeypatch.setattr(
        "tivm_core.modules.ingestion.classification_review_service.lock_command_correlation",
        Mock(),
    )
    monkeypatch.setattr(
        "tivm_core.modules.ingestion.classification_review_service.replay_command_batch",
        Mock(return_value=replayed_batch),
    )
    monkeypatch.setattr(
        "tivm_core.modules.ingestion.classification_review_service._records",
        Mock(return_value=(record,)),
    )
    monkeypatch.setattr(
        "tivm_core.modules.ingestion.classification_review_service.pending_review_count",
        Mock(return_value=0),
    )
    access = TenantAccessContext(
        principal_id=principal_id,
        tenant_id=tenant_id,
        tenant_slug="test",
        tenant_display_name="Test",
        membership_id=uuid4(),
        authorization_version=1,
        capability_codes=frozenset(),
    )
    original_payload = dict(record.normalized_payload)
    original_version = record.version_no

    result = resolve_classification_review(
        session,
        access,
        import_id=import_id,
        review_id=review_id,
        final_classification="ACTIONABLE",
        reason="Decisión ya persistida",
        expected_batch_version=10,
        expected_review_version=1,
        correlation_id=correlation_id,
    )

    assert result.replay is True
    assert result.review.final_classification == "ACTIONABLE"
    assert result.pending_count == 0
    assert record.normalized_payload == original_payload
    assert record.version_no == original_version
