"""Contratos unitarios y guardrails de Source/Ingestion I0."""

import inspect
from pathlib import Path
from uuid import uuid4

import pytest
import sqlalchemy as sa

from tivm_core.modules.asset_identity.models import Asset
from tivm_core.modules.ingestion.fingerprints import fingerprint_payload, require_sha256
from tivm_core.modules.ingestion.models import (
    CommandReceipt,
    ImportBatch,
    IngestionArtifact,
    IngestionEvent,
    ParserRun,
    ProfileField,
    ProfileRun,
    StagingIssue,
    StagingRecord,
)
from tivm_core.modules.ingestion.service import (
    CorrelationConflict,
    InvalidIngestionInput,
    register_command_receipt,
    sanitize_original_filename,
    validate_storage_reference,
)
from tivm_core.modules.ingestion.states import (
    ALLOWED_BATCH_TRANSITIONS,
    TERMINAL_BATCH_STATES,
    BatchState,
    FinalDisposition,
)
from tivm_core.modules.source_management.models import (
    MappingVersion,
    SourceContract,
    SourceInstance,
    SourceSystem,
)
from tivm_core.modules.vulnerability_management.models import Vulnerability

ROOT = Path(__file__).resolve().parents[1]


def test_ingestion_registers_exact_thirteen_domain_tables() -> None:
    assert Asset.__table__.fullname == "asset.assets"
    assert Vulnerability.__table__.fullname == "knowledge.vulnerabilities"
    assert {
        SourceSystem.__table__.fullname,
        SourceContract.__table__.fullname,
        SourceInstance.__table__.fullname,
        MappingVersion.__table__.fullname,
        IngestionArtifact.__table__.fullname,
        ImportBatch.__table__.fullname,
        StagingRecord.__table__.fullname,
        StagingIssue.__table__.fullname,
        CommandReceipt.__table__.fullname,
        IngestionEvent.__table__.fullname,
        ParserRun.__table__.fullname,
        ProfileRun.__table__.fullname,
        ProfileField.__table__.fullname,
    } == {
        "source.source_systems",
        "source.source_contracts",
        "source.source_instances",
        "source.mapping_versions",
        "ingestion.ingestion_artifacts",
        "ingestion.import_batches",
        "ingestion.staging_records",
        "ingestion.staging_issues",
        "ingestion.command_receipts",
        "ingestion.events",
        "ingestion.parser_runs",
        "ingestion.profile_runs",
        "ingestion.profile_fields",
    }


def test_batch_states_are_closed_and_terminal_states_have_no_transition() -> None:
    assert set(ALLOWED_BATCH_TRANSITIONS) == set(BatchState)
    assert {
        BatchState.COMPLETED,
        BatchState.COMPLETED_WITH_QUARANTINE,
        BatchState.FAILED_BEFORE_PUBLISH,
        BatchState.CANCELLED_BEFORE_PUBLISH,
    } == TERMINAL_BATCH_STATES
    assert all(ALLOWED_BATCH_TRANSITIONS[state] == frozenset() for state in TERMINAL_BATCH_STATES)


def test_staging_record_constraints_require_object_payload_and_disposition_pair() -> None:
    checks = {
        constraint.name: " ".join(str(constraint.sqltext).split())
        for constraint in StagingRecord.__table__.constraints
        if isinstance(constraint, sa.CheckConstraint)
    }
    assert checks["ck_staging_records_normalized_payload_object"] == (
        "jsonb_typeof(normalized_payload)='object'"
    )
    assert checks["ck_staging_records_raw_locator_object"] == "jsonb_typeof(raw_locator)='object'"
    assert "disposed_at" in checks["ck_staging_records_disposition_timestamp_pair"]
    assert set(FinalDisposition) == {
        FinalDisposition.PUBLISHED,
        FinalDisposition.DUPLICATE,
        FinalDisposition.REJECTED,
        FinalDisposition.UNRESOLVED_ASSET,
        FinalDisposition.AMBIGUOUS_ASSET,
        FinalDisposition.CONFLICT,
        FinalDisposition.QUARANTINED,
        FinalDisposition.CANCELLED,
    }


def test_fingerprints_are_canonical_and_exactly_sha256() -> None:
    assert fingerprint_payload({"b": 2, "a": 1}) == fingerprint_payload({"a": 1, "b": 2})
    digest = fingerprint_payload({"record": 1})
    assert len(digest) == 32 and require_sha256(digest, field_name="digest") == digest
    with pytest.raises(ValueError, match="32 bytes"):
        require_sha256(b"short", field_name="digest")


@pytest.mark.parametrize(
    ("supplied", "expected"),
    [
        ("report.csv", "report.csv"),
        ("../../etc/passwd", "passwd"),
        (r"C:\\fakepath\\report.json", "report.json"),
    ],
)
def test_filename_is_sanitized_as_metadata_not_used_as_path(supplied: str, expected: str) -> None:
    assert sanitize_original_filename(supplied) == expected


@pytest.mark.parametrize("value", ["", "..", "/tmp/blob", "bucket/../secret"])
def test_storage_reference_must_be_opaque(value: str) -> None:
    with pytest.raises(InvalidIngestionInput):
        validate_storage_reference(value)


class _ReceiptSession:
    def __init__(self) -> None:
        self.receipt: CommandReceipt | None = None

    def in_transaction(self) -> bool:
        return True

    def get(
        self, _model: type[CommandReceipt], _key: tuple[object, object]
    ) -> CommandReceipt | None:
        return self.receipt

    def add(self, receipt: CommandReceipt) -> None:
        self.receipt = receipt

    def flush(self) -> None:
        return None


class _Access:
    tenant_id = uuid4()


def test_receipt_exact_replay_and_correlation_conflict() -> None:
    session = _ReceiptSession()
    correlation_id = uuid4()
    fingerprint = fingerprint_payload({"batch": "one"})
    kwargs = {
        "correlation_id": correlation_id,
        "command_type": "REGISTER_ARTIFACT",
        "request_fingerprint": fingerprint,
        "result_type": "ARTIFACT",
        "result_status": "REGISTERED",
        "result_id": uuid4(),
    }
    first, replay = register_command_receipt(session, _Access(), **kwargs)  # type: ignore[arg-type]
    second, replay_again = register_command_receipt(session, _Access(), **kwargs)  # type: ignore[arg-type]
    assert replay is False and replay_again is True and second is first
    with pytest.raises(CorrelationConflict):
        register_command_receipt(  # type: ignore[arg-type]
            session,
            _Access(),
            **{**kwargs, "request_fingerprint": fingerprint_payload({"batch": "other"})},
        )


def test_services_have_no_session_engine_commit_or_cross_domain_dml() -> None:
    files = [
        ROOT / "src/tivm_core/modules/source_management/service.py",
        ROOT / "src/tivm_core/modules/ingestion/service.py",
        ROOT / "src/tivm_core/modules/ingestion/parser_runs.py",
        ROOT / "src/tivm_core/modules/ingestion/validation_service.py",
    ]
    forbidden = ("SessionLocal", "create_engine", ".commit(", "publish_observation")
    source = "\n".join(path.read_text(encoding="utf-8") for path in files)
    assert all(token not in source for token in forbidden)
    assert "asset.assets" not in source
    assert "finding.findings" not in source
    assert "detection.observations" not in source
    assert "knowledge.vulnerabilities" not in source
    assert "APIRouter" not in source
    assert "UploadFile" not in source and "multipart" not in source.lower()
    assert "commit" not in inspect.getsource(register_command_receipt).lower()
