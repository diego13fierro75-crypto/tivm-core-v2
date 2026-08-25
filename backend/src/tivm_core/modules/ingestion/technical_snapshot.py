"""Construcción determinista del manifest técnico posterior al procesamiento."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.orm import Session

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.fingerprints import canonical_json_bytes, fingerprint_payload
from tivm_core.modules.ingestion.models import (
    ClassificationReview,
    ImportBatch,
    IngestionArtifact,
    ParserRun,
    ProfileRun,
    StagingIssue,
    StagingRecord,
    TechnicalSnapshot,
)
from tivm_core.modules.ingestion.service import (
    IngestionNotFound,
    InvalidBatchTransition,
    _require_transaction,
)
from tivm_core.modules.ingestion.states import IssueSeverity, ParserRunState, ProfileRunState
from tivm_core.modules.ingestion.tenant_mapping import (
    NORMALIZATION_DESCRIPTOR_SHA256,
    NORMALIZATION_KEY,
    NORMALIZATION_VERSION,
)
from tivm_core.modules.source_management.models import MappingVersion, TenantMappingVersion


def _manifest_hash(items: list[dict[str, object]]) -> bytes:
    return hashlib.sha256(canonical_json_bytes(items)).digest()


def create_technical_snapshot(
    session: Session,
    access: TenantAccessContext,
    *,
    batch: ImportBatch,
    artifact: IngestionArtifact,
    profile: ProfileRun,
    parser_run: ParserRun,
) -> TechnicalSnapshot:
    _require_transaction(session)
    if profile.state != ProfileRunState.SUCCEEDED or parser_run.state != ParserRunState.SUCCEEDED:
        raise InvalidBatchTransition("successful profile and parser runs are required")
    if profile.structural_signature_sha256 is None:
        raise InvalidBatchTransition("profile structural signature is unavailable")
    existing = session.scalar(
        sa.select(TechnicalSnapshot).where(
            TechnicalSnapshot.tenant_id == access.tenant_id,
            TechnicalSnapshot.batch_id == batch.id,
            TechnicalSnapshot.parser_run_id == parser_run.id,
        )
    )
    if existing is not None:
        return existing
    mapping_descriptor_sha256: bytes | None = None
    if parser_run.mapping_version_id is not None:
        mapping_descriptor_sha256 = session.scalar(
            sa.select(MappingVersion.descriptor_sha256).where(
                MappingVersion.id == parser_run.mapping_version_id
            )
        )
    elif parser_run.tenant_mapping_version_id is not None:
        mapping_descriptor_sha256 = session.scalar(
            sa.select(TenantMappingVersion.descriptor_sha256).where(
                TenantMappingVersion.tenant_id == access.tenant_id,
                TenantMappingVersion.id == parser_run.tenant_mapping_version_id,
            )
        )
    if mapping_descriptor_sha256 is None:
        raise IngestionNotFound("mapping descriptor not found")
    records = tuple(
        session.scalars(
            sa.select(StagingRecord)
            .where(
                StagingRecord.tenant_id == access.tenant_id,
                StagingRecord.batch_id == batch.id,
            )
            .order_by(StagingRecord.record_sequence, StagingRecord.id)
        )
    )
    record_sequence_by_id = {record.id: record.record_sequence for record in records}
    staging_manifest = _manifest_hash(
        [
            {
                "record_sequence": record.record_sequence,
                "raw_record_sha256": record.raw_record_sha256.hex(),
                "normalized_payload_sha256": fingerprint_payload(record.normalized_payload).hex(),
                "source_record_fingerprint": (
                    record.source_record_fingerprint.hex()
                    if record.source_record_fingerprint is not None
                    else None
                ),
                "validation_fingerprint": (
                    record.validation_fingerprint.hex()
                    if record.validation_fingerprint is not None
                    else None
                ),
                "validation_state": record.validation_state,
                "final_disposition": record.final_disposition,
            }
            for record in records
        ]
    )
    issues = tuple(
        session.scalars(
            sa.select(StagingIssue)
            .where(
                StagingIssue.tenant_id == access.tenant_id,
                StagingIssue.batch_id == batch.id,
            )
            .order_by(StagingIssue.occurred_at, StagingIssue.id)
        )
    )
    issue_manifest = _manifest_hash(
        [
            {
                "record_sequence": record_sequence_by_id.get(issue.staging_record_id),
                "phase": issue.phase,
                "code": issue.issue_code,
                "severity": issue.severity,
                "field_path": issue.field_path,
                "disposition_effect": issue.disposition_effect,
                "details_sha256": fingerprint_payload(issue.details).hex(),
            }
            for issue in issues
        ]
    )
    classification_reviews = tuple(
        session.scalars(
            sa.select(ClassificationReview)
            .where(
                ClassificationReview.tenant_id == access.tenant_id,
                ClassificationReview.batch_id == batch.id,
            )
            .order_by(ClassificationReview.source_definition_key)
        )
    )
    classification_review_manifest = _manifest_hash(
        [
            {
                "source_instance_id": str(review.source_instance_id),
                "source_definition_key": review.source_definition_key,
                "proposed_classification": review.proposed_classification,
                "final_classification": review.final_classification,
                "decided_by": (
                    str(review.decided_by_principal_id)
                    if review.decided_by_principal_id is not None
                    else None
                ),
                "decided_at": review.decided_at,
                "reason": review.decision_reason,
                "correlation_id": (
                    str(review.correlation_id) if review.correlation_id is not None else None
                ),
                "version_no": review.version_no,
            }
            for review in classification_reviews
        ]
    )
    warning_count = sum(issue.severity == IssueSeverity.WARNING for issue in issues)
    error_count = sum(issue.severity == IssueSeverity.ERROR for issue in issues)
    created_at = datetime.now(UTC)
    snapshot_payload: dict[str, object] = {
        "artifact_sha256": artifact.sha256.hex(),
        "profile_run_id": str(profile.id),
        "structural_signature_version": profile.structural_signature_version,
        "structural_signature_sha256": profile.structural_signature_sha256.hex(),
        "parser_run_id": str(parser_run.id),
        "parser_key": parser_run.parser_key,
        "parser_version": parser_run.parser_version,
        "mapping_version_id": (
            str(parser_run.mapping_version_id) if parser_run.mapping_version_id else None
        ),
        "tenant_mapping_version_id": (
            str(parser_run.tenant_mapping_version_id)
            if parser_run.tenant_mapping_version_id
            else None
        ),
        "mapping_descriptor_sha256": mapping_descriptor_sha256.hex(),
        "normalization_key": NORMALIZATION_KEY,
        "normalization_version": NORMALIZATION_VERSION,
        "normalization_descriptor_sha256": NORMALIZATION_DESCRIPTOR_SHA256.hex(),
        "normalized_schema_version": parser_run.normalized_schema_version,
        "staging_manifest_sha256": staging_manifest.hex(),
        "issue_manifest_sha256": issue_manifest.hex(),
        "classification_review_manifest_sha256": classification_review_manifest.hex(),
        "total_records": parser_run.total_records,
        "valid_records": parser_run.valid_records,
        "invalid_records": parser_run.invalid_records,
        "warning_count": warning_count,
        "error_count": error_count,
        "created_by_principal_id": str(access.principal_id),
        "created_at": created_at,
    }
    snapshot = TechnicalSnapshot(
        tenant_id=access.tenant_id,
        batch_id=batch.id,
        profile_run_id=profile.id,
        parser_run_id=parser_run.id,
        artifact_sha256=artifact.sha256,
        structural_signature_version=profile.structural_signature_version,
        structural_signature_sha256=profile.structural_signature_sha256,
        parser_key=parser_run.parser_key or "",
        parser_version=parser_run.parser_version or "",
        mapping_version_id=parser_run.mapping_version_id,
        tenant_mapping_version_id=parser_run.tenant_mapping_version_id,
        mapping_descriptor_sha256=mapping_descriptor_sha256,
        normalization_key=NORMALIZATION_KEY,
        normalization_version=NORMALIZATION_VERSION,
        normalization_descriptor_sha256=NORMALIZATION_DESCRIPTOR_SHA256,
        normalized_schema_version=parser_run.normalized_schema_version,
        staging_manifest_sha256=staging_manifest,
        issue_manifest_sha256=issue_manifest,
        total_records=parser_run.total_records,
        valid_records=parser_run.valid_records,
        invalid_records=parser_run.invalid_records,
        warning_count=warning_count,
        error_count=error_count,
        snapshot_sha256=fingerprint_payload(snapshot_payload),
        created_by_principal_id=access.principal_id,
        created_at=created_at,
    )
    session.add(snapshot)
    session.flush()
    return snapshot


def get_current_snapshot(
    session: Session, access: TenantAccessContext, batch_id: UUID
) -> TechnicalSnapshot:
    _require_transaction(session)
    snapshot = session.scalar(
        sa.select(TechnicalSnapshot).where(
            TechnicalSnapshot.tenant_id == access.tenant_id,
            TechnicalSnapshot.batch_id == batch_id,
            TechnicalSnapshot.state == "CURRENT",
        )
    )
    if snapshot is None:
        raise IngestionNotFound("technical snapshot not found")
    return snapshot
