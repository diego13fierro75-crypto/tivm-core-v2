"""Orquestador transaccional de Snapshot OpenVAS CSV finalizado."""

from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.orm import Session

from tivm_core.modules.asset_identity.service import resolve_openvas_contextual_ip
from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.csv_dispatch import CsvSourceContext, run_csv_dry_run
from tivm_core.modules.ingestion.models import StagingIssue
from tivm_core.modules.ingestion.openvas_models import (
    OpenvasObservationLineage,
    OpenvasPublication,
)
from tivm_core.modules.ingestion.openvas_persistence import (
    AuthenticatedOpenvasContext,
    OpenvasPersistenceSummary,
    _verify_context,
)
from tivm_core.modules.ingestion.universal_models import (
    StagingCanonicalObservation,
    StagingClassificationMaterialization,
    TechnicalSnapshotV2,
    TechnicalSnapshotV2RecordMember,
)
from tivm_core.modules.vulnerability_management.openvas_service import publish_openvas_domain_row


class OpenvasPublicationError(RuntimeError):
    """Error de publicación estable y sin detalles del artifact."""


@dataclass(frozen=True, slots=True)
class OpenvasPublishedRow:
    staging_record_id: UUID
    asset_id: UUID
    finding_id: UUID
    observation_id: UUID
    classification: str
    finding_type: str
    replay_state: str


@dataclass(frozen=True, slots=True)
class OpenvasPublicationResult:
    publication: OpenvasPublication
    rows: tuple[OpenvasPublishedRow, ...]
    issue_counts: dict[str, int]
    same_snapshot_replay: bool


def _ip_and_hostname(row: object) -> tuple[str | None, str | None]:
    ip = None
    hostname = None
    for selector in row.asset_selectors:
        if selector.field.state != "PRESENT":
            continue
        if selector.identifier_type == "IP_ADDRESS":
            ip = str(selector.field.normalized)
        elif selector.identifier_type == "SOURCE_HOSTNAME":
            hostname = str(selector.field.normalized)
    return ip, hostname


def _reported_decision(replay: str, first_received_at: datetime, batch_created_at: datetime) -> str:
    """Decisión mostrada por Reportes: NEW sobre un Finding previo es REOBSERVED."""
    return "REOBSERVED" if replay == "NEW" and first_received_at < batch_created_at else replay


@dataclass(frozen=True, slots=True)
class OpenvasLineageDecision:
    staging_record_id: UUID
    batch_id: UUID
    decision: str


def get_observation_lineage_decisions(
    session: Session, access: TenantAccessContext, observation_id: UUID
) -> tuple[OpenvasLineageDecision, ...]:
    """Decisión server-side de cada lineage de la Observation, en orden determinista."""
    from tivm_core.modules.ingestion.models import ImportBatch
    from tivm_core.modules.vulnerability_management.models import Finding, Observation

    rows = session.execute(
        sa.select(
            OpenvasObservationLineage.staging_record_id,
            TechnicalSnapshotV2.batch_id,
            OpenvasObservationLineage.replay_state,
            Finding.first_received_at,
            ImportBatch.created_at,
        )
        .join(
            Observation,
            sa.and_(
                Observation.tenant_id == OpenvasObservationLineage.tenant_id,
                Observation.id == OpenvasObservationLineage.observation_id,
            ),
        )
        .join(
            Finding,
            sa.and_(
                Finding.tenant_id == Observation.tenant_id,
                Finding.id == Observation.finding_id,
            ),
        )
        .join(
            TechnicalSnapshotV2,
            sa.and_(
                TechnicalSnapshotV2.tenant_id == OpenvasObservationLineage.tenant_id,
                TechnicalSnapshotV2.id == OpenvasObservationLineage.snapshot_id,
            ),
        )
        .join(
            ImportBatch,
            sa.and_(
                ImportBatch.tenant_id == TechnicalSnapshotV2.tenant_id,
                ImportBatch.id == TechnicalSnapshotV2.batch_id,
            ),
        )
        .where(
            OpenvasObservationLineage.tenant_id == access.tenant_id,
            OpenvasObservationLineage.observation_id == observation_id,
        )
        .order_by(OpenvasObservationLineage.created_at, OpenvasObservationLineage.staging_record_id)
    ).all()
    return tuple(
        OpenvasLineageDecision(
            staging_id, batch_id, _reported_decision(replay, first_received_at, batch_created_at)
        )
        for staging_id, batch_id, replay, first_received_at, batch_created_at in rows
    )


def _published_rows(
    session: Session, access: TenantAccessContext, snapshot_id: UUID, batch_created_at: datetime
) -> tuple[OpenvasPublishedRow, ...]:
    from tivm_core.modules.vulnerability_management.models import Finding, Observation

    rows = session.execute(
        sa.select(
            OpenvasObservationLineage.staging_record_id,
            Observation.asset_id,
            Observation.finding_id,
            Observation.id,
            OpenvasObservationLineage.published_classification,
            Finding.finding_type,
            OpenvasObservationLineage.replay_state,
            Finding.first_received_at,
        )
        .join(
            Observation,
            sa.and_(
                Observation.tenant_id == OpenvasObservationLineage.tenant_id,
                Observation.id == OpenvasObservationLineage.observation_id,
            ),
        )
        .join(
            Finding,
            sa.and_(
                Finding.tenant_id == Observation.tenant_id,
                Finding.id == Observation.finding_id,
            ),
        )
        .where(
            OpenvasObservationLineage.tenant_id == access.tenant_id,
            OpenvasObservationLineage.snapshot_id == snapshot_id,
        )
        .order_by(OpenvasObservationLineage.staging_record_id)
    ).all()
    return tuple(
        OpenvasPublishedRow(
            staging_id,
            asset_id,
            finding_id,
            observation_id,
            kind,
            finding_type,
            _reported_decision(replay, first_received_at, batch_created_at),
        )
        for (
            staging_id,
            asset_id,
            finding_id,
            observation_id,
            kind,
            finding_type,
            replay,
            first_received_at,
        ) in rows
    )


def get_openvas_publication(
    session: Session, access: TenantAccessContext, snapshot_id: UUID
) -> OpenvasPublicationResult | None:
    publication = session.scalar(
        sa.select(OpenvasPublication).where(
            OpenvasPublication.tenant_id == access.tenant_id,
            OpenvasPublication.snapshot_id == snapshot_id,
        )
    )
    if publication is None:
        return None
    from tivm_core.modules.ingestion.models import ImportBatch

    batch_created_at = session.scalar(
        sa.select(ImportBatch.created_at).where(
            ImportBatch.tenant_id == access.tenant_id,
            ImportBatch.id == publication.batch_id,
        )
    )
    if batch_created_at is None:
        raise OpenvasPublicationError("OpenVAS publication batch unavailable")
    issue_counts = dict(
        session.execute(
            sa.select(StagingIssue.issue_code, sa.func.count())
            .where(
                StagingIssue.tenant_id == access.tenant_id,
                StagingIssue.batch_id == publication.batch_id,
            )
            .group_by(StagingIssue.issue_code)
        ).all()
    )
    return OpenvasPublicationResult(
        publication,
        _published_rows(session, access, snapshot_id, batch_created_at),
        issue_counts,
        False,
    )


def publish_openvas_snapshot(
    session: Session,
    *,
    artifact_bytes: bytes,
    auth: AuthenticatedOpenvasContext,
    persisted: OpenvasPersistenceSummary,
    failure_hook: object = None,
) -> OpenvasPublicationResult:
    """Publica o revierte íntegramente el Snapshot; el llamador controla el commit."""
    if not session.in_transaction():
        raise RuntimeError("OpenVAS publication requires an active transaction")
    if persisted.tenant_id != auth.access.tenant_id:
        raise OpenvasPublicationError("OpenVAS tenant mismatch")
    session.execute(
        sa.text("SELECT pg_advisory_xact_lock(hashtextextended(:key,0))"),
        {"key": (f"openvas-publish-snapshot:{auth.access.tenant_id}:{persisted.snapshot_id}")},
    )
    snapshot = session.scalar(
        sa.select(TechnicalSnapshotV2).where(
            TechnicalSnapshotV2.tenant_id == auth.access.tenant_id,
            TechnicalSnapshotV2.id == persisted.snapshot_id,
        )
    )
    if (
        snapshot is None
        or snapshot.state != "FINALIZED"
        or snapshot.batch_id != persisted.batch_id
        or snapshot.manifest_key != "OPENVAS_CSV_V1"
        or snapshot.manifest_version != 1
        or snapshot.total_records != persisted.canonical_records
    ):
        raise OpenvasPublicationError("OpenVAS snapshot is not finalized")
    _verify_context(
        session,
        auth,
        source_instance_id=_snapshot_source_instance(session, snapshot),
        source_namespace=_snapshot_namespace(session, snapshot),
    )
    existing = get_openvas_publication(session, auth.access, snapshot.id)
    if existing is not None:
        return OpenvasPublicationResult(
            existing.publication, existing.rows, existing.issue_counts, True
        )
    dispatch = run_csv_dry_run(
        artifact_bytes,
        source_context=CsvSourceContext(
            _snapshot_source_instance(session, snapshot), _snapshot_namespace(session, snapshot)
        ),
    )
    if (
        dispatch.recognition.status != "MATCHED"
        or dispatch.recognition.contract_key != "OPENVAS_CSV_V1"
        or dispatch.validation_status != "ACCEPTED"
        or dispatch.canonical_records is None
        or len(dispatch.canonical_records) != snapshot.total_records
        or hashlib.sha256(artifact_bytes).digest() != persisted.artifact_sha256
    ):
        raise OpenvasPublicationError("OpenVAS artifact validation failed")
    canonical_rows = tuple(
        session.scalars(
            sa.select(StagingCanonicalObservation)
            .where(
                StagingCanonicalObservation.tenant_id == auth.access.tenant_id,
                StagingCanonicalObservation.batch_id == persisted.batch_id,
            )
            .order_by(StagingCanonicalObservation.staging_record_id)
        )
    )
    if len(canonical_rows) != snapshot.total_records:
        raise OpenvasPublicationError("OpenVAS canonical set is incomplete")
    by_envelope = {item.canonical_envelope_sha256: item for item in canonical_rows}
    if len(by_envelope) != len(canonical_rows):
        raise OpenvasPublicationError("OpenVAS canonical set has duplicate envelopes")
    membership_count = session.scalar(
        sa.select(sa.func.count())
        .select_from(TechnicalSnapshotV2RecordMember)
        .where(
            TechnicalSnapshotV2RecordMember.tenant_id == auth.access.tenant_id,
            TechnicalSnapshotV2RecordMember.snapshot_id == snapshot.id,
        )
    )
    if membership_count != snapshot.total_records:
        raise OpenvasPublicationError("OpenVAS Snapshot membership is incomplete")
    materialized_count = session.scalar(
        sa.select(sa.func.count())
        .select_from(StagingClassificationMaterialization)
        .where(
            StagingClassificationMaterialization.tenant_id == auth.access.tenant_id,
            StagingClassificationMaterialization.batch_id == persisted.batch_id,
            StagingClassificationMaterialization.evaluation_result == "NOT_EVALUATED",
        )
    )
    if materialized_count != snapshot.total_records:
        raise OpenvasPublicationError("OpenVAS classification foundation changed")
    work = []
    for row in dispatch.canonical_records:
        canonical = by_envelope.get(hashlib.sha256(row.canonical_bytes()).digest())
        if canonical is None or canonical.processability_state != row.processability.state:
            raise OpenvasPublicationError("OpenVAS canonical row mismatch")
        ip, hostname = _ip_and_hostname(row)
        work.append((ip, hostname, row, canonical))
    work.sort(
        key=lambda item: (
            item[0] or "",
            item[3].source_occurrence_identity_sha256 or b"",
            item[3].staging_record_id.bytes,
        )
    )
    counts: Counter[str] = Counter()
    for ip, hostname, row, canonical in work:
        if row.processability.state != "PROCESSABLE":
            counts["not_published"] += 1
            continue
        if ip is None:
            # Defensa en profundidad: una fila procesable sin IP contextual no puede
            # proyectarse; se revierte toda la publicación en lugar de descartarla.
            raise OpenvasPublicationError("OpenVAS processable row has no contextual IP")
        asset, created_asset = resolve_openvas_contextual_ip(
            session,
            auth.access,
            source_instance_id=canonical.source_instance_id,
            source_namespace=canonical.source_namespace,
            canonical_ip=ip,
            hostname=hostname,
        )
        counts["assets_created" if created_asset else "assets_reused"] += 1
        domain = publish_openvas_domain_row(
            session,
            auth.access,
            row=row,
            canonical=canonical,
            asset_id=asset.id,
            snapshot_id=snapshot.id,
            batch_id=persisted.batch_id,
            artifact_id=persisted.artifact_id,
        )
        counts["definitions_created" if domain.definition_created else "definitions_reused"] += 1
        counts["findings_created" if domain.finding_created else "findings_reused"] += 1
        counts["observations_created" if domain.observation_created else "observations_reused"] += 1
        counts["actionable" if row.cve_ids else "informational"] += 1
        if not domain.observation_created and not domain.evidence_variant:
            counts["duplicate"] += 1
        session.add(
            OpenvasObservationLineage(
                tenant_id=auth.access.tenant_id,
                snapshot_id=snapshot.id,
                staging_record_id=canonical.staging_record_id,
                observation_id=domain.observation_id,
                published_classification="ACTIONABLE" if row.cve_ids else "INFORMATIONAL",
                replay_state=(
                    "NEW"
                    if domain.observation_created
                    else "EVIDENCE_VARIANT"
                    if domain.evidence_variant
                    else "DUPLICATE"
                ),
            )
        )
        session.flush()
        if callable(failure_hook):
            failure_hook("after_published_row")
    publication = OpenvasPublication(
        tenant_id=auth.access.tenant_id,
        snapshot_id=snapshot.id,
        batch_id=persisted.batch_id,
        state="PUBLISHED",
        created_by_principal_id=auth.access.principal_id,
        actionable_count=counts["actionable"],
        informational_count=counts["informational"],
        assets_created=counts["assets_created"],
        assets_reused=counts["assets_reused"],
        definitions_created=counts["definitions_created"],
        definitions_reused=counts["definitions_reused"],
        findings_created=counts["findings_created"],
        findings_reused=counts["findings_reused"],
        observations_created=counts["observations_created"],
        observations_reused=counts["observations_reused"],
        duplicate_count=counts["duplicate"],
        not_published_count=counts["not_published"],
    )
    session.add(publication)
    session.flush()
    result = get_openvas_publication(session, auth.access, snapshot.id)
    assert result is not None
    return result


def _snapshot_source_instance(session: Session, snapshot: TechnicalSnapshotV2) -> UUID:
    from tivm_core.modules.ingestion.models import ImportBatch

    value = session.scalar(
        sa.select(ImportBatch.source_instance_id).where(
            ImportBatch.tenant_id == snapshot.tenant_id,
            ImportBatch.id == snapshot.batch_id,
        )
    )
    if value is None:
        raise OpenvasPublicationError("OpenVAS source instance unavailable")
    return value


def _snapshot_namespace(session: Session, snapshot: TechnicalSnapshotV2) -> str:
    from tivm_core.modules.source_management.models import SourceInstance

    value = session.scalar(
        sa.select(SourceInstance.namespace).where(
            SourceInstance.tenant_id == snapshot.tenant_id,
            SourceInstance.id == _snapshot_source_instance(session, snapshot),
        )
    )
    if value is None:
        raise OpenvasPublicationError("OpenVAS source namespace unavailable")
    return value
