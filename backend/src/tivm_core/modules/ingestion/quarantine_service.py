"""Lectura tenant-aware de unidades de importación no procesables."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.orm import Session

from tivm_core.modules.asset_identity.models import Asset
from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.models import (
    HistoricalComparisonRecord,
    ImportBatch,
    IngestionArtifact,
    StagingIssue,
    StagingRecord,
)
from tivm_core.modules.ingestion.service import IngestionNotFound, InvalidIngestionInput
from tivm_core.modules.source_management.models import SourceInstance, SourceSystem

MAX_PAGE_SIZE = 100
SORTS = {"received_desc", "received_asc", "source_asc", "status_asc", "reason_asc"}


@dataclass(frozen=True, slots=True)
class Page:
    items: tuple[Any, ...]
    next_cursor: str | None
    total: int


def _fingerprint(filters: dict[str, object]) -> str:
    value = json.dumps(filters, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(value.encode()).hexdigest()[:20]


def _encode(sort: str, fingerprint: str, value: object, item_id: UUID) -> str:
    payload = json.dumps(
        {
            "v": 1,
            "t": "import_record",
            "s": sort,
            "f": fingerprint,
            "k": value.isoformat() if isinstance(value, datetime) else str(value),
            "i": str(item_id),
        },
        separators=(",", ":"),
    )
    return base64.urlsafe_b64encode(payload.encode()).decode().rstrip("=")


def _decode(cursor: str, sort: str, fingerprint: str, date_sort: bool) -> tuple[object, UUID]:
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode()
        payload = json.loads(raw)
        if payload.get("v") != 1 or payload.get("t") != "import_record":
            raise ValueError
        if payload.get("s") != sort or payload.get("f") != fingerprint:
            raise ValueError
        value: object = datetime.fromisoformat(payload["k"]) if date_sort else payload["k"]
        return value, UUID(payload["i"])
    except (KeyError, TypeError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InvalidIngestionInput("invalid cursor") from exc


def _issue_value(column: Any) -> Any:
    return (
        sa.select(column)
        .where(
            StagingIssue.tenant_id == StagingRecord.tenant_id,
            StagingIssue.batch_id == StagingRecord.batch_id,
            StagingIssue.staging_record_id == StagingRecord.id,
        )
        .order_by(
            sa.case(
                (StagingIssue.severity == "ERROR", 1),
                (StagingIssue.severity == "WARNING", 2),
                else_=3,
            ),
            StagingIssue.occurred_at,
            StagingIssue.id,
        )
        .limit(1)
        .scalar_subquery()
    )


def _base(access: TenantAccessContext) -> sa.Select[Any]:
    issue_code = _issue_value(StagingIssue.issue_code).label("issue_code")
    return (
        sa.select(
            StagingRecord,
            issue_code,
            _issue_value(StagingIssue.severity).label("issue_severity"),
            _issue_value(StagingIssue.safe_message).label("issue_message"),
            _issue_value(StagingIssue.field_path).label("issue_field"),
            _issue_value(StagingIssue.details).label("issue_details"),
            ImportBatch.artifact_id,
            IngestionArtifact.original_filename,
            SourceInstance.id.label("source_instance_id"),
            SourceInstance.display_name.label("source_display_name"),
            SourceInstance.namespace.label("source_namespace"),
            SourceSystem.code.label("source_code"),
            Asset.display_name.label("asset_display_name"),
            Asset.asset_type.label("asset_type"),
        )
        .join(
            HistoricalComparisonRecord,
            sa.and_(
                HistoricalComparisonRecord.tenant_id == StagingRecord.tenant_id,
                HistoricalComparisonRecord.batch_id == StagingRecord.batch_id,
                HistoricalComparisonRecord.staging_record_id == StagingRecord.id,
                HistoricalComparisonRecord.result == "NOT_PROCESSABLE",
            ),
        )
        .join(
            ImportBatch,
            sa.and_(
                ImportBatch.tenant_id == StagingRecord.tenant_id,
                ImportBatch.id == StagingRecord.batch_id,
            ),
        )
        .join(
            IngestionArtifact,
            sa.and_(
                IngestionArtifact.tenant_id == StagingRecord.tenant_id,
                IngestionArtifact.id == ImportBatch.artifact_id,
            ),
        )
        .outerjoin(
            SourceInstance,
            sa.and_(
                SourceInstance.tenant_id == StagingRecord.tenant_id,
                SourceInstance.id == ImportBatch.source_instance_id,
            ),
        )
        .outerjoin(SourceSystem, SourceSystem.id == SourceInstance.source_system_id)
        .outerjoin(
            Asset,
            sa.and_(
                Asset.tenant_id == StagingRecord.tenant_id,
                Asset.id == StagingRecord.resolved_asset_id,
            ),
        )
        .where(StagingRecord.tenant_id == access.tenant_id)
    )


def _filtered(
    statement: sa.Select[Any],
    *,
    search: str | None,
    source: str | None,
    status: str | None,
    received_from: datetime | None,
    received_to: datetime | None,
    asset_resolved: bool | None,
    import_id: UUID | None,
    reason: str | None,
) -> sa.Select[Any]:
    if search:
        term = search.strip().lower()
        if term:
            pattern = f"%{term}%"
            statement = statement.where(
                sa.or_(
                    sa.func.lower(sa.func.coalesce(StagingRecord.source_record_id, "")).like(
                        pattern
                    ),
                    sa.func.lower(sa.func.coalesce(StagingRecord.source_occurrence_id, "")).like(
                        pattern
                    ),
                    sa.cast(StagingRecord.raw_locator, sa.String).ilike(pattern),
                    sa.cast(StagingRecord.normalized_payload, sa.String).ilike(pattern),
                    sa.func.lower(IngestionArtifact.original_filename).like(pattern),
                    sa.cast(StagingRecord.batch_id, sa.String).ilike(pattern),
                    sa.cast(ImportBatch.artifact_id, sa.String).ilike(pattern),
                    sa.func.lower(sa.func.coalesce(Asset.display_name, "")).like(pattern),
                )
            )
    if source:
        term = source.strip().lower()
        statement = statement.where(
            sa.or_(
                sa.func.lower(SourceSystem.code) == term,
                sa.func.lower(SourceInstance.display_name) == term,
                sa.func.lower(SourceInstance.namespace) == term,
            )
        )
    if status:
        value = status.strip().upper()
        statement = statement.where(
            sa.or_(
                StagingRecord.validation_state == value,
                StagingRecord.resolution_state == value,
                StagingRecord.publication_state == value,
                StagingRecord.final_disposition == value,
            )
        )
    if received_from:
        statement = statement.where(StagingRecord.created_at >= received_from)
    if received_to:
        statement = statement.where(StagingRecord.created_at <= received_to)
    if asset_resolved is not None:
        statement = statement.where(
            StagingRecord.resolved_asset_id.is_not(None)
            if asset_resolved
            else StagingRecord.resolved_asset_id.is_(None)
        )
    if import_id:
        statement = statement.where(StagingRecord.batch_id == import_id)
    if reason:
        statement = statement.where(_issue_value(StagingIssue.issue_code) == reason.strip())
    return statement


def list_records(
    session: Session,
    access: TenantAccessContext,
    *,
    search: str | None = None,
    source: str | None = None,
    status: str | None = None,
    received_from: datetime | None = None,
    received_to: datetime | None = None,
    asset_resolved: bool | None = None,
    import_id: UUID | None = None,
    reason: str | None = None,
    sort: str = "received_desc",
    cursor: str | None = None,
    limit: int = 50,
) -> Page:
    if sort not in SORTS or not 1 <= limit <= MAX_PAGE_SIZE:
        raise InvalidIngestionInput("invalid quarantine query")
    values = dict(
        search=search,
        source=source,
        status=status,
        received_from=received_from,
        received_to=received_to,
        asset_resolved=asset_resolved,
        import_id=import_id,
        reason=reason,
        sort=sort,
    )
    fingerprint = _fingerprint(values)
    statement = _filtered(
        _base(access),
        search=search,
        source=source,
        status=status,
        received_from=received_from,
        received_to=received_to,
        asset_resolved=asset_resolved,
        import_id=import_id,
        reason=reason,
    )
    total = int(
        session.scalar(sa.select(sa.func.count()).select_from(statement.order_by(None).subquery()))
        or 0
    )
    descending = sort == "received_desc"
    if sort.startswith("received_"):
        sort_column: Any = StagingRecord.created_at
    elif sort == "source_asc":
        sort_column = sa.func.lower(sa.func.coalesce(SourceSystem.code, ""))
    elif sort == "status_asc":
        sort_column = StagingRecord.publication_state
    else:
        sort_column = sa.func.lower(sa.func.coalesce(_issue_value(StagingIssue.issue_code), ""))
    if cursor:
        value, item_id = _decode(cursor, sort, fingerprint, sort.startswith("received_"))
        comparison = sort_column < value if descending else sort_column > value
        statement = statement.where(
            sa.or_(comparison, sa.and_(sort_column == value, StagingRecord.id > item_id))
        )
    ordering = sort_column.desc() if descending else sort_column.asc()
    rows = tuple(session.execute(statement.order_by(ordering, StagingRecord.id).limit(limit + 1)))
    items = rows[:limit]
    next_cursor = None
    if len(rows) > limit and items:
        last = items[-1]
        key = (
            last.StagingRecord.created_at
            if sort.startswith("received_")
            else (last.source_code or "").lower()
            if sort == "source_asc"
            else last.StagingRecord.publication_state
            if sort == "status_asc"
            else (last.issue_code or "").lower()
        )
        next_cursor = _encode(sort, fingerprint, key, last.StagingRecord.id)
    return Page(items, next_cursor, total)


def get_record(session: Session, access: TenantAccessContext, record_id: UUID) -> Any:
    row = session.execute(_base(access).where(StagingRecord.id == record_id)).one_or_none()
    if row is None:
        raise IngestionNotFound("quarantine record not found")
    return row
