"""API tenant-scoped de activos canónicos HOST."""

from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from tivm_core.db.session import get_db_session
from tivm_core.modules.asset_identity import service
from tivm_core.modules.asset_identity.http_models import (
    AssetContextUpdateRequest,
    AssetCreateRequest,
    AssetCriticalityRequest,
    AssetExposureResponse,
    AssetIdentifierResponse,
    AssetImportResponse,
    AssetLifecycleRequest,
    AssetListResponse,
    AssetRecentObservationResponse,
    AssetResponse,
    AssetSourceResponse,
)
from tivm_core.modules.asset_identity.models import (
    AssetIdentifierType,
    AssetStatus,
    AssetType,
)
from tivm_core.modules.iam.http_auth import NO_STORE_HEADERS
from tivm_core.modules.iam.http_tenants import require_capability
from tivm_core.modules.iam.tenant_access import TenantAccessContext

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}/assets", tags=["assets"])
DatabaseSession = Annotated[Session, Depends(get_db_session, scope="function")]
CorrelationId = Annotated[UUID, Header(alias="X-Correlation-ID")]
ReadAccess = Annotated[TenantAccessContext, Depends(require_capability("assets.read"))]
ManageAccess = Annotated[TenantAccessContext, Depends(require_capability("assets.manage"))]
ClassifyAccess = Annotated[TenantAccessContext, Depends(require_capability("assets.classify"))]


def _error(exc: service.AssetServiceError) -> HTTPException:
    if isinstance(exc, service.AssetNotFound):
        return HTTPException(status_code=404, detail="Not found", headers=NO_STORE_HEADERS)
    if isinstance(exc, service.InvalidAssetInput):
        return HTTPException(status_code=422, detail="Invalid request", headers=NO_STORE_HEADERS)
    return HTTPException(status_code=409, detail="Conflict", headers=NO_STORE_HEADERS)


def _asset_response(
    db: Session,
    access: TenantAccessContext,
    asset: Any,
    *,
    include_identifiers: bool,
    metrics: service.AssetMetrics | None = None,
) -> AssetResponse:
    identifiers = service.list_identifiers(db, access, asset.id) if include_identifiers else ()
    metrics = metrics or (
        service.asset_metrics(db, access, asset.id)
        if include_identifiers
        else service.AssetMetrics()
    )
    return AssetResponse(
        id=asset.id,
        asset_type=asset.asset_type,
        display_name=asset.display_name,
        environment=asset.environment,
        location=asset.location,
        status=asset.status,
        confidentiality=asset.confidentiality,
        integrity=asset.integrity,
        availability=asset.availability,
        criticality_level=asset.criticality_level,
        created_at=asset.created_at,
        updated_at=asset.updated_at,
        archived_at=asset.archived_at,
        archive_reason=asset.archive_reason,
        version_no=asset.version_no,
        identifiers=tuple(
            AssetIdentifierResponse(
                id=item.id,
                identifier_type=item.identifier_type,
                source_system=item.source_system,
                raw_value=item.raw_value,
                normalized_value=item.normalized_value,
                first_observed_at=item.first_observed_at,
                last_observed_at=item.last_observed_at,
                status=item.status,
            )
            for item in identifiers
        ),
        actionable_count=metrics.actionable_count,
        informational_count=metrics.informational_count,
        observation_count=metrics.observation_count,
        first_observed_at=metrics.first_observed_at,
        last_observed_at=metrics.last_observed_at,
        exposure_count=metrics.exposure_count,
        port_exposure_count=metrics.port_exposure_count,
        portless_exposure_count=metrics.portless_exposure_count,
        portless_exposure_observation_count=metrics.portless_exposure_observation_count,
        missing_network_context_count=metrics.missing_network_context_count,
        exposures=tuple(
            AssetExposureResponse(
                protocol=row[0],
                port=row[1],
                service=row[2],
                source_system=row[3],
                source_namespace=row[4],
                first_observed_at=row[5],
                last_observed_at=row[6],
                observation_count=int(row[7]),
                finding_count=int(row[8]),
            )
            for row in metrics.exposures
        ),
        sources=tuple(
            AssetSourceResponse(
                source_system=row[0],
                source_namespace=row[1],
                first_observed_at=row[2],
                last_observed_at=row[3],
                import_count=int(row[4]),
            )
            for row in metrics.sources
        ),
        recent_observations=tuple(
            AssetRecentObservationResponse(
                id=row[0].id,
                observed_at=row[0].observed_at,
                source_system=row[0].source_system,
                source_namespace=row[0].source_namespace,
                finding_id=row[0].finding_id,
                service_port=row[0].service_port,
                service_protocol=row[0].service_protocol,
                source_occurrence_id=row[0].source_occurrence_id,
                evidence_reference=row[0].evidence_reference,
                finding_title=row[1],
                finding_type=row[2],
                finding_severity=row[3],
            )
            for row in metrics.recent_observations
        ),
        imports=tuple(
            AssetImportResponse(
                import_batch_id=row[0],
                artifact_id=row[1],
                source_system=row[2],
                source_namespace=row[3],
                first_observed_at=row[4],
                last_observed_at=row[5],
            )
            for row in metrics.imports
        ),
    )


@router.get("", response_model=AssetListResponse)
def assets(
    response: Response,
    db: DatabaseSession,
    access: ReadAccess,
    cursor: str | None = None,
    limit: Annotated[int, Query(ge=1, le=service.MAX_PAGE_SIZE)] = 50,
    asset_status: Annotated[AssetStatus | None, Query(alias="status")] = AssetStatus.ACTIVE,
    asset_type: AssetType | None = None,
    criticality_level: Annotated[int | None, Query(ge=1, le=4)] = None,
    unclassified: bool | None = None,
    environment: Annotated[str | None, Query(min_length=1, max_length=100)] = None,
    location: Annotated[str | None, Query(min_length=1, max_length=200)] = None,
    search: Annotated[str | None, Query(min_length=1, max_length=200)] = None,
    source_system: Annotated[str | None, Query(min_length=1, max_length=64)] = None,
    has_actionable: Annotated[bool | None, Query(alias="with_actionables")] = None,
    has_informational: Annotated[bool | None, Query(alias="with_informativos")] = None,
    has_no_findings: Annotated[bool | None, Query(alias="without_findings")] = None,
    sort: Annotated[
        str, Query(pattern="^(asset|last_observed|actionable|criticality)$")
    ] = "last_observed",
) -> AssetListResponse:
    try:
        page = service.list_assets(
            db,
            access,
            limit=limit,
            cursor=cursor,
            status=asset_status,
            asset_type=asset_type,
            criticality_level=criticality_level,
            unclassified=unclassified,
            environment=environment,
            location=location,
            search=search,
            source_system=source_system,
            has_actionable=has_actionable,
            has_informational=has_informational,
            has_no_findings=has_no_findings,
            sort=sort,
        )
    except service.AssetServiceError as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    metrics = service.asset_list_metrics(db, access, tuple(item.id for item in page.items))
    return AssetListResponse(
        items=tuple(
            _asset_response(
                db, access, item, include_identifiers=False, metrics=metrics.get(item.id)
            )
            for item in page.items
        ),
        next_cursor=page.next_cursor,
    )


@router.get("/{asset_id}", response_model=AssetResponse)
def asset_detail(
    asset_id: UUID,
    response: Response,
    db: DatabaseSession,
    access: ReadAccess,
) -> AssetResponse:
    try:
        asset = service.get_asset(db, access, asset_id)
    except service.AssetServiceError as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _asset_response(db, access, asset, include_identifiers=True)


@router.post("", response_model=AssetResponse, status_code=status.HTTP_201_CREATED)
def create(
    payload: AssetCreateRequest,
    response: Response,
    db: DatabaseSession,
    access: ManageAccess,
    correlation_id: CorrelationId,
) -> AssetResponse:
    try:
        asset = service.create_asset(
            db,
            access,
            display_name=payload.display_name,
            environment=payload.environment,
            location=payload.location,
            identifiers=tuple(
                service.IdentifierInput(
                    identifier_type=AssetIdentifierType(item.identifier_type),
                    raw_value=item.value,
                )
                for item in payload.identifiers
            ),
            correlation_id=correlation_id,
        )
    except service.AssetServiceError as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _asset_response(db, access, asset, include_identifiers=True)


@router.patch("/{asset_id}", response_model=AssetResponse)
def update_context(
    asset_id: UUID,
    payload: AssetContextUpdateRequest,
    response: Response,
    db: DatabaseSession,
    access: ManageAccess,
    correlation_id: CorrelationId,
) -> AssetResponse:
    updates = payload.model_dump(exclude={"expected_version"}, exclude_unset=True)
    try:
        asset = service.update_asset_context(
            db,
            access,
            asset_id,
            updates=updates,
            expected_version=payload.expected_version,
            correlation_id=correlation_id,
        )
    except service.AssetServiceError as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _asset_response(db, access, asset, include_identifiers=True)


@router.patch("/{asset_id}/criticality", response_model=AssetResponse)
def update_criticality(
    asset_id: UUID,
    payload: AssetCriticalityRequest,
    response: Response,
    db: DatabaseSession,
    access: ClassifyAccess,
    correlation_id: CorrelationId,
) -> AssetResponse:
    try:
        asset = service.set_asset_criticality(
            db,
            access,
            asset_id,
            confidentiality=payload.confidentiality,
            integrity=payload.integrity,
            availability=payload.availability,
            expected_version=payload.expected_version,
            correlation_id=correlation_id,
        )
    except service.AssetServiceError as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _asset_response(db, access, asset, include_identifiers=True)


def _lifecycle(
    operation: object,
    asset_id: UUID,
    payload: AssetLifecycleRequest,
    response: Response,
    db: Session,
    access: TenantAccessContext,
    correlation_id: UUID,
) -> AssetResponse:
    try:
        asset = operation(  # type: ignore[operator]
            db,
            access,
            asset_id,
            expected_version=payload.expected_version,
            reason=payload.reason,
            correlation_id=correlation_id,
        )
    except service.AssetServiceError as exc:
        raise _error(exc) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _asset_response(db, access, asset, include_identifiers=True)


@router.post("/{asset_id}/archive", response_model=AssetResponse)
def archive(
    asset_id: UUID,
    payload: AssetLifecycleRequest,
    response: Response,
    db: DatabaseSession,
    access: ManageAccess,
    correlation_id: CorrelationId,
) -> AssetResponse:
    return _lifecycle(
        service.archive_asset, asset_id, payload, response, db, access, correlation_id
    )


@router.post("/{asset_id}/restore", response_model=AssetResponse)
def restore(
    asset_id: UUID,
    payload: AssetLifecycleRequest,
    response: Response,
    db: DatabaseSession,
    access: ManageAccess,
    correlation_id: CorrelationId,
) -> AssetResponse:
    return _lifecycle(
        service.restore_asset, asset_id, payload, response, db, access, correlation_id
    )
