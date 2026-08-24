"""API administrativa mínima para source instances tenant-aware."""

from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Cookie, Depends, Header, HTTPException, Response
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from tivm_core.db.session import get_db_session
from tivm_core.modules.iam.http_auth import NO_STORE_HEADERS, SESSION_COOKIE_NAME
from tivm_core.modules.iam.http_tenants import require_capability
from tivm_core.modules.iam.tenant_access import TenantAccessContext, record_platform_action
from tivm_core.modules.source_management import service
from tivm_core.modules.source_management.http_models import (
    CreateSourceInstanceRequest,
    SetSourceInstanceStatusRequest,
    SourceCatalogListResponse,
    SourceCatalogResponse,
    SourceInstanceListResponse,
    SourceInstanceResponse,
)
from tivm_core.modules.source_management.models import SourceInstanceStatus

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}", tags=["sources"])
DatabaseSession = Annotated[Session, Depends(get_db_session, scope="function")]
ReadAccess = Annotated[TenantAccessContext, Depends(require_capability("imports.read"))]
ManageAccess = Annotated[TenantAccessContext, Depends(require_capability("imports.mapping.manage"))]
SessionCookie = Annotated[str | None, Cookie(alias=SESSION_COOKIE_NAME)]


def _instance(item: Any, system: Any, contract: Any) -> SourceInstanceResponse:
    return SourceInstanceResponse(
        id=item.id,
        source_system_id=item.source_system_id,
        source_contract_id=item.source_contract_id,
        source_code=system.code,
        contract_code=contract.contract_code,
        namespace=item.namespace,
        display_name=item.display_name,
        status=item.status,
        version_no=item.version_no,
    )


@router.get("/sources/catalog", response_model=SourceCatalogListResponse)
def source_catalog(
    response: Response, db: DatabaseSession, _access: ReadAccess
) -> SourceCatalogListResponse:
    try:
        items = service.list_source_catalog(db)
    except (SQLAlchemyError, service.SourceManagementError) as exc:
        raise HTTPException(503, "Service unavailable", headers=NO_STORE_HEADERS) from exc
    response.headers.update(NO_STORE_HEADERS)
    return SourceCatalogListResponse(
        items=tuple(
            SourceCatalogResponse.model_validate(item, from_attributes=True) for item in items
        )
    )


@router.get("/source-instances", response_model=SourceInstanceListResponse)
def source_instances(
    response: Response, db: DatabaseSession, access: ReadAccess
) -> SourceInstanceListResponse:
    try:
        rows = service.list_source_instances(db, access)
    except (SQLAlchemyError, service.SourceManagementError) as exc:
        raise HTTPException(503, "Service unavailable", headers=NO_STORE_HEADERS) from exc
    response.headers.update(NO_STORE_HEADERS)
    return SourceInstanceListResponse(items=tuple(_instance(*row) for row in rows))


@router.post("/source-instances", response_model=SourceInstanceResponse, status_code=201)
def create_instance(
    payload: CreateSourceInstanceRequest,
    response: Response,
    db: DatabaseSession,
    access: ManageAccess,
    correlation_id: Annotated[UUID, Header(alias="X-Correlation-ID")],
    session_token: SessionCookie = None,
) -> SourceInstanceResponse:
    try:
        item = service.create_source_instance(
            db,
            access,
            source_system_id=payload.source_system_id,
            source_contract_id=payload.source_contract_id,
            namespace=payload.namespace,
            display_name=payload.display_name,
        )
        system, contract = next(
            (system, contract)
            for instance, system, contract in service.list_source_instances(db, access)
            if instance.id == item.id
        )
        if session_token is not None:
            record_platform_action(
                db.connection(),
                session_token,
                tenant_id=access.tenant_id,
                subject_id=item.id,
                event_type="SOURCE_INSTANCE_CREATED",
                previous_status=None,
                new_status=str(item.status),
                correlation_id=correlation_id,
            )
    except (SQLAlchemyError, service.SourceManagementError, StopIteration, ValueError) as exc:
        raise HTTPException(409, "Conflict", headers=NO_STORE_HEADERS) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _instance(item, system, contract)


@router.patch("/source-instances/{source_instance_id}", response_model=SourceInstanceResponse)
def change_instance_status(
    source_instance_id: UUID,
    payload: SetSourceInstanceStatusRequest,
    response: Response,
    db: DatabaseSession,
    access: ManageAccess,
    correlation_id: Annotated[UUID, Header(alias="X-Correlation-ID")],
    session_token: SessionCookie = None,
) -> SourceInstanceResponse:
    try:
        item, previous = service.set_source_instance_status(
            db,
            access,
            source_instance_id=source_instance_id,
            status=SourceInstanceStatus(payload.status),
            expected_version=payload.expected_version,
        )
        system, contract = next(
            (system, contract)
            for instance, system, contract in service.list_source_instances(db, access)
            if instance.id == item.id
        )
        if session_token is not None:
            record_platform_action(
                db.connection(),
                session_token,
                tenant_id=access.tenant_id,
                subject_id=item.id,
                event_type="SOURCE_INSTANCE_STATUS_CHANGED",
                previous_status=previous,
                new_status=str(item.status),
                correlation_id=correlation_id,
            )
    except (SQLAlchemyError, service.SourceManagementError, StopIteration, ValueError) as exc:
        raise HTTPException(409, "Conflict", headers=NO_STORE_HEADERS) from exc
    response.headers.update(NO_STORE_HEADERS)
    return _instance(item, system, contract)
