"""Rutas y dependencies de autorización tenant por petición."""

from collections.abc import Callable, Generator
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Cookie, Depends, Header, HTTPException, Request, Response, status
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from tivm_core.core.config import Settings, get_settings
from tivm_core.db.session import get_db_session
from tivm_core.modules.iam.authentication import AuthenticationPersistenceError
from tivm_core.modules.iam.http_auth import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    CSRF_PROTECTED_METHODS,
    NO_STORE_HEADERS,
    SESSION_COOKIE_NAME,
    AuthenticationRequired,
    CredentialRemediationRequired,
    CsrfValidationError,
    InvalidSession,
    _is_restricted_session,
    require_session_csrf,
    resolve_authenticated_context,
)
from tivm_core.modules.iam.http_models import (
    CreateTenantRequest,
    DeleteTenantRequest,
    PlatformTenantListResponse,
    PlatformTenantResponse,
    SetTenantStatusRequest,
    TenantAccessResponse,
    TenantDeletionPreviewResponse,
    TenantDeletionResponse,
    TenantListResponse,
    TenantSummaryResponse,
)
from tivm_core.modules.iam.role_models import CAPABILITY_CODES
from tivm_core.modules.iam.sessions import SessionPersistenceError
from tivm_core.modules.iam.tenant_access import (
    TenantAccessContext,
    TenantAccessPersistenceError,
    begin_tenant_access,
    complete_platform_tenant_deletion,
    create_platform_tenant,
    delete_platform_tenant,
    list_accessible_tenants,
    list_platform_tenants,
    preview_platform_tenant_deletion,
    resolve_platform_admin,
    set_platform_tenant_status,
)
from tivm_core.modules.iam.tenant_deletion import delete_private_tenant_objects
from tivm_core.modules.ingestion.import_act_storage import ImportActStorageError
from tivm_core.modules.ingestion.storage import ArtifactStorageError

router = APIRouter(prefix="/api/v1/tenants", tags=["tenants"])
platform_router = APIRouter(prefix="/api/v1/platform/tenants", tags=["platform-tenants"])

DatabaseSession = Annotated[Session, Depends(get_db_session, scope="function")]
SessionCookie = Annotated[str | None, Cookie(alias=SESSION_COOKIE_NAME)]
SettingsDependency = Annotated[Settings, Depends(get_settings)]


def _request_error(status_code: int, detail: str) -> HTTPException:
    return HTTPException(status_code=status_code, detail=detail, headers=NO_STORE_HEADERS)


def get_tenant_access_context(
    tenant_id: UUID,
    request: Request,
    db: DatabaseSession,
    session_token: SessionCookie = None,
) -> Generator[TenantAccessContext]:
    """Mantiene auth, tenant context y operación dentro de una transacción."""
    try:
        with db.begin():
            connection = db.connection()
            authenticated = resolve_authenticated_context(connection, session_token)
            request.state.authenticated_activity = True
            if session_token is None:
                raise TenantAccessPersistenceError("tenant access persistence unavailable")
            if request.method in CSRF_PROTECTED_METHODS:
                require_session_csrf(
                    connection,
                    session_token,
                    request.cookies.get(CSRF_COOKIE_NAME),
                    request.headers.get(CSRF_HEADER_NAME),
                )
            access = begin_tenant_access(connection, session_token, tenant_id)
            if access is None:
                raise _request_error(status.HTTP_404_NOT_FOUND, "Not found")
            if access.principal_id != authenticated.principal_id:
                raise TenantAccessPersistenceError("tenant access persistence unavailable")
            yield access
    except HTTPException:
        raise
    except InvalidSession:
        if _is_restricted_session(db.connection(), session_token):
            request.state.authenticated_activity = True
            raise CredentialRemediationRequired("restricted session") from None
        raise AuthenticationRequired("invalid session") from None
    except CsrfValidationError:
        raise _request_error(status.HTTP_403_FORBIDDEN, "CSRF validation failed") from None
    except (
        AuthenticationPersistenceError,
        SessionPersistenceError,
        TenantAccessPersistenceError,
        SQLAlchemyError,
        ValueError,
    ):
        raise _request_error(status.HTTP_503_SERVICE_UNAVAILABLE, "Service unavailable") from None


def require_capability(
    capability_code: str,
) -> Callable[[TenantAccessContext], TenantAccessContext]:
    """Construye una dependency fail-closed para un capability canónico."""
    if capability_code not in CAPABILITY_CODES:
        raise ValueError("unknown capability code")

    def dependency(
        access: Annotated[
            TenantAccessContext,
            Depends(get_tenant_access_context, scope="function"),
        ],
    ) -> TenantAccessContext:
        if capability_code not in access.capability_codes:
            raise _request_error(status.HTTP_403_FORBIDDEN, "Forbidden")
        return access

    dependency.__tivm_capability_code__ = capability_code  # type: ignore[attr-defined]
    return dependency


@router.get("", response_model=TenantListResponse)
def tenants(
    request: Request,
    response: Response,
    db: DatabaseSession,
    session_token: SessionCookie = None,
) -> TenantListResponse:
    """Lista tenants activos accesibles sin seleccionar uno implícitamente."""
    try:
        with db.begin():
            connection = db.connection()
            resolve_authenticated_context(connection, session_token)
            request.state.authenticated_activity = True
            if session_token is None:
                raise TenantAccessPersistenceError("tenant access persistence unavailable")
            accessible = list_accessible_tenants(connection, session_token)
    except InvalidSession:
        if _is_restricted_session(db.connection(), session_token):
            request.state.authenticated_activity = True
            raise CredentialRemediationRequired("restricted session") from None
        raise AuthenticationRequired("invalid session") from None
    except (
        AuthenticationPersistenceError,
        SessionPersistenceError,
        TenantAccessPersistenceError,
        SQLAlchemyError,
        ValueError,
    ):
        raise _request_error(status.HTTP_503_SERVICE_UNAVAILABLE, "Service unavailable") from None

    response.headers.update(NO_STORE_HEADERS)
    return TenantListResponse(
        items=tuple(
            TenantSummaryResponse(
                id=tenant.tenant_id,
                slug=tenant.tenant_slug,
                display_name=tenant.tenant_display_name,
            )
            for tenant in accessible
        )
    )


@router.get("/{tenant_id}/access", response_model=TenantAccessResponse)
def tenant_access(
    response: Response,
    access: Annotated[
        TenantAccessContext,
        Depends(get_tenant_access_context, scope="function"),
    ],
) -> TenantAccessResponse:
    """Expone solo el tenant autorizado y sus capabilities efectivas."""
    response.headers.update(NO_STORE_HEADERS)
    return TenantAccessResponse(
        tenant=TenantSummaryResponse(
            id=access.tenant_id,
            slug=access.tenant_slug,
            display_name=access.tenant_display_name,
        ),
        capabilities=tuple(sorted(access.capability_codes)),
    )


def _platform_response(item: object) -> PlatformTenantResponse:
    return PlatformTenantResponse(
        id=item.tenant_id,
        slug=item.tenant_slug,
        display_name=item.tenant_display_name,
        status=item.tenant_status,
        version_no=item.version_no,
    )


def _authenticated_platform(
    request: Request,
    connection: object,
    session_token: str | None,
) -> str:
    resolve_authenticated_context(connection, session_token)  # type: ignore[arg-type]
    request.state.authenticated_activity = True
    if session_token is None or resolve_platform_admin(connection, session_token) is None:  # type: ignore[arg-type]
        raise _request_error(status.HTTP_403_FORBIDDEN, "Forbidden")
    return session_token


@platform_router.get("", response_model=PlatformTenantListResponse)
def platform_tenants(
    request: Request,
    response: Response,
    db: DatabaseSession,
    session_token: SessionCookie = None,
) -> PlatformTenantListResponse:
    try:
        with db.begin():
            token = _authenticated_platform(request, db.connection(), session_token)
            items = list_platform_tenants(db.connection(), token)
    except HTTPException:
        raise
    except InvalidSession:
        raise AuthenticationRequired("invalid session") from None
    except (SQLAlchemyError, TenantAccessPersistenceError, ValueError):
        raise _request_error(status.HTTP_503_SERVICE_UNAVAILABLE, "Service unavailable") from None
    response.headers.update(NO_STORE_HEADERS)
    return PlatformTenantListResponse(items=tuple(_platform_response(item) for item in items))


@platform_router.post("", response_model=PlatformTenantResponse, status_code=201)
def create_tenant(
    payload: CreateTenantRequest,
    request: Request,
    response: Response,
    db: DatabaseSession,
    correlation_id: Annotated[UUID, Header(alias="X-Correlation-ID")],
    session_token: SessionCookie = None,
) -> PlatformTenantResponse:
    try:
        with db.begin():
            token = _authenticated_platform(request, db.connection(), session_token)
            require_session_csrf(
                db.connection(),
                token,
                request.cookies.get(CSRF_COOKIE_NAME),
                request.headers.get(CSRF_HEADER_NAME),
            )
            item = create_platform_tenant(
                db.connection(),
                token,
                slug=payload.slug,
                display_name=payload.display_name,
                legal_name=payload.legal_name,
                correlation_id=correlation_id,
            )
            if item is None:
                raise _request_error(status.HTTP_409_CONFLICT, "Conflict")
    except HTTPException:
        raise
    except InvalidSession:
        raise AuthenticationRequired("invalid session") from None
    except CsrfValidationError:
        raise _request_error(status.HTTP_403_FORBIDDEN, "CSRF validation failed") from None
    except (SQLAlchemyError, TenantAccessPersistenceError, ValueError):
        raise _request_error(status.HTTP_409_CONFLICT, "Conflict") from None
    response.headers.update(NO_STORE_HEADERS)
    return _platform_response(item)


@platform_router.patch("/{tenant_id}/status", response_model=PlatformTenantResponse)
def change_tenant_status(
    tenant_id: UUID,
    payload: SetTenantStatusRequest,
    request: Request,
    response: Response,
    db: DatabaseSession,
    correlation_id: Annotated[UUID, Header(alias="X-Correlation-ID")],
    session_token: SessionCookie = None,
) -> PlatformTenantResponse:
    try:
        with db.begin():
            token = _authenticated_platform(request, db.connection(), session_token)
            require_session_csrf(
                db.connection(),
                token,
                request.cookies.get(CSRF_COOKIE_NAME),
                request.headers.get(CSRF_HEADER_NAME),
            )
            item = set_platform_tenant_status(
                db.connection(),
                token,
                tenant_id=tenant_id,
                tenant_status=payload.status,
                expected_version=payload.expected_version,
                correlation_id=correlation_id,
            )
            if item is None:
                raise _request_error(status.HTTP_409_CONFLICT, "Conflict")
    except HTTPException:
        raise
    except InvalidSession:
        raise AuthenticationRequired("invalid session") from None
    except CsrfValidationError:
        raise _request_error(status.HTTP_403_FORBIDDEN, "CSRF validation failed") from None
    except (SQLAlchemyError, TenantAccessPersistenceError, ValueError):
        raise _request_error(status.HTTP_409_CONFLICT, "Conflict") from None
    response.headers.update(NO_STORE_HEADERS)
    return _platform_response(item)


@platform_router.get(
    "/{tenant_id}/deletion-preview",
    response_model=TenantDeletionPreviewResponse,
)
def tenant_deletion_preview(
    tenant_id: UUID,
    request: Request,
    response: Response,
    db: DatabaseSession,
    session_token: SessionCookie = None,
) -> TenantDeletionPreviewResponse:
    try:
        with db.begin():
            token = _authenticated_platform(request, db.connection(), session_token)
            item = preview_platform_tenant_deletion(db.connection(), token, tenant_id)
            if item is None:
                raise _request_error(status.HTTP_404_NOT_FOUND, "Not found")
    except HTTPException:
        raise
    except InvalidSession:
        raise AuthenticationRequired("invalid session") from None
    except (SQLAlchemyError, TenantAccessPersistenceError, ValueError):
        raise _request_error(status.HTTP_503_SERVICE_UNAVAILABLE, "Service unavailable") from None
    response.headers.update(NO_STORE_HEADERS)
    return TenantDeletionPreviewResponse(
        tenant_id=item.tenant_id,
        tenant_slug=item.tenant_slug,
        tenant_display_name=item.tenant_display_name,
        tenant_status=item.tenant_status,
        confirmation_text=item.tenant_slug,
        counts=item.counts,
        active_imports=item.active_imports,
    )


@platform_router.delete("/{tenant_id}", response_model=TenantDeletionResponse)
def permanently_delete_tenant(
    tenant_id: UUID,
    payload: DeleteTenantRequest,
    request: Request,
    response: Response,
    db: DatabaseSession,
    settings: SettingsDependency,
    correlation_id: Annotated[UUID, Header(alias="X-Correlation-ID")],
    session_token: SessionCookie = None,
) -> TenantDeletionResponse:
    try:
        with db.begin():
            token = _authenticated_platform(request, db.connection(), session_token)
            require_session_csrf(
                db.connection(),
                token,
                request.cookies.get(CSRF_COOKIE_NAME),
                request.headers.get(CSRF_HEADER_NAME),
            )
            item = delete_platform_tenant(
                db.connection(),
                token,
                tenant_id=tenant_id,
                confirmation_text=payload.confirmation_text,
                reason=payload.reason,
                correlation_id=correlation_id,
            )
            if item is None:
                raise _request_error(status.HTTP_404_NOT_FOUND, "Not found")
        replayed = item.operation_status == "COMPLETED"
        delete_private_tenant_objects(
            item,
            artifact_storage_root=settings.artifact_storage_dir,
            maximum_artifact_bytes=settings.artifact_upload_max_bytes,
        )
        with db.begin():
            if not complete_platform_tenant_deletion(db.connection(), token, correlation_id):
                raise TenantAccessPersistenceError("tenant deletion completion unavailable")
    except HTTPException:
        raise
    except InvalidSession:
        raise AuthenticationRequired("invalid session") from None
    except CsrfValidationError:
        raise _request_error(status.HTTP_403_FORBIDDEN, "CSRF validation failed") from None
    except (ArtifactStorageError, ImportActStorageError):
        raise _request_error(status.HTTP_503_SERVICE_UNAVAILABLE, "Service unavailable") from None
    except (SQLAlchemyError, TenantAccessPersistenceError, ValueError):
        raise _request_error(status.HTTP_409_CONFLICT, "Conflict") from None
    response.headers.update(NO_STORE_HEADERS)
    return TenantDeletionResponse(
        tenant_id=item.tenant_id,
        tenant_slug=item.tenant_slug,
        result="NO_CHANGE" if replayed else "APPLIED",
        counts=item.counts,
    )
