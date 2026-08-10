"""Rutas y dependencies de autorización tenant por petición."""

from collections.abc import Callable, Generator
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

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
    TenantAccessResponse,
    TenantListResponse,
    TenantSummaryResponse,
)
from tivm_core.modules.iam.role_models import CAPABILITY_CODES
from tivm_core.modules.iam.sessions import SessionPersistenceError
from tivm_core.modules.iam.tenant_access import (
    TenantAccessContext,
    TenantAccessPersistenceError,
    begin_tenant_access,
    list_accessible_tenants,
)

router = APIRouter(prefix="/api/v1/tenants", tags=["tenants"])

DatabaseSession = Annotated[Session, Depends(get_db_session, scope="function")]
SessionCookie = Annotated[str | None, Cookie(alias=SESSION_COOKIE_NAME)]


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
