"""Router HTTP de autenticación mediante sesiones opacas y cookies seguras."""

import hmac
from dataclasses import dataclass
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Cookie, Depends, Header, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import Connection, text
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy.orm import Session

from tivm_core.db.session import get_db_session
from tivm_core.modules.iam.authentication import (
    AuthenticationPersistenceError,
    authenticate_principal,
)
from tivm_core.modules.iam.http_models import LoginRequest, PrincipalResponse
from tivm_core.modules.iam.models import PrincipalStatus
from tivm_core.modules.iam.session_models import SessionRevokeReason
from tivm_core.modules.iam.session_tokens import is_valid_token_value
from tivm_core.modules.iam.sessions import (
    SessionPersistenceError,
    SessionPolicy,
    issue_session,
    resolve_session,
    revoke_session,
    validate_session_csrf,
)

SESSION_COOKIE_NAME = "__Host-vulnplatform_session"
CSRF_COOKIE_NAME = "__Host-vulnplatform_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"
COOKIE_MAX_AGE_SECONDS = 43_200
NO_STORE_HEADERS = {"Cache-Control": "no-store", "Pragma": "no-cache"}
CSRF_PROTECTED_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

router = APIRouter(prefix="/api/v1/auth", tags=["authentication"])


class InvalidSession(RuntimeError):
    """Sesión ausente o no válida sin detalles observables."""


class CsrfValidationError(RuntimeError):
    """Validación CSRF fallida sin revelar qué comprobación falló."""


@dataclass(frozen=True, slots=True)
class AuthenticatedContext:
    """Contexto HTTP seguro que no incluye sesión, tokens ni credenciales."""

    principal_id: UUID
    email: str
    display_name: str
    status: PrincipalStatus


def set_auth_cookies(response: Response, session_token: str, csrf_token: str) -> None:
    """Establece las dos cookies __Host- con atributos centralizados."""
    response.set_cookie(
        SESSION_COOKIE_NAME,
        session_token,
        max_age=COOKIE_MAX_AGE_SECONDS,
        path="/",
        secure=True,
        httponly=True,
        samesite="lax",
    )
    response.set_cookie(
        CSRF_COOKIE_NAME,
        csrf_token,
        max_age=COOKIE_MAX_AGE_SECONDS,
        path="/",
        secure=True,
        httponly=False,
        samesite="lax",
    )


def delete_auth_cookies(response: Response) -> None:
    """Elimina cookies conservando nombre, path y atributos de seguridad."""
    response.delete_cookie(
        SESSION_COOKIE_NAME,
        path="/",
        secure=True,
        httponly=True,
        samesite="lax",
    )
    response.delete_cookie(
        CSRF_COOKIE_NAME,
        path="/",
        secure=True,
        httponly=False,
        samesite="lax",
    )


def csrf_tokens_match(cookie_token: str | None, header_token: str | None) -> bool:
    """Compara cookie y cabecera CSRF en tiempo constante."""
    if not is_valid_token_value(cookie_token) or not is_valid_token_value(header_token):
        return False
    assert isinstance(cookie_token, str)
    assert isinstance(header_token, str)
    return hmac.compare_digest(cookie_token, header_token)


def resolve_logout_session(connection: Connection, raw_session_token: str | None) -> None:
    """Exige una sesión activa para logout sin consultar el estado del principal."""
    if raw_session_token is None:
        raise InvalidSession("invalid session")
    try:
        resolved = resolve_session(connection, raw_session_token)
    except ValueError:
        raise InvalidSession("invalid session") from None
    if resolved is None:
        raise InvalidSession("invalid session")


def require_session_csrf(
    connection: Connection,
    raw_session_token: str | None,
    csrf_cookie: str | None,
    csrf_header: str | None,
) -> None:
    """Exige sesión activa y CSRF double-submit ligado server-side a esa sesión."""
    resolve_logout_session(connection, raw_session_token)
    if not csrf_tokens_match(csrf_cookie, csrf_header):
        raise CsrfValidationError("invalid csrf")
    if raw_session_token is None:
        raise InvalidSession("invalid session")
    if csrf_cookie is None:
        raise CsrfValidationError("invalid csrf")
    try:
        valid_csrf = validate_session_csrf(connection, raw_session_token, csrf_cookie)
    except ValueError:
        raise CsrfValidationError("invalid csrf") from None
    if not valid_csrf:
        raise CsrfValidationError("invalid csrf")


def resolve_authenticated_context(
    connection: Connection,
    raw_session_token: str | None,
) -> AuthenticatedContext:
    """Resuelve sesión y principal ACTIVE sin cargar credenciales."""
    if raw_session_token is None:
        raise InvalidSession("invalid session")
    try:
        resolved = resolve_session(connection, raw_session_token)
    except ValueError:
        raise InvalidSession("invalid session") from None
    if resolved is None:
        raise InvalidSession("invalid session")

    persistence_failed = False
    try:
        principal = (
            connection.execute(
                text(
                    "SELECT id, email, display_name, status "
                    "FROM iam.principals WHERE id = :principal_id"
                ),
                {"principal_id": resolved.principal_id},
            )
            .mappings()
            .one_or_none()
        )
    except DBAPIError:
        persistence_failed = True
        principal = None
    if persistence_failed:
        raise AuthenticationPersistenceError("authentication persistence unavailable")

    if principal is None or principal["status"] != PrincipalStatus.ACTIVE.value:
        raise InvalidSession("invalid session")
    return AuthenticatedContext(
        principal_id=principal["id"],
        email=principal["email"],
        display_name=principal["display_name"],
        status=PrincipalStatus(principal["status"]),
    )


def _error_response(status_code: int, detail: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"detail": detail},
        headers=NO_STORE_HEADERS,
    )


@router.post("/login", status_code=status.HTTP_204_NO_CONTENT)
def login(payload: LoginRequest, db: Annotated[Session, Depends(get_db_session)]) -> Response:
    """Autentica un principal y emite cookies opacas sin tokens en el cuerpo."""
    issued = None
    authentication = None
    try:
        with db.begin():
            connection = db.connection()
            authentication = authenticate_principal(
                connection,
                payload.email,
                payload.password.get_secret_value(),
            )
            if authentication.authenticated:
                assert authentication.principal_id is not None
                issued = issue_session(
                    connection,
                    authentication.principal_id,
                    SessionPolicy(),
                )
    except (AuthenticationPersistenceError, SessionPersistenceError):
        return _error_response(status.HTTP_503_SERVICE_UNAVAILABLE, "Service unavailable")
    except SQLAlchemyError:
        return _error_response(status.HTTP_503_SERVICE_UNAVAILABLE, "Service unavailable")

    assert authentication is not None
    if not authentication.authenticated:
        return _error_response(status.HTTP_401_UNAUTHORIZED, "Invalid credentials")
    assert issued is not None
    response = Response(status_code=status.HTTP_204_NO_CONTENT, headers=NO_STORE_HEADERS)
    set_auth_cookies(response, issued.session_token, issued.csrf_token)
    return response


@router.get("/me", response_model=PrincipalResponse)
def me(
    response: Response,
    db: Annotated[Session, Depends(get_db_session)],
    session_token: Annotated[str | None, Cookie(alias=SESSION_COOKIE_NAME)] = None,
) -> Response | PrincipalResponse:
    """Devuelve exclusivamente la vista segura del principal autenticado."""
    try:
        context = resolve_authenticated_context(db.connection(), session_token)
    except InvalidSession:
        return _error_response(status.HTTP_401_UNAUTHORIZED, "Authentication required")
    except (AuthenticationPersistenceError, SessionPersistenceError):
        return _error_response(status.HTTP_503_SERVICE_UNAVAILABLE, "Service unavailable")
    except SQLAlchemyError:
        return _error_response(status.HTTP_503_SERVICE_UNAVAILABLE, "Service unavailable")

    response.headers.update(NO_STORE_HEADERS)
    return PrincipalResponse(
        id=context.principal_id,
        email=context.email,
        display_name=context.display_name,
        status=context.status,
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    db: Annotated[Session, Depends(get_db_session)],
    session_token: Annotated[str | None, Cookie(alias=SESSION_COOKIE_NAME)] = None,
    csrf_cookie: Annotated[str | None, Cookie(alias=CSRF_COOKIE_NAME)] = None,
    csrf_header: Annotated[str | None, Header(alias=CSRF_HEADER_NAME)] = None,
) -> Response:
    """Valida sesión y CSRF antes de revocar irrevocablemente la sesión."""
    try:
        with db.begin():
            connection = db.connection()
            require_session_csrf(connection, session_token, csrf_cookie, csrf_header)
            if session_token is None:
                raise InvalidSession("invalid session")
            if not revoke_session(connection, session_token, SessionRevokeReason.LOGOUT):
                raise InvalidSession("invalid session")
    except InvalidSession:
        return _error_response(status.HTTP_401_UNAUTHORIZED, "Authentication required")
    except CsrfValidationError:
        return _error_response(status.HTTP_403_FORBIDDEN, "CSRF validation failed")
    except (AuthenticationPersistenceError, SessionPersistenceError):
        return _error_response(status.HTTP_503_SERVICE_UNAVAILABLE, "Service unavailable")
    except SQLAlchemyError:
        return _error_response(status.HTTP_503_SERVICE_UNAVAILABLE, "Service unavailable")

    response = Response(status_code=status.HTTP_204_NO_CONTENT, headers=NO_STORE_HEADERS)
    delete_auth_cookies(response)
    return response
