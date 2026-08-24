"""Router HTTP de autenticación mediante sesiones opacas y cookies seguras."""

import hmac
from dataclasses import dataclass
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Cookie, Depends, Header, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import Connection
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from tivm_core.db.session import get_db_session
from tivm_core.modules.iam.authentication import (
    AuthenticationPersistenceError,
    authenticate_principal_and_issue,
)
from tivm_core.modules.iam.http_models import (
    LoginRequest,
    PasswordChangeRequest,
    PrincipalResponse,
    RemediationLoginResponse,
)
from tivm_core.modules.iam.models import PrincipalStatus
from tivm_core.modules.iam.security_lifecycle import (
    CredentialVerificationError,
    LifecycleConflict,
    LifecyclePersistenceError,
    apply_password_change,
    issue_after_password_change,
    prepare_password_change,
    snapshot_password_change,
)
from tivm_core.modules.iam.session_models import SessionKind
from tivm_core.modules.iam.session_tokens import is_valid_token_value
from tivm_core.modules.iam.sessions import (
    SessionPersistenceError,
    logout_session,
    resolve_remediation_session,
    resolve_session,
    validate_session_csrf,
)
from tivm_core.modules.iam.tenant_access import resolve_platform_admin

SESSION_COOKIE_NAME = "__Host-vulnplatform_session"
CSRF_COOKIE_NAME = "__Host-vulnplatform_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"
COOKIE_MAX_AGE_SECONDS = 43_200
NO_STORE_HEADERS = {"Cache-Control": "no-store", "Pragma": "no-cache"}
CSRF_PROTECTED_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

router = APIRouter(prefix="/api/v1/auth", tags=["authentication"])


class InvalidSession(RuntimeError):
    """Sesión ausente o no válida sin detalles observables."""


class AuthenticationRequired(RuntimeError):
    """Categoría pública uniforme para sesión no utilizable."""


class CsrfValidationError(RuntimeError):
    """Validación CSRF fallida sin revelar qué comprobación falló."""


class CredentialRemediationRequired(RuntimeError):
    """La sesión es válida, pero está restringida a remediación."""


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
        try:
            resolved = resolve_remediation_session(connection, raw_session_token)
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

    return AuthenticatedContext(
        principal_id=resolved.principal_id,
        email=resolved.email,
        display_name=resolved.display_name,
        status=PrincipalStatus.ACTIVE,
    )


def _is_restricted_session(connection: Connection, raw_token: str | None) -> bool:
    if raw_token is None:
        return False
    try:
        return resolve_remediation_session(connection, raw_token) is not None
    except ValueError:
        return False


def _error_response(status_code: int, detail: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"detail": detail},
        headers=NO_STORE_HEADERS,
    )


def authentication_required_response() -> JSONResponse:
    """Uniforma el 401 y elimina ambas cookies opacas."""
    response = _error_response(status.HTTP_401_UNAUTHORIZED, "Authentication required")
    delete_auth_cookies(response)
    return response


@router.post("/login", status_code=status.HTTP_204_NO_CONTENT)
def login(payload: LoginRequest, db: Annotated[Session, Depends(get_db_session)]) -> Response:
    """Autentica un principal y emite cookies opacas sin tokens en el cuerpo."""
    result = None
    try:
        with db.begin():
            connection = db.connection()
            result = authenticate_principal_and_issue(
                connection,
                payload.email,
                payload.password.get_secret_value(),
            )
    except (AuthenticationPersistenceError, SessionPersistenceError):
        return _error_response(status.HTTP_503_SERVICE_UNAVAILABLE, "Service unavailable")
    except SQLAlchemyError:
        return _error_response(status.HTTP_503_SERVICE_UNAVAILABLE, "Service unavailable")

    assert result is not None
    if not result.authentication.authenticated:
        return _error_response(status.HTTP_401_UNAUTHORIZED, "Invalid credentials")
    assert result.issued_session is not None and result.session_kind is not None
    if result.session_kind is SessionKind.CREDENTIAL_REMEDIATION:
        response = JSONResponse(
            status_code=status.HTTP_200_OK,
            content=RemediationLoginResponse().model_dump(),
            headers=NO_STORE_HEADERS,
        )
    else:
        response = Response(status_code=status.HTTP_204_NO_CONTENT, headers=NO_STORE_HEADERS)
    set_auth_cookies(
        response, result.issued_session.session_token, result.issued_session.csrf_token
    )
    return response


@router.get("/me", response_model=PrincipalResponse)
def me(
    request: Request,
    response: Response,
    db: Annotated[Session, Depends(get_db_session)],
    session_token: Annotated[str | None, Cookie(alias=SESSION_COOKIE_NAME)] = None,
) -> Response | PrincipalResponse:
    """Devuelve exclusivamente la vista segura del principal autenticado."""
    try:
        context = resolve_authenticated_context(db.connection(), session_token)
        request.state.authenticated_activity = True
    except InvalidSession:
        if _is_restricted_session(db.connection(), session_token):
            request.state.authenticated_activity = True
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={
                    "detail": "Credential remediation required",
                    "code": "CREDENTIAL_REMEDIATION_REQUIRED",
                },
                headers=NO_STORE_HEADERS,
            )
        return authentication_required_response()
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
        platform_admin=resolve_platform_admin(db.connection(), session_token) is not None,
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
            if logout_session(connection, session_token, uuid4()) not in {"APPLIED", "NO_CHANGE"}:
                raise InvalidSession("invalid session")
    except InvalidSession:
        return authentication_required_response()
    except CsrfValidationError:
        return _error_response(status.HTTP_403_FORBIDDEN, "CSRF validation failed")
    except (AuthenticationPersistenceError, SessionPersistenceError):
        return _error_response(status.HTTP_503_SERVICE_UNAVAILABLE, "Service unavailable")
    except SQLAlchemyError:
        return _error_response(status.HTTP_503_SERVICE_UNAVAILABLE, "Service unavailable")

    response = Response(status_code=status.HTTP_204_NO_CONTENT, headers=NO_STORE_HEADERS)
    delete_auth_cookies(response)
    return response


def _password_mutation(
    *,
    payload: PasswordChangeRequest,
    db: Session,
    session_token: str | None,
    csrf_cookie: str | None,
    csrf_header: str | None,
    correlation_id: UUID,
    kind: SessionKind,
) -> Response:
    if session_token is None:
        return authentication_required_response()
    if not csrf_tokens_match(csrf_cookie, csrf_header) or csrf_cookie is None:
        return _error_response(status.HTTP_403_FORBIDDEN, "CSRF validation failed")
    try:
        with db.begin():
            snapshot = snapshot_password_change(db.connection(), session_token, csrf_cookie, kind)
        if snapshot is None:
            return authentication_required_response()
        prepared = prepare_password_change(
            snapshot,
            payload.current_password.get_secret_value(),
            payload.new_password.get_secret_value(),
        )
        with db.begin():
            result, principal_id, _new_epoch = apply_password_change(
                db.connection(), prepared, session_token, csrf_cookie, kind, correlation_id
            )
        if result not in {"APPLIED", "NO_CHANGE"} or principal_id is None:
            raise LifecycleConflict("operation conflict")
    except CredentialVerificationError:
        return _error_response(status.HTTP_403_FORBIDDEN, "Credential verification failed")
    except ValueError:
        return _error_response(status.HTTP_422_UNPROCESSABLE_CONTENT, "Invalid request")
    except LifecycleConflict:
        return _error_response(status.HTTP_409_CONFLICT, "Operation conflict")
    except (LifecyclePersistenceError, SQLAlchemyError):
        return _error_response(status.HTTP_503_SERVICE_UNAVAILABLE, "Service unavailable")

    response = Response(status_code=status.HTTP_204_NO_CONTENT, headers=NO_STORE_HEADERS)
    delete_auth_cookies(response)
    try:
        with db.begin():
            issued = issue_after_password_change(db.connection(), principal_id, correlation_id)
    except (LifecyclePersistenceError, SQLAlchemyError):
        return response
    set_auth_cookies(response, issued.session_token, issued.csrf_token)
    return response


@router.post("/password/change", status_code=status.HTTP_204_NO_CONTENT)
def password_change(
    payload: PasswordChangeRequest,
    db: Annotated[Session, Depends(get_db_session)],
    correlation_id: Annotated[UUID, Header(alias="X-Correlation-ID")],
    session_token: Annotated[str | None, Cookie(alias=SESSION_COOKIE_NAME)] = None,
    csrf_cookie: Annotated[str | None, Cookie(alias=CSRF_COOKIE_NAME)] = None,
    csrf_header: Annotated[str | None, Header(alias=CSRF_HEADER_NAME)] = None,
) -> Response:
    return _password_mutation(
        payload=payload,
        db=db,
        session_token=session_token,
        csrf_cookie=csrf_cookie,
        csrf_header=csrf_header,
        correlation_id=correlation_id,
        kind=SessionKind.NORMAL,
    )


@router.post("/password/remediate", status_code=status.HTTP_204_NO_CONTENT)
def password_remediate(
    payload: PasswordChangeRequest,
    db: Annotated[Session, Depends(get_db_session)],
    correlation_id: Annotated[UUID, Header(alias="X-Correlation-ID")],
    session_token: Annotated[str | None, Cookie(alias=SESSION_COOKIE_NAME)] = None,
    csrf_cookie: Annotated[str | None, Cookie(alias=CSRF_COOKIE_NAME)] = None,
    csrf_header: Annotated[str | None, Header(alias=CSRF_HEADER_NAME)] = None,
) -> Response:
    return _password_mutation(
        payload=payload,
        db=db,
        session_token=session_token,
        csrf_cookie=csrf_cookie,
        csrf_header=csrf_header,
        correlation_id=correlation_id,
        kind=SessionKind.CREDENTIAL_REMEDIATION,
    )
