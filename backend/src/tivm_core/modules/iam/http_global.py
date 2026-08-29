"""Dependencies HTTP para autorización global explícita, sin endpoints propios."""

from collections.abc import Callable, Generator
from typing import Annotated

from fastapi import Cookie, Depends, HTTPException, Request, status
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from tivm_core.db.session import get_db_session
from tivm_core.modules.iam.global_access import (
    GlobalAccessContext,
    GlobalAccessPersistenceError,
    resolve_global_access,
)
from tivm_core.modules.iam.http_auth import SESSION_COOKIE_NAME
from tivm_core.modules.iam.role_models import PLATFORM_CAPABILITY_CODES

DatabaseSession = Annotated[Session, Depends(get_db_session, scope="function")]
SessionCookie = Annotated[str | None, Cookie(alias=SESSION_COOKIE_NAME)]


def get_global_access_context(
    request: Request,
    db: DatabaseSession,
    session_token: SessionCookie = None,
) -> Generator[GlobalAccessContext]:
    """Resuelve autorización en cada request; la proyección cliente nunca autoriza."""
    try:
        with db.begin():
            request.state.authenticated_activity = True
            if session_token is None:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")
            access = resolve_global_access(db.connection(), session_token)
            if access is None:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")
            yield access
    except HTTPException:
        raise
    except (GlobalAccessPersistenceError, SQLAlchemyError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Service unavailable"
        ) from None


def require_global_capability(
    capability_code: str,
) -> Callable[[GlobalAccessContext], GlobalAccessContext]:
    """Crea una dependency que acepta únicamente capabilities PLATFORM canónicas."""
    if capability_code not in PLATFORM_CAPABILITY_CODES:
        raise ValueError("unknown platform capability")

    def dependency(
        access: Annotated[
            GlobalAccessContext,
            Depends(get_global_access_context, scope="function"),
        ],
    ) -> GlobalAccessContext:
        if capability_code not in access.capability_codes:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden")
        return access

    dependency.__tivm_global_capability_code__ = capability_code  # type: ignore[attr-defined]
    return dependency
