"""Touch sliding después del envío ASGI, acotado y sin reutilizar transacciones."""

import asyncio
import logging
from http.cookies import SimpleCookie
from typing import Any

import psycopg
from sqlalchemy.engine import make_url

from tivm_core.core.config import get_settings
from tivm_core.modules.iam.http_auth import SESSION_COOKIE_NAME
from tivm_core.modules.iam.session_tokens import digest_token

logger = logging.getLogger(__name__)
TOUCH_BUDGET_SECONDS = 0.5


def _session_cookie(scope: dict[str, Any]) -> str | None:
    headers = {key.lower(): value for key, value in scope.get("headers", ())}
    raw_cookie = headers.get(b"cookie")
    if raw_cookie is None:
        return None
    parsed = SimpleCookie()
    try:
        parsed.load(raw_cookie.decode("latin-1"))
    except (UnicodeDecodeError, ValueError):
        return None
    morsel = parsed.get(SESSION_COOKIE_NAME)
    return morsel.value if morsel is not None else None


def _eligible_path(scope: dict[str, Any]) -> bool:
    path = str(scope.get("path", ""))
    return (
        path == "/api/v1/auth/me"
        or path == "/api/v1/tenants"
        or path.startswith("/api/v1/tenants/")
    )


async def _touch(raw_token: str) -> None:
    try:
        digest = digest_token(raw_token)
        sqlalchemy_url = make_url(get_settings().app_database_url.get_secret_value())
        conninfo = sqlalchemy_url.set(drivername="postgresql").render_as_string(hide_password=False)
        async with asyncio.timeout(TOUCH_BUDGET_SECONDS):
            connection = await psycopg.AsyncConnection.connect(conninfo)
            async with connection, connection.transaction():
                await connection.execute("SET LOCAL lock_timeout = '100ms'")
                await connection.execute("SET LOCAL statement_timeout = '250ms'")
                await connection.execute("SELECT iam.touch_auth_session(%s)", (digest,))
    except (TimeoutError, psycopg.Error, ValueError, OSError):
        logger.warning("session touch failed", extra={"security_event": "SESSION_TOUCH_FAILED"})


class SlidingSessionTouchMiddleware:
    """Ejecuta exactamente un touch tras confirmar el último body ASGI."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or not _eligible_path(scope):
            await self.app(scope, receive, send)
            return
        raw_token = _session_cookie(scope)
        status_code: int | None = None
        sent_complete = False

        async def tracked_send(message: dict[str, Any]) -> None:
            nonlocal status_code, sent_complete
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
            await send(message)
            if message["type"] == "http.response.body" and not message.get("more_body", False):
                sent_complete = True

        await self.app(scope, receive, tracked_send)
        if (
            sent_complete
            and raw_token is not None
            and bool(scope.get("state", {}).get("authenticated_activity"))
            and status_code is not None
            and status_code < 500
            and status_code != 401
        ):
            callback = getattr(scope.get("app").state, "session_touch", _touch)
            await callback(raw_token)
