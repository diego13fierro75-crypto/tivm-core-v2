"""Semántica ASGI after-send del sliding touch."""

import asyncio
from typing import Any

import pytest

from tivm_core.modules.iam.session_touch import SlidingSessionTouchMiddleware


def test_touch_runs_once_only_after_final_body() -> None:
    order: list[str] = []

    async def application(scope: dict[str, Any], _receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok", "more_body": False})
        order.append("application-return")

    async def touch(_token: str) -> None:
        order.append("touch")

    class State:
        session_touch = staticmethod(touch)

    class App:
        state = State()

    scope = {
        "type": "http",
        "path": "/api/v1/auth/me",
        "app": App(),
        "state": {"authenticated_activity": True},
        "headers": [(b"cookie", b"__Host-vulnplatform_session=opaque")],
    }

    async def send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.body":
            order.append("final-send")

    asyncio.run(SlidingSessionTouchMiddleware(application)(scope, None, send))
    assert order == ["final-send", "application-return", "touch"]


@pytest.mark.parametrize("status", [401, 500, 503])
def test_touch_is_suppressed_for_ineligible_status(status: int) -> None:
    calls: list[str] = []

    async def application(_scope: dict[str, Any], _receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": status, "headers": []})
        await send({"type": "http.response.body", "body": b"", "more_body": False})

    async def touch(token: str) -> None:
        calls.append(token)

    class State:
        session_touch = staticmethod(touch)

    class App:
        state = State()

    scope = {
        "type": "http",
        "path": "/api/v1/tenants",
        "app": App(),
        "state": {"authenticated_activity": True},
        "headers": [(b"cookie", b"__Host-vulnplatform_session=opaque")],
    }

    async def send(_message: dict[str, Any]) -> None:
        return None

    asyncio.run(SlidingSessionTouchMiddleware(application)(scope, None, send))
    assert calls == []


def test_touch_is_suppressed_without_authenticated_marker() -> None:
    calls: list[str] = []

    async def application(_scope: dict[str, Any], _receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 422, "headers": []})
        await send({"type": "http.response.body", "body": b"", "more_body": False})

    async def touch(token: str) -> None:
        calls.append(token)

    class State:
        session_touch = staticmethod(touch)

    class App:
        state = State()

    scope = {
        "type": "http",
        "path": "/api/v1/tenants/not-a-uuid/access",
        "app": App(),
        "state": {},
        "headers": [(b"cookie", b"__Host-vulnplatform_session=opaque")],
    }

    async def send(_message: dict[str, Any]) -> None:
        return None

    asyncio.run(SlidingSessionTouchMiddleware(application)(scope, None, send))
    assert calls == []
