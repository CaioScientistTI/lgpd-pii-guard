"""Logging filter and framework-agnostic ASGI middleware for LGPD PII protection."""

from __future__ import annotations

import logging
from typing import Any, Awaitable, Callable, Iterable

from .redactor import redact_text


class PiiSafeLogFilter(logging.Filter):
    """Python logging.Filter that redacts LGPD PII and secrets before records hit handlers."""

    def __init__(self, *, known_names: Iterable[str] = (), redact_uuid_pix: bool = False) -> None:
        super().__init__()
        self._known_names = tuple(known_names)
        self._redact_uuid_pix = redact_uuid_pix

    def filter(self, record: logging.LogRecord) -> bool:
        rendered = record.getMessage()
        sanitized = redact_text(
            rendered,
            known_names=self._known_names,
            redact_uuid_pix=self._redact_uuid_pix,
        ).text
        record.msg = sanitized
        record.args = ()
        return True


class NoStorePiiHeadersASGIMiddleware:
    """Zero-dependency ASGI middleware enforcing `Cache-Control: no-store` on PII routes.

    Compatible with FastAPI, Starlette, Quart, and Django ASGI.
    """

    def __init__(
        self,
        app: Callable[[dict[str, Any], Any, Any], Awaitable[None]],
        *,
        protected_prefixes: Iterable[str] = ("/api/",),
    ) -> None:
        self.app = app
        self.protected_prefixes = tuple(protected_prefixes)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        should_protect = any(path.startswith(prefix) for prefix in self.protected_prefixes)
        if not should_protect:
            await self.app(scope, receive, send)
            return

        async def send_with_no_store(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers", []))
                has_cc = any(k.lower() == b"cache-control" for k, _ in headers)
                if not has_cc:
                    headers.append((b"cache-control", b"no-store"))
                    message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_no_store)
