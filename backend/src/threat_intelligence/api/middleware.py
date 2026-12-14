"""Pure ASGI middleware: request context and logging, security headers, cross-origin protection."""

import logging
import re
import time
import uuid
from collections.abc import Iterable
from urllib.parse import urlsplit

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from threat_intelligence.logging_config import request_id_var

access_logger = logging.getLogger("threat_intelligence.access")

_REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}


class RequestContextMiddleware:
    """Assign a request ID, expose it as ``X-Request-ID`` and log one line per request.

    A client-supplied ID is reused only if it matches a conservative pattern. The access
    log records the path without the query string.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        incoming = Headers(scope=scope).get("x-request-id", "")
        request_id = incoming if _REQUEST_ID_PATTERN.fullmatch(incoming) else uuid.uuid4().hex
        token = request_id_var.set(request_id)
        status_code = 500
        started = time.perf_counter()

        async def send_with_context(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message["status"]
                MutableHeaders(scope=message)["X-Request-ID"] = request_id
            await send(message)

        try:
            await self.app(scope, receive, send_with_context)
        finally:
            access_logger.info(
                "request completed",
                extra={
                    "method": scope["method"],
                    "path": scope["path"],
                    "status_code": status_code,
                    "duration_ms": round((time.perf_counter() - started) * 1000, 2),
                },
            )
            request_id_var.reset(token)


class SecurityHeadersMiddleware:
    """Add conservative security headers to every API response."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in SECURITY_HEADERS.items():
                    headers.setdefault(name, value)
            await send(message)

        await self.app(scope, receive, send_with_headers)


class CrossOriginProtectionMiddleware:
    """Reject cross-origin browser requests with unsafe methods (CSRF protection).

    Modelled on Go's ``net/http.CrossOriginProtection``:

    * Safe methods are always allowed.
    * ``Sec-Fetch-Site: same-origin`` or ``none`` is allowed.
    * Any other ``Sec-Fetch-Site`` value is allowed only from a trusted origin.
    * Without ``Sec-Fetch-Site``, a request with no ``Origin`` comes from a non-browser
      client and is allowed; otherwise ``Origin`` must be trusted or match ``Host``.
    """

    def __init__(self, app: ASGIApp, trusted_origins: Iterable[str] = ()) -> None:
        self.app = app
        self.trusted_origins = frozenset(origin.lower() for origin in trusted_origins)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] in SAFE_METHODS:
            await self.app(scope, receive, send)
            return
        if self.is_allowed(Headers(scope=scope)):
            await self.app(scope, receive, send)
            return
        response = JSONResponse({"detail": "Cross-origin request rejected"}, status_code=403)
        await response(scope, receive, send)

    def is_allowed(self, headers: Headers) -> bool:
        origin = headers.get("origin")
        fetch_site = headers.get("sec-fetch-site")
        if fetch_site is not None:
            if fetch_site in {"same-origin", "none"}:
                return True
            return origin is not None and origin.lower() in self.trusted_origins
        if origin is None:
            return True
        if origin.lower() in self.trusted_origins:
            return True
        host = headers.get("host")
        return host is not None and urlsplit(origin).netloc.lower() == host.lower()
