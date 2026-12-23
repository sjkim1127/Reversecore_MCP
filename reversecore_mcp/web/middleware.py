"""ASGI security middleware used by the HTTP transport."""

from __future__ import annotations

import ipaddress
import math
import re
import time
from collections.abc import Awaitable, Callable, Iterable
from typing import Any
from urllib.parse import urlsplit

from starlette.responses import JSONResponse

ASGIApp = Callable[
    [dict[str, Any], Callable[..., Awaitable[Any]], Callable[..., Awaitable[Any]]],
    Awaitable[None],
]

# Health probes stay reachable for orchestrators: they reveal nothing.
PUBLIC_HEALTH_PATHS = frozenset({"/health", "/health/live", "/health/ready"})

LOOPBACK_HOSTNAMES = frozenset({"localhost", "127.0.0.1", "::1"})

# host[:port], with IPv6 literals in brackets
_NETLOC_PATTERN = re.compile(
    r"(?:\[(?P<v6>[0-9A-Fa-f:.]+)\]|(?P<name>[^\[\]:/@?#\s]+))(?::\d{1,5})?"
)


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))

                def has_header(name_bytes):
                    return any(header[0].lower() == name_bytes for header in headers)

                if not has_header(b"strict-transport-security"):
                    headers.append(
                        (
                            b"strict-transport-security",
                            b"max-age=31536000; includeSubDomains",
                        )
                    )
                if not has_header(b"x-content-type-options"):
                    headers.append((b"x-content-type-options", b"nosniff"))
                if not has_header(b"x-frame-options"):
                    headers.append((b"x-frame-options", b"DENY"))
                if not has_header(b"content-security-policy"):
                    headers.append((b"content-security-policy", b"default-src 'self'"))

                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_wrapper)


class LoopbackOnlyMiddleware:
    """Restrict unauthenticated HTTP access to loopback clients.

    Containerized servers may need to listen on ``0.0.0.0`` so a public health
    probe can reach them. When no API key is configured, this middleware keeps
    all non-health routes private while preserving the existing public liveness
    contract.
    """

    PUBLIC_PATHS = PUBLIC_HEALTH_PATHS

    def __init__(self, app: ASGIApp):
        self.app = app

    @staticmethod
    def _is_loopback(scope: dict[str, Any]) -> bool:
        client = scope.get("client")
        if not client:
            return False

        host = str(client[0]).strip()
        if host.lower() == "localhost":
            return True

        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return False

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path in self.PUBLIC_PATHS or self._is_loopback(scope):
            await self.app(scope, receive, send)
            return

        response = JSONResponse(
            status_code=403,
            content={
                "detail": "MCP_API_KEY is required for non-loopback HTTP access.",
            },
        )
        await response(scope, receive, send)


def _hostname(netloc: str) -> str | None:
    """Return the normalized host name of a ``host[:port]`` value, or None if malformed."""
    match = _NETLOC_PATTERN.fullmatch(netloc.strip())
    if match is None:
        return None
    return (match["v6"] or match["name"]).lower().rstrip(".")


class HostOriginGuardMiddleware:
    """Reject requests carrying an untrusted Host or Origin header.

    Without an API key the loopback bind is all that protects the server, and a
    web page can reach loopback: by rebinding its own host name to 127.0.0.1 (the
    Host header then carries the attacker's name) or by posting a form cross-site
    (the Origin header carries the attacker's site).

    Args:
        app: The application to protect.
        allowed_hosts: Host names accepted besides loopback. "*" disables the
            Host check.
        allowed_origins: Exact origins accepted besides those of an allowed host.
            "*" disables the Origin check.
    """

    def __init__(
        self,
        app: ASGIApp,
        allowed_hosts: Iterable[str] = (),
        allowed_origins: Iterable[str] = (),
    ):
        self.app = app
        self.allowed_hosts = LOOPBACK_HOSTNAMES | {
            host.strip().strip("[]").lower().rstrip(".") for host in allowed_hosts
        }
        self.allowed_origins = {origin.strip().rstrip("/").lower() for origin in allowed_origins}

    def _host_allowed(self, host: str) -> bool:
        return "*" in self.allowed_hosts or _hostname(host) in self.allowed_hosts

    def _origin_allowed(self, origin: str) -> bool:
        if "*" in self.allowed_origins or origin.rstrip("/").lower() in self.allowed_origins:
            return True
        try:
            parts = urlsplit(origin)
        except ValueError:
            return False
        # "null" (sandboxed frames, local files) has no scheme and is rejected.
        return parts.scheme in ("http", "https") and _hostname(parts.netloc) in self.allowed_hosts

    def _rejection(self, scope: dict[str, Any]) -> str | None:
        headers = [
            (name.lower(), value.decode("latin-1")) for name, value in scope.get("headers", [])
        ]
        hosts = [value for name, value in headers if name == b"host"]
        if len(hosts) != 1 or not self._host_allowed(hosts[0]):
            return (
                "Untrusted Host header. Add the host name to MCP_ALLOWED_HOSTS or set MCP_API_KEY."
            )
        if not all(self._origin_allowed(value) for name, value in headers if name == b"origin"):
            return "Untrusted Origin header. Add the origin to ALLOWED_ORIGINS or set MCP_API_KEY."
        return None

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket") or scope.get("path") in PUBLIC_HEALTH_PATHS:
            await self.app(scope, receive, send)
            return

        reason = self._rejection(scope)
        if reason is None:
            await self.app(scope, receive, send)
        elif scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
        else:
            await JSONResponse(status_code=403, content={"detail": reason})(scope, receive, send)


def _is_rate_limit_exempt(path: str) -> bool:
    """Health probes, dashboard assets and the long-lived SSE stream are not counted."""
    return (
        path in PUBLIC_HEALTH_PATHS
        or path.startswith("/dashboard/static/")
        or path == "/mcp/sse"
        or path.startswith("/mcp/sse/")
    )


class RateLimitMiddleware:
    """Limit requests per client address, including mounted applications.

    It decides from the request path alone, so routers and mounts are covered.
    MCP traffic has its own, larger budget because one analysis takes many calls.
    It needs the optional 'limits' package.

    Args:
        app: The application to protect.
        limit: Requests per minute allowed outside /mcp.
        mcp_limit: Requests per minute allowed for /mcp.
    """

    def __init__(self, app: ASGIApp, limit: int, mcp_limit: int):
        # Imported here so that this module loads without the 'http' extra
        from limits import parse
        from limits.storage import MemoryStorage
        from limits.strategies import FixedWindowRateLimiter

        self.app = app
        self._limiter = FixedWindowRateLimiter(MemoryStorage())
        self._http_limit = parse(f"{limit}/minute")
        self._mcp_limit = parse(f"{mcp_limit}/minute")

    async def __call__(self, scope, receive, send):
        path = scope.get("path", "")
        if scope["type"] != "http" or _is_rate_limit_exempt(path):
            await self.app(scope, receive, send)
            return

        if path == "/mcp" or path.startswith("/mcp/"):
            bucket, limit = "mcp", self._mcp_limit
        else:
            bucket, limit = "http", self._http_limit
        client = scope.get("client")
        address = str(client[0]) if client else "unknown"

        if self._limiter.hit(limit, bucket, address):
            await self.app(scope, receive, send)
            return

        reset_time = self._limiter.get_window_stats(limit, bucket, address).reset_time
        response = JSONResponse(
            status_code=429,
            content={"error": f"Rate limit exceeded: {limit}"},
            headers={"Retry-After": str(max(1, math.ceil(reset_time - time.time())))},
        )
        await response(scope, receive, send)
