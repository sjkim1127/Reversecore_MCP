"""Per-client request rate limiting for the HTTP transport."""

from __future__ import annotations

import math
import time

from limits import parse
from limits.storage import MemoryStorage
from limits.strategies import FixedWindowRateLimiter
from starlette.responses import JSONResponse

from reversecore_mcp.web.middleware import PUBLIC_HEALTH_PATHS, ASGIApp


def _is_exempt(path: str) -> bool:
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

    Args:
        app: The application to protect.
        limit: Requests per minute allowed outside /mcp.
        mcp_limit: Requests per minute allowed for /mcp.
    """

    def __init__(self, app: ASGIApp, limit: int, mcp_limit: int):
        self.app = app
        self._limiter = FixedWindowRateLimiter(MemoryStorage())
        self._http_limit = parse(f"{limit}/minute")
        self._mcp_limit = parse(f"{mcp_limit}/minute")

    async def __call__(self, scope, receive, send):
        path = scope.get("path", "")
        if scope["type"] != "http" or _is_exempt(path):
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
