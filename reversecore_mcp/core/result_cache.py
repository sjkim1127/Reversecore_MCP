"""Decorator for caching ToolResult outputs based on binary hash and arguments."""

from __future__ import annotations

import functools
import hashlib
from inspect import iscoroutinefunction

from reversecore_mcp.core import json_utils as json
from reversecore_mcp.core.exceptions import ValidationError
from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.metrics import metrics_collector
from reversecore_mcp.core.result import ToolSuccess
from reversecore_mcp.tools.radare2.r2_db import get_cached_result, set_cached_result

logger = get_logger(__name__)


def cache_tool_result(
    tool_name: str,
    ttl: int | None = None,
    cache_kwargs: list[str] | None = None,
    cache_version: int = 1,
):
    """
    Decorator that caches ToolResult outputs based on binary hash and kwargs.

    Args:
        tool_name: Name of the tool (used for metrics and cache namespaces).
        ttl: Time to live in seconds (None = never expires).
        cache_kwargs: List of kwarg names to include in the cache key.
                     If None, all kwargs are included.
        cache_version: Bump to invalidate results persisted under an older contract.

    Note:
        The decorated function must accept 'file_path' as a keyword argument
        or as the first positional argument.
    """

    def decorator(func):
        if (
            not isinstance(cache_version, int)
            or isinstance(cache_version, bool)
            or cache_version < 1
        ):
            raise ValueError("cache_version must be a positive integer")
        if not iscoroutinefunction(func):
            raise TypeError(
                f"cache_tool_result can only be applied to async functions ({func.__name__} is sync)"
            )

        @functools.wraps(func)
        async def async_wrapper(*args, **kwargs):
            import inspect

            # Extract file_path
            sig = inspect.signature(func)
            bound_args = sig.bind(*args, **kwargs)
            bound_args.apply_defaults()

            file_path = bound_args.arguments.get("file_path")
            if not file_path:
                logger.warning(f"Cache bypassed for {tool_name}: no file_path found in arguments")
                return await func(*args, **kwargs)

            # Never consult the cache for a path outside the allowed directories;
            # let the tool itself produce the validation error.
            from reversecore_mcp.core.security import validate_file_path

            try:
                validate_file_path(str(file_path), read_only=True)
            except ValidationError:
                return await func(*args, **kwargs)

            # Build cache key from kwargs
            key_dict = {}
            for k, v in bound_args.arguments.items():
                if k == "file_path":
                    continue
                if cache_kwargs is not None and k not in cache_kwargs:
                    continue
                # Skip context parameters, self, etc.
                if k in ("ctx", "self", "cls"):
                    continue
                key_dict[k] = v

            # Serialize and hash the relevant kwargs
            try:
                sorted_dict = dict(sorted(key_dict.items()))
                sorted_json = json.dumps(sorted_dict)
            except TypeError:
                logger.warning(f"Cache bypassed for {tool_name}: kwargs not JSON serializable")
                return await func(*args, **kwargs)

            key_version = f"::v{cache_version}" if cache_version > 1 else ""
            cache_key = hashlib.sha256(
                f"{tool_name}{key_version}::{sorted_json}".encode()
            ).hexdigest()

            # Attempt to get from cache
            cached_result = await get_cached_result(file_path, cache_key)
            if cached_result is not None and isinstance(cached_result, ToolSuccess):
                if isinstance(cached_result.data, dict) and "evidence_id" in cached_result.data:
                    from reversecore_mcp.core.evidence_cache import get_evidence_cache

                    ev_id = cached_result.data.get("evidence_id")
                    if ev_id and get_evidence_cache().get(str(ev_id)) is None:
                        cached_result = None

            if cached_result is not None:
                metrics_collector.record_cache_hit(tool_name)
                logger.debug(f"Cache HIT for {tool_name} on {file_path}")
                if isinstance(cached_result, ToolSuccess):
                    meta = dict(cached_result.metadata or {})
                    meta["cache_hit"] = True
                    cached_result.metadata = meta
                return cached_result

            # Cache miss, execute actual function
            metrics_collector.record_cache_miss(tool_name)
            logger.debug(f"Cache MISS for {tool_name} on {file_path}")

            result = await func(*args, **kwargs)

            # Cache the result if successful
            if isinstance(result, ToolSuccess):
                await set_cached_result(file_path, tool_name, cache_key, result, ttl)

            return result

        return async_wrapper

    return decorator
