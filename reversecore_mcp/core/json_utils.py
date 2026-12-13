"""
High-performance JSON utilities backed by msgspec.

This module provides a drop-in replacement for the standard json module
with automatic fallback. It uses msgspec when available for fast JSON parsing
and serialization, falling back to the standard json module if msgspec is not
installed or cannot serialize a given object.

msgspec natively serializes some types that the standard json module rejects
(set, bytes as base64, Decimal as string), so ``default`` is not called for them.
"""

import json as _stdlib_json
from json import JSONDecodeError as JSONDecodeError
from typing import Any

try:
    import msgspec

    _MSGSPEC_AVAILABLE = True

    def loads(s: str | bytes) -> Any:
        """
        Parse JSON with msgspec (fast path).

        Raises the stdlib JSONDecodeError for any invalid input, including
        invalid UTF-8 and excessive nesting.
        """
        try:
            return msgspec.json.decode(s)
        except (msgspec.DecodeError, UnicodeError, RecursionError) as e:
            raise _stdlib_json.JSONDecodeError(str(e), str(s), 0) from e

    def dumps(
        obj: Any,
        indent: int | None = None,
        ensure_ascii: bool = True,
        default: Any | None = None,
    ) -> str:
        """
        Serialize object to JSON with msgspec (fast path).

        Note: only 2-space indentation is supported on the fast path.
        Any non-None indent value results in 2-space pretty-printing.

        Note: output is always UTF-8 (non-ASCII is not escaped).
        The ensure_ascii parameter only applies to the stdlib fallback.

        Args:
            obj: Python object to serialize
            indent: If provided (any non-None value), pretty-print with 2-space indentation
            ensure_ascii: Kept for API compatibility
            default: Callable to serialize non-serializable objects

        Returns:
            JSON string
        """
        try:
            result = msgspec.json.encode(obj, enc_hook=default)
            if indent is not None:
                result = msgspec.json.format(result, indent=2)
            return result.decode("utf-8")
        except (TypeError, UnicodeError, msgspec.EncodeError):
            # e.g. str/int subclasses or lone surrogates: let stdlib handle them
            return _stdlib_json.dumps(
                obj, indent=indent, ensure_ascii=ensure_ascii, default=default
            )

except ImportError:
    # Fallback to standard library json
    _MSGSPEC_AVAILABLE = False

    def loads(s: str | bytes) -> Any:
        """
        Parse JSON with standard library (fallback).

        Args:
            s: JSON string or bytes to parse

        Returns:
            Parsed Python object
        """
        if isinstance(s, bytes):
            s = s.decode("utf-8")
        return _stdlib_json.loads(s)

    def dumps(
        obj: Any,
        indent: int | None = None,
        ensure_ascii: bool = True,
        default: Any | None = None,
    ) -> str:
        """
        Serialize object to JSON with standard library (fallback).

        Args:
            obj: Python object to serialize
            indent: If provided, pretty-print with indentation
            ensure_ascii: If True, escape non-ASCII characters
            default: Callable to serialize non-serializable objects

        Returns:
            JSON string
        """
        return _stdlib_json.dumps(obj, indent=indent, ensure_ascii=ensure_ascii, default=default)


def is_msgspec_available() -> bool:
    """
    Check if msgspec is available.

    Returns:
        True if msgspec is installed and being used, False if using fallback
    """
    return _MSGSPEC_AVAILABLE


# For compatibility, expose the same interface as json module
__all__ = ["loads", "dumps", "is_msgspec_available", "JSONDecodeError"]
