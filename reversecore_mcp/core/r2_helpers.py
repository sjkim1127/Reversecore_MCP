"""
Shared helper functions for Radare2 operations.

This module provides common utilities used across multiple tool modules
to avoid circular dependencies between tools.

Functions:
    - _strip_address_prefixes: Remove common address prefixes
    - _escape_mermaid_chars: Escape special characters for Mermaid diagrams
    - _get_r2_project_name: Generate unique project names
    - _calculate_dynamic_timeout: Calculate timeout based on file size
    - _build_r2_cmd: Build radare2 command list
    - _execute_r2_command: Execute radare2 commands asynchronously
    - _extract_first_json: Extract JSON from noisy output
    - _parse_json_output: Parse JSON from command output
    - seek_commands / split_seek_output: Seek to a symbol and detect failure
    - maps_commands / split_maps_output / mapped_size: Check that memory is mapped
"""

import hashlib
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from reversecore_mcp.core import json_utils as json
from reversecore_mcp.core.exceptions import ToolExecutionError
from reversecore_mcp.core.execution import execute_subprocess_async
from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.result import ToolResult, failure

logger = get_logger(__name__)

# File size thresholds for adaptive analysis
SMALL_FILE_MB = 10  # Files under this use 'aaa' (full analysis)
MEDIUM_FILE_MB = 50  # Files under this use 'aa' (basic analysis)
LARGE_FILE_MB = 200  # Files under this use 'aab' (minimal analysis)
# Files over LARGE_FILE_MB use '-n' (no analysis)

# OPTIMIZATION: Pre-compile patterns for better performance
_ADDRESS_PREFIX_PATTERN = re.compile(r"(0x|sym\.|fcn\.)")
_MERMAID_ESCAPE_CHARS = str.maketrans({'"': "'", "(": "[", ")": "]"})
_R2_ANALYSIS_COMMANDS = frozenset({"aa", "aaa"})
_LITERAL_ADDRESS_PATTERN = re.compile(
    r"(?:0[xX][0-9a-fA-F]+|\d+)(?:[+-](?:0[xX][0-9a-fA-F]+|\d+))*\Z"
)
_LITERAL_TERM_PATTERN = re.compile(r"([+-]?)(0[xX][0-9a-fA-F]+|\d+)")

# radare2 keeps the current offset when it cannot resolve the operand of "s".
# Seeking here first makes that failure visible: no binary maps this address.
SEEK_SENTINEL = 0xFFFFFFFFFFFFFFF1
SEEK_MARKER = "RCMCP_SEEK"

MAPS_MARKER = "RCMCP_MAPS"
# "mem." maps are the ESIL stack that analysis or "aeim" adds, not file content.
_EMULATION_MAP_PREFIX = "mem."


def strip_address_prefixes(address: str) -> str:
    """
    Efficiently strip common address prefixes using regex.

    This is faster than chained .replace() calls for multiple patterns.

    Args:
        address: Address string with potential prefixes

    Returns:
        Address string with prefixes removed
    """
    return _ADDRESS_PREFIX_PATTERN.sub("", address)


def r2_address(item: dict[str, Any], default: int | None = None) -> int | None:
    """
    Read the address of a radare2 JSON record.

    radare2 6 renamed the ``offset`` key of functions and instructions to
    ``addr``; radare2 5 still emits ``offset``.

    Args:
        item: A record from ``aflj``, ``pdfj``, ``pdj`` and similar commands
        default: Value returned when the record carries no address

    Returns:
        The address, or ``default`` if the record has none
    """
    value = item.get("addr")
    if value is None:
        value = item.get("offset")
    return default if value is None else value


def escape_mermaid_chars(text: str) -> str:
    """
    Efficiently escape Mermaid special characters using str.translate().

    This is faster than chained .replace() calls for multiple characters.

    Args:
        text: Text to escape

    Returns:
        Escaped text safe for Mermaid diagrams
    """
    return text.translate(_MERMAID_ESCAPE_CHARS)


@lru_cache(maxsize=128)
def get_r2_project_name(file_path: str) -> str:
    """
    Generate a unique project name based on file path hash.

    Cached to avoid repeated MD5 computation for the same file path.

    Args:
        file_path: Path to the binary file

    Returns:
        MD5 hash of the absolute file path
    """
    abs_path = str(Path(file_path).resolve())
    return hashlib.md5(abs_path.encode(), usedforsecurity=False).hexdigest()


def _get_file_stat_key(file_path: str | Path) -> tuple[str, int, int]:
    """Return a cache key tuple: (resolved_path, file_size, mtime_ns).

    If the file cannot be stat'd (e.g. does not exist or permission error),
    returns (resolved_path, -1, -1).
    """
    try:
        resolved = str(Path(file_path).resolve())
        st = os.stat(resolved)
        return (resolved, st.st_size, st.st_mtime_ns)
    except OSError:
        try:
            resolved = str(Path(file_path).resolve())
        except Exception:
            resolved = str(file_path)
        return (resolved, -1, -1)


@lru_cache(maxsize=128)
def _calculate_dynamic_timeout_cached(
    stat_key: tuple[str, int, int], base_timeout: int = 300
) -> int:
    _resolved_path, size_bytes, _ = stat_key
    if size_bytes < 0:
        return base_timeout
    size_mb = size_bytes / (1024 * 1024)
    # Cap the dynamic addition to avoid extremely long timeouts (max +10 mins)
    additional_time = min(size_mb * 2, 600)
    return int(base_timeout + additional_time)


def calculate_dynamic_timeout(file_path: str | Path, base_timeout: int = 300) -> int:
    """Calculate timeout based on file size.

    Strategy: Base timeout + 2 seconds per MB of file size.
    Cached by file identity (path, size, mtime) to avoid repeated file stat calls,
    while automatically invalidating when file content or size changes.

    Args:
        file_path: Path to the binary file
        base_timeout: Base timeout in seconds

    Returns:
        Calculated timeout in seconds
    """
    key = _get_file_stat_key(file_path)
    return _calculate_dynamic_timeout_cached(key, base_timeout)


calculate_dynamic_timeout.cache_clear = (  # type: ignore[attr-defined]
    _calculate_dynamic_timeout_cached.cache_clear
)
calculate_dynamic_timeout.cache_info = (  # type: ignore[attr-defined]
    _calculate_dynamic_timeout_cached.cache_info
)


@lru_cache(maxsize=256)
def _get_adaptive_analysis_level_cached(
    stat_key: tuple[str, int, int], requested_level: str = "aaa"
) -> str:
    if requested_level == "-n":
        return "-n"

    _resolved_path, size_bytes, _ = stat_key
    if size_bytes < 0:
        return requested_level

    file_size_mb = size_bytes / (1024 * 1024)

    # Adaptive analysis based on file size
    if file_size_mb < SMALL_FILE_MB:
        # Small files: full analysis is fast
        return "aaa"
    elif file_size_mb < MEDIUM_FILE_MB:
        # Medium files: basic analysis only
        logger.debug(f"File {file_size_mb:.1f}MB > {SMALL_FILE_MB}MB, using 'aa' instead of 'aaa'")
        return "aa"
    elif file_size_mb < LARGE_FILE_MB:
        # Large files: minimal analysis
        # "aa" is the lightest analysis that radare2 5.x and 6.x both accept
        logger.debug(f"File {file_size_mb:.1f}MB > {MEDIUM_FILE_MB}MB, using 'aa'")
        return "aa"
    else:
        # Very large files: no analysis to prevent timeout
        logger.warning(f"File {file_size_mb:.1f}MB > {LARGE_FILE_MB}MB, skipping analysis")
        return "-n"


def get_adaptive_analysis_level(file_path: str | Path, requested_level: str = "aaa") -> str:
    """Determine optimal analysis level based on file size.

    Cached by file identity (path, size, mtime) to prevent stale analysis levels
    when files are replaced or modified in-place.

    Args:
        file_path: Path to the binary file
        requested_level: Requested analysis level (may be overridden)

    Returns:
        Optimal analysis level for the file size
    """
    if requested_level == "-n":
        return "-n"
    key = _get_file_stat_key(file_path)
    return _get_adaptive_analysis_level_cached(key, requested_level)


get_adaptive_analysis_level.cache_clear = (  # type: ignore[attr-defined]
    _get_adaptive_analysis_level_cached.cache_clear
)
get_adaptive_analysis_level.cache_info = (  # type: ignore[attr-defined]
    _get_adaptive_analysis_level_cached.cache_info
)


def build_r2_cmd(file_path: str, r2_commands: list[str], analysis_level: str = "aaa") -> list[str]:
    """
    Build radare2 command with adaptive analysis.

    Automatically adjusts analysis level based on file size to prevent
    timeouts on large binaries.

    Args:
        file_path: Path to the binary file
        r2_commands: List of radare2 commands to execute
        analysis_level: Requested analysis level (may be adjusted)

    Returns:
        Complete command list for subprocess execution
    """
    base_cmd = ["r2", "-q"]

    # Apply adaptive analysis based on file size
    effective_level = get_adaptive_analysis_level(file_path, analysis_level)

    # We use 'e scr.color=0' to ensure no color codes in output
    setup_cmds = ["e scr.color=0"]

    # "-n" here means "do not analyse". It must not become radare2's own -n flag,
    # which also skips loading headers, symbols and strings and leaves every info
    # command empty and every virtual address unmapped.
    if effective_level != "-n":
        setup_cmds.append(effective_level)

    return base_cmd + ["-c", ";".join(setup_cmds + r2_commands), str(file_path)]


def analysis_is_skipped(file_path: str | Path) -> bool:
    """Whether the file is too large for radare2 to analyse it.

    Commands that depend on analysis (functions, cross-references, graphs) then
    come back empty, which callers must not report as a finding.
    """
    return get_adaptive_analysis_level(file_path, "aaa") == "-n"


def analysis_skipped_failure() -> ToolResult:
    """Failure for a result that would need the analysis that was skipped."""
    return failure(
        "ANALYSIS_SKIPPED",
        f"The file is at least {LARGE_FILE_MB} MB, so radare2 analysis is skipped "
        "and this result cannot be computed.",
        hint="Use information or disassembly-at-address commands (iI, iz, is, pd N @ address).",
    )


def is_literal_address(target: str) -> bool:
    """Whether ``target`` is a number (with optional offsets) rather than a name."""
    return _LITERAL_ADDRESS_PATTERN.match(target) is not None


def seek_commands(target: str) -> list[str]:
    """radare2 commands that seek to ``target`` and report where they ended up.

    A plain ``s <unknown name>`` only logs an error and stays where it was, so
    every following command silently operates on the entry point. Run these
    first and pass the output to ``split_seek_output``.

    Args:
        target: Validated address or symbol name

    Returns:
        Commands to run before the commands that use the current offset
    """
    if is_literal_address(target):
        return [f"s {target}"]
    return [
        f"s {SEEK_SENTINEL:#x}",
        f"s {target}",
        f"?e {SEEK_MARKER}",
        "s",
        f"?e {SEEK_MARKER}",
    ]


def split_seek_output(output: str, target: str) -> tuple[int | None, str]:
    """Separate the result of ``seek_commands`` from the rest of the output.

    Args:
        output: Output of a radare2 run that started with ``seek_commands(target)``
        target: The same target that was passed to ``seek_commands``

    Returns:
        Tuple of (resolved address, or None if the target does not exist;
        output of the commands that followed the seek)

    Raises:
        ToolExecutionError: If the output carries no seek result, so it is
            unknown what the following commands operated on.
    """
    if is_literal_address(target):
        address = 0
        for sign, term in _LITERAL_TERM_PATTERN.findall(target):
            value = int(term, 16 if term[:2].lower() == "0x" else 10)
            address += -value if sign == "-" else value
        return address, output

    parts = output.split(SEEK_MARKER, 2)
    offset = parts[1].strip() if len(parts) == 3 else ""
    if not _LITERAL_ADDRESS_PATTERN.match(offset):
        raise ToolExecutionError(f"radare2 did not report whether '{target}' could be resolved")
    resolved = int(offset, 16)
    return (None if resolved == SEEK_SENTINEL else resolved), parts[2].lstrip("\r\n")


def symbol_not_found(target: str, similar: list[str] | None = None) -> ToolResult:
    """Failure for a name or expression that radare2 cannot resolve.

    Args:
        target: The name that was asked for
        similar: Symbols with a resembling name, which may be other functions
    """
    hint = "List the known names with run_radare2 'afl' or 'is', or pass a hex address."
    if similar:
        hint = (
            f"Similar names, which may be other functions: {', '.join(similar)}. "
            "Pass one of them exactly if it is the one you mean."
        )
    return failure(
        "SYMBOL_NOT_FOUND",
        f"'{target}' does not resolve to an address in this binary.",
        hint=hint,
    )


def maps_commands() -> list[str]:
    """radare2 commands that list the memory maps, followed by a marker.

    Pass the output to ``split_maps_output``.
    """
    return ["omj", f"?e {MAPS_MARKER}"]


def split_maps_output(output: str) -> tuple[str, str]:
    """Separate the result of ``maps_commands`` from the output that follows it.

    Args:
        output: Output of a radare2 run that continued with ``maps_commands()``

    Returns:
        Tuple of (map listing, output of the following commands)

    Raises:
        ToolExecutionError: If the output carries no map listing.
    """
    listing, marker, rest = output.partition(MAPS_MARKER)
    if not marker:
        raise ToolExecutionError("radare2 did not list its memory maps")
    return listing, rest.lstrip("\r\n")


def mapped_size(listing: str, address: int, size: int) -> int:
    """Count how many of ``size`` bytes starting at ``address`` are mapped.

    radare2 answers a read of unmapped memory with 0xff filler and no error, so
    the range has to be checked before bytes are reported as the file's.

    Args:
        listing: Output of ``omj``
        address: First address of the range
        size: Length of the range in bytes

    Returns:
        Number of leading bytes of the range that are mapped (0 to ``size``)

    Raises:
        ToolExecutionError: If radare2 did not list its maps.
    """
    maps = safe_parse_json_output(listing)
    if not isinstance(maps, list):
        raise ToolExecutionError("radare2 did not list its memory maps")

    # "to" is the last address of a map, not the one after it.
    ranges = sorted(
        (entry["from"], entry["to"] + 1)
        for entry in maps
        if not str(entry.get("name", "")).startswith(_EMULATION_MAP_PREFIX)
    )
    end = address
    for start, stop in ranges:
        if start > end:
            break
        end = max(end, stop)
    return min(size, end - address)


def unmapped_address(target: str, address: int) -> ToolResult:
    """Failure for an address that the binary does not map."""
    return failure(
        "UNMAPPED_ADDRESS",
        f"'{target}' ({address:#x}) is not fully mapped in this binary.",
        hint="List the mapped ranges with run_radare2 'iS', or pass an address inside one.",
    )


# Global reference to r2_pool (lazy-loaded to avoid circular imports)
_r2_pool = None


def _get_r2_pool():
    """Get r2_pool singleton, lazy-loading to avoid circular imports."""
    global _r2_pool
    if _r2_pool is None:
        try:
            from reversecore_mcp.core.container import get_r2_pool

            _r2_pool = get_r2_pool()
        except ImportError:
            try:
                from reversecore_mcp.core.r2_pool import r2_pool

                _r2_pool = r2_pool
            except ImportError:
                pass
    return _r2_pool


async def execute_r2_command(
    file_path: Path,
    r2_commands: list[str],
    analysis_level: str = "aaa",
    max_output_size: int = 10_000_000,
    base_timeout: int = 300,
    skip_cache: bool = False,
) -> tuple[str, int]:
    """
    Execute radare2 commands with analysis caching.

    This helper consolidates the repeated pattern of:
    1. Check if file already analyzed (cache hit = skip analysis)
    2. Calculate dynamic timeout
    3. Build r2 command with adaptive analysis level
    4. Execute subprocess
    5. Mark file as analyzed for future calls

    Performance optimization:
    - First call: runs full analysis (slow)
    - Subsequent calls: skips analysis (fast) - uses cached r2 session

    Args:
        file_path: Path to the binary file (already validated)
        r2_commands: List of radare2 commands to execute
        analysis_level: Requested analysis level (may be adapted)
        max_output_size: Maximum output size in bytes
        base_timeout: Base timeout in seconds
        skip_cache: Force fresh analysis (ignore cache)

    Returns:
        Tuple of (output, bytes_read)
    """
    file_path_str = str(file_path)

    # NOTE: Previously had is_analyzed() cache that set "-n" flag, but this was buggy.
    # Subprocess is independent from r2_pool sessions - analysis state is NOT shared.
    # Each subprocess must perform its own analysis.

    # Apply adaptive analysis based on file size (P1 optimization)
    effective_level = get_adaptive_analysis_level(file_path_str, analysis_level)

    effective_timeout = calculate_dynamic_timeout(file_path_str, base_timeout)
    cmd = build_r2_cmd(file_path_str, r2_commands, effective_level)

    output, bytes_read = await execute_subprocess_async(
        cmd,
        max_output_size=max_output_size,
        timeout=effective_timeout,
    )

    return output, bytes_read


def extract_first_json(text: str) -> str | None:
    """
    Extract the first valid JSON object or array from a string.

    Handles nested structures and ignores surrounding garbage.
    Optimized to O(n) by minimizing redundant scanning.

    Args:
        text: Input text potentially containing JSON

    Returns:
        The extracted JSON string, or None if no valid JSON found
    """
    text = text.strip()
    if not text:
        return None

    # Quick optimization: Try parsing the whole string first
    if text[0] in ("{", "["):
        try:
            json.loads(text)
            return text
        except json.JSONDecodeError:
            pass

    # Need to extract JSON from noisy output
    i = 0
    text_len = len(text)

    while i < text_len:
        char = text[i]

        # Skip non-JSON start characters
        if char not in ("{", "["):
            i += 1
            continue

        # Found potential JSON start - check for false positives
        if i + 1 < text_len and text[i + 1] in (" ", "\t"):
            next_idx = i + 2
            while next_idx < text_len and text[next_idx] in (" ", "\t", "\n", "\r"):
                next_idx += 1
            if next_idx < text_len and text[next_idx] == char:
                i += 1
                continue

        # Try to extract JSON starting from this position
        stack = []
        start_idx = i
        in_string = False
        escape_next = False
        j = i

        while j < text_len:
            c = text[j]

            if escape_next:
                escape_next = False
                j += 1
                continue

            if c == "\\" and in_string:
                escape_next = True
                j += 1
                continue

            if c == '"':
                in_string = not in_string
                j += 1
                continue

            if not in_string:
                if c in ("{", "["):
                    stack.append(c)
                elif c in ("}", "]"):
                    if not stack:
                        break

                    last = stack[-1]
                    if (c == "}" and last == "{") or (c == "]" and last == "["):
                        stack.pop()
                        if not stack:
                            candidate = text[start_idx : j + 1]
                            try:
                                json.loads(candidate)
                                return candidate
                            except json.JSONDecodeError:
                                i = j + 1
                                break
                    else:
                        break

            j += 1

        if i == start_idx:
            i += 1

    return None


def safe_parse_json_output(output: str) -> Any:
    """Like ``parse_json_output`` but returns None when the output holds no valid JSON.

    Radare2 prints nothing for a command that has no result (for example ``pdfj``
    at an address that is not analyzed yet), which is not an error for callers
    that iterate over many functions.
    """
    try:
        return parse_json_output(output)
    except (json.JSONDecodeError, TypeError, ValueError):
        return None


def parse_json_output(output: str):
    """
    Safely parse JSON from command output.

    Tries to extract JSON from output that may contain non-JSON text
    (like warnings, debug messages, etc.) and parse it.

    Args:
        output: Raw command output that may contain JSON

    Returns:
        Parsed JSON object (dict/list) or None if parsing fails

    Raises:
        json.JSONDecodeError: If JSON is found but invalid
    """
    json_str = extract_first_json(output)

    if json_str is not None:
        try:
            return json.loads(json_str)
        except json.JSONDecodeError:
            pass

    return json.loads(output)


def remove_analysis_commands(command: str) -> str:
    """
    Remove explicit radare2 analysis commands (aaa, aa) from a command string.

    Only whole commands are removed, so the same letters inside a symbol name or
    a grep filter (``iz~aaa``) are left alone.

    Args:
        command: Radare2 command string

    Returns:
        Command string with analysis commands removed
    """
    kept = [part for part in command.split(";") if part.strip() not in _R2_ANALYSIS_COMMANDS]
    return ";".join(kept).strip(" ;")


# Legacy aliases for backward compatibility (deprecated)
# These will be removed in a future version
_strip_address_prefixes = strip_address_prefixes
_escape_mermaid_chars = escape_mermaid_chars
_get_r2_project_name = get_r2_project_name
_calculate_dynamic_timeout = calculate_dynamic_timeout
_build_r2_cmd = build_r2_cmd
_execute_r2_command = execute_r2_command
_extract_first_json = extract_first_json
_parse_json_output = parse_json_output
