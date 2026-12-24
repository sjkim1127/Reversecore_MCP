"""
Radare2 MCP Tools - Direct port from r2mcp C implementation.

This module provides MCP-compatible tools that mirror the official r2mcp server,
enabling full radare2 functionality through the MCP protocol.

All tools are prefixed with 'Radare2_' for namespace clarity.

SECURITY PHILOSOPHY:
- All user inputs are strictly validated before passing to r2pipe
- Address/expression parameters are sanitized to prevent command injection
- Path validation uses the project's security module
- No shell=True, no f-strings with unsanitized input in commands
"""

from __future__ import annotations

import asyncio
import base64
import functools
import os
import re
import shutil
import time
from collections.abc import Awaitable, Callable
from typing import Any

from fastmcp import FastMCP

from reversecore_mcp.core import json_utils as json
from reversecore_mcp.core.config import get_config
from reversecore_mcp.core.decorators import log_execution
from reversecore_mcp.core.error_handling import handle_tool_errors
from reversecore_mcp.core.exceptions import ToolExecutionError, ValidationError
from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.metrics import track_metrics
from reversecore_mcp.core.plugin import Plugin
from reversecore_mcp.core.r2_helpers import (
    calculate_dynamic_timeout,
    is_literal_address,
    mapped_size,
    maps_commands,
    r2_address,
    safe_parse_json_output,
    seek_commands,
    split_maps_output,
    split_seek_output,
    symbol_not_found,
    unmapped_address,
)
from reversecore_mcp.core.r2_helpers import execute_r2_command as _execute_r2_command
from reversecore_mcp.core.result import ToolResult, failure, success
from reversecore_mcp.core.security import validate_file_path
from reversecore_mcp.core.validators import (
    validate_address_format,
    validate_tool_parameters,
)

# Import session management and utilities from r2_session module
from reversecore_mcp.tools.radare2.r2_session import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    R2Session,
    _arch_override_cmds,
    _filter_lines_by_regex_async,
    _filter_named_functions,
    _is_regex_filter_error,
    _paginate_text,
    _sanitize_for_r2_cmd,
    _validate_expression,
    _validate_identifier,
    _validate_r2_command,
)

logger = get_logger(__name__)

# Default configuration
DEFAULT_TIMEOUT = get_config().default_tool_timeout
RAW_COMMAND_TIMEOUT = min(DEFAULT_TIMEOUT, 30)
RAW_COMMAND_OUTPUT_LIMIT = 1_000_000
# radare2 silently drops command lines that outgrow its buffer (about 4 KiB).
MAX_COMMENT_BYTES = 2048
_ANALYSIS_DEPENDENT_COMMANDS = frozenset({"afl", "aflj", "axt"})
# "<return type> <name>(<arguments>)"; group 1 is the name.
_PROTOTYPE_PATTERN = re.compile(r"[^()]*?([A-Za-z_][A-Za-z0-9_.]*)\s*\(.*\)")
# radare2 takes an asterisk written against the function name as part of the name
_POINTER_BEFORE_NAME = re.compile(r"(\*+)\s*(?=[A-Za-z_][A-Za-z0-9_.]*\s*\()")
# Names in a math expression; digits and letters inside a number are not names
_EXPRESSION_NAME = re.compile(r"(?<![A-Za-z0-9_.])[A-Za-z_][A-Za-z0-9_.]*")


def _reports_errors(
    func: Callable[..., Awaitable[dict[str, Any]]],
) -> Callable[..., Awaitable[dict[str, Any]]]:
    """Return session failures as the tools' error response instead of raising."""

    @functools.wraps(func)
    async def wrapper(*args: Any, **kwargs: Any) -> dict[str, Any]:
        try:
            return await func(*args, **kwargs)
        except (ToolExecutionError, ValidationError) as exc:
            return {"status": "error", "message": str(exc)}

    return wrapper


def _no_function_error(address: str) -> ToolExecutionError:
    return ToolExecutionError(
        f"No function found at {address}. Radare2_disassemble shows raw instructions; "
        "Radare2_analyze with a higher level may recover more functions."
    )


class Radare2ToolsPlugin(Plugin):
    """Plugin for Radare2 MCP tools - port from r2mcp."""

    name = "radare2_mcp_tools"
    description = "Radare2 binary analysis tools (r2mcp compatible)"

    def __init__(self):
        settings = get_config()
        self._sessions: dict[str, R2Session] = {}  # session_id -> Session
        self._file_to_session: dict[str, str] = {}  # file_path -> session_id
        self._session_locks: dict[str, asyncio.Lock] = {}
        self._session_last_used: dict[str, float] = {}
        self._max_sessions = settings.r2_session_max
        self._session_idle_ttl = settings.r2_session_idle_ttl
        self._lock = asyncio.Lock()  # Protects session lifecycle mutations

    def _touch_session(self, session_id: str) -> None:
        self._session_last_used[session_id] = time.monotonic()

    def _command_timeout(self, session: R2Session) -> int:
        file_path = getattr(session, "file_path", None)
        if isinstance(file_path, str):
            return calculate_dynamic_timeout(file_path, DEFAULT_TIMEOUT)
        return DEFAULT_TIMEOUT

    async def _with_session(
        self, session: R2Session, call: Callable[[], Any], timeout: float, what: str
    ) -> Any:
        """Run blocking work on a session: serialized, off the event loop and bounded."""
        lock = self._session_locks.setdefault(session.session_id, asyncio.Lock())
        async with lock:
            if not session.is_open:
                raise ToolExecutionError("Radare2 session is closed")
            self._touch_session(session.session_id)
            try:
                return await asyncio.wait_for(asyncio.to_thread(call), timeout=timeout)
            except asyncio.TimeoutError as exc:
                # Cancelling to_thread does not stop its worker. Kill the
                # owned r2pipe child so its blocking pipe read exits.
                await asyncio.to_thread(session.terminate)
                raise ToolExecutionError(
                    f"{what} timed out after {timeout}s; session terminated"
                ) from exc
            finally:
                self._touch_session(session.session_id)

    async def _run_session_cmd(
        self,
        session: R2Session,
        command: str,
        *,
        timeout: int | None = None,
        max_output_size: int | None = None,
    ) -> str:
        """Serialize commands per r2pipe process and keep blocking I/O off the event loop."""
        if timeout is None:
            timeout = self._command_timeout(session)
        result: str = await self._with_session(
            session, functools.partial(session.cmd, command), timeout, "Radare2 command"
        )

        if max_output_size is not None:
            output_bytes = result.encode("utf-8", errors="replace")
            if len(output_bytes) > max_output_size:
                try:
                    from reversecore_mcp.core.execution import persist_output_artifact

                    _, rel_path = persist_output_artifact(
                        f"r2_{session.session_id}_{command}",
                        output_bytes,
                        prefix="r2",
                    )
                    marker = f"\n[output truncated at {max_output_size} bytes. Full output preserved in {rel_path}. Use retrieve_truncated_output to read.]".encode()
                except Exception:
                    marker = b"\n[output truncated]"
                if max_output_size >= len(marker):
                    result = (
                        output_bytes[: max(0, max_output_size - len(marker))] + marker
                    ).decode("utf-8", errors="ignore")
                else:
                    result = output_bytes[:max_output_size].decode("utf-8", errors="ignore")
        return result

    async def _run_session_analyze(self, session: R2Session, level: int) -> Any:
        """Serialize blocking analysis for a session in a worker thread."""
        # Deeper levels do far more work, so they get proportionally longer.
        timeout = self._command_timeout(session) * max(1, level)
        return await self._with_session(
            session,
            functools.partial(session.analyze, level),
            timeout,
            f"Radare2 analysis (level {level}; a lower level may finish)",
        )

    async def _functions_at(self, session: R2Session, address: str) -> list[dict[str, Any]]:
        """Analyzed functions containing ``address``."""
        raw = (await self._run_session_cmd(session, f"afij @ {address}")).strip()
        if not raw:
            return []
        try:
            records = json.loads(raw)
        except Exception as exc:
            raise ToolExecutionError(
                f"Could not parse radare2 function data for {address}"
            ) from exc
        if not isinstance(records, list):
            return []
        return [record for record in records if isinstance(record, dict)]

    async def _resolve_address(self, session: R2Session, address: str) -> str:
        """Return the address a symbol or expression stands for, failing if unknown.

        radare2 evaluates an unknown term to 0, so ``?v main+typo`` silently means
        ``main``. A seek fails for such an expression, so seek and then return to
        where the session was.
        """
        if is_literal_address(address) or address.lstrip("-").isdigit():
            return address

        def lookup() -> str:
            previous = session.cmd("s").strip()
            try:
                return session.cmd(";".join(seek_commands(address)))
            finally:
                if previous:
                    session.cmd(f"s {previous}")

        output = await self._with_session(
            session, lookup, self._command_timeout(session), "Radare2 symbol lookup"
        )
        resolved, _ = split_seek_output(output, address)
        if resolved is None:
            raise ToolExecutionError(f"Cannot resolve symbol or expression: {address}")
        return hex(resolved)

    async def _flag_names(self, session: R2Session) -> set[str]:
        """Names of every flag in the session."""
        flags = safe_parse_json_output(await self._run_session_cmd(session, "fj"))
        if not isinstance(flags, list):
            raise ToolExecutionError("radare2 did not list its flags")
        return {str(flag.get("name")) for flag in flags if isinstance(flag, dict)}

    async def _function_start(self, session: R2Session, address: str) -> str:
        """Resolve ``address`` to a function start, for commands that modify a function."""
        target = await self._resolve_address(session, address)
        functions = await self._functions_at(session, target)
        if not functions:
            raise _no_function_error(address)
        value = (await self._run_session_cmd(session, f"?v {target}")).strip()
        starts = [hex(start) for item in functions if (start := r2_address(item)) is not None]
        if value.startswith("0x") and hex(int(value, 16)) in starts:
            return hex(int(value, 16))
        raise ToolExecutionError(
            f"No function starts at {address}; it is inside the function at {', '.join(starts)}"
        )

    async def _close_session_locked(self, session_id: str, *, wait: bool = True) -> bool:
        """Close and remove a session while the lifecycle lock is held."""
        session = self._sessions.get(session_id)
        if session is None:
            return True

        session_lock = self._session_locks.setdefault(session_id, asyncio.Lock())
        if session_lock.locked() and not wait:
            return False

        async with session_lock:
            await asyncio.to_thread(session.close)

        self._sessions.pop(session_id, None)
        self._session_locks.pop(session_id, None)
        self._session_last_used.pop(session_id, None)
        for file_path, mapped_id in list(self._file_to_session.items()):
            if mapped_id == session_id:
                self._file_to_session.pop(file_path, None)
        return True

    async def _evict_stale_sessions_locked(self) -> None:
        """Evict idle sessions and enforce a bounded persistent-session set."""
        now = time.monotonic()
        stale_ids = [
            session_id
            for session_id, last_used in self._session_last_used.items()
            if now - last_used >= self._session_idle_ttl
        ]
        for session_id in stale_ids:
            await self._close_session_locked(session_id, wait=False)

        while len(self._sessions) >= self._max_sessions:
            candidates = [
                session_id
                for session_id in self._sessions
                if not (
                    self._session_locks.get(session_id) and self._session_locks[session_id].locked()
                )
            ]
            if not candidates:
                raise ToolExecutionError(
                    f"Radare2 session capacity reached ({self._max_sessions}); "
                    "close a session or retry after an active command finishes"
                )
            oldest = min(
                candidates,
                key=lambda session_id: self._session_last_used.get(session_id, 0.0),
            )
            await self._close_session_locked(oldest, wait=False)

    def _diagnose_error(self, file_path: str, error: Exception) -> dict[str, Any]:
        """Diagnose why r2 failed to open a file."""
        hints: list[str] = []
        diagnosis: dict[str, Any] = {
            "error": str(error),
            "file_exists": os.path.exists(file_path),
            "is_file": (os.path.isfile(file_path) if os.path.exists(file_path) else False),
            "permissions": (
                oct(os.stat(file_path).st_mode)[-3:] if os.path.exists(file_path) else "N/A"
            ),
            "file_size": os.path.getsize(file_path) if os.path.exists(file_path) else 0,
            "r2_available": shutil.which("radare2") is not None,
            "hints": hints,
        }

        if not diagnosis["file_exists"]:
            hints.append("Check if the file path is correct (relative to /app/workspace?)")
        elif not diagnosis["is_file"]:
            hints.append("Path exists but is not a file (directory?)")
        elif diagnosis["file_size"] == 0:
            hints.append("File is empty (0 bytes)")

        return diagnosis

    async def _get_or_create_session(
        self,
        file_path: str,
        auto_analyze: bool = False,
        arch: str | None = None,
        bits: int | None = None,
    ) -> R2Session:
        """
        Get existing session or create new one with strict validation.
        Protected by lock to prevent race conditions.
        """
        # 1. Normalize Path
        try:
            validated_path = validate_file_path(file_path)
            file_path = str(validated_path)
        except ValidationError as exc:
            raise ToolExecutionError(f"Invalid Radare2 file path: {file_path}") from exc

        # Reject an unusable override before touching any radare2 process.
        _arch_override_cmds(arch, bits)

        async with self._lock:
            # 2. Check existing session (double-checked locking pattern)
            existing = None
            if file_path in self._file_to_session:
                sid = self._file_to_session[file_path]
                if sid in self._sessions:
                    if self._sessions[sid].is_open:
                        existing = self._sessions[sid]
                        self._session_locks.setdefault(sid, asyncio.Lock())
                        self._touch_session(sid)
                    else:
                        await self._close_session_locked(sid)

            if existing is None:
                return await self._open_session_locked(file_path, auto_analyze, arch, bits)

        if arch is not None or bits is not None:
            await self._with_session(
                existing,
                functools.partial(existing.apply_arch, arch, bits),
                self._command_timeout(existing),
                "Radare2 architecture change",
            )
        return existing

    async def _open_session_locked(
        self,
        file_path: str,
        auto_analyze: bool,
        arch: str | None,
        bits: int | None,
    ) -> R2Session:
        """Create and register a session while the lifecycle lock is held."""
        await self._evict_stale_sessions_locked()

        # 3. Create new session (blocking I/O wrapped in thread)
        try:
            # Validate file availability again inside lock
            if not os.path.exists(file_path):
                raise ValueError(f"File not found: {file_path}")

            # Use to_thread for blocking R2 spawning
            session = await asyncio.to_thread(R2Session, file_path)
            # IMPORTANT: R2Session(file_path) does NOT open the file automatically.
            # We must explicitly open it, otherwise all Radare2_* tools will fail
            # with is_open == False (and Radare2_open_file always returns R2_OPEN_FAILED).
            opened = await asyncio.to_thread(session.open, file_path, arch, bits)
            if not opened:
                raise ValueError(session.last_error or "Failed to open file with r2pipe")

            # 4. Store session
            self._sessions[session.session_id] = session
            self._file_to_session[file_path] = session.session_id
            self._session_locks[session.session_id] = asyncio.Lock()
            self._touch_session(session.session_id)

            # 5. Auto analyze if requested
            if auto_analyze:
                await self._ensure_analyzed(session)

            return session

        except Exception as e:
            logger.error(f"Failed to create R2 session for {file_path}: {e}")
            # Raise exception instead of returning dummy session that may also fail
            raise ToolExecutionError(f"Cannot open file with radare2: {file_path} ({e})") from e

    async def _ensure_analyzed(self, session: R2Session, level: int = 1) -> None:
        """
        Ensure session has been analyzed at least once.

        Args:
            session: R2Session to check
            level: Minimum analysis level required
        """
        if not session._analyzed:
            await self._run_session_analyze(session, level)

    async def cleanup(self) -> None:
        """Close every persistent Radare2 process during server shutdown."""
        async with self._lock:
            for session_id in list(self._sessions):
                await self._close_session_locked(session_id)

    def register(self, mcp: FastMCP) -> None:
        """Register all Radare2 tools with the MCP server."""

        # =====================================================================
        # File Management Tools
        # =====================================================================

        @mcp.tool()
        @_reports_errors
        async def Radare2_open_file(
            file_path: str, arch: str | None = None, bits: int | None = None
        ) -> dict[str, Any]:
            """
            Opens a binary file with radare2 for analysis.

            Call this tool before any other r2mcp tool. Use an absolute file_path.

            Args:
                file_path: Absolute path to the binary file to analyze

            Returns:
                Status of the file opening operation, including session_id
            """
            # Validate path using project security module
            try:
                validated_path = validate_file_path(file_path)
                abs_path = str(validated_path)
            except ValidationError as e:
                return {
                    "status": "error",
                    "message": str(e),
                    "error_code": "INVALID_PATH",
                }

            session = await self._get_or_create_session(abs_path, arch=arch, bits=bits)

            if session.is_open:
                return {
                    "status": "success",
                    "message": "File opened successfully",
                    "file_path": abs_path,
                    "session_id": session.session_id,
                    "file_size": (os.path.getsize(abs_path) if os.path.exists(abs_path) else 0),
                    "status_code": "OPENED",
                }

            # Diagnose failure
            diagnosis = self._diagnose_error(
                abs_path, Exception(session.last_error or "Unknown error")
            )
            return {
                "status": "error",
                "message": f"Failed to open file: {session.last_error}",
                "error_code": "R2_OPEN_FAILED",
                "diagnosis": diagnosis,
                "hints": diagnosis["hints"],
                "attempts": 1,
            }

        @mcp.tool()
        @_reports_errors
        async def Radare2_close_file(file_path: str) -> dict[str, Any]:
            """
            Close the currently open radare2 session for a file.

            Args:
                file_path: Path to the file to close

            Returns:
                Status of the close operation
            """
            try:
                validated_path = validate_file_path(file_path)
                abs_path = str(validated_path)

                # Check mapping
                if abs_path in self._file_to_session:
                    sid = self._file_to_session[abs_path]
                    async with self._lock:
                        await self._close_session_locked(sid)
                    return {
                        "status": "success",
                        "message": "File closed successfully",
                        "session_id": sid,
                    }

                return {
                    "status": "success",
                    "message": "File was not open (no active session)",
                }
            except ValidationError as e:
                return {"status": "error", "message": str(e)}

        # =====================================================================
        # Analysis Tools
        # =====================================================================

        @mcp.tool()
        @_reports_errors
        async def Radare2_analyze(
            file_path: str,
            level: int = 2,
            arch: str | None = None,
            bits: int | None = None,
        ) -> dict[str, Any]:
            """
            Run binary analysis with optional depth level.

            Args:
                file_path: Path to the binary file
                level: Analysis depth as an INTEGER from 0 to 4 (default: 2).
                    IMPORTANT: Must be an integer. Do NOT pass strings like
                    "full", "deep", or "auto" — those will be rejected.
                    0 = aa  (basic, fastest)
                    1 = aaa (auto)
                    2 = aaaa (experimental, recommended default)
                    3 = aaaaa (deep, slow)
                    4 = aaaaaa (very deep, very slow)
                arch: Optional architecture (e.g., 'mips', 'arm64', 'riscv', 'x86_64')
                bits: Optional architecture bits (e.g., 32, 64)

            Returns:
                Analysis result with function count
            """
            # Validate level is in range
            if not isinstance(level, int) or level < 0 or level > 4:
                return {"status": "error", "message": "level must be 0-4"}

            session = await self._get_or_create_session(file_path, arch=arch, bits=bits)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            await self._run_session_analyze(session, level)
            func_count = (await self._run_session_cmd(session, "aflc")).strip()

            if not func_count.isdigit():
                return {
                    "status": "error",
                    "message": "radare2 did not report a function count after analysis",
                }

            return {
                "status": "success",
                "message": f"Analysis completed with level {level}",
                "function_count": int(func_count),
            }

        @mcp.tool()
        @_reports_errors
        async def Radare2_run_command(
            file_path: str,
            command: str,
        ) -> dict[str, Any]:
            """
            Execute a raw radare2 command directly.

            NOTE: Only analysis commands are allowed. Write and shell commands are blocked.

            Args:
                file_path: Path to the binary file
                command: The radare2 command to execute

            Returns:
                Command output
            """
            # Validate command for security
            try:
                command = _validate_r2_command(command)
            except ValidationError as e:
                return {"status": "error", "message": str(e)}

            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            if command.split()[0] in _ANALYSIS_DEPENDENT_COMMANDS:
                await self._ensure_analyzed(session)

            result = await self._run_session_cmd(
                session,
                command,
                timeout=RAW_COMMAND_TIMEOUT,
                max_output_size=RAW_COMMAND_OUTPUT_LIMIT,
            )
            return {"status": "success", "output": result}

        @mcp.tool()
        @_reports_errors
        async def Radare2_calculate(
            file_path: str,
            expression: str,
        ) -> dict[str, Any]:
            """
            Evaluate a math expression using radare2's number parser.

            Useful for: 64-bit math, resolving addresses for symbols,
            avoiding hallucinated results.

            Args:
                file_path: Path to the binary file
                expression: Math expression to evaluate (e.g., "0x100 + sym.flag - 4")

            Returns:
                Calculated result in hex and decimal
            """
            # Validate expression for security
            try:
                _validate_expression(expression)
            except ValidationError as e:
                return {"status": "error", "message": str(e)}

            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            # radare2 evaluates a name it does not know as 0, so resolve every name first
            for name in _EXPRESSION_NAME.findall(expression):
                await self._resolve_address(session, name)
            result = (await self._run_session_cmd(session, f"?v {expression}")).strip()
            return {
                "status": "success",
                "result": result,
                "expression": expression,
            }

        # =====================================================================
        # Function Listing Tools
        # =====================================================================

        @mcp.tool()
        @_reports_errors
        async def Radare2_list_functions(
            file_path: str,
            only_named: bool = False,
            filter: str | None = None,
        ) -> dict[str, Any]:
            """
            List all functions discovered during analysis.

            Args:
                file_path: Path to the binary file
                only_named: If true, exclude functions with numeric suffixes
                filter: Regular expression to filter results

            Returns:
                List of functions with addresses and names
            """
            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            # Ensure analysis is done (lazy - only if not already analyzed)
            await self._ensure_analyzed(session)
            result = await self._run_session_cmd(session, "afl")

            if only_named:
                result = _filter_named_functions(result)

            if filter:
                result = await _filter_lines_by_regex_async(result, filter)
                if _is_regex_filter_error(result):
                    return {"status": "error", "message": result}

            lines = [line for line in result.strip().split("\n") if line]
            return {
                "status": "success",
                "count": len(lines),
                "functions": result,
            }

        @mcp.tool()
        @_reports_errors
        async def Radare2_list_functions_tree(
            file_path: str,
        ) -> dict[str, Any]:
            """
            List functions and their successors (call tree).

            Args:
                file_path: Path to the binary file

            Returns:
                Function call tree
            """
            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            await self._ensure_analyzed(session)
            result = (await self._run_session_cmd(session, "aflm")).strip()
            if not result:
                return {
                    "status": "error",
                    "message": "radare2 analysis found no functions in this file",
                }
            return {"status": "success", "output": result}

        @mcp.tool()
        @_reports_errors
        async def Radare2_show_function_details(
            file_path: str,
            address: str | None = None,
        ) -> dict[str, Any]:
            """
            Display detailed information about a function.

            Args:
                file_path: Path to the binary file
                address: Function address (uses current if not specified)

            Returns:
                Detailed function information
            """
            if address:
                # Validate request parameters before opening an external process.
                try:
                    validate_address_format(address)
                except ValidationError as e:
                    return {"status": "error", "message": str(e)}

            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            await self._ensure_analyzed(session)
            command = "afi"
            if address:
                command = f"afi @ {await self._resolve_address(session, address)}"
            result = await self._run_session_cmd(session, command)
            if not result.strip():
                raise _no_function_error(address or "the current address")

            return {"status": "success", "output": result}

        @mcp.tool()
        @_reports_errors
        async def Radare2_get_current_address(
            file_path: str,
        ) -> dict[str, Any]:
            """
            Show the current seek position and function name.

            Args:
                file_path: Path to the binary file

            Returns:
                Current address and function name
            """
            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            address = (await self._run_session_cmd(session, "s")).strip()
            func_name = (await self._run_session_cmd(session, "fd")).strip()

            return {
                "status": "success",
                "address": address,
                "function": func_name,
            }

        @mcp.tool()
        @_reports_errors
        async def Radare2_get_function_prototype(
            file_path: str,
            address: str,
        ) -> dict[str, Any]:
            """
            Retrieve the function signature at the specified address.

            Args:
                file_path: Path to the binary file
                address: Address of the function

            Returns:
                Function prototype/signature
            """
            # Validate address
            try:
                validate_address_format(address)
            except ValidationError as e:
                return {"status": "error", "message": str(e)}

            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            await self._ensure_analyzed(session)
            target = await self._resolve_address(session, address)
            result = (await self._run_session_cmd(session, f"afs @ {target}")).strip()
            if not result:
                raise _no_function_error(address)
            return {"status": "success", "prototype": result}

        @mcp.tool()
        @_reports_errors
        async def Radare2_set_function_prototype(
            file_path: str,
            address: str,
            prototype: str,
        ) -> dict[str, Any]:
            """
            Set the function signature (return type, name, arguments).

            Args:
                file_path: Path to the binary file
                address: Address of the function
                prototype: Function signature in C-like syntax

            Returns:
                Confirmation
            """
            # Validate address
            try:
                validate_address_format(address)
            except ValidationError as e:
                return {"status": "error", "message": str(e)}

            # radare2 reads "~" as a filter and "#" as a comment, truncating the command.
            if "~" in prototype or "#" in prototype:
                return {"status": "error", "message": "Prototype must not contain '~' or '#'"}

            # Sanitize prototype (remove dangerous chars)
            safe_prototype = _sanitize_for_r2_cmd(prototype).strip()
            safe_prototype = _POINTER_BEFORE_NAME.sub(r"\1 ", safe_prototype)
            if not safe_prototype:
                return {"status": "error", "message": "Invalid prototype"}

            # radare2 renames the function to garbage when it cannot parse a declaration.
            declaration = _PROTOTYPE_PATTERN.fullmatch(safe_prototype)
            if declaration is None or safe_prototype.count("(") != safe_prototype.count(")"):
                return {
                    "status": "error",
                    "message": "Prototype must be a C declaration such as 'int name(char *arg)'",
                }

            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            await self._ensure_analyzed(session)
            start = await self._function_start(session, address)
            await self._run_session_cmd(session, f"afs {safe_prototype} @ {start}")
            after = (await self._run_session_cmd(session, f"afs @ {start}")).strip()

            name = re.escape(declaration.group(1))
            if not re.search(rf"(?<![\w.*]){name}\s*\(", after):
                return {"status": "error", "message": "radare2 did not apply the prototype"}
            return {"status": "success", "message": "Function prototype set"}

        # =====================================================================
        # Binary Information Tools
        # =====================================================================

        @mcp.tool()
        @_reports_errors
        async def Radare2_show_headers(
            file_path: str,
        ) -> dict[str, Any]:
            """
            Display binary headers and file information.

            Args:
                file_path: Path to the binary file

            Returns:
                Binary header information
            """
            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            info = await self._run_session_cmd(session, "i")
            headers = await self._run_session_cmd(session, "iH")

            return {
                "status": "success",
                "info": info,
                "headers": headers,
            }

        @mcp.tool()
        @_reports_errors
        async def Radare2_list_sections(
            file_path: str,
        ) -> dict[str, Any]:
            """
            Display memory sections and segments from the binary.

            Args:
                file_path: Path to the binary file

            Returns:
                Sections and segments information
            """
            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            sections = await self._run_session_cmd(session, "iS")
            segments = await self._run_session_cmd(session, "iSS")

            return {
                "status": "success",
                "sections": sections,
                "segments": segments,
            }

        @mcp.tool()
        @_reports_errors
        async def Radare2_list_imports(
            file_path: str,
            filter: str | None = None,
        ) -> dict[str, Any]:
            """
            List imported symbols.

            Note: Use list_symbols for addresses with sym.imp. prefix.

            Args:
                file_path: Path to the binary file
                filter: Regular expression to filter results

            Returns:
                List of imports
            """
            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            result = await self._run_session_cmd(session, "ii")

            if filter:
                result = await _filter_lines_by_regex_async(result, filter)
                if _is_regex_filter_error(result):
                    return {"status": "error", "message": result}

            return {"status": "success", "imports": result}

        @mcp.tool()
        @_reports_errors
        async def Radare2_list_symbols(
            file_path: str,
            filter: str | None = None,
        ) -> dict[str, Any]:
            """
            Show all symbols (functions, variables, imports) with addresses.

            Args:
                file_path: Path to the binary file
                filter: Regular expression to filter results

            Returns:
                List of symbols
            """
            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            result = await self._run_session_cmd(session, "is")

            if filter:
                result = await _filter_lines_by_regex_async(result, filter)
                if _is_regex_filter_error(result):
                    return {"status": "error", "message": result}

            return {"status": "success", "symbols": result}

        @mcp.tool()
        @_reports_errors
        async def Radare2_list_entrypoints(
            file_path: str,
        ) -> dict[str, Any]:
            """
            Display program entrypoints, constructors and main function.

            Args:
                file_path: Path to the binary file

            Returns:
                Entrypoint information
            """
            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            result = await self._run_session_cmd(session, "ie")
            return {"status": "success", "entrypoints": result}

        @mcp.tool()
        @_reports_errors
        async def Radare2_list_libraries(
            file_path: str,
        ) -> dict[str, Any]:
            """
            List all shared libraries linked to the binary.

            Args:
                file_path: Path to the binary file

            Returns:
                List of linked libraries
            """
            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            result = await self._run_session_cmd(session, "il")
            return {"status": "success", "libraries": result}

        @mcp.tool()
        @_reports_errors
        async def Radare2_list_strings(
            file_path: str,
            filter: str | None = None,
            cursor: str | None = None,
            page_size: int = DEFAULT_PAGE_SIZE,
            detail: str = "full",
        ) -> dict[str, Any]:
            """
            List strings from data sections with optional regex filter.

            Args:
                file_path: Path to the binary file
                filter: Regular expression to filter results
                cursor: Pagination cursor (line number to start from)
                page_size: Number of lines per page (default: 1000, max: 10000)
                detail: Detail level - 'full' (complete strings list) or 'summary' (categorized counts & sample)

            Returns:
                List of strings with pagination, or summary overview
            """
            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            if page_size > MAX_PAGE_SIZE:
                page_size = MAX_PAGE_SIZE

            result = await self._run_session_cmd(session, "iz")

            if filter:
                result = await _filter_lines_by_regex_async(result, filter)
                if _is_regex_filter_error(result):
                    return {"status": "error", "message": result}

            if detail == "summary":
                all_lines = [line.strip() for line in result.splitlines() if line.strip()]
                total = len(all_lines)
                urls = sum(
                    1
                    for line in all_lines
                    if "http://" in line.lower() or "https://" in line.lower()
                )
                paths = sum(
                    1
                    for line in all_lines
                    if "://" not in line
                    and (
                        "/" in line
                        or "\\" in line
                        or ".exe" in line.lower()
                        or ".dll" in line.lower()
                    )
                )
                ips = sum(
                    1
                    for line in all_lines
                    if re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", line)
                )
                keys = sum(
                    1
                    for line in all_lines
                    if any(
                        k in line.lower() for k in ("key", "token", "secret", "auth", "password")
                    )
                )
                samples = all_lines[:5]
                from reversecore_mcp.core.evidence_cache import get_evidence_cache

                ev_id = get_evidence_cache().store(
                    tool_name="Radare2_list_strings",
                    target_path=file_path,
                    facets={"strings": all_lines},
                    summary={"total_strings": total},
                    seed=filter or "",
                )
                return {
                    "status": "success",
                    "detail_level": "summary",
                    "evidence_id": ev_id,
                    "parent_evidence_id": ev_id,
                    "total_strings": total,
                    "categories": {
                        "urls": urls,
                        "file_paths": paths,
                        "ip_addresses": ips,
                        "secrets_or_keys": keys,
                    },
                    "sample_strings": samples,
                    "hint": f"Use inspect_analysis_view(evidence_id='{ev_id}') or set detail='full' to paginate strings.",
                }

            paginated, has_more, next_cursor = _paginate_text(result, cursor, page_size)

            return {
                "status": "success",
                "strings": paginated,
                "has_more": has_more,
                "next_cursor": next_cursor,
            }

        @mcp.tool()
        @_reports_errors
        async def Radare2_list_all_strings(
            file_path: str,
            filter: str | None = None,
            cursor: str | None = None,
            page_size: int = DEFAULT_PAGE_SIZE,
            detail: str = "full",
        ) -> dict[str, Any]:
            """
            Scan the entire binary for strings with optional regex filter.

            More thorough than list_strings, but slower.

            Args:
                file_path: Path to the binary file
                filter: Regular expression to filter results
                cursor: Pagination cursor
                page_size: Number of lines per page
                detail: Detail level - 'full' (complete strings list) or 'summary' (categorized counts & sample)

            Returns:
                List of all strings with pagination, or summary overview
            """
            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            if page_size > MAX_PAGE_SIZE:
                page_size = MAX_PAGE_SIZE

            result = await self._run_session_cmd(session, "izz")

            if filter:
                result = await _filter_lines_by_regex_async(result, filter)
                if _is_regex_filter_error(result):
                    return {"status": "error", "message": result}

            if detail == "summary":
                all_lines = [line.strip() for line in result.splitlines() if line.strip()]
                total = len(all_lines)
                urls = sum(
                    1
                    for line in all_lines
                    if "http://" in line.lower() or "https://" in line.lower()
                )
                paths = sum(
                    1
                    for line in all_lines
                    if "://" not in line
                    and (
                        "/" in line
                        or "\\" in line
                        or ".exe" in line.lower()
                        or ".dll" in line.lower()
                    )
                )
                ips = sum(
                    1
                    for line in all_lines
                    if re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", line)
                )
                keys = sum(
                    1
                    for line in all_lines
                    if any(
                        k in line.lower() for k in ("key", "token", "secret", "auth", "password")
                    )
                )
                samples = all_lines[:5]
                from reversecore_mcp.core.evidence_cache import get_evidence_cache

                ev_id = get_evidence_cache().store(
                    tool_name="Radare2_list_strings",
                    target_path=file_path,
                    facets={"strings": all_lines},
                    summary={"total_strings": total},
                    seed=filter or "",
                )
                return {
                    "status": "success",
                    "detail_level": "summary",
                    "evidence_id": ev_id,
                    "parent_evidence_id": ev_id,
                    "total_strings": total,
                    "categories": {
                        "urls": urls,
                        "file_paths": paths,
                        "ip_addresses": ips,
                        "secrets_or_keys": keys,
                    },
                    "sample_strings": samples,
                    "hint": f"Use inspect_analysis_view(evidence_id='{ev_id}') or set detail='full' to paginate strings.",
                }

            paginated, has_more, next_cursor = _paginate_text(result, cursor, page_size)

            return {
                "status": "success",
                "strings": paginated,
                "has_more": has_more,
                "next_cursor": next_cursor,
            }

        # =====================================================================
        # Class/OOP Tools
        # =====================================================================

        @mcp.tool()
        @_reports_errors
        async def Radare2_list_classes(
            file_path: str,
            filter: str | None = None,
        ) -> dict[str, Any]:
            """
            List class names from various languages (C++, ObjC, Swift, Java, Dalvik).

            Args:
                file_path: Path to the binary file
                filter: Regular expression to filter results

            Returns:
                List of classes
            """
            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            result = await self._run_session_cmd(session, "ic")

            if filter:
                result = await _filter_lines_by_regex_async(result, filter)
                if _is_regex_filter_error(result):
                    return {"status": "error", "message": result}

            return {"status": "success", "classes": result}

        @mcp.tool()
        @_reports_errors
        async def Radare2_list_methods(
            file_path: str,
            classname: str,
        ) -> dict[str, Any]:
            """
            List all methods belonging to the specified class.

            Args:
                file_path: Path to the binary file
                classname: Name of the class to list methods for

            Returns:
                List of methods in the class
            """
            # Validate classname to prevent injection
            try:
                _validate_identifier(classname, "classname")
            except ValidationError as e:
                return {"status": "error", "message": str(e)}

            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            result = await self._run_session_cmd(session, f"ic {classname}")
            return {"status": "success", "methods": result}

        # =====================================================================
        # Disassembly & Decompilation Tools
        # =====================================================================

        @mcp.tool()
        @_reports_errors
        async def Radare2_disassemble(
            file_path: str,
            address: str,
            num_instructions: int = 10,
            detail: str = "full",
        ) -> dict[str, Any]:
            """
            Disassemble a specific number of instructions from an address.

            Use this to inspect a portion of memory as code without depending
            on function analysis boundaries.

            Args:
                file_path: Path to the binary file
                address: Address to start disassembly
                num_instructions: Number of instructions to disassemble (default: 10, max: 1000)
                detail: Detail level - 'full' (complete instructions) or 'summary' (instruction count & preview)

            Returns:
                Disassembled instructions or summary overview
            """
            # Validate address
            try:
                validate_address_format(address)
            except ValidationError as e:
                return {"status": "error", "message": str(e)}

            # Limit instructions to prevent abuse
            if not isinstance(num_instructions, int) or num_instructions < 1:
                num_instructions = 10
            if num_instructions > 1000:
                num_instructions = 1000

            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            if not is_literal_address(address):
                await self._ensure_analyzed(session)  # function names come from analysis
            target = await self._resolve_address(session, address)
            result = await self._run_session_cmd(session, f"pd {num_instructions} @ {target}")

            if detail == "summary":
                lines = [line.strip() for line in result.splitlines() if line.strip()]
                total = len(lines)
                calls = sum(1 for line in lines if "call" in line.lower())
                branches = sum(
                    1
                    for line in lines
                    if any(
                        k in line.lower()
                        for k in (
                            "jmp",
                            "je",
                            "jne",
                            "jz",
                            "jnz",
                            "jg",
                            "jge",
                            "jl",
                            "jle",
                            "ja",
                            "jb",
                        )
                    )
                )
                returns = sum(1 for line in lines if "ret" in line.lower())
                preview = lines[:3]
                from reversecore_mcp.core.evidence_cache import get_evidence_cache

                ev_id = get_evidence_cache().store(
                    tool_name="Radare2_disassemble",
                    target_path=file_path,
                    facets={"instructions": lines},
                    summary={"total_instructions": total},
                    seed=address,
                )
                return {
                    "status": "success",
                    "detail_level": "summary",
                    "evidence_id": ev_id,
                    "parent_evidence_id": ev_id,
                    "total_instructions": total,
                    "metrics": {
                        "branches": branches,
                        "calls": calls,
                        "returns": returns,
                    },
                    "preview": preview,
                    "hint": f"Use inspect_analysis_view(evidence_id='{ev_id}') or set detail='full' to retrieve instructions.",
                }

            return {"status": "success", "disassembly": result}

        @mcp.tool()
        @_reports_errors
        async def Radare2_disassemble_function(
            file_path: str,
            address: str,
            format: str = "compact",
            cursor: str | None = None,
            page_size: int = DEFAULT_PAGE_SIZE,
            detail: str = "full",
        ) -> dict[str, Any]:
            """
            Show assembly listing of the function at the specified address.

            Args:
                file_path: Path to the binary file
                address: Address OR symbol name of the function to disassemble.
                    Accepts hex addresses (e.g. '0x401000', '0x8d4') as well as
                    function/symbol names (e.g. 'main', 'sym.secret_backdoor',
                    'sym.process_request'). Symbol names are automatically
                    resolved to their virtual address before disassembly.
                format: Output format - 'compact' (compact instruction tuples [addr, mnemonic, ops, comment])
                    or 'raw' (raw visual text output). Default: 'compact'.
                cursor: Pagination cursor
                page_size: Number of lines per page
                detail: Detail level - 'full' (complete instructions) or 'summary' (instruction count & preview)

            Returns:
                Function disassembly with pagination, or summary overview
            """
            # Validate address format (allows symbol names too)
            try:
                validate_address_format(address)
            except ValidationError as e:
                return {"status": "error", "message": str(e)}

            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            await self._ensure_analyzed(session)
            resolved_address = await self._resolve_address(session, address)

            if page_size > MAX_PAGE_SIZE:
                page_size = MAX_PAGE_SIZE

            if format == "compact":
                raw_json = (
                    await self._run_session_cmd(session, f"pdfj @ {resolved_address}")
                ).strip()
                ops = []
                try:
                    parsed_json = json.loads(raw_json) if raw_json else {}
                    if isinstance(parsed_json, dict):
                        ops = parsed_json.get("ops", [])
                except Exception as exc:
                    logger.debug("Failed to parse pdfj JSON: %s", exc)

                if ops:
                    instruction_tuples = []
                    for op in ops:
                        addr_val = r2_address(op)
                        addr_str = (
                            hex(addr_val) if isinstance(addr_val, int) else str(addr_val or "")
                        )
                        mnemonic = op.get("mnemonic", "")
                        operands = op.get("operands", "")
                        if not mnemonic:
                            disasm_str = op.get("disasm") or op.get("opcode") or ""
                            parts = disasm_str.split(None, 1)
                            mnemonic = parts[0] if parts else ""
                            operands = parts[1] if len(parts) > 1 else ""
                        comment = op.get("comment") or op.get("ptr_comment") or ""
                        instruction_tuples.append([addr_str, mnemonic, operands, comment])

                    total_instructions = len(instruction_tuples)

                    if detail == "summary":
                        calls = sum(1 for it in instruction_tuples if it[1].lower() == "call")
                        branches = sum(
                            1 for it in instruction_tuples if it[1].lower().startswith("j")
                        )
                        returns = sum(
                            1 for it in instruction_tuples if it[1].lower().startswith("ret")
                        )
                        from reversecore_mcp.core.evidence_cache import get_evidence_cache

                        ev_id = get_evidence_cache().store(
                            tool_name="Radare2_disassemble_function",
                            target_path=file_path,
                            facets={"instructions": instruction_tuples},
                            summary={"total_instructions": total_instructions},
                            seed=resolved_address,
                        )
                        return {
                            "status": "success",
                            "detail_level": "summary",
                            "evidence_id": ev_id,
                            "parent_evidence_id": ev_id,
                            "format": "compact",
                            "address_requested": address,
                            "address_resolved": resolved_address,
                            "total_instructions": total_instructions,
                            "metrics": {
                                "branches": branches,
                                "calls": calls,
                                "returns": returns,
                            },
                            "preview": instruction_tuples[:3],
                            "hint": f"Use inspect_analysis_view(evidence_id='{ev_id}') or set detail='full' to retrieve instructions.",
                        }

                    cursor_offset = int(cursor) if cursor and cursor.isdigit() else 0
                    limit = page_size if page_size > 0 else 100
                    end_offset = cursor_offset + limit
                    paginated_ops = instruction_tuples[cursor_offset:end_offset]
                    has_more = end_offset < total_instructions
                    next_cursor = str(end_offset) if has_more else None

                    return {
                        "status": "success",
                        "format": "compact",
                        "address_requested": address,
                        "address_resolved": resolved_address,
                        "total_instructions": total_instructions,
                        "instructions": paginated_ops,
                        "disassembly": paginated_ops,
                        "has_more": has_more,
                        "next_cursor": next_cursor,
                    }

            result = await self._run_session_cmd(session, f"pdf @ {resolved_address}")
            if not result.strip():
                raise _no_function_error(address)

            if detail == "summary":
                lines = [line.strip() for line in result.splitlines() if line.strip()]
                total = len(lines)
                calls = sum(1 for line in lines if "call" in line.lower())
                branches = sum(
                    1
                    for line in lines
                    if any(
                        k in line.lower()
                        for k in (
                            "jmp",
                            "je",
                            "jne",
                            "jz",
                            "jnz",
                            "jg",
                            "jge",
                            "jl",
                            "jle",
                            "ja",
                            "jb",
                        )
                    )
                )
                returns = sum(1 for line in lines if "ret" in line.lower())
                from reversecore_mcp.core.evidence_cache import get_evidence_cache

                ev_id = get_evidence_cache().store(
                    tool_name="Radare2_disassemble_function",
                    target_path=file_path,
                    facets={"instructions": lines},
                    summary={"total_instructions": total},
                    seed=resolved_address,
                )
                return {
                    "status": "success",
                    "detail_level": "summary",
                    "evidence_id": ev_id,
                    "parent_evidence_id": ev_id,
                    "format": "raw",
                    "address_requested": address,
                    "address_resolved": resolved_address,
                    "total_instructions": total,
                    "metrics": {
                        "branches": branches,
                        "calls": calls,
                        "returns": returns,
                    },
                    "preview": lines[:3],
                    "hint": f"Use inspect_analysis_view(evidence_id='{ev_id}') or set detail='full' to retrieve instructions.",
                }

            paginated, has_more, next_cursor = _paginate_text(result, cursor, page_size)

            return {
                "status": "success",
                "format": "raw",
                "address_requested": address,
                "address_resolved": resolved_address,
                "disassembly": paginated,
                "has_more": has_more,
                "next_cursor": next_cursor,
            }

        @mcp.tool()
        @_reports_errors
        async def Radare2_decompile_function(
            file_path: str,
            address: str,
            line_offset: int = 0,
            max_lines: int = 200,
            cursor: str | None = None,
            page_size: int = DEFAULT_PAGE_SIZE,
            detail: str = "full",
        ) -> dict[str, Any]:
            """
            Show C-like pseudocode of the function at the given address.

            Use this to inspect code in a function. Do not run multiple times
            on the same offset. Includes smart line windowing and function summary header.

            Args:
                file_path: Path to the binary file
                address: Address of the function to decompile
                line_offset: Starting line offset for windowed pseudocode (default: 0)
                max_lines: Maximum lines of pseudocode per window (default: 200)
                cursor: Legacy pagination cursor (overridden by line_offset if provided)
                page_size: Legacy page size (overridden by max_lines if provided)
                detail: Detail level - 'full' (complete decompiled code) or 'summary' (signature, metrics & preview)

            Returns:
                Decompiled pseudocode with summary header and pagination, or summary overview
            """
            # Validate address
            try:
                validate_address_format(address)
            except ValidationError as e:
                return {"status": "error", "message": str(e)}

            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            await self._ensure_analyzed(session)
            target = await self._resolve_address(session, address)
            result = await self._run_session_cmd(session, f"pdc @ {target}")
            if not result.strip():
                raise _no_function_error(address)
            lines = result.splitlines()
            total_lines = len(lines)

            # Determine offset and limit
            if cursor is not None and cursor.isdigit() and line_offset == 0:
                offset = int(cursor)
                limit = min(page_size, MAX_PAGE_SIZE) if page_size > 0 else 200
            else:
                offset = max(0, line_offset)
                limit = min(max_lines, MAX_PAGE_SIZE) if max_lines > 0 else 200

            # Function summary header
            signature = ""
            for raw_line in lines:
                l_str = raw_line.strip()
                if l_str and not l_str.startswith("//") and not l_str.startswith("/*"):
                    signature = l_str
                    break
            if not signature and lines:
                signature = lines[0].strip()

            end_offset = offset + limit
            window_lines = lines[offset:end_offset]
            paginated = "\n".join(window_lines)
            has_more = end_offset < total_lines
            next_cursor = str(end_offset) if has_more else None
            next_line_offset = end_offset if has_more else None

            summary_header = {
                "signature": signature,
                "total_lines": total_lines,
                "window_lines": (
                    f"{offset + 1}-{min(end_offset, total_lines)}"
                    if total_lines > 0 and offset < total_lines
                    else "0-0"
                ),
            }

            if detail == "summary":
                loops = sum(
                    1 for line in lines if any(w in line for w in ("while", "for (", "do {"))
                )
                branches = sum(
                    1 for line in lines if any(w in line for w in ("if (", "else", "switch ("))
                )
                calls = sum(
                    1
                    for line in lines
                    if "(" in line
                    and not any(w in line for w in ("if (", "while (", "for (", "switch ("))
                )
                preview = "\n".join(lines[:5])
                from reversecore_mcp.core.evidence_cache import get_evidence_cache

                ev_id = get_evidence_cache().store(
                    tool_name="Radare2_decompile_function",
                    target_path=file_path,
                    facets={"lines": lines, "pseudocode": result},
                    summary={"signature": signature, "total_lines": total_lines},
                    seed=address,
                )
                return {
                    "status": "success",
                    "detail_level": "summary",
                    "evidence_id": ev_id,
                    "parent_evidence_id": ev_id,
                    "summary": summary_header,
                    "signature": signature,
                    "total_lines": total_lines,
                    "control_flow_metrics": {
                        "loops": loops,
                        "conditionals": branches,
                        "calls": calls,
                    },
                    "preview": preview,
                    "hint": f"Use inspect_analysis_view(evidence_id='{ev_id}') or set detail='full' to retrieve pseudocode.",
                }

            return {
                "status": "success",
                "summary": summary_header,
                "decompiled": paginated,
                "line_offset": offset,
                "max_lines": limit,
                "total_lines": total_lines,
                "has_more": has_more,
                "next_cursor": next_cursor,
                "next_line_offset": next_line_offset,
            }

        @mcp.tool()
        @_reports_errors
        async def Radare2_list_decompilers(
            file_path: str,
        ) -> dict[str, Any]:
            """
            Show all available decompiler backends.

            Args:
                file_path: Path to the binary file

            Returns:
                List of available decompilers
            """
            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            result = await self._run_session_cmd(session, "e cmd.pdc=?")
            return {"status": "success", "decompilers": result}

        @mcp.tool()
        @_reports_errors
        async def Radare2_use_decompiler(
            file_path: str,
            name: str,
        ) -> dict[str, Any]:
            """
            Select which decompiler backend to use.

            Args:
                file_path: Path to the binary file
                name: Decompiler name (ghidra, r2dec, pdc)

            Returns:
                Confirmation or error
            """
            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            available = await self._run_session_cmd(session, "e cmd.pdc=?")

            # Whitelist of allowed decompilers
            decompiler_map = {
                "ghidra": "pdg",
                "r2dec": "pdd",
                "pdc": "pdc",
            }

            name_lower = name.lower()
            if name_lower not in decompiler_map:
                return {
                    "status": "error",
                    "message": f"Unknown decompiler: {name}. Allowed: ghidra, r2dec, pdc",
                }

            cmd_name = decompiler_map[name_lower]
            if cmd_name not in available:
                return {
                    "status": "error",
                    "message": f"Decompiler {name} is not available",
                }

            await self._run_session_cmd(session, f"e cmd.pdc={cmd_name}")
            return {"status": "success", "message": f"Decompiler set to {name}"}

        # =====================================================================
        # Cross-Reference Tools
        # =====================================================================

        @mcp.tool()
        @_reports_errors
        async def Radare2_xrefs_to(
            file_path: str,
            address: str,
            limit: int = 50,
        ) -> dict[str, Any]:
            """
            Find all code references TO the specified address.

            Args:
                file_path: Path to the binary file
                address: Address to check for cross-references (hex or symbol name)
                limit: Maximum number of xrefs to return (default: 50)

            Returns:
                Structured list of xrefs with callers_by_function and xref_count.
                xref_count=0 means static analysis recorded no direct reference to
                the function; it does not prove that the function is unused.
                An address outside every analyzed function with no references
                is an error, because nothing can be concluded about it.
                Each xref entry contains: from, type, opcode, ref.
            """
            # Validate address
            try:
                validate_address_format(address)
            except ValidationError as e:
                return {"status": "error", "message": str(e)}

            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            await self._ensure_analyzed(session)
            target = await self._resolve_address(session, address)

            # Use JSON output (axtj) for structured, unambiguous results.
            # axt returns an empty string when no xrefs exist, making it
            # impossible to distinguish "no xrefs" from an error. axtj
            # returns [] in that case, which is unambiguous.
            raw = (await self._run_session_cmd(session, f"axtj @ {target}")).strip()
            try:
                xrefs_list = json.loads(raw)
            except Exception as exc:
                logger.debug(
                    "Failed to parse xref JSON for address %s — %s (raw=%.80s)",
                    address,
                    exc,
                    raw,
                )
                xrefs_list = None
            if not isinstance(xrefs_list, list):
                return {
                    "status": "error",
                    "message": f"radare2 returned no usable cross-reference data for {address}",
                }

            # Group callers by function
            callers_by_function: dict[str, list[str]] = {}
            for item in xrefs_list:
                func_name = (
                    item.get("fcn_name")
                    or item.get("name")
                    or (
                        hex(item["fcn_addr"])
                        if isinstance(item.get("fcn_addr"), int)
                        else item.get("fcn_addr")
                    )
                    or "unknown"
                )
                addr_from = (
                    hex(item["from"])
                    if isinstance(item.get("from"), int)
                    else (item.get("from") or item.get("addr") or "")
                )
                callers_by_function.setdefault(str(func_name), []).append(str(addr_from))

            bounded_xrefs = xrefs_list[:limit] if (limit and limit > 0) else xrefs_list

            note = None
            if not xrefs_list:
                if not await self._functions_at(session, target):
                    return {
                        "status": "error",
                        "message": (
                            f"radare2 recorded no cross-references to {address}, and it is not "
                            "inside an analyzed function, so the result is inconclusive "
                            "(data, unanalyzed code or a wrong address)"
                        ),
                    }
                note = (
                    f"No cross-references found to address {address}. Static analysis "
                    "recorded no direct reference; this does not prove the code is unused, "
                    "since it may be reached indirectly (pointers, vtables, callbacks, "
                    "exports) or from code that was not analyzed."
                )

            return {
                "status": "success",
                "address": address,
                "xref_count": len(xrefs_list),
                "total_items": len(xrefs_list),
                "has_more": len(xrefs_list) > len(bounded_xrefs),
                "limit": limit,
                "xrefs": bounded_xrefs,
                "callers_by_function": callers_by_function,
                "note": note,
            }

        # =====================================================================
        # Modification Tools
        # =====================================================================

        @mcp.tool()
        @_reports_errors
        async def Radare2_rename_function(
            file_path: str,
            address: str,
            name: str,
        ) -> dict[str, Any]:
            """
            Rename the function at the specified address.

            Args:
                file_path: Path to the binary file
                address: Address of the function to rename
                name: New function name

            Returns:
                Confirmation
            """
            # Validate inputs
            try:
                validate_address_format(address)
                _validate_identifier(name, "name")
            except ValidationError as e:
                return {"status": "error", "message": str(e)}

            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            await self._ensure_analyzed(session)
            start = await self._function_start(session, address)
            await self._run_session_cmd(session, f"afn {name} @ {start}")
            functions = await self._functions_at(session, start)
            if not any(function.get("name") == name for function in functions):
                return {
                    "status": "error",
                    "message": f"radare2 did not rename the function; '{name}' may be in use",
                }
            return {"status": "success", "message": f"Function renamed to {name}"}

        @mcp.tool()
        @_reports_errors
        async def Radare2_rename_flag(
            file_path: str,
            address: str,
            name: str,
            new_name: str,
        ) -> dict[str, Any]:
            """
            Rename a flag (variable or data reference) at the specified address.

            Args:
                file_path: Path to the binary file
                address: Address of the flag
                name: Current flag name
                new_name: New flag name

            Returns:
                Confirmation
            """
            # Validate all inputs
            try:
                validate_address_format(address)
                _validate_identifier(name, "name")
                _validate_identifier(new_name, "new_name")
            except ValidationError as e:
                return {"status": "error", "message": str(e)}

            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            # "fr" says nothing when it changes nothing, so check before and after.
            flags = await self._flag_names(session)
            if name not in flags:
                return {"status": "error", "message": f"No flag is named '{name}'"}
            if new_name != name and new_name in flags:
                return {"status": "error", "message": f"A flag named '{new_name}' already exists"}

            result = await self._run_session_cmd(session, f"fr {name} {new_name} @ {address}")
            if result.strip():
                return {"status": "error", "message": result}
            flags = await self._flag_names(session)
            if new_name not in flags or (new_name != name and name in flags):
                return {
                    "status": "error",
                    "message": f"radare2 did not rename the flag '{name}' to '{new_name}'",
                }
            return {"status": "success", "message": f"Flag renamed to {new_name}"}

        @mcp.tool()
        @_reports_errors
        async def Radare2_set_comment(
            file_path: str,
            address: str,
            message: str,
        ) -> dict[str, Any]:
            """
            Add a comment at the specified address.

            Args:
                file_path: Path to the binary file
                address: Address to add comment
                message: Comment text

            Returns:
                Confirmation
            """
            # Validate address
            try:
                validate_address_format(address)
            except ValidationError as e:
                return {"status": "error", "message": str(e)}

            # The text travels base64-encoded, so no character needs stripping. A NUL
            # would end radare2's reply early when the comment is read back.
            if not message.strip() or "\x00" in message:
                return {
                    "status": "error",
                    "message": "Comment message is empty or invalid",
                }

            session = await self._get_or_create_session(file_path)
            if not session.is_open:
                return {"status": "error", "message": "Failed to open file"}

            target = await self._resolve_address(session, address)
            existing = (await self._run_session_cmd(session, f"CC. @ {target}")).removesuffix("\n")
            # CCu replaces the comment, so append to what is already there.
            comment = f"{existing} {message}" if existing else message
            payload = comment.encode("utf-8", errors="replace")
            if len(payload) > MAX_COMMENT_BYTES:
                return {
                    "status": "error",
                    "message": f"Comment would exceed {MAX_COMMENT_BYTES} bytes",
                }

            encoded = base64.b64encode(payload).decode("ascii")
            await self._run_session_cmd(session, f"CCu base64:{encoded} @ {target}")
            stored = await self._run_session_cmd(session, f"CC. @ {target}")
            if stored.strip() != comment.strip():
                return {"status": "error", "message": "radare2 did not store the comment"}
            return {"status": "success", "message": "Comment added"}

        # NOTE: Radare2_list_files and Radare2_run_javascript are REMOVED
        # for security reasons:
        # - list_files: potential path traversal attack vector
        # - run_javascript: arbitrary code execution risk

        # =====================================================================
        # Advanced Analysis Tools (from r2_analysis module)
        # =====================================================================
        # Import and register advanced analysis tools for unified plugin management
        from reversecore_mcp.tools.radare2.r2_analysis import (
            analyze_xrefs,
            generate_function_graph,
            run_radare2,
            trace_execution_path,
        )

        mcp.tool(run_radare2)
        mcp.tool(trace_execution_path)
        mcp.tool(generate_function_graph)
        mcp.tool(analyze_xrefs)

        # r2ghidra decompilation tools (replaces Ghidra JVM integration)
        from reversecore_mcp.tools.radare2.r2ghidra_tools import (
            r2_analyze_function,
            r2_decompile,
            r2_get_call_graph,
            r2_recover_structures,
            r2_simulate_patch,
        )

        mcp.tool(r2_decompile)
        mcp.tool(r2_recover_structures)
        mcp.tool(r2_analyze_function)
        mcp.tool(r2_get_call_graph)
        mcp.tool(r2_simulate_patch)

        # r2 SQLite annotation DB tools (replaces Ghidra project DB)
        from reversecore_mcp.tools.radare2.r2_db import (
            r2_add_bookmark,
            r2_create_structure,
            r2_get_structure,
            r2_list_bookmarks,
            r2_list_structures,
            r2_list_types,
            r2_read_memory,
        )

        mcp.tool(r2_list_structures)
        mcp.tool(r2_get_structure)
        mcp.tool(r2_create_structure)
        mcp.tool(r2_list_types)
        mcp.tool(r2_list_bookmarks)
        mcp.tool(r2_add_bookmark)
        mcp.tool(r2_read_memory)
        mcp.tool(emulate_machine_code)

        logger.info(
            f"Registered {self.name} plugin with 47 Radare2 tools (incl. r2ghidra + r2_db + emulation)"
        )


def _parse_register_state(ar_output: str) -> dict:
    """Parse radare2 'ar' command output into structured register state."""
    registers = {}
    for line in ar_output.strip().split("\n"):
        if "=" in line:
            parts = line.split("=")
            if len(parts) == 2:
                reg_name = parts[0].strip()
                reg_value = parts[1].strip()
                registers[reg_name] = reg_value
    return registers


def _validate_address_or_fail(address: str, param_name: str = "address") -> ToolResult | None:
    """Validate address format and return failure ToolResult if invalid."""

    try:
        validate_address_format(address, param_name)
        return None
    except ValidationError as e:
        return failure("VALIDATION_ERROR", str(e))


@log_execution(tool_name="emulate_machine_code")
@track_metrics("emulate_machine_code")
@handle_tool_errors
async def emulate_machine_code(
    file_path: str,
    start_address: str,
    instructions: int = 50,
    timeout: int = DEFAULT_TIMEOUT,
) -> ToolResult:
    """Emulate machine code execution using radare2 ESIL (Evaluable Strings Intermediate Language).

    This tool provides safe, sandboxed emulation of binary code without actual execution.
    Perfect for analyzing obfuscated code, understanding register states, and predicting
    execution outcomes without security risks.

    Args:
        file_path: Path to the binary file (must be in workspace)
        start_address: Address to start emulation (e.g., 'main', '0x401000', 'sym.decrypt')
        instructions: Number of instructions to execute (default 50, max 1000)
        timeout: Execution timeout in seconds

    Returns:
        ToolResult with register states and emulation summary
    """
    # 1. Parameter validation
    validate_tool_parameters(
        "emulate_machine_code",
        {"start_address": start_address, "instructions": instructions},
    )
    validated_path = validate_file_path(file_path)

    # 2. Security check for start address (prevent shell injection)
    validation_error = _validate_address_or_fail(start_address, "start_address")
    if validation_error:
        return validation_error

    # 3. Build radare2 ESIL emulation command chain
    esil_cmds = [
        *seek_commands(start_address),  # Seek, and report whether it worked
        *maps_commands(),
        "aei",  # Initialize ESIL VM
        "aeim",  # Initialize ESIL memory (stack)
        "aeip",  # Initialize program counter to current seek
        f"{instructions}aes",  # Step N times ("aes N" misbehaves before radare2 6.2)
        "ar",  # Show all registers
    ]

    # 4. Execute emulation using helper
    try:
        output, bytes_read = await _execute_r2_command(
            validated_path,
            esil_cmds,
            analysis_level="aaa",
            max_output_size=10_000_000,
            base_timeout=timeout,
        )

        # 5. Refuse to report registers for a start that is not the requested code
        address, output = split_seek_output(output, start_address)
        if address is None:
            return symbol_not_found(start_address)
        listing, output = split_maps_output(output)
        if not mapped_size(listing, address, 1):
            return unmapped_address(start_address, address)

        # 6. Parse register state
        register_state = _parse_register_state(output)

        if not register_state:
            return failure(
                "EMULATION_ERROR",
                "Failed to extract register state from emulation output",
                hint="The binary may not be compatible with ESIL emulation, or the start address is invalid",
            )

        # 7. Build result with metadata
        return success(
            register_state,
            bytes_read=bytes_read,
            format="register_state",
            instructions_executed=instructions,
            start_address=start_address,
            description=f"Emulated {instructions} instructions starting at {start_address}",
        )

    except Exception as e:
        return failure(
            "EMULATION_ERROR",
            f"ESIL emulation failed: {str(e)}",
            hint="Check that the binary architecture is supported and the start address is valid",
        )


Radare2Plugin = Radare2ToolsPlugin


def register_radare2_tools(mcp: FastMCP) -> None:
    """
    Register Radare2 tools with an MCP server instance.

    Args:
        mcp: FastMCP server instance
    """
    plugin = Radare2ToolsPlugin()
    plugin.register(mcp)
