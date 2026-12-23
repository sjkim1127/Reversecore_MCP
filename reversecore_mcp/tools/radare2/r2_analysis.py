"""Radare2-based analysis tools for binary analysis, cross-references, and execution tracing."""

import os
import re
from collections import OrderedDict
from pathlib import Path
from typing import Any

from fastmcp import Context
from fastmcp.utilities.types import Image

# Use high-performance JSON implementation (3-5x faster)
from reversecore_mcp.core import json_utils as json
from reversecore_mcp.core.command_spec import ValidatedR2Command, validate_r2_command
from reversecore_mcp.core.config import get_config
from reversecore_mcp.core.decorators import log_execution
from reversecore_mcp.core.error_handling import handle_tool_errors
from reversecore_mcp.core.exceptions import ToolExecutionError, ValidationError
from reversecore_mcp.core.execution import (
    execute_subprocess_async,
)  # For test compatibility

# Extension hook support (no-op when no extensions are registered)
from reversecore_mcp.core.extension import R2CommandResult
from reversecore_mcp.core.extension_registry import get_extension_registry
from reversecore_mcp.core.metrics import track_metrics

# Import shared R2 helper functions from core (avoids circular dependencies)
from reversecore_mcp.core.r2_helpers import (
    analysis_is_skipped,
    analysis_skipped_failure,
    calculate_dynamic_timeout,
    is_literal_address,
    r2_address,
    remove_analysis_commands,
    seek_commands,
    split_seek_output,
    symbol_not_found,
)
from reversecore_mcp.core.r2_helpers import (
    build_r2_cmd as _build_r2_cmd,
)
from reversecore_mcp.core.r2_helpers import (
    escape_mermaid_chars as _escape_mermaid_chars,
)
from reversecore_mcp.core.r2_helpers import (
    execute_r2_command as _execute_r2_command,
)
from reversecore_mcp.core.r2_helpers import (
    parse_json_output as _parse_json_output,
)
from reversecore_mcp.core.r2_helpers import (
    strip_address_prefixes as _strip_address_prefixes,
)
from reversecore_mcp.core.resilience import circuit_breaker
from reversecore_mcp.core.result import (
    PaginationMeta,
    ToolResult,
    ToolSuccess,
    failure,
    success,
)
from reversecore_mcp.core.security import validate_file_path
from reversecore_mcp.core.validators import (
    _ADDRESS_PATTERN,  # OPTIMIZATION: Import pre-compiled pattern instead of duplicating
    validate_address_format,
    validate_tool_parameters,
)

# Load default timeout from configuration
DEFAULT_TIMEOUT = get_config().default_tool_timeout
_XREF_SECTION_MARKER = "RCMCP_XREF_SECTION"
# Commands whose output is empty when radare2 analysis was skipped
_ANALYSIS_DEPENDENT_PREFIXES = ("afl", "afi", "afv", "agf", "pdc", "pdf", "pdr")
# axtj reference types that transfer control; "CODE" is a jump, "ICOD" an indirect one
_CONTROL_FLOW_REF_TYPES = frozenset({"CALL", "CODE", "ICOD", "JMP", "JUMP"})


async def _apply_validated_r2_pre_hooks(file_path: str, command: str) -> tuple[str, str]:
    """Run extension pre-hooks, then reapply core path and command validation."""
    registry = get_extension_registry()
    hooked_path, hooked_command = await registry.run_r2_pre_hooks(file_path, command)
    return str(validate_file_path(hooked_path)), validate_r2_command(hooked_command)


# Where execution starts: a call chain that reaches one of these is complete
_ENTRY_POINT_NAME = re.compile(
    r"(?:(?:sym|dbg)\.)*(?:_?main|main\.main|wmain|w?WinMain|DllMain|_?_start|entry\d+|entry\.\w+)"
)


def _is_entry_point(name: str) -> bool:
    return _ENTRY_POINT_NAME.fullmatch(name) is not None


@log_execution(tool_name="run_radare2")
@track_metrics("run_radare2")
@handle_tool_errors
# Inside handle_tool_errors: the breaker only counts exceptions that reach it.
@circuit_breaker("run_radare2", failure_threshold=5, recovery_timeout=60, per_argument="file_path")
async def run_radare2(
    file_path: str,
    r2_command: str,
    max_output_size: int = 10_000_000,
    timeout: int = DEFAULT_TIMEOUT,
    ctx: Context | None = None,
) -> ToolResult:
    """Execute vetted radare2 commands for binary triage."""

    validate_tool_parameters("run_radare2", {"r2_command": r2_command})
    validated_path = validate_file_path(file_path)
    validated_command = validate_r2_command(r2_command)

    # Adaptive analysis logic based on command type and file size
    # Use 'aa' for basic commands, 'aaa' for analysis-heavy commands on small files
    analysis_level = "aa"

    # Simple information commands don't need analysis
    simple_commands = [
        "i",
        "iI",
        "iz",
        "izj",
        "il",
        "is",
        "isj",
        "ie",
        "it",
        "iS",
        "iSj",
    ]
    if validated_command in simple_commands or validated_command.startswith("i "):
        analysis_level = "-n"

    # Function listing commands (afl, aflj) benefit from deeper analysis
    # but only if file is small enough
    function_commands = ["afl", "aflj", "afll", "afllj", "pdf", "pdr"]
    if any(cmd in validated_command for cmd in function_commands):
        try:
            file_size_mb = os.path.getsize(validated_path) / (1024 * 1024)
            if file_size_mb < 10:  # For files under 10MB, use deeper analysis
                analysis_level = "aaa"
        except OSError:
            pass

    # Use helper function to execute radare2 command
    try:
        # ── Extension pre-hooks (may transform file_path / command) ──────────
        _registry = get_extension_registry()
        hooked_path, hooked_command = await _apply_validated_r2_pre_hooks(
            str(validated_path), validated_command
        )
        validated_path = Path(hooked_path)
        validated_command = ValidatedR2Command(hooked_command)

        # An explicit analysis command is handled by _build_r2_cmd, not run twice
        cleaned_command = remove_analysis_commands(validated_command)
        if cleaned_command != validated_command.strip(" ;"):
            analysis_level = "aaa"

        r2_cmds = [cleaned_command] if cleaned_command else []

        output, bytes_read = await _execute_r2_command(
            validated_path,
            r2_cmds,
            analysis_level=analysis_level,
            max_output_size=max_output_size,
            base_timeout=timeout,
        )

        if (
            output.strip() in ("", "[]")
            and (not cleaned_command or cleaned_command.startswith(_ANALYSIS_DEPENDENT_PREFIXES))
            and analysis_is_skipped(validated_path)
        ):
            return analysis_skipped_failure()

        # ── Extension post-hooks (may enrich result with metadata) ───────────
        result_obj = R2CommandResult(
            file_path=str(validated_path),
            command=validated_command,
            raw_output=output,
        )
        result_obj = await _registry.run_r2_post_hooks(result_obj)

        # Merge extension metadata into the success response
        return success(
            result_obj.parsed if result_obj.parsed is not None else output,
            bytes_read=bytes_read,
            analysis_level=analysis_level,
            **result_obj.metadata,
        )
    except Exception as e:
        # Log error to client if context is available
        if ctx:
            await ctx.error(f"radare2 command '{validated_command}' failed: {str(e)}")
        raise


# Note: R2AnalysisPlugin has been removed.
# All tools (run_radare2, trace_execution_path, generate_function_graph, analyze_xrefs)
# are now registered via Radare2ToolsPlugin in radare2_mcp_tools.py for unified management.


# Dangerous sink APIs for prioritized path tracing
_DANGEROUS_SINKS = frozenset(
    {
        # Command execution
        "system",
        "execve",
        "execl",
        "execlp",
        "execle",
        "execv",
        "execvp",
        "execvpe",
        "popen",
        "_popen",
        "ShellExecute",
        "ShellExecuteEx",
        "CreateProcess",
        "WinExec",
        "spawn",
        "fork",
        # Memory corruption
        "strcpy",
        "strcat",
        "sprintf",
        "vsprintf",
        "gets",
        "scanf",
        "memcpy",
        "memmove",
        "strncpy",
        # File operations
        "fopen",
        "open",
        "CreateFile",
        "DeleteFile",
        "WriteFile",
        # Network
        "connect",
        "send",
        "recv",
        "socket",
        "bind",
        "listen",
        # Registry (Windows)
        "RegSetValue",
        "RegCreateKey",
        "RegDeleteKey",
    }
)

# Pre-lowercased version for case-insensitive matching without per-call .lower()
_DANGEROUS_SINKS_LOWER = frozenset(s.lower() for s in _DANGEROUS_SINKS)

# =============================================================================
# Symbol Alias Database for Enhanced Matching
# =============================================================================
# Maps common API names to their variants (Windows A/W suffixes, safety variants, etc.)
_SYMBOL_ALIASES: dict[str, list[str]] = {
    # Windows Process APIs
    "createprocess": [
        "CreateProcessA",
        "CreateProcessW",
        "CreateProcessAsUserA",
        "CreateProcessAsUserW",
    ],
    "shellexecute": [
        "ShellExecuteA",
        "ShellExecuteW",
        "ShellExecuteExA",
        "ShellExecuteExW",
    ],
    "winexec": ["WinExec"],
    # Windows File APIs
    "createfile": ["CreateFileA", "CreateFileW", "CreateFile2"],
    "deletefile": ["DeleteFileA", "DeleteFileW"],
    "writefile": ["WriteFile", "WriteFileEx"],
    "readfile": ["ReadFile", "ReadFileEx"],
    "copyfile": ["CopyFileA", "CopyFileW", "CopyFileExA", "CopyFileExW"],
    # Windows Registry APIs
    "regsetvalue": ["RegSetValueA", "RegSetValueW", "RegSetValueExA", "RegSetValueExW"],
    "regcreatekey": [
        "RegCreateKeyA",
        "RegCreateKeyW",
        "RegCreateKeyExA",
        "RegCreateKeyExW",
    ],
    "regopenkey": ["RegOpenKeyA", "RegOpenKeyW", "RegOpenKeyExA", "RegOpenKeyExW"],
    "regdeletekey": [
        "RegDeleteKeyA",
        "RegDeleteKeyW",
        "RegDeleteKeyExA",
        "RegDeleteKeyExW",
    ],
    # Windows Message APIs
    "messagebox": ["MessageBoxA", "MessageBoxW", "MessageBoxExA", "MessageBoxExW"],
    # Windows Service APIs
    "createservice": ["CreateServiceA", "CreateServiceW"],
    "openservice": ["OpenServiceA", "OpenServiceW"],
    "startservice": ["StartServiceA", "StartServiceW"],
    # Windows Network APIs
    "internetopen": ["InternetOpenA", "InternetOpenW"],
    "internetconnect": ["InternetConnectA", "InternetConnectW"],
    "httpopen": ["HttpOpenRequestA", "HttpOpenRequestW"],
    # C Runtime String Functions
    "strcpy": ["strcpy", "strcpy_s", "__strcpy_chk", "wcscpy", "lstrcpyA", "lstrcpyW"],
    "strcat": ["strcat", "strcat_s", "__strcat_chk", "wcscat", "lstrcatA", "lstrcatW"],
    "sprintf": [
        "sprintf",
        "sprintf_s",
        "swprintf",
        "wsprintfA",
        "wsprintfW",
        "_snprintf",
    ],
    "printf": ["printf", "wprintf", "_printf_l"],
    "scanf": ["scanf", "scanf_s", "wscanf", "sscanf", "fscanf"],
    # C Runtime Memory Functions
    "malloc": ["malloc", "_malloc", "calloc", "realloc"],
    "free": ["free", "_free"],
    "memcpy": ["memcpy", "memcpy_s", "memmove", "memmove_s", "wmemcpy"],
    # System/Exec Functions
    "system": ["system", "_system", "msvcrt.system", "_wsystem"],
    "popen": ["popen", "_popen", "_wpopen"],
    "execve": ["execve", "execv", "execl", "execvp", "execlp"],
    # Network Functions
    "socket": ["socket", "WSASocket", "WSASocketA", "WSASocketW"],
    "connect": ["connect", "WSAConnect"],
    "send": ["send", "sendto", "WSASend", "WSASendTo"],
    "recv": ["recv", "recvfrom", "WSARecv", "WSARecvFrom"],
    # Crypto Functions
    "cryptencrypt": ["CryptEncrypt", "CryptDecrypt"],
    "cryptgenkey": ["CryptGenKey", "CryptDeriveKey"],
    "cryptacquirecontext": ["CryptAcquireContextA", "CryptAcquireContextW"],
}

# Pre-compute reverse lookup for O(1) alias checking
_ALIAS_REVERSE_LOOKUP: dict[str, str] = {}
for _base, _aliases in _SYMBOL_ALIASES.items():
    for _alias in _aliases:
        _ALIAS_REVERSE_LOOKUP[_alias.lower()] = _base


# "KERNEL32.dll_" and "msvcrt.dll." in front of an imported function's name
_MODULE_PREFIX_PATTERN = re.compile(r"^.*\.(?:dll|exe|sys|drv|ocx|so)[._]")


def _clean_symbol_name(name: str) -> str:
    """Remove common prefixes and normalize symbol name."""
    if not name:
        return ""
    # Remove common radare2/binary prefixes.
    # OPTIMIZATION: compute .lower() once instead of inside each loop iteration.
    # `name_lower` is safe to use throughout because `break` exits after the
    # first (and only) match, so `clean` is never modified more than once.
    clean = name
    name_lower = name.lower()
    for prefix in ["sym.imp.", "sym.", "imp.", "dbg.", "fcn.", "sub_", "loc_"]:
        if name_lower.startswith(prefix):
            clean = clean[len(prefix) :]
            break
    # Remove leading/trailing underscores
    return clean.strip("_").lower()


def _fuzzy_match_symbol(target: str, symbol: str) -> tuple[float, str]:
    """
    Calculate fuzzy match score between target and symbol.

    Returns:
        Tuple of (score, match_method) where score is 0.0-1.0
    """
    target_clean = _clean_symbol_name(target)
    symbol_clean = _clean_symbol_name(symbol)

    if not target_clean or not symbol_clean:
        return (0.0, "none")

    # Exact match (after cleaning)
    if target_clean == symbol_clean:
        return (1.0, "exact")

    # Check alias database
    if target_clean in _SYMBOL_ALIASES:
        for alias in _SYMBOL_ALIASES[target_clean]:
            if alias.lower() == symbol_clean or symbol_clean.endswith(alias.lower()):
                return (0.95, "alias")

    # Reverse alias check
    if symbol_clean in _ALIAS_REVERSE_LOOKUP:
        base = _ALIAS_REVERSE_LOOKUP[symbol_clean]
        if base == target_clean:
            return (0.95, "alias_reverse")

    # Suffix match (e.g., "system" matches "msvcrt.system")
    if symbol_clean.endswith(target_clean):
        return (0.85, "suffix")

    # Prefix match
    if symbol_clean.startswith(target_clean):
        return (0.75, "prefix")

    # Contains match
    if target_clean in symbol_clean:
        return (0.65, "contains")

    # Reverse contains (symbol in target)
    if symbol_clean in target_clean:
        return (0.55, "contains_reverse")

    return (0.0, "none")


_CPP_PARAMETERS = re.compile(r"\((?:[^()]|\([^()]*\))*\)(?:\s*const)?$")


def _is_passable_name(name: str) -> bool:
    """Whether a symbol name is accepted as ``target_function``."""
    try:
        validate_address_format(name, "target_function")
    except ValidationError:
        return False
    return True


def _same_function_match(target: str, symbol: str) -> tuple[float, str] | None:
    """Score ``symbol`` if it names the function ``target``, otherwise None.

    A name that only contains the target, such as "curl_easy_free" for "free",
    belongs to another function.

    Returns:
        Tuple of (score, match_method), or None
    """
    wanted = _clean_symbol_name(target)
    # radare2 names C++ functions with their parameters: "ns::run(char const*)"
    found = _clean_symbol_name(_CPP_PARAMETERS.sub("", symbol))
    if not wanted or not found:
        return None
    if found == wanted:
        return (1.0, "exact")

    aliases = {_clean_symbol_name(alias) for alias in _SYMBOL_ALIASES.get(wanted, [])}
    if found in aliases:
        return (0.95, "alias")

    # "KERNEL32.dll_CreateFileA", "__isoc99_scanf" and "__sprintf_chk" are
    # spellings of "CreateFileA", "scanf" and "sprintf".
    bare = _MODULE_PREFIX_PATTERN.sub("", found).lstrip("_")
    bare = bare.removeprefix("isoc99_").removeprefix("isoc23_").removesuffix("_chk")
    if bare == wanted:
        return (0.9, "variant")
    if bare in aliases:
        return (0.9, "alias")
    return None


def _symbol_address(record: dict[str, Any]) -> int | None:
    """Address of an ``isj``, ``aflj`` or ``iij`` record."""
    return record.get("vaddr") or r2_address(record) or record.get("plt")


def _symbol_names(record: dict[str, Any]) -> list[str]:
    return [str(record[field]) for field in ("name", "realname") if record.get(field)]


def _find_best_symbol_match(target: str, symbols: list[dict]) -> tuple[dict | None, float, str]:
    """
    Find the symbol that names the target function.

    Args:
        target: Target function name to find
        symbols: List of symbol dicts with 'name' field

    Returns:
        Tuple of (best_match_dict, score, match_method)
    """
    best_match = None
    best_rank = (0.0, False)  # score, then spelled exactly as requested
    best_method = "none"

    for sym_item in symbols:
        sym: Any = sym_item
        if not isinstance(sym, dict):
            continue

        for name in _symbol_names(sym):
            match = _same_function_match(target, name)
            if match and (match[0], name == target) > best_rank:
                best_rank = (match[0], name == target)
                best_match = sym
                best_method = match[1]

    return (best_match, best_rank[0], best_method)


def _similar_symbol_names(target: str, symbols: list[Any], limit: int = 5) -> list[str]:
    """Names that resemble ``target`` without naming that function, closest first."""
    scores: dict[str, float] = {}
    for sym in symbols:
        if not isinstance(sym, dict):
            continue
        names = _symbol_names(sym)
        if any(_same_function_match(target, name) for name in names):
            continue
        for name in [*names, str(sym.get("flagname") or "")]:
            if not name or not _is_passable_name(name):
                continue
            score, _ = _fuzzy_match_symbol(target, name)
            if score >= 0.5:
                scores[name] = score
    return sorted(scores, key=lambda name: -scores[name])[:limit]


# OPTIMIZATION: Pre-define translation table for faster function name cleaning
# Use empty second argument to delete characters
_FUNC_NAME_CLEAN_TABLE = str.maketrans("", "", "_")


@log_execution(tool_name="trace_execution_path")
@track_metrics("trace_execution_path")
@handle_tool_errors
async def trace_execution_path(
    file_path: str,
    target_function: str,
    max_depth: int = 5,
    max_paths: int = 5,
    timeout: int | None = None,
    prioritize_sinks: bool = True,
) -> ToolResult:
    """
    Trace function calls backwards from a target function (Sink) to find potential execution paths.

    This tool helps identify "Exploit Paths" by finding which functions call a dangerous
    target function (like 'system', 'strcpy', 'execve'). It performs a recursive
    cross-reference analysis (backtrace) to map out how execution reaches the target.

    **Use Cases:**
    - **Vulnerability Analysis**: Check if user input (main/recv) reaches 'system'
    - **Reachability Analysis**: Verify if a vulnerable function is actually called
    - **Taint Analysis Helper**: Provide the path for AI to perform manual taint checking

    **Performance Optimizations (v3.0):**
    - Reduced default depth (3→2) for faster analysis
    - Sink-aware pruning: prioritizes paths through dangerous APIs
    - Dynamic timeout based on file size

    Args:
        file_path: Path to the binary file
        target_function: Name or address of the target function (e.g., 'sym.imp.system', '0x401000')
        max_depth: Maximum depth of backtrace (default: 5, reduce for speed)
        max_paths: Maximum number of paths to return (default: 5)
        timeout: Execution timeout in seconds (uses dynamic timeout if None)
        prioritize_sinks: Prioritize paths through dangerous sink APIs (default: True)

    Returns:
        ToolResult with ``paths`` (call chains), ``truncated`` (a limit cut the
        search short) and ``depth_limited_paths`` (chains cut at ``max_depth``).
        No paths does not show that the target is unreachable: indirect calls are
        not traced. A name resolves only to a spelling or known variant of that
        function, reported as ``resolved_name``.
    """
    validated_path = validate_file_path(file_path)
    validate_address_format(target_function, "target_function")

    if analysis_is_skipped(validated_path):
        return analysis_skipped_failure()

    # Calculate dynamic timeout based on file size
    effective_timeout = (
        timeout if timeout else calculate_dynamic_timeout(str(validated_path), base_timeout=30)
    )

    # Helper to check if a function name is a dangerous sink
    def is_dangerous_sink(func_name: str) -> bool:
        """Check if function name matches any dangerous sink API."""
        if not func_name:
            return False
        # OPTIMIZATION: Use str.translate() for faster prefix removal
        # Remove common prefixes first
        clean_name = func_name.replace("sym.imp.", "").replace("sym.", "")
        # Then remove underscores using translate (faster than replace)
        clean_name = clean_name.translate(_FUNC_NAME_CLEAN_TABLE)
        # OPTIMIZATION: compute .lower() once and compare against pre-lowercased set
        clean_name_lower = clean_name.lower()
        return any(sink in clean_name_lower for sink in _DANGEROUS_SINKS_LOWER)

    # Symbol resolution across the symbol, function and import lists
    match_info = {"score": 0.0, "method": "none", "resolved_name": None}
    similar_names: list[str] = []
    other_candidates: list[str] = []

    async def resolve_symbol_address(func_name: str) -> int | None:
        """Find the address of the named function in any of the symbol sources."""
        nonlocal match_info

        # If already an address, return as-is
        if is_literal_address(func_name):
            match_info = {
                "score": 1.0,
                "method": "direct_address",
                "resolved_name": func_name,
            }
            return split_seek_output("", func_name)[0]

        # Multi-source lookup: symbols, functions, imports
        cmd = _build_r2_cmd(str(validated_path), ["isj", "aflj", "iij"], "aaa")
        out, _ = await execute_subprocess_async(cmd, timeout=effective_timeout)

        lines = [line.strip() for line in out.strip().split("\n") if line.strip()]
        if not lines:
            return None

        all_symbols = []

        # Parse all sources
        for line in lines:
            try:
                parsed = _parse_json_output(line)
                if isinstance(parsed, list):
                    all_symbols.extend(parsed)
            except (json.JSONDecodeError, TypeError):
                continue

        if not all_symbols:
            return None

        located = [s for s in all_symbols if isinstance(s, dict) and _symbol_address(s)]
        best_match, score, method = _find_best_symbol_match(func_name, located)
        if best_match is None:
            similar_names.extend(_similar_symbol_names(func_name, all_symbols))
            return None

        address = _symbol_address(best_match)
        name = best_match.get("name") or best_match.get("realname")
        match_info = {"score": score, "method": method, "resolved_name": name}
        for symbol in located:
            names = _symbol_names(symbol)
            if (
                names
                and names[0] not in (name, *other_candidates)
                and _symbol_address(symbol) != address
                and any(_same_function_match(func_name, n) for n in names)
            ):
                other_candidates.append(names[0])
        return address

    # Resolve target address
    resolved_addr = await resolve_symbol_address(target_function)
    if not resolved_addr and not is_literal_address(target_function):
        # Not in the symbol lists; it may still be a radare2 flag (or nothing at all)
        cmd = _build_r2_cmd(str(validated_path), seek_commands(target_function), "aaa")
        out, _ = await execute_subprocess_async(cmd, timeout=effective_timeout)
        resolved_addr, _ = split_seek_output(out, target_function)
        if resolved_addr is None:
            return symbol_not_found(target_function, similar_names)
        match_info = {"score": 1.0, "method": "radare2_name", "resolved_name": target_function}
    target_addr = target_function if resolved_addr is None else hex(resolved_addr)
    traced_name = str(match_info["resolved_name"] or target_function)

    paths: list[list[dict[str, Any]]] = []
    depth_limited: list[list[dict[str, Any]]] = []
    depth_cut = False
    path_limit_hit = False

    async def recursive_backtrace(current_addr, current_path, depth):
        nonlocal depth_cut, path_limit_hit
        if len(paths) >= max_paths:
            path_limit_hit = True
            return
        if depth >= max_depth:
            depth_cut = True
            if len(depth_limited) < max_paths:
                depth_limited.append(current_path)
            return

        # Get xrefs TO this address
        cmd = _build_r2_cmd(str(validated_path), [f"axtj @ {current_addr}"], "aaa")
        out, _ = await execute_subprocess_async(cmd, timeout=effective_timeout)

        try:
            xrefs = _parse_json_output(out)
        except (json.JSONDecodeError, TypeError):
            xrefs = None
        if not isinstance(xrefs, list):
            # radare2 prints "[]" when there are no references, so this is a failure
            raise ToolExecutionError(f"radare2 returned no cross-reference data for {current_addr}")

        # Only references made by code inside a function lead to a caller. A function
        # already on the path (a loop to its own entry, recursion) is not a new one,
        # and several call sites in one function are still one caller.
        on_path = {node["addr"] for node in current_path}
        found: dict[str, tuple[dict[str, Any], str]] = {}
        for xref in xrefs:
            if not isinstance(xref, dict) or not isinstance(xref.get("fcn_addr"), int):
                continue
            ref_type = str(xref.get("type", "")).upper()
            caller_addr = hex(xref["fcn_addr"])
            if ref_type in _CONTROL_FLOW_REF_TYPES and caller_addr not in on_path:
                found.setdefault(caller_addr, (xref, ref_type))
        callers = [(xref, ref_type, addr) for addr, (xref, ref_type) in found.items()]

        if not callers:
            # End of chain (root caller found or no xrefs)
            if len(current_path) > 1:
                paths.append(current_path)
            return

        # OPTIMIZATION v3.0: Prioritize xrefs through dangerous sink APIs
        # This implements "Sink-aware pruning" - explore high-value paths first
        if prioritize_sinks and len(callers) > 1:
            callers.sort(
                key=lambda caller: (
                    # Priority 1: main/entry functions (complete paths)
                    -2
                    if _is_entry_point(caller[0].get("fcn_name", ""))
                    # Priority 2: Dangerous sink APIs
                    else (
                        -1
                        if is_dangerous_sink(caller[0].get("fcn_name", ""))
                        # Priority 3: Everything else
                        else 0
                    )
                ),
            )

        for xref, ref_type, caller_addr in callers:
            if len(paths) >= max_paths:
                path_limit_hit = True
                break

            caller_name = xref.get("fcn_name", "unknown")
            new_node = {"addr": caller_addr, "name": caller_name, "type": ref_type.lower()}

            # If we reached main or entry, this is a complete path
            if _is_entry_point(caller_name):
                paths.append(current_path + [new_node])
            else:
                await recursive_backtrace(caller_addr, current_path + [new_node], depth + 1)

    # Start trace
    root_node = {"addr": target_addr, "name": traced_name, "type": "target"}
    await recursive_backtrace(target_addr, [root_node], 0)

    def format_path(path: list[dict[str, Any]]) -> str:
        return " -> ".join(f"{n['name']} ({n['addr']})" for n in path[::-1])

    description = (
        f"Found {len(paths)} execution paths to {traced_name} "
        f"(match: {match_info['method']}, confidence: {match_info['score']:.0%})."
    )
    if traced_name != target_function:
        description += f" '{target_function}' was requested and '{traced_name}' was traced."
    limits = []
    if depth_cut:
        limits.append(f"chains were cut at max_depth={max_depth}")
    if path_limit_hit:
        limits.append(f"the search stopped at max_paths={max_paths}")
    if limits:
        description += (
            f" The search is incomplete ({' and '.join(limits)}), so it cannot show that "
            "anything is unreachable."
        )
    elif not paths:
        description += (
            " No chain of callers was found. This does not prove the target is unreachable: "
            "indirect calls are not traced."
        )

    return success(
        {
            "paths": [format_path(p) for p in paths],
            "raw_paths": paths,
            "truncated": bool(limits),
            "depth_limited_paths": [format_path(p) for p in depth_limited],
        },
        path_count=len(paths),
        target=target_function,
        resolved_address=target_addr,
        match_confidence=match_info["score"],
        match_method=match_info["method"],
        resolved_name=match_info["resolved_name"],
        other_candidates=other_candidates,
        description=description,
    )


def _radare2_json_to_mermaid(json_str: str) -> str:
    """
    Convert Radare2 'agfj' JSON output to Mermaid Flowchart syntax.
    Optimized for LLM context efficiency.

    Args:
        json_str: JSON output from radare2 agfj command

    Returns:
        Mermaid flowchart syntax string
    """
    # Maximum nodes before switching to summary mode (browser Mermaid limit)
    MAX_MERMAID_NODES = 100

    try:
        graph_data = json.loads(json_str)
        if not graph_data:
            return "graph TD;\n    Error[No graph data found]"

        # agfj returns list format for function graph
        blocks = (
            graph_data[0].get("blocks", [])
            if isinstance(graph_data, list)
            else graph_data.get("blocks", [])
        )

        # Check node count limit to prevent browser rendering crashes
        if len(blocks) > MAX_MERMAID_NODES:
            return (
                f"graph TD;\n"
                f'    Warning["Graph too complex: {len(blocks)} nodes"]'
                f'\n    Warning --> Hint["Use PNG export or reduce scope"]'
            )

        mermaid_lines = ["graph TD"]

        for block in blocks:
            # 1. Generate node ID from the block address
            node_id = f"N_{hex(r2_address(block) or 0)}"

            # 2. Generate node label from assembly opcodes
            ops = block.get("ops", [])
            # OPTIMIZATION: Use enumerate with early break to avoid processing all ops
            # For token efficiency, we limit to 5 instructions per block
            op_codes = []
            has_more = False
            for i, op in enumerate(ops):
                if i < 5:
                    op_codes.append(op.get("opcode", ""))
                elif i == 5:
                    has_more = True
                    break

            if has_more:
                op_codes.append("...")

            # Escape Mermaid special characters using optimized function
            label_content = _escape_mermaid_chars("\\n".join(op_codes))

            # Define node
            mermaid_lines.append(f'    {node_id}["{label_content}"]')

            # 3. Create edges
            # True branch (jump)
            if "jump" in block:
                target_id = f"N_{hex(block['jump'])}"
                mermaid_lines.append(f"    {node_id} -->|True| {target_id}")

            # False branch (fail)
            if "fail" in block:
                target_id = f"N_{hex(block['fail'])}"
                mermaid_lines.append(f"    {node_id} -.->|False| {target_id}")

        return "\n".join(mermaid_lines)

    except Exception as e:
        return f"graph TD;\n    Error[Parse Error: {str(e)}]"


# Successful graphs, keyed on file identity so that a replaced file is re-analysed
_GRAPH_CACHE_SIZE = 32
_graph_cache: "OrderedDict[tuple[str, int, int, str, str], ToolSuccess]" = OrderedDict()


def _graph_cache_key(
    file_path: str, function_address: str, format: str
) -> tuple[str, int, int, str, str] | None:
    """Return the cache key, or None when the file cannot be read."""
    try:
        path = Path(validate_file_path(file_path))
        stat = path.stat()
    except (ValidationError, OSError):
        return None
    return (str(path), stat.st_mtime_ns, stat.st_size, function_address, format.lower())


def _has_cfg_blocks(output: str) -> bool:
    """Whether ``agfj`` output describes at least one basic block."""
    try:
        graph = json.loads(output.strip())
    except (json.JSONDecodeError, ValueError):
        return False
    if isinstance(graph, list):
        graph = graph[0] if graph else None
    return isinstance(graph, dict) and bool(graph.get("blocks"))


def _no_graph_failure(function_address: str) -> ToolResult:
    return failure(
        "CFG_ERROR",
        f"radare2 produced no control flow graph for '{function_address}'.",
        hint="Pass a function name or address listed by run_radare2 'afl'.",
    )


@log_execution(tool_name="generate_function_graph")
@track_metrics("generate_function_graph")
@handle_tool_errors
async def _build_function_graph(
    file_path: str,
    function_address: str,
    format: str = "mermaid",
    timeout: int = DEFAULT_TIMEOUT,
) -> ToolResult:
    """
    Run radare2 and convert its control flow graph into the requested format.
    """
    # 1. Parameter validation
    validate_tool_parameters(
        "generate_function_graph",
        {"function_address": function_address, "format": format},
    )
    validated_path = validate_file_path(file_path)

    # 2. Security check for function address (prevent shell injection)
    try:
        validate_address_format(function_address, "function_address")
    except ValidationError as e:
        return failure("VALIDATION_ERROR", str(e))

    if analysis_is_skipped(validated_path):
        return analysis_skipped_failure()

    # 3. Build radare2 command (agfd for DOT output, agfj otherwise)
    output_format = format.lower()
    r2_cmd_str = f"{'agfd' if output_format == 'dot' else 'agfj'} @ {function_address}"

    # 4. Execute subprocess asynchronously using helper
    # Large graphs need higher output limit
    output, bytes_read = await _execute_r2_command(
        validated_path,
        [r2_cmd_str],
        analysis_level="aaa",
        max_output_size=50_000_000,
        base_timeout=timeout,
    )

    # Add timestamp for cache visibility
    import time

    timestamp = time.time()

    # 5. Format conversion and return
    if output_format == "dot":
        # Without a function, radare2 still draws one bare node and no edges
        if "->" not in output and "label=" not in output:
            return _no_graph_failure(function_address)
        return success(output, bytes_read=bytes_read, format="dot")

    if not _has_cfg_blocks(output):
        return _no_graph_failure(function_address)

    if output_format == "json":
        return success(output, bytes_read=bytes_read, format="json", timestamp=timestamp)

    return success(
        _radare2_json_to_mermaid(output),
        bytes_read=bytes_read,
        format="mermaid",
        description="Render this using Mermaid to see the control flow.",
        timestamp=timestamp,
    )


async def _generate_function_graph_impl(
    file_path: str,
    function_address: str,
    format: str = "mermaid",
    timeout: int = DEFAULT_TIMEOUT,
) -> ToolResult:
    """
    Internal implementation of generate_function_graph with caching.

    Failures are never cached.
    """
    key = _graph_cache_key(file_path, function_address, format)
    if key is not None and key in _graph_cache:
        _graph_cache.move_to_end(key)
        cached = _graph_cache[key].model_copy(deep=True)
        cached.metadata = {**(cached.metadata or {}), "cache_hit": True}
        return cached

    result: ToolResult = await _build_function_graph(file_path, function_address, format, timeout)

    if key is not None and isinstance(result, ToolSuccess):
        _graph_cache[key] = result.model_copy(deep=True)
        while len(_graph_cache) > _GRAPH_CACHE_SIZE:
            _graph_cache.popitem(last=False)
    return result


async def generate_function_graph(
    file_path: str,
    function_address: str,
    format: str = "mermaid",
    timeout: int = DEFAULT_TIMEOUT,
) -> ToolResult | Image:
    """
    Generate a Control Flow Graph (CFG) for a specific function.

    This tool uses radare2 to analyze the function structure and returns
    a visualization code (Mermaid by default) or PNG image that helps AI understand
    the code flow without reading thousands of lines of assembly.

    Args:
        file_path: Path to the binary file (must be in workspace)
        function_address: Function address (e.g., 'main', '0x140001000', 'sym.foo')
        format: Output format ('mermaid', 'json', 'dot', or 'png'). Default is 'mermaid'.
        timeout: Execution timeout in seconds

    Returns:
        ToolResult with CFG visualization, JSON data, or PNG image
    """
    # If PNG format requested, generate DOT first then convert
    if format.lower() == "png":
        # Get DOT format first
        dot_result: ToolResult = await _generate_function_graph_impl(
            file_path, function_address, "dot", timeout
        )

        if dot_result.status == "error":
            return dot_result

        # Convert DOT to PNG using graphviz
        try:
            import tempfile
            from pathlib import Path as PathlibPath

            # Get DOT content from result
            dot_content = dot_result.data if isinstance(dot_result.data, str) else ""

            # Create temp files
            with tempfile.NamedTemporaryFile(mode="w", suffix=".dot", delete=False) as dot_file:
                dot_file.write(dot_content)
                dot_path = PathlibPath(dot_file.name)

            png_path = dot_path.with_suffix(".png")

            try:
                # Use async subprocess execution to avoid blocking the event loop
                # This allows concurrent operations and better resource utilization
                await execute_subprocess_async(
                    ["dot", "-Tpng", str(dot_path), "-o", str(png_path)],
                    max_output_size=1_000_000,  # 1MB for error messages
                    timeout=30,
                )

                # Read PNG file
                png_data = png_path.read_bytes()

                # Return Image object
                return Image(data=png_data, format="png")

            finally:
                # Cleanup temp files
                try:
                    dot_path.unlink()
                    if png_path.exists():
                        png_path.unlink()
                except (OSError, FileNotFoundError):
                    pass

        except Exception as e:
            return failure(
                "IMAGE_GENERATION_ERROR",
                f"Failed to generate PNG image: {str(e)}",
                hint="Ensure graphviz is installed in the container",
            )

    # For other formats, use existing implementation
    return await _generate_function_graph_impl(file_path, function_address, format, timeout)


@log_execution(tool_name="analyze_xrefs")
@track_metrics("analyze_xrefs")
@handle_tool_errors
async def analyze_xrefs(
    file_path: str,
    address: str,
    xref_type: str = "all",
    limit: int = 50,
    timeout: int = DEFAULT_TIMEOUT,
    ctx: Context | None = None,
) -> ToolResult:
    """
    Analyze cross-references (xrefs) for a specific address using radare2.

    Cross-references show the relationships between code blocks - who calls this
    function (callers) and what it calls (callees). This is essential for:
    - Understanding program flow
    - Tracing data dependencies
    - Identifying attack surfaces
    - Reverse engineering malware C&C

    **xref_type Options:**
    - **"to"**: Show who references this address (callers/jumps TO here)
    - **"from"**: Show what this address references (calls/jumps FROM here)
    - **"all"**: Show both directions (complete relationship map)

    Args:
        file_path: Path to the binary file (must be in workspace)
        address: Function or address to analyze (e.g., 'main', '0x401000', 'sym.decrypt')
        xref_type: Type of cross-references to show: 'all', 'to', 'from' (default: 'all')
        limit: Maximum number of xref entries to return per direction (default: 50)
        timeout: Execution timeout in seconds (default: 300)
        ctx: FastMCP Context for progress reporting (auto-injected)

    Returns:
        ToolResult with structured JSON containing xrefs data:
        {
            "address": "main",
            "xref_type": "all",
            "xrefs_to": [{"from": "0x401050", "type": "call", "fcn_name": "entry0"}],
            "xrefs_from": [{"addr": "0x401100", "type": "call", "fcn_name": "printf"}],
            "summary": "2 reference(s) TO this address (callers), 1 reference(s) FROM this address (callees)",
            "total_refs_to": 2,
            "total_refs_from": 1
        }

    Example:
        # Find who calls the suspicious 'decrypt' function
        analyze_xrefs("/app/workspace/malware.exe", "sym.decrypt", "to")

        # Find what APIs a malware function uses
        analyze_xrefs("/app/workspace/malware.exe", "0x401000", "from")

        # Get complete relationship map
        analyze_xrefs("/app/workspace/malware.exe", "main", "all")
    """
    # 1. Validate parameters
    validated_path = validate_file_path(file_path)

    if xref_type not in ["all", "to", "from"]:
        return failure(
            "VALIDATION_ERROR",
            f"Invalid xref_type: {xref_type}",
            hint="Valid options are: 'all', 'to', 'from'",
        )

    # 2. Validate address format
    # OPTIMIZATION: Use pre-compiled pattern from validators module
    if not _ADDRESS_PATTERN.match(
        _strip_address_prefixes(address),
    ):
        return failure(
            "VALIDATION_ERROR",
            "Invalid address format",
            hint="Address must contain only alphanumeric characters, dots, underscores, and prefixes like '0x', 'sym.', 'fcn.'",
        )

    # 3. Build radare2 commands to get xrefs
    # axj = analyze xrefs in JSON format
    # Both outputs are JSON arrays whose entries share field names (e.g. "from"),
    # so the section a result belongs to is decided by position, using a marker.
    sections: list[str] = []
    commands = []

    if xref_type in ["all", "to"]:
        # axtj = xrefs TO this address (callers)
        sections.append("to")
        commands.append(f"axtj @ {address}")

    if xref_type in ["all", "from"]:
        # axfj = xrefs FROM this address (callees)
        if commands:
            commands.append(f"?e {_XREF_SECTION_MARKER}")
        sections.append("from")
        commands.append(f"axfj @ {address}")

    # Build command string
    r2_commands_str = "; ".join(commands)

    if ctx:
        await ctx.report_progress(10, 100)
        await ctx.info(f"Analyzing xrefs for {address}...")

    # 4. Execute analysis using helper
    # Use 'aa' (basic analysis) as default to prevent timeouts on large/obfuscated binaries
    # 'aaa' is much slower but more accurate - only use for small files

    analysis_level = "aa"
    try:
        file_size_mb = os.path.getsize(validated_path) / (1024 * 1024)
        if file_size_mb < 5:
            analysis_level = "aaa"  # Full analysis for small files (<5MB)
        if ctx and file_size_mb > 5:
            await ctx.info(f"Large file ({file_size_mb:.1f}MB) detected, using basic analysis...")
    except OSError:
        pass

    output, bytes_read = await _execute_r2_command(
        validated_path,
        [r2_commands_str],
        analysis_level=analysis_level,
        max_output_size=10_000_000,
        base_timeout=timeout,
    )

    if ctx:
        await ctx.report_progress(90, 100)

    # 5. Parse JSON output
    try:
        parsed_sections: dict[str, list[dict[str, Any]]] = {"to": [], "from": []}

        def _lists_in(chunk: str) -> list[list[dict[str, Any]]]:
            found: list[list[dict[str, Any]]] = []
            for line in (ln.strip() for ln in chunk.splitlines() if ln.strip()):
                try:
                    refs = _parse_json_output(line)
                except json.JSONDecodeError:
                    continue  # Skip lines that don't contain valid JSON
                if isinstance(refs, list):
                    found.append([r for r in refs if isinstance(r, dict)])
            return found

        if len(sections) == 1:
            for refs in _lists_in(output):
                parsed_sections[sections[0]].extend(refs)
        elif _XREF_SECTION_MARKER in output:
            for section, chunk in zip(sections, output.split(_XREF_SECTION_MARKER), strict=False):
                for refs in _lists_in(chunk):
                    parsed_sections[section].extend(refs)
        else:
            # No marker (e.g. output relayed by a wrapper that drops r2's echo): the
            # lists still arrive in command order, "to" first and "from" second.
            lists = _lists_in(output)
            if len(lists) >= 2:
                parsed_sections["to"], parsed_sections["from"] = lists[0], lists[1]
            elif lists:
                first = lists[0][0] if lists[0] else {}
                target = (
                    "from"
                    if ("addr" in first or "fcn_addr" in first) and "from" not in first
                    else "to"
                )
                parsed_sections[target] = lists[0]
        xrefs_to = parsed_sections["to"]
        xrefs_from = parsed_sections["from"]

        if not xrefs_to and not xrefs_from:
            if analysis_is_skipped(validated_path):
                return analysis_skipped_failure()
            # radare2 prints "[]" for "no references" and nothing for an unknown address
            if not _lists_in(output):
                return failure(
                    "XREF_ANALYSIS_ERROR",
                    f"radare2 returned no cross-reference data for '{address}'.",
                    hint="The name or address may not exist. List functions with run_radare2 'afl'.",
                )

        # Group callers by function
        callers_by_function: dict[str, list[str]] = {}
        for item in xrefs_to:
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

        total_refs_to = len(xrefs_to)
        total_refs_from = len(xrefs_from)
        bounded_xrefs_to = xrefs_to[:limit] if (limit and limit > 0) else xrefs_to
        bounded_xrefs_from = xrefs_from[:limit] if (limit and limit > 0) else xrefs_from
        truncated = (total_refs_to > len(bounded_xrefs_to)) or (
            total_refs_from > len(bounded_xrefs_from)
        )

        pagination = PaginationMeta(
            has_more=truncated,
            total_items=total_refs_to + total_refs_from,
            page_size=limit if limit > 0 else (total_refs_to + total_refs_from),
            truncated=truncated,
        )

        # 6. Format results
        result = {
            "address": address,
            "xref_type": xref_type,
            "xrefs_to": bounded_xrefs_to,
            "xrefs_from": bounded_xrefs_from,
            "callers_by_function": callers_by_function,
            "total_refs_to": total_refs_to,
            "total_refs_from": total_refs_from,
            "limit": limit,
            "truncated": truncated,
        }

        # Add human-readable summary
        summary_parts = []
        if xrefs_to:
            summary_parts.append(f"{len(xrefs_to)} reference(s) TO this address (callers)")
        if xrefs_from:
            summary_parts.append(f"{len(xrefs_from)} reference(s) FROM this address (callees)")

        if not summary_parts:
            summary = "No cross-references found"
        else:
            summary = ", ".join(summary_parts)

        result["summary"] = summary

        # 7. Return structured result
        return success(
            result,
            pagination=pagination,
            bytes_read=bytes_read,
            address=address,
            xref_type=xref_type,
            total_refs=len(xrefs_to) + len(xrefs_from),
            description=f"Cross-reference analysis for {address}: {summary}",
        )

    except Exception as e:
        return failure(
            "XREF_ANALYSIS_ERROR",
            f"Failed to parse cross-reference data: {str(e)}",
            hint="The address may not exist or the binary may not have been analyzed. Try running 'afl' first to see available functions.",
        )
