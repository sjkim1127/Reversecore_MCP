"""
r2ghidra-based decompilation and analysis tools.

Replaces the previous Ghidra (PyGhidra/JVM) integration with the lightweight
r2ghidra plugin, which embeds the Ghidra decompiler engine directly inside
radare2 — no JDK or Ghidra installation required.

Available tools (MCP-registered):
    r2_decompile             — Decompile a function via r2ghidra ``pdg``
    r2_recover_structures    — List a function's arguments and local variables
    r2_analyze_function      — Full function metadata (args, vars, calls, complexity)
    r2_get_call_graph        — Caller/callee graph for a function
    r2_simulate_patch        — Simulate a byte-level patch and re-analyse
"""

import shutil
import tempfile
from pathlib import Path
from typing import Any

from reversecore_mcp.core import json_utils as json
from reversecore_mcp.core.analysis_cache import (
    get_cached_decompile,
    set_cached_decompile,
)
from reversecore_mcp.core.config import get_config
from reversecore_mcp.core.decorators import log_execution
from reversecore_mcp.core.error_handling import handle_tool_errors
from reversecore_mcp.core.exceptions import ExecutionTimeoutError
from reversecore_mcp.core.execution import (
    execute_subprocess_async,
    prepare_sandbox_access,
)
from reversecore_mcp.core.extension import GhidraAnalysisContext
from reversecore_mcp.core.extension_registry import get_extension_registry
from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.metrics import track_metrics
from reversecore_mcp.core.next_tool_hints import build_decompile_hints, finalize_hints
from reversecore_mcp.core.r2_helpers import (
    analysis_is_skipped,
    analysis_skipped_failure,
    is_literal_address,
    mapped_size,
    maps_commands,
    r2_address,
    seek_commands,
    split_maps_output,
    split_seek_output,
    symbol_not_found,
    unmapped_address,
)
from reversecore_mcp.core.r2_helpers import execute_r2_command as _execute_r2_command
from reversecore_mcp.core.resilience import circuit_breaker
from reversecore_mcp.core.result import (
    PaginationMeta,
    ToolError,
    ToolResult,
    ToolSuccess,
    failure,
    success,
)
from reversecore_mcp.core.result_cache import cache_tool_result
from reversecore_mcp.core.security import validate_file_path
from reversecore_mcp.core.validators import validate_address_format

logger = get_logger(__name__)
DEFAULT_TIMEOUT = get_config().default_tool_timeout

# Stored with inner cache entries. Older local entries may describe the wrong
# function (unresolved symbol) or hold an unparsed, empty variable list.
_CACHE_SCHEMA_KEY = "r2_cache_schema"
_CACHE_SCHEMA = 2

MAX_CALL_GRAPH_NODES = 500
_GRAPH_MARKER = "RCMCP_CALL_GRAPH"


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _validate_addr(address: str, param: str = "function_address") -> ToolResult | None:
    """Return a failure ToolResult if *address* is invalid, else None."""
    from reversecore_mcp.core.exceptions import ValidationError

    try:
        validate_address_format(address, param)
        return None
    except ValidationError as exc:
        return failure("VALIDATION_ERROR", str(exc))


def _is_usable_cache_entry(cached: ToolResult) -> bool:
    """Reject local cache entries written under an older contract."""
    if not isinstance(cached, ToolSuccess):
        return True
    metadata = cached.metadata or {}
    if metadata.get("cache_provenance") in ("local", "legacy_unverified"):
        return metadata.get(_CACHE_SCHEMA_KEY) == _CACHE_SCHEMA
    return True  # Imported by the user (rcpack); its provenance is reported


def _cache_entry(data: dict[str, Any]) -> ToolResult:
    return success(data, meta={_CACHE_SCHEMA_KEY: _CACHE_SCHEMA})


@circuit_breaker(
    tool_name="r2ghidra",
    failure_threshold=3,
    recovery_timeout=45,
    per_argument="validated_path",
)
async def _r2_run(
    validated_path,
    cmds: list[str],
    *,
    analysis_level: str = "aaa",
    timeout: int = DEFAULT_TIMEOUT,
) -> tuple[str, int]:
    """Execute a list of r2 commands and return (raw_output, bytes_read)."""
    output, bytes_read = await _execute_r2_command(
        validated_path,
        cmds,
        analysis_level=analysis_level,
        max_output_size=10_000_000,
        base_timeout=timeout,
    )
    return output, bytes_read


# ---------------------------------------------------------------------------
# r2_decompile
# ---------------------------------------------------------------------------


@log_execution(tool_name="r2_decompile")
@track_metrics("r2_decompile")
@handle_tool_errors
@cache_tool_result(
    "r2_decompile",
    ttl=86400,
    cache_kwargs=["function_address", "line_offset", "max_lines", "detail"],
    cache_version=4,
)
async def r2_decompile(
    file_path: str,
    function_address: str,
    line_offset: int = 0,
    max_lines: int = 200,
    timeout: int = DEFAULT_TIMEOUT,
    detail: str = "full",
) -> ToolResult:
    """Decompile a binary function to pseudo-C using the r2ghidra plugin.

    Uses the ``pdg`` command which invokes the embedded Ghidra decompiler
    engine inside radare2 — no separate Ghidra or JDK installation required.
    Includes smart line windowing and function summary header for token efficiency.

    Args:
        file_path: Path to the binary (must be inside the workspace).
        function_address: Function to decompile — name (``main``) or hex address
            (``0x401000``).
        line_offset: Starting line offset for windowed output (default: 0).
        max_lines: Maximum number of lines to return (default: 200).
        timeout: Maximum execution time in seconds (default 300).
        detail: Detail level - 'full' (complete pseudocode) or 'summary' (signature, metrics & preview)

    Returns:
        ToolResult with windowed ``pseudo_c`` string, summary header, and pagination metadata.

    Example:
        >>> result = await r2_decompile("/workspace/sample.exe", "main", line_offset=0, max_lines=50)
        >>> print(result.data["pseudo_c"])
    """
    err = _validate_addr(function_address)
    if err:
        return err
    validated = validate_file_path(file_path)

    ctx = GhidraAnalysisContext(file_path=str(validated), function_address=function_address)
    registry = get_extension_registry()
    await registry.execute_headless_scripts(ctx)

    # Check cache first
    cached_res = await get_cached_decompile(validated, function_address, use_ghidra=True)
    pseudo_c: str | None = None
    decompiler = "r2ghidra"
    meta: dict = {}
    if cached_res is not None and _is_usable_cache_entry(cached_res):
        if isinstance(cached_res, ToolSuccess):
            if isinstance(cached_res.data, dict):
                pseudo_c = cached_res.data.get("full_pseudo_c") or cached_res.data.get("pseudo_c")
                decompiler = cached_res.data.get("decompiler") or decompiler
            elif isinstance(cached_res.data, str):
                pseudo_c = cached_res.data
            if cached_res.metadata:
                meta.update(cached_res.metadata)
                meta.pop(_CACHE_SCHEMA_KEY, None)
        elif isinstance(cached_res, ToolError):
            return cached_res

    if pseudo_c is None:
        seek = seek_commands(function_address)

        try:
            # pdg is the r2ghidra decompile command
            output, _ = await _r2_run(validated, seek + ["pdg"], timeout=timeout)
            resolved, output = split_seek_output(output, function_address)
        except Exception:
            output = ""
        else:
            if resolved is None:
                return symbol_not_found(function_address)

        if (
            not output
            or output.strip().startswith("ERROR")
            or "install the plugin with r2pm" in output.lower()
        ):
            # Fallback to radare2's built-in pdc decompiler
            decompiler = "pdc"
            try:
                fallback_output, _ = await _r2_run(validated, seek + ["pdc"], timeout=timeout)
                resolved, fallback_output = split_seek_output(fallback_output, function_address)
                if resolved is None:
                    return symbol_not_found(function_address)
                if fallback_output and not fallback_output.strip().startswith("ERROR"):
                    output = fallback_output
                else:
                    return failure(
                        "DECOMPILE_ERROR",
                        f"r2ghidra failed to decompile '{function_address}'. "
                        "Ensure r2ghidra plugin is installed (`r2pm -ci r2ghidra`) and the "
                        "function address is valid.",
                        hint="Try running `r2 -AA binary -c 'pdg @ main'` locally to verify.",
                    )
            except Exception:
                return failure(
                    "DECOMPILE_ERROR",
                    f"r2ghidra and pdc failed to decompile '{function_address}'. "
                    "Ensure r2ghidra plugin is installed (`r2pm -ci r2ghidra`) and the "
                    "function address is valid.",
                    hint="Try running `r2 -AA binary -c 'pdg @ main'` locally to verify.",
                )

        pseudo_c = output.strip()

        # Cache the full unwindowed result in database cache for subsequent offset queries
        full_cached_res = _cache_entry(
            {
                "function": function_address,
                "pseudo_c": pseudo_c,
                "full_pseudo_c": pseudo_c,
                "decompiler": decompiler,
            }
        )
        await set_cached_decompile(validated, function_address, full_cached_res, use_ghidra=True)

    # Run Ghidra decompile post-processing hooks
    pseudo_c = await registry.run_ghidra_decompile_hooks(ctx, pseudo_c)

    lines = pseudo_c.splitlines()

    total_lines = len(lines)

    # Extract function signature from first non-comment line
    signature = ""
    for raw_line in lines:
        l_str = raw_line.strip()
        if l_str and not l_str.startswith("//") and not l_str.startswith("/*"):
            signature = l_str
            break
    if not signature and lines:
        signature = lines[0].strip()

    start_line = max(0, line_offset)
    effective_max = max_lines if max_lines > 0 else total_lines
    end_line = start_line + effective_max
    window_lines = lines[start_line:end_line]
    windowed_pseudo_c = "\n".join(window_lines)
    has_more = end_line < total_lines
    next_line_offset = end_line if has_more else None

    pagination = PaginationMeta(
        has_more=has_more,
        next_cursor=str(next_line_offset) if next_line_offset is not None else None,
        total_items=total_lines,
        page=(start_line // effective_max) + 1 if effective_max > 0 else 1,
        page_size=effective_max,
        truncated=has_more,
    )

    summary_header = {
        "function": function_address,
        "signature": signature,
        "total_lines": total_lines,
        "window_lines": (
            f"{start_line + 1}-{min(end_line, total_lines)}"
            if total_lines > 0 and start_line < total_lines
            else "0-0"
        ),
    }

    hints = finalize_hints(build_decompile_hints(file_path, function_address, windowed_pseudo_c))

    if detail == "summary":
        loops = sum(1 for line in lines if any(w in line for w in ("while", "for (", "do {")))
        conditionals = sum(
            1 for line in lines if any(w in line for w in ("if (", "else", "switch ("))
        )
        calls = sum(
            1
            for line in lines
            if "(" in line and not any(w in line for w in ("if (", "while (", "for (", "switch ("))
        )
        preview = "\n".join(lines[:5])
        from reversecore_mcp.core.evidence_cache import get_evidence_cache

        ev_id = get_evidence_cache().store(
            tool_name="r2_decompile",
            target_path=str(validated),
            facets={"lines": lines, "pseudocode": pseudo_c},
            summary={"signature": signature, "total_lines": total_lines},
            seed=function_address,
        )
        return success(
            {
                "function": function_address,
                "signature": signature,
                "decompiler": decompiler,
                "detail_level": "summary",
                "evidence_id": ev_id,
                "parent_evidence_id": ev_id,
                "summary": summary_header,
                "total_lines": total_lines,
                "control_flow_metrics": {
                    "loops": loops,
                    "conditionals": conditionals,
                    "calls": calls,
                },
                "preview": preview,
                "hint": f"Use inspect_analysis_view(evidence_id='{ev_id}') or set detail='full' to retrieve pseudocode.",
            },
            hints=hints or None,
            **meta,
        )

    return success(
        {
            "function": function_address,
            "summary": summary_header,
            "pseudo_c": windowed_pseudo_c,
            "full_pseudo_c": pseudo_c,
            "decompiler": decompiler,
            "line_offset": start_line,
            "max_lines": effective_max,
            "total_lines": total_lines,
            "has_more": has_more,
            "next_line_offset": next_line_offset,
        },
        pagination=pagination,
        hints=hints or None,
        **meta,
    )


# ---------------------------------------------------------------------------
# r2_recover_structures
# ---------------------------------------------------------------------------


def _variable_record(item: dict[str, Any]) -> dict[str, Any]:
    """Convert one radare2 variable record into a structure field."""
    ref = item.get("ref")
    record = {
        "name": item.get("name", "unknown"),
        "type": item.get("type", "unknown"),
        # "ref" holds the location; older radare2 used "delta"
        "offset": ref.get("offset", 0)
        if isinstance(ref, dict)
        else item.get("delta", item.get("offset", 0)),
        "size": item.get("size", 0),
        "source": "r2_afvf",
    }
    if isinstance(ref, str):
        record["register"] = ref
    elif isinstance(ref, dict) and "base" in ref:
        record["base"] = ref["base"]
    return record


def _parse_function_variables(output: str) -> list[dict[str, Any]] | None:
    """Parse ``afvj`` output, returning None if it holds no variable listing.

    ``afvj`` prints ``{"reg": [...], "sp": [...], "bp": [...]}`` for a function
    and ``{}`` where there is none. Older releases printed a flat list.
    """
    fields: list[dict[str, Any]] = []
    recognised = False
    for line in output.splitlines():
        try:
            parsed = json.loads(line.strip())
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(parsed, dict) and parsed.keys() & {"reg", "sp", "bp"}:
            items = [item for group in ("bp", "sp", "reg") for item in parsed.get(group) or []]
        elif isinstance(parsed, list):
            items = parsed
        else:
            continue
        recognised = True
        fields.extend(
            _variable_record(item) for item in items if isinstance(item, dict) and "name" in item
        )
    return fields if recognised else None


@log_execution(tool_name="r2_recover_structures")
@track_metrics("r2_recover_structures")
@handle_tool_errors
async def r2_recover_structures(
    file_path: str,
    function_address: str,
    timeout: int = DEFAULT_TIMEOUT,
) -> ToolResult:
    """List a function's arguments and local variables.

    Reads radare2's variable analysis (``afvj``). The variables are not grouped
    into C structures, and no struct layout is inferred from memory accesses.

    Args:
        file_path: Path to the binary (must be inside the workspace).
        function_address: Function whose variables to list.
        timeout: Maximum execution time in seconds.

    Returns:
        ToolResult with ``field_count`` and ``structures``, a flat list with one
        record per variable: ``name``, ``type``, ``offset`` (from ``base``; 0 for
        register variables), ``size`` (0 when radare2 reports none), ``source``,
        and ``register`` or ``base``.

    Example:
        >>> result = await r2_recover_structures("/workspace/game.exe", "0x4012a0")
    """
    err = _validate_addr(function_address)
    if err:
        return err
    validated = validate_file_path(file_path)

    # Check cache first
    cached_res = await get_cached_decompile(validated, function_address, use_ghidra=False)
    if cached_res is not None and _is_usable_cache_entry(cached_res):
        return cached_res

    if analysis_is_skipped(validated):
        return analysis_skipped_failure()

    cmds = seek_commands(function_address) + ["afvj"]  # function variables JSON

    output, _ = await _r2_run(validated, cmds, timeout=timeout)
    resolved, output = split_seek_output(output, function_address)
    if resolved is None:
        return symbol_not_found(function_address)

    structures = _parse_function_variables(output)
    if structures is None:
        if output.strip() == "null":
            return success(
                {
                    "function": function_address,
                    "structures": [],
                    "field_count": 0,
                    "analysis_status": "no_variable_data",
                }
            )
        if output.strip() == "{}":
            return failure("ANALYSIS_ERROR", f"No function found at '{function_address}'.")
        return failure(
            "ANALYSIS_ERROR",
            f"Could not read the variables of '{function_address}' from radare2 output.",
        )

    data = {
        "function": function_address,
        "structures": structures,
        "field_count": len(structures),
    }
    await set_cached_decompile(validated, function_address, _cache_entry(data), use_ghidra=False)
    return success(data)


# ---------------------------------------------------------------------------
# r2_analyze_function
# ---------------------------------------------------------------------------


@log_execution(tool_name="r2_analyze_function")
@track_metrics("r2_analyze_function")
@handle_tool_errors
async def r2_analyze_function(
    file_path: str,
    function_address: str,
    timeout: int = DEFAULT_TIMEOUT,
) -> ToolResult:
    """Return full metadata for a binary function via radare2.

    Retrieves name, size, cyclomatic complexity, arguments, local variables,
    call targets, and cross-references using radare2's JSON APIs.

    Args:
        file_path: Path to the binary (must be inside the workspace).
        function_address: Function name or hex address.
        timeout: Maximum execution time in seconds.

    Returns:
        ToolResult with structured function metadata dict.

    Example:
        >>> result = await r2_analyze_function("/workspace/malware.elf", "sym.decrypt")
    """
    err = _validate_addr(function_address)
    if err:
        return err
    validated = validate_file_path(file_path)

    ctx = GhidraAnalysisContext(file_path=str(validated), function_address=function_address)
    registry = get_extension_registry()
    await registry.execute_headless_scripts(ctx)

    cmds = seek_commands(function_address) + ["afij"]  # function info JSON

    output, _ = await _r2_run(validated, cmds, timeout=timeout)
    resolved, output = split_seek_output(output, function_address)
    if resolved is None:
        return symbol_not_found(function_address)

    fn_info: dict = {}
    for line in output.strip().split("\n"):
        line = line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
            if isinstance(parsed, list) and parsed:
                fn_info = parsed[0]
                break
            if isinstance(parsed, dict):
                fn_info = parsed
                break
        except (json.JSONDecodeError, ValueError):
            continue

    if not fn_info:
        return failure(
            "ANALYSIS_ERROR",
            f"Could not retrieve function metadata for '{function_address}'.",
            hint="Verify the address is a valid function entry point.",
        )

    fn_result = {
        "name": fn_info.get("name", function_address),
        "offset": r2_address(fn_info, 0),
        "size": fn_info.get("size", 0),
        "complexity": fn_info.get("cc", 0),
        "edges": fn_info.get("edges", 0),
        "nbbs": fn_info.get("nbbs", 0),
        "nlocals": fn_info.get("nlocals", 0),
        "nargs": fn_info.get("nargs", 0),
        "signature": fn_info.get("signature", ""),
        "calltype": fn_info.get("calltype", ""),
    }

    # Run Ghidra function analysis hooks
    enriched_list = await registry.run_ghidra_function_hooks(ctx, [fn_result])
    if enriched_list and isinstance(enriched_list, list):
        fn_result = enriched_list[0]

    return success(fn_result)


# ---------------------------------------------------------------------------
# r2_get_call_graph
# ---------------------------------------------------------------------------


def _load_json_list(output: str) -> list | None:
    try:
        parsed = json.loads(output.strip())
    except (json.JSONDecodeError, ValueError):
        return None
    return parsed if isinstance(parsed, list) else None


def _walk_call_graph(
    graph: list, root: str, depth: int
) -> tuple[set[str], list[dict[str, str]], bool]:
    """Collect callees and callers of ``root`` up to ``depth`` calls away.

    Args:
        graph: ``agCj`` records, each naming a function and what it calls
        root: Function to start from
        depth: Maximum distance from the root in each direction

    Returns:
        Tuple of (node names, edges, whether the node limit cut the graph short)
    """
    callees: dict[str, list[str]] = {
        str(entry["name"]): [str(name) for name in entry.get("imports") or []]
        for entry in graph
        if isinstance(entry, dict) and entry.get("name")
    }
    callers: dict[str, list[str]] = {}
    for caller, targets in callees.items():
        for target in targets:
            callers.setdefault(target, []).append(caller)

    nodes = {root}
    edges: dict[tuple[str, str], None] = {}  # insertion-ordered set
    truncated = False
    for adjacency, outgoing in ((callees, True), (callers, False)):
        frontier = [root]
        seen = {root}
        for _ in range(depth):
            next_frontier: list[str] = []
            for node in frontier:
                for other in adjacency.get(node, []):
                    if other not in nodes and len(nodes) >= MAX_CALL_GRAPH_NODES:
                        truncated = True
                        continue
                    nodes.add(other)
                    edges[(node, other) if outgoing else (other, node)] = None
                    if other not in seen:
                        seen.add(other)
                        next_frontier.append(other)
            frontier = next_frontier

    return nodes, [{"from": src, "to": dst} for src, dst in edges], truncated


@log_execution(tool_name="r2_get_call_graph")
@track_metrics("r2_get_call_graph")
@handle_tool_errors
async def r2_get_call_graph(
    file_path: str,
    function_address: str,
    depth: int = 2,
    timeout: int = DEFAULT_TIMEOUT,
) -> ToolResult:
    """Generate a caller/callee call graph for a function.

    Takes radare2's call graph of the whole binary (``agCj``), finds the function
    containing ``function_address`` (``afij``) and follows its callees and callers
    up to ``depth`` calls away. Calls that radare2 cannot resolve statically, such
    as indirect calls, may be missing.

    Args:
        file_path: Path to the binary (must be inside the workspace).
        function_address: Root function name or hex address.
        depth: Maximum call depth to traverse (default 2).
        timeout: Maximum execution time in seconds.

    Returns:
        ToolResult with ``root`` (as requested), ``root_function``, ``depth``,
        ``nodes``, ``edges`` (``from``/``to`` names), ``node_count``,
        ``edge_count`` and ``truncated`` (the node limit cut the graph short).

    Example:
        >>> result = await r2_get_call_graph("/workspace/malware.elf", "main")
    """
    err = _validate_addr(function_address)
    if err:
        return err
    if not isinstance(depth, int) or depth < 1 or depth > 10:
        return failure("VALIDATION_ERROR", "depth must be an integer between 1 and 10")
    validated = validate_file_path(file_path)

    if analysis_is_skipped(validated):
        return analysis_skipped_failure()

    cmds = seek_commands(function_address) + [
        "afij",  # the function containing the target
        f"?e {_GRAPH_MARKER}",
        "agCj",  # call graph of the whole binary
    ]

    output, _ = await _r2_run(validated, cmds, timeout=timeout)
    resolved, output = split_seek_output(output, function_address)
    if resolved is None:
        return symbol_not_found(function_address)

    info_output, _, graph_output = output.partition(_GRAPH_MARKER)
    info = _load_json_list(info_output)
    if not info or not isinstance(info[0], dict) or not info[0].get("name"):
        return failure(
            "ANALYSIS_ERROR",
            f"No function found at '{function_address}'.",
            hint="Verify the address is a valid function entry point.",
        )
    graph = _load_json_list(graph_output)
    if graph is None:
        return failure("ANALYSIS_ERROR", "Could not read the call graph from radare2 output.")

    root = str(info[0]["name"])
    nodes, edges, truncated = _walk_call_graph(graph, root, depth)

    return success(
        {
            "root": function_address,
            "root_function": root,
            "depth": depth,
            "nodes": sorted(nodes),
            "edges": edges,
            "node_count": len(nodes),
            "edge_count": len(edges),
            "truncated": truncated,
        }
    )


# ---------------------------------------------------------------------------
# r2_simulate_patch
# ---------------------------------------------------------------------------


@log_execution(tool_name="r2_simulate_patch")
@track_metrics("r2_simulate_patch")
@handle_tool_errors
async def r2_simulate_patch(
    file_path: str,
    address: str,
    patch_bytes: str,
    timeout: int = DEFAULT_TIMEOUT,
) -> ToolResult:
    """Simulate a byte-level patch at an address and re-decompile.

    Copies the binary to a temporary workspace cache file, opens that copy in
    write mode, applies ``patch_bytes`` at ``address``, then runs r2ghidra's
    ``pdg``. The original file remains read-only throughout the simulation.

    Args:
        file_path: Path to the binary (must be inside the workspace).
        address: Target address (e.g. ``0x401020``). Every patched byte must be
            mapped by the binary.
        patch_bytes: Hex string of bytes to write (e.g. ``"9090"`` for 2 NOPs).
        timeout: Maximum execution time in seconds.

    Returns:
        ToolResult with ``original_disasm``, ``patched_disasm``, and ``pseudo_c``.

    Example:
        >>> result = await r2_simulate_patch("/workspace/crackme", "0x401020", "9090")
    """
    err = _validate_addr(address, "address")
    if err:
        return err
    # Validate patch_bytes is a clean hex string
    patch_bytes_clean = patch_bytes.replace(" ", "").lower()
    if (
        not all(c in "0123456789abcdef" for c in patch_bytes_clean)
        or len(patch_bytes_clean) % 2 != 0
    ):
        return failure("VALIDATION_ERROR", "patch_bytes must be a valid hex string (e.g. '9090')")

    validated = validate_file_path(file_path)

    # Read original bytes first (read-only session)
    byte_count = len(patch_bytes_clean) // 2
    read_cmds = [
        *seek_commands(address),
        *maps_commands(),
        f"px {byte_count}",  # show original bytes
        f"pd {byte_count}",  # disassemble original
    ]
    original_output, _ = await _r2_run(validated, read_cmds, timeout=timeout)
    resolved, original_output = split_seek_output(original_output, address)
    if resolved is None:
        return symbol_not_found(address)
    listing, original_output = split_maps_output(original_output)
    needed = max(byte_count, 1)
    if mapped_size(listing, resolved, needed) < needed:
        return unmapped_address(address, resolved)

    # Simulate the patch only on a separate, temporary copy.
    patch_cmds = [
        # A verified name is patched at the address it resolved to
        f"s {address}" if is_literal_address(address) else f"s {resolved:#x}",
        f"wx {patch_bytes_clean}",  # write patch bytes
        f"pd {max(1, len(patch_bytes_clean) // 4)}",  # disassemble patched region
        "pdg",  # r2ghidra decompile after patch
    ]

    r2_exe = shutil.which("r2")
    if not r2_exe:
        return failure("DEPENDENCY_MISSING", "radare2 (r2) not found in PATH")

    script = "; ".join(patch_cmds) + "; q"
    workspace = get_config().workspace.resolve()
    cache_dir = workspace / ".cache"
    if cache_dir.is_symlink():
        return failure("INVALID_WORKSPACE", "Workspace cache directory must not be a symbolic link")
    cache_dir.mkdir(parents=True, exist_ok=True)
    try:
        cache_dir.resolve().relative_to(workspace)
    except ValueError:
        return failure(
            "INVALID_WORKSPACE",
            "Workspace cache directory resolves outside the workspace",
        )

    patch_copy: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            prefix="r2_patch_", dir=cache_dir, delete=False
        ) as temp_file:
            patch_copy = Path(temp_file.name)
        shutil.copyfile(validated, patch_copy)
        prepare_sandbox_access(patch_copy)
        patched_output, _ = await execute_subprocess_async(
            [
                r2_exe,
                "-w",
                "-A",
                "-e",
                "scr.color=0",
                "-q",
                "-c",
                script,
                str(patch_copy),
            ],
            max_output_size=10_000_000,
            timeout=timeout,
            capture_stderr=True,
            kill_process_group=True,
        )
    except ExecutionTimeoutError:
        return failure("TIMEOUT", f"Patch simulation timed out after {timeout}s")
    except Exception as exc:
        return failure("EXECUTION_ERROR", str(exc))
    finally:
        if patch_copy is not None:
            patch_copy.unlink(missing_ok=True)

    return success(
        {
            "address": address,
            "patch_bytes": patch_bytes_clean,
            "byte_count": byte_count,
            "original_disasm": original_output.strip(),
            "patched_output": patched_output.strip(),
            "note": "Original file is NOT modified. Patch was applied to a temporary copy.",
        }
    )
