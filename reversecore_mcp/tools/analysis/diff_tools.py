"""Binary diffing and library matching tools for comparing binaries and identifying library code."""

import asyncio
import filecmp
import os
import re
import subprocess
from functools import lru_cache
from pathlib import Path
from typing import Any

from fastmcp import Context

# Use high-performance JSON implementation (3-5x faster)
from reversecore_mcp.core import json_utils as json
from reversecore_mcp.core.config import get_config
from reversecore_mcp.core.decorators import log_execution
from reversecore_mcp.core.error_handling import handle_tool_errors
from reversecore_mcp.core.execution import execute_subprocess_async
from reversecore_mcp.core.metrics import track_metrics
from reversecore_mcp.core.r2_helpers import (
    build_r2_cmd as _build_r2_cmd,
)
from reversecore_mcp.core.r2_helpers import (
    calculate_dynamic_timeout,
    get_adaptive_analysis_level,
    r2_address,
)

# Import shared R2 helper functions from core (avoids circular dependencies)
from reversecore_mcp.core.r2_helpers import (
    execute_r2_command as _execute_r2_command,
)
from reversecore_mcp.core.r2_helpers import (
    parse_json_output as _parse_json_output,
)
from reversecore_mcp.core.result import PaginationMeta, ToolResult, ToolSuccess, failure, success
from reversecore_mcp.core.security import validate_file_path
from reversecore_mcp.core.validators import validate_r2_path, validate_tool_parameters

# Load default timeout from configuration
DEFAULT_TIMEOUT = get_config().default_tool_timeout

# OPTIMIZATION: Pre-compile regex patterns used in hot paths
_SIMILARITY_PATTERN = re.compile(r"similarity:\s*(\d+\.?\d*)")
_DISTANCE_PATTERN = re.compile(r"distance:\s*(\d+)")
_HEX_PATTERN = re.compile(r"(?:0x)?([0-9a-fA-F]{4,})")

# radiff2 -A -C rows are "name size addr | STATUS (ratio) | addr size name".
# NEW rows (a function without a partner) only have the left-hand columns.
_CODE_DIFF_ROW = re.compile(
    r"^\s*(?P<name_a>\S.*?)\s+(?P<size_a>\d+)\s+(?P<addr_a>0x[0-9a-fA-F]+)\s*\|"
    r"\s*(?P<status>MATCH|UNMATCH|NEW)\s*\((?P<ratio>\d+(?:\.\d+)?)\)"
    r"(?:\s*\|\s*(?P<addr_b>0x[0-9a-fA-F]+)\s+(?P<size_b>\d+)\s+(?P<name_b>\S.*?))?\s*$"
)
_ANSI_PATTERN = re.compile(r"\x1b\[[0-9;]*m")
_RIP_DISPLACEMENT = re.compile(r"\[rip [+-] (?:0x)?[0-9a-fA-F]+\]")
_AUTO_NAME = re.compile(r"\b(fcn|loc|data|unk)\.[0-9a-fA-F]+\b")
_HEX_NUMBER = re.compile(r"0x[0-9a-fA-F]+")
_DIFF_MARKER = "RCMCP_DIFF"
# What radare2 prints when it cannot read a FLIRT file (wording varies by version)
_FLIRT_ERROR = re.compile(
    r"(?:invalid|unsupported|unknown)[^\n]*flirt|flirt[^\n]*(?:invalid|unsupported|error|fail)"
    r"|error while parsing the file",
    re.IGNORECASE,
)
_STREAM_BATCH = 200


def _parse_code_diff(output: str) -> list[dict[str, Any]]:
    """Parse the function table printed by ``radiff2 -A -C``."""
    rows: list[dict[str, Any]] = []
    for line in _ANSI_PATTERN.sub("", output).splitlines():
        match = _CODE_DIFF_ROW.match(line)
        if not match:
            continue
        paired = match["addr_b"] is not None
        rows.append(
            {
                "name_a": match["name_a"],
                "addr_a": int(match["addr_a"], 16),
                "size_a": int(match["size_a"]),
                "status": match["status"],
                "ratio": float(match["ratio"]),
                "name_b": match["name_b"],
                "addr_b": int(match["addr_b"], 16) if paired else None,
                "size_b": int(match["size_b"]) if paired else None,
            }
        )
    return rows


@lru_cache(maxsize=1)
def _radiff2_takes_commands() -> bool:
    """Tell whether this radiff2 has ``-c [cmd]``. In 5.x ``-c`` only counts changes."""
    try:
        help_text = subprocess.run(
            ["radiff2", "-h"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,  # printing the help exits non-zero on some versions
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return "-c [cmd]" in help_text


def _code_diff_command(path_a: str | Path, path_b: str | Path) -> list[str]:
    """Return the radiff2 command that compares the functions of two binaries.

    A stripped binary has only the functions found by following calls. radare2 5.x
    finds them with ``-A``; 6.x also needs ``aac``. (-g is not used: it cannot
    report equality.)
    """
    analysis = ["-A", "-c", "aac"] if _radiff2_takes_commands() else ["-A"]
    return ["radiff2", *analysis, "-C", str(path_a), str(path_b)]


def _files_identical(path_a: Path, path_b: Path) -> bool | None:
    """Compare file contents; None if they cannot be read."""
    try:
        return filecmp.cmp(path_a, path_b, shallow=False)
    except OSError:
        return None


def _bare_name(name: str) -> str:
    return re.sub(r"^(?:(?:sym|imp|fcn|dbg)\.)+", "", name).lstrip("_")


def _row_matches(row: dict[str, Any], wanted: str) -> bool:
    """Return True if a diff row belongs to the requested function."""
    if re.fullmatch(r"0x[0-9a-fA-F]+", wanted):
        return int(wanted, 16) in (row["addr_a"], row["addr_b"])
    return any(
        name and (name == wanted or _bare_name(name) == _bare_name(wanted))
        for name in (row["name_a"], row["name_b"])
    )


def _normalize_instruction(
    op: dict[str, Any],
    start: int,
    size: int,
    targets: dict[int, str],
    ranges: list[tuple[int, int]],
) -> str:
    """Rewrite an instruction so that mere relocation does not look like a change."""
    text = str(op.get("disasm") or op.get("opcode") or "")
    jump = op.get("jump")
    if jump is not None:
        target = f"@{jump - start}" if start <= jump < start + size else targets.get(jump)
        if target:
            text = re.sub(r"[^\s,]+$", target, text)
    text = _AUTO_NAME.sub(r"\1", _RIP_DISPLACEMENT.sub("[rip]", text))

    def mask(match: re.Match[str]) -> str:
        value = int(match.group(), 16)
        mapped = value >= 0x10000 and any(low <= value < high for low, high in ranges)
        return "ADDR" if mapped else match.group()

    return _HEX_NUMBER.sub(mask, text)


async def _instruction_streams(
    path: Path,
    functions: list[tuple[int, int]],
    targets: dict[int, str],
    timeout: int,
) -> list[list[str] | None]:
    """Return the normalized instructions of each (address, size); None if unread."""
    streams: list[list[str] | None] = []
    for first in range(0, len(functions), _STREAM_BATCH):
        batch = functions[first : first + _STREAM_BATCH]
        commands = ["iSj", f"?e {_DIFF_MARKER}", "iSSj"]
        for address, size in batch:
            commands += [f"?e {_DIFF_MARKER}", f"pDj {size} @ {hex(address)}"]
        try:
            output, _ = await _execute_r2_command(
                path,
                commands,
                analysis_level="aa",
                max_output_size=50_000_000,
                base_timeout=timeout,
            )
            chunks = output.split(_DIFF_MARKER)
            if len(chunks) != len(batch) + 2:
                raise ValueError("unexpected radare2 output")
            ranges = [
                (record["vaddr"], record["vaddr"] + record.get("vsize", 0))
                for chunk in chunks[:2]
                for record in _parse_json_output(chunk)
                if "vaddr" in record
            ]
        except Exception:
            streams.extend([None] * len(batch))
            continue
        for (address, size), chunk in zip(batch, chunks[2:], strict=True):
            try:
                ops = _parse_json_output(chunk)
                stream = [_normalize_instruction(op, address, size, targets, ranges) for op in ops]
            except (ValueError, TypeError, AttributeError):
                stream = []
            streams.append(stream or None)
    return streams


def _change_entry(row: dict[str, Any], kind: str, description: str) -> dict[str, Any]:
    paired = row["addr_b"] is not None
    address = row["addr_b"] if paired else row["addr_a"]
    return {
        "address": f"0x{address:x}",
        "type": kind,
        "description": description,
        "function": row["name_b"] if paired else row["name_a"],
        "function_a": row["name_a"] if paired else None,
        "function_b": row["name_b"],
        "address_a": f"0x{row['addr_a']:x}" if paired else None,
        "address_b": f"0x{row['addr_b']:x}" if paired else None,
        "size_a": row["size_a"] if paired else None,
        "size_b": row["size_b"],
        "size": row["size_b"] if paired else row["size_a"],
        "match_ratio": row["ratio"],
    }


async def _classify_code_diff(
    path_a: Path,
    path_b: Path,
    rows: list[dict[str, Any]],
    timeout: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split diff rows into code changes and differences in address bytes only.

    radiff2 reports ``MATCH`` for functions that were patched (a changed
    constant, an added check) and ``UNMATCH`` for functions that merely moved,
    so the status alone decides nothing. Equal-sized pairs below ratio 1.0 are
    disassembled and compared instruction by instruction.
    """
    paired = [row for row in rows if row["addr_b"] is not None]
    candidates = [
        row
        for row in paired
        if row["size_a"] == row["size_b"] and (row["status"] != "MATCH" or row["ratio"] < 1.0)
    ]
    relocated: set[int] = set()
    unread: set[int] = set()
    if candidates:
        # Calls to a paired function get the same label on both sides
        targets_a = {row["addr_a"]: f"F{row['addr_b']:x}" for row in paired}
        targets_b = {row["addr_b"]: f"F{row['addr_b']:x}" for row in paired}
        streams_a, streams_b = await asyncio.gather(
            _instruction_streams(
                path_a, [(r["addr_a"], r["size_a"]) for r in candidates], targets_a, timeout
            ),
            _instruction_streams(
                path_b, [(r["addr_b"], r["size_b"]) for r in candidates], targets_b, timeout
            ),
        )
        relocated = {
            id(row)
            for row, old, new in zip(candidates, streams_a, streams_b, strict=True)
            if old is not None and old == new
        }
        unread = {
            id(row)
            for row, old, new in zip(candidates, streams_a, streams_b, strict=True)
            if old is None or new is None
        }

    candidate_ids = {id(row) for row in candidates}
    changes: list[dict[str, Any]] = []
    byte_level: list[dict[str, Any]] = []
    for row in rows:
        if row["addr_b"] is None:
            changes.append(
                _change_entry(row, "unpaired_function", "Function exists in only one binary")
            )
        elif row["size_a"] != row["size_b"]:
            description = f"Function size changed from {row['size_a']} to {row['size_b']} bytes"
            changes.append(_change_entry(row, "code_change", description))
        elif id(row) in relocated:
            description = (
                "Same instructions; only bytes that encode addresses differ "
                "(a retargeted data reference cannot be ruled out)"
            )
            byte_level.append(_change_entry(row, "byte_level_difference", description))
        elif id(row) in candidate_ids:
            description = (
                "radiff2 reports a difference; the instructions could not be compared"
                if id(row) in unread
                else "Instructions differ"
            )
            changes.append(_change_entry(row, "code_change", description))
    return changes, byte_level


@lru_cache(maxsize=256)
def _extract_library_name(function_name: str) -> str:
    """
    Extract library name from function name.

    Cached to avoid repeated string comparisons for common function names.
    Optimized to call lower() only once.

    Args:
        function_name: Function name (e.g., "sym.imp.strcpy")

    Returns:
        Extracted library name or "unknown"
    """
    # Convert to lowercase once for efficient comparison
    name_lower = function_name.lower()

    # Simple heuristic extraction
    if "kernel32" in name_lower:
        return "kernel32"
    if "msvcrt" in name_lower or "libc" in name_lower:
        return "libc/msvcrt"
    if "std::" in name_lower:
        return "libstdc++"
    if "imp." in name_lower:
        return "import"
    return "unknown"


@log_execution(tool_name="diff_binaries")
@track_metrics("diff_binaries")
@handle_tool_errors
async def diff_binaries(
    file_path_a: str,
    file_path_b: str,
    function_name: str | None = None,
    page: int = 1,
    page_size: int = 20,
    top_n: int = 20,
    max_output_size: int = 10_000_000,
    timeout: int = DEFAULT_TIMEOUT,
) -> ToolResult:
    """
    Compare two binary files to identify code changes and modifications.

    This tool uses radiff2 to perform binary diffing, which is essential for:
    - **Patch Analysis (1-day Exploits)**: Compare pre-patch and post-patch binaries
      to identify security vulnerabilities fixed in updates
    - **Game Hacking**: Find offset changes after game updates to maintain functionality
    - **Malware Variant Analysis**: Identify code differences between malware variants
      (e.g., "90% similar to Lazarus malware, but C2 address generation changed")

    The tool provides:
    - Similarity score (0.0-1.0) between binaries
    - Changed functions, from radiff2's function comparison plus an instruction
      comparison of equal-sized functions
    - Optional filtering to a single function

    Args:
        file_path_a: Path to the first binary file (e.g., pre-patch version)
        file_path_b: Path to the second binary file (e.g., post-patch version)
        function_name: Optional function name or address to report (e.g., "main",
                      "sym.decrypt"). If None, all functions are reported.
        max_output_size: Maximum output size in bytes (default: 10MB)
        timeout: Timeout in seconds (default: 300s)

    Returns:
        ToolResult with structured JSON containing:
        - similarity: Float between 0.0 and 1.0 indicating code similarity
        - changes: Changed functions (``code_change`` or ``unpaired_function``)
        - byte_level_differences: Functions that differ only in address bytes
        - function_specific: Boolean indicating if function-level diff was performed
        An error is returned if radiff2 compared no functions although the files
        differ, so an empty ``changes`` list always reflects a real comparison.

    Example:
        # Compare two versions of a patched binary
        diff_binaries("/app/workspace/app_v1.0.exe", "/app/workspace/app_v1.1.exe")

        # Compare specific function between versions
        diff_binaries("/app/workspace/malware_old.exe", "/app/workspace/malware_new.exe", "main")

    Output Format:
        {
          "similarity": 0.95,
          "summary": {
            "similarity_score": 0.95,
            "total_changes": 1,
            "code_changes": 1,
            "unpaired_functions": 0,
            "byte_level_differences": 0,
            "functions_compared": 12
          },
          "function_specific": false,
          "changes": [
            {
              "address": "0x401080",
              "type": "code_change",
              "function": "sym.parse",
              "description": "Function size changed from 88 to 120 bytes"
            }
          ]
        }
    """
    # Validate both file paths
    validated_path_a = validate_file_path(file_path_a)
    validated_path_b = validate_file_path(file_path_b)

    # Validate tool parameters
    validate_tool_parameters(
        "diff_binaries",
        {
            "function_name": function_name,
            "max_output_size": max_output_size,
            "timeout": timeout,
        },
    )

    try:
        cmd = _code_diff_command(validated_path_a, validated_path_b)
        similarity_cmd = ["radiff2", "-s", str(validated_path_a), str(validated_path_b)]
        (output, bytes_read), (similarity_output, _) = await asyncio.gather(
            execute_subprocess_async(
                cmd,
                max_output_size=max_output_size,
                timeout=timeout,
            ),
            execute_subprocess_async(
                similarity_cmd,
                max_output_size=1_000_000,
                timeout=min(timeout, 60),
            ),
        )

        # Parse similarity score (format: "similarity: 0.95")
        similarity = 0.0
        # OPTIMIZATION: Use pre-compiled pattern (faster)
        similarity_match = _SIMILARITY_PATTERN.search(similarity_output)
        if similarity_match:
            similarity = float(similarity_match.group(1))

        identical = _files_identical(validated_path_a, validated_path_b)
        if identical is None:
            distance = _DISTANCE_PATTERN.search(similarity_output)
            identical = similarity >= 1.0 and (distance is None or int(distance.group(1)) == 0)

        rows = _parse_code_diff(output)
        truncated = bytes_read > max_output_size
        if not rows and not identical:
            return failure(
                "NO_FUNCTIONS",
                "radiff2 compared no functions although the files differ, "
                "so changes could not be listed",
                hint="The files may not be executables radare2 can analyze.",
            )
        if function_name:
            rows = [row for row in rows if _row_matches(row, function_name)]
            if not rows:
                return failure(
                    "FUNCTION_NOT_FOUND",
                    f"Function '{function_name}' was not found in the comparison",
                )

        changes: list[dict[str, Any]] = []
        byte_level: list[dict[str, Any]] = []
        if not identical:
            changes, byte_level = await _classify_code_diff(
                validated_path_a, validated_path_b, rows, timeout
            )
        if truncated and not changes:
            return failure(
                "DIFF_ERROR",
                "radiff2 output exceeded max_output_size, so the comparison is incomplete",
                hint="Raise max_output_size.",
            )

        # Build structured changes summary
        summary = {
            "similarity_score": similarity,
            "total_changes": len(changes),
            "code_changes": sum(1 for c in changes if c["type"] == "code_change"),
            "unpaired_functions": sum(1 for c in changes if c["type"] == "unpaired_function"),
            "byte_level_differences": len(byte_level),
            "functions_compared": len(rows),
            # Basic blocks and control flow are not compared
            "added_blocks": None,
            "removed_blocks": None,
            "control_flow_changes": None,
        }

        # Apply pagination on changes
        effective_page_size = page_size if page_size > 0 else (top_n if top_n > 0 else 20)
        effective_page = page if page > 0 else 1
        start_idx = (effective_page - 1) * effective_page_size
        end_idx = start_idx + effective_page_size
        paginated_changes = changes[start_idx:end_idx]
        has_more = end_idx < len(changes)

        pagination = PaginationMeta(
            has_more=has_more,
            next_cursor=str(effective_page + 1) if has_more else None,
            total_items=len(changes),
            page=effective_page,
            page_size=effective_page_size,
            truncated=has_more,
        )

        # Build result
        result_data = {
            "similarity": similarity,
            "summary": summary,
            "function_specific": bool(function_name),
            "changes": paginated_changes,
            "total_changes": len(changes),
            "byte_level_differences": byte_level[:50],
            "output_truncated": truncated,
            "raw_output": (output if len(output) < 5000 else output[:5000] + "... (truncated)"),
        }

        return success(
            result_data,
            pagination=pagination,
            bytes_read=bytes_read,
            similarity=similarity,
            total_changes=len(changes),
            function_specific=bool(function_name),
        )

    except Exception as e:
        return failure(
            "DIFF_ERROR",
            f"Binary diff failed: {str(e)}",
            hint="Ensure both files are valid binaries and radiff2 is available. For function-level diff, verify function name exists in both binaries.",
        )


@log_execution(tool_name="analyze_variant_changes")
@track_metrics("analyze_variant_changes")
@handle_tool_errors
async def analyze_variant_changes(
    file_path_a: str,
    file_path_b: str,
    top_n: int = 3,
    timeout: int = DEFAULT_TIMEOUT,
) -> ToolResult:
    """
    Analyze structural changes between two binary variants (Lineage Mapper).

    This tool combines binary diffing with control flow analysis to understand
    *how* a binary has evolved. It identifies the most modified functions and
    generates their Control Flow Graphs (CFG) for comparison.

    **Use Cases:**
    - **Malware Lineage**: "How did Lazarus Group modify their backdoor?"
    - **Patch Diffing**: "What logic changed in the vulnerable function?"
    - **Variant Analysis**: "Is this a new version of the same malware?"

    Args:
        file_path_a: Path to the original binary
        file_path_b: Path to the variant binary
        top_n: Number of top changed functions to analyze in detail (default: 3)
        timeout: Execution timeout in seconds

    Returns:
        ToolResult with diff summary and CFG data for top changed functions.
    """
    # Import here to avoid circular dependency
    from reversecore_mcp.tools.radare2.r2_analysis import generate_function_graph

    # 1. Run diff_binaries (all changes on one page)
    diff_result = await diff_binaries(
        file_path_a, file_path_b, page_size=1_000_000, timeout=timeout
    )

    if diff_result.status == "error":
        return diff_result

    diff_data = (
        json.loads(diff_result.data) if isinstance(diff_result.data, str) else diff_result.data
    )
    changes = diff_data.get("changes", [])

    # 2. Map the changes onto the functions of file B (the variant)
    validated_path_b = validate_file_path(file_path_b)
    cmd = _build_r2_cmd(str(validated_path_b), ["aflj"], "aaa")
    out, _ = await execute_subprocess_async(cmd, timeout=60)

    try:
        funcs_b = _parse_json_output(out)
    except (json.JSONDecodeError, TypeError):
        funcs_b = []

    # OPTIMIZATION: Pre-sort functions by address for binary search
    # This reduces O(n*m) to O(n*log(m)) complexity
    sorted_funcs = []
    for f in funcs_b:
        offset = r2_address(f)
        size = f.get("size")
        name = f.get("name", "unknown")
        if offset is not None and size is not None:
            sorted_funcs.append((offset, offset + size, name))
    sorted_funcs.sort(key=lambda x: x[0])
    # aflj and radiff2 may prefix the same function differently (dbg. / sym.)
    names_b = {_bare_name(func[2]): func[2] for func in sorted_funcs}

    changed_funcs: dict[str, int] = {}  # {func_name: count}
    ratios: dict[str, float] = {}
    removed_functions: list[str] = []
    unmapped_changes: list[str] = []

    for change in changes:
        found_func = None
        addr_str = change.get("address_b") or change.get("address")
        if change.get("type") == "unpaired_function":
            # Only one side has it: present in B means added, otherwise removed
            found_func = names_b.get(_bare_name(change.get("function") or ""))
            if not found_func:
                removed_functions.append(change.get("function"))
                continue
        elif addr_str:
            try:
                addr = int(addr_str, 16)
            except ValueError:
                addr = None
            # Binary search to find the function containing this address
            left, right = 0, len(sorted_funcs) - 1
            while addr is not None and left <= right:
                mid = (left + right) // 2
                func_start, func_end, func_name = sorted_funcs[mid]

                if func_start <= addr < func_end:
                    found_func = func_name
                    break
                elif addr < func_start:
                    right = mid - 1
                else:
                    left = mid + 1
            if not found_func and change.get("function_b"):
                found_func = names_b.get(_bare_name(change["function_b"]))

        if found_func:
            changed_funcs[found_func] = changed_funcs.get(found_func, 0) + 1
            ratios[found_func] = min(ratios.get(found_func, 1.0), change.get("match_ratio", 1.0))
        elif addr_str:
            unmapped_changes.append(addr_str)

    # Most changes first, then the least similar
    top_changed_funcs = sorted(changed_funcs.items(), key=lambda x: (-x[1], ratios[x[0]]))[:top_n]

    detailed_analysis = []

    # 3. Generate CFG for top changed functions
    for func_name, count in top_changed_funcs:
        # Get CFG for variant
        cfg_result = await generate_function_graph(file_path_b, func_name, format="mermaid")
        cfg_mermaid = (
            cfg_result.data if isinstance(cfg_result, ToolSuccess) else "Error generating CFG"
        )

        detailed_analysis.append(
            {
                "function": func_name,
                "change_count": count,
                "cfg_mermaid": cfg_mermaid,
                "analysis_hint": f"Function {func_name} has {count} modifications. Compare its logic with the original.",
            }
        )

    return success(
        {
            "similarity": diff_data.get("similarity"),
            "total_changes": diff_data.get("total_changes"),
            "top_modified_functions": detailed_analysis,
            "removed_functions": removed_functions,
            "unmapped_changes": unmapped_changes,
        },
        description=f"Analyzed variants. Similarity: {diff_data.get('similarity')}. Detailed analysis for {len(detailed_analysis)} functions.",
    )


@log_execution(tool_name="match_libraries")
@track_metrics("match_libraries")
@handle_tool_errors
async def match_libraries(
    file_path: str,
    signature_db: str | None = None,
    max_output_size: int = 10_000_000,
    timeout: int = 600,
    ctx: Context | None = None,
) -> ToolResult:
    """
    Match and filter known library functions to focus on user code.

    This tool uses radare2 function analysis, plus zignature or FLIRT matching when
    a signature database is given, to:
    - **Reduce Analysis Noise**: Skip analysis of known library functions (strcpy, malloc, etc.)
    - **Focus on User Code**: Identify which functions are original vs library code
    - **Save Time & Tokens**: Reduce analysis scope by 80% by filtering out standard libraries
    - **Improve Accuracy**: Focus AI analysis on the actual malicious/interesting code

    Common use cases:
    - Analyzing large binaries (>25MB) where most code is OpenSSL, zlib, MFC, etc.
    - Game client reverse engineering (filter out Unreal Engine / Unity standard library)
    - Malware analysis (focus on custom malware code, skip Windows API wrappers)

    Without ``signature_db`` no signatures are loaded: library functions are
    recognised by their names only (imports, ``std::``, libc and Windows prefixes),
    so statically linked, stripped library code counts as user code.

    Args:
        file_path: Path to the binary file to analyze
        signature_db: Optional signature database: a FLIRT ``.sig`` file or a
                     radare2 zignature file (``zos``/``zoz``). A database that cannot
                     be loaded is an error.
        max_output_size: Maximum output size in bytes (default: 10MB)
        timeout: Timeout in seconds (default: 600s)
        ctx: FastMCP Context (auto-injected)

    Returns:
        ToolResult with structured JSON containing:
        - total_functions: Total number of functions found
        - library_functions: Number of matched library functions
        - user_functions: Number of unmatched (user) functions to analyze
        - library_matches: List of matched library functions with details
        - user_function_list: List of user function addresses/names for further analysis
        - noise_reduction_percentage: Percentage of functions filtered out

    Example:
        # Name-based filtering only
        match_libraries("/app/workspace/large_app.exe")

        # Use custom signature database
        match_libraries("/app/workspace/game.exe", "/app/rules/game_engine.sig")

    Output Format:
        {
          "total_functions": 1250,
          "library_functions": 1000,
          "user_functions": 250,
          "noise_reduction_percentage": 80.0,
          "library_matches": [
            {
              "address": "0x401000",
              "name": "strcpy",
              "library": "msvcrt"
            },
            {
              "address": "0x401050",
              "name": "malloc",
              "library": "msvcrt"
            }
          ],
          "user_function_list": [
            "0x402000",
            "0x402100",
            "sym.custom_decrypt"
          ]
        }
    """
    # Validate file path
    validated_path = validate_file_path(file_path)

    # Validate optional signature database path
    if signature_db:
        validated_sig_path = validate_file_path(signature_db)
        validate_r2_path(str(validated_sig_path), "signature_db")

    # Validate tool parameters
    validate_tool_parameters(
        "match_libraries",
        {
            "max_output_size": max_output_size,
            "timeout": timeout,
        },
    )

    try:
        # Step 1: Determine analysis level based on file size
        analysis_level = "aa"  # Default to basic analysis
        try:
            file_size_mb = os.path.getsize(validated_path) / (1024 * 1024)
            if file_size_mb < 10:  # Full analysis for files under 10MB
                analysis_level = "aaa"
            if ctx:
                await ctx.info(
                    f"File size: {file_size_mb:.1f}MB, using '{analysis_level}' analysis..."
                )
        except OSError:
            pass

        # Step 2: Load the signature database (if any) and list functions
        signature_matches: dict[int, str] = {}
        signatures_loaded: int | None = None

        if ctx:
            await ctx.report_progress(10, 100)
            await ctx.info("Analyzing binary and matching signatures (this may take a while)...")

        if signature_db:
            with open(validated_sig_path, "rb") as database:
                is_flirt = database.read(6) == b"IDASGN"
            if is_flirt:
                r2_commands = [f"zfs {validated_sig_path}", f"?e {_DIFF_MARKER}", "aflj"]
            else:
                r2_commands = [
                    f"zo {validated_sig_path}",
                    f"?e {_DIFF_MARKER}",
                    # Not "zj": radare2 5.x prints invalid JSON for signatures with variables
                    "z*",
                    f"?e {_DIFF_MARKER}",
                    "z/",
                    "fs sign;fj",
                    "fs *",
                    f"?e {_DIFF_MARKER}",
                    "aflj",
                ]
            cmd = _build_r2_cmd(
                str(validated_path),
                r2_commands,
                get_adaptive_analysis_level(str(validated_path), analysis_level),
            )
            # radare2 reports unreadable signature files on stderr only
            raw_output, bytes_read = await execute_subprocess_async(
                cmd,
                max_output_size=max_output_size,
                timeout=calculate_dynamic_timeout(str(validated_path), timeout),
                capture_stderr=True,
            )
            chunks = raw_output.split(_DIFF_MARKER)
            expected = 2 if is_flirt else 4
            # JSON lines are excluded: function names may contain these words
            messages = "\n".join(
                line for line in raw_output.splitlines() if not line.startswith(("[", "{"))
            )
            load_error = is_flirt and bool(_FLIRT_ERROR.search(messages))
            if not is_flirt and len(chunks) == expected:
                # "z*" lists several "za <name> ..." lines for every signature
                signatures_loaded = len(set(re.findall(r"^za (\S+) ", chunks[1], re.MULTILINE)))
                load_error = not signatures_loaded
            if load_error or len(chunks) != expected:
                return failure(
                    "SIGNATURE_DB_ERROR",
                    f"radare2 could not load signatures from {validated_sig_path.name}",
                    hint="Provide a FLIRT .sig file or a radare2 zignature file.",
                )
            if not is_flirt:
                flags = chunks[2][chunks[2].find("[") :] if "[" in chunks[2] else "[]"
                for flag in _parse_json_output(flags) or []:
                    # Byte and basic-block hashes only: graph/type hits are too weak
                    match = re.match(
                        r"sign\.(?:bytes_func|bytes|bbhash)\.(.+?)(?:_\d+)?$",
                        flag.get("name", ""),
                    )
                    flag_address = r2_address(flag)
                    if match and flag_address is not None:
                        signature_matches[flag_address] = match.group(1)
            output = chunks[-1]
        else:
            output, bytes_read = await _execute_r2_command(
                validated_path,
                ["aflj"],
                analysis_level=analysis_level,
                max_output_size=max_output_size,
                base_timeout=timeout,
            )

        if ctx:
            await ctx.report_progress(60, 100)
            await ctx.info("Parsing function list...")

        # Parse JSON output from aflj (function list JSON)
        try:
            # Attempt to find JSON array in output if direct parse fails
            # This handles cases where 'aaa' might produce non-JSON output before the JSON result
            functions = _parse_json_output(output)
        except json.JSONDecodeError:
            # If JSON parsing fails, fall back to text parsing
            return failure(
                "PARSE_ERROR",
                "Failed to parse function list from radare2",
                hint="The binary may not be analyzable or may be packed/obfuscated. Try running 'aaa' analysis first.",
            )

        # Categorize functions into library vs user code
        library_functions = []
        user_functions = []

        total_functions = len(functions)
        for idx, func in enumerate(functions):
            # Report progress
            if ctx and idx % 10 == 0:  # Report every 10 functions to avoid spam
                await ctx.report_progress(idx, total_functions)

            name = func.get("name", "")
            # aflj uses 'addr' (radare2 6) or 'offset' (5); isj uses 'vaddr'
            offset = r2_address(func, func.get("vaddr"))

            # Without an address, try to parse it from the name (sym.func.0x...)
            if offset is None and name:
                # OPTIMIZATION: Use pre-compiled pattern (faster)
                hex_match = _HEX_PATTERN.search(name)
                if hex_match:
                    offset = int(hex_match.group(1), 16)
            address = f"0x{offset:x}" if offset is not None else None

            # Heuristic: library functions typically have names like:
            # - sym.imp.* (imports)
            # - sym.std::* (C++ standard library)
            # - Known library prefixes
            named_as_library = (
                name.startswith("sym.imp.")
                or name.startswith("sym.std::")
                or name.startswith("fcn.imp.")
                or "libc" in name.lower()
                or "msvcrt" in name.lower()
                or "kernel32" in name.lower()
            )
            signature = signature_matches.get(offset) if offset is not None else None

            if signature or name.startswith("flirt."):
                library_functions.append(
                    {
                        "address": address,
                        "name": name,
                        "library": "signature_db",
                        "matched_by": "signature",
                        "signature": signature or name.removeprefix("flirt."),
                    }
                )
            elif named_as_library:
                library_functions.append(
                    {
                        "address": address,
                        "name": name,
                        "library": _extract_library_name(name),
                        "matched_by": "name",
                    }
                )
            else:
                user_functions.append({"address": address, "name": name})

        # Final progress report
        if ctx:
            await ctx.report_progress(total_functions, total_functions)

        total_functions = len(functions)
        library_count = len(library_functions)
        user_count = len(user_functions)

        # Calculate noise reduction percentage
        noise_reduction = (library_count / total_functions * 100) if total_functions > 0 else 0.0

        # Build result
        result_data = {
            "total_functions": total_functions,
            "library_functions": library_count,
            "user_functions": user_count,
            "noise_reduction_percentage": round(noise_reduction, 2),
            "library_matches": library_functions[:50],  # Limit to first 50 for readability
            "user_function_list": [
                f["address"] or f["name"] for f in user_functions[:100]
            ],  # First 100 user functions
            "summary": f"Filtered out {library_count} library functions ({noise_reduction:.1f}% noise reduction). Focus analysis on {user_count} user functions.",
            "signature_db_used": signature_db,
            "signatures_loaded": signatures_loaded,
            "match_method": "signatures and names" if signature_db else "name heuristic",
        }

        if library_count == 0:
            result_data["hint"] = (
                "No library functions matched. This could mean: "
                "1. No signature_db was given, so only names were checked. "
                "2. Binary uses statically linked libraries not in the database. "
                "3. Binary is fully custom."
            )

        return success(
            result_data,
            bytes_read=bytes_read,
            total_functions=total_functions,
            library_functions=library_count,
            user_functions=user_count,
            noise_reduction=round(noise_reduction, 2),
        )

    except Exception as e:
        return failure(
            "LIBRARY_MATCH_ERROR",
            f"Library signature matching failed: {str(e)}",
            hint="Ensure the binary is valid and radare2 signature databases are available. For custom databases, verify the .sig file format.",
        )


@log_execution(tool_name="patch_diff_1day")
@track_metrics("patch_diff_1day")
@handle_tool_errors
async def patch_diff_1day(
    file_path_a: str,
    file_path_b: str,
    timeout: int = DEFAULT_TIMEOUT,
    ctx: Context | None = None,
) -> ToolResult:
    """Analyze patch differences for 1-day vulnerability analysis.

    This tool focuses on identifying security fixes between two versions of a binary.
    It highlights changed functions, basic blocks, and potential vulnerability indicators
    that were patched (e.g. added bounds checks).

    Args:
        file_path_a: Path to pre-patch binary.
        file_path_b: Path to post-patch binary.
        timeout: Timeout in seconds.

    Returns:
        ToolResult with detailed patch analysis.
    """
    if ctx:
        await ctx.info("🔍 Patch Diff 1-day: Starting analysis...")
        await ctx.report_progress(10, 100)

    # 1. Run diff_binaries to get the raw changes
    diff_res = await diff_binaries(file_path_a, file_path_b, timeout=timeout)
    if diff_res.status == "error":
        return diff_res

    diff_data = json.loads(diff_res.data) if isinstance(diff_res.data, str) else diff_res.data
    similarity = diff_data.get("similarity", 0.0)

    total_changes = diff_data.get("total_changes", len(diff_data.get("changes", [])))
    if not total_changes:
        byte_level = diff_data.get("byte_level_differences") or []
        # The score is rounded and only functions are compared, so it cannot show equality
        differ = _files_identical(Path(file_path_a), Path(file_path_b)) is False
        if similarity > 0.999 and not byte_level and not differ:
            message = "Binaries are nearly identical. No significant patches found."
        else:
            message = (
                "No code changes were found in the compared functions, but the files "
                "differ; data or bytes outside functions may have changed."
            )
        return success(
            {
                "message": message,
                "similarity": similarity,
                "byte_level_differences": byte_level,
            }
        )

    if ctx:
        await ctx.report_progress(40, 100)
        await ctx.info("📊 Identifying modified functions and potential security fixes...")

    # For 1-day analysis, we use analyze_variant_changes logic to find the top modified functions
    variant_res = await analyze_variant_changes(file_path_a, file_path_b, top_n=5, timeout=timeout)
    if variant_res.status == "error":
        return variant_res

    variant_data = (
        json.loads(variant_res.data) if isinstance(variant_res.data, str) else variant_res.data
    )
    modified_funcs = variant_data.get("top_modified_functions", [])

    # We could do more advanced analysis here, e.g., checking if the modified functions
    # contain dangerous APIs that were removed or if branching (if statements) increased (bounds check).
    # For now, we will aggregate the structural changes.

    report = {
        "similarity_score": similarity,
        "patch_analysis": "Significant differences found. Analyzing top modified functions for security patches.",
        "top_modified_functions": modified_funcs,
        "recommendation": "Review the CFG differences in the top modified functions. Look for newly added basic blocks that perform bounds checking or validation (e.g., cmp, test followed by jz/jnz) which indicate a vulnerability fix.",
    }

    if ctx:
        await ctx.report_progress(100, 100)
        await ctx.info("✅ Patch Diff complete.")

    return success(report)


# Note: DiffToolsPlugin has been removed.
# The diff tools are now registered via AnalysisToolsPlugin in analysis/__init__.py.
