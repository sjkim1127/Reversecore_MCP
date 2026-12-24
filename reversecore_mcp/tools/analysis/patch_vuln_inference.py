"""Security Patch Diff Analysis: Automated vulnerability inference from binary patches.

This module extends ``patch_diff_1day`` with a security-focused pattern recognition
engine that can infer *what kind of vulnerability* was fixed from structural changes
in the binary. It is the core of the "1-day exploit" research pipeline.

Pattern recognition approach:
- Added basic blocks with comparison + conditional branch → bounds check added
- Removed calls to dangerous APIs (strcpy, gets, system) → injection fix
- New function calls to validation helpers → input validation added
- Increased function size + added early-return paths → null/error check added
- Changed argument count to known-safe variants (strcpy→strncpy) → safe API migration
"""

from __future__ import annotations

import asyncio
import difflib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastmcp import Context

from reversecore_mcp.core.config import get_config
from reversecore_mcp.core.decorators import log_execution
from reversecore_mcp.core.error_handling import handle_tool_errors
from reversecore_mcp.core.execution import execute_subprocess_async
from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.metrics import track_metrics
from reversecore_mcp.core.r2_helpers import execute_r2_command as _execute_r2_command
from reversecore_mcp.core.r2_helpers import parse_json_output as _parse_json_output
from reversecore_mcp.core.r2_helpers import r2_address
from reversecore_mcp.core.result import ToolResult, failure, success
from reversecore_mcp.core.security import validate_file_path
from reversecore_mcp.core.validators import validate_address_format
from reversecore_mcp.tools.analysis.diff_tools import (
    _classify_code_diff,
    _code_diff_command,
    _files_identical,
    _instruction_streams,
    _parse_code_diff,
)
from reversecore_mcp.tools.common.patch_explainer import explain_patch

logger = get_logger(__name__)
DEFAULT_TIMEOUT = get_config().default_tool_timeout

# ---------------------------------------------------------------------------
# Vulnerability Inference Database
# ---------------------------------------------------------------------------

# Maps (pattern_name → inference) for security-relevant patch patterns.
# Each entry represents a commonly observed security fix pattern.


@dataclass
class PatchPattern:
    """Describes a recognisable security fix pattern and its inferred vulnerability."""

    name: str
    description: str
    vuln_class: str  # CWE category
    cwe_id: str
    severity: str  # critical / high / medium / low
    indicators: list[str]  # Strings to look for in diff output
    confidence: str  # high / medium / low


SECURITY_PATCH_PATTERNS: list[PatchPattern] = [
    PatchPattern(
        name="bounds_check_added",
        description="Added boundary/length check before buffer operation",
        vuln_class="Buffer Overflow",
        cwe_id="CWE-120",
        severity="critical",
        indicators=[
            "cmp",
            "jbe",
            "jle",
            "jge",
            "jne",
            "test",
            "bounds",
            "size",
            "len",
            "limit",
        ],
        confidence="high",
    ),
    PatchPattern(
        name="safe_api_migration",
        description="Dangerous API replaced with size-bounded variant",
        vuln_class="Buffer Overflow",
        cwe_id="CWE-120",
        severity="critical",
        indicators=[
            "strcpy",
            "strncpy",
            "gets",
            "fgets",
            "sprintf",
            "snprintf",
            "strcat",
            "strncat",
            "memcpy",
            "memmove",
        ],
        confidence="high",
    ),
    PatchPattern(
        name="null_check_added",
        description="Null pointer dereference prevention check added",
        vuln_class="Null Pointer Dereference",
        cwe_id="CWE-476",
        severity="high",
        indicators=["test rax", "test eax", "je", "jz", "null", "nullptr", "0x0"],
        confidence="medium",
    ),
    PatchPattern(
        name="integer_overflow_fix",
        description="Integer overflow check or safe arithmetic added",
        vuln_class="Integer Overflow",
        cwe_id="CWE-190",
        severity="high",
        indicators=[
            "overflow",
            "underflow",
            "wrap",
            "jo",
            "jno",
            "add",
            "mul",
            "imul",
            "unsigned",
            "size_t",
            "uint",
        ],
        confidence="medium",
    ),
    PatchPattern(
        name="command_injection_fix",
        description="Shell command injection fix — sanitization or safe API",
        vuln_class="Command Injection",
        cwe_id="CWE-78",
        severity="critical",
        indicators=[
            "system",
            "popen",
            "execve",
            "shell",
            "sanitize",
            "escape",
            "quote",
            "whitelist",
            "blacklist",
        ],
        confidence="high",
    ),
    PatchPattern(
        name="format_string_fix",
        description="Format string vulnerability fix — literal format added",
        vuln_class="Format String",
        cwe_id="CWE-134",
        severity="high",
        indicators=["printf", "fprintf", "sprintf", "syslog", "format", '"%s"'],
        confidence="medium",
    ),
    PatchPattern(
        name="use_after_free_fix",
        description="Use-after-free prevention — pointer zeroing after free",
        vuln_class="Use After Free",
        cwe_id="CWE-416",
        severity="critical",
        indicators=["free", "null", "nullptr", "zero", "mov.*0x0", "xor"],
        confidence="medium",
    ),
    PatchPattern(
        name="race_condition_fix",
        description="Race condition fix — locking or atomic operation added",
        vuln_class="Race Condition",
        cwe_id="CWE-362",
        severity="high",
        indicators=["lock", "mutex", "atomic", "pthread", "sync", "critical"],
        confidence="low",
    ),
    PatchPattern(
        name="input_validation_added",
        description="Input validation function called before processing",
        vuln_class="Improper Input Validation",
        cwe_id="CWE-20",
        severity="medium",
        indicators=[
            "validate",
            "sanitize",
            "check",
            "verify",
            "isvalid",
            "isdigit",
            "isalpha",
            "isprint",
        ],
        confidence="medium",
    ),
    PatchPattern(
        name="memory_allocation_check",
        description="Return value of malloc/calloc checked for NULL",
        vuln_class="Improper Check for Unusual Conditions",
        cwe_id="CWE-252",
        severity="medium",
        indicators=["malloc", "calloc", "realloc", "alloc", "je", "jz", "test"],
        confidence="low",
    ),
]

# ---------------------------------------------------------------------------
# Pattern matching helpers
# ---------------------------------------------------------------------------

_DANGEROUS_APIS = frozenset(
    {
        "strcpy",
        "strcat",
        "sprintf",
        "gets",
        "scanf",
        "vsprintf",
        "system",
        "popen",
        "execve",
        "execl",
        "execlp",
        "printf",
        "fprintf",
        "syslog",
    }
)

# Windows names of the same unbounded functions
_API_ALIASES: dict[str, tuple[str, ...]] = {
    "strcpy": ("lstrcpy[aw]?",),
    "strcat": ("lstrcat[aw]?",),
    "sprintf": ("wsprintf[aw]",),
}


def _import_pattern(api: str) -> re.Pattern[str]:
    """Match an import of exactly this function ("gets" is not part of "fgets")."""
    names = "|".join([rf"{api}(?:_chk)?", *_API_ALIASES.get(api, ())])
    return re.compile(rf"(?<![a-z0-9])_*(?:{names})(?![a-z0-9_])")


_API_PATTERNS = {api: _import_pattern(api) for api in _DANGEROUS_APIS}


def _dangerous_imports(listing: str) -> set[str]:
    """Return the dangerous APIs named in an import listing."""
    lowered = listing.lower()
    return {api for api, pattern in _API_PATTERNS.items() if pattern.search(lowered)}


_SAFE_REPLACEMENTS: dict[str, str] = {
    "strcpy": "strncpy / strlcpy",
    "strcat": "strncat / strlcat",
    "sprintf": "snprintf",
    "gets": "fgets",
    "system": "execve with sanitized args",
    "popen": "execve with pipe",
}


def _match_patterns(
    diff_text: str,
    func_name: str,
    size_delta: int,
    block_delta: int,
) -> list[dict[str, Any]]:
    """Match security patch patterns against diff output.

    Args:
        diff_text: Raw radiff2 / disassembly diff output.
        func_name: Name of the function being analyzed.
        size_delta: Change in function size (positive = function grew).
        block_delta: Change in basic block count (positive = more blocks).

    Returns:
        List of matched pattern dicts sorted by severity.
    """
    matches: list[dict[str, Any]] = []
    text_lower = diff_text.lower()

    for pattern in SECURITY_PATCH_PATTERNS:
        score = 0
        matched_indicators: list[str] = []
        structural_indicators: list[str] = []

        for indicator in pattern.indicators:
            if indicator.lower() in text_lower:
                score += 1
                matched_indicators.append(indicator)

        # Structural heuristics boost confidence
        if pattern.name == "bounds_check_added" and size_delta > 0 and block_delta > 0:
            score += 2
            structural_indicators.extend(["function_size_increased", "basic_block_count_increased"])
        if pattern.name == "null_check_added" and block_delta > 0:
            score += 1
            structural_indicators.append("basic_block_count_increased")
        if pattern.name == "input_validation_added" and size_delta > 10:
            score += 1
            structural_indicators.append("function_size_increased_by_more_than_10_bytes")

        if score >= 2:
            severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
            matches.append(
                {
                    "pattern": pattern.name,
                    "description": pattern.description,
                    "vuln_class": pattern.vuln_class,
                    "cwe_id": pattern.cwe_id,
                    "severity": pattern.severity,
                    "severity_score": severity_order.get(pattern.severity, 0),
                    "confidence": pattern.confidence,
                    "matched_indicators": matched_indicators,
                    "structural_indicators": structural_indicators,
                    "indicator_score": score,
                    "function": func_name,
                    "evidence_source": "function_disassembly_diff",
                    "size_change": size_delta,
                    "block_count_change": block_delta,
                    "exploitation_hint": _get_exploitation_hint(pattern),
                }
            )

    matches.sort(key=lambda m: (m["severity_score"], m["indicator_score"]), reverse=True)
    return matches


def _get_exploitation_hint(pattern: PatchPattern) -> str:
    """Return a concise exploitation hint for a given patch pattern.

    Args:
        pattern: The matched security patch pattern.

    Returns:
        Human-readable hint for how to exploit the vulnerability in the *old* binary.
    """
    hints: dict[str, str] = {
        "bounds_check_added": (
            "Old binary lacks boundary check. Supply input longer than expected buffer "
            "to overflow stack/heap. Use cyclic(200) to find crash offset, then build_rop_chain()."
        ),
        "safe_api_migration": (
            "Old binary uses unbounded API. Craft oversized input to overflow adjacent memory. "
            "Check if strcpy/gets caller is user-reachable via vulnerability_hunter()."
        ),
        "null_check_added": (
            "Old binary dereferences pointer without null check. "
            "Supply NULL/0 for relevant input to trigger NULL deref crash (DoS or info leak)."
        ),
        "integer_overflow_fix": (
            "Old binary has integer overflow. Supply very large size values (e.g., SIZE_MAX-1) "
            "to cause wrap-around → subsequent allocation too small → heap overflow."
        ),
        "command_injection_fix": (
            "Old binary passes unsanitized input to shell. "
            "Inject shell metacharacters: ; | && ` $() to execute arbitrary commands."
        ),
        "format_string_fix": (
            "Old binary passes user input directly as printf format string. "
            "Use %n/%s/%x to leak stack/heap memory or write arbitrary values."
        ),
        "use_after_free_fix": (
            "Old binary may use freed memory. Trigger free then reallocate with controlled data "
            "to overwrite freed object → type confusion or code execution."
        ),
        "race_condition_fix": (
            "Old binary has TOCTOU or race condition. "
            "Use concurrent threads/processes to win the race for privilege escalation or bypass."
        ),
        "input_validation_added": (
            "Old binary accepts malformed input without validation. "
            "Try boundary values: empty string, very long string, negative integers, special chars."
        ),
        "memory_allocation_check": (
            "Old binary does not check malloc() return value. "
            "Trigger OOM (e.g., via ulimit) to cause NULL pointer dereference."
        ),
    }
    return hints.get(
        pattern.name,
        "Analyze the patched code diff to identify the vulnerability trigger.",
    )


async def _get_function_metadata(
    binary_path: str,
    func_ref: str,
    timeout: int,
) -> dict[str, Any]:
    """Get basic block count and size for a function via radare2.

    Args:
        binary_path: Path to binary.
        func_ref: Function address or name.
        timeout: Command timeout.

    Returns:
        Dict with 'size', 'nbbs' (block count), 'address' and 'found'.
    """
    try:
        # Function names come from the analyzed binaries, so treat them as untrusted
        validate_address_format(func_ref, "func_name")
        output, _ = await _execute_r2_command(
            Path(binary_path),
            # "@" fails visibly for unknown names; a bare seek would not move
            [f"af @ {func_ref}", f"afij @ {func_ref}"],
            analysis_level="aa",
            max_output_size=1_000_000,
            base_timeout=timeout,
        )
        parsed = _parse_json_output(output)
        if isinstance(parsed, list) and parsed:
            info = parsed[0]
            return {
                "size": info.get("size", 0),
                "nbbs": info.get("nbbs", 0),
                "address": r2_address(info, 0),
                "name": info.get("name", func_ref),
                "found": True,
            }
    except Exception as exc:
        logger.debug("Could not get function info for %s: %s", func_ref, exc)
    return {"size": 0, "nbbs": 0, "address": 0, "name": func_ref, "found": False}


async def _get_disasm_diff(
    func_name: str,
    path_a: str,
    path_b: str,
    timeout: int,
    change: dict[str, Any] | None = None,
    targets: tuple[dict[int, str], dict[int, str]] = ({}, {}),
) -> str:
    """Get the changed instructions of a function between two binaries.

    Args:
        func_name: Function to diff.
        path_a: Path to old binary.
        path_b: Path to new binary.
        timeout: Subprocess timeout.
        change: Paired change entry holding both addresses and sizes.
        targets: Labels for call targets in each binary (see diff_tools).

    Returns:
        Removed (-) and added (+) instructions, or "" if they cannot be read.
    """
    if not change or not change.get("address_a"):
        return ""
    try:
        streams = await asyncio.gather(
            _instruction_streams(
                Path(path_a),
                [(int(change["address_a"], 16), change["size_a"])],
                targets[0],
                timeout,
            ),
            _instruction_streams(
                Path(path_b),
                [(int(change["address_b"], 16), change["size_b"])],
                targets[1],
                timeout,
            ),
        )
        old, new = streams[0][0], streams[1][0]
        if old is None or new is None:
            return ""
        lines = difflib.unified_diff(old, new, lineterm="", n=0)
        return "\n".join(
            line
            for line in lines
            if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))
        )
    except Exception as exc:
        logger.debug("Function diff failed for %s: %s", func_name, exc)
        return ""


# ---------------------------------------------------------------------------
# MCP Tool
# ---------------------------------------------------------------------------


@log_execution(tool_name="analyze_patch_diff_auto")
@track_metrics("analyze_patch_diff_auto")
@handle_tool_errors
async def analyze_patch_diff_auto(
    file_path_old: str,
    file_path_new: str,
    top_functions: int = 10,
    auto_infer_vuln: bool = True,
    timeout: int = DEFAULT_TIMEOUT,
    ctx: Context | None = None,
) -> ToolResult:
    """Automatically infer vulnerabilities from binary patch differences.

    This tool goes beyond structural binary diffing (``diff_binaries``,
    ``patch_diff_1day``) by applying a **security pattern recognition engine**
    to the changed functions. It answers: *"What vulnerability was fixed?"* and
    *"How can I exploit the old version?"*

    The workflow:
    1. Compute overall similarity and identify the most-changed functions via
       ``radiff2``.
    2. For each changed function, extract disassembly diffs and structural
       metadata (size change, basic block delta).
    3. Apply 10 security patch pattern rules (bounds check added, safe API
       migration, null check, integer overflow, command injection, etc.).
    4. Score matches by confidence and severity, generating per-function
       vulnerability inferences with exploitation hints.
    5. Return a ranked report with CVE-style vulnerability candidates and
       actionable next steps.

    Args:
        file_path_old: Path to the **pre-patch** (vulnerable) binary.
        file_path_new: Path to the **post-patch** binary.
        top_functions: Maximum number of changed functions to analyse in
            detail. Higher values are slower but more thorough. Default: 10.
        auto_infer_vuln: When ``True`` (default), runs the pattern recognition
            engine on each changed function. Set to ``False`` for raw diff only.
        timeout: Total analysis timeout in seconds. Default: 300.
        ctx: Optional FastMCP context for streaming progress.

    Returns:
        ToolResult containing:
        - ``similarity``: Float 0.0–1.0 overall binary similarity score.
        - ``patch_verdict``: ``IDENTICAL`` (same bytes), ``SECURITY_PATCH``,
          ``SECURITY_HARDENING``, ``POSSIBLE_SECURITY_FIX``,
          ``FEATURE_UPDATE_OR_REFACTOR`` (changed code was inspected and matched no
          pattern), ``NOT_ASSESSED`` (``auto_infer_vuln=False``) or
          ``UNDETERMINED`` (no changed code could be inspected).
        - ``vulnerability_candidates``: Ranked list of inferred vulnerability candidates.
        - ``top_vuln``: Highest-severity vulnerability candidate with exploitation hint.
        - ``changed_functions``: Per-function analysis with pattern matches.
        - ``dangerous_api_changes``: Dangerous APIs added or removed between versions.
        - ``function_changes``: All changed functions, also when not analysed.
        - ``next_steps``: Prioritised researcher action items.

        An error is returned if radiff2 compares no functions although the files
        differ.

    Raises:
        ValidationError: If either binary path is invalid.

    Example:
        >>> result = await analyze_patch_diff_auto(
        ...     "workspace/sqlite3_3531",
        ...     "workspace/sqlite3_3532",
        ...     top_functions=5,
        ... )
        >>> print(result.data["top_vuln"]["cwe_id"])
        'CWE-190'
    """
    validated_old = validate_file_path(file_path_old)
    validated_new = validate_file_path(file_path_new)

    if ctx:
        await ctx.info(f"🔍 Patch Diff Auto: {validated_old.name} → {validated_new.name}")
        await ctx.report_progress(5, 100)

    # ── Step 1: Compute overall similarity ──────────────────────────────────
    similarity = 0.0
    distance = None
    try:
        sim_cmd = ["radiff2", "-s", str(validated_old), str(validated_new)]
        sim_out, _ = await execute_subprocess_async(sim_cmd, max_output_size=1_000_000, timeout=60)
        m = re.search(r"similarity:\s*([\d.]+)", sim_out)
        if m:
            similarity = float(m.group(1))
        d = re.search(r"distance:\s*(\d+)", sim_out)
        if d:
            distance = int(d.group(1))
    except Exception as exc:
        logger.debug("radiff2 similarity failed: %s", exc)

    if ctx:
        await ctx.info(f"   Similarity score: {similarity:.3f}")
        await ctx.report_progress(15, 100)

    # Quick bail-out for identical binaries. The similarity score is rounded, so
    # only equal bytes count.
    identical = _files_identical(validated_old, validated_new)
    if identical is None:
        identical = similarity >= 1.0 and not distance
    if identical:
        return success(
            {
                "similarity": similarity,
                "patch_verdict": "IDENTICAL",
                "vulnerability_candidates": [],
                "top_vuln": None,
                "changed_functions": [],
                "function_changes": [],
                "dangerous_api_changes": {},
                "next_steps": ["Binaries are identical — no patch to analyse."],
            }
        )

    # ── Step 2: Enumerate changed functions ─────────────────────────────────
    try:
        diff_cmd = _code_diff_command(validated_old, validated_new)
        diff_out, _ = await execute_subprocess_async(
            diff_cmd, max_output_size=10_000_000, timeout=min(timeout, 120)
        )
    except Exception as exc:
        return failure("DIFF_ERROR", f"radiff2 failed: {exc}")

    rows = _parse_code_diff(diff_out)
    if not rows:
        return failure(
            "DIFF_ERROR",
            "radiff2 compared no functions although the files differ",
            hint="The files may not be executables radare2 can analyze.",
        )

    if ctx:
        await ctx.report_progress(30, 100)

    changes, byte_level = await _classify_code_diff(validated_old, validated_new, rows, timeout)

    # Least similar first; functions without a partner last (nothing to compare)
    paired_changes = sorted(
        (c for c in changes if c["type"] == "code_change"), key=lambda c: c["match_ratio"]
    )
    unpaired_changes = [
        c for c in changes if c["type"] == "unpaired_function" and ".imp." not in c["function"]
    ]
    all_changed = paired_changes + unpaired_changes
    changed_funcs = all_changed[:top_functions]
    paired_rows = [row for row in rows if row["addr_b"] is not None]
    call_targets = (
        {row["addr_a"]: f"F{row['addr_b']:x}" for row in paired_rows},
        {row["addr_b"]: f"F{row['addr_b']:x}" for row in paired_rows},
    )

    if ctx:
        await ctx.info(f"   Found {len(all_changed)} changed functions")
        await ctx.report_progress(40, 100)

    # ── Step 3: Detect dangerous API changes ────────────────────────────────
    async def _get_imports(path: str) -> set[str]:
        # Primary: radare2 'ii' command (reliable cross-platform)
        try:
            out, _ = await _execute_r2_command(
                Path(path),
                ["ii"],
                analysis_level="",
                max_output_size=1_000_000,
                base_timeout=30,
            )
            names = _dangerous_imports(out)
            if names:
                return names
        except Exception as exc:
            logger.debug("r2 import extraction failed for %s: %s", path, exc)

        # Fallback: rabin2 -i CLI
        try:
            out, _ = await execute_subprocess_async(
                ["rabin2", "-i", path], max_output_size=1_000_000, timeout=30
            )
            return _dangerous_imports(out)
        except Exception as exc:
            logger.debug("rabin2 import extraction failed for %s: %s", path, exc)
            return set()

    imports_old, imports_new = await asyncio.gather(
        _get_imports(str(validated_old)),
        _get_imports(str(validated_new)),
    )

    removed_apis = imports_old - imports_new
    added_apis = imports_new - imports_old

    dangerous_api_changes: dict[str, Any] = {
        "evidence_scope": "whole_binary_imports",
        "removed_dangerous_apis": list(removed_apis),
        "added_dangerous_apis": list(added_apis),
        "safe_replacements": {
            api: _SAFE_REPLACEMENTS.get(api, "safer alternative")
            for api in removed_apis
            if api in _SAFE_REPLACEMENTS
        },
    }

    if ctx:
        await ctx.report_progress(50, 100)

    # ── Step 4: Per-function analysis + pattern matching ────────────────────
    all_candidates: list[dict[str, Any]] = []
    analyzed_functions: list[dict[str, Any]] = []

    if auto_infer_vuln:
        for idx, func in enumerate(changed_funcs):
            func_name = func["function"]
            paired = func["type"] == "code_change"

            if ctx:
                await ctx.info(f"   Analysing function {idx + 1}/{len(changed_funcs)}: {func_name}")

            # Block counts for both versions. An unpaired function exists on one
            # side only, and its address means something else in the other file.
            size_delta = block_delta = 0
            meta_old: dict[str, Any] = {"nbbs": None}
            meta_new: dict[str, Any] = {"nbbs": None}
            if paired:
                meta_old, meta_new = await asyncio.gather(
                    _get_function_metadata(str(validated_old), func["address_a"], 30),
                    _get_function_metadata(str(validated_new), func["address_b"], 30),
                )
                size_delta = func["size_b"] - func["size_a"]
                block_delta = meta_new["nbbs"] - meta_old["nbbs"]

            # Get disassembly diff for this function
            disasm_diff = await _get_disasm_diff(
                func_name,
                str(validated_old),
                str(validated_new),
                timeout=30,
                change=func,
                targets=call_targets,
            )

            # Call semantic explain_patch for human-readable insights
            semantic_explanation = None
            diff_snippet = None
            try:
                explain_res = await explain_patch(
                    str(validated_old),
                    str(validated_new),
                    function_name=func_name,
                    ctx=None,
                )
                if explain_res.status == "success" and isinstance(explain_res.data, dict):
                    explanations = explain_res.data.get("explanations", [])
                    if explanations:
                        semantic_explanation = explanations[0].get("explanation")
                        diff_snippet = explanations[0].get("diff_snippet")
            except Exception as exc:
                logger.debug("explain_patch failed for %s: %s", func_name, exc)

            # Match security patterns
            pattern_matches = _match_patterns(disasm_diff, func_name, size_delta, block_delta)

            func_analysis: dict[str, Any] = {
                "function": func_name,
                "change_type": func["type"],
                "addr_old": func["address_a"],
                "addr_new": func["address_b"],
                "diff_available": bool(disasm_diff),
                "size_old": func["size_a"],
                "size_new": func["size_b"],
                "size_delta": size_delta,
                "block_count_old": meta_old["nbbs"],
                "block_count_new": meta_new["nbbs"],
                "block_delta": block_delta,
                "pattern_matches": pattern_matches,
                "top_pattern": pattern_matches[0] if pattern_matches else None,
                "semantic_explanation": semantic_explanation,
                "diff_snippet": diff_snippet,
            }
            analyzed_functions.append(func_analysis)
            all_candidates.extend(pattern_matches)

            progress = 50 + int(45 * (idx + 1) / max(len(changed_funcs), 1))
            if ctx:
                await ctx.report_progress(progress, 100)

    # Remove API-removal candidates from imports (add them as simple candidates)
    for api in removed_apis:
        all_candidates.append(
            {
                "pattern": "safe_api_migration",
                "description": f"Dangerous API '{api}' removed in patch",
                "vuln_class": "Buffer Overflow / Command Injection",
                "cwe_id": "CWE-120",
                "severity": "critical",
                "severity_score": 4,
                "confidence": "high",
                "matched_indicators": [api],
                "indicator_score": 3,
                "function": "imports",
                "evidence_source": "whole_binary_imports",
                "size_change": 0,
                "block_count_change": 0,
                "exploitation_hint": (
                    f"Old binary uses {api}. "
                    f"Replace with: {_SAFE_REPLACEMENTS.get(api, 'safer variant')}. "
                    "Supply oversized input to overflow adjacent memory."
                ),
            }
        )

    # Sort all candidates by severity + confidence
    all_candidates.sort(key=lambda c: (c["severity_score"], c["indicator_score"]), reverse=True)

    # Deduplicate by pattern+function
    seen_candidates: set[tuple[str, str]] = set()
    unique_candidates: list[dict[str, Any]] = []
    for cand in all_candidates:
        key = (cand["pattern"], cand["function"])
        if key not in seen_candidates:
            seen_candidates.add(key)
            unique_candidates.append(cand)

    # ── Step 5: Determine patch verdict ─────────────────────────────────────
    critical_count = sum(1 for c in unique_candidates if c["severity"] == "critical")
    high_count = sum(1 for c in unique_candidates if c["severity"] == "high")

    if critical_count >= 1 or removed_apis:
        patch_verdict = "SECURITY_PATCH"
    elif high_count >= 2:
        patch_verdict = "SECURITY_HARDENING"
    elif unique_candidates:
        patch_verdict = "POSSIBLE_SECURITY_FIX"
    elif not auto_infer_vuln:
        patch_verdict = "NOT_ASSESSED"
    elif not any(f["diff_available"] for f in analyzed_functions):
        patch_verdict = "UNDETERMINED"
    else:
        patch_verdict = "FEATURE_UPDATE_OR_REFACTOR"

    # ── Next steps ──────────────────────────────────────────────────────────
    next_steps: list[str] = []
    if patch_verdict == "SECURITY_PATCH":
        next_steps.append(
            "[CRITICAL] Security patch detected. The old binary is likely exploitable. "
            "Run vulnerability_hunter() on the old binary to confirm."
        )
    if unique_candidates:
        top = unique_candidates[0]
        next_steps.append(
            f"[HIGH] Top candidate: {top['vuln_class']} ({top['cwe_id']}) in "
            f"function '{top['function']}'. "
            f"Exploitation hint: {top['exploitation_hint'][:120]}..."
        )
    if removed_apis:
        next_steps.append(
            f"[HIGH] Removed dangerous APIs: {', '.join(removed_apis)}. "
            "These functions in the OLD binary are primary exploit targets."
        )
    if patch_verdict == "NOT_ASSESSED":
        next_steps.append(
            "[INFO] auto_infer_vuln=False: changed functions are listed, not assessed."
        )
    elif patch_verdict == "UNDETERMINED":
        next_steps.append(
            "[WARNING] No changed code could be inspected; this is not evidence that the "
            "patch is harmless. Compare the binaries manually."
        )
    next_steps.append(
        "[INFO] Run run_fuzzing_campaign() on the OLD binary with seeds crafted for "
        "the identified vulnerability class to find a working crash."
    )

    if ctx:
        await ctx.report_progress(100, 100)
        await ctx.info(
            f"✅ Analysis complete — {patch_verdict}, "
            f"{len(unique_candidates)} vulnerability candidates"
        )

    return success(
        {
            "similarity": round(similarity, 4),
            "patch_verdict": patch_verdict,
            "vulnerability_candidates": unique_candidates[:20],
            "top_vuln": unique_candidates[0] if unique_candidates else None,
            "changed_functions": analyzed_functions,
            "function_changes": all_changed[:100],
            "dangerous_api_changes": dangerous_api_changes,
            "statistics": {
                "functions_changed": len(all_changed),
                "byte_level_differences": len(byte_level),
                "functions_analysed": len(analyzed_functions),
                "candidates_found": len(unique_candidates),
                "critical_candidates": critical_count,
                "high_candidates": high_count,
            },
            "next_steps": next_steps,
        }
    )
