"""
Semantic Patch Explainer: Analyzes differences between binaries to explain security patches.
"""

import difflib
import re
from typing import Any

__all__ = ["explain_patch", "_generate_explanation", "_generate_diff_snippet"]

from fastmcp import Context

from reversecore_mcp.core import json_utils as json
from reversecore_mcp.core.decorators import log_execution
from reversecore_mcp.core.error_handling import handle_tool_errors
from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.metrics import track_metrics
from reversecore_mcp.core.result import ToolResult, failure, success
from reversecore_mcp.core.security import validate_file_path
from reversecore_mcp.tools.analysis.diff_tools import diff_binaries
from reversecore_mcp.tools.radare2.r2ghidra_tools import r2_decompile

logger = get_logger(__name__)

# Page size that returns every change of a diff at once
_ALL_CHANGES = 1_000_000
# Decompiling is slow, so only the first changed functions are explained
_MAX_EXPLAINED = 3


# Note: PatchExplainerPlugin has been removed.
# The explain_patch tool is now registered via CommonToolsPlugin in common/__init__.py.


@log_execution(tool_name="explain_patch")
@track_metrics("explain_patch")
@handle_tool_errors
async def explain_patch(
    file_path_a: str,
    file_path_b: str,
    function_name: str | None = None,
    ctx: Context | None = None,
) -> ToolResult:
    """
    Analyze differences between two binaries and explain changes in natural language.

    This tool combines binary diffing with decompilation to help understand security patches.
    It identifies changed functions, decompiles them, and uses heuristics to explain
    the nature of the changes (e.g., "Added bounds check", "Replaced unsafe API").

    Args:
        file_path_a: Path to the original binary (e.g., vulnerable version).
        file_path_b: Path to the modified binary (e.g., patched version).
        function_name: Optional specific function to analyze. If None, analyzes top changes.
        ctx: FastMCP Context (auto-injected).

    Returns:
        ToolResult containing the explanation report: ``explanations`` for
        functions present in both binaries, ``unpaired_functions`` (in one binary
        only, not compared) and ``byte_level_differences`` from the diff. An
        error is returned if no changed function could be decompiled.
    """
    path_a = validate_file_path(file_path_a)
    path_b = validate_file_path(file_path_b)

    if ctx:
        await ctx.info(f"🔍 Analyzing patch: {path_a.name} -> {path_b.name}")

    # 1. Diff Binaries
    if ctx:
        await ctx.info("📊 Diffing binaries to find changed functions...")

    diff_result = await diff_binaries(
        str(path_a), str(path_b), function_name=function_name, page_size=_ALL_CHANGES
    )

    if diff_result.status != "success":
        return failure(
            error_code="DIFF_FAILED",
            message=f"Binary diff failed: {diff_result.message}",
        )

    diff_data = (
        json.loads(diff_result.data) if isinstance(diff_result.data, str) else diff_result.data
    )
    diff_data = diff_data or {}
    changes = diff_data.get("changes") or []
    byte_level = diff_data.get("byte_level_differences") or []
    # The listed differences are capped; the summary holds the full count
    byte_level_count = (diff_data.get("summary") or {}).get(
        "byte_level_differences", len(byte_level)
    )

    # A change has one address per binary: each version is decompiled at its own
    paired: list[dict[str, Any]] = []
    unpaired: list[dict[str, Any]] = []
    seen = set()
    for change in changes:
        address = change.get("address")
        key = (address, change.get("address_a"), change.get("address_b"))
        if not address or key in seen:
            continue
        seen.add(key)
        if change.get("type") == "unpaired_function":
            unpaired.append(
                {
                    "function": change.get("function"),
                    "address": address,
                    "description": change.get("description"),
                }
            )
        elif change.get("address_a") and change.get("address_b"):
            paired.append(change)

    notes: list[str] = []
    if unpaired:
        notes.append(f"{len(unpaired)} function(s) exist in only one binary and were not compared.")
    if byte_level_count:
        notes.append(
            f"{byte_level_count} function(s) differ in address-encoding bytes only; "
            "a retargeted data reference cannot be ruled out."
        )
    if diff_data.get("output_truncated"):
        notes.append("The diff output was truncated, so the list of changes is incomplete.")

    if not paired:
        if not changes:
            headline = (
                "No instruction changes detected."
                if byte_level_count
                else "No significant code changes detected."
            )
        elif unpaired:
            headline = "No function present in both binaries changed."
        else:
            headline = "No changed functions identified to analyze."
        return success(
            {
                "summary": " ".join([headline, *notes]),
                "changes": [],
                "unpaired_functions": unpaired,
                "byte_level_differences": byte_level,
            }
        )

    explanations: list[dict[str, Any]] = []

    for change in paired[:_MAX_EXPLAINED]:
        address_a, address_b = change["address_a"], change["address_b"]
        func = function_name or change.get("function") or address_b
        entry: dict[str, Any] = {"function": func, "address_a": address_a, "address_b": address_b}
        explanations.append(entry)

        if ctx:
            await ctx.info(f"🧠 Analyzing function: {func}...")

        # 2. Decompile both versions
        res_a = await r2_decompile(str(path_a), address_a)
        code_a = (
            res_a.data.get("pseudo_c", "")
            if res_a.status == "success" and isinstance(res_a.data, dict)
            else ""
        )

        res_b = await r2_decompile(str(path_b), address_b)
        code_b = (
            res_b.data.get("pseudo_c", "")
            if res_b.status == "success" and isinstance(res_b.data, dict)
            else ""
        )

        if not code_a or not code_b:
            entry["error"] = "Failed to decompile one or both versions."
            continue

        # 3. Compare and Explain
        explanation = _generate_explanation(code_a, code_b)
        entry["explanation"] = explanation
        entry["structured_signals"] = _build_structured_patch_signals(explanation, str(func))
        entry["diff_snippet"] = _generate_diff_snippet(code_a, code_b)

    explained = sum(1 for entry in explanations if "explanation" in entry)
    if not explained:
        return failure(
            "DECOMPILATION_FAILED",
            f"None of the {len(explanations)} changed function(s) could be decompiled "
            "in both binaries.",
            hint="Compare them with Radare2_disassemble_function instead.",
            explanations=explanations,
        )

    if explained == len(explanations):
        headline = f"Analyzed {explained} function(s)."
    else:
        headline = (
            f"Analyzed {explained} of {len(explanations)} function(s); "
            "the others could not be decompiled."
        )
    if len(paired) > _MAX_EXPLAINED:
        notes.insert(
            0,
            f"{len(paired) - _MAX_EXPLAINED} more changed function(s) were not analyzed; "
            "pass function_name to explain one.",
        )

    return success(
        {
            "summary": " ".join([headline, *notes]),
            "explanations": explanations,
            "unpaired_functions": unpaired,
            "byte_level_differences": byte_level,
        }
    )


def _count_calls(code: str, name: str) -> int:
    """Count uses of the function ``name``, including its fortified ``__name_chk`` form."""
    pattern = rf"(?<![A-Za-z0-9_])_{{0,2}}{name}(?:_chk)?(?![A-Za-z0-9_])"
    return len(re.findall(pattern, code))


def _generate_explanation(code_a: str, code_b: str) -> dict:
    """
    Heuristically explain changes between two code snippets.
    """
    explanation: dict[str, Any] = {"summary": "Code structure changed.", "details": []}

    # Normalize code (remove whitespace changes)
    lines_a = [line.strip() for line in code_a.splitlines() if line.strip()]
    lines_b = [line.strip() for line in code_b.splitlines() if line.strip()]

    # 1. Check for Added Conditions (Security Checks)
    # Heuristic: More 'if' statements in B than A, or an existing condition
    # gains a lower-bound check such as `param < 0`.
    if_count_a = sum(1 for line in lines_a if line.startswith("if"))
    if_count_b = sum(1 for line in lines_b if line.startswith("if"))
    added_lower_bound_checks = _find_added_lower_bound_checks(lines_a, lines_b)

    if if_count_b > if_count_a or added_lower_bound_checks:
        explanation["details"].append(
            "🛡️ **Added Security Check**: New conditional logic detected (likely bounds check or validation)."
        )
        explanation["summary"] = "Security checks were added."
        if added_lower_bound_checks:
            explanation["details"].append(
                "🧱 **Added Lower-Bound Check**: Patched code rejects negative index/offset values before memory access."
            )
            explanation["added_lower_bound_checks"] = added_lower_bound_checks

    # 2. Check for API Replacements
    # Common safe replacements
    replacements = [
        ("strcpy", "strncpy", "Replaced unsafe string copy with bounded copy."),
        ("sprintf", "snprintf", "Replaced unsafe format string with bounded version."),
        ("gets", "fgets", "Replaced dangerous input function."),
        ("memcpy", "memcpy_s", "Replaced memory copy with secure version."),
    ]

    code_a_str = " ".join(lines_a)
    code_b_str = " ".join(lines_b)

    for old, new, msg in replacements:
        # Whole names only ("gets" is not "fgets"), and calls must have moved
        if _count_calls(code_a_str, old) > _count_calls(code_b_str, old) and _count_calls(
            code_b_str, new
        ) > _count_calls(code_a_str, new):
            explanation["details"].append(f"🔄 **API Hardening**: {msg} (`{old}` -> `{new}`)")
            explanation["summary"] = "Unsafe APIs were replaced."

    # 3. Check for Integer Overflow Checks
    # Look for patterns like (a > MAX - b) or specific constants
    if "MAX" in code_b_str and "MAX" not in code_a_str:
        explanation["details"].append(
            "🔢 **Integer Overflow Check**: Potential overflow check added using MAX constants."
        )

    # 4. Check for Logic Removal
    if len(lines_b) < len(lines_a) * 0.8:
        explanation["details"].append(
            "✂️ **Logic Removal**: Significant portion of code was removed (dead code or feature removal)."
        )

    if not explanation["details"]:
        explanation["details"].append("ℹ️ Logic modified without obvious security patterns.")

    return explanation


def _build_structured_patch_signals(
    explanation: dict[str, Any], function: str | None = None
) -> list[dict[str, Any]]:
    """Convert patch explanations into mergeable security signals."""
    signals: list[dict[str, Any]] = []
    added_checks = explanation.get("added_lower_bound_checks", [])
    if added_checks:
        signals.append(
            {
                "source": "explain_patch",
                "evidence_type": "patch",
                "signal_id": "RCMCP-PATCH-LOWER-BOUND-ADDED",
                "vulnerability_class": "out_of_bounds_access",
                "patch_security_signal": "lower_bound_check_added",
                "function": function,
                "added_checks": added_checks,
                "confidence": "high",
                "verification_status": "patch_confirmed",
            }
        )
    return signals


def _find_added_lower_bound_checks(lines_a: list[str], lines_b: list[str]) -> list[str]:
    """Find newly added negative lower-bound checks in patched pseudo-C."""
    lower_bound_pattern = re.compile(
        r"\b([A-Za-z_][A-Za-z0-9_]*)\s*<\s*0\b|0\s*>\s*([A-Za-z_][A-Za-z0-9_]*)\b"
    )
    cond_pattern = re.compile(r"\b(?:if|while)\b")

    checks_a = {
        match.group(0)
        for line in lines_a
        if cond_pattern.search(line)
        for match in lower_bound_pattern.finditer(line)
    }
    checks_b = {
        match.group(0)
        for line in lines_b
        if cond_pattern.search(line)
        for match in lower_bound_pattern.finditer(line)
    }
    return sorted(checks_b - checks_a)


def _generate_diff_snippet(code_a: str, code_b: str, context: int = 3) -> str:
    """Generate a unified diff snippet."""
    a_lines = code_a.splitlines()
    b_lines = code_b.splitlines()

    diff = difflib.unified_diff(
        a_lines, b_lines, fromfile="Original", tofile="Patched", n=context, lineterm=""
    )

    # Convert generator to string, limit length
    diff_text = "\n".join(list(diff)[:50])  # Limit to 50 lines
    return diff_text
