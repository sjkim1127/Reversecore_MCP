"""FastMCP Tool Endpoints for Automated C/C++ CVE Hunting & Exploitability."""

from __future__ import annotations

from typing import Any

from reversecore_mcp.core.error_handling import handle_tool_errors
from reversecore_mcp.core.result import ToolResult
from reversecore_mcp.tools.cve_hunter.asan_crash_triager import triage_crash_impl
from reversecore_mcp.tools.cve_hunter.cve_hunt_pipeline import hunt_cve_pipeline_impl
from reversecore_mcp.tools.cve_hunter.harness_synthesizer import (
    synthesize_fuzz_harness_impl,
)
from reversecore_mcp.tools.cve_hunter.hybrid_fuzz_orchestrator import (
    run_hybrid_fuzz_impl,
)
from reversecore_mcp.tools.cve_hunter.poc_minimizer import minimize_poc_impl


@handle_tool_errors
async def cve_synthesize_harness(
    header_or_binary_path: str,
    sample_file_path: str | None = None,
    target_function: str | None = None,
    timeout: int | None = None,
) -> ToolResult:
    """Synthesize LibFuzzer/AFL++ C/C++ test harness and format dictionary (.dict) for target parser.

    Analyzes target headers, exports, and sample files to extract candidate parser functions,
    magic byte signatures, and generate ready-to-compile LLVMFuzzerTestOneInput harness code.

    Args:
        header_or_binary_path: Path to target header (.h), source (.c/.cpp), or binary.
        sample_file_path: Optional path to a valid sample file to extract dictionary tokens.
        target_function: Optional target function name to fuzz.
        timeout: Maximum execution timeout in seconds.

    Returns:
        ToolResult with synthesized harness code and dictionary content. ``signature_source``
        is "declaration" when the call follows the target's declared parameters and
        "assumed_default" when it is a guess; ``warnings`` says what to check.
    """
    return await synthesize_fuzz_harness_impl(
        header_or_binary_path=header_or_binary_path,
        sample_file_path=sample_file_path,
        target_function=target_function,
        timeout=timeout,
    )


@handle_tool_errors
async def cve_fuzz_target(
    target_binary_path: str,
    corpus_dir: str | None = None,
    dictionary_path: str | None = None,
    max_total_time_seconds: int = 20,
    enable_angr_concolic: bool = True,
    timeout: int | None = None,
) -> ToolResult:
    """Execute hybrid fuzzing campaign with Sanitizer tracking and angr concolic seed solver.

    Before fuzzing, angr symbolic execution (time-limited, in its own process) tries to solve
    magic byte constraints for extra seeds. ASan, UBSan and libFuzzer (deadly signal, timeout,
    out-of-memory) findings are triaged; crash artifacts are never deleted.

    Args:
        target_binary_path: Path to compiled fuzzer binary in workspace.
        corpus_dir: Optional directory with seed testcases.
        dictionary_path: Optional path to AFL++ dictionary file (.dict).
        max_total_time_seconds: Max fuzzing duration in seconds (default: 20s).
        enable_angr_concolic: Whether to trigger angr symbolic solving when stalled.
        timeout: Maximum execution timeout in seconds.

    Returns:
        ToolResult with fuzzing statistics, crash count, triaged crash summaries,
        ``concolic_solving`` status and ``unlinked_diagnostics`` (UBSan reports that no crash
        input accounts for).
    """
    return await run_hybrid_fuzz_impl(
        target_binary_path=target_binary_path,
        corpus_dir=corpus_dir,
        dictionary_path=dictionary_path,
        max_total_time_seconds=max_total_time_seconds,
        enable_angr_concolic=enable_angr_concolic,
        timeout=timeout,
    )


@handle_tool_errors
async def cve_triage_crash(
    crash_log_or_text: str,
    timeout: int | None = None,
) -> ToolResult:
    """Triage AddressSanitizer/UBSan/libFuzzer crash log; CWE and CVSS v3.1 when mapped.

    Extracts bug class (heap-buffer-overflow, UAF, double-free), faulting PC, memory access type,
    allocation/free/crash callstacks, and calculates CVSS score and vector.

    UBSan ``runtime error`` diagnostics and libFuzzer findings are recognized but carry no
    CWE or CVSS rating.

    Args:
        crash_log_or_text: Raw ASan/UBSan/libFuzzer log text or path to crash log file.
        timeout: Maximum execution timeout in seconds.

    Returns:
        ToolResult with structured crash diagnostics, CWE mapping, and CVSS v3.1 score.
    """
    return await triage_crash_impl(
        crash_log_or_text=crash_log_or_text,
        timeout=timeout,
    )


@handle_tool_errors
async def cve_minimize_poc(
    binary_path: str,
    crash_input_path: str,
    target_function: str | None = None,
    timeout: int | None = None,
) -> ToolResult:
    """Minimize crash testcase payload via delta-debugging and generate standalone PoC scripts.

    Bsects crash input to find the smallest reproducible byte sequence, and generates
    standalone Python (subprocess/pwntools) and C reproduction code.

    Args:
        binary_path: Path to target binary in workspace.
        crash_input_path: Path to crash-inducing input file.
        target_function: Optional target parser function name.
        timeout: Maximum execution timeout in seconds.

    Returns:
        ToolResult with minimized payload bytes and standalone PoC scripts, or
        CRASH_NOT_REPRODUCED when the input does not crash the target.
    """
    return await minimize_poc_impl(
        binary_path=binary_path,
        crash_input_path=crash_input_path,
        target_function=target_function,
        timeout=timeout,
    )


@handle_tool_errors
async def hunt_cve_vulnerabilities(
    target_path: str,
    sample_file_path: str | None = None,
    options: dict[str, Any] | None = None,
    timeout: int | None = None,
) -> ToolResult:
    """Run one-click CVE hunting against a compiled LibFuzzer target executable.

    This pipeline does not compile source or header files. Generate and compile a harness for
    those targets separately, then pass the resulting executable here.

    Performs end-to-end vulnerability discovery:
    1. Hybrid fuzzing and angr concolic branch solving
    2. ASan crash triage, CWE mapping, and CVSS v3.1 scoring
    3. Testcase minimization and standalone PoC generation
    4. Vendor-ready Security Advisory Markdown report draft

    Args:
        target_path: Path to a compiled LibFuzzer executable. Generate and compile a harness for
            source or header targets before passing the executable to this pipeline.
        sample_file_path: Optional path to a valid sample file.
        options: Optional configuration dictionary (e.g. fuzz_duration, target_function).
        timeout: Maximum execution timeout in seconds.

    Returns:
        ToolResult with CVE findings, triaged crashes, PoCs, and an advisory report. Successful
        fuzzing results include the executed path in ``fuzzed_executable``; it is null when no
        fuzzing run succeeded.
    """
    return await hunt_cve_pipeline_impl(
        target_path_str=target_path,
        sample_file_path=sample_file_path,
        options=options,
        timeout=timeout,
    )
