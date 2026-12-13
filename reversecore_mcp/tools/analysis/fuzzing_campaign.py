"""Fuzzing Campaign Orchestrator.

Connects AFL++ execution → crash collection → triage_crash into a single
automated pipeline. Runs AFL++ asynchronously, monitors for crashes in
real-time, deduplicates by crash signature, and returns exploitability
assessments for each unique crash.

This bridges the gap between harness generation (generate_fuzzing_harness)
and crash analysis (triage_crash) — previously these had to be done manually.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
import shutil
import subprocess  # nosec B404
import tempfile
import time
from pathlib import Path
from typing import Any

from fastmcp import Context

from reversecore_mcp.core.config import get_config
from reversecore_mcp.core.decorators import log_execution
from reversecore_mcp.core.error_handling import handle_tool_errors
from reversecore_mcp.core.exceptions import (
    ExecutionTimeoutError,
    ToolNotFoundError,
    ValidationError,
)
from reversecore_mcp.core.execution import (
    execute_subprocess_async,
    prepare_sandbox_access,
)
from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.metrics import track_metrics
from reversecore_mcp.core.result import ToolResult, failure, success
from reversecore_mcp.core.security import validate_directory_path, validate_file_path

logger = get_logger(__name__)
DEFAULT_TIMEOUT = get_config().default_tool_timeout

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_EXPLOITABILITY_SCORE: dict[str, int] = {
    "CONFIRMED": 100,
    "LIKELY": 75,
    "POSSIBLE": 50,
    "UNLIKELY": 25,
    "UNKNOWN": 0,
}


def _afl_available() -> bool:
    """Return True if afl-fuzz is on PATH."""
    return shutil.which("afl-fuzz") is not None


def _asan_available() -> bool:
    """Return True if clang with ASAN is available."""
    return shutil.which("clang") is not None or shutil.which("gcc") is not None


def _validate_afl_extra_args(extra_args: list[str]) -> None:
    """Reject options that override managed paths or resource limits."""
    forbidden = {"-i", "--input", "-o", "--output", "-f", "--file", "--", "-m"}
    for arg in extra_args:
        option = arg.split("=", 1)[0]
        # Short options can carry their value attached, e.g. "-o/tmp/out"
        if option in forbidden or arg.startswith(("-i", "-o", "-f", "-m")):
            raise ValueError(f"AFL option '{option}' is managed by Reversecore_MCP")


def _crash_signature(crash_path: Path, chunk_size: int = 65536) -> str:
    """Compute a streaming SHA-256 content signature for crash input deduplication.

    Streams the complete file in fixed-size chunks so large crash inputs do not need
    to be loaded into memory all at once. This avoids erroneously collapsing crashes
    that share an initial prefix (e.g. >=4 KiB) but differ in subsequent bytes.

    Args:
        crash_path: Path to the crash input file.
        chunk_size: Size of chunks to read per iteration (default 64 KiB).

    Returns:
        Hex-encoded SHA-256 digest of the entire file, or the file name if reading fails.
    """
    try:
        hasher = hashlib.sha256()
        with crash_path.open("rb") as f:
            while chunk := f.read(chunk_size):
                hasher.update(chunk)
        return hasher.hexdigest()
    except OSError:
        return crash_path.name


def _collect_crashes(output_dir: Path, max_crashes: int = 50) -> list[Path]:
    """Collect unique crash files from an AFL++ output directory.

    Args:
        output_dir: AFL++ output directory (contains crashes/ subdirectory).
        max_crashes: Maximum number of unique crashes to return.

    Returns:
        List of paths to unique crash input files, newest first.
    """
    crashes_dir = output_dir / "default" / "crashes"
    if not crashes_dir.exists():
        # Try flat structure
        crashes_dir = output_dir / "crashes"
    if not crashes_dir.exists():
        return []

    crash_files = [
        f for f in crashes_dir.iterdir() if f.is_file() and not f.name.startswith("README")
    ]
    crash_files.sort(key=lambda p: p.stat().st_mtime, reverse=True)

    # Deduplicate by content signature
    seen: set[str] = set()
    unique: list[Path] = []
    for cf in crash_files:
        sig = _crash_signature(cf)
        if sig not in seen:
            seen.add(sig)
            unique.append(cf)
            if len(unique) >= max_crashes:
                break

    return unique


async def _run_afl(
    binary_path: Path,
    seed_dir: Path,
    output_dir: Path,
    timeout_secs: int,
    extra_args: list[str],
) -> tuple[int, str]:
    """Run afl-fuzz through the shared bounded and sandbox-aware executor.

    Args:
        binary_path: Path to the target binary.
        seed_dir: Directory containing initial seed corpus.
        output_dir: AFL++ output directory.
        timeout_secs: How long to run AFL++ in seconds.
        extra_args: Additional AFL++ CLI arguments.

    Returns:
        Tuple of (return_code, stderr_output).
    """
    config = get_config()
    memory_limit_mb: int | None = None
    if config.sandbox_enabled:
        match = re.fullmatch(r"([1-9][0-9]*)([kKmMgG]?)", config.sandbox_memory_limit.strip())
        if not match:
            return -1, "Invalid sandbox memory limit; use a value such as 512m or 2g"
        amount = int(match.group(1))
        unit = match.group(2).lower()
        multiplier = {"": 1, "k": 1_000, "m": 1_000_000, "g": 1_000_000_000}[unit]
        memory_limit_mb = max(1, math.ceil(amount * multiplier / 1_000_000))

    cmd = [
        "afl-fuzz",
        "-i",
        str(seed_dir),
        "-o",
        str(output_dir),
        "-t",
        "5000",  # Per-run timeout: 5s
        *extra_args,
    ]
    if memory_limit_mb is not None:
        # Keep AFL's per-target memory limit aligned with the sandbox cgroup;
        # user-provided extra_args cannot replace this managed option.
        cmd.extend(["-m", str(memory_limit_mb)])
    cmd.extend(["--"])
    if binary_path.name.endswith(".py"):
        cmd.extend(["python3", str(binary_path), "@@"])
    else:
        cmd.extend([str(binary_path), "@@"])

    logger.info("Starting AFL++ campaign: %s", " ".join(cmd))

    try:
        output, _ = await execute_subprocess_async(
            cmd,
            max_output_size=2_000_000,
            timeout=timeout_secs,
            capture_stderr=True,
            kill_process_group=True,
        )
        return 0, output
    except ExecutionTimeoutError:
        return 0, f"AFL++ ran for {timeout_secs}s then terminated"
    except ToolNotFoundError:
        return -1, "afl-fuzz not found in PATH"
    except subprocess.CalledProcessError as exc:
        return exc.returncode, str(exc.output or exc.stderr or "")
    except Exception as exc:
        return -1, str(exc)


async def _triage_crashes(
    binary_path: Path,
    crash_files: list[Path],
    use_stdin: bool,
    triage_timeout: int,
    ctx: Context | None,
) -> list[dict[str, Any]]:
    """Run triage_crash on each unique crash file.

    Args:
        binary_path: Binary being fuzzed.
        crash_files: List of unique crash input files.
        use_stdin: Pass crash as stdin (True) or argument (False).
        triage_timeout: Per-crash GDB timeout in seconds.
        ctx: Optional MCP context for streaming progress.

    Returns:
        List of triage result dicts, sorted by exploitability score.
    """
    from reversecore_mcp.tools.analysis.crash_triage import (
        normalize_crash_triage_result,
        triage_crash,
    )

    results: list[dict[str, Any]] = []

    for idx, crash_file in enumerate(crash_files):
        if ctx:
            await ctx.info(f"   Triaging crash {idx + 1}/{len(crash_files)}: {crash_file.name}")

        try:
            triage_result = await triage_crash(
                binary_path=str(binary_path),
                crash_file=str(crash_file),
                use_stdin=use_stdin,
                timeout=triage_timeout,
            )

            if triage_result.status == "success" and triage_result.data:
                data = triage_result.data
                normalized = normalize_crash_triage_result(data)
                exploitability = normalized["exploitability"]
                results.append(
                    {
                        "crash_file": crash_file.name,
                        "crash_signature": _crash_signature(crash_file),
                        "exploitability": exploitability,
                        "exploitability_score": _EXPLOITABILITY_SCORE.get(exploitability, 0),
                        "signal": data.get("signal"),
                        "crash_address": normalized["faulting_address"],
                        "backtrace": data.get("backtrace", [])[:5],
                        "is_exploitable": exploitability in ("CONFIRMED", "LIKELY"),
                        "triage_details": data,
                    }
                )
            else:
                results.append(
                    {
                        "crash_file": crash_file.name,
                        "crash_signature": _crash_signature(crash_file),
                        "exploitability": "UNKNOWN",
                        "exploitability_score": 0,
                        "signal": None,
                        "crash_address": None,
                        "backtrace": [],
                        "is_exploitable": False,
                        "triage_error": getattr(triage_result, "error", "triage failed"),
                    }
                )
        except Exception as exc:
            logger.warning("Triage failed for %s: %s", crash_file.name, exc)
            results.append(
                {
                    "crash_file": crash_file.name,
                    "crash_signature": _crash_signature(crash_file),
                    "exploitability": "UNKNOWN",
                    "exploitability_score": 0,
                    "signal": None,
                    "crash_address": None,
                    "backtrace": [],
                    "is_exploitable": False,
                    "triage_error": str(exc),
                }
            )

    # Sort: CONFIRMED → LIKELY → POSSIBLE → UNKNOWN
    results.sort(key=lambda r: r["exploitability_score"], reverse=True)
    return results


# ---------------------------------------------------------------------------
# MCP Tool
# ---------------------------------------------------------------------------


@log_execution(tool_name="run_fuzzing_campaign")
@track_metrics("run_fuzzing_campaign")
@handle_tool_errors
async def run_fuzzing_campaign(
    file_path: str,
    timeout_seconds: int = 300,
    seed_corpus: str | None = None,
    use_stdin: bool = True,
    max_crashes_to_triage: int = 20,
    afl_extra_args: str = "",
    target_function_or_addr: str | None = None,
    fuzzer_type: str = "qiling",
    ctx: Context | None = None,
) -> ToolResult:
    """Run a real AFL++ fuzzing campaign and automatically triage all crashes.

    This tool bridges ``generate_fuzzing_harness`` and ``triage_crash`` into a
    complete, automated fuzzing pipeline:

    1. **Setup**: Creates a temporary seed corpus and output directory.
    2. **Fuzz**: Runs ``afl-fuzz`` for ``timeout_seconds``, sending inputs via
       ``@@`` file substitution or stdin depending on ``use_stdin``.
    3. **Collect**: Gathers all unique crash files from the AFL++ output
       directory, deduplicated by content signature.
    4. **Triage**: Runs ``triage_crash`` (GDB) on each unique crash to assess
       exploitability (CONFIRMED / LIKELY / POSSIBLE / UNLIKELY / UNKNOWN).
    5. **Report**: Returns a structured report with crash statistics, triage
       results sorted by severity, and actionable next steps.

    Prerequisites:
        - ``afl-fuzz`` must be installed and on PATH.
        - ``gdb`` must be installed for crash triage.
        - The target binary must accept file input via stdin or as ``@@``.

    Args:
        file_path: Workspace-relative or absolute path to the target binary.
        timeout_seconds: How long to run the fuzzer in seconds. Default: 300 (5 min).
            For meaningful coverage, use at least 3600 (1 hour) in production.
        seed_corpus: Optional path to a directory containing seed input files.
            If ``None``, a minimal corpus (empty file + single byte) is created.
        use_stdin: If ``True``, crash files are fed via stdin for triage.
            Set to ``False`` if the binary expects a file path as argv[1].
        max_crashes_to_triage: Maximum number of unique crashes to triage with GDB.
            Higher values give more coverage but take longer. Default: 20.
        afl_extra_args: Space-separated extra arguments for afl-fuzz (e.g.,
            ``"-D"`` for deterministic mode, ``"-p exploit"`` for exploit schedule).
        target_function_or_addr: If provided, automatically generates a fuzzing harness
            for this target function or address before fuzzing.
        fuzzer_type: The type of harness to generate (default: "qiling").
        ctx: Optional FastMCP context for streaming progress messages.

    Returns:
        ToolResult containing:
        - ``campaign_summary``: Statistics (duration, executions/sec, crashes found).
        - ``unique_crashes``: Total unique crash count after deduplication.
        - ``triaged_crashes``: List of crash triage results sorted by exploitability.
        - ``exploitable_count``: Number of CONFIRMED + LIKELY exploitable crashes.
        - ``top_crash``: The highest-severity crash with full triage details.
        - ``next_steps``: Researcher action items.
        - ``afl_output_dir``: Path to AFL++ output directory (preserved for inspection).

    Raises:
        ValidationError: If ``file_path`` or ``seed_corpus`` is invalid.

    Example:
        >>> result = await run_fuzzing_campaign(
        ...     "workspace/vuln_binary",
        ...     timeout_seconds=600,
        ...     max_crashes_to_triage=10,
        ... )
        >>> print(result.data["exploitable_count"])
        3
    """
    if not _afl_available():
        return failure(
            "DEPENDENCY_ERROR",
            "afl-fuzz not found in PATH. Install AFL++: apt-get install afl++ or brew install afl++",
            hint="AFL++ must be installed. See https://github.com/AFLplusplus/AFLplusplus",
        )

    validated_path = validate_file_path(file_path)

    # Automatically generate harness if target is provided
    harness_path = None
    if target_function_or_addr:
        from reversecore_mcp.tools.analysis.fuzz_tools import generate_fuzzing_harness

        if ctx:
            await ctx.info(f"⚙️ Generating {fuzzer_type} harness for {target_function_or_addr}...")
            await ctx.report_progress(1, 100)

        harness_res = generate_fuzzing_harness(
            file_path=str(validated_path),
            target_function_or_addr=target_function_or_addr,
            fuzzer_type=fuzzer_type,
            save_to_workspace=True,
        )
        if harness_res.status == "error":
            return harness_res

        harness_path = Path(harness_res.data["saved_path"])
        validated_path = harness_path

    if not harness_path and not os.access(validated_path, os.X_OK):
        return failure(
            "NOT_EXECUTABLE",
            f"Binary {validated_path.name} is not executable. Run: chmod +x {validated_path}",
        )

    # Parse extra args
    extra_args = afl_extra_args.split() if afl_extra_args.strip() else []
    try:
        _validate_afl_extra_args(extra_args)
    except ValueError as exc:
        return failure("INVALID_PARAMETER", str(exc))

    if ctx:
        await ctx.info(f"🚀 Fuzzing Campaign → {validated_path.name}")
        await ctx.info(
            f"   timeout={timeout_seconds}s, use_stdin={use_stdin}, "
            f"max_triage={max_crashes_to_triage}"
        )
        await ctx.report_progress(5, 100)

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

    with tempfile.TemporaryDirectory(prefix="rcmcp_afl_", dir=cache_dir) as tmp_root:
        tmp_path = Path(tmp_root)
        seed_dir = tmp_path / "seeds"
        output_dir = tmp_path / "output"
        seed_dir.mkdir()
        output_dir.mkdir()

        # ── Setup seed corpus ────────────────────────────────────────────────
        if seed_corpus:
            try:
                validated_seed = validate_directory_path(seed_corpus)
                seed_files = [
                    validate_file_path(str(candidate))
                    for candidate in validated_seed.iterdir()
                    if candidate.is_file()
                ]
            except ValidationError as exc:
                if exc.details.get("expected_type") != "directory":
                    raise
                validated_seed = validate_file_path(seed_corpus)
                seed_files = [validated_seed]

            if not seed_files:
                return failure(
                    "EMPTY_SEED_CORPUS",
                    f"Seed corpus contains no files: {validated_seed}",
                    hint="Provide a directory with at least one seed file or a single seed file.",
                )

            for seed_file in seed_files:
                shutil.copy(seed_file, seed_dir / seed_file.name)
        else:
            # Minimal default corpus
            (seed_dir / "empty").write_bytes(b"")
            (seed_dir / "one_byte").write_bytes(b"A")
            (seed_dir / "pattern").write_bytes(b"A" * 64)

        prepare_sandbox_access(tmp_path)
        prepare_sandbox_access(seed_dir)
        prepare_sandbox_access(output_dir)
        for seed_file in seed_dir.iterdir():
            prepare_sandbox_access(seed_file)

        if ctx:
            await ctx.info(f"📁 Seed corpus ready ({len(list(seed_dir.iterdir()))} files)")
            await ctx.info(f"⏱️  Running AFL++ for {timeout_seconds}s ...")
            await ctx.report_progress(10, 100)

        # ── Run AFL++ ────────────────────────────────────────────────────────
        start_time = time.monotonic()
        rc, afl_stderr = await _run_afl(
            binary_path=validated_path,
            seed_dir=seed_dir,
            output_dir=output_dir,
            timeout_secs=timeout_seconds,
            extra_args=extra_args,
        )
        elapsed = time.monotonic() - start_time

        if rc == -1:
            return failure(
                "AFL_LAUNCH_ERROR",
                f"AFL++ failed to start: {afl_stderr}",
                hint="Ensure afl-fuzz is installed and the binary is an ELF/PE executable.",
            )

        if ctx:
            await ctx.info(f"✅ AFL++ finished after {elapsed:.0f}s (exit code: {rc})")
            await ctx.report_progress(55, 100)

        # ── Collect unique crashes ───────────────────────────────────────────
        crash_files = _collect_crashes(output_dir, max_crashes=max_crashes_to_triage)
        unique_crash_count = len(crash_files)

        # Count total crashes in output (before dedup)
        all_crashes_dir = (
            (output_dir / "default" / "crashes")
            if (output_dir / "default" / "crashes").exists()
            else (output_dir / "crashes")
        )
        total_crash_count = (
            len(
                [
                    f
                    for f in all_crashes_dir.iterdir()
                    if f.is_file() and not f.name.startswith("README")
                ]
            )
            if all_crashes_dir.exists()
            else 0
        )

        if ctx:
            await ctx.info(
                f"💥 Found {total_crash_count} crashes ({unique_crash_count} unique after dedup)"
            )
            await ctx.report_progress(60, 100)

        # ── Parse AFL++ stats ────────────────────────────────────────────────
        afl_stats: dict[str, Any] = {
            "duration_seconds": round(elapsed, 1),
            "return_code": rc,
            "total_crashes": total_crash_count,
            "unique_crashes": unique_crash_count,
        }

        # Try to read AFL++ fuzzer_stats file
        stats_file = output_dir / "default" / "fuzzer_stats"
        if stats_file.exists():
            try:
                for line in stats_file.read_text().splitlines():
                    if ":" in line:
                        key, _, val = line.partition(":")
                        afl_stats[key.strip()] = val.strip()
            except OSError:
                pass

        # ── Triage crashes ───────────────────────────────────────────────────
        triaged: list[dict[str, Any]] = []
        if crash_files:
            if ctx:
                await ctx.info(f"🔬 Triaging {len(crash_files)} unique crashes with GDB ...")
                await ctx.report_progress(65, 100)

            triaged = await _triage_crashes(
                binary_path=validated_path,
                crash_files=crash_files,
                use_stdin=use_stdin,
                triage_timeout=60,
                ctx=ctx,
            )

        exploitable_count = sum(1 for t in triaged if t.get("is_exploitable"))
        confirmed_count = sum(1 for t in triaged if t.get("exploitability") == "CONFIRMED")

        if ctx:
            await ctx.info(
                f"📊 Triage complete: {exploitable_count} exploitable ({confirmed_count} CONFIRMED)"
            )
            await ctx.report_progress(95, 100)

        # ── Build next steps ─────────────────────────────────────────────────
        next_steps: list[str] = []
        if confirmed_count:
            next_steps.append(
                f"[CRITICAL] {confirmed_count} CONFIRMED exploitable crashes. "
                "Run generate_poc_exploit() on the top crash to get a pwntools script."
            )
        if exploitable_count and not confirmed_count:
            next_steps.append(
                f"[HIGH] {exploitable_count} LIKELY exploitable crashes. "
                "Run build_rop_chain() to attempt automatic chain construction."
            )
        if unique_crash_count == 0:
            next_steps.append(
                "[INFO] No crashes found. Try: increase timeout, use better seed corpus, "
                "or compile with -fsanitize=address for better crash detection."
            )
        if unique_crash_count > 0 and exploitable_count == 0:
            next_steps.append(
                "[MEDIUM] Crashes found but not exploitable per GDB. "
                "Crashes may be DoS-level bugs. Inspect triage_details for signals."
            )
        next_steps.append(
            "[INFO] For deeper analysis, run autonomous_vuln_hunt() which combines "
            "static taint analysis, symbolic execution, and fuzzing."
        )

        top_crash = triaged[0] if triaged else None

        if ctx:
            await ctx.report_progress(100, 100)
            await ctx.info(
                f"✅ Campaign complete — {unique_crash_count} crashes, "
                f"{exploitable_count} exploitable"
            )

        return success(
            {
                "campaign_summary": {
                    "binary": validated_path.name,
                    "duration_seconds": round(elapsed, 1),
                    "timeout_requested": timeout_seconds,
                    "total_crashes_raw": total_crash_count,
                    "unique_crashes_after_dedup": unique_crash_count,
                    "crashes_triaged": len(triaged),
                    "exploitable_count": exploitable_count,
                    "confirmed_count": confirmed_count,
                    "afl_stats": afl_stats,
                },
                "unique_crashes": unique_crash_count,
                "exploitable_count": exploitable_count,
                "confirmed_exploitable": confirmed_count,
                "triaged_crashes": triaged,
                "top_crash": top_crash,
                "next_steps": next_steps,
            }
        )
