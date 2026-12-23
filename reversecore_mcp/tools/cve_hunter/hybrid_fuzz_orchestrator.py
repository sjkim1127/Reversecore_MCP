"""Hybrid Fuzzing & Symbolic Constraint Solver Orchestrator."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import shutil
import subprocess  # nosec B404
import sys
import tempfile
from pathlib import Path
from typing import Any

from reversecore_mcp.core.config import get_config
from reversecore_mcp.core.execution import execute_subprocess_async, prepare_sandbox_access
from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.r2_helpers import calculate_dynamic_timeout
from reversecore_mcp.core.result import ToolResult, failure, success
from reversecore_mcp.core.security import validate_file_path
from reversecore_mcp.tools.cve_hunter.asan_crash_triager import (
    find_ubsan_diagnostics,
    triage_asan_log,
)

logger = get_logger(__name__)

_ANGR_WORKER = Path(__file__).with_name("angr_seed_worker.py")
_MAX_ANGR_SECONDS = 30
# Everything libFuzzer can leave behind as a reproducer
_ARTIFACT_PATTERNS = ("crash-*", "leak-*", "oom-*", "timeout-*")


class _SeedSolutions(list[bytes]):
    """Solved seeds, plus why there may be none."""

    status: str = "completed"
    reason: str | None = None


def _collect_artifacts(crashes_dir: Path) -> list[Path]:
    return [path for pattern in _ARTIFACT_PATTERNS for path in sorted(crashes_dir.glob(pattern))]


def _hash_file(path: Path) -> str:
    """Hash a crash input incrementally so large testcases stay bounded in memory."""
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(65_536):
            digest.update(chunk)
    return digest.hexdigest()


def _find_crash_input(fuzzer_output: str, crashes_dir: Path, artifacts: list[Path]) -> Path | None:
    """Resolve the crash input reported by LibFuzzer within this run's artifact directory."""
    match = re.search(r"Test unit written to\s+([^\r\n]+)", fuzzer_output)
    if match:
        raw_path = match.group(1).strip().strip("'\"")
        candidate = Path(raw_path).expanduser().resolve()
        if candidate.is_relative_to(crashes_dir.resolve()) and candidate.is_file():
            return candidate
        return None
    if len(artifacts) == 1 and artifacts[0].is_file():
        return artifacts[0].resolve()
    return None


def solve_branch_constraints_angr(
    binary_path: str,
    target_address: int | None = None,
    find_magic_bytes: bool = True,
    timeout: int = _MAX_ANGR_SECONDS,
) -> list[bytes]:
    """Use angr symbolic execution to solve complex magic bytes or branch constraints.

    angr runs in a child process that is killed after ``timeout`` seconds.

    Args:
        binary_path: Target binary executable.
        target_address: Address of target basic block to reach.
        find_magic_bytes: Whether to search for header magic constants.
        timeout: Wall clock budget in seconds.

    Returns:
        List of concrete byte solutions to inject as new fuzzer seed inputs. Its
        ``status`` ("completed", "timeout", "unavailable", "failed") and ``reason``
        attributes tell an empty result apart from exploration that never ran.
    """
    solutions = _SeedSolutions()
    command = [sys.executable, str(_ANGR_WORKER), binary_path]
    if target_address:
        command.append(str(target_address))
    try:
        completed = subprocess.run(  # nosec B603
            command,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except subprocess.TimeoutExpired:
        solutions.status = "timeout"
        solutions.reason = f"symbolic execution exceeded {timeout}s and was stopped"
        return solutions
    except OSError as e:
        solutions.status, solutions.reason = "failed", f"could not start the angr worker: {e}"
        return solutions

    try:
        report = json.loads(completed.stdout.strip().splitlines()[-1])
        solutions.status, solutions.reason = report["status"], report["reason"]
        solutions.extend(bytes.fromhex(seed) for seed in report["solutions"])
    except (IndexError, KeyError, TypeError, ValueError):
        solutions.status = "failed"
        solutions.reason = (
            f"the angr worker exited with code {completed.returncode} without a result"
        )
    return solutions


async def run_hybrid_fuzz_impl(
    target_binary_path: str,
    corpus_dir: str | None = None,
    dictionary_path: str | None = None,
    max_total_time_seconds: int = 20,
    enable_angr_concolic: bool = True,
    timeout: int | None = None,
) -> ToolResult:
    """Execute hybrid fuzzing campaign with LibFuzzer/AFL++ and ASan tracking.

    Args:
        target_binary_path: Path to compiled fuzzer executable in workspace.
        corpus_dir: Optional seed corpus copied into this run's isolated directory.
        dictionary_path: Optional path to AFL++ dictionary file (.dict).
        max_total_time_seconds: Max fuzzing duration in seconds (default: 20s).
        enable_angr_concolic: Whether to trigger angr symbolic solving when stalled.
        timeout: Maximum tool timeout in seconds.

    Returns:
        ToolResult with fuzzing metrics, unique crash count, and triaged findings.
    """
    try:
        target_bin = validate_file_path(target_binary_path)
    except Exception as e:
        return failure("INVALID_PATH", f"Validation error: {e}")

    if not target_bin.exists():
        return failure("FILE_NOT_FOUND", f"Target binary not found: {target_binary_path}")

    # All auxiliary inputs are server-side filesystem resources.  Do not let a
    # caller turn the fuzzing tool into an arbitrary directory/file writer by
    # supplying an absolute corpus or dictionary path outside the workspace.
    workspace = get_config().workspace.resolve()

    def _workspace_path(raw_path: str, label: str, *, directory: bool = False) -> Path:
        candidate = Path(raw_path).expanduser().resolve()
        try:
            candidate.relative_to(workspace)
        except ValueError as exc:
            raise ValueError(f"{label} must be inside the configured workspace") from exc
        if directory and candidate.exists() and not candidate.is_dir():
            raise ValueError(f"{label} is not a directory")
        return candidate

    try:
        corpus_source = (
            _workspace_path(corpus_dir, "corpus_dir", directory=True) if corpus_dir else None
        )
        if corpus_source is not None and not corpus_source.is_dir():
            raise ValueError("corpus_dir must be an existing directory")
        if dictionary_path:
            dictionary_file = validate_file_path(dictionary_path, read_only=True)
        else:
            dictionary_file = None
    except Exception as e:
        return failure("INVALID_PATH", f"Auxiliary path validation error: {e}")

    calc_timeout = calculate_dynamic_timeout(
        target_bin, base_timeout=timeout or (max_total_time_seconds + 30)
    )

    # Keep all mutable fuzzing state in a unique workspace cache directory.
    cache_dir = workspace / ".cache"
    fuzz_runs_dir = cache_dir / "fuzz"
    run_workspace: Path | None = None
    try:
        if cache_dir.is_symlink() or fuzz_runs_dir.is_symlink():
            raise OSError("workspace cache paths must not be symbolic links")
        fuzz_runs_dir.mkdir(parents=True, exist_ok=True)
        prepare_sandbox_access(fuzz_runs_dir)
        run_workspace = Path(tempfile.mkdtemp(prefix="run_", dir=fuzz_runs_dir))
        prepare_sandbox_access(run_workspace)
        seeds_dir = run_workspace / "seeds"
        crashes_dir = run_workspace / "crashes"
        seeds_dir.mkdir()
        crashes_dir.mkdir()
        prepare_sandbox_access(seeds_dir)
        prepare_sandbox_access(crashes_dir)
    except Exception as e:
        if run_workspace is not None and not run_workspace.is_symlink():
            shutil.rmtree(run_workspace, ignore_errors=True)
        return failure("FUZZING_SETUP_FAILED", f"Could not create isolated fuzz run directory: {e}")
    assert run_workspace is not None

    def remove_run_workspace() -> None:
        try:
            if run_workspace is not None and not run_workspace.is_symlink():
                shutil.rmtree(run_workspace)
        except OSError:
            pass

    try:
        copied_seed_count = 0
        if corpus_source is not None and corpus_source.is_dir():
            for source_seed in sorted(corpus_source.iterdir()):
                if source_seed.is_symlink():
                    continue
                if not source_seed.is_file():
                    continue
                shutil.copyfile(source_seed, seeds_dir / source_seed.name)
                copied_seed_count += 1

        # An explicit corpus is copied into this run; default seeds are never shared.
        if copied_seed_count == 0:
            initial_seed = seeds_dir / "seed_init.bin"
            initial_seed.write_bytes(b"TEST\x00\x00\x00\x04DATA")
    except OSError as e:
        remove_run_workspace()
        return failure("FUZZING_SETUP_FAILED", f"Could not prepare the fuzzer seed corpus: {e}")

    # Step 1: Check if angr concolic solving should inject seeds first
    solved_seeds_count = 0
    concolic: dict[str, Any] = {
        "enabled": enable_angr_concolic,
        "status": "disabled",
        "reason": None,
    }
    if enable_angr_concolic:
        try:
            # Off the event loop, and bounded: exploration can run practically for ever
            solutions = await asyncio.to_thread(
                solve_branch_constraints_angr,
                str(target_bin),
                timeout=max(1, min(_MAX_ANGR_SECONDS, int(calc_timeout) // 2)),
            )
            concolic["status"] = getattr(solutions, "status", "completed")
            concolic["reason"] = getattr(solutions, "reason", None)
            for idx, sol in enumerate(solutions):
                if sol and len(sol) >= 4:
                    seed_path = seeds_dir / f"angr_seed_{run_workspace.name}_{idx}.bin"
                    seed_path.write_bytes(sol)
                    solved_seeds_count += 1
        except Exception as e:
            logger.debug(f"Angr seed injection skipped: {e}")
            concolic["status"], concolic["reason"] = "failed", f"{type(e).__name__}: {e}"

    # Step 2: Build fuzzer invocation command (LibFuzzer or standalone execution)
    fuzz_cmd: list[str] = [str(target_bin)]
    fuzz_cmd.extend(
        [
            str(seeds_dir),
            f"-artifact_prefix={crashes_dir}/",
            f"-max_total_time={max_total_time_seconds}",
            "-print_final_stats=1",
        ]
    )
    if dictionary_file:
        fuzz_cmd.append(f"-dict={dictionary_file}")

    logger.info(f"Starting fuzzer run: {' '.join(fuzz_cmd)}")

    crashes_found: list[dict[str, Any]] = []
    fuzzer_output = ""

    fuzz_execution_status = "completed"
    try:
        fuzzer_output, _ = await execute_subprocess_async(
            fuzz_cmd,
            max_output_size=10_000_000,
            timeout=int(calc_timeout),
            capture_stderr=True,
        )
    except Exception as e:
        output = getattr(e, "output", None) or getattr(e, "stdout", None) or ""
        stderr = getattr(e, "stderr", None) or ""
        fuzzer_output = "\n".join(
            value.decode(errors="replace") if isinstance(value, bytes) else str(value)
            for value in (output, stderr)
            if value and (value is output or str(value) not in str(output))
        )
        triage = triage_asan_log(fuzzer_output)
        exited = isinstance(e, subprocess.CalledProcessError)
        recognized = triage["is_sanitizer_report"] or triage["is_libfuzzer_report"]
        if not exited or not recognized:
            logger.warning("Fuzzing subprocess failed: %s", e)
            artifacts = _collect_artifacts(crashes_dir)
            if not artifacts:
                remove_run_workspace()
                return failure(
                    "FUZZING_FAILED",
                    f"Fuzzing could not complete: {type(e).__name__}",
                    hint="Check the fuzzer binary, its sanitizer runtime, and the configured timeout.",
                )
            # A reproducer is evidence even when the run cannot be classified
            return failure(
                "CRASH_TRIAGE_INCOMPLETE" if exited else "FUZZING_FAILED",
                f"Fuzzing could not complete ({type(e).__name__}), but it saved "
                f"{len(artifacts)} crash artifact(s).",
                hint="Reproduce with the preserved artifacts before discarding them.",
                crash_artifacts=[str(p) for p in artifacts[:10]],
                run_directory=str(run_workspace),
            )
        fuzz_execution_status = "crash_detected"
        logger.info("Fuzzer exited after reporting a crash")

    # Step 3: Scan crashes directory for artifacts
    artifact_files = _collect_artifacts(crashes_dir)
    artifact_details: dict[str, Any] = (
        {
            "crash_artifacts": [str(p) for p in artifact_files[:10]],
            "run_directory": str(run_workspace),
        }
        if artifact_files
        else {}
    )
    triage = triage_asan_log(fuzzer_output)
    is_crash = triage["is_sanitizer_report"] or triage["is_libfuzzer_report"]
    if (
        fuzz_execution_status == "completed"
        and not artifact_files
        and triage["bug_type"] == "undefined-behavior"
    ):
        # Recoverable UBSan: execution carried on, so there is no crashing input to link
        is_crash = False
    if is_crash:
        fuzz_execution_status = "crash_detected"
        crash_input = _find_crash_input(fuzzer_output, crashes_dir, artifact_files)
        if crash_input is None:
            if not artifact_files:
                remove_run_workspace()
            return failure(
                "CRASH_EVIDENCE_INCOMPLETE",
                "Sanitizer output was recognized, but its crash input could not be linked to this fuzz run.",
                hint="Preserve the LibFuzzer crash artifact and its 'Test unit written to' path.",
                **artifact_details,
            )
        try:
            crash_input_sha256 = _hash_file(crash_input)
        except OSError as e:
            return failure(
                "CRASH_EVIDENCE_INCOMPLETE",
                f"Could not read the crash input artifact: {type(e).__name__}",
                **artifact_details,
            )
        cvss = triage.get("cvss") or {}
        triage.update(
            {
                "crash_type": triage["bug_type"],
                "cwe": triage["cwe_id"],
                "severity": cvss.get("severity"),
                "cvss_score": cvss.get("cvss_v31_score"),
                "location": triage["faulting_source_location"],
                "artifact_count": len(artifact_files),
                "evidence_source": "hybrid_fuzzer",
                "crash_log_sha256": hashlib.sha256(fuzzer_output.encode()).hexdigest(),
                "crash_input_path": str(crash_input),
                "crash_input_sha256": crash_input_sha256,
            }
        )
        crashes_found.append(triage)
    elif artifact_files:
        return failure(
            "CRASH_TRIAGE_INCOMPLETE",
            "Fuzzer produced crash artifacts without a recognized sanitizer report.",
            hint="Inspect the crash artifacts and sanitizer configuration before reporting findings.",
            **artifact_details,
        )

    if fuzz_execution_status == "crash_detected" and not crashes_found:
        return failure(
            "CRASH_TRIAGE_INCOMPLETE",
            "Sanitizer output could not be triaged.",
            **artifact_details,
        )

    if not crashes_found and not artifact_files:
        remove_run_workspace()

    # UBSan diagnostics that no crash input accounts for
    linked_message = crashes_found[0].get("error_message") if crashes_found else None
    unlinked_diagnostics = [
        d for d in find_ubsan_diagnostics(fuzzer_output) if d["message"] != linked_message
    ][:10]

    # Extract execs/sec metric from log
    m_execs = re.search(r"stat::number_of_executed_units:\s+(\d+)", fuzzer_output)
    exec_units = int(m_execs.group(1)) if m_execs else 0
    if fuzz_execution_status == "completed" and (m_execs is None or exec_units == 0):
        remove_run_workspace()
        return failure(
            "FUZZING_INCOMPLETE",
            "Fuzzer exited successfully without reporting any executed input units.",
            hint="Confirm the target is a LibFuzzer-compatible binary, provide a non-empty corpus, and rerun the campaign.",
        )

    result_data: dict[str, Any] = {
        "target_binary": str(target_bin),
        "fuzzing_duration_seconds": max_total_time_seconds,
        "concolic_seeds_injected": solved_seeds_count,
        "concolic_solving": concolic,
        "total_executions": exec_units,
        "crashes_detected": len(crashes_found),
        "execution_status": fuzz_execution_status,
        "crash_artifacts": [str(p) for p in artifact_files[:10]],
        "triaged_crashes": crashes_found,
        "unlinked_diagnostics": unlinked_diagnostics,
        "summary": (
            f"Fuzzing stopped after a crash with {exec_units} executed units reported. "
            f"Detected {len(crashes_found)} unique crash signatures ({len(artifact_files)} crash files saved)."
            if fuzz_execution_status == "crash_detected"
            else f"Fuzzing completed with {exec_units} executions. "
            f"Detected {len(crashes_found)} unique crash signatures ({len(artifact_files)} crash files saved)."
        ),
    }

    warnings: list[str] = []
    if concolic["status"] not in ("completed", "disabled"):
        warnings.append(f"Concolic seed solving did not complete: {concolic['reason']}")
    if unlinked_diagnostics:
        result_data["summary"] += (
            f" {len(unlinked_diagnostics)} UBSan diagnostic(s) were reported without a crash "
            "input; see unlinked_diagnostics."
        )
        warnings.append(
            "UBSan reported undefined behavior that no crash input accounts for; this run "
            "is not clean."
        )
    return success(result_data, warnings=warnings)
