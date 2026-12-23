"""Engine Benchmark Abstraction Layer for Reverse Engineering Engines.

Supports comparative benchmarking and evaluation across multiple decompilation
and binary analysis engines (e.g. Radare2/r2ghidra, Fission, and Mock adapters),
facilitating seamless engine transitions and performance profiling.
"""

from __future__ import annotations

import abc
import asyncio
import shutil
import time
from pathlib import Path
from typing import Any

from reversecore_mcp.benchmarks.models import (
    EngineAnalysisResult,
    EngineComparisonSummary,
)
from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.r2_helpers import (
    get_adaptive_analysis_level,
    seek_commands,
    split_seek_output,
)
from reversecore_mcp.core.validators import validate_address_format

logger = get_logger(__name__)


class EngineBenchmarkAdapter(abc.ABC):
    """Abstract base adapter for reverse engineering analysis engines."""

    @property
    @abc.abstractmethod
    def name(self) -> str:
        """Engine identifier name."""
        ...

    @abc.abstractmethod
    async def is_available(self) -> bool:
        """Check if engine toolchain or binary is available in the environment."""
        ...

    @abc.abstractmethod
    async def analyze(
        self,
        binary_path: Path,
        expected_symbols: list[str] | None = None,
    ) -> EngineAnalysisResult:
        """Perform static analysis, function recovery, and symbol extraction.

        Args:
            binary_path: Path to the target executable.
            expected_symbols: Optional ground truth symbol list to evaluate recovery rate.

        Returns:
            EngineAnalysisResult containing timing, function counts, and symbol metrics.
        """
        ...

    @abc.abstractmethod
    async def decompile_function(
        self,
        binary_path: Path,
        function_name: str,
    ) -> str | None:
        """Decompile a specified function into high-level pseudo-C.

        Args:
            binary_path: Path to the binary file.
            function_name: Name or entry point of the function.

        Returns:
            Decompiled pseudo-C source string, or None if failed/unsupported.
        """
        ...


class Radare2EngineAdapter(EngineBenchmarkAdapter):
    """Benchmark adapter for the Radare2 / r2ghidra analysis pipeline."""

    @property
    def name(self) -> str:
        return "radare2"

    async def is_available(self) -> bool:
        return shutil.which("radare2") is not None or shutil.which("r2") is not None

    async def analyze(
        self,
        binary_path: Path,
        expected_symbols: list[str] | None = None,
    ) -> EngineAnalysisResult:
        start_time = time.perf_counter()
        target_id = binary_path.name
        expected_symbols = expected_symbols or []

        try:
            # Check availability
            if not binary_path.is_file():
                raise FileNotFoundError(f"Binary not found: {binary_path}")
            if not await self.is_available():
                return EngineAnalysisResult(
                    engine_name=self.name,
                    target_id=target_id,
                    binary_path=str(binary_path),
                    latency_seconds=round(time.perf_counter() - start_time, 3),
                    functions_count=0,
                    entry_point_found=False,
                    key_symbols_recovered=[],
                    symbols_recovery_rate_pct=0.0,
                    decompilation_supported=False,
                    error_message="radare2 executable not found in PATH",
                )

            from reversecore_mcp.core.container import get_r2_pool

            level = get_adaptive_analysis_level(binary_path, "aaa")
            if level == "-n":
                raise RuntimeError("file is too large, so radare2 analysis is skipped")

            pool = get_r2_pool()
            # Analyze target
            async with pool.async_session(str(binary_path)) as r2:
                # Basic info
                info = await asyncio.to_thread(r2.cmdj, "ij") or {}
                # Recover functions: "aflj" lists nothing before an analysis
                await asyncio.to_thread(r2.cmd, level)
                funcs = await asyncio.to_thread(r2.cmdj, "aflj") or []

            if not funcs:
                raise RuntimeError("radare2 analysis found no functions")

            func_names = {f.get("name", "") for f in funcs if isinstance(f, dict)}
            recovered_key_syms = [sym for sym in expected_symbols if sym in func_names]
            recovery_rate = (
                round((len(recovered_key_syms) / len(expected_symbols)) * 100.0, 1)
                if expected_symbols
                else 100.0
            )

            bin_info = info.get("bin", {}) if isinstance(info, dict) else {}
            entry_point_found = bool(bin_info.get("baddr") or bin_info.get("havecode"))

            return EngineAnalysisResult(
                engine_name=self.name,
                target_id=target_id,
                binary_path=str(binary_path),
                latency_seconds=round(time.perf_counter() - start_time, 3),
                functions_count=len(funcs),
                entry_point_found=entry_point_found,
                key_symbols_recovered=recovered_key_syms,
                symbols_recovery_rate_pct=recovery_rate,
                decompilation_supported=True,
            )

        except Exception as exc:
            elapsed = round(time.perf_counter() - start_time, 3)
            logger.warning("Radare2EngineAdapter error on %s: %s", binary_path, exc)
            return EngineAnalysisResult(
                engine_name=self.name,
                target_id=target_id,
                binary_path=str(binary_path),
                latency_seconds=elapsed,
                functions_count=0,
                entry_point_found=False,
                key_symbols_recovered=[],
                symbols_recovery_rate_pct=0.0,
                decompilation_supported=True,
                error_message=str(exc),
            )

    async def decompile_function(
        self,
        binary_path: Path,
        function_name: str,
    ) -> str | None:
        try:
            from reversecore_mcp.core.container import get_r2_pool

            # The name becomes part of a radare2 command
            validate_address_format(function_name, "function_name")
            level = get_adaptive_analysis_level(binary_path, "aaa")
            if level == "-n":
                return None

            pool = get_r2_pool()
            async with pool.async_session(str(binary_path)) as r2:
                await asyncio.to_thread(r2.cmd, level)
                # Seek to function and decompile with r2ghidra
                output = "\n".join(
                    [
                        await asyncio.to_thread(r2.cmd, command)
                        for command in [*seek_commands(function_name), "pdg"]
                    ]
                )

            address, code = split_seek_output(output, function_name)
            code = code.strip()
            unusable = ("Cannot find", "You need to install the plugin")
            if address is None or not code or any(text in code for text in unusable):
                return None
            return code
        except Exception as exc:
            logger.warning("Radare2 decompile error on %s:%s: %s", binary_path, function_name, exc)
            return None


class FissionEngineAdapter(EngineBenchmarkAdapter):
    """Benchmark adapter for the Fission next-gen binary analysis engine.

    Drives the Fission CLI. Without it, or when a run fails, the result carries an
    ``error_message`` and no metrics.
    """

    def __init__(self, fission_bin_path: str | None = None) -> None:
        self.fission_bin_path = fission_bin_path or shutil.which("fission")

    @property
    def name(self) -> str:
        return "fission"

    async def is_available(self) -> bool:
        return bool(self.fission_bin_path) and Path(str(self.fission_bin_path)).is_file()

    async def _run_cli(self, *args: str) -> str:
        """Run the Fission CLI and return its standard output.

        Raises:
            RuntimeError: If Fission is missing, fails or prints nothing.
        """
        if not await self.is_available():
            raise RuntimeError("fission executable not found; nothing was analysed")
        proc = await asyncio.create_subprocess_exec(
            str(self.fission_bin_path),
            *args,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await proc.communicate()
        if proc.returncode != 0:
            detail = stderr.decode(errors="replace").strip()[:500]
            raise RuntimeError(f"fission exited with status {proc.returncode}: {detail}")
        output = stdout.decode(errors="replace")
        if not output.strip():
            raise RuntimeError("fission produced no output")
        return output

    async def analyze(
        self,
        binary_path: Path,
        expected_symbols: list[str] | None = None,
    ) -> EngineAnalysisResult:
        start_time = time.perf_counter()
        target_id = binary_path.name
        expected_symbols = expected_symbols or []

        try:
            # Live invocation of Fission CLI: fission analyze <binary> --json
            output = await self._run_cli("analyze", str(binary_path), "--json")

            from reversecore_mcp.core import json_utils as json

            data = json.loads(output)
            funcs = data.get("functions") if isinstance(data, dict) else None
            if not isinstance(funcs, list):
                raise RuntimeError("fission output has no function list")
            func_names = {f.get("name", "") for f in funcs if isinstance(f, dict)}
            recovered_key_syms = [s for s in expected_symbols if s in func_names]
            recovery_rate = (
                round((len(recovered_key_syms) / len(expected_symbols)) * 100.0, 1)
                if expected_symbols
                else 100.0
            )

            return EngineAnalysisResult(
                engine_name=self.name,
                target_id=target_id,
                binary_path=str(binary_path),
                latency_seconds=round(time.perf_counter() - start_time, 3),
                functions_count=len(funcs),
                entry_point_found=bool(data.get("entry_point")),
                key_symbols_recovered=recovered_key_syms,
                symbols_recovery_rate_pct=recovery_rate,
                decompilation_supported=True,
            )
        except Exception as exc:
            logger.warning("Fission engine execution failed: %s", exc)
            return EngineAnalysisResult(
                engine_name=self.name,
                target_id=target_id,
                binary_path=str(binary_path),
                latency_seconds=round(time.perf_counter() - start_time, 3),
                functions_count=0,
                entry_point_found=False,
                key_symbols_recovered=[],
                symbols_recovery_rate_pct=0.0,
                decompilation_supported=False,
                error_message=f"Fission execution error: {exc}",
            )

    async def decompile_function(
        self,
        binary_path: Path,
        function_name: str,
    ) -> str | None:
        try:
            return await self._run_cli("decompile", str(binary_path), "--function", function_name)
        except Exception as exc:
            logger.warning("Fission decompile failed: %s", exc)
            return None


class MockEngineAdapter(EngineBenchmarkAdapter):
    """Deterministic, zero-dependency engine adapter for unit testing and CI."""

    def __init__(self, simulated_latency: float = 0.002) -> None:
        self.simulated_latency = simulated_latency

    @property
    def name(self) -> str:
        return "mock"

    async def is_available(self) -> bool:
        return True

    async def analyze(
        self,
        binary_path: Path,
        expected_symbols: list[str] | None = None,
    ) -> EngineAnalysisResult:
        await asyncio.sleep(self.simulated_latency)
        expected_symbols = expected_symbols or []

        return EngineAnalysisResult(
            engine_name=self.name,
            target_id=binary_path.name,
            binary_path=str(binary_path),
            latency_seconds=self.simulated_latency,
            functions_count=max(len(expected_symbols), 5),
            entry_point_found=True,
            key_symbols_recovered=list(expected_symbols),
            symbols_recovery_rate_pct=100.0,
            decompilation_supported=True,
            decompiled_code_chars=120,
        )

    async def decompile_function(
        self,
        binary_path: Path,
        function_name: str,
    ) -> str | None:
        await asyncio.sleep(self.simulated_latency)
        return f"int {function_name}() {{ return 0; }}"


class EngineBenchmarkRunner:
    """Orchestrates comparative benchmarking across multiple reverse engineering engines."""

    def __init__(self, engines: list[EngineBenchmarkAdapter] | None = None) -> None:
        self.engines = engines or [
            Radare2EngineAdapter(),
            FissionEngineAdapter(),
            MockEngineAdapter(),
        ]

    async def run_comparison(
        self,
        target_binaries: list[tuple[Path, list[str]]],
    ) -> EngineComparisonSummary:
        """Run benchmark comparison across all configured engines for target binaries.

        Args:
            target_binaries: List of (binary_path, expected_symbols) tuples.

        Returns:
            EngineComparisonSummary containing aggregated metrics and per-target breakdown.
        """
        start_time = time.perf_counter()
        engine_names = [e.name for e in self.engines]
        results_by_target: dict[str, dict[str, EngineAnalysisResult]] = {}
        metrics_by_engine: dict[str, dict[str, Any]] = {
            name: {
                "total_targets": len(target_binaries),
                "successful_analyses": 0,
                "total_functions_recovered": 0,
                "failed_analyses": 0,
                "avg_latency_seconds": 0.0,
                "avg_symbol_recovery_rate_pct": 0.0,
                "decompilation_support_count": 0,
            }
            for name in engine_names
        }

        for bin_path, expected_syms in target_binaries:
            target_id = bin_path.name
            results_by_target[target_id] = {}

            for engine in self.engines:
                res = await engine.analyze(bin_path, expected_symbols=expected_syms)
                results_by_target[target_id][engine.name] = res

                # Aggregate metrics
                metrics = metrics_by_engine[engine.name]
                if res.error_message:
                    # A failed analysis has no measurements to average
                    metrics["failed_analyses"] += 1
                    continue
                metrics["successful_analyses"] += 1
                metrics["total_functions_recovered"] += res.functions_count
                metrics["avg_latency_seconds"] += res.latency_seconds
                metrics["avg_symbol_recovery_rate_pct"] += res.symbols_recovery_rate_pct
                if res.decompilation_supported:
                    metrics["decompilation_support_count"] += 1

        # Compute averages over the successful analyses
        for m in metrics_by_engine.values():
            count = m["successful_analyses"]
            if count:
                m["status"] = "partial" if m["failed_analyses"] else "ok"
                m["avg_latency_seconds"] = round(m["avg_latency_seconds"] / count, 4)
                m["avg_symbol_recovery_rate_pct"] = round(
                    m["avg_symbol_recovery_rate_pct"] / count, 1
                )
            else:
                m["status"] = "unavailable"
                m["avg_latency_seconds"] = None
                m["avg_symbol_recovery_rate_pct"] = None

        total_duration = round(time.perf_counter() - start_time, 3)

        return EngineComparisonSummary(
            total_targets=len(target_binaries),
            engines_evaluated=engine_names,
            engine_metrics=metrics_by_engine,
            results_by_target=results_by_target,
            total_duration_seconds=total_duration,
        )
