"""Regression tests for the last defects fixed before the release."""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio

from reversecore_mcp.core import r2_helpers
from reversecore_mcp.core.exceptions import ExecutionTimeoutError
from reversecore_mcp.tools.radare2 import r2_analysis, r2ghidra_tools
from reversecore_mcp.tools.radare2.radare2_mcp_tools import Radare2ToolsPlugin
from tests.unit.test_followup_r2 import HELPER, _build_tiny_elf, _CapturingMCP

requires_r2 = pytest.mark.skipif(shutil.which("radare2") is None, reason="radare2 is not installed")


@pytest.fixture(autouse=True)
def no_redis():
    with patch("reversecore_mcp.core.analysis_cache.get_redis_client", return_value=None):
        yield


@pytest.fixture
def tiny(workspace_dir: Path, patched_workspace_config, patched_config) -> str:
    target = workspace_dir / "tiny.elf"
    target.write_bytes(_build_tiny_elf())
    return str(target)


@pytest_asyncio.fixture
async def session_tools(tiny: str):
    plugin = Radare2ToolsPlugin()
    mcp = _CapturingMCP()
    plugin.register(mcp)
    yield mcp.tools, tiny
    await plugin.cleanup()


# ---------------------------------------------------------------------------
# radare2 session tools
# ---------------------------------------------------------------------------


@requires_r2
@pytest.mark.asyncio
async def test_x86_override_keeps_the_bit_width_of_the_file(session_tools):
    tools, path = session_tools

    opened = await tools["Radare2_open_file"](path, arch="x86")
    listing = await tools["Radare2_disassemble"](path, hex(HELPER), num_instructions=2)

    assert opened["status"] == "success", opened
    assert "rbp" in str(listing), listing


@requires_r2
@pytest.mark.asyncio
async def test_pointer_return_type_does_not_become_part_of_the_name(session_tools):
    tools, path = session_tools

    result = await tools["Radare2_set_function_prototype"](
        path, hex(HELPER), "char *dup_name(const char *s)"
    )
    functions = str(await tools["Radare2_list_functions"](path))

    assert result["status"] == "success", result
    assert "dup_name" in functions
    assert "*dup_name" not in functions


@requires_r2
@pytest.mark.asyncio
async def test_calculating_with_an_unknown_name_is_an_error(session_tools):
    tools, path = session_tools

    unknown = await tools["Radare2_calculate"](path, "no_such_symbol+4")
    known = await tools["Radare2_calculate"](path, "entry0+0x10")
    number = await tools["Radare2_calculate"](path, "0x10+4*2")

    assert unknown["status"] == "error", unknown
    assert int(known["result"], 16) == HELPER
    assert int(number["result"], 16) == 0x18


@pytest.mark.parametrize(
    ("name", "is_root"),
    [
        ("main", True),
        ("sym._main", True),
        ("dbg.main", True),
        ("entry0", True),
        ("entry.init0", True),
        ("sym.domain_check", False),
        ("sym.read_entry", False),
        ("sym.remaining", False),
    ],
)
def test_only_entry_points_end_a_call_path(name, is_root):
    assert r2_analysis._is_entry_point(name) is is_root


@pytest.fixture
def large_file_level(monkeypatch: pytest.MonkeyPatch):
    """Put every file in the largest band that is still analyzed."""
    monkeypatch.setattr(r2_helpers, "SMALL_FILE_MB", 0)
    monkeypatch.setattr(r2_helpers, "MEDIUM_FILE_MB", 0)
    monkeypatch.setattr(r2_helpers, "LARGE_FILE_MB", 10**6)
    r2_helpers.get_adaptive_analysis_level.cache_clear()
    yield
    r2_helpers.get_adaptive_analysis_level.cache_clear()


@requires_r2
@pytest.mark.asyncio
async def test_large_files_get_an_analysis_command_radare2_accepts(tiny, large_file_level):
    result = await r2_analysis.run_radare2(tiny, "afl")

    assert result.status == "success", result.message


@pytest.mark.asyncio
async def test_decompiler_breaker_does_not_block_other_files(tiny, workspace_dir):
    other = workspace_dir / "other.elf"
    other.write_bytes(_build_tiny_elf())

    with patch.object(r2ghidra_tools, "_execute_r2_command", new_callable=AsyncMock) as execute:
        execute.side_effect = ExecutionTimeoutError(1)
        for _ in range(3):
            with pytest.raises(ExecutionTimeoutError):
                await r2ghidra_tools._r2_run(Path(tiny), ["pdgj"])

        execute.side_effect = None
        execute.return_value = ("{}", 2)
        output, _ = await r2ghidra_tools._r2_run(other, ["pdgj"])

    assert output == "{}"


# ---------------------------------------------------------------------------
# Processes a sample leaves behind
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="requires a POSIX shell")
@pytest.mark.asyncio
async def test_background_child_of_a_sample_is_reported(workspace_dir, patched_workspace_config):
    from reversecore_mcp.tools.dynamic import process_supervision
    from reversecore_mcp.tools.dynamic.sandbox_tracer import trace_execution

    sample = workspace_dir / "leaves_child.sh"
    sample.write_text("#!/bin/sh\nsleep 30 &\necho started\n")
    sample.chmod(0o755)

    # On Linux the process-group kill has already removed the child when the scan runs
    nothing_left = {"detected": False, "killed_pids": []}
    with patch.object(process_supervision, "_kill_survivors", return_value=nothing_left):
        result = await trace_execution(str(sample), timeout=3)

    assert result.status == "success", result.message
    assert result.data["timed_out"] or result.data["surviving_processes"]["detected"], result.data
