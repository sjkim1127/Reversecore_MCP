"""Regression tests for defects found by reviewing the merged fixes."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from reversecore_mcp.core.exceptions import ExecutionTimeoutError

# ---------------------------------------------------------------------------
# Diffing stripped binaries: functions without symbols must be compared
# ---------------------------------------------------------------------------

_SOURCE = """
__attribute__((noinline)) int check_len(volatile int n) {
    if (n > LIMIT) return 0;
    return n * 3 + 1;
}
void _start(void) {
    volatile int v = 5;
    volatile int sink = check_len(v);
    (void)sink;
    for (;;) { }
}
"""


def _elf_compiler() -> list[str]:
    """Return a command that produces freestanding x86-64 ELF executables."""
    is_x86_linux = sys.platform.startswith("linux") and platform.machine() in ("x86_64", "AMD64")
    if is_x86_linux and shutil.which("gcc"):
        return ["gcc"]
    if shutil.which("zig"):
        return ["zig", "cc", "-target", "x86_64-linux-gnu"]
    if shutil.which("clang") and shutil.which("ld.lld"):
        return ["clang", "--target=x86_64-linux-gnu", "-fuse-ld=lld"]
    pytest.skip("no compiler can produce x86-64 ELF binaries")


def _build_stripped_elf(path: Path, limit: int) -> Path:
    source = path.with_name(path.name + ".c")
    source.write_text(_SOURCE)
    subprocess.run(
        [
            *_elf_compiler(),
            "-s",
            "-nostdlib",
            "-static",
            "-O1",
            "-fno-inline",
            "-fno-builtin",
            "-ffreestanding",
            "-fno-stack-protector",
            f"-DLIMIT={limit}",
            "-o",
            str(path),
            str(source),
        ],
        check=True,
        capture_output=True,
        timeout=120,
    )
    return path


@pytest.fixture
def stripped_pair(workspace_dir, patched_workspace_config) -> tuple[str, str]:
    """Two stripped builds that differ only in the constant of a bounds check."""
    for tool in ("r2", "radiff2"):
        if not shutil.which(tool):
            pytest.skip(f"{tool} is not installed")
    old = _build_stripped_elf(workspace_dir / "old.elf", 100)
    new = _build_stripped_elf(workspace_dir / "new.elf", 50)
    return str(old), str(new)


@pytest.mark.asyncio
async def test_diff_reports_a_patched_function_without_a_symbol(stripped_pair):
    from reversecore_mcp.tools.analysis.diff_tools import diff_binaries

    result = await diff_binaries(*stripped_pair)

    assert result.status == "success", result.message
    changed = [c["function"] for c in result.data["changes"] if c["type"] == "code_change"]
    assert [name for name in changed if name.startswith("fcn.")], result.data


@pytest.mark.asyncio
async def test_patch_analysis_sees_a_patched_function_without_a_symbol(stripped_pair):
    from reversecore_mcp.tools.analysis.patch_vuln_inference import analyze_patch_diff_auto

    result = await analyze_patch_diff_auto(*stripped_pair)

    assert result.status == "success", result.message
    changed = [entry["function"] for entry in result.data["changed_functions"]]
    assert [name for name in changed if name.startswith("fcn.")], result.data


@pytest.mark.asyncio
async def test_different_files_are_not_called_nearly_identical(stripped_pair, workspace_dir):
    from reversecore_mcp.tools.analysis.diff_tools import patch_diff_1day

    original = Path(stripped_pair[0])
    padded = workspace_dir / "padded.elf"
    padded.write_bytes(original.read_bytes() + b"x")

    result = await patch_diff_1day(str(original), str(padded))

    assert result.status == "success", result.message
    assert "nearly identical" not in result.data["message"]
    assert "differ" in result.data["message"]


# ---------------------------------------------------------------------------
# Failures on one file must not block the tool for every other file
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_breaker_does_not_block_other_files(workspace_dir, patched_workspace_config):
    from reversecore_mcp.tools.radare2 import r2_analysis

    bad = workspace_dir / "bad.bin"
    good = workspace_dir / "good.bin"
    for target in (bad, good):
        target.write_bytes(b"\x7fELF" + b"\x00" * 64)

    with patch.object(r2_analysis, "_execute_r2_command", new_callable=AsyncMock) as execute:
        execute.side_effect = ExecutionTimeoutError(1)
        for _ in range(5):
            await r2_analysis.run_radare2(str(bad), "iI")

        execute.side_effect = None
        execute.return_value = ("arch x86", 8)
        other = await r2_analysis.run_radare2(str(good), "iI")
        repeated = await r2_analysis.run_radare2(str(bad), "iI")

    assert other.status == "success", other.message
    assert "temporarily unavailable" in repeated.message


# ---------------------------------------------------------------------------
# Converted report copies must expire
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    ["MAR-20261223-151737-01b61521.html", "MAR-20261223-151737-01b61521.pdf"],
)
def test_expired_report_copies_are_removed(tmp_path, name):
    from reversecore_mcp.core.resource_manager import remove_stale_server_artifacts

    cache = tmp_path / "tmp" / "report_cache"
    cache.mkdir(parents=True)
    copy = cache / name
    copy.write_text("report")
    old = time.time() - 7200
    os.utime(copy, (old, old))

    remove_stale_server_artifacts(tmp_path, 3600)

    assert not copy.exists()


# ---------------------------------------------------------------------------
# Python SAST: one finding per match
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_custom_python_regex_rule_is_reported_once(patched_workspace_config, workspace_dir):
    from reversecore_mcp.core.sast.rule_manager import SASTRule
    from reversecore_mcp.tools.analysis import source_auditor

    rule = SASTRule(
        id="CUSTOM-PY-1",
        language="python",
        severity="high",
        pattern=r"verify\s*=\s*False",
        match_type="regex",
        category="tls",
        message="TLS verification disabled",
    )
    source = workspace_dir / "client.py"
    source.write_text('import requests\nrequests.get("https://x", verify=False)\n')

    with patch.object(source_auditor.rule_manager, "get_rules_for_language", return_value=[rule]):
        result = await source_auditor.audit_source_code(str(source))

    assert len(result.metadata["static_findings"]["tls"]) == 1
