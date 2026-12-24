"""Regression tests for the last defects fixed before the release."""

from __future__ import annotations

import importlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio

from reversecore_mcp.core import r2_helpers
from reversecore_mcp.core.exceptions import ExecutionTimeoutError
from reversecore_mcp.tools.analysis import diff_tools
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
        # bwrap's PID namespace would take the child down before it could be seen
        result = await trace_execution(str(sample), timeout=3, isolation_backend="host")

    assert result.status == "success", result.message
    assert result.data["timed_out"] or result.data["surviving_processes"]["detected"], result.data


# ---------------------------------------------------------------------------
# Claims that must match what happened
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_generated_poc_is_not_counted_as_verified(
    workspace_dir, patched_workspace_config, patched_config
):
    from reversecore_mcp.core.result import success
    from reversecore_mcp.tools.malware.autonomous_hunter import autonomous_vuln_hunt

    package = "reversecore_mcp.tools.malware"
    sample = workspace_dir / "sample.bin"
    sample.write_bytes(b"\x7fELF" + b"\x00" * 64)
    finding = {
        "vulnerability_type": "buffer_overflow",
        "dangerous_api_name": "strcpy",
        "severity_level": "critical",
        "is_exploitable": True,
        "path_verified_by_angr": True,
        "concrete_input_hex": "41414141",
        "vulnerable_functions": ["main"],
    }
    analysis = success(
        {
            "detected_vulnerabilities": [finding],
            "analysis_summary": {"overall_risk_level": "HIGH"},
        }
    )
    script = success({"exploitability": "UNVERIFIED", "poc_script": "print(1)", "verification": {}})
    with (
        patch(
            f"{package}.autonomous_hunter._enumerate_functions",
            AsyncMock(return_value=[{"name": "main", "addr": 0x1000, "size": 64}]),
        ),
        patch(
            f"{package}.vulnerability_hunter.vulnerability_hunter", AsyncMock(return_value=analysis)
        ),
        patch(f"{package}.poc_generator.generate_poc_exploit", AsyncMock(return_value=script)),
    ):
        result = await autonomous_vuln_hunt(str(sample), enable_taint=False, auto_rop=False)

    summary = result.data["summary"]
    assert summary["poc_scripts_generated"] == 1
    assert summary["poc_verified"] == 0


@pytest.mark.asyncio
async def test_process_list_from_a_failed_run_is_marked_partial(
    workspace_dir, patched_workspace_config
):
    from reversecore_mcp.tools.forensics import memory

    dump = workspace_dir / "dump.raw"
    dump.write_bytes(b"\x00" * 64)
    data = {"rows": [{"PID": 4}], "plugin": "windows.pslist", "partial_output": True}

    with patch.object(memory, "_run_vol3_async", AsyncMock(return_value=data)):
        result = await memory.memory_list_processes(str(dump), include_hidden=False)

    assert result.data["partial_output"] is True


# ---------------------------------------------------------------------------
# Generated C++ must contain only the names it was meant to
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("header", "target"),
    [
        ("api.h", 'f(); system("id"); //'),
        ('a"\n#include "b.h', "parse"),
    ],
)
@pytest.mark.asyncio
async def test_harness_refuses_names_that_are_code(
    workspace_dir, patched_workspace_config, header, target
):
    from reversecore_mcp.tools.cve_hunter.harness_synthesizer import synthesize_fuzz_harness_impl

    path = workspace_dir / header
    path.write_text("int parse(const uint8_t *data, size_t size);\n")

    result = await synthesize_fuzz_harness_impl(str(path), target_function=target)

    assert result.status == "error", result.data


@pytest.mark.asyncio
async def test_harness_accepts_a_qualified_cpp_name(workspace_dir, patched_workspace_config):
    from reversecore_mcp.tools.cve_hunter.harness_synthesizer import synthesize_fuzz_harness_impl

    path = workspace_dir / "lib-v1.2+api.hpp"
    path.write_text("int parse(const uint8_t *data, size_t size);\n")

    result = await synthesize_fuzz_harness_impl(str(path), target_function="codec::Reader::parse")

    assert result.status == "success", result.message


# ---------------------------------------------------------------------------
# C++ functions by qualified name
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("target", "symbol"),
    [
        ("app::Widget::run", "app::Widget::run(char const*)"),
        ("app::parse", "dbg.app::parse(char const*)"),
        ("app::Widget::size", "app::Widget::size() const"),
    ],
)
def test_qualified_cpp_name_matches_a_symbol_with_parameters(target, symbol):
    assert r2_analysis._same_function_match(target, symbol) is not None


def test_suggested_names_can_be_passed_back():
    from reversecore_mcp.core.validators import validate_address_format

    symbols = [
        {
            "name": "app::Widget::run(char const*)",
            "flagname": "sym.app::Widget::run_char_const_",
        }
    ]

    suggestions = r2_analysis._similar_symbol_names("Widget::run", symbols)

    assert suggestions == ["sym.app::Widget::run_char_const_"]
    for name in suggestions:
        validate_address_format(name, "target_function")


# ---------------------------------------------------------------------------
# Reports: ended sessions survive a rollback and either spelling of a path
# ---------------------------------------------------------------------------


@pytest.fixture
def report_tools(tmp_path):
    from reversecore_mcp.tools.report.report_tools import ReportTools, default_template_dir

    return ReportTools(template_dir=default_template_dir(), output_dir=tmp_path / "reports")


@pytest.mark.asyncio
async def test_rollback_restores_which_session_ended_last(report_tools):
    from reversecore_mcp.core import transaction

    first = (await report_tools.start_session())["session_id"]
    await report_tools.end_session()
    with patch.object(transaction, "_get_report_tools", return_value=report_tools):
        state = transaction._capture_report_state()
        await report_tools.start_session()
        await report_tools.end_session()
        transaction._restore_report_state(state)

    report = await report_tools.create_report()

    assert report["session_id"] == first


@pytest.mark.asyncio
async def test_ended_session_is_found_by_either_spelling_of_the_sample(
    report_tools, workspace_dir, patched_workspace_config
):
    sample = workspace_dir / "sample.bin"
    sample.write_bytes(b"\x7fELF")
    session = (await report_tools.start_session(sample_path="sample.bin"))["session_id"]
    await report_tools.end_session()

    report = await report_tools.create_report(sample_path=str(sample))

    assert report["session_id"] == session


# ---------------------------------------------------------------------------
# Triage: UCRT imports and everyday crash messages
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("symbol", "api"),
    [
        ("imp.api-ms-win-crt-stdio-l1-1-0.dll___stdio_common_vsprintf", "vsprintf"),
        ("imp.api-ms-win-crt-stdio-l1-1-0.dll___stdio_common_vsscanf", "scanf"),
        ("__stdio_common_vfscanf", "scanf"),
    ],
)
def test_ucrt_stdio_imports_are_dangerous_calls(symbol, api):
    from reversecore_mcp.tools.common import meta_tools

    assert api in meta_tools._match_apis([symbol], meta_tools._DANGEROUS_CALLS)


@pytest.mark.parametrize(
    "message",
    [
        "Thread 1, stop reason = EXC_BAD_ACCESS (code=1, address=0x0)",
        "Bus error",
        "Illegal instruction: 4",
        "Floating point exception",
        "Aborted",
        "BUG: KASAN: use-after-free in kmem_cache_free",
        "munmap_chunk(): invalid pointer",
        "corrupted size vs. prev_size",
        "Exception code: 0xC0000374",
        "Exception code: c0000409",
        "EXCEPTION_STACK_OVERFLOW",
        "thread 'main' panicked at src/main.rs:4:5",
    ],
)
def test_everyday_crash_messages_are_recognised(message):
    from reversecore_mcp.tools.common import meta_tools

    assert meta_tools._parse_crash_trace(message) is not None


@pytest.mark.parametrize("text", ["sample.bin", "the upload was aborted by the user", "hello"])
def test_ordinary_text_is_not_a_crash(text):
    from reversecore_mcp.tools.common import meta_tools

    assert meta_tools._parse_crash_trace(text) is None


# ---------------------------------------------------------------------------
# radare2 version differences
# ---------------------------------------------------------------------------


def test_no_command_relies_on_a_step_count_argument_for_aes():
    """radare2 before 6.2 mis-executes "aes N" across a call or jump; "Naes" is exact."""
    package = Path(r2_helpers.__file__).resolve().parents[1]
    counted = re.compile(r"""(?<=["'; ])aes (\{|\d)""")
    offenders = [
        f"{path.relative_to(package)}:{number}"
        for path in package.rglob("*.py")
        for number, line in enumerate(path.read_text().splitlines(), 1)
        if counted.search(line) and not line.lstrip().startswith("#")
    ]

    assert offenders == []


@pytest.mark.parametrize(
    ("help_text", "expected"),
    [
        ("  -c [cmd]   run given command on every RCore instance\n", ["-A", "-c", "aac", "-C"]),
        ("  -c         count of changes\n", ["-A", "-C"]),
    ],
)
def test_radiff2_is_only_given_commands_when_it_can_run_them(help_text, expected):
    """In radare2 5.x "-c" takes no value, so "aac" would be read as a file name."""
    diff_tools._radiff2_takes_commands.cache_clear()
    completed = subprocess.CompletedProcess(["radiff2", "-h"], 1, stdout=help_text, stderr="")

    with patch.object(diff_tools.subprocess, "run", return_value=completed):
        command = diff_tools._code_diff_command("a", "b")
    diff_tools._radiff2_takes_commands.cache_clear()

    assert command == ["radiff2", *expected, "a", "b"]


# ---------------------------------------------------------------------------
# symbolic execution must not claim more than its input model explored
# ---------------------------------------------------------------------------

_GUARDED_SINK = """
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
void sink(void) {{ system("id"); }}
int main(void) {{ {body} sink(); return 0; }}
"""


def _explore_sink(tmp_path: Path, body: str, source_api: str) -> dict:
    """Compile a program that calls sink() behind ``body`` and ask angr for a path to it."""
    angr = pytest.importorskip("angr")
    if not sys.platform.startswith("linux") or not shutil.which("gcc"):
        pytest.skip("needs a Linux C toolchain")
    source = tmp_path / "guard.c"
    source.write_text(_GUARDED_SINK.format(body=body))
    binary = tmp_path / "guard"
    subprocess.run(
        ["gcc", "-O0", "-fno-stack-protector", "-no-pie", "-o", str(binary), str(source)],
        check=True,
        capture_output=True,
        timeout=120,
    )
    symbol = angr.Project(str(binary), auto_load_libs=False).loader.find_symbol("sink")
    worker = importlib.import_module("scripts.angr_worker")
    return worker.run_symbolic_execution(
        str(binary),
        None,
        symbol.rebased_addr,
        source_api=source_api,
        sink_api="system",
        check_taint=True,
    )


@pytest.mark.parametrize(
    ("source_api", "body"),
    [
        ("fread", "char h[128] = {0}; if (fread(h, sizeof h, 1, stdin) != 1) return 1;"),
        ("read", "char b[64] = {0}; long n = read(0, b, 63); if (n <= 0 || n > 16) return 1;"),
    ],
)
def test_a_modelled_read_length_is_not_proof_of_unreachability(tmp_path, source_api, body):
    result = _explore_sink(tmp_path, body, source_api)

    assert result["satisfiable"] is False, result
    assert result["reachability"] == "not_found", result
    assert result["exploration_complete"] is False
    assert any(source_api in reason for reason in result["incomplete_reasons"]), result


def test_a_sink_that_no_input_reaches_is_still_unreachable(tmp_path):
    body = "volatile int off = 0; if (!off) return 1;"

    result = _explore_sink(tmp_path, body, "read")

    assert result["reachability"] == "unreachable", result


def test_dormant_detector_does_not_advertise_a_hypothesis_it_rejects():
    from reversecore_mcp.tools.malware.dormant_detector import dormant_detector

    assert '"args"' not in (dormant_detector.__doc__ or "")
