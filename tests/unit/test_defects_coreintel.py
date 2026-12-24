"""Regression tests for defects in the resources, transfer, tiered, planner and cache code."""

from __future__ import annotations

import json
import shutil
import struct
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import jsonschema
import pytest
from fastmcp import FastMCP

from reversecore_mcp.core import analysis_cache, planner, tiered
from reversecore_mcp.core.annotation_transfer import CrossBinaryTransferEngine
from reversecore_mcp.core.result import ToolError, ToolResult, ToolSuccess, failure, success
from reversecore_mcp.resources import _calculate_file_hashes, register_resources

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_YARA = "reversecore_mcp.tools.malware.yara_tools.run_yara"
_CAPA = "reversecore_mcp.tools.analysis.capa_tools.run_capa"
_DORMANT = "reversecore_mcp.tools.malware.dormant_detector.dormant_detector"
_R2 = "reversecore_mcp.tools.radare2.r2_analysis.run_radare2"
_LIEF = "reversecore_mcp.tools.analysis.lief_tools.parse_binary_with_lief"
_PACKER = "reversecore_mcp.tools.analysis.die_tools.detect_packer"


def _resources() -> dict[str, Any]:
    registered: dict[str, Any] = {}
    mcp = MagicMock()

    def capture(uri: str, **_kwargs: Any):
        def decorator(func):
            registered[uri.removeprefix("reversecore://{filename}/")] = func
            return func

        return decorator

    mcp.resource = capture
    register_resources(mcp)
    return registered


@pytest.fixture
def workspace(patched_config, patched_workspace_config) -> Path:
    path = patched_config.workspace
    (path / "sample.bin").write_bytes(b"\x7fELF" + b"\x00" * 64)
    return path


def _tiny_elf() -> bytes:
    """A 140-byte static ELF64 executable radare2 can analyse (entry at 0x400078)."""
    code = bytes.fromhex("e807000000b83c0000000f05554889e531c05dc3")
    base, offset = 0x400000, 64 + 56
    size = offset + len(code)
    header = b"\x7fELF\x02\x01\x01" + bytes(9)
    header += struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, base + offset, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    program = struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, size, size, 0x1000)
    return header + program + code


async def _tool_schemas() -> dict[str, dict[str, Any]]:
    from reversecore_mcp import server

    tools = await server.mcp.list_tools(run_middleware=False)
    return {tool.name: tool.parameters for tool in tools}


def _assert_values_match(schema: dict[str, Any], arguments: dict[str, Any], label: str) -> None:
    unknown = set(arguments) - set(schema.get("properties", {}))
    assert not unknown, f"{label}: unknown arguments {sorted(unknown)}"
    jsonschema.validate(arguments, {**schema, "required": []})


# ---------------------------------------------------------------------------
# B4: resources must not turn a failed analysis into a clean verdict
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("resource", ["signatures", "imports", "exports"])
async def test_resource_for_missing_file_is_an_error(workspace, resource):
    result = await _resources()[resource]("nope.exe")

    assert result.startswith("Error")
    assert "nope.exe" in result
    assert "No YARA signatures matched" not in result
    assert "No dormant anomalies" not in result
    assert "No imported functions" not in result
    assert "No exported symbols" not in result


@pytest.mark.asyncio
async def test_signatures_names_every_failed_engine(workspace):
    with (
        patch(_YARA, AsyncMock(return_value=failure("YARA_ERROR", "rules did not compile"))),
        patch(_CAPA, AsyncMock(side_effect=RuntimeError("capa crashed"))),
        patch(_DORMANT, AsyncMock(return_value=failure("TIMEOUT", "radare2 timed out"))),
    ):
        result = await _resources()["signatures"]("sample.bin")

    assert "INCOMPLETE" in result
    for reason in ("rules did not compile", "capa crashed", "radare2 timed out"):
        assert reason in result
    for verdict in (
        "No YARA signatures matched",
        "No CAPA capabilities detected",
        "No MITRE ATT&CK techniques mapped",
        "No dormant anomalies detected",
    ):
        assert verdict not in result


@pytest.mark.asyncio
async def test_signatures_keeps_negative_verdicts_of_engines_that_ran(workspace):
    with (
        patch(_YARA, AsyncMock(return_value=success({"matches": []}))),
        patch(_CAPA, AsyncMock(return_value=failure("CAPA_NOT_INSTALLED", "CAPA is missing"))),
        patch(
            _DORMANT,
            AsyncMock(return_value=success({"orphan_functions": [], "suspicious_logic": []})),
        ),
    ):
        result = await _resources()["signatures"]("sample.bin")

    assert "No YARA signatures matched." in result
    assert "No dormant anomalies detected." in result
    assert "CAPA is missing" in result
    assert "No CAPA capabilities detected" not in result
    assert "No MITRE ATT&CK techniques mapped" not in result


@pytest.mark.asyncio
@pytest.mark.parametrize("resource", ["imports", "exports"])
async def test_symbols_unparsed_file_is_not_reported_as_empty(workspace, resource):
    """radare2 returns [] for files it cannot parse, so LIEF failing means unknown."""
    with (
        patch(_R2, AsyncMock(return_value=success("[]"))),
        patch(_LIEF, return_value=failure("LIEF_ERROR", "Unsupported binary format")),
    ):
        result = await _resources()[resource]("sample.bin")

    assert result.startswith("Error")
    assert "Unsupported binary format" in result


@pytest.mark.asyncio
@pytest.mark.parametrize("resource", ["imports", "exports"])
async def test_symbols_report_both_engine_failures(workspace, resource):
    with (
        patch(_R2, AsyncMock(side_effect=RuntimeError("r2 crashed"))),
        patch(_LIEF, return_value=failure("LIEF_ERROR", "bad headers")),
    ):
        result = await _resources()[resource]("sample.bin")

    assert result.startswith("Error")
    assert "r2 crashed" in result
    assert "bad headers" in result


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("resource", "key", "name"),
    [("imports", "imported_functions", "ptrace"), ("exports", "exported_functions", "do_init")],
)
async def test_symbols_lief_fallback_reads_elf_and_macho_lists(workspace, resource, key, name):
    """LIEF reports ELF and Mach-O symbols as strings, not under the PE keys."""
    data = {"format": "elf", key: [f"0x0000001000: {name} (0x0010 bytes)"]}
    with (
        patch(_R2, AsyncMock(return_value=failure("R2_ERROR", "no r2"))),
        patch(_LIEF, return_value=success(data)),
    ):
        result = await _resources()[resource]("sample.bin")

    assert f"`{name}`" in result
    assert "No imported functions" not in result
    assert "No exported symbols" not in result
    assert "no r2" in result


@pytest.mark.asyncio
@pytest.mark.parametrize("resource", ["imports", "exports"])
async def test_symbols_headers_only_parse_is_not_a_negative_verdict(workspace, resource):
    data = {"format": "pe", "_diagnostics": {"parse_mode": "headers_only (file > 500MB)"}}
    with (
        patch(_R2, AsyncMock(return_value=failure("R2_ERROR", "timed out"))),
        patch(_LIEF, return_value=success(data)),
    ):
        result = await _resources()[resource]("sample.bin")

    assert result.startswith("Error")


@pytest.mark.asyncio
async def test_metadata_does_not_report_clean_values_for_failed_engines(workspace):
    with (
        patch(_LIEF, return_value=failure("LIEF_ERROR", "bad headers")),
        patch(_PACKER, AsyncMock(return_value=failure("DIE_ERROR", "scanner broke"))),
    ):
        result = await _resources()["metadata"]("sample.bin")

    assert "scanner broke" in result
    assert "bad headers" in result
    assert "None detected" not in result
    assert "No mitigations identified" not in result
    assert "**Total Sections**: 0" not in result


def test_hashes_of_unreadable_file_are_not_fabricated(tmp_path):
    with pytest.raises(OSError):
        _calculate_file_hashes(str(tmp_path / "gone.bin"))


@pytest.mark.asyncio
async def test_context_reports_failed_structure_recovery(workspace):
    with (
        patch(
            "reversecore_mcp.resources.r2_analyze_function",
            AsyncMock(return_value=success({"name": "main", "offset": 4096})),
        ),
        patch(
            "reversecore_mcp.resources.r2_recover_structures",
            AsyncMock(return_value=failure("ANALYSIS_ERROR", "no types recovered")),
        ),
    ):
        result = await _resources()["func/{address}/context"]("sample.bin", "main")

    assert "no types recovered" in result
    assert "No local variables or structures recovered" not in result


# ---------------------------------------------------------------------------
# B5: radare2 6 renamed the function 'offset' key to 'addr'
# ---------------------------------------------------------------------------


class _FakeProcess:
    def __init__(self, stdout: str) -> None:
        self._stdout = stdout.encode()

    async def communicate(self) -> tuple[bytes, bytes]:
        return self._stdout, b""


@pytest.mark.asyncio
@pytest.mark.parametrize("address_key", ["addr", "offset"])
async def test_extract_functions_reads_radare2_address_key(address_key, tmp_path):
    aflj = json.dumps([{address_key: 0x401000, "name": "main", "size": 16}])

    async def fake_exec(*cmd, **_kwargs):
        return _FakeProcess(aflj if "aflj" in cmd[2] else "554889e5")

    module = "reversecore_mcp.core.annotation_transfer"
    with (
        patch(f"{module}.shutil.which", return_value="/usr/bin/r2"),
        patch(f"{module}.validate_file_path", return_value=tmp_path / "a.bin"),
        patch(f"{module}.asyncio.create_subprocess_exec", side_effect=fake_exec),
    ):
        functions = await CrossBinaryTransferEngine().extract_functions("a.bin")

    assert [(f.name, f.offset, f.address) for f in functions] == [("main", 0x401000, "0x401000")]
    assert functions[0].opcode_hash


@pytest.mark.asyncio
@pytest.mark.skipif(shutil.which("r2") is None, reason="radare2 not available")
async def test_extract_functions_with_installed_radare2(workspace):
    (workspace / "tiny.elf").write_bytes(_tiny_elf())

    functions = await CrossBinaryTransferEngine().extract_functions(str(workspace / "tiny.elf"))

    assert 0x400078 in [f.offset for f in functions]
    assert all(f.opcode_hash for f in functions)


@pytest.mark.asyncio
@pytest.mark.parametrize("address_key", ["addr", "offset"])
async def test_function_list_resource_shows_addresses(workspace, address_key):
    aflj = json.dumps([{address_key: 0x401000, "name": "main", "size": 16}])
    with patch(_R2, AsyncMock(return_value=success(aflj))):
        result = await _resources()["functions"]("sample.bin")

    assert "- `main` @ 0x401000 (size: 16 bytes)" in result


# ---------------------------------------------------------------------------
# B6: tiered sub-agents and the universal router
# ---------------------------------------------------------------------------

_AGENT_SCENARIOS: list[tuple[str, str, str, dict[str, Any]]] = [
    ("vulnerability_hunter", "rop exploit heap crash", "a.bin", {
        "crash_file": "crash.txt", "target_object": "session",
    }),
    ("forensics", "pcap", "a.pcap", {}),
    ("forensics", "memory", "a.dmp", {}),
    ("forensics", "disk", "a.img", {}),
    ("malware_analyst", "vaccine", "a.bin", {
        "threat_report": {"function": "f", "address": "0x1", "instruction": "cmp", "reason": "r"},
    }),
    ("deobfuscator", "api hash", "a.bin", {}),
    ("symbolic_engine", "taint", "a.bin", {"source": "recv", "sink": "strcpy"}),
    ("symbolic_engine", "taint", "a.bin", {"sources": ["recv"], "sinks": ["system"]}),
    ("symbolic_engine", "reach", "a.bin", {"target_address": "0x401000"}),
    ("diff_analyst", "diff", "a.bin", {"target_path": "b.bin"}),
    ("source_auditor", "audit", "a.c", {}),
    ("source_auditor", "rebuild", "a.bin", {"address": "main"}),
    ("modern_runtime", "electron", "a.asar", {}),
    ("modern_runtime", "unity", "global-metadata.dat", {}),
    ("modern_runtime", "go", "a.bin", {}),
]  # fmt: skip


@pytest.mark.asyncio
@pytest.mark.parametrize(("agent_name", "task", "file_path", "params"), _AGENT_SCENARIOS)
async def test_agent_tool_calls_match_the_registered_schemas(agent_name, task, file_path, params):
    schemas = await _tool_schemas()
    calls: list[tuple[str, dict[str, Any]]] = []

    async def record(_mcp, name, arguments):
        calls.append((name, arguments))
        return {"ok": True}

    agent = tiered.AgentRegistry().get_agent(agent_name)
    assert agent is not None
    with patch.object(tiered, "_call_tool_safe", record):
        report = await agent.run(MagicMock(), task, file_path, params)

    assert report["status"] == "success"
    assert report["tools_invoked"] == [name for name, _ in calls]
    for name, arguments in calls:
        schema = schemas[name]
        missing = set(schema.get("required", [])) - set(arguments)
        assert not missing, f"{name}: missing arguments {sorted(missing)}"
        _assert_values_match(schema, arguments, name)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("agent_name", "task", "params", "tool", "parameter"),
    [
        ("diff_analyst", "diff", {}, "patch_diff_1day", "target_path"),
        ("symbolic_engine", "reach", {}, "verify_path_and_get_args", "target_addr"),
        ("malware_analyst", "vaccine", {}, "adaptive_vaccine", "threat_report"),
        ("vulnerability_hunter", "crash", {}, "triage_crash", "crash_file"),
    ],
)
async def test_agent_asks_for_missing_input_instead_of_calling(
    agent_name, task, params, tool, parameter
):
    calls: list[str] = []

    async def record(_mcp, name, _arguments):
        calls.append(name)
        return {"ok": True}

    agent = tiered.AgentRegistry().get_agent(agent_name)
    assert agent is not None
    with patch.object(tiered, "_call_tool_safe", record):
        report = await agent.run(MagicMock(), task, "a.bin", params)

    assert tool not in calls
    assert tool not in report["tools_invoked"]
    assert report["needs_input"] == [parameter]
    assert report["status"] == ("partial" if calls else "error")
    assert not report["summary"].startswith("Completed")


def _forensics_app(*, failing: set[str]) -> FastMCP:
    app = FastMCP("forensics")

    def make(tool_name: str):
        async def tool(pcap_path: str) -> ToolResult:
            if tool_name in failing:
                return failure("VALIDATION_ERROR", f"{tool_name} cannot read {pcap_path}")
            return success({"tool": tool_name})

        return tool

    for name in ("pcap_analyze", "pcap_extract_c2", "pcap_extract_dns"):
        app.tool(name=name)(make(name))
    return app


@pytest.mark.asyncio
async def test_agent_with_only_failed_steps_is_an_error():
    app = _forensics_app(failing={"pcap_analyze", "pcap_extract_c2", "pcap_extract_dns"})

    result = await tiered.call_expert_agent(app, "forensics", "pcap", "x.pcap")

    assert isinstance(result, ToolError)
    assert result.error_code == "AGENT_STEPS_FAILED"
    assert "pcap_analyze cannot read x.pcap" in result.message
    assert result.details is not None
    assert result.details["status"] == "error"
    assert [f["status"] for f in result.details["findings"]] == ["error"] * 3


@pytest.mark.asyncio
async def test_agent_with_some_failed_steps_is_partial():
    app = _forensics_app(failing={"pcap_extract_c2"})

    result = await tiered.call_expert_agent(app, "forensics", "pcap", "x.pcap")

    assert isinstance(result, ToolSuccess)
    assert result.data["status"] == "partial"
    assert result.warnings
    assert "pcap_extract_c2" in result.data["summary"]


@pytest.mark.asyncio
async def test_router_propagates_inner_tool_errors():
    app = _forensics_app(failing={"pcap_analyze"})

    failed = await tiered.execute_domain_tool(app, "pcap_analyze", {"pcap_path": "x.pcap"})
    passed = await tiered.execute_domain_tool(app, "pcap_extract_dns", {"pcap_path": "x.pcap"})

    assert isinstance(failed, ToolError)
    assert failed.error_code == "VALIDATION_ERROR"
    assert failed.message == "pcap_analyze cannot read x.pcap"
    assert isinstance(passed, ToolSuccess)


# ---------------------------------------------------------------------------
# B7: every recommended step must be invocable, or say what it still needs
# ---------------------------------------------------------------------------

# Constants a plan may supply on its own; every other value must be the target.
_PLAN_CONSTANTS = {"main", "/", "full_analysis", "Incident Adversary Activity", 4096}


@pytest.mark.asyncio
@pytest.mark.parametrize("target", [None, "sample.bin"])
async def test_planned_steps_are_invocable(target):
    schemas = await _tool_schemas()
    for objective in sorted(planner.AnalysisObjective.ALL):
        for fmt in sorted(planner.SampleFormat.ALL):
            plan = planner.generate_analysis_plan(
                target_file=target, file_format=fmt, objective=objective, depth="deep"
            )
            for step in plan.primary_steps:
                label = f"{objective}/{fmt}/{step.tool}"
                schema = schemas[step.tool]
                needed = set(step.needs_input)
                assert needed <= set(schema["properties"]), f"{label}: {sorted(needed)}"
                assert not needed & set(step.parameters), label
                missing = set(schema.get("required", [])) - set(step.parameters) - needed
                assert not missing, f"{label}: missing {sorted(missing)}"
                _assert_values_match(schema, step.parameters, label)
                invented = [
                    value
                    for value in step.parameters.values()
                    if value not in _PLAN_CONSTANTS and value != target
                ]
                assert not invented, f"{label}: placeholder values {invented}"


def test_plan_lists_values_it_cannot_know():
    plan = planner.generate_analysis_plan(
        target_file="old.bin", file_format="pe", objective="patch_review", depth="deep"
    )
    steps = {step.tool: step for step in plan.primary_steps}

    assert steps["diff_binaries"].parameters == {"file_path_a": "old.bin"}
    assert steps["diff_binaries"].needs_input == ["file_path_b"]
    assert steps["analyze_patch_diff_auto"].needs_input == ["file_path_new"]
    assert steps["r2_simulate_patch"].needs_input == ["address", "patch_bytes"]
    assert steps["run_file"].needs_input == []


@pytest.mark.parametrize("fmt", ["pe", "pcap", "memory", "disk"])
def test_plan_states_one_of_requirements(fmt):
    """Tools whose schema marks nothing required still need some input to do anything."""
    plan = planner.generate_analysis_plan(file_format=fmt, objective="forensics", depth="deep")
    for step in plan.primary_steps:
        if step.tool == "extract_iocs":
            assert "file_path" in step.needs_input
        if step.tool == "generate_sigma_rule":
            assert "iocs" in step.needs_input


# ---------------------------------------------------------------------------
# B11: cache import without Redis
# ---------------------------------------------------------------------------

_HASH = "a" * 64


def _pack() -> dict[str, Any]:
    entry = json.dumps({"status": "success", "data": "int f(void) {}"})
    return {
        "format": "rcpack",
        "version": "1.0",
        "file_hash": _HASH,
        "entries": [
            {"function_address": a, "decompiler": "ghidra", "status": "success", "data": entry}
            for a in ("main", "fcn2")
        ],
    }


def _unreachable_redis() -> AsyncMock:
    client = AsyncMock()
    client.setex.side_effect = ConnectionError("Connection refused")
    return client


@pytest.mark.asyncio
async def test_import_counts_persisted_rows_when_redis_is_down(patched_config):
    with patch.object(analysis_cache, "get_redis_client", return_value=_unreachable_redis()):
        count = await analysis_cache.import_cache_data(_pack())

    exported = await analysis_cache.export_cache_by_hash(_HASH)
    assert count == 2
    assert sorted(e["function_address"] for e in exported["entries"]) == ["fcn2", "main"]


@pytest.mark.asyncio
async def test_import_tool_succeeds_without_redis(workspace):
    from reversecore_mcp.tools.analysis.cache_tools import import_analysis_cache

    pack_path = workspace / "pack.rcpack"
    pack_path.write_text(json.dumps(_pack()), encoding="utf-8")

    with patch.object(analysis_cache, "get_redis_client", return_value=_unreachable_redis()):
        result = await import_analysis_cache(str(pack_path))

    assert isinstance(result, ToolSuccess), result
    assert result.metadata is not None
    assert result.metadata["imported_count"] == 2


@pytest.mark.asyncio
async def test_import_tool_reports_a_failed_database_write(workspace):
    from reversecore_mcp.tools.analysis.cache_tools import import_analysis_cache

    pack_path = workspace / "pack.rcpack"
    pack_path.write_text(json.dumps(_pack()), encoding="utf-8")

    with (
        patch.object(analysis_cache, "_get_sqlite_conn", side_effect=OSError("disk is full")),
        patch.object(analysis_cache, "get_redis_client", return_value=None),
    ):
        result = await import_analysis_cache(str(pack_path))

    assert isinstance(result, ToolError)
    assert result.error_code != "CACHE_IMPORT_EMPTY"
    assert "disk is full" in result.message
