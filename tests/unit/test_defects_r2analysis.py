"""Regression tests for the radare2 analysis defects (group ``r2analysis``).

Tests that need the real engine compile a small C program and are skipped when
radare2 or a C compiler is missing. The remaining tests feed the tools output in
the shapes radare2 actually emits.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from reversecore_mcp.core import r2_helpers
from reversecore_mcp.core.analysis_cache import set_cached_decompile
from reversecore_mcp.core.exceptions import ExecutionTimeoutError, ToolExecutionError
from reversecore_mcp.core.result import success
from reversecore_mcp.tools.radare2 import r2_analysis, r2_db, r2ghidra_tools

UNKNOWN = "sym.no_such_function"

C_SOURCE = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void danger(const char *in, int n) {
    char buf[64];
    char cmd[32];
    volatile int a = n;
    volatile long b = n * 3L;
    if (n > 3) {
        strcpy(buf, in);
    } else {
        strcpy(buf, "fallback");
    }
    snprintf(cmd, sizeof(cmd), "echo %d %ld", a, b);
    system(cmd);
    puts(buf);
}

int helper(int x) {
    volatile int y = x * 2;
    return y + 1;
}

int main(int argc, char **argv) {
    printf("see http://aaa.example.com/payload\n");
    if (argc > 1) {
        danger(argv[1], helper(argc));
    }
    return helper(0);
}
"""


# ---------------------------------------------------------------------------
# Helpers and fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def compiled_binary(tmp_path_factory: pytest.TempPathFactory) -> Path:
    compiler = shutil.which("gcc") or shutil.which("clang") or shutil.which("cc")
    if not compiler or not shutil.which("r2"):
        pytest.skip("radare2 and a C compiler are required")
    build = tmp_path_factory.mktemp("r2analysis")
    source = build / "sample.c"
    source.write_text(C_SOURCE)
    output = build / "sample.bin"
    subprocess.run(
        [compiler, "-O0", "-fno-inline", "-fno-builtin", "-o", str(output), str(source)],
        check=True,
        capture_output=True,
    )
    return output


@pytest.fixture(autouse=True)
def no_redis():
    with patch("reversecore_mcp.core.analysis_cache.get_redis_client", return_value=None):
        yield


@pytest.fixture
def workspace(workspace_dir: Path, patched_workspace_config, patched_config) -> Path:
    return workspace_dir


@pytest.fixture
def binary(compiled_binary: Path, workspace: Path) -> Path:
    target = workspace / "sample.bin"
    shutil.copyfile(compiled_binary, target)
    return target


@pytest.fixture
def stub(workspace: Path) -> Path:
    """A file that exists but is only ever handed to a mocked radare2."""
    target = workspace / "stub.bin"
    target.write_bytes(b"\x7fELF" + b"\x00" * 64)
    return target


@pytest.fixture
def analysis_skipped(monkeypatch: pytest.MonkeyPatch):
    """Treat every file as too large for radare2 analysis."""
    for name in ("SMALL_FILE_MB", "MEDIUM_FILE_MB", "LARGE_FILE_MB"):
        monkeypatch.setattr(r2_helpers, name, 0)
    r2_helpers.get_adaptive_analysis_level.cache_clear()
    yield
    r2_helpers.get_adaptive_analysis_level.cache_clear()


async def _function_name(binary: Path, suffix: str) -> str:
    """Return the radare2 name of a function (``sym.x`` on ELF, ``sym._x`` on Mach-O)."""
    output, _ = await r2_helpers.execute_r2_command(binary, ["aflj"])
    for function in r2_helpers.parse_json_output(output):
        if re.fullmatch(rf"(?:sym\.|dbg\.)_?{suffix}", function["name"]):
            return function["name"]
    raise AssertionError(f"radare2 did not list a function for {suffix!r}")


def _resolved(output: str, address: int = 0x401000) -> str:
    """Radare2 output of a command that was preceded by a successful symbol seek."""
    marker = r2_helpers.SEEK_MARKER
    return f"{marker}\n{address:#x}\n{marker}\n{output}"


def _mock_r2(module, **kwargs):
    return patch.object(module, "_execute_r2_command", new_callable=AsyncMock, **kwargs)


# ---------------------------------------------------------------------------
# A2 / C2: information commands, and what skipped analysis may report
# ---------------------------------------------------------------------------


class TestInfoCommands:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("command", ["iI", "iz", "izj", "ie", "is", "iS", "iSj"])
    async def test_info_command_returns_data(self, binary, command):
        result = await r2_analysis.run_radare2(str(binary), command)

        assert result.status == "success"
        assert result.data.strip() not in ("", "[]")

    @pytest.mark.asyncio
    async def test_info_command_returns_data_when_analysis_is_skipped(
        self, binary, analysis_skipped
    ):
        result = await r2_analysis.run_radare2(str(binary), "iz")

        assert result.status == "success"
        assert "example.com" in result.data

    @pytest.mark.asyncio
    async def test_function_list_reports_skipped_analysis(self, stub, analysis_skipped):
        with _mock_r2(r2_analysis, return_value=("", 0)):
            result = await r2_analysis.run_radare2(str(stub), "afl")

        assert result.status == "error"
        assert result.error_code == "ANALYSIS_SKIPPED"

    @pytest.mark.asyncio
    async def test_xrefs_report_skipped_analysis(self, stub, analysis_skipped):
        with _mock_r2(r2_analysis, return_value=(f"[]\n{r2_analysis._XREF_SECTION_MARKER}\n[]", 0)):
            result = await r2_analysis.analyze_xrefs(str(stub), "0x401000")

        assert result.status == "error"
        assert result.error_code == "ANALYSIS_SKIPPED"

    @pytest.mark.asyncio
    async def test_trace_reports_skipped_analysis(self, stub, analysis_skipped):
        result = await r2_analysis.trace_execution_path(str(stub), "0x401000")

        assert result.status == "error"
        assert result.error_code == "ANALYSIS_SKIPPED"

    @pytest.mark.asyncio
    async def test_call_graph_reports_skipped_analysis(self, stub, analysis_skipped):
        result = await r2ghidra_tools.r2_get_call_graph(str(stub), "0x401000")

        assert result.status == "error"
        assert result.error_code == "ANALYSIS_SKIPPED"


# ---------------------------------------------------------------------------
# C3: unknown symbols
# ---------------------------------------------------------------------------


class TestSeekCheck:
    def test_literal_addresses_need_no_check(self):
        for target in ("0x0", "0x401000", "4096", "0x401000+0x10"):
            assert r2_helpers.seek_commands(target) == [f"s {target}"]

    def test_literal_address_output_is_untouched(self):
        assert r2_helpers.split_seek_output("body", "0x10+2") == (0x12, "body")

    def test_unresolved_seek_is_detected(self):
        output = _resolved("main's bytes", r2_helpers.SEEK_SENTINEL)

        assert r2_helpers.split_seek_output(output, UNKNOWN)[0] is None

    def test_missing_check_output_fails_closed(self):
        with pytest.raises(ToolExecutionError):
            r2_helpers.split_seek_output("pseudo code", "main")

    def test_symbol_at_address_zero_resolves(self):
        assert r2_helpers.split_seek_output(_resolved("x", 0), "sym.first") == (0, "x")


class TestUnknownSymbol:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("target", [UNKNOWN, "no_such_function+0x10"])
    @pytest.mark.parametrize(
        "call",
        [
            r2ghidra_tools.r2_decompile,
            r2ghidra_tools.r2_analyze_function,
            r2ghidra_tools.r2_get_call_graph,
            r2ghidra_tools.r2_recover_structures,
            r2_db.r2_read_memory,
        ],
        ids=lambda f: f.__name__,
    )
    async def test_unknown_symbol_is_an_error(self, binary, call, target):
        result = await call(str(binary), target)

        assert result.status == "error"
        assert result.error_code == "SYMBOL_NOT_FOUND"

    @pytest.mark.asyncio
    async def test_patch_at_unknown_symbol_is_an_error(self, binary):
        result = await r2ghidra_tools.r2_simulate_patch(str(binary), UNKNOWN, "90909090")

        assert result.status == "error"
        assert result.error_code == "SYMBOL_NOT_FOUND"

    @pytest.mark.asyncio
    async def test_known_symbols_still_work(self, binary):
        danger = await _function_name(binary, "danger")

        analyzed = await r2ghidra_tools.r2_analyze_function(str(binary), danger)
        decompiled = await r2ghidra_tools.r2_decompile(str(binary), danger)
        memory = await r2_db.r2_read_memory(str(binary), "main", 8)
        patched = await r2ghidra_tools.r2_simulate_patch(str(binary), danger, "90909090")

        assert analyzed.status == "success"
        assert analyzed.data["name"] == danger
        assert analyzed.data["offset"] > 0
        assert decompiled.status == "success"
        assert r2_helpers.SEEK_MARKER not in decompiled.data["pseudo_c"]
        assert memory.status == "success"
        assert len(memory.data["json_bytes"]) == 8
        assert patched.status == "success"
        assert r2_helpers.SEEK_MARKER not in patched.data["original_disasm"]

    @pytest.mark.asyncio
    async def test_read_memory_reports_unreadable_output(self, stub):
        with _mock_r2(r2_db, return_value=("", 0)):
            result = await r2_db.r2_read_memory(str(stub), "0x401000", 4)

        assert result.status == "error"

    @pytest.mark.asyncio
    async def test_unverified_cache_entry_is_not_served(self, stub):
        """Entries written before symbols were verified may hold another function's code."""
        stale = success(
            {
                "function": UNKNOWN,
                "pseudo_c": "int main() {}",
                "full_pseudo_c": "int main() {}",
                "decompiler": "r2ghidra",
            }
        )
        await set_cached_decompile(stub, UNKNOWN, stale, use_ghidra=True)

        output = _resolved("", r2_helpers.SEEK_SENTINEL)
        with _mock_r2(r2ghidra_tools, return_value=(output, 0)):
            result = await r2ghidra_tools.r2_decompile(str(stub), UNKNOWN)

        assert result.status == "error"
        assert result.error_code == "SYMBOL_NOT_FOUND"


# ---------------------------------------------------------------------------
# C6: trace_execution_path
# ---------------------------------------------------------------------------


class TestTraceExecutionPath:
    @pytest.mark.asyncio
    async def test_finds_the_caller_of_a_function(self, binary):
        danger = await _function_name(binary, "danger")

        result = await r2_analysis.trace_execution_path(str(binary), danger)

        assert result.status == "success"
        assert result.metadata["path_count"] >= 1
        assert result.data["paths"][0].startswith("main ")

    @pytest.mark.asyncio
    async def test_reads_axtj_reference_types(self, stub):
        refs = {
            "0x1000": [
                {"from": 1, "type": "NULL", "name": "aav.0x1"},
                {"from": 2, "type": "DATA", "fcn_addr": 0x5000, "fcn_name": "table_user"},
                {"from": 3, "type": "CODE", "fcn_addr": 0x2000, "fcn_name": "thunk"},
            ],
            "0x2000": [{"from": 4, "type": "CALL", "fcn_addr": 0x3000, "fcn_name": "main"}],
        }

        async def fake(cmd, **_kwargs):
            script = cmd[cmd.index("-c") + 1]
            for address, found in refs.items():
                if f"axtj @ {address}" in script:
                    return json.dumps(found), 0
            return "[]", 0

        with patch.object(r2_analysis, "execute_subprocess_async", side_effect=fake):
            result = await r2_analysis.trace_execution_path(str(stub), "0x1000")

        assert result.data["paths"] == [
            "main (0x3000) -> thunk (0x2000) -> 0x1000 (0x1000)",
        ]

    @pytest.mark.asyncio
    async def test_chain_ends_where_no_call_reference_remains(self, stub):
        """A function only referenced as data still ends a path that reaches the sink."""

        async def fake(cmd, **_kwargs):
            script = cmd[cmd.index("-c") + 1]
            if "axtj @ 0x1000" in script:
                return json.dumps([{"type": "CALL", "fcn_addr": 0x2000, "fcn_name": "cb"}]), 0
            return json.dumps([{"type": "DATA", "fcn_addr": 0x3000, "fcn_name": "reg"}]), 0

        with patch.object(r2_analysis, "execute_subprocess_async", side_effect=fake):
            result = await r2_analysis.trace_execution_path(str(stub), "0x1000")

        assert result.data["paths"] == ["cb (0x2000) -> 0x1000 (0x1000)"]

    @pytest.mark.asyncio
    async def test_jump_back_to_a_function_entry_does_not_drop_the_path(self, stub):
        """A loop to the first instruction is a CODE reference, not another caller."""

        async def fake(cmd, **_kwargs):
            script = cmd[cmd.index("-c") + 1]
            if "axtj @ 0x1000" in script:
                return json.dumps([{"type": "CALL", "fcn_addr": 0x2000, "fcn_name": "loop"}]), 0
            return json.dumps([{"type": "CODE", "fcn_addr": 0x2000, "fcn_name": "loop"}]), 0

        with patch.object(r2_analysis, "execute_subprocess_async", side_effect=fake):
            result = await r2_analysis.trace_execution_path(str(stub), "0x1000")

        assert result.data["paths"] == ["loop (0x2000) -> 0x1000 (0x1000)"]

    @pytest.mark.asyncio
    async def test_two_call_sites_in_one_caller_are_one_path(self, stub):
        call = {"type": "CALL", "fcn_addr": 0x2000, "fcn_name": "main"}

        async def fake(cmd, **_kwargs):
            return json.dumps([{**call, "from": 0x2004}, {**call, "from": 0x2010}]), 0

        with patch.object(r2_analysis, "execute_subprocess_async", side_effect=fake):
            result = await r2_analysis.trace_execution_path(str(stub), "0x1000")

        assert result.data["paths"] == ["main (0x2000) -> 0x1000 (0x1000)"]

    @pytest.mark.asyncio
    async def test_unknown_target_is_an_error(self, binary):
        result = await r2_analysis.trace_execution_path(str(binary), "sym.zzqqxx")

        assert result.status == "error"
        assert result.error_code == "SYMBOL_NOT_FOUND"

    @pytest.mark.asyncio
    async def test_unreadable_xref_output_is_an_error(self, stub):
        with patch.object(
            r2_analysis, "execute_subprocess_async", new_callable=AsyncMock
        ) as execute:
            execute.return_value = ("", 0)
            result = await r2_analysis.trace_execution_path(str(stub), "0x1000")

        assert result.status == "error"

    @pytest.mark.asyncio
    async def test_analyze_xrefs_of_unknown_symbol_is_an_error(self, binary):
        result = await r2_analysis.analyze_xrefs(str(binary), UNKNOWN)

        assert result.status == "error"


# ---------------------------------------------------------------------------
# C7: call graph
# ---------------------------------------------------------------------------


class TestCallGraph:
    @pytest.mark.asyncio
    async def test_contains_callees_down_to_depth(self, binary):
        danger = await _function_name(binary, "danger")
        helper = await _function_name(binary, "helper")

        shallow = await r2ghidra_tools.r2_get_call_graph(str(binary), "main", depth=1)
        deep = await r2ghidra_tools.r2_get_call_graph(str(binary), "main", depth=2)

        assert shallow.status == "success"
        edges = shallow.data["edges"]
        assert {"from": "main", "to": danger} in edges
        assert {"from": "main", "to": helper} in edges
        assert not any(edge["from"] == danger for edge in edges)
        assert any(
            edge["from"] == danger and edge["to"].endswith("system") for edge in deep.data["edges"]
        )

    @pytest.mark.asyncio
    async def test_contains_callers(self, binary):
        danger = await _function_name(binary, "danger")

        result = await r2ghidra_tools.r2_get_call_graph(str(binary), danger, depth=1)

        assert {"from": "main", "to": danger} in result.data["edges"]

    @pytest.mark.asyncio
    async def test_walks_agcj_in_both_directions(self, stub):
        graph = [
            {"name": "entry0", "imports": ["main"]},
            {"name": "main", "imports": ["a"]},
            {"name": "a", "imports": ["b", "a"]},
            {"name": "b", "imports": ["c"]},
            {"name": "other", "imports": ["a"]},
        ]
        output = "\n".join(
            [json.dumps([{"name": "a"}]), r2ghidra_tools._GRAPH_MARKER, json.dumps(graph)]
        )

        with _mock_r2(r2ghidra_tools, return_value=(output, 0)):
            result = await r2ghidra_tools.r2_get_call_graph(str(stub), "0x1000", depth=2)

        edges = {(edge["from"], edge["to"]) for edge in result.data["edges"]}
        assert edges == {
            ("a", "a"),
            ("a", "b"),
            ("b", "c"),
            ("main", "a"),
            ("other", "a"),
            ("entry0", "main"),
        }

    @pytest.mark.asyncio
    async def test_unparsable_graph_is_an_error(self, stub):
        output = "\n".join([json.dumps([{"name": "a"}]), r2ghidra_tools._GRAPH_MARKER, ""])

        with _mock_r2(r2ghidra_tools, return_value=(output, 0)):
            result = await r2ghidra_tools.r2_get_call_graph(str(stub), "0x1000")

        assert result.status == "error"


# ---------------------------------------------------------------------------
# C9: control flow graph
# ---------------------------------------------------------------------------


class TestFunctionGraph:
    @pytest.mark.asyncio
    async def test_blocks_have_their_own_addresses(self, binary):
        danger = await _function_name(binary, "danger")

        result = await r2_analysis.generate_function_graph(str(binary), danger)

        assert result.status == "success"
        nodes = re.findall(r"^\s+(N_0x[0-9a-f]+)\[", result.data, re.MULTILINE)
        targets = re.findall(r"\|(?:True|False)\| (N_0x[0-9a-f]+)", result.data)
        assert len(nodes) > 1
        assert len(set(nodes)) == len(nodes)
        assert targets
        assert set(targets) <= set(nodes)

    def test_reads_the_radare2_6_address_key(self):
        graph = json.dumps([{"blocks": [{"addr": 0x1000, "ops": []}]}])

        assert "N_0x1000" in r2_analysis._radare2_json_to_mermaid(graph)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("graph_format", ["mermaid", "json", "dot", "png"])
    async def test_unknown_symbol_is_an_error(self, binary, graph_format):
        result = await r2_analysis.generate_function_graph(
            str(binary), UNKNOWN, format=graph_format
        )

        assert result.status == "error"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("output", ["", "[]", "not json", '[{"blocks": []}]'])
    async def test_empty_graph_output_is_an_error(self, stub, output):
        with _mock_r2(r2_analysis, return_value=(output, len(output))):
            result = await r2_analysis.generate_function_graph(str(stub), "0x1000")

        assert result.status == "error"

    @pytest.mark.asyncio
    async def test_errors_are_not_cached(self, workspace):
        target = workspace / "later.bin"
        graph = json.dumps([{"blocks": [{"addr": 0x1000, "ops": [{"opcode": "nop"}]}]}])

        missing = await r2_analysis.generate_function_graph(str(target), "0x1000")
        target.write_bytes(b"\x90" * 16)
        with _mock_r2(r2_analysis, return_value=(graph, len(graph))):
            present = await r2_analysis.generate_function_graph(str(target), "0x1000")

        assert missing.status == "error"
        assert present.status == "success"

    @pytest.mark.asyncio
    async def test_cache_follows_the_file_contents(self, workspace):
        target = workspace / "replaced.bin"
        target.write_bytes(b"\x90" * 16)
        first = json.dumps([{"blocks": [{"addr": 0x1000, "ops": []}]}])
        second = json.dumps([{"blocks": [{"addr": 0x2000, "ops": []}]}])

        with _mock_r2(r2_analysis, return_value=(first, len(first))) as execute:
            original = await r2_analysis.generate_function_graph(str(target), "0x1000")
            repeated = await r2_analysis.generate_function_graph(str(target), "0x1000")
            assert execute.await_count == 1
        target.write_bytes(b"\x90" * 32)
        with _mock_r2(r2_analysis, return_value=(second, len(second))):
            replaced = await r2_analysis.generate_function_graph(str(target), "0x1000")

        assert "N_0x1000" in original.data
        assert repeated.metadata["cache_hit"] is True
        assert "N_0x2000" in replaced.data


# ---------------------------------------------------------------------------
# C10: annotation database location
# ---------------------------------------------------------------------------


class TestAnnotationDatabaseLocation:
    @pytest.mark.asyncio
    async def test_defaults_to_the_workspace(self, stub, workspace, monkeypatch):
        monkeypatch.delenv("R2GHIDRA_DB_PATH", raising=False)

        added = await r2_db.r2_add_bookmark(str(stub), "0x1000", "note")
        listed = await r2_db.r2_list_bookmarks(str(stub))

        assert added.status == "success"
        assert listed.data["count"] == 1
        assert (workspace / ".r2db").is_file()

    def test_transaction_snapshots_use_the_same_database(self, workspace, monkeypatch):
        from reversecore_mcp.core.transaction import _get_r2db_path

        monkeypatch.delenv("R2GHIDRA_DB_PATH", raising=False)

        assert _get_r2db_path() == (workspace / ".r2db").resolve()
        assert _get_r2db_path() == r2_db._current_db_path().resolve()

    def test_environment_variable_takes_precedence(self, workspace, monkeypatch, tmp_path):
        from reversecore_mcp.core.transaction import _get_r2db_path

        chosen = tmp_path / "chosen.db"
        monkeypatch.setenv("R2GHIDRA_DB_PATH", str(chosen))

        assert r2_db._current_db_path() == chosen
        assert _get_r2db_path() == chosen.resolve()


# ---------------------------------------------------------------------------
# C13: stack variables
# ---------------------------------------------------------------------------


class TestRecoverStructures:
    @pytest.mark.asyncio
    async def test_returns_the_variables_of_a_function(self, binary):
        danger = await _function_name(binary, "danger")

        result = await r2ghidra_tools.r2_recover_structures(str(binary), danger)

        assert result.status == "success"
        assert result.data["field_count"] == len(result.data["structures"]) > 1
        assert all(field["name"] for field in result.data["structures"])

    @pytest.mark.asyncio
    async def test_parses_the_afvj_dictionary(self, stub):
        variables = {
            "reg": [{"name": "arg1", "type": "char *", "ref": "x0"}],
            "sp": [{"name": "var_8h", "type": "int64_t", "ref": {"base": "sp", "offset": 8}}],
            "bp": [{"name": "old", "type": "int", "delta": -16}],
        }

        with _mock_r2(r2ghidra_tools, return_value=(json.dumps(variables), 0)):
            result = await r2ghidra_tools.r2_recover_structures(str(stub), "0x1000")

        fields = {field["name"]: field for field in result.data["structures"]}
        assert fields["var_8h"]["offset"] == 8
        assert fields["old"]["offset"] == -16
        assert fields["arg1"]["register"] == "x0"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("output", ["{}", "", "radare2 printed something else"])
    async def test_unreadable_output_is_an_error_and_not_cached(self, stub, output):
        variables = json.dumps({"reg": [], "sp": [{"name": "v", "ref": {"offset": 4}}], "bp": []})

        with _mock_r2(r2ghidra_tools, return_value=(output, len(output))):
            failed = await r2ghidra_tools.r2_recover_structures(str(stub), "0x1000")
        with _mock_r2(r2ghidra_tools, return_value=(variables, len(variables))):
            retried = await r2ghidra_tools.r2_recover_structures(str(stub), "0x1000")

        assert failed.status == "error"
        assert retried.data["field_count"] == 1

    @pytest.mark.asyncio
    async def test_null_output_is_flagged_and_not_cached(self, stub):
        with _mock_r2(r2ghidra_tools, return_value=("null", 4)) as execute:
            first = await r2ghidra_tools.r2_recover_structures(str(stub), "0x1000")
            await r2ghidra_tools.r2_recover_structures(str(stub), "0x1000")

        assert first.data["analysis_status"] == "no_variable_data"
        assert execute.await_count == 2

    @pytest.mark.asyncio
    async def test_old_empty_cache_entry_is_not_served(self, stub):
        stale = success({"function": "0x1000", "structures": [], "field_count": 0})
        await set_cached_decompile(stub, "0x1000", stale, use_ghidra=False)
        variables = json.dumps({"reg": [], "sp": [{"name": "v", "ref": {"offset": 4}}], "bp": []})

        with _mock_r2(r2ghidra_tools, return_value=(variables, len(variables))):
            result = await r2ghidra_tools.r2_recover_structures(str(stub), "0x1000")

        assert result.data["field_count"] == 1


# ---------------------------------------------------------------------------
# Extra 1: analysis commands are only removed when they are the command
# ---------------------------------------------------------------------------


class TestGrepFilterKeepsItsPattern:
    @pytest.mark.parametrize("command", ["iz~aaa", "iz~aa", "pdf @ sym.aa", "afl~aaa"])
    def test_pattern_survives(self, command):
        assert r2_helpers.remove_analysis_commands(command) == command

    @pytest.mark.parametrize(
        ("command", "expected"), [("aa", ""), ("aaa", ""), ("aaa; afl", "afl")]
    )
    def test_analysis_commands_are_removed(self, command, expected):
        assert r2_helpers.remove_analysis_commands(command) == expected

    @pytest.mark.asyncio
    async def test_string_filter_is_applied(self, binary):
        result = await r2_analysis.run_radare2(str(binary), "iz~aaa")

        assert "example.com" in result.data
        assert "echo %d" not in result.data


# ---------------------------------------------------------------------------
# Extra 2: the pdc fallback is labelled as such
# ---------------------------------------------------------------------------


class TestDecompilerLabel:
    @staticmethod
    async def _fake_without_plugin(_path, commands, **_kwargs):
        if "pdg" in commands:
            return "You need to install the plugin with r2pm -ci r2ghidra\n", 0
        return "int f () {\n    return 0;\n}\n", 0

    @pytest.mark.asyncio
    @pytest.mark.parametrize("detail", ["full", "summary"])
    async def test_fallback_output_is_labelled_pdc(self, stub, detail):
        with _mock_r2(r2ghidra_tools, side_effect=self._fake_without_plugin):
            first = await r2ghidra_tools.r2_decompile(str(stub), "0x1000", detail=detail)
            # Another window is served from the inner cache, which must keep the label.
            second = await r2ghidra_tools.r2_decompile(
                str(stub), "0x1000", detail=detail, line_offset=1
            )

        assert first.data["decompiler"] == "pdc"
        assert second.data["decompiler"] == "pdc"


# ---------------------------------------------------------------------------
# Extra 3: the run_radare2 circuit breaker can open
# ---------------------------------------------------------------------------


class TestRunRadare2CircuitBreaker:
    @pytest.mark.asyncio
    async def test_opens_after_repeated_timeouts(self, stub):
        with _mock_r2(r2_analysis, side_effect=ExecutionTimeoutError(1)) as execute:
            for _ in range(5):
                failed = await r2_analysis.run_radare2(str(stub), "iI")
                assert failed.error_code == "TIMEOUT"
            blocked = await r2_analysis.run_radare2(str(stub), "iI")

        assert blocked.status == "error"
        assert "temporarily unavailable" in blocked.message
        assert execute.await_count == 5

    @pytest.mark.asyncio
    async def test_rejected_input_does_not_open_it(self, stub):
        for _ in range(6):
            rejected = await r2_analysis.run_radare2(str(stub), "!sh")
            assert rejected.status == "error"
        with _mock_r2(r2_analysis, return_value=("arch x86", 8)):
            accepted = await r2_analysis.run_radare2(str(stub), "iI")

        assert accepted.status == "success"
