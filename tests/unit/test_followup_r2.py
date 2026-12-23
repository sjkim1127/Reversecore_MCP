"""Follow-up regression tests for the radare2 tools (group ``r2``).

Tests that need the real engine analyse a tiny hand-built ELF, which is never
executed, and are skipped when radare2 is missing. The remaining tests feed the
tools output in the shapes radare2 emits.
"""

from __future__ import annotations

import inspect
import json
import os
import re
import shutil
import struct
import threading
import time
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio

from reversecore_mcp.core import next_tool_hints, r2_helpers
from reversecore_mcp.core.exceptions import ToolExecutionError
from reversecore_mcp.core.r2_pool import R2ConnectionPool
from reversecore_mcp.tools.radare2 import (
    r2_analysis,
    r2_db,
    r2_session,
    r2ghidra_tools,
    radare2_mcp_tools,
)
from reversecore_mcp.tools.radare2.r2_session import R2Session
from reversecore_mcp.tools.radare2.radare2_mcp_tools import Radare2ToolsPlugin

requires_r2 = pytest.mark.skipif(shutil.which("radare2") is None, reason="radare2 is not installed")
posix_only = pytest.mark.skipif(os.name != "posix", reason="needs a shell script as radare2")

# =============================================================================
# A tiny ELF with a known layout
# =============================================================================

_BASE = 0x400000
_HEADER_SIZE = 64 + 56  # ELF64 header + one program header
ENTRY = _BASE + _HEADER_SIZE
_HELPER_OFFSET = 16
HELPER = ENTRY + _HELPER_OFFSET  # called by the entry function
_BSS_SIZE = 0x100
UNMAPPED = "0xdeadbeef"


def _build_tiny_elf() -> bytes:
    """A static x86-64 ELF: an entry function, one helper and some zero-filled memory."""
    code = bytearray()
    code += b"\xe8" + struct.pack("<i", _HELPER_OFFSET - 5)  # call helper
    code += b"\xc3"  # ret
    code += b"\xcc" * (_HELPER_OFFSET - len(code))  # int3 padding
    code += b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3"  # push rbp; mov rbp,rsp; xor eax,eax; pop; ret

    size = _HEADER_SIZE + len(code)
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    ehdr = ident + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, ENTRY, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, _BASE, _BASE, size, size + _BSS_SIZE, 0x1000)
    return ehdr + phdr + bytes(code)


IMAGE_END = _BASE + len(_build_tiny_elf()) + _BSS_SIZE


class _CapturingMCP:
    def __init__(self) -> None:
        self.tools: dict = {}

    def tool(self, *args, **kwargs):
        if args and callable(args[0]):
            self.tools[args[0].__name__] = args[0]
            return args[0]

        def decorator(func):
            self.tools[func.__name__] = func
            return func

        return decorator


@pytest.fixture(autouse=True)
def no_redis():
    with patch("reversecore_mcp.core.analysis_cache.get_redis_client", return_value=None):
        yield


@pytest.fixture
def workspace(workspace_dir: Path, patched_workspace_config, patched_config) -> Path:
    return workspace_dir


@pytest.fixture
def tiny(workspace: Path) -> str:
    target = workspace / "tiny.elf"
    target.write_bytes(_build_tiny_elf())
    return str(target)


@pytest.fixture
def stub(workspace: Path) -> str:
    """A file that exists but is only ever handed to a mocked radare2."""
    target = workspace / "stub.bin"
    target.write_bytes(b"\x7fELF" + b"\x00" * 64)
    return str(target)


@pytest_asyncio.fixture
async def session_tools(tiny: str):
    plugin = Radare2ToolsPlugin()
    mcp = _CapturingMCP()
    plugin.register(mcp)
    yield plugin, mcp.tools, tiny
    await plugin.cleanup()


# =============================================================================
# 1. Unknown symbols must not fall back to the current position
# =============================================================================


@requires_r2
@pytest.mark.asyncio
@pytest.mark.parametrize("target", ["sym.no_such_function", "entry0+no_such_function"])
async def test_emulating_an_unknown_symbol_is_an_error(tiny, target):
    result = await radare2_mcp_tools.emulate_machine_code(tiny, target, 2)

    assert result.status == "error", result
    assert result.error_code == "SYMBOL_NOT_FOUND"


@requires_r2
@pytest.mark.asyncio
async def test_emulating_a_known_symbol_still_works(tiny):
    result = await radare2_mcp_tools.emulate_machine_code(tiny, "entry0", 2)

    assert result.status == "success", result
    # call helper; push rbp
    assert int(result.data["rip"], 16) == HELPER + 1


@requires_r2
@pytest.mark.asyncio
async def test_emulating_unmapped_memory_is_an_error(tiny):
    result = await radare2_mcp_tools.emulate_machine_code(tiny, UNMAPPED, 2)

    assert result.status == "error", result
    assert result.error_code == "UNMAPPED_ADDRESS"


@requires_r2
@pytest.mark.asyncio
@pytest.mark.parametrize("tool_name", ["Radare2_disassemble_function", "Radare2_disassemble"])
@pytest.mark.parametrize("target", ["sym.no_such_function", "entry0+no_such_function"])
async def test_disassembling_an_unknown_symbol_is_an_error(session_tools, tool_name, target):
    _, tools, path = session_tools

    result = await tools[tool_name](path, target)

    assert result["status"] == "error", result
    assert target in result["message"]


@requires_r2
@pytest.mark.asyncio
async def test_resolving_a_symbol_keeps_the_session_position(session_tools):
    _, tools, path = session_tools
    before = await tools["Radare2_get_current_address"](path)

    function = await tools["Radare2_disassemble_function"](path, f"entry0+{_HELPER_OFFSET}")
    missing = await tools["Radare2_disassemble_function"](path, "sym.no_such_function")
    after = await tools["Radare2_get_current_address"](path)

    assert function["status"] == "success", function
    assert int(function["address_resolved"], 16) == HELPER
    assert missing["status"] == "error"
    assert after["address"] == before["address"]


# =============================================================================
# 2. radare2 6 calls a function's address "addr"
# =============================================================================


@pytest.mark.parametrize("key", ["addr", "offset", "address"])
def test_dormant_hints_read_the_address_of_a_function_record(key):
    record = {key: 0x401000 if key != "address" else "0x401000", "name": "fcn.hidden"}

    hints = next_tool_hints.build_dormant_hints("a.bin", [record])

    decompile = [hint for hint in hints if hint["tool"] == "r2_decompile"]
    assert [hint["suggested_args"]["function_address"] for hint in decompile] == ["0x401000"]


# =============================================================================
# 3. Renaming a flag
# =============================================================================


@requires_r2
@pytest.mark.asyncio
async def test_renaming_a_missing_flag_is_an_error(session_tools):
    _, tools, path = session_tools

    result = await tools["Radare2_rename_flag"](path, hex(ENTRY), "no_such_flag", "renamed")

    assert result["status"] == "error", result
    assert "no_such_flag" in result["message"]


@requires_r2
@pytest.mark.asyncio
async def test_renaming_a_flag_onto_an_existing_name_is_an_error(session_tools):
    plugin, tools, path = session_tools
    session = await plugin._get_or_create_session(path)
    session.cmd(f"f taken @ {HELPER:#x}")

    result = await tools["Radare2_rename_flag"](path, hex(ENTRY), "entry0", "taken")

    assert result["status"] == "error", result
    assert "taken" in result["message"]


@requires_r2
@pytest.mark.asyncio
async def test_renaming_an_existing_flag_still_works(session_tools):
    _, tools, path = session_tools

    result = await tools["Radare2_rename_flag"](path, hex(ENTRY), "entry0", "start_here")
    evaluated = await tools["Radare2_calculate"](path, "start_here")

    assert result["status"] == "success", result
    assert int(evaluated["result"], 16) == ENTRY


# =============================================================================
# 4. Opening radare2 is bounded
# =============================================================================


def _fake_radare2(directory: Path, body: str, monkeypatch: pytest.MonkeyPatch) -> None:
    script = directory / "radare2"
    script.write_text(f"#!/bin/sh\n{body}\n")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{directory}{os.pathsep}{os.environ['PATH']}")


def _call_bounded(call, seconds: float = 15):
    """Run ``call`` in a thread, failing the test if it does not return."""
    outcome: dict = {}

    def run() -> None:
        try:
            outcome["value"] = call()
        except Exception as exc:  # returned to the caller for assertions
            outcome["error"] = exc

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(seconds)
    assert not thread.is_alive(), "opening radare2 did not return"
    return outcome


def _openers_left() -> list[threading.Thread]:
    deadline = time.monotonic() + 5
    while True:
        left = [t for t in threading.enumerate() if t.name == "r2pipe-open"]
        if not left or time.monotonic() > deadline:
            return left
        time.sleep(0.02)


@posix_only
@pytest.mark.parametrize(
    ("body", "reason"),
    [
        pytest.param("exec sleep 30", "within", id="hangs"),
        # r2pipe alone spins forever on the closed pipe of a child that is gone
        pytest.param("printf '\\000'; read line; exit 1", "exited", id="exits-during-greeting"),
    ],
)
def test_session_open_fails_when_radare2_does_not_answer(tmp_path, monkeypatch, stub, body, reason):
    _fake_radare2(tmp_path, body, monkeypatch)
    monkeypatch.setattr(r2_session, "DEFAULT_TIMEOUT", 1)
    session = R2Session()

    outcome = _call_bounded(lambda: session.open(stub))

    assert outcome == {"value": False}
    assert session.status == "error"
    assert reason in session.last_error
    assert not session.is_open
    assert _openers_left() == []


@posix_only
def test_pool_open_fails_when_radare2_hangs(tmp_path, monkeypatch, stub):
    _fake_radare2(tmp_path, "exec sleep 30", monkeypatch)
    pool = R2ConnectionPool(max_connections=2, open_timeout=1)

    outcome = _call_bounded(lambda: pool.get_connection(stub))

    assert isinstance(outcome.get("error"), ToolExecutionError), outcome
    assert pool.get_stats()["current_connections"] == 0
    assert _openers_left() == []


@requires_r2
def test_session_open_still_works_with_the_real_radare2(tiny):
    session = R2Session()
    try:
        assert session.open(tiny) is True, session.last_error
        assert int(session.cmd("?v entry0"), 16) == ENTRY
    finally:
        session.close()


# =============================================================================
# 5. trace_execution_path reports what it left out
# =============================================================================


def _call(caller: int, name: str) -> dict:
    return {"type": "CALL", "fcn_addr": caller, "fcn_name": name}


async def _trace(path: str, xrefs: dict[str, list], target: str = "0x1000", **kwargs):
    async def fake(cmd, **_kwargs):
        script = cmd[cmd.index("-c") + 1]
        for address, found in xrefs.items():
            if f"axtj @ {address}" in script:
                return json.dumps(found), 0
        return "[]", 0

    with patch.object(r2_analysis, "execute_subprocess_async", side_effect=fake):
        return await r2_analysis.trace_execution_path(path, target, **kwargs)


_CHAIN = {
    "0x1000": [_call(0x2000, "a")],
    "0x2000": [_call(0x3000, "b")],
    "0x3000": [_call(0x4000, "c")],
}


@pytest.mark.asyncio
async def test_a_chain_cut_at_max_depth_is_reported(stub):
    result = await _trace(stub, _CHAIN, max_depth=2)

    assert result.status == "success"
    assert result.data["paths"] == []
    assert result.data["truncated"] is True
    assert result.data["depth_limited_paths"] == ["b (0x3000) -> a (0x2000) -> 0x1000 (0x1000)"]
    assert "max_depth" in result.metadata["description"]


@pytest.mark.asyncio
async def test_a_complete_search_is_not_marked_truncated(stub):
    result = await _trace(stub, _CHAIN, max_depth=10)

    assert result.data["paths"] == ["c (0x4000) -> b (0x3000) -> a (0x2000) -> 0x1000 (0x1000)"]
    assert result.data["truncated"] is False
    assert result.data["depth_limited_paths"] == []


@pytest.mark.asyncio
async def test_callers_beyond_max_paths_are_reported(stub):
    xrefs = {"0x1000": [_call(0x2000, "main"), _call(0x3000, "entry0")]}

    result = await _trace(stub, xrefs, max_paths=1)

    assert result.metadata["path_count"] == 1
    assert result.data["truncated"] is True
    assert "max_paths" in result.metadata["description"]


@pytest.mark.asyncio
async def test_no_path_does_not_claim_the_target_is_unreachable(stub):
    result = await _trace(stub, {"0x1000": [{"type": "DATA", "fcn_addr": 0x2000}]})

    assert result.data["paths"] == []
    assert "not prove" in result.metadata["description"]


def _symbol_lookup(symbols: list[dict], xrefs: dict[str, list] | None = None):
    """Mock radare2 for a symbol lookup whose own name resolution fails."""

    async def fake(cmd, **_kwargs):
        script = cmd[cmd.index("-c") + 1]
        if "isj" in script:
            return json.dumps(symbols) + "\n[]\n[]", 0
        if r2_helpers.SEEK_MARKER in script:
            marker = r2_helpers.SEEK_MARKER
            return f"{marker}\n{r2_helpers.SEEK_SENTINEL:#x}\n{marker}\n", 0
        for address, found in (xrefs or {}).items():
            if f"axtj @ {address}" in script:
                return json.dumps(found), 0
        return "[]", 0

    return patch.object(r2_analysis, "execute_subprocess_async", side_effect=fake)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("target", "other"),
    [
        ("system", "sym.systemd_notify"),
        ("system", "sym.ecosystem"),
        ("free", "sym.imp.curl_easy_free"),
        ("decrypt_config", "sym.decrypt"),
        ("auth", "sym.check_auth_token"),
    ],
)
async def test_a_different_symbol_is_not_substituted(stub, target, other):
    with _symbol_lookup([{"name": other, "vaddr": 0x5000}]):
        result = await r2_analysis.trace_execution_path(stub, target)

    assert result.status == "error", result.data
    assert result.error_code == "SYMBOL_NOT_FOUND"
    assert other in result.hint


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("target", "actual"),
    [
        ("CreateProcess", "CreateProcessA"),
        ("CreateFileA", "sym.imp.KERNEL32.dll_CreateFileA"),
        ("strcpy", "__strcpy_chk"),
        ("sprintf", "sym.imp.__sprintf_chk"),
        ("scanf", "__isoc99_scanf"),
        ("danger", "sym._danger"),
        ("main", "dbg.main"),
    ],
)
async def test_a_spelling_of_the_same_function_is_traced_under_its_own_name(stub, target, actual):
    xrefs = {"0x5000": [_call(0x2000, "main")]}
    with _symbol_lookup([{"name": actual, "vaddr": 0x5000}], xrefs):
        result = await r2_analysis.trace_execution_path(stub, target)

    assert result.status == "success", result
    assert result.data["paths"] == [f"main (0x2000) -> {actual} (0x5000)"]
    assert result.metadata["resolved_name"] == actual
    assert actual in result.metadata["description"]


@pytest.mark.asyncio
async def test_other_variants_of_the_target_are_listed(stub):
    symbols = [
        {"name": "CreateFileA", "vaddr": 0x5000},
        {"name": "CreateFileW", "vaddr": 0x6000},
    ]
    with _symbol_lookup(symbols):
        result = await r2_analysis.trace_execution_path(stub, "CreateFile")

    assert result.metadata["resolved_name"] == "CreateFileA"
    assert result.metadata["other_candidates"] == ["CreateFileW"]


# =============================================================================
# 6. Unmapped memory is not data
# =============================================================================


@requires_r2
@pytest.mark.asyncio
async def test_reading_unmapped_memory_is_an_error(tiny):
    result = await r2_db.r2_read_memory(tiny, UNMAPPED, 8)

    assert result.status == "error", result.data
    assert result.error_code == "UNMAPPED_ADDRESS"


@requires_r2
@pytest.mark.asyncio
async def test_reading_past_the_mapping_returns_only_mapped_bytes(tiny):
    result = await r2_db.r2_read_memory(tiny, hex(IMAGE_END - 4), 16)

    assert result.status == "success", result
    assert result.data["json_bytes"] == [0, 0, 0, 0]
    assert result.data["size"] == 4
    assert result.data["requested_size"] == 16
    assert result.data["truncated"] is True


@requires_r2
@pytest.mark.asyncio
async def test_reading_mapped_memory_still_works(tiny):
    result = await r2_db.r2_read_memory(tiny, hex(ENTRY), 4)

    assert result.status == "success", result
    assert result.data["bytes"] == "e8 0b 00 00"
    assert result.data["size"] == 4
    assert "truncated" not in result.data


@requires_r2
@pytest.mark.asyncio
@pytest.mark.parametrize("address", [UNMAPPED, hex(IMAGE_END - 1)])
async def test_patching_unmapped_memory_is_an_error(tiny, address):
    result = await r2ghidra_tools.r2_simulate_patch(tiny, address, "9090")

    assert result.status == "error", result.data
    assert result.error_code == "UNMAPPED_ADDRESS"


def test_mapped_size_joins_adjacent_maps_and_ignores_emulation_memory():
    maps = json.dumps(
        [
            {"from": 0x1000, "to": 0x1FFF, "name": "fmap.text"},
            {"from": 0x2000, "to": 0x2003, "name": "mmap.bss"},
            {"from": 0x100000, "to": 0x1EFFFF, "name": "mem.0x100000_0xf0000"},
        ]
    )

    assert r2_helpers.mapped_size(maps, 0x1FFC, 16) == 8
    assert r2_helpers.mapped_size(maps, 0x3000, 16) == 0
    assert r2_helpers.mapped_size(maps, 0x100000, 16) == 0
    with pytest.raises(ToolExecutionError):
        r2_helpers.mapped_size("", 0x1000, 4)


# =============================================================================
# 7. Docstrings name only the radare2 commands the tool runs
# =============================================================================


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "tool",
    [r2ghidra_tools.r2_get_call_graph, r2ghidra_tools.r2_recover_structures],
    ids=lambda tool: tool.__name__,
)
async def test_docstring_names_the_commands_that_run(stub, tool):
    with patch.object(r2ghidra_tools, "_execute_r2_command", new_callable=AsyncMock) as run:
        run.return_value = ("", 0)
        await tool(stub, "0x401000")

    executed = {command.split()[0] for command in run.await_args.args[1]}
    documented = set(re.findall(r"``(a[a-zA-Z]+)``", inspect.getdoc(tool)))
    assert documented, "the docstring should say which radare2 command is used"
    assert documented <= executed
