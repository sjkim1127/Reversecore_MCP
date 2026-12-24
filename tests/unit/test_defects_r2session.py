"""Regression tests for Radare2 session, connection pool and session tool defects."""

from __future__ import annotations

import asyncio
import re
import shutil
import struct
import sys
import threading
import time
from unittest.mock import MagicMock, patch

import pytest
import pytest_asyncio

from reversecore_mcp.core.exceptions import ToolExecutionError, ValidationError
from reversecore_mcp.core.r2_pool import R2ConnectionPool, R2PoolTimeout
from reversecore_mcp.tools.radare2 import radare2_mcp_tools
from reversecore_mcp.tools.radare2.r2_session import (
    DEFAULT_PAGE_SIZE,
    R2Session,
    _filter_named_functions,
    _paginate_text,
    _validate_identifier,
)
from reversecore_mcp.tools.radare2.radare2_mcp_tools import Radare2ToolsPlugin

r2_pool_mod = sys.modules["reversecore_mcp.core.r2_pool"]

requires_r2 = pytest.mark.skipif(shutil.which("radare2") is None, reason="radare2 is not installed")

# =============================================================================
# Helpers
# =============================================================================

_BASE = 0x400000
_HEADER_SIZE = 64 + 56  # ELF64 header + one program header
ENTRY = _BASE + _HEADER_SIZE
_HELPER_OFFSET = 16
HELPER = ENTRY + _HELPER_OFFSET  # called twice by the entry function
PADDING = ENTRY + 13  # int3 filler that belongs to no function


def build_tiny_elf() -> bytes:
    """A static x86-64 ELF with an entry function that calls one helper twice.

    The file is only ever analysed, never executed.
    """
    code = bytearray()
    for _ in range(2):
        code += b"\xe8" + struct.pack("<i", _HELPER_OFFSET - (len(code) + 5))  # call helper
    code += b"\xc3"  # ret
    code += b"\xcc" * (_HELPER_OFFSET - len(code))  # int3 padding
    code += b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3"  # push rbp; mov rbp,rsp; xor eax,eax; pop; ret

    size = _HEADER_SIZE + len(code)
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    ehdr = ident + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, ENTRY, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, _BASE, _BASE, size, size, 0x1000)
    return ehdr + phdr + bytes(code)


class _CapturingMCP:
    """Collects the functions a plugin registers."""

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


def register_plugin() -> tuple[Radare2ToolsPlugin, dict]:
    plugin = Radare2ToolsPlugin()
    mcp = _CapturingMCP()
    plugin.register(mcp)
    return plugin, mcp.tools


@pytest_asyncio.fixture(loop_scope="session")
async def r2(tmp_path, monkeypatch):
    """Registered tools plus the tiny ELF, backed by a real radare2."""
    target = tmp_path / "tiny.elf"
    target.write_bytes(build_tiny_elf())
    monkeypatch.setattr(radare2_mcp_tools, "validate_file_path", lambda value: value)
    plugin, tools = register_plugin()
    try:
        yield plugin, tools, str(target)
    finally:
        await plugin.cleanup()


def only_session(plugin: Radare2ToolsPlugin) -> R2Session:
    (session,) = plugin._sessions.values()
    return session


def mock_session(**cmd_outputs) -> MagicMock:
    session = MagicMock()
    session.is_open = True
    session.session_id = "mock-sid"
    session.file_path = None
    session._analyzed = True
    return session


class FakeR2:
    """Minimal r2pipe stand-in with a killable child process."""

    def __init__(self, reply: str = "0x0", gate: threading.Event | None = None) -> None:
        self.reply = reply
        self.gate = gate
        self.started = threading.Event()
        self.returncode: int | None = None
        self.quit_called = False
        self.commands: list[str] = []
        self.process = self

    # subprocess.Popen surface
    def poll(self) -> int | None:
        return self.returncode

    def kill(self) -> None:
        self.returncode = -9

    def wait(self, timeout: float | None = None) -> int | None:
        return self.returncode

    # r2pipe surface
    def cmd(self, command: str) -> str:
        self.commands.append(command)
        if self.quit_called:
            raise AttributeError("'open' object has no attribute 'process'")
        if command == "slow":
            self.started.set()
            if self.gate is not None:
                self.gate.wait(5)
            else:
                time.sleep(0.05)
            if self.quit_called:
                raise AttributeError("'open' object has no attribute 'process'")
        return self.reply

    def quit(self) -> None:
        self.quit_called = True
        self.returncode = -15


def fake_r2pipe(**kwargs) -> tuple[MagicMock, list[FakeR2]]:
    opened: list[FakeR2] = []

    def _open(path, flags=None):
        opened.append(FakeR2(**kwargs))
        return opened[-1]

    module = MagicMock()
    module.open = MagicMock(side_effect=_open)
    return module, opened


# =============================================================================
# A3 / C8: analysis-dependent tools must analyse first
# =============================================================================


@requires_r2
@pytest.mark.asyncio
async def test_xrefs_to_on_fresh_session_finds_callers(r2):
    _, tools, path = r2

    result = await tools["Radare2_xrefs_to"](path, hex(HELPER))

    assert result["status"] == "success", result
    assert result["xref_count"] == 2


@requires_r2
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool_name", "key"),
    [
        ("Radare2_disassemble_function", "disassembly"),
        ("Radare2_decompile_function", "decompiled"),
        ("Radare2_show_function_details", "output"),
        ("Radare2_get_function_prototype", "prototype"),
    ],
)
async def test_function_tool_on_fresh_session_returns_content(r2, tool_name, key):
    _, tools, path = r2

    result = await tools[tool_name](path, hex(HELPER))

    assert result["status"] == "success", result
    assert result[key]


@requires_r2
@pytest.mark.asyncio
async def test_function_tree_on_fresh_session_returns_content(r2):
    _, tools, path = r2

    result = await tools["Radare2_list_functions_tree"](path)

    assert result["status"] == "success", result
    assert result["output"]


@requires_r2
@pytest.mark.asyncio
async def test_raw_xref_command_on_fresh_session_finds_callers(r2):
    _, tools, path = r2

    result = await tools["Radare2_run_command"](path, f"axt {hex(HELPER)}")

    assert result["status"] == "success", result
    assert "entry0" in result["output"]


@requires_r2
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "tool_name",
    [
        "Radare2_xrefs_to",
        "Radare2_disassemble_function",
        "Radare2_decompile_function",
        "Radare2_show_function_details",
        "Radare2_get_function_prototype",
    ],
)
@pytest.mark.parametrize("address", ["sym.does_not_exist", hex(PADDING)])
async def test_missing_function_or_symbol_is_an_error(r2, tool_name, address):
    _, tools, path = r2

    result = await tools[tool_name](path, address)

    assert result["status"] == "error", result
    assert result["message"]


@requires_r2
@pytest.mark.asyncio
async def test_uncalled_function_reports_zero_xrefs_without_claiming_dead_code(r2):
    _, tools, path = r2

    result = await tools["Radare2_xrefs_to"](path, hex(ENTRY))

    assert result["status"] == "success", result
    assert result["xref_count"] == 0
    assert "does not prove" in result["note"]


@pytest.mark.asyncio
@pytest.mark.parametrize("raw", ["", "not json", '{"error": 1}'])
async def test_unparsed_xref_output_is_an_error(raw):
    plugin, tools = register_plugin()
    session = mock_session()
    session.cmd.return_value = raw

    with patch.object(plugin, "_get_or_create_session", return_value=session):
        result = await tools["Radare2_xrefs_to"]("/app/test.bin", "0x401000")

    assert result["status"] == "error", result


# =============================================================================
# A4: radare2 6 'addr' key
# =============================================================================


@pytest.mark.asyncio
async def test_compact_disassembly_reads_radare2_6_addr_key():
    plugin, tools = register_plugin()
    session = mock_session()
    session.cmd.return_value = '{"ops": [{"addr": 4198400, "mnemonic": "ret"}]}'

    with patch.object(plugin, "_get_or_create_session", return_value=session):
        result = await tools["Radare2_disassemble_function"]("/app/test.bin", "0x401000")

    assert result["instructions"][0][0] == "0x401000"


# =============================================================================
# A12 / EXTRA 4: comments
# =============================================================================


@requires_r2
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "message",
    ["see ~main for details", "issue #12 here", "a ~ b", "x; y | z > w @ 0x0 `q` $v", "한글 ~ ok"],
)
async def test_set_comment_stores_the_whole_text_at_the_target(r2, message):
    plugin, tools, path = r2
    await tools["Radare2_open_file"](path)

    result = await tools["Radare2_set_comment"](path, hex(HELPER), message)

    assert result["status"] == "success", result
    session = only_session(plugin)
    assert session.cmd(f"CC. @ {hex(HELPER)}").strip() == message
    assert session.cmd(f"CC. @ {hex(ENTRY)}").strip() == ""


@requires_r2
@pytest.mark.asyncio
async def test_set_comment_still_appends_to_an_existing_comment(r2):
    plugin, tools, path = r2
    await tools["Radare2_set_comment"](path, hex(HELPER), "first")

    result = await tools["Radare2_set_comment"](path, hex(HELPER), "second ~ #2")

    assert result["status"] == "success", result
    assert only_session(plugin).cmd(f"CC. @ {hex(HELPER)}").strip() == "first second ~ #2"


@requires_r2
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("address", "message"),
    [
        (hex(HELPER), "A" * 8000),  # radare2 silently drops over-long command lines
        ("sym.does_not_exist", "note"),
        (hex(HELPER), "   "),
        (hex(HELPER), "nul\x00byte"),
    ],
    ids=["over-long", "unknown-symbol", "blank", "nul-byte"],
)
async def test_set_comment_that_cannot_be_stored_is_an_error(r2, address, message):
    _, tools, path = r2

    result = await tools["Radare2_set_comment"](path, address, message)

    assert result["status"] == "error", result


# =============================================================================
# EXTRA 5: rename / prototype need a function
# =============================================================================


@requires_r2
@pytest.mark.asyncio
@pytest.mark.parametrize("address", [hex(PADDING), hex(HELPER + 1), "sym.does_not_exist"])
async def test_rename_where_no_function_starts_is_an_error(r2, address):
    _, tools, path = r2

    result = await tools["Radare2_rename_function"](path, address, "renamed")

    assert result["status"] == "error", result


@requires_r2
@pytest.mark.asyncio
async def test_rename_function_renames_and_rejects_a_name_in_use(r2):
    plugin, tools, path = r2

    renamed = await tools["Radare2_rename_function"](path, hex(HELPER), "helper")
    clash = await tools["Radare2_rename_function"](path, hex(HELPER), "entry0")

    assert renamed["status"] == "success", renamed
    assert int(only_session(plugin).cmd("?v helper"), 16) == HELPER
    assert clash["status"] == "error", clash


@requires_r2
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("address", "prototype"),
    [
        (hex(PADDING), "int f(int a)"),
        (hex(HELPER + 1), "int f(int a)"),
        (hex(HELPER), "int"),
        (hex(HELPER), "int f(int a"),
        (hex(HELPER), "int f(int a~b)"),
        (hex(HELPER), "int f(int a) # note"),
    ],
)
async def test_prototype_that_cannot_be_applied_is_an_error(r2, address, prototype):
    plugin, tools, path = r2

    result = await tools["Radare2_set_function_prototype"](path, address, prototype)

    assert result["status"] == "error", result
    if plugin._sessions:
        session = only_session(plugin)
        assert "fcn." in session.cmd(f"afs @ {hex(HELPER)}") or not session._analyzed


@requires_r2
@pytest.mark.asyncio
async def test_prototype_is_applied_to_an_existing_function(r2):
    _, tools, path = r2

    result = await tools["Radare2_set_function_prototype"](path, hex(HELPER), "int f(int a)")
    shown = await tools["Radare2_get_function_prototype"](path, hex(HELPER))

    assert result["status"] == "success", result
    # radare2 5.x prints the type under its own name for it
    assert re.search(r"\b(int|int32_t) f \((int|int32_t) a\)", shown["prototype"]), shown


# =============================================================================
# EXTRA 2: arch/bits on an existing session
# =============================================================================


@requires_r2
@pytest.mark.asyncio
async def test_analyze_applies_arch_to_an_existing_session(r2):
    plugin, tools, path = r2
    await tools["Radare2_analyze"](path, level=1)
    assert only_session(plugin).cmd("e asm.bits").strip() == "64"

    result = await tools["Radare2_analyze"](path, level=1, arch="x86", bits=32)

    assert result["status"] == "success", result
    assert only_session(plugin).cmd("e asm.bits").strip() == "32"
    assert result["function_count"] >= 1


@requires_r2
@pytest.mark.asyncio
async def test_open_file_applies_arch(r2):
    plugin, tools, path = r2

    result = await tools["Radare2_open_file"](path, arch="x86", bits=32)

    assert result["status"] == "success", result
    assert only_session(plugin).cmd("e asm.bits").strip() == "32"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kwargs",
    [{"arch": "not_a_cpu"}, {"arch": "x86_64", "bits": 16}, {"bits": 33}],
)
async def test_unsupported_arch_or_bits_is_an_error(kwargs, tmp_path, monkeypatch):
    target = tmp_path / "tiny.elf"
    target.write_bytes(build_tiny_elf())
    monkeypatch.setattr(radare2_mcp_tools, "validate_file_path", lambda value: value)
    plugin, tools = register_plugin()
    session = mock_session()
    session.cmd.return_value = "1"
    plugin._sessions["mock-sid"] = session
    plugin._file_to_session[str(target)] = "mock-sid"

    result = await tools["Radare2_analyze"](str(target), level=1, **kwargs)

    assert result["status"] == "error", result


def test_deeper_analysis_is_not_skipped_after_a_shallow_one():
    session = R2Session()
    session._r2 = FakeR2()
    session.status = "active"

    session.analyze(0)
    session.analyze(2)

    assert session._r2.commands == ["aa", "aaaa"]


# =============================================================================
# A5: a dead radare2 child must not look like an empty result
# =============================================================================


@requires_r2
@pytest.mark.asyncio
async def test_session_with_dead_child_is_not_reported_as_empty_success(r2):
    plugin, tools, path = r2
    await tools["Radare2_open_file"](path)
    dead = only_session(plugin)
    dead._r2.process.kill()
    dead._r2.process.wait()

    assert dead.is_open is False
    with pytest.raises(ToolExecutionError):
        dead.cmd("iS")

    result = await tools["Radare2_list_sections"](path)

    assert result["status"] == "success", result
    assert result["segments"] or result["sections"]
    assert only_session(plugin) is not dead


@pytest.mark.parametrize("method", ["cmd", "cmdj"])
def test_child_dying_during_a_command_raises(method):
    session = R2Session()
    fake = MagicMock()
    fake.process.poll.return_value = None

    def die(command):
        fake.process.poll.return_value = -9
        return "" if method == "cmd" else {}

    getattr(fake, method).side_effect = die
    session._r2 = fake
    session.status = "active"

    with pytest.raises(ToolExecutionError):
        getattr(session, method)("iij")
    assert session.is_open is False
    with pytest.raises(ToolExecutionError):
        session.cmd("iS")


@pytest.mark.asyncio
async def test_tool_reports_child_death_during_a_command():
    plugin, tools = register_plugin()
    session = R2Session()
    fake = FakeR2(reply="")
    fake.cmd = lambda command: fake.kill() or ""
    session._r2 = fake
    session.status = "active"

    with patch.object(plugin, "_get_or_create_session", return_value=session):
        result = await tools["Radare2_list_imports"]("/app/test.bin")

    assert result["status"] == "error", result


@requires_r2
def test_pool_reconnects_when_the_child_died_while_idle(tmp_path):
    target = tmp_path / "tiny.elf"
    target.write_bytes(build_tiny_elf())
    pool = R2ConnectionPool(max_connections=1)
    try:
        assert pool.execute(str(target), "iI")
        process = pool.get_connection(str(target)).process
        process.kill()
        process.wait()

        assert "arch" in pool.execute(str(target), "iI")
        assert pool.get_stats()["reconnections"] == 1
    finally:
        pool.close_all()


def test_pool_raises_when_the_child_dies_during_a_command():
    pool = R2ConnectionPool(max_connections=2)
    module, opened = fake_r2pipe(reply="")

    with patch.object(r2_pool_mod, "r2pipe", module):
        pool.get_connection("/app/a.bin")
        opened[0].cmd = lambda command: opened[0].kill() or ""

        with pytest.raises(ToolExecutionError):
            pool.execute("/app/a.bin", "axtj @ 0x10")

    assert "/app/a.bin" not in pool._pool


def test_pool_health_check_requires_a_live_child_and_output():
    pool = R2ConnectionPool()
    dead = FakeR2()
    dead.kill()

    assert pool._is_connection_healthy("/app/a.bin", FakeR2(reply="")) is False
    assert pool._is_connection_healthy("/app/a.bin", dead) is False
    assert pool._is_connection_healthy("/app/a.bin", FakeR2(reply="radare2 6")) is True


# =============================================================================
# A6: eviction must not quit a connection that is in use
# =============================================================================


def test_eviction_waits_for_a_busy_connection():
    pool = R2ConnectionPool(max_connections=1, acquisition_timeout=5)
    gate = threading.Event()
    module, opened = fake_r2pipe(reply="done", gate=gate)
    results: dict[str, object] = {}

    def run(path: str, command: str) -> None:
        try:
            results[path] = pool.execute(path, command)
        except Exception as exc:  # recorded for the assertion below
            results[path] = exc

    with patch.object(r2_pool_mod, "r2pipe", module):
        busy = threading.Thread(target=run, args=("/app/a.bin", "slow"))
        busy.start()
        for _ in range(500):
            if opened and opened[0].started.is_set():
                break
            time.sleep(0.01)
        other = threading.Thread(target=run, args=("/app/b.bin", "iI"))
        other.start()
        time.sleep(0.1)

        assert opened[0].quit_called is False
        assert other.is_alive()

        gate.set()
        busy.join(5)
        other.join(5)

    assert results == {"/app/a.bin": "done", "/app/b.bin": "done"}
    assert pool.get_stats()["reconnections"] == 0


@pytest.mark.asyncio
async def test_more_files_than_pool_slots_all_succeed_without_reconnecting():
    pool = R2ConnectionPool(max_connections=3, acquisition_timeout=5)
    module, _ = fake_r2pipe(reply="done")

    with patch.object(r2_pool_mod, "r2pipe", module):
        results = await asyncio.gather(
            *(pool.execute_async(f"/app/{index}.bin", "slow") for index in range(8)),
            return_exceptions=True,
        )

    assert results == ["done"] * 8
    assert pool.get_stats()["reconnections"] == 0


@pytest.mark.asyncio
async def test_async_session_connection_is_not_evicted():
    pool = R2ConnectionPool(max_connections=1, acquisition_timeout=1)
    pool._acquisition_timeout = 0.2
    module, opened = fake_r2pipe(reply="done")

    with patch.object(r2_pool_mod, "r2pipe", module):
        async with pool.async_session("/app/a.bin"):
            with pytest.raises(R2PoolTimeout):
                await pool.execute_async("/app/b.bin", "iI")
            assert opened[0].quit_called is False

        assert await pool.execute_async("/app/b.bin", "iI") == "done"


def test_sync_caller_times_out_instead_of_quitting_a_busy_connection():
    pool = R2ConnectionPool(max_connections=1)
    pool._acquisition_timeout = 0.2
    module, opened = fake_r2pipe(reply="done")

    with patch.object(r2_pool_mod, "r2pipe", module):
        with pool.sync_session("/app/a.bin"):
            with pytest.raises(R2PoolTimeout):
                pool.execute("/app/b.bin", "iI")
            assert opened[0].quit_called is False

        assert pool.execute("/app/b.bin", "iI") == "done"


# =============================================================================
# EXTRA 1: only_named
# =============================================================================


def test_only_named_keeps_undotted_names():
    listing = "\n".join(
        [
            "0x00400078    1     11 entry0",
            "0x00400090    3     40 main",
            "0x00400088    1      8 fcn.00400088",
            "0x004000a0    1     12 sym.func.1000016c8",
            "0x004000b0    1     12 -> 24 sym.imp.strcoll",
        ]
    )

    kept = [line.split()[-1] for line in _filter_named_functions(listing).splitlines()]

    assert kept == ["entry0", "main", "sym.imp.strcoll"]


# =============================================================================
# EXTRA 3: regex filters and page size
# =============================================================================


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "tool_name",
    [
        "Radare2_list_functions",
        "Radare2_list_imports",
        "Radare2_list_symbols",
        "Radare2_list_strings",
        "Radare2_list_all_strings",
        "Radare2_list_classes",
    ],
)
@pytest.mark.parametrize("pattern", ["[invalid", "a" * 501], ids=["invalid", "too-long"])
@pytest.mark.parametrize("output", ["some line", ""])
async def test_unusable_filter_is_an_error(tool_name, pattern, output):
    plugin, tools = register_plugin()
    session = mock_session()
    session.cmd.return_value = output

    with patch.object(plugin, "_get_or_create_session", return_value=session):
        result = await tools[tool_name]("/app/test.bin", filter=pattern)

    assert result["status"] == "error", result


@pytest.mark.parametrize("page_size", [0, -3])
def test_non_positive_page_size_uses_the_default(page_size):
    text = "\n".join(f"line{index}" for index in range(DEFAULT_PAGE_SIZE + 5))

    page, has_more, cursor = _paginate_text(text, None, page_size)

    assert len(page.splitlines()) == DEFAULT_PAGE_SIZE
    assert (has_more, cursor) == (True, str(DEFAULT_PAGE_SIZE))


# =============================================================================
# EXTRA 6: timeouts
# =============================================================================


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool_name", "args"),
    [
        ("Radare2_decompile_function", ("0x401000",)),
        ("Radare2_list_imports", ()),
        ("Radare2_analyze", ()),
    ],
)
async def test_slow_session_work_times_out_and_terminates(tool_name, args, monkeypatch):
    monkeypatch.setattr(radare2_mcp_tools, "DEFAULT_TIMEOUT", 0.1)
    plugin, tools = register_plugin()
    session = mock_session()
    release = threading.Event()
    session.cmd.side_effect = lambda command: release.wait(1.5) and "" or "late"
    session.analyze.side_effect = lambda level: release.wait(1.5) and "" or "late"
    session.terminate.side_effect = release.set

    with patch.object(plugin, "_get_or_create_session", return_value=session):
        try:
            result = await tools[tool_name]("/app/test.bin", *args)
        finally:
            release.set()

    assert result["status"] == "error", result
    assert "timed out" in result["message"]
    session.terminate.assert_called_once()


# =============================================================================
# EXTRA 7: identifier anchoring
# =============================================================================


def test_identifier_with_trailing_newline_is_rejected():
    with pytest.raises(ValidationError):
        _validate_identifier("name\n", "name")
