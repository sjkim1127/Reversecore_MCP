"""Follow-up regressions for the dynamic, crypto, forensics and CVE-hunter tools."""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import inspect
import json
import platform
import shlex
import shutil
import subprocess
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from reversecore_mcp.core.security import get_workspace_config
from reversecore_mcp.tools.crypto import dynamic_extractor
from reversecore_mcp.tools.cve_hunter import asan_crash_triager, poc_minimizer
from reversecore_mcp.tools.forensics import disk, memory

REPO_ROOT = Path(__file__).resolve().parents[2]
HAS_CC = shutil.which("clang") is not None or shutil.which("gcc") is not None
# Every character that has meant something to the code generators
HOSTILE_NAME = 'p"""\\N{x}{__import__("os").system("touch injected")}\n\'q'


@pytest.fixture
def box():
    """A private directory inside the workspace the tools accept."""
    path = get_workspace_config().workspace / f"followup_{uuid.uuid4().hex}"
    path.mkdir(parents=True)
    yield path
    shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def workspace(workspace_dir, patched_workspace_config):
    return workspace_dir


def _script(directory: Path, name: str, body: str) -> Path:
    path = directory / name
    path.write_text(f"#!/bin/sh\n{body}")
    path.chmod(0o755)
    return path


# ====================================================== 1: generated PoC code


def test_python_poc_treats_hostile_names_as_data(tmp_path):
    target = _script(tmp_path, HOSTILE_NAME, 'echo "target ran with $#"\n')

    script = poc_minimizer.generate_python_poc_script(
        str(target),
        b"AAAA",
        cwe_id='CWE-1"""',
        bug_name='x"""\nopen("injected", "w")\n"""',
    )
    poc = tmp_path / "poc.py"
    poc.write_text(script, encoding="utf-8")
    run = subprocess.run(
        [sys.executable, str(poc)], cwd=tmp_path, capture_output=True, text=True, timeout=60
    )

    assert run.returncode == 0, run.stderr
    assert "return code: 0" in run.stdout
    assert not (tmp_path / "injected").exists()


@pytest.mark.parametrize("name", ["plain.bin", "a b'c;$(touch x).bin"])
@pytest.mark.asyncio
async def test_gdb_command_quotes_paths_for_both_shells(box, name):
    target = _script(box, f"t {name}", "kill -SEGV $$\n")
    crash = box / f"crash {name}"
    crash.write_bytes(b"AAAA")

    result = await poc_minimizer.minimize_poc_impl(str(target), str(crash))

    assert result.status == "success"
    argv = shlex.split(result.data["gdb_reproduction_command"])
    assert argv[:4] == ["gdb", "-q", str(target.resolve()), "-ex"]
    # gdb hands the arguments of "r" to a shell of its own
    assert shlex.split(argv[4]) == ["r", str(crash.resolve())]
    assert argv[5:] == ["-ex", "bt", "-ex", "info registers", "-ex", "quit"]


@pytest.mark.asyncio
async def test_c_harness_is_not_built_from_a_name_that_is_not_an_identifier(box):
    target = _script(box, "t.sh", "kill -SEGV $$\n")
    crash = box / "crash.bin"
    crash.write_bytes(b"AAAA")
    name = 'f(); system("id"); //'

    result = await poc_minimizer.minimize_poc_impl(str(target), str(crash), target_function=name)

    assert result.status == "success"
    assert result.data["standalone_c_poc"] is None
    assert result.data["c_poc_status"] == "omitted"
    assert result.data["standalone_python_poc"]
    assert any("C harness" in warning for warning in result.warnings)
    with pytest.raises(ValueError):
        poc_minimizer.generate_c_poc_harness(name, b"AAAA")


# =================================================== 2: ASan sentence headlines

_DOUBLE_FREE = """\
==1==ERROR: AddressSanitizer: attempting double-free on 0x602000000010 in thread T0:
    #0 0x1 in free (/app/fuzz+0x1)
    #1 0x2 in release /src/c.c:8:3
"""
_BAD_FREE = (
    "==1==ERROR: AddressSanitizer: attempting free on address which was not "
    "malloc()-ed: 0x7ffd0000 in thread T0\n    #0 0x1 in release /src/c.c:8:3\n"
)


@pytest.mark.parametrize(
    ("log", "bug_type", "cwe"),
    [
        (_DOUBLE_FREE, "double-free", "CWE-415"),
        (_BAD_FREE, "bad-free", "CWE-761"),
        (
            "==1==ERROR: LeakSanitizer: detected memory leaks\n",
            "memory-leak",
            None,
        ),
        (
            "==1==ERROR: AddressSanitizer: requested allocation size 0xffffffff exceeds "
            "maximum supported size\n",
            "allocation-size-too-big",
            None,
        ),
        (
            "==1==ERROR: AddressSanitizer: attempting to call malloc_usable_size() for "
            "pointer which is not owned: 0x10\n",
            "bad-malloc_usable_size",
            None,
        ),
    ],
)
def test_sentence_headlines_name_their_bug_class(log, bug_type, cwe):
    triage = asan_crash_triager.triage_asan_log(log)

    assert triage["bug_type"] == bug_type
    assert triage["cwe_id"] == cwe
    # The minimizer compares crashes by the same name
    crash = poc_minimizer._classify_execution_outcome(1, "", log)
    assert crash is not None and crash.detail == bug_type


def test_minimizer_does_not_confuse_a_double_free_with_a_bad_free():
    double = poc_minimizer._classify_execution_outcome(1, "", _DOUBLE_FREE)
    bad = poc_minimizer._classify_execution_outcome(1, "", _BAD_FREE)

    assert not double.matches(bad)


# ====================================== 3: crypto extraction process and loading


@pytest.fixture
def fake_hook(workspace, monkeypatch):
    """Stand in for a compiled hook library with a file no loader will accept."""
    library = workspace / "hooks" / "fake.so"
    library.parent.mkdir()
    library.write_bytes(b"")
    monkeypatch.setattr(
        dynamic_extractor, "compile_crypto_hook", lambda ws: (library, ws / "x.c", None)
    )
    return library


# What a loaded hook library writes first
_ANNOUNCE = 'echo \'{"api":"__hook_loaded","pid":1}\' >> "$REVERSECORE_CRYPTO_LOG"\n'


@pytest.mark.asyncio
async def test_child_holding_the_pipes_is_not_a_timeout_and_is_killed(workspace, fake_hook):
    marker = workspace / "child_survived"
    target = _script(
        workspace, "prog", f"{_ANNOUNCE}(sleep 3; touch '{marker}') &\necho started\nexit 0\n"
    )

    result = await dynamic_extractor.extract_crypto_keys_dynamic(str(target), timeout=1)

    assert result.status == "success", result
    assert result.data["timed_out"] is False
    assert result.data["exit_code"] == 0
    assert result.data["stdout_preview"] == "started\n"
    assert result.data["surviving_processes"]["detected"] is True
    await asyncio.sleep(3.5)
    assert not marker.exists(), "the background child was left running"


@pytest.mark.asyncio
async def test_hook_that_never_loaded_is_an_error(workspace, fake_hook):
    target = _script(workspace, "prog", "echo hello\nexit 3\n")

    result = await dynamic_extractor.extract_crypto_keys_dynamic(str(target))

    assert result.status == "error"
    assert result.error_code == "HOOK_NOT_LOADED"
    assert "never loaded" in result.message
    assert result.details["exit_code"] == 3


@pytest.mark.asyncio
async def test_loaded_hook_without_calls_succeeds(workspace, fake_hook):
    target = _script(workspace, "prog", _ANNOUNCE)

    result = await dynamic_extractor.extract_crypto_keys_dynamic(str(target))

    assert result.status == "success"
    assert result.data["total_events"] == 0
    assert result.data["events"] == []


@pytest.mark.asyncio
async def test_statically_linked_sample_cannot_be_observed(workspace, fake_hook, monkeypatch):
    target = _script(workspace, "prog", _ANNOUNCE)  # as a dynamic child would
    monkeypatch.setattr(dynamic_extractor, "is_statically_linked", lambda path: True)

    result = await dynamic_extractor.extract_crypto_keys_dynamic(str(target))

    assert result.status == "error"
    assert result.error_code == "HOOK_NOT_LOADED"
    assert "statically linked" in result.message


@pytest.mark.asyncio
async def test_captured_output_stays_bounded(workspace, fake_hook, monkeypatch):
    monkeypatch.setattr(dynamic_extractor, "_MAX_CAPTURE_BYTES", 1000)
    target = _script(workspace, "prog", f"{_ANNOUNCE}head -c 200000 /dev/zero | tr '\\0' 'a'\n")

    result = await dynamic_extractor.extract_crypto_keys_dynamic(str(target))

    assert result.status == "success"
    assert result.data["stdout_preview"] == "a" * 1000


@pytest.mark.skipif(not HAS_CC, reason="C compiler required")
@pytest.mark.asyncio
async def test_real_hook_library_announces_itself(workspace):
    source = workspace / "nocrypto.c"
    source.write_text("int main(void) { return 0; }\n")
    target = workspace / "nocrypto"
    compiler = shutil.which("clang") or shutil.which("gcc")
    subprocess.run([compiler, str(source), "-o", str(target)], check=True)

    result = await dynamic_extractor.extract_crypto_keys_dynamic(str(target))

    assert result.status == "success", result
    assert result.data["total_events"] == 0


# ============================================================ 4: hash verify


@pytest.mark.parametrize("expected", [None, "", "  "])
@pytest.mark.asyncio
async def test_hash_without_a_reference_is_not_a_match(workspace, expected):
    image = workspace / "disk.img"
    image.write_bytes(b"evidence")

    result = await disk.disk_hash_verify(str(image), expected_hash=expected)

    assert result.status == "success"
    assert result.data["verified"] is None
    assert result.data["status"] == "NOT_COMPARED"
    assert len(result.data["computed_hash"]) == 64


@pytest.mark.asyncio
async def test_pasted_hash_may_carry_whitespace_and_capitals(workspace):
    image = workspace / "disk.img"
    image.write_bytes(b"evidence")
    digest = (await disk.disk_hash_verify(str(image))).data["computed_hash"]

    result = await disk.disk_hash_verify(str(image), expected_hash=f" {digest.upper()}\n")

    assert result.data["status"] == "MATCH"


# ================================================= 5: malfind without results


def _dump(workspace: Path) -> str:
    dump = workspace / "memory.raw"
    dump.write_bytes(b"\0" * 64)
    return str(dump)


def _vol(stdout: str, returncode: int = 0, stderr: str = ""):
    return patch.object(
        memory.subprocess,
        "run",
        return_value=subprocess.CompletedProcess(["vol"], returncode, stdout, stderr),
    )


@pytest.mark.parametrize(
    "data", [{}, {"plugin": "windows.malfind"}, {"rows": None}, {"raw_output": "Volatility 3"}]
)
@pytest.mark.asyncio
async def test_data_without_parsed_rows_is_not_clean(workspace, data):
    with patch.object(memory, "_run_vol3_async", AsyncMock(return_value=data)):
        result = await memory.memory_detect_injections(_dump(workspace), _bypass_queue=True)

    assert result.status == "error"
    assert result.error_code == "VOLATILITY_ERROR"


@pytest.mark.parametrize(
    ("stdout", "returncode"),
    [("", 0), ("  \n", 0), ('{"error": "x"}', 0), ('"done"', 0), ("[]", 1)],
)
@pytest.mark.asyncio
async def test_run_without_a_row_list_is_not_clean(workspace, stdout, returncode):
    with _vol(stdout, returncode, "swap layer unreadable"):
        result = await memory.memory_detect_injections(_dump(workspace), _bypass_queue=True)

    assert result.status == "error", result
    assert result.error_code == "VOLATILITY_ERROR"


@pytest.mark.asyncio
async def test_rows_from_a_failed_run_are_kept_and_marked_partial(workspace):
    with _vol(json.dumps([{"PID": 4, "Hexdump": "4d 5a"}]), 1):
        result = await memory.memory_detect_injections(_dump(workspace), _bypass_queue=True)

    assert result.status == "success"
    assert result.data["injection_count"] == 1
    assert result.data["partial_output"] is True


@pytest.mark.asyncio
async def test_empty_row_list_is_still_clean(workspace):
    with _vol("[]"):
        result = await memory.memory_detect_injections(_dump(workspace), _bypass_queue=True)

    assert result.data["severity"] == "CLEAN"
    assert "partial_output" not in result.data


# ====================================================== 6: angr path worker


def _worker():
    return importlib.import_module("scripts.angr_worker")


class _State:
    def __init__(self, addr=0x401000):
        self.addr = addr


def _fake_angr(monkeypatch, *, stashes=None, errored=(), mapped=True, hooks=None):
    """Install a stand-in angr whose exploration ends with the given stashes."""
    stashes = stashes or {}
    manager = SimpleNamespace(
        explore=lambda **kwargs: None,
        found=stashes.get("found", []),
        stashes=stashes,
        errored=[
            SimpleNamespace(state=_State(addr), error=ValueError(text)) for addr, text in errored
        ],
    )

    class Project:
        filename = "/bin/sample"

        def __init__(self, *args, **kwargs):
            self.loader = SimpleNamespace(
                main_object=SimpleNamespace(mapped_base=0x400000),
                find_object_containing=lambda addr: object() if mapped else None,
            )
            self.factory = SimpleNamespace(
                entry_state=lambda **kw: _State(),
                simulation_manager=lambda state: manager,
            )

        def hook_symbol(self, name, procedure):
            if hooks is not None:
                hooks[name] = procedure

    claripy = SimpleNamespace(
        BVS=lambda name, size: SimpleNamespace(name=name, size=size),
        BVV=lambda value, size: value,
    )
    monkeypatch.setitem(
        sys.modules,
        "angr",
        SimpleNamespace(Project=Project, SimProcedure=object, claripy=claripy),
    )
    monkeypatch.setitem(sys.modules, "claripy", None)  # angr 10 has no separate package


def test_path_worker_uses_the_claripy_that_angr_ships(monkeypatch):
    _fake_angr(monkeypatch, stashes={"deadended": [_State()]})

    result = _worker().run_symbolic_execution("/bin/sample", None, 0x401000)

    assert result["error"] is None, result


def test_exhaustive_exploration_reports_unreachable(monkeypatch):
    _fake_angr(monkeypatch, stashes={"deadended": [_State()]})

    result = _worker().run_symbolic_execution("/bin/sample", None, 0x401000)

    assert result["satisfiable"] is False
    assert result["reachability"] == "unreachable"
    assert result["exploration_complete"] is True
    assert result["incomplete_reasons"] == []


@pytest.mark.parametrize(
    ("stashes", "errored", "reason"),
    [
        ({"deadended": [1]}, [(0x999, "No bytes in memory")], "No bytes in memory"),
        ({"unconstrained": [1]}, [], "symbolic address"),
        ({"avoid": [1]}, [], "avoided address"),
        ({"interrupted": [1]}, [], "solver"),
        ({"active": [1]}, [], "still running"),
        ({}, [(0x999, "left the start function")], "left the start function"),
    ],
)
def test_partial_exploration_is_not_called_unreachable(monkeypatch, stashes, errored, reason):
    _fake_angr(monkeypatch, stashes=stashes, errored=errored)

    result = _worker().run_symbolic_execution("/bin/sample", None, 0x401000)

    assert result["satisfiable"] is False
    assert result["reachability"] == "not_found"
    assert result["exploration_complete"] is False
    assert any(reason in text for text in result["incomplete_reasons"])
    assert result["errored_states"] == len(errored)
    assert result["error"] is None


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"errored": [(0x401000, "unsupported architecture")]}, "unsupported architecture"),
        ({"stashes": {"deadended": [1]}, "mapped": False}, "not mapped"),
    ],
)
def test_exploration_that_could_not_run_is_an_error(monkeypatch, kwargs, message):
    _fake_angr(monkeypatch, **kwargs)

    result = _worker().run_symbolic_execution("/bin/sample", None, 0x401000)

    assert message in result["error"]
    assert result["satisfiable"] is False
    assert result["reachability"] == "unknown"


def _source_hook(monkeypatch, source_api):
    hooks: dict = {}
    _fake_angr(monkeypatch, stashes={"deadended": [1]}, hooks=hooks)
    _worker().run_symbolic_execution(
        "/bin/sample", None, 0x401000, source_api=source_api, check_taint=True
    )
    return hooks.get(source_api)


@pytest.mark.parametrize(
    ("source", "args", "stored", "returned"),
    [
        ("read", (0, 0x5000, 4), {0x5000: 32}, 4),
        ("recv", (3, 0x5000, 4096), {0x5000: 512}, 64),
        ("fread", (0x5000, 2, 8), {0x5000: 128}, 8),
        ("fgets", (0x5000, 16, 0x1), {0x5000: 120, 0x500F: None}, 0x5000),
        ("gets", (0x5000, 0, 0), {0x5000: 512}, 0x5000),
    ],
)
def test_source_hooks_write_their_destination_buffer(monkeypatch, source, args, stored, returned):
    hook = _source_hook(monkeypatch, source)
    # angr counts the arguments from the signature; a bare *args receives none
    assert len(inspect.signature(hook.run).parameters) == 3
    written: dict = {}
    hook.state = SimpleNamespace(
        arch=SimpleNamespace(bits=64),
        globals={},
        solver=SimpleNamespace(max_int=lambda value: value),
        memory=SimpleNamespace(
            store=lambda addr, data: written.__setitem__(addr, getattr(data, "size", None))
        ),
    )

    assert hook.run(*args) == returned
    assert written == stored


@pytest.mark.parametrize("source", ["scanf", "getline", "fopen", "recvmsg"])
def test_sources_the_worker_cannot_model_keep_angrs_own_model(monkeypatch, source):
    assert _source_hook(monkeypatch, source) is None


_ELF_PRELUDE = """\
static inline long sys3(long n, long a, long b, long c) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c)
                     : "rcx", "r11", "memory");
    return r;
}
__attribute__((noinline, used)) long read(long fd, void *buf, unsigned long n) {
    return sys3(0, fd, (long)buf, n);
}
__attribute__((noinline, used)) void sink(const char *s) { sys3(1, 1, (long)s, 1); }
__attribute__((noinline, used)) void never(void) { sys3(1, 1, (long)"N", 1); }
static void quit(void) { sys3(60, 0, 0, 0); __builtin_unreachable(); }
"""


def _build_elf(directory: Path, name: str, start_body: str) -> tuple[Path, dict[str, int]]:
    """Link a small static x86-64 ELF and return it with its symbol addresses."""
    clang, gcc = shutil.which("clang"), shutil.which("gcc")
    if clang and shutil.which("ld.lld"):
        compiler = [clang, "--target=x86_64-unknown-linux-gnu", "-fuse-ld=lld"]
    elif gcc and platform.system() == "Linux" and platform.machine() == "x86_64":
        compiler = [gcc]
    else:
        pytest.skip("No x86-64 ELF toolchain")
    source = directory / f"{name}.c"
    source.write_text(f"{_ELF_PRELUDE}void _start(void) {{ {start_body} quit(); }}\n")
    binary = directory / name
    flags = ["-nostdlib", "-static", "-O1", "-fno-stack-protector", "-fno-builtin"]
    subprocess.run([*compiler, *flags, "-o", str(binary), str(source)], check=True)
    table = subprocess.run(["nm", str(binary)], capture_output=True, text=True, check=True)
    symbols = {
        parts[2]: int(parts[0], 16)
        for line in table.stdout.splitlines()
        if len(parts := line.split()) == 3
    }
    return binary, symbols


def _run_worker(binary: Path, target: int, *extra: str) -> dict:
    command = [sys.executable, str(REPO_ROOT / "scripts" / "angr_worker.py")]
    command += ["--binary", str(binary), "--target-addr", hex(target), *extra]
    run = subprocess.run(command, capture_output=True, text=True, timeout=110)
    return json.loads(run.stdout.strip().splitlines()[-1])


real_angr = pytest.mark.skipif(
    importlib.util.find_spec("angr") is None, reason="angr is not installed"
)
_GUARDED = "char b[8] = {0}; read(0, b, 4); if (b[0] == 'Z') "


@real_angr
@pytest.mark.slow
def test_real_angr_tells_unreachable_from_not_found(tmp_path):
    clean, symbols = _build_elf(tmp_path, "clean", _GUARDED + "sink(b);")
    unreached = _run_worker(clean, symbols["never"])
    assert unreached["error"] is None, unreached
    assert unreached["reachability"] == "unreachable"

    broken, symbols = _build_elf(tmp_path, "broken", _GUARDED + "((void (*)(void))0x1234)();")
    lost = _run_worker(broken, symbols["never"])
    assert lost["reachability"] == "not_found", lost
    assert lost["errored_states"] == 1


@real_angr
@pytest.mark.slow
def test_real_angr_follows_data_read_from_the_source(tmp_path):
    binary, symbols = _build_elf(tmp_path, "guarded", _GUARDED + "sink(b);")

    result = _run_worker(
        binary, symbols["sink"], "--source-api", "read", "--sink-api", "puts", "--check-taint"
    )

    assert result["reachability"] == "reachable", result
    assert result["taint_verified"] is True
    assert result["concrete_input"].startswith("Z")
