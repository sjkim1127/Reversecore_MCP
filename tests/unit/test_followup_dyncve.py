"""Follow-up regressions for the angr path worker."""

from __future__ import annotations

import importlib
import importlib.util
import inspect
import json
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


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
