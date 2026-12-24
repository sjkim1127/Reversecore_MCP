"""Regression tests for confirmed dynamic-analysis and CVE-hunter defects.

Every test here reproduces a case where a tool either hung, or reported a result it
had not actually established (a fabricated dump, "clean" behaviour that was never
monitored, a PoC for an input that does not crash, and so on).
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from reversecore_mcp.core.exceptions import ExecutionTimeoutError
from reversecore_mcp.core.security import get_workspace_config
from reversecore_mcp.tools.cve_hunter import (
    asan_crash_triager,
    cve_hunt_pipeline,
    harness_synthesizer,
    hybrid_fuzz_orchestrator,
    poc_minimizer,
)
from reversecore_mcp.tools.dynamic import (
    api_hooker,
    memory_dumper,
    network_capture,
    sandbox_tracer,
    trace_analysis,
)
from reversecore_mcp.tools.dynamic.seccomp_profiles import get_profile_blocked_syscalls

C_COMPILER = shutil.which("clang") or shutil.which("gcc")


# ------------------------------------------------------------------------ helpers


def _script(directory: Path, name: str, body: str, *, interpreter: str = "/bin/sh") -> Path:
    path = directory / name
    path.write_text(f"#!{interpreter}\n{body}")
    path.chmod(0o755)
    return path


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    stat_file = Path(f"/proc/{pid}/stat")
    if stat_file.exists():
        return stat_file.read_text().rsplit(")", 1)[1].split()[0] != "Z"
    return True


def _wait_dead(pid: int, seconds: float = 2.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            return True
        time.sleep(0.05)
    return False


def _reap(pid_file: Path) -> None:
    """Kill whatever a test sample left behind."""
    if pid_file.exists():
        try:
            os.kill(int(pid_file.read_text().strip()), signal.SIGKILL)
        except (ProcessLookupError, ValueError):
            pass


@pytest.fixture
def host_tracer(monkeypatch):
    """Plain host backend without strace, identical on every platform."""
    monkeypatch.setattr(sandbox_tracer, "_is_bwrap_supported", lambda: False)
    monkeypatch.setattr(sandbox_tracer, "_is_strace_supported", lambda: False)


@pytest.fixture
def cve_dir():
    """A private directory inside the workspace used by the CVE-hunter tools."""
    path = get_workspace_config().workspace / f"dyncve_{uuid.uuid4().hex}"
    path.mkdir(parents=True)
    yield path
    shutil.rmtree(path, ignore_errors=True)


# ============================================================ D2: memory dumper

RWX_MAPS = (
    "00400000-00401000 r-xp 00000000 08:01 11 /usr/bin/sample\n"
    "7f0000000000-7f0000001000 rwxp 00000000 00:00 0 \n"
)
ORDINARY_MAPS = (
    "00400000-00401000 r-xp 00000000 08:01 11 /usr/bin/sample\n"
    "7ffff7fc0000-7ffff7fc1000 r-xp 00000000 00:00 0 [vdso]\n"
)


def _fake_proc(monkeypatch, maps: str, data: bytes = b"\x00" * 4096) -> None:
    """Stand in for Linux /proc so the dump logic runs on any platform."""
    monkeypatch.setattr(memory_dumper, "_proc_maps_supported", lambda: True, raising=False)
    monkeypatch.setattr(memory_dumper, "_read_proc_maps", lambda pid: maps, raising=False)
    monkeypatch.setattr(memory_dumper, "_dump_linux_segment", lambda *a, **k: data)


def _dumps(workspace: Path) -> list[Path]:
    return list((workspace / "dumps").glob("*.bin"))


@pytest.mark.asyncio
async def test_dump_without_proc_is_an_error_and_does_not_run_the_sample(
    workspace_dir, patched_workspace_config, monkeypatch
):
    monkeypatch.setattr(memory_dumper, "_proc_maps_supported", lambda: False, raising=False)
    marker = workspace_dir / "ran"
    sample = _script(workspace_dir, "s.sh", f"touch {marker}\nsleep 2\n")
    real_exists = Path.exists
    monkeypatch.setattr(
        Path,
        "exists",
        lambda self: False if str(self).startswith("/proc/") else real_exists(self),
    )

    result = await memory_dumper.dump_process_memory(str(sample), wait_ms=200)

    assert result.status == "error"
    assert result.error_code == "UNSUPPORTED_PLATFORM"
    assert not marker.exists()
    assert not _dumps(workspace_dir), "the on-disk file must never pose as a memory dump"


@pytest.mark.asyncio
async def test_dump_rejects_an_unknown_filter_before_running_the_sample(
    workspace_dir, patched_workspace_config, monkeypatch
):
    _fake_proc(monkeypatch, RWX_MAPS)
    marker = workspace_dir / "ran"
    sample = _script(workspace_dir, "s.sh", f"touch {marker}\nsleep 2\n")

    result = await memory_dumper.dump_process_memory(
        str(sample), filter_permissions="garbage", wait_ms=200
    )

    assert result.status == "error"
    assert result.error_code == "VALIDATION_ERROR"
    assert not marker.exists()


@pytest.mark.parametrize(
    ("maps", "data", "error_code"),
    [
        (ORDINARY_MAPS, b"\x90" * 16, "NO_MATCHING_SEGMENTS"),
        (RWX_MAPS, b"", "MEMORY_READ_FAILED"),
    ],
)
@pytest.mark.asyncio
async def test_dump_that_reads_nothing_is_an_error(
    workspace_dir, patched_workspace_config, monkeypatch, maps, data, error_code
):
    _fake_proc(monkeypatch, maps, data)
    sample = _script(workspace_dir, "s.sh", "sleep 2\n")

    result = await memory_dumper.dump_process_memory(str(sample), wait_ms=50)

    assert result.status == "error"
    assert result.error_code == error_code
    assert not _dumps(workspace_dir)


@pytest.mark.asyncio
async def test_dump_of_an_already_exited_process_is_an_error(
    workspace_dir, patched_workspace_config, monkeypatch
):
    _fake_proc(monkeypatch, "")  # a zombie has no mappings left
    sample = _script(workspace_dir, "s.sh", "exit 3\n")

    result = await memory_dumper.dump_process_memory(str(sample), wait_ms=500)

    assert result.status == "error"
    assert result.error_code == "PROCESS_EXITED"
    assert not _dumps(workspace_dir)


@pytest.mark.asyncio
async def test_ordinary_code_is_not_reported_as_unpacked(
    workspace_dir, patched_workspace_config, monkeypatch
):
    sample = _script(workspace_dir, "s.sh", "sleep 2\n")

    _fake_proc(monkeypatch, ORDINARY_MAPS)
    ordinary = await memory_dumper.dump_process_memory(
        str(sample), filter_permissions="rx", wait_ms=50
    )
    assert ordinary.status == "success"
    assert ordinary.data["unpacked_code_detected"] is False

    _fake_proc(monkeypatch, RWX_MAPS)
    unpacked = await memory_dumper.dump_process_memory(str(sample), wait_ms=50)
    assert unpacked.status == "success"
    assert unpacked.data["unpacked_code_detected"] is True


@pytest.mark.skipif(platform.system() != "Linux", reason="needs a real Linux /proc")
@pytest.mark.asyncio
async def test_dump_reads_real_process_memory_on_linux(workspace_dir, patched_workspace_config):
    sample = _script(workspace_dir, "s.sh", "sleep 5\n")

    result = await memory_dumper.dump_process_memory(
        str(sample), filter_permissions="rx", wait_ms=200
    )

    assert result.status == "success", result.message
    dump = Path(result.data["dumped_files"][0]["file_path"])
    assert dump.read_bytes() != sample.read_bytes()


# =================================================== D5: detached pipe holders

DETACHED_CHILD = """
import os, sys, time
if os.fork() == 0:
    os.setsid()
    with open({pid_file!r}, "w") as handle:
        handle.write(str(os.getpid()))
    time.sleep(12)
    os._exit(0)
while not os.path.exists({pid_file!r}):
    time.sleep(0.01)
print("parent done", flush=True)
time.sleep({parent_sleep})
"""


@pytest.mark.parametrize(("parent_sleep", "timed_out"), [(0, False), (30, True)])
@pytest.mark.asyncio
async def test_detached_child_holding_pipes_cannot_stall_the_trace(
    workspace_dir, patched_workspace_config, host_tracer, parent_sleep, timed_out
):
    pid_file = workspace_dir / "detached.pid"
    sample = _script(
        workspace_dir,
        "detach.py",
        DETACHED_CHILD.format(pid_file=str(pid_file), parent_sleep=parent_sleep),
        interpreter=sys.executable,
    )
    try:
        started = time.monotonic()
        result = await sandbox_tracer.trace_execution(str(sample), timeout=3)
        elapsed = time.monotonic() - started

        assert elapsed < 9, f"the trace waited for the detached child ({elapsed:.1f}s)"
        assert result.data["timed_out"] is timed_out
        if not timed_out:
            assert result.data["exit_code"] == 0
        assert "parent done" in result.data["stdout"]
        assert result.data["surviving_processes"]["detected"] is True
        if platform.system() == "Linux":
            assert _wait_dead(int(pid_file.read_text()))
    finally:
        _reap(pid_file)


@pytest.mark.asyncio
async def test_background_children_are_killed_and_reported(
    workspace_dir, patched_workspace_config, host_tracer
):
    pid_file = workspace_dir / "bg.pid"
    sample = _script(
        workspace_dir, "bg.sh", f"sleep 20 >/dev/null 2>&1 &\necho $! > {pid_file}\nexit 0\n"
    )
    try:
        result = await sandbox_tracer.trace_execution(str(sample), timeout=5)

        assert result.data["timed_out"] is False
        assert result.data["surviving_processes"]["detected"] is True
        assert any("background process" in a for a in result.data["anomalies"])
        assert _wait_dead(int(pid_file.read_text()))
    finally:
        _reap(pid_file)


@pytest.mark.asyncio
async def test_cancelling_a_trace_kills_the_sample(
    workspace_dir, patched_workspace_config, host_tracer
):
    pid_file = workspace_dir / "sample.pid"
    sample = _script(workspace_dir, "slow.sh", f"echo $$ > {pid_file}\nexec sleep 20\n")
    try:
        task = asyncio.create_task(sandbox_tracer.trace_execution(str(sample), timeout=30))
        for _ in range(200):
            if pid_file.exists() and pid_file.read_text().strip():
                break
            await asyncio.sleep(0.02)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.sleep(0.2)
        assert _wait_dead(int(pid_file.read_text()))
    finally:
        _reap(pid_file)


# ============================================================ D6: seccomp/strace

STUB_STRACE = """#!{python}
import json, os, subprocess, sys
args = sys.argv[1:]
env, exprs, out, index = dict(os.environ), [], None, 0
while index < len(args) and args[index].startswith("-"):
    flag = args[index]
    if flag in ("-o", "-e", "-s", "-E"):
        value = args[index + 1]
        if flag == "-o":
            out = value
        elif flag == "-e":
            exprs.append(value)
        elif flag == "-E":
            key, _, val = value.partition("=")
            env[key] = val
        index += 2
    else:
        index += 1
program = args[index:]
for expr in exprs:
    kind, _, spec = expr.partition("=")
    names = spec.split(":")[0].split(",")
    if set(names) & set({unknown!r}):
        sys.exit("strace: invalid system call")
    if kind == "fault" and "execve" in names and program == ["true"] and not {exec_exempt!r}:
        sys.exit("strace: exec: Operation not permitted")
if program != ["true"]:
    with open({record!r}, "w") as handle:
        json.dump(args, handle)
    if out and out != os.devnull:
        with open(out, "w") as handle:
            handle.write({log!r})
    sys.exit(subprocess.run(program).returncode)
"""


@pytest.fixture
def stub_strace(tmp_path, monkeypatch):
    """Install a fake strace that records its argv and writes a canned trace log."""

    def install(
        *,
        # strace always records at least the execve that launches the program
        log: str = '9 execve("s.sh", ["s.sh"], 0x0) = 0\n',
        unknown: tuple[str, ...] = (),
        exec_exempt: bool = True,
    ):
        record = tmp_path / "strace_argv.json"
        stub = tmp_path / "strace"
        stub.write_text(
            STUB_STRACE.format(
                python=sys.executable,
                unknown=list(unknown),
                exec_exempt=exec_exempt,
                record=str(record),
                log=log,
            )
        )
        stub.chmod(0o755)
        real_which = shutil.which
        monkeypatch.setattr(
            shutil,
            "which",
            lambda cmd, *a, **k: str(stub) if cmd == "strace" else real_which(cmd, *a, **k),
        )
        monkeypatch.setattr(sandbox_tracer, "_is_bwrap_supported", lambda: False)
        monkeypatch.setattr(sandbox_tracer, "_is_strace_supported", lambda: True)
        return record

    return install


def _expression_names(record: Path, kind: str) -> set[str]:
    args = json.loads(record.read_text())
    names: set[str] = set()
    for index, arg in enumerate(args):
        if arg == "-e" and args[index + 1].startswith(f"{kind}="):
            names.update(args[index + 1].split("=", 1)[1].split(":")[0].split(","))
    return names


@pytest.mark.asyncio
async def test_every_syscall_of_the_profile_is_injected_and_traced(
    workspace_dir, patched_workspace_config, stub_strace
):
    record = stub_strace()
    sample = _script(workspace_dir, "s.sh", "exit 0\n")
    profile = set(get_profile_blocked_syscalls("strict"))

    result = await sandbox_tracer.trace_execution(str(sample), seccomp_profile="strict")

    assert _expression_names(record, "fault") == profile
    # strace only tampers with syscalls that are also in the trace set
    assert profile <= _expression_names(record, "trace")
    seccomp = result.data["seccomp_profile"]
    assert seccomp["enforcement"] == "strace_fault_injection"
    assert set(seccomp["enforced_syscalls"]) == profile
    assert seccomp["unenforced_syscalls"] == []


@pytest.mark.parametrize(
    ("stub_kwargs", "missing"),
    [({"unknown": ("clone3",)}, "clone3"), ({"exec_exempt": False}, "execve")],
)
@pytest.mark.asyncio
async def test_syscalls_strace_cannot_block_are_reported(
    workspace_dir, patched_workspace_config, stub_strace, stub_kwargs, missing
):
    record = stub_strace(**stub_kwargs)
    sample = _script(workspace_dir, "s.sh", "exit 0\n")

    result = await sandbox_tracer.trace_execution(str(sample), seccomp_profile="strict")

    seccomp = result.data["seccomp_profile"]
    assert seccomp["enforcement"] == "partial_enforcement"
    assert seccomp["unenforced_syscalls"] == [missing]
    assert missing not in seccomp["enforced_syscalls"]
    assert missing not in _expression_names(record, "fault")
    assert any(missing in warning for warning in result.warnings)


@pytest.mark.asyncio
async def test_eperm_without_a_profile_is_not_a_containment_violation(
    workspace_dir, patched_workspace_config, stub_strace
):
    stub_strace(log='9 mount("a", "b", NULL, 0, NULL) = -1 EPERM (Operation not permitted)\n')
    sample = _script(workspace_dir, "s.sh", "exit 0\n")

    result = await sandbox_tracer.trace_execution(str(sample))

    assert result.data["syscall_activity"]["blocked_calls"] == []
    assert "containment_violation" not in result.data["risk_assessment"]["tags"]
    assert not any("Seccomp" in a for a in result.data["anomalies"])


@pytest.mark.asyncio
async def test_only_injected_profile_syscalls_count_as_blocked(
    workspace_dir, patched_workspace_config, stub_strace
):
    eperm = "= -1 EPERM (Operation not permitted)"
    stub_strace(
        log=(
            f'9 mount("a", "b", NULL, 0, NULL) {eperm}\n'
            f"9 socket(AF_INET, SOCK_STREAM, 0) {eperm} (INJECTED)\n"
            "9 connect(3, {sa_family=AF_INET}, 16 <unfinished ...>\n"
            f"9 <... connect resumed>) {eperm} (INJECTED)\n"
        )
    )
    sample = _script(workspace_dir, "s.sh", "exit 0\n")

    result = await sandbox_tracer.trace_execution(str(sample), seccomp_profile="no_network")

    assert result.data["syscall_activity"]["blocked_calls"] == ["socket", "connect"]
    assert result.data["seccomp_profile"]["violations_detected"] == 2


# ================================================ D8: missing instrumentation


@pytest.mark.asyncio
async def test_missing_syscall_monitoring_is_not_reported_as_clean(
    workspace_dir, patched_workspace_config, host_tracer
):
    sample = _script(workspace_dir, "s.sh", "cat /etc/passwd >/dev/null\n/bin/sh -c true\n")

    result = await sandbox_tracer.trace_execution(str(sample))

    monitoring = result.data["syscall_monitoring"]
    assert monitoring["enabled"] is False and monitoring["reason"]
    risk = result.data["risk_assessment"]
    assert risk["complete"] is False
    assert risk["level"] == "unknown"
    assert "syscall_activity" in risk["missing_telemetry"]
    assert any("not monitored" in warning for warning in result.warnings)
    assert "unknown" in result.metadata["message"]


@pytest.mark.asyncio
async def test_hooking_is_not_claimed_without_a_compiler(
    workspace_dir, patched_workspace_config, host_tracer, monkeypatch
):
    monkeypatch.setattr(
        sandbox_tracer, "compile_api_hook", lambda ws: (None, "No C compiler found in PATH.")
    )
    sample = _script(workspace_dir, "s.sh", "exit 0\n")

    result = await sandbox_tracer.trace_execution(str(sample), api_hooking=True)

    activity = result.data["api_activity"]
    assert activity["hooking_enabled"] is False
    assert "No C compiler" in activity["reason"]
    assert "api_activity" in result.data["risk_assessment"]["missing_telemetry"]


@pytest.mark.asyncio
async def test_hooking_is_not_claimed_when_the_library_never_loads(
    workspace_dir, patched_workspace_config, host_tracer, monkeypatch
):
    library = workspace_dir / "not-a-library.so"
    library.write_bytes(b"")
    monkeypatch.setattr(sandbox_tracer, "compile_api_hook", lambda ws: (library, None))
    # A dynamic loader ignores (Linux) or strips (macOS, SIP shell) the preload here
    sample = _script(workspace_dir, "s.sh", "exit 0\n")

    result = await sandbox_tracer.trace_execution(str(sample), api_hooking=True)

    activity = result.data["api_activity"]
    assert activity["hooking_enabled"] is False
    assert "never loaded" in activity["reason"]


@pytest.mark.skipif(not C_COMPILER, reason="C compiler required")
@pytest.mark.asyncio
async def test_a_loaded_hook_library_is_reported_even_without_calls(
    workspace_dir, patched_workspace_config, host_tracer
):
    source = workspace_dir / "quiet.c"
    source.write_text("int main(void) { return 0; }\n")
    binary = workspace_dir / "quiet"
    subprocess.run([C_COMPILER, str(source), "-o", str(binary)], check=True)

    result = await sandbox_tracer.trace_execution(str(binary), api_hooking=True)

    activity = result.data["api_activity"]
    assert activity["hooking_enabled"] is True, activity
    assert activity["total_calls_intercepted"] == 0
    assert activity["calls"] == []


@pytest.mark.asyncio
async def test_hook_preload_is_given_to_the_sample_not_to_strace(
    workspace_dir, patched_workspace_config, stub_strace, monkeypatch
):
    record = stub_strace()
    library = workspace_dir / "not-a-library.so"
    library.write_bytes(b"")
    monkeypatch.setattr(sandbox_tracer, "compile_api_hook", lambda ws: (library, None))
    sample = _script(workspace_dir, "s.sh", "exit 0\n")

    await sandbox_tracer.trace_execution(str(sample), api_hooking=True)

    args = json.loads(record.read_text())
    forwarded = [args[i + 1] for i, arg in enumerate(args) if arg == "-E"]
    assert any(item.endswith(f"={library}") for item in forwarded)


def _elf64(*program_header_types: int) -> bytes:
    """A little-endian ELF64 header followed by program headers of the given types."""
    header = bytearray(64)
    header[:6] = b"\x7fELF\x02\x01"
    header[0x20:0x28] = (64).to_bytes(8, "little")  # e_phoff
    header[0x36:0x38] = (56).to_bytes(2, "little")  # e_phentsize
    header[0x38:0x3A] = len(program_header_types).to_bytes(2, "little")  # e_phnum
    table = b"".join(t.to_bytes(4, "little") + bytes(52) for t in program_header_types)
    return bytes(header) + table


@pytest.mark.parametrize(
    ("content", "static"),
    [(_elf64(1), True), (_elf64(1, 3), False), (b"#!/bin/sh\n", False), (b"", False)],
    ids=["static", "dynamic", "script", "empty"],
)
def test_static_elf_files_are_recognised(tmp_path, content, static):
    sample = tmp_path / "sample"
    sample.write_bytes(content)

    assert api_hooker.is_statically_linked(sample) is static


@pytest.mark.asyncio
async def test_a_child_loading_the_hook_does_not_cover_a_static_sample(
    workspace_dir, patched_workspace_config, host_tracer, monkeypatch
):
    library = workspace_dir / "not-a-library.so"
    library.write_bytes(b"")
    monkeypatch.setattr(sandbox_tracer, "compile_api_hook", lambda ws: (library, None))
    monkeypatch.setattr(sandbox_tracer, "is_statically_linked", lambda path: True, raising=False)
    # Stands in for the marker a dynamically linked child of a static sample writes
    sample = _script(
        workspace_dir, "s.sh", 'echo \'{"api":"__hook_loaded"}\' >> "$REVERSECORE_HOOK_LOG"\n'
    )

    result = await sandbox_tracer.trace_execution(str(sample), api_hooking=True)

    activity = result.data["api_activity"]
    assert activity["hooking_enabled"] is False
    assert "statically linked" in activity["reason"]


def test_incomplete_telemetry_keeps_a_high_score_but_never_reads_as_low():
    base = {
        "crash_info": None,
        "timed_out": False,
        "dropped_files": [],
        "created_files": [],
        "syscall_activity": {},
        "api_calls": [],
        "pcap_summary": None,
    }
    quiet = trace_analysis.assess_risk(**base, missing_telemetry=["syscall_activity"])
    assert (quiet["level"], quiet["complete"]) == ("unknown", False)

    base["dropped_files"] = [{"path": "a", "executable_content": True}]
    loud = trace_analysis.assess_risk(**base, missing_telemetry=["syscall_activity"])
    assert (loud["level"], loud["complete"]) == ("medium", False)


# ===================================================== (g) dotfiles are files


@pytest.mark.asyncio
async def test_hidden_files_dropped_by_the_sample_are_reported(
    workspace_dir, patched_workspace_config, host_tracer
):
    sample = _script(workspace_dir, "s.sh", "printf '\\177ELF x' > .hidden_payload\n")

    result = await sandbox_tracer.trace_execution(str(sample))

    assert ".hidden_payload" in result.data["file_activity"]["created_files"]
    assert ".hidden_payload" in [d["path"] for d in result.data["dropped_files"]]
    assert "dropped_executable" in result.data["risk_assessment"]["tags"]


# ============================================= (h) network capture start-up race


class _SlowSniffer:
    """Mimics scapy's AsyncSniffer while its sockets are still being opened."""

    delay = 0.2
    instances: list[_SlowSniffer] = []

    def __init__(self, started_callback=None, **kwargs):
        self.started_callback = started_callback
        self.running = False
        self.results = None
        self.exception = None
        self.thread = None
        self.halt = threading.Event()
        type(self).instances.append(self)

    def start(self):
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        time.sleep(self.delay)
        self.running = True
        if self.started_callback:
            self.started_callback()
        self.continue_sniff = True
        while self.continue_sniff and not self.halt.wait(0.01):
            pass
        self.running = False
        self.results = []

    def stop(self):
        self.continue_sniff = False
        self.thread.join(2)
        return self.results


class _DeniedSniffer(_SlowSniffer):
    """Without privileges scapy fails inside its thread, not in start()."""

    instances: list[_SlowSniffer] = []

    def _run(self):
        self.running = True
        self.exception = PermissionError("Permission denied: could not open /dev/bpf0")

    def stop(self):
        raise self.exception


def _fake_scapy(monkeypatch, sniffer_class):
    sniffer_class.instances.clear()
    fake = SimpleNamespace(
        AsyncSniffer=sniffer_class,
        wrpcap=lambda path, packets: Path(path).write_bytes(b"pcap"),
    )
    monkeypatch.setattr(network_capture, "_get_scapy", lambda: fake)


def test_stopping_immediately_does_not_leak_the_sniffer_thread(tmp_path, monkeypatch):
    _fake_scapy(monkeypatch, _SlowSniffer)
    recorder = network_capture.LivePcapRecorder(tmp_path / "c.pcap")
    recorder.start()
    recorder.stop()
    sniffer = _SlowSniffer.instances[-1]
    try:
        time.sleep(_SlowSniffer.delay + 0.3)
        assert not sniffer.thread.is_alive(), "the sniffer is still capturing"
    finally:
        sniffer.halt.set()


def test_an_unprivileged_capture_is_reported_as_unavailable(tmp_path, monkeypatch):
    _fake_scapy(monkeypatch, _DeniedSniffer)
    recorder = network_capture.LivePcapRecorder(tmp_path / "c.pcap")
    recorder.start()

    assert recorder.is_active is False
    assert "Permission denied" in recorder.permission_warning
    assert recorder.stop()["capture_status"] == "unavailable"


@pytest.mark.asyncio
async def test_capture_tool_fails_when_capture_is_unavailable(
    workspace_dir, patched_workspace_config, monkeypatch
):
    _fake_scapy(monkeypatch, _DeniedSniffer)

    result = await network_capture.capture_network_traffic(duration_seconds=1)

    assert result.status == "error"
    assert result.error_code == "CAPTURE_UNAVAILABLE"
    assert not list((workspace_dir / "captures").glob("*.pcap"))


@pytest.mark.asyncio
async def test_trace_marks_unavailable_capture_as_missing_telemetry(
    workspace_dir, patched_workspace_config, host_tracer, monkeypatch
):
    _fake_scapy(monkeypatch, _DeniedSniffer)
    sample = _script(workspace_dir, "s.sh", "exit 0\n")

    result = await sandbox_tracer.trace_execution(str(sample), capture_pcap=True)

    assert result.data["pcap_capture"]["capture_status"] == "unavailable"
    assert "network_capture" in result.data["risk_assessment"]["missing_telemetry"]
    assert "Logged PCAP" not in result.metadata["message"]


# ====================================== D7: libFuzzer / UBSan findings survive


def _fuzz_target(directory: Path) -> Path:
    target = directory / "fuzzer.bin"
    target.write_bytes(b"\x7fELF" + b"\x00" * 100)
    return target


def _fake_fuzzer(monkeypatch, *, artifact: str | None, output: str, raises: str | None = "exit"):
    async def run(cmd, **kwargs):
        prefix = next(a.split("=", 1)[1] for a in cmd if a.startswith("-artifact_prefix="))
        text = output
        if artifact:
            path = Path(prefix) / artifact
            path.write_bytes(b"CRASHING_INPUT")
            text += f"artifact_prefix='{prefix}'; Test unit written to {path}\n"
        text += "stat::number_of_executed_units: 12\n"
        if raises == "exit":
            raise subprocess.CalledProcessError(77, cmd, output=text, stderr="")
        if raises == "timeout":
            raise ExecutionTimeoutError(30)
        return text, len(text)

    monkeypatch.setattr(hybrid_fuzz_orchestrator, "execute_subprocess_async", run)


async def _fuzz(target: Path):
    return await hybrid_fuzz_orchestrator.run_hybrid_fuzz_impl(
        str(target), enable_angr_concolic=False, max_total_time_seconds=1
    )


UBSAN_ERROR = (
    "/src/m.c:12:7: runtime error: signed integer overflow: 2147483647 + 1 cannot be "
    "represented in type 'int'\n"
)


@pytest.mark.parametrize(
    ("artifact", "report", "bug_type"),
    [
        ("crash-deadbeef", "==7== ERROR: libFuzzer: deadly signal\n", "deadly-signal"),
        ("timeout-deadbeef", "ALARM\n==7== ERROR: libFuzzer: timeout after 5 seconds\n", "timeout"),
        ("oom-deadbeef", "==7== ERROR: libFuzzer: out-of-memory (used: 3Gb)\n", "out-of-memory"),
        ("crash-deadbeef", UBSAN_ERROR, "undefined-behavior"),
    ],
)
@pytest.mark.asyncio
async def test_non_asan_findings_are_kept_with_their_reproducer(
    cve_dir, monkeypatch, artifact, report, bug_type
):
    _fake_fuzzer(monkeypatch, artifact=artifact, output=report)

    result = await _fuzz(_fuzz_target(cve_dir))

    assert result.status == "success", result.message
    assert result.data["execution_status"] == "crash_detected"
    triage = result.data["triaged_crashes"][0]
    assert triage["bug_type"] == bug_type
    assert Path(triage["crash_input_path"]).read_bytes() == b"CRASHING_INPUT"
    assert triage["crash_input_path"] in result.data["crash_artifacts"]


@pytest.mark.parametrize("raises", ["exit", "timeout"])
@pytest.mark.asyncio
async def test_a_failed_run_never_deletes_crash_artifacts(cve_dir, monkeypatch, raises):
    _fake_fuzzer(monkeypatch, artifact="crash-cafe", output="something odd\n", raises=raises)

    result = await _fuzz(_fuzz_target(cve_dir))

    assert result.status == "error"
    preserved = result.details["crash_artifacts"]
    assert [Path(p).name for p in preserved] == ["crash-cafe"]
    assert Path(preserved[0]).read_bytes() == b"CRASHING_INPUT"


@pytest.mark.asyncio
async def test_recoverable_ubsan_diagnostics_are_not_reported_as_a_clean_run(cve_dir, monkeypatch):
    _fake_fuzzer(monkeypatch, artifact=None, output=UBSAN_ERROR, raises=None)

    result = await _fuzz(_fuzz_target(cve_dir))

    assert result.status == "success", result.message
    assert result.data["crashes_detected"] == 0
    diagnostic = result.data["unlinked_diagnostics"][0]
    assert diagnostic["bug_type"] == "undefined-behavior"
    assert diagnostic["location"] == "/src/m.c:12"

    pipeline = await cve_hunt_pipeline.hunt_cve_pipeline_impl(
        str(cve_dir / "fuzzer.bin"), options={"enable_angr": False}
    )
    assert pipeline.data["finding_status"] == "unclassified"
    assert pipeline.data["unlinked_diagnostics"]
    assert "no sanitizer crash observed" not in pipeline.data["summary"]


# ============================================== D11: angr off the event loop

FAKE_ANGR = """
import time


class _Manager:
    active, deadended, found = [], [], []

    def step(self, **kwargs):
        time.sleep(8)

    run = step
    explore = step


class Project:
    def __init__(self, *args, **kwargs):
        self.factory = self

    def entry_state(self, **kwargs):
        return None

    def simulation_manager(self, state):
        return _Manager()
"""
FAKE_CLARIPY = "def BVS(name, size):\n    return None\n"


@pytest.fixture
def hanging_angr(tmp_path, monkeypatch):
    """A stand-in angr whose single exploration step never returns in time."""
    (tmp_path / "angr.py").write_text(FAKE_ANGR)
    (tmp_path / "claripy.py").write_text(FAKE_CLARIPY)
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    for name in ("angr", "claripy"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    yield
    for name in ("angr", "claripy"):
        sys.modules.pop(name, None)


@pytest.mark.asyncio
async def test_angr_exploration_is_bounded_and_off_the_event_loop(
    cve_dir, monkeypatch, hanging_angr
):
    _fake_fuzzer(monkeypatch, artifact=None, output="", raises=None)
    gaps: list[float] = []

    async def heartbeat():
        last = time.monotonic()
        while True:
            await asyncio.sleep(0.05)
            now = time.monotonic()
            gaps.append(now - last)
            last = now

    beat = asyncio.create_task(heartbeat())
    await asyncio.sleep(0.1)
    started = time.monotonic()
    result = await hybrid_fuzz_orchestrator.run_hybrid_fuzz_impl(
        str(_fuzz_target(cve_dir)), max_total_time_seconds=1, timeout=4
    )
    elapsed = time.monotonic() - started
    await asyncio.sleep(0.1)
    beat.cancel()

    assert max(gaps) < 1.0, f"event loop stalled for {max(gaps):.1f}s"
    assert elapsed < 6
    assert result.status == "success"
    assert result.data["concolic_solving"]["status"] == "timeout"


def test_angr_worker_caps_the_number_of_steps(monkeypatch):
    from reversecore_mcp.tools.cve_hunter import angr_seed_worker

    seen: dict[str, object] = {}

    class Manager:
        active, deadended = [], []

        def run(self, n=None, until=None):
            seen["n"] = n

    class Project:
        def __init__(self, *args, **kwargs):
            self.factory = SimpleNamespace(
                entry_state=lambda **kw: None, simulation_manager=lambda state: Manager()
            )

    monkeypatch.setitem(sys.modules, "angr", SimpleNamespace(Project=Project))
    monkeypatch.setitem(sys.modules, "claripy", SimpleNamespace(BVS=lambda *a: None))

    outcome = angr_seed_worker.explore("/bin/true")

    assert outcome == {"status": "completed", "reason": None, "solutions": []}
    assert seen["n"] == 20


def test_angr_worker_uses_the_claripy_that_angr_ships(monkeypatch):
    """angr 10, the pinned release, has no separate ``claripy`` package."""
    from reversecore_mcp.tools.cve_hunter import angr_seed_worker

    manager = SimpleNamespace(active=[], deadended=[], run=lambda **kwargs: None)
    factory = SimpleNamespace(entry_state=lambda **kw: None, simulation_manager=lambda s: manager)
    fake = SimpleNamespace(
        Project=lambda *a, **k: SimpleNamespace(factory=factory),
        claripy=SimpleNamespace(BVS=lambda *a: None),
    )
    monkeypatch.setitem(sys.modules, "angr", fake)
    monkeypatch.setitem(sys.modules, "claripy", None)  # makes "import claripy" fail

    assert angr_seed_worker.explore("/bin/true")["status"] == "completed"


@pytest.mark.skipif(importlib.util.find_spec("angr") is not None, reason="angr is installed")
@pytest.mark.asyncio
async def test_missing_angr_is_reported(cve_dir, monkeypatch):
    _fake_fuzzer(monkeypatch, artifact=None, output="", raises=None)

    result = await hybrid_fuzz_orchestrator.run_hybrid_fuzz_impl(str(_fuzz_target(cve_dir)))

    assert result.data["concolic_solving"]["status"] == "unavailable"
    assert any("Concolic" in warning for warning in result.warnings)


# ================================================ (f) non-crashing PoC inputs


@pytest.mark.parametrize("body", ["exit 0\n", "echo 'bad input' >&2\nexit 1\n"])
@pytest.mark.asyncio
async def test_minimizer_refuses_an_input_that_does_not_crash(cve_dir, body):
    target = _script(cve_dir, "parser.sh", body)
    payload = cve_dir / "input.bin"
    payload.write_bytes(b"A" * 32)

    result = await poc_minimizer.minimize_poc_impl(str(target), str(payload))

    assert result.status == "error"
    assert result.error_code == "CRASH_NOT_REPRODUCED"


@pytest.mark.parametrize(
    ("body", "crash_type"),
    [
        ("kill -SEGV $$\n", "signal"),
        ("echo '==1== ERROR: libFuzzer: deadly signal' >&2\nexit 77\n", "libfuzzer"),
        ("echo 'a.c:3:5: runtime error: division by zero' >&2\nexit 0\n", "sanitizer"),
    ],
)
@pytest.mark.asyncio
async def test_minimizer_accepts_every_kind_of_real_crash(cve_dir, body, crash_type):
    target = _script(cve_dir, "parser.sh", body)
    payload = cve_dir / "input.bin"
    payload.write_bytes(b"A" * 16)

    result = await poc_minimizer.minimize_poc_impl(str(target), str(payload))

    assert result.status == "success", result.message
    assert result.data["crash_type"] == crash_type
    assert result.data["minimized_input_size_bytes"] < 16


# ======================================================= (e) crash triage parser

CPP_REPORT = """\
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000014 at pc 0x1
READ of size 1 at 0x602000000014 thread T0
    #0 0x1 in ns::Parser::parse(unsigned char const*, unsigned long) /src/p.cpp:10:5
    #1 0x2 in (anonymous namespace)::helper(std::vector<int, std::allocator<int> > const&) /src/p.cpp:30:3
    #2 0x3 in LLVMFuzzerTestOneInput /src/h.cc:5:3
    #3 0x4 in fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) /llvm/FuzzerLoop.cpp:611:13
"""


def test_cpp_frames_with_parameter_lists_are_attributed():
    triage = asan_crash_triager.triage_asan_log(CPP_REPORT)

    assert triage["faulting_function"] == "ns::Parser::parse"
    assert triage["faulting_source_location"] == "/src/p.cpp:10"
    assert [f["symbol"] for f in triage["crash_callstack"][:2]] == [
        "ns::Parser::parse",
        "(anonymous namespace)::helper",
    ]
    assert len(triage["crash_callstack"]) == 4


def test_sanitizer_runtime_frames_are_not_blamed():
    triage = asan_crash_triager.triage_asan_log(
        "==1==ERROR: AddressSanitizer: attempting free on address which was not malloc()-ed\n"
        "    #0 0x1 in operator delete(void*) (/app/fuzz+0x1a2b) (BuildId: abc123)\n"
        "    #1 0x2 in free (/app/fuzz+0x1a2c)\n"
        "    #2 0x3 in Codec::release() /src/c.cpp:8\n"
    )
    assert triage["faulting_function"] == "Codec::release"


@pytest.mark.parametrize(
    "summary", ["", "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior /src/m.c:12:7 \n"]
)
def test_ubsan_runtime_errors_are_recognised(summary):
    triage = asan_crash_triager.triage_asan_log(UBSAN_ERROR + summary)

    assert triage["is_sanitizer_report"] is True
    assert triage["bug_type"] == "undefined-behavior"
    assert triage["faulting_source_location"] == "/src/m.c:12"
    assert "signed integer overflow" in triage["error_message"]
    assert triage["cwe_id"] is None


def test_libfuzzer_deadly_signal_skips_runtime_frames():
    triage = asan_crash_triager.triage_asan_log(
        "==42== ERROR: libFuzzer: deadly signal\n"
        "    #0 0x1 in __sanitizer_print_stack_trace (/app/f+0x1)\n"
        "    #1 0x2 in fuzzer::PrintStackTrace() (/app/f+0x2)\n"
        "    #2 0x3 in raise (/lib/libc.so.6+0x3)\n"
        "    #3 0x4 in abort (/lib/libc.so.6+0x4)\n"
        "    #4 0x5 in parse_record /src/r.c:9:3\n"
    )
    assert triage["bug_type"] == "deadly-signal"
    assert triage["is_libfuzzer_report"] is True
    assert triage["faulting_function"] == "parse_record"


@pytest.mark.asyncio
async def test_pipeline_does_not_emit_a_c_harness_for_a_cpp_symbol(cve_dir, monkeypatch):
    target = _fuzz_target(cve_dir)
    _fake_fuzzer(monkeypatch, artifact="crash-cpp", output=CPP_REPORT)

    result = await cve_hunt_pipeline.hunt_cve_pipeline_impl(
        str(target), options={"enable_angr": False}
    )

    assert result.data["target_function"] == "ns::Parser::parse"
    assert result.data["standalone_c_poc"] is None
    assert "C harness was omitted" in result.data["cve_security_advisory_markdown"]


# ============================================= (k) explicit harness targets

HEADER = """\
#include <stddef.h>
typedef struct cfg cfg_t;
// load_config(int) used to take a flag
unsigned int load_config(cfg_t *cfg, const char *text, unsigned long text_len);
int init_codec(void);
static inline const char *
lookup_name(const unsigned char *key, size_t key_len) { return 0; }
"""


async def _harness(directory: Path, target: str):
    header = directory / "api.h"
    header.write_text(HEADER)
    return await harness_synthesizer.synthesize_fuzz_harness_impl(
        str(header), target_function=target
    )


@pytest.mark.parametrize(
    ("target", "call"),
    [
        ("load_config", "load_config(NULL, reinterpret_cast<const char *>(Data), Size);"),
        ("lookup_name", "lookup_name(reinterpret_cast<const unsigned char *>(Data), Size);"),
    ],
)
@pytest.mark.asyncio
async def test_explicit_target_uses_its_declared_signature(cve_dir, target, call):
    result = await _harness(cve_dir, target)

    assert result.data["signature_source"] == "declaration"
    assert call in result.data["harness_source_code"]


@pytest.mark.asyncio
async def test_a_target_that_takes_no_input_is_called_correctly_and_flagged(cve_dir):
    result = await _harness(cve_dir, "init_codec")

    assert "init_codec();" in result.data["harness_source_code"]
    assert any("never passes the fuzz input" in w for w in result.warnings)


@pytest.mark.asyncio
async def test_an_assumed_signature_is_said_to_be_assumed(cve_dir):
    result = await _harness(cve_dir, "not_declared_here")

    assert result.data["signature_source"] == "assumed_default"
    assert any("not_declared_here" in w for w in result.warnings)
