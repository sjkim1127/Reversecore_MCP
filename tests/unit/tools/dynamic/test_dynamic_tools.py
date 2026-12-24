"""Unit tests for Dynamic Analysis tools (trace_execution, dump_process_memory, capture_network_traffic, generate_seccomp_profile)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from reversecore_mcp.core.result import ToolResult
from reversecore_mcp.tools.dynamic import memory_dumper, network_capture
from reversecore_mcp.tools.dynamic.memory_dumper import dump_process_memory
from reversecore_mcp.tools.dynamic.network_capture import (
    _summarize_packets,
    capture_network_traffic,
)
from reversecore_mcp.tools.dynamic.sandbox_tracer import trace_execution
from reversecore_mcp.tools.dynamic.seccomp_profiles import (
    generate_seccomp_profile,
)


@pytest.fixture
def mock_exec_binary(workspace_dir):
    """Create a minimal runnable shell script acting as an executable binary."""
    sample = workspace_dir / "target_prog.sh"
    content = (
        "#!/bin/sh\n"
        "echo 'HELLO DYNAMIC SANDBOX'\n"
        "if [ \"$1\" = 'drop' ]; then\n"
        "  echo 'dropped payload' > dropped.txt\n"
        "fi\n"
        "if [ \"$1\" = 'hang' ]; then\n"
        "  sleep 10\n"
        "fi\n"
        "if [ \"$1\" = 'sleep' ]; then\n"
        "  sleep 1\n"
        "fi\n"
        "exit 0\n"
    )
    sample.write_text(content)
    sample.chmod(0o755)
    return sample


@pytest.fixture
def proc_memory(monkeypatch):
    """Real /proc on Linux; a stand-in elsewhere, where memory cannot be read."""
    if memory_dumper._proc_maps_supported():
        return
    maps = "00400000-00401000 r-xp 00000000 08:01 11 /usr/bin/sample\n"
    monkeypatch.setattr(memory_dumper, "_proc_maps_supported", lambda: True)
    monkeypatch.setattr(memory_dumper, "_read_proc_maps", lambda pid: maps)
    monkeypatch.setattr(memory_dumper, "_dump_linux_segment", lambda *a: b"\x90" * 64)


class _IdleSniffer:
    """A capture that starts and sees no traffic, without raw socket privileges."""

    running = True
    results: list = []

    def __init__(self, **kwargs):
        pass

    def start(self):
        pass

    def stop(self):
        self.running = False


class _IdleScapy:
    AsyncSniffer = _IdleSniffer

    @staticmethod
    def wrpcap(path, packets):
        Path(path).write_bytes(b"pcap")


@pytest.mark.asyncio
async def test_trace_execution_basic(mock_exec_binary, patched_workspace_config):
    """Test standard trace execution capturing stdout and exit code."""
    res = await trace_execution(str(mock_exec_binary), timeout=5)
    assert isinstance(res, ToolResult)
    assert res.status == "success"
    data = res.data
    assert data["exit_code"] == 0
    assert "HELLO DYNAMIC SANDBOX" in data["stdout"]
    assert data["timed_out"] is False
    assert data["execution_duration_ms"] >= 0


@pytest.mark.asyncio
async def test_trace_execution_file_activity(mock_exec_binary, patched_workspace_config):
    """Test trace execution detects created files in workspace."""
    res = await trace_execution(str(mock_exec_binary), arguments=["drop"], timeout=5)
    assert res.status == "success"
    data = res.data
    assert "created_files" in data["file_activity"]
    # Check dropped.txt was detected
    created = [os.path.basename(f) for f in data["file_activity"]["created_files"]]
    assert "dropped.txt" in created
    assert any("dropped" in a for a in data["anomalies"])


@pytest.mark.asyncio
async def test_trace_execution_timeout(mock_exec_binary, patched_workspace_config):
    """Test trace execution handles timeouts properly."""
    res = await trace_execution(str(mock_exec_binary), arguments=["hang"], timeout=1)
    assert res.status == "success"
    data = res.data
    assert data["timed_out"] is True
    assert any("timed out" in a.lower() for a in data["anomalies"])


@pytest.mark.asyncio
async def test_trace_execution_invalid_path(patched_workspace_config):
    """Test trace execution fails with non-existent file."""
    res = await trace_execution("/non/existent/target.bin")
    assert res.status == "error"
    assert res.error is not None


@pytest.mark.asyncio
async def test_trace_execution_with_pcap_and_seccomp(mock_exec_binary, patched_workspace_config):
    """Test trace execution with seccomp profile and PCAP capture enabled."""
    res = await trace_execution(
        str(mock_exec_binary),
        capture_pcap=True,
        seccomp_profile="no_network",
        timeout=5,
    )
    assert res.status == "success"
    data = res.data
    assert "seccomp_profile" in data
    assert data["seccomp_profile"]["profile_name"] == "no_network"
    assert "socket" in data["seccomp_profile"]["blocked_syscalls"]
    assert "pcap_capture" in data
    assert "pcap_file" in data["pcap_capture"]


@pytest.mark.asyncio
async def test_dump_process_memory_basic(mock_exec_binary, patched_workspace_config, proc_memory):
    """Test dump_process_memory spawns, inspects, and creates dump segments."""
    res = await dump_process_memory(
        str(mock_exec_binary),
        arguments=["sleep"],
        wait_ms=50,
        filter_permissions="all",
        timeout=5,
    )
    assert isinstance(res, ToolResult)
    assert res.status == "success"
    data = res.data
    assert data["status"] == "success"
    assert "dumped_files" in data
    assert len(data["dumped_files"]) > 0
    assert data["fission_pipeline_ready"] is True
    first_dump = data["dumped_files"][0]
    assert "file_path" in first_dump
    assert "entropy" in first_dump
    assert "sha256" in first_dump


@pytest.mark.asyncio
async def test_dump_process_memory_with_pcap(
    mock_exec_binary, patched_workspace_config, proc_memory
):
    """Test dump_process_memory with PCAP logging."""
    res = await dump_process_memory(
        str(mock_exec_binary),
        arguments=["sleep"],
        wait_ms=50,
        filter_permissions="all",
        capture_pcap=True,
        timeout=5,
    )
    assert res.status == "success"
    data = res.data
    assert "pcap_capture" in data
    assert "pcap_file" in data["pcap_capture"]


@pytest.mark.asyncio
async def test_dump_process_memory_invalid_path(patched_workspace_config):
    """Test dump_process_memory error handling for invalid path."""
    res = await dump_process_memory("/non/existent/target.bin")
    assert res.status == "error"
    assert res.error is not None


@pytest.mark.asyncio
async def test_capture_network_traffic_basic(patched_workspace_config, monkeypatch):
    """Test capture_network_traffic creates a PCAP file and returns summary."""
    monkeypatch.setattr(network_capture, "_get_scapy", lambda: _IdleScapy)
    res = await capture_network_traffic(duration_seconds=1)
    assert isinstance(res, ToolResult)
    assert res.status == "success"
    data = res.data
    assert "pcap_file" in data
    assert "total_packets" in data
    assert "protocol_breakdown" in data
    assert os.path.exists(data["pcap_path"])


def test_summarize_packets_helper():
    """Test packet summary extraction logic."""
    mock_pkt_tcp = MagicMock()
    mock_pkt_tcp.haslayer.side_effect = lambda layer: layer in ("IP", "TCP")
    mock_ip = MagicMock(src="192.168.1.10", dst="10.0.0.1")
    mock_tcp = MagicMock(sport=12345, dport=4444)
    mock_pkt_tcp.getlayer.side_effect = lambda layer: mock_ip if layer == "IP" else mock_tcp

    mock_pkt_dns = MagicMock()
    mock_pkt_dns.haslayer.side_effect = lambda layer: layer in ("IP", "UDP", "DNSQR")
    mock_dnsqr = MagicMock(qname=b"malware-c2.evil.com.")
    mock_pkt_dns.getlayer.side_effect = lambda layer: (
        mock_dnsqr if layer == "DNSQR" else MagicMock(sport=53, dport=53)
    )

    summary = _summarize_packets([mock_pkt_tcp, mock_pkt_dns])
    assert summary["total_packets"] == 2
    assert summary["protocol_breakdown"]["TCP"] == 1
    assert summary["protocol_breakdown"]["UDP"] == 1
    assert "192.168.1.10" in summary["unique_ips"]
    assert "malware-c2.evil.com" in summary["dns_queries"]
    assert len(summary["suspicious_flows"]) == 1
    assert summary["suspicious_flows"][0]["dst_port"] == 4444


@pytest.mark.asyncio
async def test_generate_seccomp_profile_oci_json(patched_workspace_config):
    """Test generate_seccomp_profile in OCI JSON format."""
    res = await generate_seccomp_profile(
        profile_type="no_network",
        custom_blocked_syscalls=["custom_sc"],
        output_format="oci_json",
    )
    assert res.status == "success"
    data = res.data
    assert data["profile_type"] == "no_network"
    assert data["format"] == "oci_json"
    assert "custom_sc" in data["blocked_syscalls"]
    assert os.path.exists(data["profile_path"])

    # Verify JSON content
    with open(data["profile_path"], encoding="utf-8") as f:
        doc = json.load(f)
    assert doc["defaultAction"] == "SCMP_ACT_ALLOW"
    assert any("socket" in s["names"] for s in doc["syscalls"])
    assert any("custom_sc" in s["names"] for s in doc["syscalls"])


@pytest.mark.asyncio
async def test_generate_seccomp_profile_systemd(patched_workspace_config):
    """Test generate_seccomp_profile in systemd filter format."""
    res = await generate_seccomp_profile(
        profile_type="read_only",
        output_format="systemd",
    )
    assert res.status == "success"
    data = res.data
    assert data["format"] == "systemd"
    assert os.path.exists(data["profile_path"])

    with open(data["profile_path"], encoding="utf-8") as f:
        content = f.read()
    assert "SystemCallFilter=~" in content
    assert "unlink" in content


@pytest.mark.asyncio
async def test_generate_seccomp_profile_invalid_type(patched_workspace_config):
    """Test error handling for unknown profile type."""
    res = await generate_seccomp_profile(profile_type="invalid_unknown_type")
    assert res.status == "error"
    assert res.error is not None


@pytest.mark.asyncio
async def test_generate_api_hook_library_basic(patched_workspace_config):
    """Test generating user-space API hooking library."""
    from reversecore_mcp.tools.dynamic.api_hooker import generate_api_hook_library

    res = await generate_api_hook_library()
    assert isinstance(res, ToolResult)
    assert res.status in ("success", "warning")
    data = res.data
    assert "c_source_path" in data
    assert os.path.exists(data["c_source_path"])
    assert "supported_apis" in data
    assert "fopen" in data["supported_apis"]


@pytest.mark.skipif(
    not (shutil.which("clang") or shutil.which("gcc")), reason="C compiler required"
)
@pytest.mark.asyncio
async def test_trace_execution_with_api_hooking(workspace_dir, patched_workspace_config):
    """Test trace execution with api_hooking flag enabled."""
    # A locally built binary: system shells may be SIP-protected and never load the hook
    source = workspace_dir / "prog.c"
    source.write_text("int main(void) { return 0; }\n")
    binary = workspace_dir / "prog"
    compiler = shutil.which("clang") or shutil.which("gcc")
    subprocess.run([compiler, str(source), "-o", str(binary)], check=True)

    res = await trace_execution(str(binary), api_hooking=True, timeout=5)
    assert res.status == "success"
    data = res.data
    assert "api_activity" in data
    assert data["api_activity"]["hooking_enabled"] is True


@pytest.mark.asyncio
async def test_trace_execution_bwrap_handling(mock_exec_binary, patched_workspace_config):
    """Test trace execution with isolation backend bwrap."""
    # When bwrap is not installed, requesting it explicitly returns an error
    import shutil

    has_bwrap = shutil.which("bwrap") is not None
    res = await trace_execution(str(mock_exec_binary), isolation_backend="bwrap", timeout=5)
    if has_bwrap:
        assert res.status == "success"
        assert res.data["isolation_backend"] == "bwrap"
    else:
        assert res.status == "error"
        assert "bwrap" in str(res.error).lower()


class _FakeProc:
    """Minimal asyncio subprocess stand-in for sandbox wrapper failure scenarios."""

    def __init__(self, returncode: int, stderr: bytes) -> None:
        import asyncio

        self.returncode = returncode
        self.pid = 999_999
        self.stdin = None
        self.stdout = asyncio.StreamReader()
        self.stderr = asyncio.StreamReader()
        self.stdout.feed_eof()
        self.stderr.feed_data(stderr)
        self.stderr.feed_eof()

    async def wait(self) -> int:
        return self.returncode

    def kill(self) -> None:
        pass


@pytest.mark.asyncio
async def test_trace_execution_never_reruns_sample_on_host(
    mock_exec_binary, patched_workspace_config, monkeypatch
):
    """A sample printing wrapper-like stderr must not be re-executed outside the sandbox."""
    import asyncio

    from reversecore_mcp.tools.dynamic import sandbox_tracer as st

    monkeypatch.setattr(st, "_is_bwrap_supported", lambda: True)
    monkeypatch.setattr(st, "_is_strace_supported", lambda: False)
    calls: list[list[str]] = []

    async def fake_exec(*cmd, **kwargs):
        calls.append(list(cmd))
        return _FakeProc(1, b"Operation not permitted (emitted by the sample)")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    res = await trace_execution(str(mock_exec_binary), seccomp_profile="no_network", timeout=3)

    assert len(calls) == 1
    # The wrapper is resolved on the server PATH, so it may be an absolute path
    assert Path(calls[0][0]).name == "bwrap"
    assert "--unshare-pid" in calls[0]
    assert "--unshare-net" in calls[0]
    # tmpfs must be mounted before the workspace bind or it hides a workspace under /tmp
    assert calls[0].index("--tmpfs") < calls[0].index("--bind")
    assert res.data["isolation_backend"] == "bwrap"
    assert "sandbox_warning" in res.data
    assert res.data["seccomp_profile"]["enforcement"] == "bwrap_unshare_net"


@pytest.mark.asyncio
async def test_trace_execution_reports_seccomp_not_enforced(
    mock_exec_binary, patched_workspace_config, monkeypatch
):
    """Profiles that no backend can enforce must be reported as not enforced."""
    from reversecore_mcp.tools.dynamic import sandbox_tracer as st

    monkeypatch.setattr(st, "_is_bwrap_supported", lambda: False)
    monkeypatch.setattr(st, "_is_strace_supported", lambda: False)

    res = await trace_execution(str(mock_exec_binary), seccomp_profile="read_only", timeout=5)

    assert res.data["seccomp_profile"]["enforcement"] == "not_enforced"
    assert res.data["seccomp_profile"]["enforced_syscalls"] == []


@pytest.mark.asyncio
async def test_trace_execution_timeout_kills_child_processes(
    workspace_dir, patched_workspace_config, monkeypatch
):
    """On timeout the whole process group is killed, not only the direct child."""
    import time

    from reversecore_mcp.tools.dynamic import sandbox_tracer as st

    monkeypatch.setattr(st, "_is_bwrap_supported", lambda: False)
    monkeypatch.setattr(st, "_is_strace_supported", lambda: False)

    pid_file = workspace_dir / "child.pid"
    sample = workspace_dir / "spawner.sh"
    sample.write_text(f"#!/bin/sh\nsleep 30 &\necho $! > {pid_file}\nsleep 30\n")
    sample.chmod(0o755)

    started = time.monotonic()
    res = await trace_execution(str(sample), isolation_backend="host", timeout=3)
    elapsed = time.monotonic() - started
    assert res.data["timed_out"] is True
    # Must return promptly; a surviving child holding the pipes would block for ~30s
    assert elapsed < 20

    child_pid = int(pid_file.read_text().strip())
    alive = True
    for _ in range(20):
        try:
            os.kill(child_pid, 0)
        except ProcessLookupError:
            alive = False
            break
        time.sleep(0.1)
    if alive:
        os.kill(child_pid, 9)  # cleanup so the test never leaks a process
    assert not alive, "child process survived the timeout"


@pytest.mark.asyncio
async def test_trace_execution_restores_original_file_mode(
    workspace_dir, patched_workspace_config, monkeypatch
):
    """The sample's permissions must not be altered permanently."""
    from reversecore_mcp.tools.dynamic import sandbox_tracer as st

    monkeypatch.setattr(st, "_is_bwrap_supported", lambda: False)
    monkeypatch.setattr(st, "_is_strace_supported", lambda: False)

    sample = workspace_dir / "noexec.sh"
    sample.write_text("#!/bin/sh\necho ran\n")
    sample.chmod(0o644)

    res = await trace_execution(str(sample), isolation_backend="host", timeout=5)

    assert "ran" in res.data["stdout"]
    assert (sample.stat().st_mode & 0o777) == 0o644


def test_live_pcap_recorder_stop_is_idempotent(tmp_path, monkeypatch):
    """A second stop() must not overwrite the PCAP with an empty packet list."""
    from reversecore_mcp.tools.dynamic import network_capture as nc

    writes: list[int] = []

    class _FakeScapy:
        @staticmethod
        def wrpcap(path, packets):
            writes.append(len(packets))
            with open(path, "wb") as fh:
                fh.write(b"pcap")

    monkeypatch.setattr(nc, "_get_scapy", lambda: _FakeScapy)
    recorder = nc.LivePcapRecorder(output_pcap=tmp_path / "x.pcap")
    first = recorder.stop()
    second = recorder.stop()

    assert len(writes) == 1
    assert first == second
