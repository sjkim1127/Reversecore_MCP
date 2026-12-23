"""Run an untrusted sample to completion and leave none of its processes behind.

A sample controls what outlives it: it can fork a background child, detach it with
``setsid`` and let it keep the captured stdout/stderr pipes open. Waiting for the
pipes to close (which ``Process.wait()`` also does) would then stall the tool for as
long as the child likes, so every wait here is bounded and leftovers are killed.
"""

from __future__ import annotations

import asyncio
import os
import signal
from pathlib import Path
from typing import Any

from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.tools.dynamic.trace_analysis import CappedBuffer, collect_output

logger = get_logger(__name__)

# Environment variable that tags every process descending from one trace
TRACE_ID_ENV = "REVERSECORE_TRACE_ID"

_EXIT_GRACE_SECONDS = 5.0
_DRAIN_GRACE_SECONDS = 2.0
_SURVIVOR_PASSES = 3


def kill_process_tree(proc: asyncio.subprocess.Process) -> None:
    """Kill the spawned process and, on POSIX, its whole process group."""
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            return
        except (ProcessLookupError, PermissionError):
            pass
    try:
        proc.kill()
    except ProcessLookupError:
        pass


async def wait_for_exit(proc: asyncio.subprocess.Process, timeout: float) -> bool:
    """Wait, at most ``timeout`` seconds, for the process itself to exit.

    ``returncode`` is set as soon as the process is reaped, whoever still holds its pipes.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while proc.returncode is None:
        if loop.time() >= deadline:
            return False
        await asyncio.sleep(0.02)
    return True


def close_pipes(proc: asyncio.subprocess.Process) -> None:
    """Close our ends of the process pipes, whatever the other side still holds."""
    transport = getattr(proc, "_transport", None)
    if transport is None:
        return
    writer = transport.get_pipe_transport(0)
    # Unflushed stdin makes close() wait for a reader that may never drain it. An empty
    # buffer means the pipe may already be gone, and abort() would then fail.
    if writer is not None and writer.get_write_buffer_size():
        writer.abort()
    transport.close()


def _output_pipe_inodes(proc: asyncio.subprocess.Process) -> set[int]:
    """Inodes of the stdout/stderr pipes, used to find who still holds them."""
    inodes: set[int] = set()
    transport = getattr(proc, "_transport", None)
    if transport is None:
        return inodes
    for fd in (1, 2):
        pipe_transport = transport.get_pipe_transport(fd)
        pipe = pipe_transport.get_extra_info("pipe") if pipe_transport else None
        if pipe is not None:
            try:
                inodes.add(os.fstat(pipe.fileno()).st_ino)
            except (OSError, ValueError):
                pass
    return inodes


def _has_trace_marker(pid: int, marker: bytes) -> bool:
    try:
        return marker in Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
    except OSError:
        return False


def _holds_write_end(pid: int, pipe_inodes: set[int]) -> bool:
    targets = {f"pipe:[{inode}]" for inode in pipe_inodes}
    try:
        for entry in os.scandir(f"/proc/{pid}/fd"):
            if os.readlink(entry.path) not in targets:
                continue
            for line in Path(f"/proc/{pid}/fdinfo/{entry.name}").read_text().splitlines():
                if line.startswith("flags:"):
                    if int(line.split()[1], 8) & os.O_ACCMODE == os.O_WRONLY:
                        return True
    except (OSError, ValueError, IndexError):
        return False
    return False


def _find_survivors(leader_pid: int, marker: bytes, pipe_inodes: set[int]) -> list[int]:
    """Live processes of the sample according to /proc.

    A process belongs to the sample when it is in its process group, inherited the
    trace marker, or holds a write end of its output pipes.
    """
    found: list[int] = []
    own_pid = os.getpid()
    for entry in os.scandir("/proc"):
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid in (1, own_pid):
            continue
        try:
            fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
            state, process_group = fields[0], int(fields[2])
        except (OSError, ValueError, IndexError):
            continue
        if state in ("Z", "X"):
            continue
        if (
            process_group == leader_pid
            or _has_trace_marker(pid, marker)
            or _holds_write_end(pid, pipe_inodes)
        ):
            found.append(pid)
    return found


def _kill_survivors(leader_pid: int, trace_id: str, pipe_inodes: set[int]) -> dict[str, Any]:
    """Kill whatever the sample left running and report what was found."""
    killed: set[int] = set()
    detected = False
    if os.name == "posix" and Path("/proc/self/stat").exists():
        marker = f"{TRACE_ID_ENV}={trace_id}".encode()
        for _ in range(_SURVIVOR_PASSES):
            # Re-scan: a survivor may have forked while the table was being read
            new = set(_find_survivors(leader_pid, marker, pipe_inodes)) - killed
            if not new:
                break
            for pid in new:
                try:
                    os.kill(pid, signal.SIGKILL)
                    killed.add(pid)
                    detected = True
                except (ProcessLookupError, PermissionError):
                    pass
    elif os.name == "posix":
        # Without /proc only the sample's own process group can be inspected
        try:
            os.killpg(leader_pid, 0)
            os.killpg(leader_pid, signal.SIGKILL)
            detected = True
        except (ProcessLookupError, PermissionError):
            pass
    return {"detected": detected, "killed_pids": sorted(killed)}


async def supervise(
    proc: asyncio.subprocess.Process,
    stdin_payload: bytes | None,
    stdout_buf: CappedBuffer,
    stderr_buf: CappedBuffer,
    timeout: float,
    trace_id: str,
) -> tuple[bool, dict[str, Any]]:
    """Feed and drain a running sample, then clean up everything it started.

    Children that keep the output pipes open get until ``timeout`` to finish. Also
    kills the whole tree when the caller is cancelled.

    Args:
        proc: The sample (or its wrapper), started in its own session.
        stdin_payload: Bytes to write to stdin, if any.
        stdout_buf: Receives stdout; partial output survives a timeout.
        stderr_buf: Receives stderr.
        timeout: Seconds the sample may run.
        trace_id: Value of ``TRACE_ID_ENV`` in the sample's environment.

    Returns:
        ``(timed_out, surviving_processes)``.
    """
    pipe_inodes = _output_pipe_inodes(proc)
    drain = asyncio.ensure_future(collect_output(proc, stdin_payload, stdout_buf, stderr_buf))
    timed_out = False
    orphaned = False
    survivors: dict[str, Any] | None = None
    held_open = False
    try:
        done, _ = await asyncio.wait({drain}, timeout=timeout)
        if not done:
            # The sample may have exited while a child still holds its output pipes
            timed_out = proc.returncode is None
            orphaned = not timed_out
            kill_process_tree(proc)
        await wait_for_exit(proc, _EXIT_GRACE_SECONDS)
        survivors = _kill_survivors(proc.pid, trace_id, pipe_inodes)
        done, _ = await asyncio.wait({drain}, timeout=_DRAIN_GRACE_SECONDS)
        if done:
            drain.result()
        else:
            held_open = True
            logger.warning("A process outside the sample's tree kept its output pipes open")
    finally:
        if not drain.done():
            drain.cancel()
        if survivors is None:  # cancelled or failed before the clean-up above
            kill_process_tree(proc)
            _kill_survivors(proc.pid, trace_id, pipe_inodes)
        close_pipes(proc)

    survivors["output_pipes_held_open"] = held_open
    # The group kill may leave the scan nothing to find, though children were running
    survivors["detected"] = survivors["detected"] or held_open or orphaned
    return timed_out, survivors
