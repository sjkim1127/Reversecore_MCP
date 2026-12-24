"""Process virtual memory dumper and runtime unpacker.

Provides memory dumping of live processes or spawned binaries:
- Inspects virtual memory segment mappings (/proc/<pid>/maps; Linux only)
- Extracts executable (RX / RWX) code segments after runtime unpacking/decryption loops
- Calculates entropy and SHA256 of extracted segments to verify unpacking status
- Supports simultaneous network PCAP logging during unpacking execution
- Produces clean binary dumps in the workspace ready for Fission / decompiler restoration
"""

from __future__ import annotations

import asyncio
import hashlib
import math
import os
import re
import shutil
import signal
import time
from pathlib import Path
from typing import Any

from reversecore_mcp.core.decorators import log_execution
from reversecore_mcp.core.error_handling import handle_tool_errors
from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.metrics import track_metrics
from reversecore_mcp.core.result import ToolResult, failure, success
from reversecore_mcp.core.security import get_workspace_config, validate_file_path
from reversecore_mcp.core.validators import validate_output_name
from reversecore_mcp.tools.dynamic.network_capture import LivePcapRecorder

logger = get_logger(__name__)

# Regex for parsing Linux /proc/<pid>/maps lines:
# 00400000-00452000 r-xp 00000000 08:02 173521      /usr/bin/dbus-daemon
_PROC_MAPS_LINE = re.compile(
    r"^([0-9a-fA-F]+)-([0-9a-fA-F]+)\s+([rwxsp\-]{4})\s+([0-9a-fA-F]+)\s+[0-9a-fA-F:]+\s+\d+\s*(.*)$"
)


# A packed sample controls how large its mappings are, so every read is bounded.
_MAX_SEGMENT_BYTES = 64 * 1024 * 1024
_MAX_TOTAL_DUMP_BYTES = 512 * 1024 * 1024
_MAX_SEGMENTS = 256
_READ_CHUNK = 1024 * 1024

_VALID_FILTERS = ("rwx", "rx", "all")
# Executable or special mappings that the kernel adds to every process
_KERNEL_MAPPINGS = frozenset(
    {"[vdso]", "[vsyscall]", "[vvar]", "[sigpage]", "[vectors]", "[uprobes]"}
)


def _proc_maps_supported() -> bool:
    """Whether this platform exposes process memory maps through /proc."""
    return Path("/proc/self/maps").exists()


def _read_proc_maps(pid: int) -> str:
    """Return the raw memory map of a process."""
    return Path(f"/proc/{pid}/maps").read_text(encoding="utf-8", errors="replace")


def _matches_filter(segment: dict[str, Any], perm_filter: str) -> bool:
    """Whether a mapping is selected by ``filter_permissions``."""
    perms = segment["permissions"]
    if segment["size_bytes"] <= 0 or "r" not in perms:
        return False
    if perm_filter == "rwx":
        return "w" in perms and "x" in perms
    if perm_filter == "rx":
        return "x" in perms
    return not any(tag in segment["pathname"] for tag in ("[vvar]", "[vdso]"))


def _is_unpacked_candidate(permissions: str, pathname: str) -> bool:
    """Executable memory that a loader would not produce from a file on disk.

    Writable code, or code with no file behind it (anonymous, heap, stack, memfd or a
    deleted file). Ordinary program and library text is file-backed and read-only.
    """
    if "x" not in permissions or pathname in _KERNEL_MAPPINGS:
        return False
    if "w" in permissions:
        return True
    return (
        not pathname.startswith("/")
        or pathname.startswith("/memfd:")
        or pathname.endswith(" (deleted)")
    )


def _calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy (0.0 to 8.0) of a byte array."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    # bytes.count runs at memchr speed; a Python loop over every byte would block
    # the event loop for seconds on a 64 MiB segment.
    counts = [data.count(bytes((i,))) for i in range(256)]
    for count in counts:
        if count > 0:
            p = count / length
            entropy -= p * math.log2(p)
    return round(entropy, 3)


def _parse_proc_maps(maps_text: str) -> list[dict[str, Any]]:
    """Parse Linux /proc/<pid>/maps content into structured segment dictionaries."""
    segments = []
    for line in maps_text.splitlines():
        line_clean = line.strip()
        m = _PROC_MAPS_LINE.match(line_clean)
        if m:
            start_hex, end_hex, perms, offset_hex, path = m.groups()
            start_addr = int(start_hex, 16)
            end_addr = int(end_hex, 16)
            size = end_addr - start_addr
            segments.append(
                {
                    "start": start_hex,
                    "end": end_hex,
                    "start_addr": start_addr,
                    "end_addr": end_addr,
                    "size_bytes": size,
                    "permissions": perms,
                    "offset": offset_hex,
                    "pathname": path.strip() if path else "",
                    "is_readable": "r" in perms,
                    "is_writable": "w" in perms,
                    "is_executable": "x" in perms,
                }
            )
    return segments


def _dump_linux_segment(
    pid: int, start_addr: int, size: int, max_bytes: int = _MAX_SEGMENT_BYTES
) -> bytes:
    """Read a memory segment from /proc/<pid>/mem in bounded chunks.

    At most ``max_bytes`` are returned. A read error part-way through (for example a
    guard page inside the mapping) keeps what was already read instead of discarding
    the whole segment.
    """
    mem_path = f"/proc/{pid}/mem"
    wanted = max(0, min(size, max_bytes))
    chunks: list[bytes] = []
    try:
        with open(mem_path, "rb", buffering=_READ_CHUNK) as f:
            f.seek(start_addr)
            remaining = wanted
            while remaining > 0:
                chunk = f.read(min(_READ_CHUNK, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
    except Exception as exc:
        logger.debug(f"Failed to read {mem_path} at {hex(start_addr)}: {exc}")
    return b"".join(chunks)


def _write_segment(dump_path: Path, raw_bytes: bytes) -> tuple[float, str]:
    """Write a dump and compute its entropy and SHA-256 (runs in a worker thread)."""
    dump_path.write_bytes(raw_bytes)
    return _calculate_entropy(raw_bytes), hashlib.sha256(raw_bytes).hexdigest()


def _kill_process_group(pid: int) -> None:
    """SIGKILL the sample and every child it forked (it leads its own session)."""
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        try:
            os.kill(pid, signal.SIGKILL)
        except Exception:
            pass


@log_execution(tool_name="dump_process_memory")
@track_metrics("dump_process_memory")
@handle_tool_errors
async def dump_process_memory(
    file_path: str,
    arguments: list[str] | None = None,
    wait_ms: int = 150,
    filter_permissions: str = "rwx",
    output_name: str | None = None,
    timeout: int = 15,
    capture_pcap: bool = False,
) -> ToolResult:
    """Execute a binary, wait for dynamic unpacking, and dump memory segments.

    Freezes the target process, inspects virtual memory mappings, and extracts
    executable or self-modifying code segments (e.g. RWX or unbacked code),
    producing clean binary dumps ready for Fission or decompiler restoration.
    Optionally logs real-time network packets to PCAP during the unpacking window.

    Requires Linux ``/proc``. The tool returns an error, never a copy of the file on
    disk, when no memory could be read: UNSUPPORTED_PLATFORM (the sample is not
    executed), PROCESS_EXITED, NO_MATCHING_SEGMENTS or MEMORY_READ_FAILED.

    Args:
        file_path: Absolute or workspace-relative path to the target binary.
        arguments: Optional command-line arguments to pass to the binary.
        wait_ms: Time to let the binary execute before freezing memory (default: 150ms).
        filter_permissions: Memory permission filter ('rwx', 'rx', 'all'). Default: 'rwx'.
        output_name: Optional prefix or name for the dumped files.
        timeout: Maximum execution timeout in seconds.
        capture_pcap: If True, records live network traffic to a PCAP file during unpacking.

    Returns:
        ToolResult with dumped segments, base addresses, entropy, and file paths.

    Example:
        >>> result = await dump_process_memory("/app/workspace/packed.exe", wait_ms=200, capture_pcap=True)
        >>> print(result.status)
        'success'
    """
    validated_path = validate_file_path(file_path)
    if output_name:
        validate_output_name(output_name)
    perm_filter = filter_permissions.strip().lower()
    if perm_filter not in _VALID_FILTERS:
        return failure(
            "VALIDATION_ERROR",
            f"Unknown filter_permissions '{filter_permissions}'. Use 'rwx', 'rx' or 'all'.",
        )
    if not _proc_maps_supported():
        return failure(
            "UNSUPPORTED_PLATFORM",
            "Process memory can only be read through Linux /proc, which is not available "
            "here. The sample was not executed and nothing was dumped.",
            hint="Run the server on Linux, for example from its Docker image.",
        )
    workspace = get_workspace_config().workspace.resolve()
    dump_dir = workspace / "dumps"
    dump_dir.mkdir(parents=True, exist_ok=True)
    args_list = arguments or []

    tmp_dir = workspace / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)

    # Never change the permissions of the analyst's sample: run a private, throw-away
    # executable copy when the original is not executable.
    exec_path = validated_path
    exec_copy: Path | None = None
    if not os.access(validated_path, os.X_OK):
        try:
            exec_copy = tmp_dir / f"{validated_path.stem}_{os.getpid()}_{time.time_ns()}"
            shutil.copyfile(validated_path, exec_copy)
            exec_copy.chmod(0o700)
            exec_path = exec_copy
        except Exception as exc:
            if exec_copy is not None:
                exec_copy.unlink(missing_ok=True)
            return failure("SPAWN_FAILED", f"Failed to prepare executable copy: {exc}")

    safe_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin:/usr/local/bin"),
        "LANG": "C.UTF-8",
        "TMPDIR": str(tmp_dir),
    }

    # Initialize live packet capture if requested
    pcap_recorder: LivePcapRecorder | None = None
    pcap_summary: dict[str, Any] | None = None
    if capture_pcap:
        captures_dir = workspace / "captures"
        captures_dir.mkdir(parents=True, exist_ok=True)
        pcap_file = captures_dir / f"pcap_dump_{validated_path.stem}_{int(time.time() * 1000)}.pcap"
        pcap_recorder = LivePcapRecorder(output_pcap=pcap_file)
        pcap_recorder.start()

    # Launch process
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            str(exec_path),
            *args_list,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            cwd=str(workspace),
            env=safe_env,
            start_new_session=True,
        )
    except Exception as exc:
        if exec_copy is not None:
            exec_copy.unlink(missing_ok=True)
        if pcap_recorder:
            pcap_recorder.stop()
        return failure("SPAWN_FAILED", f"Failed to spawn target process: {exc}")

    pid = proc.pid
    dumped_files: list[dict[str, Any]] = []
    segments: list[dict[str, Any]] = []
    matched: list[dict[str, Any]] = []

    try:
        # Wait for dynamic unpacking loop
        wait_seconds = max(0.01, min(wait_ms / 1000.0, float(timeout)))
        await asyncio.sleep(wait_seconds)

        # Pause process execution (SIGSTOP) to freeze memory state
        try:
            os.kill(pid, signal.SIGSTOP)
        except (ProcessLookupError, PermissionError):
            logger.debug(f"Could not SIGSTOP process {pid}; proceeding to memory extraction.")

        try:
            segments = _parse_proc_maps(_read_proc_maps(pid))
        except OSError as exc:
            logger.debug(f"Failed to read /proc/{pid}/maps: {exc}")

        matched = [seg for seg in segments if _matches_filter(seg, perm_filter)]
        total_dumped = 0
        for seg in matched:
            if len(dumped_files) >= _MAX_SEGMENTS or total_dumped >= _MAX_TOTAL_DUMP_BYTES:
                break
            perms = seg["permissions"]

            # Read bytes from /proc/<pid>/mem
            budget = min(_MAX_SEGMENT_BYTES, _MAX_TOTAL_DUMP_BYTES - total_dumped)
            raw_bytes = await asyncio.to_thread(
                _dump_linux_segment, pid, seg["start_addr"], seg["size_bytes"], budget
            )
            if not raw_bytes:
                continue
            total_dumped += len(raw_bytes)
            base_tag = output_name or f"{validated_path.stem}_dump"
            dump_filename = f"{base_tag}_{seg['start']}_{perms.replace('-', '')}.bin"
            dump_path = dump_dir / dump_filename
            entropy, sha = await asyncio.to_thread(_write_segment, dump_path, raw_bytes)

            dumped_files.append(
                {
                    "file_name": dump_filename,
                    "file_path": str(dump_path),
                    "start_address": f"0x{seg['start']}",
                    "end_address": f"0x{seg['end']}",
                    "size_bytes": len(raw_bytes),
                    "permissions": perms,
                    "pathname": seg["pathname"],
                    "entropy": entropy,
                    "sha256": sha,
                    "is_rwx": "w" in perms and "x" in perms,
                }
            )

    finally:
        # Cleanly terminate and collect process
        if proc:
            if proc.stdin:
                proc.stdin.close()
            _kill_process_group(pid)
            try:
                await asyncio.wait_for(proc.wait(), timeout=5)
            except Exception:
                pass
        if exec_copy is not None:
            exec_copy.unlink(missing_ok=True)
        if pcap_recorder:
            pcap_summary = pcap_recorder.stop()

    if not dumped_files:
        details: dict[str, Any] = {"filter_permissions": perm_filter, "pid": pid}
        if pcap_summary:
            details["pcap_capture"] = pcap_summary
        # We end a live process with SIGKILL, so any other status means it left first
        if not segments and proc.returncode != -signal.SIGKILL:
            return failure(
                "PROCESS_EXITED",
                f"'{validated_path.name}' exited (code {proc.returncode}) before its memory "
                "could be read. Nothing was dumped.",
                hint="Lower wait_ms or pass arguments/input that keep the process running.",
                **details,
            )
        if segments and not matched:
            return failure(
                "NO_MATCHING_SEGMENTS",
                f"None of the {len(segments)} mapping(s) of '{validated_path.name}' matches "
                f"filter_permissions='{perm_filter}'. Nothing was dumped.",
                hint="Try filter_permissions='rx' or 'all', or a different wait_ms.",
                **details,
            )
        return failure(
            "MEMORY_READ_FAILED",
            f"The memory of '{validated_path.name}' could not be read. Nothing was dumped.",
            hint="Check ptrace permissions (Yama ptrace_scope, CAP_SYS_PTRACE).",
            **details,
        )

    # Assessment of unpacked state
    unpacked_candidates = [
        f for f in dumped_files if _is_unpacked_candidate(f["permissions"], f["pathname"])
    ]

    report: dict[str, Any] = {
        "status": "success",
        "target_binary": validated_path.name,
        "pid": pid,
        "filter_permissions": perm_filter,
        "wait_ms": wait_ms,
        "matched_segments": len(matched),
        "total_dumped_segments": len(dumped_files),
        "dumped_files": dumped_files,
        "unpacked_code_detected": len(unpacked_candidates) > 0,
        "fission_pipeline_ready": True,
        "fission_recommended_command": f"fission decomp {dumped_files[0]['file_path']}",
    }

    msg = (
        f"Dumped {len(dumped_files)} memory segment(s) from '{validated_path.name}'. "
        f"Unpacked code candidates: {len(unpacked_candidates)}."
    )
    warnings: list[str] = []
    if len(dumped_files) < len(matched):
        warnings.append(
            f"{len(matched) - len(dumped_files)} of {len(matched)} matching segment(s) were "
            "not dumped (unreadable or over the dump limits)."
        )
    if pcap_summary:
        report["pcap_capture"] = pcap_summary
        if pcap_summary.get("capture_status") == "captured":
            msg += f" Logged PCAP ({pcap_summary['total_packets']} pkts)."
        else:
            warnings.append(f"Network capture failed: {pcap_summary.get('permission_warning')}")
            msg += " Network capture was not available."

    return success(data=report, message=msg, warnings=warnings)
