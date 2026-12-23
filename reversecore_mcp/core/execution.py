"""
Safe subprocess execution with streaming and output limits.

This module provides functions to execute subprocess commands safely with:
- Streaming output to prevent OOM on large outputs
- Configurable output size limits
- Timeout handling
- Proper error handling and reporting
"""

import asyncio
import codecs
import hashlib
import os
import shutil
import signal

# Subprocess module is required for execution; security is enforced via SandboxExecutor and limits.
import subprocess  # nosec B404
import sys
import threading
import uuid
from collections.abc import Callable, Coroutine
from pathlib import Path
from typing import Any

from reversecore_mcp.core.exceptions import (
    ExecutionTimeoutError,
    ToolNotFoundError,
)
from reversecore_mcp.core.logging_config import get_logger

logger = get_logger(__name__)


class _BackgroundLoopRunner:
    """Run asyncio coroutines on a dedicated background event loop."""

    def __init__(self) -> None:
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(
            target=self._run_loop,
            name="ReversecoreAsyncLoop",
            daemon=True,
        )
        self._thread.start()

    def _run_loop(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    def run(self, coro: Coroutine[Any, Any, tuple[str, int]]) -> tuple[str, int]:
        future = asyncio.run_coroutine_threadsafe(coro, self._loop)
        return future.result()


_BACKGROUND_LOOP_LOCK = threading.Lock()
_BACKGROUND_LOOP_RUNNER: _BackgroundLoopRunner | None = None


def _get_background_runner() -> _BackgroundLoopRunner:
    global _BACKGROUND_LOOP_RUNNER
    with _BACKGROUND_LOOP_LOCK:
        if _BACKGROUND_LOOP_RUNNER is None:
            _BACKGROUND_LOOP_RUNNER = _BackgroundLoopRunner()
        return _BACKGROUND_LOOP_RUNNER


def is_in_container() -> bool:
    """Detect whether the server is running inside a Docker container."""
    if os.path.exists("/.dockerenv"):
        return True
    try:
        with open("/proc/1/cgroup") as f:
            content = f.read()
            if "docker" in content or "kubepods" in content or "containerd" in content:
                return True
    except Exception:  # nosec B110
        pass
    return False


_SANDBOX_MODES = ("auto", "host", "container", "disabled")
_SANDBOX_CONTAINER_PREFIX = "reversecore-sbx-"
_CONTAINER_REMOVE_TIMEOUT = 15


def resolve_sandbox_mode(raw: str | None) -> str:
    """Normalise a configured sandbox mode and reject unrecognised values.

    Args:
        raw: The configured value. Surrounding whitespace and case are ignored,
            and an empty value means ``auto``.

    Returns:
        One of ``auto``, ``host``, ``container`` or ``disabled``.

    Raises:
        RuntimeError: If the value is not recognised, so that a typo can never
            fall through to unsandboxed execution.
    """
    mode = (raw or "").strip().lower() or "auto"
    if mode not in _SANDBOX_MODES:
        raise RuntimeError(
            f"Unrecognised sandbox mode {raw!r}; expected one of "
            f"{', '.join(_SANDBOX_MODES)}. Refusing to run the command without isolation"
        )
    return mode


def _active_sandbox_mode(config: Any) -> str | None:
    """Return ``host`` or ``container``, or None when sandboxing is switched off."""
    if not config.sandbox_enabled:
        return None
    mode = resolve_sandbox_mode(config.sandbox_mode)
    if mode == "disabled":
        return None
    if mode == "auto":
        return "container" if is_in_container() else "host"
    return mode


def _sandbox_container_name(wrapped_cmd: list[str]) -> str | None:
    """Return the container started by ``SandboxExecutor.wrap_cmd``, if any."""
    if wrapped_cmd[:3] == ["docker", "run", "--name"]:
        name = wrapped_cmd[3]
        if name.startswith(_SANDBOX_CONTAINER_PREFIX):
            return name
    return None


async def _remove_sandbox_container(name: str) -> None:
    """Force-remove a sandbox container.

    Killing the ``docker run`` client does not stop the container it started, so
    every abnormal end of the client has to remove the container explicitly.
    """
    try:
        remover = await asyncio.create_subprocess_exec(
            "docker",
            "rm",
            "-f",
            name,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            _, error = await asyncio.wait_for(
                remover.communicate(), timeout=_CONTAINER_REMOVE_TIMEOUT
            )
        except asyncio.TimeoutError:
            remover.kill()
            await remover.wait()
            raise
        if remover.returncode != 0 and b"No such container" not in error:
            logger.error(
                "Failed to remove sandbox container %s; it may still be running: %s",
                name,
                error.decode("utf-8", errors="replace").strip(),
            )
    except (OSError, asyncio.TimeoutError) as exc:
        logger.error(
            "Failed to remove sandbox container %s; it may still be running: %r", name, exc
        )


def _decode_captured(data: bytes, encoding: str, errors: str, *, cut: bool) -> tuple[str, int]:
    """Decode a captured stream in a single pass.

    Args:
        data: The captured bytes.
        encoding: Text encoding.
        errors: Decoding error policy.
        cut: Whether the stream was cut short, in which case a trailing partial
            character is left out instead of being replaced.

    Returns:
        The decoded text and the number of bytes of ``data`` it represents.
    """
    decoder = codecs.getincrementaldecoder(encoding)(errors=errors)
    text = decoder.decode(data, final=not cut)
    held_back = len(decoder.getstate()[0]) if cut else 0
    return text, len(data) - held_back


class SandboxExecutor:
    """Helper class to translate subprocess execution commands into sandboxed commands."""

    @staticmethod
    def wrap_cmd(cmd: list[str]) -> list[str]:
        """Wrap the command list to run in a sandbox if enabled and applicable.

        Args:
            cmd: Original command list.

        Returns:
            Wrapped/sandboxed command list.
        """
        from reversecore_mcp.core.config import get_config

        config = get_config()
        active_mode = _active_sandbox_mode(config)
        if active_mode is None:
            return cmd

        if active_mode == "host":
            if not shutil.which("docker"):
                raise RuntimeError(
                    "Sandbox is enabled in host mode, but Docker is unavailable; "
                    "refusing to run the command without isolation"
                )

            # Build Docker command
            docker_cmd = [
                "docker",
                "run",
                "--name",
                f"{_SANDBOX_CONTAINER_PREFIX}{uuid.uuid4().hex}",
                "--rm",
                "--network",
                "none",
            ]

            # Mount workspace (read-only)
            workspace_path = str(config.workspace)
            docker_cmd.extend(["-v", f"{workspace_path}:{workspace_path}:ro"])

            # Mount .cache (read-write) for temporary files if it exists
            cache_path = config.workspace / ".cache"
            if cache_path.exists():
                docker_cmd.extend(["-v", f"{cache_path}:{cache_path}:rw"])

            # Mount read-only dirs
            for rd in config.read_only_dirs:
                rd_path = str(rd)
                docker_cmd.extend(["-v", f"{rd_path}:{rd_path}:ro"])

            # Add hardware limits
            if config.sandbox_cpu_limit:
                docker_cmd.extend(["--cpus", str(config.sandbox_cpu_limit)])
            if config.sandbox_memory_limit:
                docker_cmd.extend(["--memory", str(config.sandbox_memory_limit)])
            if config.sandbox_pids_limit:
                docker_cmd.extend(["--pids-limit", str(config.sandbox_pids_limit)])

            # Target image and original command
            docker_cmd.append(config.sandbox_docker_image)
            docker_cmd.extend(cmd)
            return docker_cmd

        elif active_mode == "container":
            # If already running as a non-root user (e.g., in Docker under USER appuser),
            # privilege separation is already enforced. Non-root users lack CAP_SETUID/CAP_SETGID
            # and cannot switch UIDs.
            if hasattr(os, "geteuid") and os.geteuid() != 0:
                logger.debug(
                    "Already running as non-root user (UID=%d); skipping privilege drop.",
                    os.geteuid(),
                )
                return cmd

            target_user = config.sandbox_user
            target_gid = target_user
            if sys.platform != "win32":
                try:
                    import pwd

                    target_gid = str(pwd.getpwnam(target_user).pw_gid)
                except Exception:
                    pass

            if shutil.which("setpriv"):
                return [
                    "setpriv",
                    f"--reuid={target_user}",
                    f"--regid={target_gid}",
                    "--clear-groups",
                    "--",
                ] + cmd

        return cmd


def prepare_sandbox_access(path: Path) -> None:
    """Make an internal scratch path accessible to the configured container-mode user."""
    from reversecore_mcp.core.config import get_config

    config = get_config()
    active_mode = _active_sandbox_mode(config)
    if active_mode != "container" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return

    cache_dir = config.workspace / ".cache"
    if cache_dir.is_symlink():
        raise RuntimeError("Workspace cache directory must not be a symbolic link")
    cache_root = cache_dir.resolve()
    if path.is_symlink():
        raise RuntimeError("Sandbox scratch paths must not be symbolic links")
    try:
        path.resolve(strict=True).relative_to(cache_root)
    except (OSError, ValueError) as exc:
        raise RuntimeError("Sandbox scratch paths must remain inside workspace/.cache") from exc

    try:
        import pwd

        sandbox_user = pwd.getpwnam(config.sandbox_user)
    except (ImportError, KeyError) as exc:
        raise RuntimeError(
            f"Cannot resolve sandbox user {config.sandbox_user!r} for scratch access"
        ) from exc

    os.chown(path, sandbox_user.pw_uid, sandbox_user.pw_gid)


class SubprocessExecutionResult(tuple[str, int]):
    """A 2-tuple (output_text, bytes_read) carrying optional truncation metadata.

    Supports direct unpacking (output, bytes_read = res) for 100% backward compatibility,
    while exposing .output_text, .bytes_read, and .truncation_meta attributes.
    """

    output_text: str
    bytes_read: int
    truncation_meta: dict[str, Any] | None

    def __new__(
        cls,
        output_text: str,
        bytes_read: int,
        truncation_meta: dict[str, Any] | None = None,
    ):
        obj = super().__new__(cls, (output_text, bytes_read))
        obj.output_text = output_text
        obj.bytes_read = bytes_read
        obj.truncation_meta = truncation_meta
        return obj


def get_or_create_output_dir() -> Path:
    """Return the workspace/outputs directory, creating it if necessary."""
    from reversecore_mcp.core.security import get_workspace_config

    ws = get_workspace_config().workspace
    out_dir = ws / "outputs"
    out_dir.mkdir(parents=True, exist_ok=True)
    return out_dir


def persist_output_artifact(
    cmd_or_name: list[str] | str,
    data: bytes | str,
    prefix: str = "cmd",
    max_bytes: int = 50_000_000,
) -> tuple[Path, str]:
    """Persist captured output to a deterministic workspace artifact.

    Args:
        cmd_or_name: The command list or identifier used to compute a stable hash.
        data: The output bytes or string to persist.
        prefix: Filename prefix (e.g. 'cmd', 'strings', 'r2').
        max_bytes: Maximum bytes to write to prevent disk exhaustion.

    Returns:
        Tuple of (absolute_path, workspace_relative_path).
    """
    out_dir = get_or_create_output_dir()
    ident = " ".join(cmd_or_name) if isinstance(cmd_or_name, (list, tuple)) else str(cmd_or_name)
    ident_hash = hashlib.sha256(ident.encode("utf-8", errors="replace")).hexdigest()[:16]
    file_name = f"{prefix}_{ident_hash}.log"
    abs_path = out_dir / file_name

    raw_bytes = data.encode("utf-8", errors="replace") if isinstance(data, str) else data
    if len(raw_bytes) > max_bytes:
        raw_bytes = raw_bytes[:max_bytes]

    abs_path.write_bytes(raw_bytes)
    rel_path = f"outputs/{file_name}"
    return abs_path, rel_path


async def execute_subprocess_async(
    cmd: list[str],
    max_output_size: int = 10_000_000,  # 10 MB default
    timeout: int = 300,  # 5 minutes default
    encoding: str = "utf-8",
    errors: str = "replace",
    capture_stderr: bool = False,
    kill_process_group: bool = False,
    preserve_artifact: bool = True,
) -> SubprocessExecutionResult:
    """
    Execute a subprocess command asynchronously with streaming output and size limits.

    This function uses asyncio.create_subprocess_exec to stream output in chunks,
    preventing OOM issues when processing large files and avoiding CPU polling.
    Output is truncated if it exceeds max_output_size.

    Args:
        cmd: Command and arguments as a list (e.g., ["r2", "-q", "-c", "pdf @ main", "file.exe"])
        max_output_size: Maximum output size in bytes (default: 10MB)
        timeout: Maximum execution time in seconds (default: 300)
        encoding: Text encoding for output (default: "utf-8")
        errors: Error handling for encoding (default: "replace")
        capture_stderr: Include stderr in the bounded returned output.
        kill_process_group: Start a separate POSIX process group and terminate
            it on timeout or cancellation.
        preserve_artifact: Whether to persist oversized truncated output to workspace/outputs.

    Returns:
        SubprocessExecutionResult (2-tuple of (output_text, bytes_read) with .truncation_meta attribute)

    Raises:
        ToolNotFoundError: If the command executable is not found
        ExecutionTimeoutError: If the command exceeds the timeout
        subprocess.CalledProcessError: If the command returns non-zero exit code
    """
    try:
        # Wrap command and prepare kwargs for sandboxing
        wrapped_cmd = SandboxExecutor.wrap_cmd(cmd)

        extra_kwargs: dict[str, Any] = {}
        from reversecore_mcp.core.config import get_config

        config = get_config()
        if (
            _active_sandbox_mode(config) == "container"
            and hasattr(os, "geteuid")
            and os.geteuid() == 0
            and not shutil.which("setpriv")
        ):
            if sys.platform != "win32" and config.sandbox_user:
                try:
                    import pwd

                    pw = pwd.getpwnam(config.sandbox_user)
                    extra_kwargs["user"] = pw.pw_uid
                    extra_kwargs["group"] = pw.pw_gid
                    extra_kwargs["extra_groups"] = ()
                except Exception as err:
                    logger.warning(
                        "Failed to resolve sandbox user %s for privilege drop: %s",
                        config.sandbox_user,
                        err,
                    )
                    extra_kwargs["user"] = config.sandbox_user

        # Start the process with piped stdout/stderr
        process = await asyncio.create_subprocess_exec(
            *wrapped_cmd,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=kill_process_group and os.name == "posix",
            **extra_kwargs,
        )

        # Track PID for zombie cleanup in case of abnormal termination
        from reversecore_mcp.core.resource_manager import resource_manager

        resource_manager.track_pid(process.pid)

    except FileNotFoundError:
        # Extract command name from cmd list
        tool_name = cmd[0] if cmd else "unknown"
        raise ToolNotFoundError(tool_name)

    if process.stdout is None or process.stderr is None:
        raise RuntimeError("Process stdout or stderr stream is not available")

    # Read output in chunks. Raw bytes are kept and decoded once at the end, so
    # multibyte characters that straddle two chunks stay intact.
    stdout_head = bytearray()
    stderr_head = bytearray()
    captured_stdout: list[bytes] = []
    captured_stderr: list[bytes] = []
    captured_size = 0
    bytes_read = 0
    stderr_bytes_read = 0
    max_capture_limit = 50_000_000
    container_name = _sandbox_container_name(wrapped_cmd)

    def kill_process_tree() -> None:
        """Terminate the launched process, including same-group children when requested."""
        try:
            if kill_process_group and os.name == "posix":
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
        except ProcessLookupError:
            pass

    def keep(head: bytearray, chunk: bytes) -> None:
        """Add the leading part of a chunk that still fits in the returned output."""
        used = len(stdout_head) + len(stderr_head) if capture_stderr else len(head)
        head.extend(chunk[: max(0, max_output_size - used)])

    def capture(captured: list[bytes], chunk: bytes) -> None:
        """Retain bytes for the preserved artifact, within the capture limit."""
        nonlocal captured_size
        part = chunk[: max(0, max_capture_limit - captured_size)]
        if part:
            captured.append(part)
            captured_size += len(part)

    try:
        try:
            # Read stdout and stderr in chunks concurrently with timeout checking
            async def read_stdout():
                """Read stdout in chunks until EOF or size limit."""
                nonlocal bytes_read
                chunk_size = 8192  # 8KB chunks

                # Assert stdout is not None for mypy
                assert process.stdout is not None  # nosec B101
                while True:
                    chunk = await process.stdout.read(chunk_size)
                    if not chunk:
                        break

                    bytes_read += len(chunk)
                    capture(captured_stdout, chunk)
                    keep(stdout_head, chunk)

            async def read_stderr():
                """Read stderr in chunks until EOF or size limit to prevent pipe buffer deadlock."""
                chunk_size = 8192  # 8KB chunks
                nonlocal stderr_bytes_read

                # Assert stderr is not None for mypy
                assert process.stderr is not None  # nosec B101
                while True:
                    chunk = await process.stderr.read(chunk_size)
                    if not chunk:
                        break

                    stderr_bytes_read += len(chunk)
                    if capture_stderr:
                        capture(captured_stderr, chunk)
                    keep(stderr_head, chunk)

            # Wait for both streams and process to complete with timeout
            terminate_process_tree = False
            try:
                await asyncio.wait_for(
                    asyncio.gather(read_stdout(), read_stderr()),
                    timeout=timeout,
                )
                await asyncio.wait_for(process.wait(), timeout=1.0)
            except asyncio.TimeoutError:
                logger.warning(f"Command timed out after {timeout}s: {' '.join(cmd)}")
                terminate_process_tree = True
                raise ExecutionTimeoutError(timeout)
            except asyncio.CancelledError:
                terminate_process_tree = True
                raise
            finally:
                # Critical: Ensure process is terminated to prevent zombies
                if process.returncode is None or terminate_process_tree:
                    try:
                        kill_process_tree()
                        # Wait for process to die to reap the zombie
                        if process.returncode is None:
                            try:
                                await asyncio.wait_for(process.wait(), timeout=2.0)
                            except asyncio.TimeoutError:
                                logger.error(f"Process {process.pid} refused to die after kill")
                    except Exception as e:
                        logger.error(f"Failed to kill process {process.pid}: {e}")
                    if container_name:
                        await asyncio.shield(_remove_sandbox_container(container_name))

            reported_bytes_read = bytes_read + stderr_bytes_read if capture_stderr else bytes_read

            # Check if output was truncated
            truncation_meta: dict[str, Any] | None = None
            is_truncated = reported_bytes_read > max_output_size

            stdout_data = bytes(stdout_head)
            stderr_data = bytes(stderr_head)
            marker = ""
            if capture_stderr and is_truncated:
                budget = max_output_size
                if max_output_size >= len("\n[output truncated]"):
                    marker = "\n[output truncated]"
                    budget -= len(marker)
                stdout_data = stdout_data[:budget]
                stderr_data = stderr_data[: budget - len(stdout_data)]

            output_text, stdout_returned = _decode_captured(
                stdout_data, encoding, errors, cut=len(stdout_data) < bytes_read
            )
            stderr_text, stderr_returned = _decode_captured(
                stderr_data, encoding, errors, cut=len(stderr_data) < stderr_bytes_read
            )
            # The preserved artifact holds stdout followed by stderr. Continuation
            # starts at its first byte that the returned text does not contain.
            returned_bytes_count = continuation_offset = stdout_returned
            if capture_stderr:
                output_text += stderr_text + marker
                returned_bytes_count += stderr_returned
                if stdout_returned == bytes_read:
                    continuation_offset = returned_bytes_count

            if is_truncated and preserve_artifact:
                try:
                    full_captured = b"".join(captured_stdout + captured_stderr)
                    _, rel_artifact = persist_output_artifact(cmd, full_captured, prefix="cmd")
                    truncation_warning = (
                        f"\n\n[WARNING: Output truncated at {max_output_size} bytes. "
                        f"Total output size: {reported_bytes_read} bytes. "
                        f"Full output preserved in {rel_artifact}. "
                        "Use retrieve_truncated_output to fetch subsequent chunks.]"
                    )
                    output_text += truncation_warning
                    truncation_meta = {
                        "truncated": True,
                        "returned_bytes": returned_bytes_count,
                        "total_captured_bytes": reported_bytes_read,
                        "saved_artifact": rel_artifact,
                        "continuation": {
                            "offset": continuation_offset,
                            "length": max_output_size,
                        },
                    }
                except Exception as art_err:
                    logger.warning("Failed to persist truncated output artifact: %s", art_err)
                    if not capture_stderr:
                        output_text += (
                            f"\n\n[WARNING: Output truncated at {max_output_size} bytes. "
                            f"Total output size: {bytes_read} bytes]"
                        )
            elif is_truncated and not capture_stderr:
                truncation_warning = (
                    f"\n\n[WARNING: Output truncated at {max_output_size} bytes. "
                    f"Total output size: {bytes_read} bytes]"
                )
                output_text += truncation_warning

            # If process failed, raise CalledProcessError with stderr
            returncode = process.returncode
            if returncode is None:
                returncode = -1
            if returncode != 0:
                raise subprocess.CalledProcessError(
                    returncode, cmd, output=output_text, stderr=stderr_text
                )

            return SubprocessExecutionResult(output_text, reported_bytes_read, truncation_meta)
        finally:
            from reversecore_mcp.core.resource_manager import resource_manager

            resource_manager.untrack_pid(process.pid)

    except ImportError:
        # Re-raise import errors (e.g. from missing dependencies)
        raise
    except Exception as e:
        if not isinstance(
            e, (ToolNotFoundError, ExecutionTimeoutError, subprocess.CalledProcessError)
        ):
            logger.error(f"Command execution failed: {e}")
        raise


async def _execute_subprocess_stream_async(
    cmd: list[str],
    on_line: Callable[[str, bool], None] | None,
    *,
    on_chunk: Callable[[bytes], None] | None = None,
    max_output_size: int = 10_000_000,
    max_line_size: int = 65_536,
    timeout: int = 300,
    encoding: str = "utf-8",
    errors: str = "replace",
    stderr_limit: int = 16_384,
) -> tuple[int, str, int, bool, bool]:
    """Stream subprocess output to bounded line or byte consumers.

    The optional line callback receives each decoded line and a flag indicating
    whether the line exceeded ``max_line_size``. The optional chunk callback
    receives bounded raw byte chunks. When stdout exceeds ``max_output_size``,
    the process is terminated and the result is marked truncated.

    Args:
        cmd: Command and arguments as a list.
        on_line: Callback invoked as ``on_line(text, line_truncated)``.
        on_chunk: Callback invoked with each raw stdout byte chunk.
        max_output_size: Maximum stdout bytes to process before terminating.
        max_line_size: Maximum bytes buffered for one line.
        timeout: Maximum execution time in seconds.
        encoding: Text encoding used for streamed output.
        errors: Decoding error handling policy.
        stderr_limit: Maximum stderr bytes retained for the returned error text.

    Returns:
        A tuple of return code, bounded stderr text, stdout bytes processed, and
        flags for output-limit termination and capped overlong lines.

    Raises:
        ToolNotFoundError: If the executable is unavailable.
        ExecutionTimeoutError: If the command exceeds ``timeout``.
    """
    if not cmd:
        raise ValueError("Command cannot be empty")
    if on_line is None and on_chunk is None:
        raise ValueError("At least one output callback is required")
    if max_output_size < 1 or max_line_size < 1 or stderr_limit < 0:
        raise ValueError("Output and line limits must be positive")

    try:
        wrapped_cmd = SandboxExecutor.wrap_cmd(cmd)
        extra_kwargs: dict[str, Any] = {}
        from reversecore_mcp.core.config import get_config

        config = get_config()
        if (
            _active_sandbox_mode(config) == "container"
            and hasattr(os, "geteuid")
            and os.geteuid() == 0
            and not shutil.which("setpriv")
            and sys.platform != "win32"
            and config.sandbox_user
        ):
            try:
                import pwd

                pw = pwd.getpwnam(config.sandbox_user)
                extra_kwargs["user"] = pw.pw_uid
                extra_kwargs["group"] = pw.pw_gid
                extra_kwargs["extra_groups"] = ()
            except Exception as err:
                logger.warning(
                    "Failed to resolve sandbox user %s for process %s: %s",
                    config.sandbox_user,
                    cmd[0],
                    err,
                )
                extra_kwargs["user"] = config.sandbox_user

        process = await asyncio.create_subprocess_exec(
            *wrapped_cmd,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=os.name == "posix",
            **extra_kwargs,
        )
        from reversecore_mcp.core.resource_manager import resource_manager

        resource_manager.track_pid(process.pid)
    except FileNotFoundError:
        raise ToolNotFoundError(cmd[0]) from None

    stdout = process.stdout
    stderr = process.stderr
    if stdout is None or stderr is None:
        raise RuntimeError("Process output streams are unavailable")

    stderr_buffer = bytearray()
    bytes_read = 0
    line_truncated_output = False
    output_limit_reached = False
    container_name = _sandbox_container_name(wrapped_cmd)
    killed = False

    def kill_process_tree() -> None:
        nonlocal killed
        killed = True
        try:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGKILL)
            elif process.returncode is None:
                process.kill()
        except ProcessLookupError:
            pass

    async def read_stderr() -> None:
        while chunk := await stderr.read(8192):
            stderr_buffer.extend(chunk)
            if len(stderr_buffer) > stderr_limit:
                del stderr_buffer[: len(stderr_buffer) - stderr_limit]

    async def read_stdout() -> None:
        nonlocal bytes_read, line_truncated_output, output_limit_reached
        pending = bytearray()
        dropping_line = False

        def emit_line(segment: bytes) -> None:
            nonlocal line_truncated_output, dropping_line
            assert on_line is not None
            line_truncated = dropping_line or len(pending) + len(segment) > max_line_size
            remaining = max(0, max_line_size - len(pending))
            if remaining:
                pending.extend(segment[:remaining])
            if line_truncated:
                line_truncated_output = True
            on_line(pending.decode(encoding, errors=errors), line_truncated)
            pending.clear()
            dropping_line = False

        while True:
            chunk = await stdout.read(8192)
            if not chunk:
                break
            remaining_output = max_output_size - bytes_read
            if remaining_output <= 0:
                output_limit_reached = True
                break
            if len(chunk) > remaining_output:
                chunk = chunk[:remaining_output]
                output_limit_reached = True
            bytes_read += len(chunk)

            if on_chunk is not None:
                on_chunk(chunk)

            if on_line is not None:
                segments = chunk.split(b"\n")
                for segment in segments[:-1]:
                    emit_line(segment)
                tail = segments[-1]
                if not dropping_line:
                    remaining_line = max(0, max_line_size - len(pending))
                    pending.extend(tail[:remaining_line])
                    if len(tail) > remaining_line:
                        dropping_line = True
                        line_truncated_output = True

            if output_limit_reached:
                break

        if on_line is not None and (pending or dropping_line):
            on_line(pending.decode(encoding, errors=errors), dropping_line or output_limit_reached)

    stderr_task = asyncio.create_task(read_stderr())
    stdout_task = asyncio.create_task(read_stdout())
    loop = asyncio.get_running_loop()
    started_at = loop.time()
    try:
        await asyncio.wait_for(stdout_task, timeout=timeout)
        if output_limit_reached:
            kill_process_tree()
            try:
                await asyncio.wait_for(process.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()
        else:
            remaining_timeout = max(0.001, timeout - (loop.time() - started_at))
            await asyncio.wait_for(process.wait(), timeout=remaining_timeout)
        await asyncio.wait_for(stderr_task, timeout=2.0)
    except asyncio.TimeoutError as exc:
        kill_process_tree()
        try:
            await asyncio.wait_for(process.wait(), timeout=2.0)
        except asyncio.TimeoutError:
            process.kill()
            await process.wait()
        raise ExecutionTimeoutError(timeout) from exc
    except asyncio.CancelledError:
        kill_process_tree()
        await process.wait()
        raise
    finally:
        if process.returncode is None:
            kill_process_tree()
            await process.wait()
        if killed and container_name:
            await asyncio.shield(_remove_sandbox_container(container_name))
        if not stdout_task.done():
            stdout_task.cancel()
        if not stderr_task.done():
            stderr_task.cancel()
        await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
        from reversecore_mcp.core.resource_manager import resource_manager

        resource_manager.untrack_pid(process.pid)

    return (
        process.returncode if process.returncode is not None else -1,
        stderr_buffer.decode(encoding, errors=errors).strip(),
        bytes_read,
        output_limit_reached,
        line_truncated_output,
    )


async def execute_subprocess_lines_async(
    cmd: list[str],
    on_line: Callable[[str, bool], None],
    *,
    max_output_size: int = 10_000_000,
    max_line_size: int = 65_536,
    timeout: int = 300,
    encoding: str = "utf-8",
    errors: str = "replace",
    stderr_limit: int = 16_384,
) -> tuple[int, str, int, bool, bool]:
    """Stream subprocess output one bounded line at a time."""
    return await _execute_subprocess_stream_async(
        cmd,
        on_line,
        max_output_size=max_output_size,
        max_line_size=max_line_size,
        timeout=timeout,
        encoding=encoding,
        errors=errors,
        stderr_limit=stderr_limit,
    )


async def execute_subprocess_bytes_async(
    cmd: list[str],
    on_chunk: Callable[[bytes], None],
    *,
    max_output_size: int = 10_000_000,
    timeout: int = 300,
    stderr_limit: int = 16_384,
) -> tuple[int, str, int, bool]:
    """Stream raw subprocess stdout in bounded chunks.

    A chunk crossing the limit is clipped before it is delivered, then the
    process is terminated.

    Returns:
        A tuple of return code, bounded stderr text, stdout bytes processed, and
        whether output exceeded the configured byte limit.
    """
    (
        returncode,
        stderr,
        bytes_read,
        output_limit_reached,
        _,
    ) = await _execute_subprocess_stream_async(
        cmd,
        None,
        on_chunk=on_chunk,
        max_output_size=max_output_size,
        max_line_size=1,
        timeout=timeout,
        stderr_limit=stderr_limit,
    )
    return returncode, stderr, bytes_read, output_limit_reached


def execute_subprocess_streaming(
    cmd: list[str],
    max_output_size: int = 10_000_000,  # 10 MB default
    timeout: int = 300,  # 5 minutes default
    encoding: str = "utf-8",
    errors: str = "replace",
) -> tuple[str, int]:
    """
    Execute a subprocess command with streaming output and size limits.

    This is a synchronous wrapper around execute_subprocess_async that provides
    backward compatibility. It uses asyncio.run() to execute the async version.

    This function uses asyncio to stream output in chunks, preventing
    OOM issues when processing large files and avoiding CPU polling.
    Output is truncated if it exceeds max_output_size.

    Args:
        cmd: Command and arguments as a list (e.g., ["r2", "-q", "-c", "pdf @ main", "file.exe"])
        max_output_size: Maximum output size in bytes (default: 10MB)
        timeout: Maximum execution time in seconds (default: 300)
        encoding: Text encoding for output (default: "utf-8")
        errors: Error handling for encoding (default: "replace")

    Returns:
        Tuple of (output_text, bytes_read)
        - output_text: The captured output (truncated if limit exceeded)
        - bytes_read: Total bytes read (may exceed max_output_size if truncated)

    Raises:
        ToolNotFoundError: If the command executable is not found
        ExecutionTimeoutError: If the command exceeds the timeout
        subprocess.CalledProcessError: If the command returns non-zero exit code
    """
    coro = execute_subprocess_async(
        cmd,
        max_output_size=max_output_size,
        timeout=timeout,
        encoding=encoding,
        errors=errors,
    )

    try:
        running_loop = asyncio.get_running_loop()
    except RuntimeError:
        running_loop = None

    if running_loop and running_loop.is_running():
        return _get_background_runner().run(coro)

    return asyncio.run(coro)
