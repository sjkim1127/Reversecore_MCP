"""
Resource Manager for Reversecore_MCP.

This module handles periodic cleanup of temporary files and stale cache entries
to prevent resource exhaustion over time.
"""

import asyncio
import os
import re
import shutil
import stat
import time
from collections.abc import Callable
from contextlib import suppress
from os import waitpid
from pathlib import Path

from reversecore_mcp.core import config
from reversecore_mcp.core.logging_config import get_logger

logger = get_logger(__name__)

# The workspace defaults to the current directory, so it usually holds the user's
# own files. Cleanup therefore deletes only names the server generates itself.
UPLOAD_PREFIX = "rcmcp_"
_UPLOAD_PATTERN = re.compile(rf"{UPLOAD_PREFIX}[0-9a-f]{{8}}_.*")
_TMP_ARTIFACT_PATTERN = re.compile(
    # sandbox_tracer and dynamic_extractor logs: <kind>_<pid>_<epoch ms>.log
    r"(?:strace|hook|crypto_hook)_\d+_\d{13}\.log"
    # memory_dumper's executable copy: <sample stem>_<pid>_<epoch ns>
    r"|.+_\d+_\d{19}"
)
# Report converter output, named after a server-generated report ID.
_REPORT_CACHE_PATTERN = re.compile(r"MAR-\d{8}-\d{6}(?:-[0-9a-f]{8})?\.(?:html|pdf|json)")
_EXTRACTION_DIR_PATTERN = "binwalk_extract_*"


def _real_directory(workspace: Path, *parts: str) -> Path | None:
    """Return a workspace subdirectory, unless it is missing or reached by a symlink."""
    directory = workspace
    for part in parts:
        directory = directory / part
        if directory.is_symlink() or not directory.is_dir():
            return None
    return directory


def remove_stale_server_artifacts(
    workspace: Path,
    max_age_seconds: float,
    *,
    include_uploads: bool = False,
    in_use: Callable[[Path], bool] | None = None,
) -> int:
    """Delete expired files and directories that the server itself created.

    Args:
        workspace: Workspace root. No file directly inside it is ever removed.
        max_age_seconds: Only entries modified longer ago than this are removed.
        include_uploads: Also expire files stored by the HTTP upload endpoint.
        in_use: Returns True for a file that must be kept; its mtime is refreshed.

    Returns:
        Number of files and directories removed.
    """
    cutoff = time.time() - max_age_seconds
    removed = 0

    locations: list[tuple[tuple[str, ...], re.Pattern[str]]] = [
        (("tmp",), _TMP_ARTIFACT_PATTERN),
        (("tmp", "report_cache"), _REPORT_CACHE_PATTERN),
    ]
    if include_uploads:
        locations.append((("uploads",), _UPLOAD_PATTERN))

    for parts, pattern in locations:
        directory = _real_directory(workspace, *parts)
        if directory is None:
            continue
        for entry in directory.iterdir():
            if not pattern.fullmatch(entry.name):
                continue
            try:
                info = entry.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_mtime > cutoff:
                    continue
                if in_use is not None and in_use(entry):
                    os.utime(entry, None)
                    continue
                entry.unlink()
                removed += 1
            except OSError as e:
                logger.warning(f"Failed to delete temp file {entry}: {e}")

    for name in ("tmp", ".cache"):
        directory = _real_directory(workspace, name)
        if directory is None:
            continue
        for entry in directory.glob(_EXTRACTION_DIR_PATTERN):
            try:
                info = entry.lstat()
                if stat.S_ISDIR(info.st_mode) and info.st_mtime <= cutoff:
                    shutil.rmtree(entry, ignore_errors=True)
                    removed += 1
            except OSError as e:
                logger.warning(f"Failed to delete temp dir {entry}: {e}")

    return removed


class ResourceManager:
    """
    Manages background cleanup tasks.

    Responsibilities:
    1. Clean up stale temporary files (disk)
    2. Reap zombie processes (kernel)
    """

    def __init__(
        self, cleanup_interval: int = 3600, pid_check_interval: int = 60
    ):  # Default: 1h files, 60s PIDs
        self.cleanup_interval = cleanup_interval
        self.pid_check_interval = pid_check_interval
        self._task: asyncio.Task | None = None
        self._pid_task: asyncio.Task | None = None
        self._running = False
        self._tracked_pids: set[int] = set()

    def track_pid(self, pid: int) -> None:
        """Track a subprocess PID for zombie cleanup."""
        self._tracked_pids.add(pid)

    def untrack_pid(self, pid: int) -> None:
        """Untrack a subprocess PID once reaped."""
        self._tracked_pids.discard(pid)

    async def start(self):
        """Start the background cleanup tasks."""
        if self._running:
            return

        self._running = True
        self._task = asyncio.create_task(self._cleanup_loop())
        self._pid_task = asyncio.create_task(self._pid_check_loop())
        logger.info(
            f"Resource Manager started (cleanup: {self.cleanup_interval}s, pid_check: {self.pid_check_interval}s)"
        )

    async def stop(self):
        """Stop all background cleanup tasks."""
        self._running = False
        for task in [self._task, self._pid_task]:
            if task:
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task
        logger.info("Resource Manager stopped")

    async def _cleanup_loop(self):
        """Main resource cleanup loop (files, logs)."""
        while self._running:
            try:
                await asyncio.sleep(self.cleanup_interval)
                await self.cleanup()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error in cleanup loop: {e}")

    async def _pid_check_loop(self):
        """FAST PID health check loop (zombies)."""
        while self._running:
            try:
                await asyncio.sleep(self.pid_check_interval)
                self._reap_zombies()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error in PID check loop: {e}")

    def _reap_zombies(self):
        """Reap tracked zombie processes."""
        if not self._tracked_pids:
            return

        reaped_count = 0
        dead_pids = set()

        for pid in list(self._tracked_pids):
            try:
                # Check if process is still alive and defunct
                # waitpid with WNOHANG returns (pid, status) if dead, (0, 0) if running
                wpid, status = waitpid(pid, os.WNOHANG)
                if wpid > 0:
                    # Process was a zombie and is now reaped
                    dead_pids.add(pid)
                    reaped_count += 1
            except ChildProcessError:
                # Process already gone or not our child
                dead_pids.add(pid)
            except Exception as e:
                logger.debug(f"Failed to check PID {pid}: {e}")

        if dead_pids:
            self._tracked_pids -= dead_pids
            if reaped_count > 0:
                logger.info(f"Reaped {reaped_count} zombie processes")

    async def cleanup(self):
        """Perform cleanup operations."""
        logger.info("Starting periodic resource cleanup...")

        # 1. Clear stale binary cache
        # (BinaryMetadataCache already checks mtime, but we can clear old entries if needed)
        # For now, we just log.
        # binary_cache.clear() # Too aggressive?

        # 2. Clean up temporary files the server created
        try:
            cfg = config.get_config()
            cleaned_count = remove_stale_server_artifacts(
                cfg.workspace, cfg.file_retention_minutes * 60
            )
            if cleaned_count > 0:
                logger.info(f"Cleaned up {cleaned_count} stale temporary files")

        except Exception as e:
            logger.error(f"Failed to clean temp files: {e}")

        # 3. Check r2_pool health?
        # r2_pool manages itself via LRU.

        logger.info("Resource cleanup complete")


# Global instance (for backward compatibility)
# New code should use: from reversecore_mcp.core.container import get_resource_manager
resource_manager = ResourceManager()
