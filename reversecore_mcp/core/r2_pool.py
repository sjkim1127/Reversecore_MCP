"""
Radare2 Connection Pool

This module provides a connection pool for managing persistent r2pipe instances.
It helps reduce the overhead of spawning new radare2 processes for every command.

Features:
- Configurable pool size via REVERSECORE_R2_POOL_SIZE
- Configurable timeout via REVERSECORE_R2_POOL_TIMEOUT
- LRU eviction of idle connections to limit memory usage
- Thread-safe and async-safe execution
- Automatic reconnection on failure
- Health checking for stale connections
"""

import asyncio
import threading
import time
from collections import OrderedDict
from collections.abc import AsyncGenerator, Callable, Generator
from contextlib import asynccontextmanager, contextmanager
from typing import Any, cast

try:
    import r2pipe
except ImportError:
    r2pipe = None

from reversecore_mcp.core.exceptions import ExecutionTimeoutError, ToolExecutionError
from reversecore_mcp.core.logging_config import get_logger

logger = get_logger(__name__)


class R2PoolTimeout(ToolExecutionError):
    """Raised when connection acquisition times out."""


def r2_process_exited(r2: Any) -> bool:
    """Return whether the radare2 child behind an r2pipe handle has exited.

    r2pipe answers commands sent to a dead child with empty output, so callers
    must check the process itself. Handles without a child process (HTTP, TCP)
    are reported as alive.
    """
    process = getattr(r2, "process", None)
    if process is None:
        return False
    return isinstance(process.poll(), int)


def _kill_r2(r2: Any) -> None:
    """Kill the radare2 child behind a handle that cannot be asked to quit."""
    process = getattr(r2, "process", None)
    if process is None:
        return
    try:
        process.kill()
        process.wait(timeout=2)
    except Exception as e:
        logger.debug("Could not reap radare2 process: %s", e)
    # r2pipe waits for its greeting in a loop that does not notice end of file
    for stream in (getattr(process, "stdin", None), getattr(process, "stdout", None)):
        if stream is None:
            continue
        try:
            stream.close()
        except Exception as e:
            logger.debug("Could not close radare2 pipe: %s", e)


def open_r2pipe(
    opener: Callable[..., Any], file_path: str, *, timeout: float, **kwargs: Any
) -> Any:
    """Call ``r2pipe.open`` with a deadline.

    r2pipe waits for radare2's greeting without any timeout, and spins forever if
    radare2 exits before completing it. The call therefore runs in a helper thread
    while this one watches the child process, and kills it if need be.

    Args:
        opener: ``r2pipe.open``
        file_path: File to open
        timeout: Seconds radare2 has to answer
        **kwargs: Passed on to ``opener``

    Returns:
        Whatever ``opener`` returned

    Raises:
        ToolExecutionError: If radare2 did not answer in time or exited first.
    """
    # r2pipe.open is a class. Creating the instance before initialising it keeps a
    # handle on the child, which __init__ stores before waiting for the greeting.
    pipe: Any = object.__new__(opener) if isinstance(opener, type) else None
    lock = threading.Lock()
    done = threading.Event()
    abandoned = threading.Event()
    opened: list[Any] = []
    errors: list[BaseException] = []

    def connect() -> None:
        try:
            if pipe is None:
                handle = opener(file_path, **kwargs)
            else:
                pipe.__init__(file_path, **kwargs)  # type: ignore[misc]
                handle = pipe
            with lock:
                if abandoned.is_set():
                    _kill_r2(handle)
                else:
                    opened.append(handle)
        except BaseException as exc:  # re-raised by the caller
            errors.append(exc)
        finally:
            done.set()

    threading.Thread(target=connect, name="r2pipe-open", daemon=True).start()
    deadline = time.monotonic() + timeout
    while not done.wait(0.05):
        exited = r2_process_exited(pipe)
        if exited or time.monotonic() >= deadline:
            with lock:
                abandoned.set()
                _kill_r2(opened[0] if opened else pipe)
            if exited:
                raise ToolExecutionError(f"radare2 exited while opening {file_path}")
            raise ToolExecutionError(f"radare2 did not open {file_path} within {timeout:g}s")
    if errors:
        _kill_r2(pipe)
        raise errors[0]
    return opened[0]


class R2ConnectionPool:
    """
    Manages a pool of persistent r2pipe connections.

    Features:
    - Configurable pool size (default from config or 10)
    - Configurable acquisition timeout
    - LRU eviction of idle connections; callers wait while all are in use
    - Thread-safe and async-safe execution
    - Automatic reconnection on failure
    - Health checking for stale connections

    Configuration:
        Pool size and timeout can be configured via environment variables:
        - REVERSECORE_R2_POOL_SIZE: Maximum number of connections (default: 3)
        - REVERSECORE_R2_POOL_TIMEOUT: Acquisition timeout in seconds (default: 30)
    """

    def __init__(
        self,
        max_connections: int | None = None,
        acquisition_timeout: int | None = None,
        health_check_interval: int = 60,
        open_timeout: int | None = None,
    ):
        """Initialize the connection pool.

        Args:
            max_connections: Maximum number of connections to maintain.
                           If None, uses config value or default of 10.
            acquisition_timeout: Timeout in seconds for acquiring a connection.
                               If None, uses config value or default of 30.
            health_check_interval: Interval in seconds for health checks.
            open_timeout: Base number of seconds radare2 has to open a file (more
                        for large files). If None, uses the configured tool timeout.
        """
        # Lazy-load config to avoid circular imports
        self._max_connections = max_connections
        self._acquisition_timeout = acquisition_timeout
        self._health_check_interval = health_check_interval
        self._open_timeout = open_timeout
        self._config_loaded = False

        self._pool: OrderedDict[str, Any] = OrderedDict()
        self._lock = threading.RLock()
        self._async_lock: asyncio.Lock | None = None
        self._async_lock_init_lock = threading.Lock()
        self._file_locks: dict[str, asyncio.Lock] = {}
        self._file_locks_loop: asyncio.AbstractEventLoop | None = None
        self._file_thread_locks: dict[str, threading.Lock] = {}
        self._last_access: dict[str, float] = {}
        self._analyzed_files: set[str] = set()
        self._last_health_check: dict[str, float] = {}
        # Callers currently holding each connection; these must not be evicted.
        self._in_use: dict[str, int] = {}
        self._slot_freed = threading.Condition(self._lock)

        # Semaphore for limiting concurrent connections
        self._connection_semaphore: threading.Semaphore | None = None
        self._async_semaphore: asyncio.Semaphore | None = None

        # Statistics
        self._stats = {
            "connections_created": 0,
            "connections_evicted": 0,
            "cache_hits": 0,
            "cache_misses": 0,
            "reconnections": 0,
        }

    def _load_config(self) -> None:
        """Load configuration values lazily."""
        if self._config_loaded:
            return

        try:
            from reversecore_mcp.core.config import get_config

            config = get_config()
            if self._max_connections is None:
                self._max_connections = config.r2_pool_size
            if self._acquisition_timeout is None:
                self._acquisition_timeout = config.r2_pool_timeout
        except Exception:
            # Fallback to defaults if config is not available
            if self._max_connections is None:
                self._max_connections = 10
            if self._acquisition_timeout is None:
                self._acquisition_timeout = 30

        self._config_loaded = True

    @property
    def max_connections(self) -> int:
        """Get maximum connections, loading from config if needed."""
        self._load_config()
        return self._max_connections or 10

    @property
    def acquisition_timeout(self) -> int:
        """Get acquisition timeout, loading from config if needed."""
        self._load_config()
        return self._acquisition_timeout or 30

    def _open_timeout_for(self, file_path: str) -> int:
        """Seconds radare2 has to open ``file_path``."""
        from reversecore_mcp.core.config import get_config
        from reversecore_mcp.core.r2_helpers import calculate_dynamic_timeout

        base = self._open_timeout or get_config().default_tool_timeout
        return calculate_dynamic_timeout(file_path, base)

    def _get_connection_semaphore(self) -> threading.Semaphore:
        """Get or create a connection semaphore for rate limiting."""
        if self._connection_semaphore is None:
            self._connection_semaphore = threading.Semaphore(self.max_connections)
        return self._connection_semaphore

    def _get_async_semaphore(self) -> asyncio.Semaphore:
        """Get or create an async semaphore for rate limiting."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if self._async_semaphore is not None:
            if getattr(self, "_semaphore_loop", None) == loop:
                return self._async_semaphore

        self._async_semaphore = asyncio.Semaphore(self.max_connections)
        self._semaphore_loop = loop
        return self._async_semaphore

    def _get_async_lock(self) -> asyncio.Lock:
        """Get or create an async lock for thread-safe async operations.

        The lock is lazily initialized to ensure it's created in the correct
        event loop context. Uses double-checked locking pattern for thread-safety.
        """
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if self._async_lock is not None:
            if getattr(self, "_lock_loop", None) == loop:
                return self._async_lock

        with self._async_lock_init_lock:
            self._async_lock = asyncio.Lock()
            self._lock_loop = loop
            return self._async_lock

    def _get_file_async_lock(self, file_path: str) -> asyncio.Lock:
        """Get or create a per-file async lock for the current event loop.

        This serializes concurrent operations targeting the same binary file while
        allowing concurrent analysis across different binary files.
        """
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        with self._async_lock_init_lock:
            if getattr(self, "_file_locks_loop", None) != loop:
                self._file_locks = {}
                self._file_locks_loop = loop
            if file_path not in self._file_locks:
                self._file_locks[file_path] = asyncio.Lock()
            return self._file_locks[file_path]

    def _get_file_thread_lock(self, file_path: str) -> threading.Lock:
        """Get or create a per-file thread lock for serializing r2pipe calls."""
        with self._lock:
            if file_path not in self._file_thread_locks:
                self._file_thread_locks[file_path] = threading.Lock()
            return self._file_thread_locks[file_path]

    def _notify_slot_freed(self) -> None:
        """Wake callers waiting for a connection slot."""
        with self._slot_freed:
            self._slot_freed.notify_all()

    @contextmanager
    def _hold(self, file_path: str) -> Generator[None, None, None]:
        """Mark a file's connection as in use so that eviction leaves it alone."""
        with self._lock:
            self._in_use[file_path] = self._in_use.get(file_path, 0) + 1
        try:
            yield
        finally:
            with self._lock:
                self._in_use[file_path] -= 1
                if not self._in_use[file_path]:
                    del self._in_use[file_path]
                    self._notify_slot_freed()

    @asynccontextmanager
    async def _async_slot(self) -> AsyncGenerator[None, None]:
        """Admit at most ``max_connections`` concurrent async users.

        Waiting happens on the event loop, so queued requests do not occupy the
        worker threads that the current holders need to finish.
        """
        semaphore = self._get_async_semaphore()
        try:
            await asyncio.wait_for(semaphore.acquire(), timeout=self.acquisition_timeout)
        except asyncio.TimeoutError as exc:
            raise self._busy_error() from exc
        try:
            yield
        finally:
            semaphore.release()

    def _busy_error(self) -> R2PoolTimeout:
        return R2PoolTimeout(
            f"All {self.max_connections} radare2 connections stayed busy for "
            f"{self.acquisition_timeout}s; retry later or raise REVERSECORE_R2_POOL_SIZE"
        )

    def _run_session_open_hooks_and_startup(self, file_path: str, r2: Any) -> None:
        """Execute R2 extension session open hooks and startup commands."""
        try:
            from reversecore_mcp.core.extension_registry import get_extension_registry

            registry = get_extension_registry()
            registry.run_r2_session_open_hooks_sync(file_path, r2)
            commands = registry.get_r2_startup_commands(file_path)
            for cmd in commands:
                try:
                    from reversecore_mcp.core.command_spec import validate_r2_command

                    validated_cmd = validate_r2_command(cmd)
                    r2.cmd(validated_cmd)
                except Exception as exc:
                    logger.error(
                        "Failed to execute R2 startup command '%s' on %s: %s",
                        cmd,
                        file_path,
                        exc,
                    )
        except Exception as e:
            logger.debug("Error running extension session open hooks for %s: %s", file_path, e)

    def _run_session_close_hooks(self, file_path: str) -> None:
        """Execute R2 extension session close hooks before closing connection."""
        try:
            from reversecore_mcp.core.extension_registry import get_extension_registry

            registry = get_extension_registry()
            registry.run_r2_session_close_hooks_sync(file_path)
        except Exception as e:
            logger.debug("Error running extension session close hooks for %s: %s", file_path, e)

    def _terminate_file_connection(self, file_path: str) -> None:
        """Forcefully terminate and remove an r2 connection (e.g. after timeout)."""
        with self._lock:
            if file_path in self._pool:
                self._run_session_close_hooks(file_path)
                r2 = self._pool.pop(file_path, None)
                if r2 is not None:
                    try:
                        proc = getattr(r2, "process", None)
                        if proc is not None and hasattr(proc, "kill"):
                            proc.kill()
                            proc.wait(timeout=1.0)
                        else:
                            r2.quit()
                    except Exception as e:
                        logger.debug("Error terminating r2 process for %s: %s", file_path, e)
                self._cleanup_connection_state(file_path)
                self._notify_slot_freed()

    def _is_connection_healthy(self, file_path: str, r2: Any) -> bool:
        """Check if a connection is still healthy."""
        if r2_process_exited(r2):
            return False
        try:
            # A dead or desynchronised pipe answers with empty output; a working
            # radare2 always prints its version.
            return bool(str(r2.cmd("?V") or "").strip())
        except Exception:
            return False

    def _maybe_health_check(self, file_path: str, r2: Any) -> bool:
        """Perform health check if enough time has passed."""
        now = time.time()
        last_check = self._last_health_check.get(file_path, 0)

        if now - last_check > self._health_check_interval:
            self._last_health_check[file_path] = now
            return self._is_connection_healthy(file_path, r2)
        return True  # Assume healthy if recently checked

    def get_connection(self, file_path: str) -> Any:
        """Get or create an r2pipe connection for the given file."""
        with self._lock:
            return self._get_connection_unsafe(file_path)

    def _cleanup_connection_state(self, file_path: str) -> None:
        """Remove auxiliary state for a connection (caller must hold lock)."""
        self._last_access.pop(file_path, None)
        self._last_health_check.pop(file_path, None)
        self._analyzed_files.discard(file_path)

    def _evict_oldest_connection(self) -> bool:
        """Evict the least-recently-used idle connection (caller must hold lock).

        Returns:
            False if every pooled connection is in use.
        """
        oldest_file = next((path for path in self._pool if not self._in_use.get(path)), None)
        if oldest_file is None:
            return False
        oldest_r2 = self._pool.pop(oldest_file)
        logger.debug(f"Evicting r2 connection for {oldest_file}")
        self._stats["connections_evicted"] += 1
        self._run_session_close_hooks(oldest_file)
        try:
            oldest_r2.quit()
        except Exception as e:
            logger.warning(f"Error closing r2 connection: {e}")
        self._cleanup_connection_state(oldest_file)
        self._notify_slot_freed()
        return True

    def _remove_connection_unsafe(self, file_path: str) -> None:
        """Remove a connection without locking (caller must hold lock)."""
        if file_path in self._pool:
            self._run_session_close_hooks(file_path)
            try:
                self._pool[file_path].quit()
            except Exception as e:
                logger.debug("r2 quit on remove: %s", e)
            del self._pool[file_path]
            self._notify_slot_freed()
        self._cleanup_connection_state(file_path)

    @staticmethod
    def _run_on_connection(r2: Any, command: str) -> str:
        """Run a command, rejecting whatever an exited radare2 child returned."""
        result = r2.cmd(command)
        if r2_process_exited(r2):
            raise ToolExecutionError(f"radare2 exited while running '{command}'")
        return cast(str, result)

    def _execute_file(
        self,
        file_path: str,
        command: str,
        cancel_token: threading.Event | None = None,
    ) -> str:
        """Execute command holding only the per-file lock during r2.cmd, not the global pool lock."""
        file_lock = self._get_file_thread_lock(file_path)
        with file_lock:
            if cancel_token is not None and cancel_token.is_set():
                raise ExecutionTimeoutError(0)
            with self._hold(file_path):
                r2 = self.get_connection(file_path)
                try:
                    if cancel_token is not None and cancel_token.is_set():
                        raise ExecutionTimeoutError(0)
                    return self._run_on_connection(r2, command)
                except Exception as e:
                    # If execution timed out or was cancelled, suppress background retry and reconnection
                    if cancel_token is not None and cancel_token.is_set():
                        logger.info(
                            "Execution timed out or cancelled for %s, suppressing retry: %s",
                            file_path,
                            e,
                        )
                        raise ExecutionTimeoutError(0) from e

                    # A command that killed radare2 is not replayed: the new process
                    # would lack the analysis state the command may depend on.
                    if r2_process_exited(r2):
                        with self._lock:
                            self._remove_connection_unsafe(file_path)
                        raise ToolExecutionError(
                            f"radare2 exited while running '{command}' on {file_path}"
                        ) from e

                    logger.warning(f"r2 command failed, retrying connection: {e}")
                    with self._lock:
                        self._remove_connection_unsafe(file_path)
                        self._stats["reconnections"] += 1
                    if cancel_token is not None and cancel_token.is_set():
                        raise ExecutionTimeoutError(0)
                    r2 = self.get_connection(file_path)
                    try:
                        if cancel_token is not None and cancel_token.is_set():
                            raise ExecutionTimeoutError(0)
                        return self._run_on_connection(r2, command)
                    except Exception as retry_error:
                        logger.error(f"Retry failed: {retry_error}")
                        if r2_process_exited(r2):
                            with self._lock:
                                self._remove_connection_unsafe(file_path)
                        raise

    def execute(
        self,
        file_path: str,
        command: str,
        cancel_token: threading.Event | None = None,
    ) -> str:
        """Execute a command on the r2 connection for the given file."""
        return self._execute_file(file_path, command, cancel_token)

    async def execute_async(
        self,
        file_path: str,
        command: str,
        timeout: float | None = None,
    ) -> str:
        """Execute a command asynchronously with per-file async lock and optional timeout."""
        cancel_token = threading.Event()
        async with self._get_file_async_lock(file_path), self._async_slot():
            coro = asyncio.to_thread(self._execute_file, file_path, command, cancel_token)
            if timeout is None:
                try:
                    return await coro
                except asyncio.CancelledError:
                    cancel_token.set()
                    self._terminate_file_connection(file_path)
                    raise
            try:
                return await asyncio.wait_for(coro, timeout=timeout)
            except asyncio.TimeoutError:
                cancel_token.set()
                self._terminate_file_connection(file_path)
                raise ExecutionTimeoutError(int(timeout))
            except asyncio.CancelledError:
                cancel_token.set()
                self._terminate_file_connection(file_path)
                raise

    def _execute_unsafe(
        self,
        file_path: str,
        command: str,
        cancel_token: threading.Event | None = None,
    ) -> str:
        """Execute with thread lock for safe asyncio.to_thread usage."""
        return self._execute_file(file_path, command, cancel_token)

    def _get_connection_unsafe(self, file_path: str) -> Any:
        """Get or create connection without locking (caller must hold lock)."""
        if r2pipe is None:
            raise ImportError("r2pipe is not installed")

        self._last_access[file_path] = time.time()

        if file_path in self._pool:
            r2 = self._pool[file_path]
            # Do not send a health probe down a pipe another caller is using.
            shared = self._in_use.get(file_path, 0) > 1

            if r2_process_exited(r2) or not (shared or self._maybe_health_check(file_path, r2)):
                logger.warning(f"Stale connection for {file_path}, reconnecting")
                self._remove_connection_unsafe(file_path)
                self._stats["reconnections"] += 1
            else:
                self._pool.move_to_end(file_path)
                self._stats["cache_hits"] += 1
                return r2

        # Evict if full; wait (releasing the pool lock) while every entry is in use
        deadline = time.monotonic() + self.acquisition_timeout
        while len(self._pool) >= self.max_connections:
            if self._evict_oldest_connection():
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise self._busy_error()
            self._slot_freed.wait(remaining)
            if file_path in self._pool:  # opened by another caller while waiting
                self._pool.move_to_end(file_path)
                self._stats["cache_hits"] += 1
                return self._pool[file_path]

        self._stats["cache_misses"] += 1
        self._last_access[file_path] = time.time()

        # Create new connection
        logger.info(f"Opening new r2 connection for {file_path}")
        try:
            r2 = open_r2pipe(
                r2pipe.open,
                file_path,
                timeout=self._open_timeout_for(file_path),
                flags=["-2"],
            )
            self._pool[file_path] = r2
            self._last_health_check[file_path] = time.time()
            self._stats["connections_created"] += 1
            self._run_session_open_hooks_and_startup(file_path, r2)
            return r2
        except Exception as e:
            logger.error(f"Failed to open r2 connection for {file_path}: {e}")
            raise

    @asynccontextmanager
    async def async_session(self, file_path: str) -> AsyncGenerator[Any, None]:
        """Async context manager for r2 connection with per-file lock and safe cleanup.

        The connection is not evicted while the context is open.

        Usage:
            async with r2_pool.async_session(path) as r2:
                result = r2.cmd('aaa')
        """
        async with self._get_file_async_lock(file_path), self._async_slot():
            with self._hold(file_path):
                r2 = await asyncio.to_thread(self.get_connection, file_path)
                try:
                    yield r2
                    if r2_process_exited(r2):
                        raise ToolExecutionError(f"radare2 exited during a session on {file_path}")
                except Exception as e:
                    logger.warning(f"Error in async session: {e}")
                    # Safely terminate radare2 process and invalidate connection state
                    with self._lock:
                        self._remove_connection_unsafe(file_path)
                    raise

    @contextmanager
    def sync_session(self, file_path: str) -> Generator[Any, None, None]:
        """Sync context manager for r2 connection.

        The connection is not evicted while the context is open.

        Usage:
            with r2_pool.sync_session(path) as r2:
                result = r2.cmd('aaa')
        """
        with self._lock, self._hold(file_path):
            r2 = self._get_connection_unsafe(file_path)
            try:
                yield r2
                if r2_process_exited(r2):
                    raise ToolExecutionError(f"radare2 exited during a session on {file_path}")
            except Exception as e:
                logger.warning(f"Error in sync session: {e}")
                self._remove_connection_unsafe(file_path)
                raise

    def close_all(self):
        """Close all connections in the pool."""
        with self._lock:
            for file_path in list(self._pool.keys()):
                self._remove_connection_unsafe(file_path)
            self._pool.clear()
            self._last_access.clear()
            self._last_health_check.clear()
            self._analyzed_files.clear()
            if hasattr(self, "_file_locks"):
                self._file_locks.clear()
            if hasattr(self, "_file_thread_locks"):
                self._file_thread_locks.clear()

    def is_analyzed(self, file_path: str) -> bool:
        """Check if the file has been analyzed."""
        with self._lock:
            return file_path in self._analyzed_files

    def mark_analyzed(self, file_path: str):
        """Mark the file as analyzed."""
        with self._lock:
            if file_path in self._pool:
                self._analyzed_files.add(file_path)

    def get_stats(self) -> dict[str, Any]:
        """Get pool statistics."""
        with self._lock:
            return {
                **self._stats,
                "current_connections": len(self._pool),
                "max_connections": self.max_connections,
                "analyzed_files": len(self._analyzed_files),
            }


# Global instance (for backward compatibility)
# New code should use: from reversecore_mcp.core.container import get_r2_pool
r2_pool = R2ConnectionPool()
