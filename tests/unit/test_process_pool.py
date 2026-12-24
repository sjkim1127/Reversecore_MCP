"""Parser workers must be able to run and exit whatever the server's threads are doing."""

import os
import re
import subprocess
import sys
import threading
from pathlib import Path

from reversecore_mcp.tools.analysis import lief_tools

HELD_LOCK = threading.Lock()
PACKAGE_DIR = Path(__file__).resolve().parents[2] / "reversecore_mcp"


# What the stdio transport does: one thread sits in stdin while a tool starts a worker.
_WORKER_WHILE_READING_STDIN = """
import multiprocessing, os, sys, threading, time
multiprocessing.set_start_method("fork", force=True)  # Linux default before Python 3.14
from reversecore_mcp.tools.analysis import lief_tools

threading.Thread(target=sys.stdin.readline, daemon=True).start()
time.sleep(0.5)
pool = lief_tools._get_lief_pool()
try:
    print(pool.submit(abs, -2).result(timeout=60), flush=True)
    pool.shutdown(wait=True)
except TimeoutError:
    print("worker never started", flush=True)
    for process in pool._processes.values():
        process.kill()
os._exit(0)
"""


def _can_take_held_lock() -> bool:
    return HELD_LOCK.acquire(timeout=1)


def test_lief_worker_does_not_inherit_a_lock_held_by_the_server():
    """A forked worker copies held locks, including concurrent.futures' own, and hangs."""
    lief_tools._reset_lief_pool()
    try:
        with HELD_LOCK:
            future = lief_tools._get_lief_pool().submit(_can_take_held_lock)
            assert future.result(timeout=120) is True
    finally:
        lief_tools._reset_lief_pool()


def test_lief_worker_starts_while_the_server_reads_stdin():
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        filter(None, [str(PACKAGE_DIR.parent), env.get("PYTHONPATH")])
    )
    with subprocess.Popen(
        [sys.executable, "-c", _WORKER_WHILE_READING_STDIN],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=env,
    ) as server_like:
        assert server_like.stdout.readline().decode().strip() == "2"


def test_every_process_pool_is_created_by_the_shared_factory():
    offenders = [
        path.relative_to(PACKAGE_DIR).as_posix()
        for path in PACKAGE_DIR.rglob("*.py")
        if re.search(r"ProcessPoolExecutor\(", path.read_text(encoding="utf-8"))
        and path.relative_to(PACKAGE_DIR).as_posix() != "core/process_pool.py"
    ]
    assert offenders == []
