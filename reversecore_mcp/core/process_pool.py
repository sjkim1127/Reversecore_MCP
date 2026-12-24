"""Process pools that isolate native parsers from the server process."""

import concurrent.futures
import multiprocessing
from multiprocessing.context import BaseContext

# Imported once by the fork server, so that each worker does not import them again.
_WORKER_MODULES = [
    "reversecore_mcp.tools.analysis.lief_tools",
    "reversecore_mcp.tools.malware.adaptive_vaccine",
    "reversecore_mcp.tools.malware.dormant_detector",
]


def isolated_process_pool(max_workers: int = 1) -> concurrent.futures.ProcessPoolExecutor:
    """Create a pool whose workers are not forked from this multi-threaded process.

    A forked worker inherits every lock another thread holds at that moment, including
    the ones ``concurrent.futures`` takes at interpreter exit, and then never exits.
    Fork is the default on Linux before Python 3.14.

    Args:
        max_workers: Number of worker processes.

    Returns:
        A pool using the ``forkserver`` start method, or ``spawn`` where it is missing.
        The submitted function and its arguments must be picklable.
    """
    context: BaseContext
    if "forkserver" in multiprocessing.get_all_start_methods():
        context = multiprocessing.get_context("forkserver")
        context.set_forkserver_preload(_WORKER_MODULES)
    else:
        context = multiprocessing.get_context("spawn")
    return concurrent.futures.ProcessPoolExecutor(max_workers=max_workers, mp_context=context)
