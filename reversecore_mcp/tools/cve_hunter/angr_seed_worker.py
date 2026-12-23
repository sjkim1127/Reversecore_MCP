"""Symbolic seed solving in a process of its own.

The orchestrator runs this file by path (``python angr_seed_worker.py <binary>``) so
that a runaway exploration can be stopped by a timeout and angr's memory goes back to
the system. It imports nothing from the package and prints one JSON object as its last
line of standard output.
"""

from __future__ import annotations

import json
import sys
from typing import Any

MAX_STEPS = 20
MAX_EXPLORE_STEPS = 500
SEED_LENGTH = 64


def explore(
    binary_path: str, target_address: int | None = None, max_steps: int = MAX_STEPS
) -> dict[str, Any]:
    """Solve for stdin bytes that reach different branches of ``binary_path``.

    Args:
        binary_path: Target executable.
        target_address: Basic block to reach; without it the first branches are explored.
        max_steps: Cap on exploration steps when there is no target address.

    Returns:
        ``status`` ("completed", "unavailable" or "failed"), ``reason`` and hex encoded
        ``solutions``.
    """
    try:
        import angr

        try:
            import claripy
        except ImportError:
            from angr import claripy  # angr >= 10 ships claripy inside itself
    except ImportError as exc:
        return {"status": "unavailable", "reason": f"angr is not usable ({exc})", "solutions": []}

    status, reason = "completed", None
    solutions: list[str] = []
    try:
        project = angr.Project(binary_path, auto_load_libs=False)
        symbolic_input = claripy.BVS("fuzz_seed", SEED_LENGTH * 8)
        state = project.factory.entry_state(args=[binary_path], stdin=symbolic_input)
        manager = project.factory.simulation_manager(state)
        if target_address:
            manager.explore(find=target_address, num_find=3, n=MAX_EXPLORE_STEPS)
            frontier = manager.found
        else:
            manager.run(n=max_steps, until=lambda sm: len(sm.active) > 3 or bool(sm.deadended))
            frontier = manager.active
        for found in frontier[:3]:
            solutions.append(found.solver.eval(symbolic_input, cast_to=bytes).hex())
    except Exception as exc:  # angr raises a wide range of errors on odd binaries
        status, reason = "failed", f"{type(exc).__name__}: {exc}"
    return {"status": status, "reason": reason, "solutions": solutions}


def main(argv: list[str]) -> int:
    """Run :func:`explore` for ``<binary> [target_address]`` and print the result."""
    target_address = int(argv[1]) if len(argv) > 1 else None
    print(json.dumps(explore(argv[0], target_address)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
