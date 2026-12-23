"""Child processes must never read the server's stdin (the MCP stdio channel)."""

from __future__ import annotations

import ast
import contextlib
import os
import shutil
from pathlib import Path

import pytest

_PACKAGE = Path(__file__).resolve().parents[2] / "reversecore_mcp"
_SPAWNERS = {
    "asyncio.create_subprocess_exec",
    "asyncio.create_subprocess_shell",
    "subprocess.run",
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
}
_SECRET = b"request-meant-for-the-server\n"

pytestmark = pytest.mark.skipif(os.name != "posix", reason="requires POSIX file descriptors")


@contextlib.contextmanager
def _server_stdin_holds(data: bytes):
    """Make file descriptor 0 a pipe with pending data, as under the stdio transport."""
    read_end, write_end = os.pipe()
    os.write(write_end, data)
    os.close(write_end)
    saved = os.dup(0)
    os.dup2(read_end, 0)
    try:
        yield
    finally:
        os.dup2(saved, 0)
        os.close(saved)
        os.close(read_end)


def _may_be_none(value: ast.expr) -> bool:
    if isinstance(value, ast.IfExp):
        return _may_be_none(value.body) or _may_be_none(value.orelse)
    return isinstance(value, ast.Constant) and value.value is None


def _passes_stdin(call: ast.Call) -> bool:
    for keyword in call.keywords:
        if keyword.arg == "input":
            return True
        if keyword.arg == "stdin":
            return not _may_be_none(keyword.value)
    return False


def test_every_spawn_sets_stdin():
    inheriting = [
        f"{path.relative_to(_PACKAGE.parent)}:{node.lineno}"
        for path in sorted(_PACKAGE.rglob("*.py"))
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Call)
        and ast.unparse(node.func) in _SPAWNERS
        and not _passes_stdin(node)
    ]

    assert not inheriting, "these calls hand the server's stdin to a child: " + ", ".join(
        inheriting
    )


@pytest.mark.asyncio
async def test_cli_tools_do_not_read_the_server_stdin():
    from reversecore_mcp.core.execution import execute_subprocess_async

    if not shutil.which("cat"):
        pytest.skip("cat is not installed")

    with _server_stdin_holds(_SECRET):
        output, _ = await execute_subprocess_async(["cat"], timeout=30)

    assert output == ""


@pytest.mark.asyncio
async def test_traced_sample_does_not_read_the_server_stdin(
    workspace_dir, patched_workspace_config
):
    from reversecore_mcp.tools.dynamic.sandbox_tracer import trace_execution

    sample = workspace_dir / "sample.sh"
    sample.write_text("#!/bin/sh\ncat\n")
    sample.chmod(0o755)

    with _server_stdin_holds(_SECRET):
        result = await trace_execution(str(sample), timeout=20)

    assert result.status == "success", result.message
    assert "request-meant-for-the-server" not in str(result.data)
