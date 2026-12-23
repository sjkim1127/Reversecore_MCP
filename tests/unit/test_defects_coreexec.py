"""Regression tests for release-audit defects in the core execution, SAST and state layers."""

from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import sqlite3
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
import pytest_asyncio

from reversecore_mcp.core import execution
from reversecore_mcp.core.exceptions import ExecutionTimeoutError, TransactionError
from reversecore_mcp.core.execution import (
    SandboxExecutor,
    execute_subprocess_async,
    execute_subprocess_bytes_async,
)
from reversecore_mcp.core.security import get_workspace_config


def _python_cmd(script: str) -> list[str]:
    return [sys.executable, "-c", script]


def _artifact_bytes(truncation_meta: dict) -> bytes:
    return (get_workspace_config().workspace / truncation_meta["saved_artifact"]).read_bytes()


# ---------------------------------------------------------------------------
# A9: unrecognised sandbox mode must not silently disable isolation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["contianer", "docker", "none", "host,container"])
def test_a9_unknown_sandbox_mode_fails_closed(patched_config, mode):
    patched_config._settings.sandbox_enabled = True
    patched_config._settings.sandbox_mode = mode

    with pytest.raises(RuntimeError, match="sandbox mode"):
        SandboxExecutor.wrap_cmd(["r2", "-v"])


@pytest.mark.parametrize("mode", ["host ", " HOST\n", "Host"])
def test_a9_sandbox_mode_is_normalised(patched_config, monkeypatch, mode):
    patched_config._settings.sandbox_enabled = True
    patched_config._settings.sandbox_mode = mode
    monkeypatch.setattr(execution, "is_in_container", lambda: False)
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: f"/usr/bin/{name}")

    wrapped = SandboxExecutor.wrap_cmd(["r2", "-v"])

    assert wrapped[:2] == ["docker", "run"]
    assert wrapped[-2:] == ["r2", "-v"]


def test_a9_unknown_mode_is_irrelevant_while_sandbox_is_off(patched_config):
    patched_config._settings.sandbox_enabled = False
    patched_config._settings.sandbox_mode = "contianer"

    assert SandboxExecutor.wrap_cmd(["r2", "-v"]) == ["r2", "-v"]


@pytest.mark.asyncio
async def test_a9_unknown_mode_never_launches_the_process(patched_config, tmp_path):
    patched_config._settings.sandbox_enabled = True
    patched_config._settings.sandbox_mode = "contianer"
    marker = tmp_path / "ran"
    cmd = _python_cmd(f"open({str(marker)!r}, 'w').close()")

    with pytest.raises(RuntimeError, match="sandbox mode"):
        await execute_subprocess_async(cmd)
    with pytest.raises(RuntimeError, match="sandbox mode"):
        await execute_subprocess_bytes_async(cmd, lambda chunk: None)

    assert not marker.exists()


# ---------------------------------------------------------------------------
# A10: multibyte text must survive chunk edges and truncation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("stream", ["stdout", "stderr"])
async def test_a10_multibyte_text_survives_chunk_edges(stream):
    script = f"import sys; sys.{stream}.buffer.write(('a' + '\\u00e9' * 100_000).encode('utf-8'))"

    result = await execute_subprocess_async(_python_cmd(script), capture_stderr=True)

    assert result.output_text == "a" + "\u00e9" * 100_000


@pytest.mark.asyncio
async def test_a10_truncation_keeps_the_leading_bytes():
    cmd = _python_cmd("import sys; sys.stdout.write('x' * 5001)")

    result = await execute_subprocess_async(cmd, max_output_size=1000)

    assert result.output_text.startswith("x" * 1000 + "\n\n[WARNING: Output truncated at 1000")
    meta = result.truncation_meta
    assert meta is not None
    assert meta["returned_bytes"] == 1000
    assert meta["continuation"]["offset"] == 1000
    assert meta["total_captured_bytes"] == 5001


@pytest.mark.asyncio
async def test_a10_truncation_never_splits_a_character_and_offset_resumes_exactly():
    script = "import sys; sys.stdout.buffer.write(('a' + '\\u00e9' * 2000).encode('utf-8'))"

    result = await execute_subprocess_async(_python_cmd(script), max_output_size=1000)

    head = result.output_text.split("\n\n[WARNING")[0]
    meta = result.truncation_meta
    assert meta is not None
    assert head == "a" + "\u00e9" * 499
    assert meta["continuation"]["offset"] == 999
    rest = _artifact_bytes(meta)[meta["continuation"]["offset"] :].decode("utf-8")
    assert head + rest == "a" + "\u00e9" * 2000


async def _run_two_streams(first: str, second: str) -> tuple[str, int, str]:
    """Write to two streams in order; return preview, continuation offset and artifact."""
    script = "import sys, time\n" + "time.sleep(0.3)\n".join(
        f"sys.{stream}.write({text!r}); sys.{stream}.flush()\n"
        for stream, text in (first.split(":"), second.split(":"))
    )
    result = await execute_subprocess_async(
        _python_cmd(script), max_output_size=1000, capture_stderr=True
    )
    meta = result.truncation_meta
    assert meta is not None
    preview = result.output_text.split("\n[output truncated]")[0]
    return preview, meta["continuation"]["offset"], _artifact_bytes(meta).decode("utf-8")


@pytest.mark.asyncio
async def test_a10_capture_stderr_offset_matches_the_saved_artifact():
    preview, offset, artifact = await _run_two_streams(
        "stdout:" + "O" * 500, "stderr:" + "E" * 3000
    )

    assert artifact == "O" * 500 + "E" * 3000
    assert offset == len(preview.encode("utf-8"))
    assert preview + artifact[offset:] == artifact


@pytest.mark.asyncio
async def test_a10_early_stderr_stays_visible_and_nothing_is_skipped():
    preview, offset, artifact = await _run_two_streams(
        "stderr:" + "E" * 300, "stdout:" + "O" * 3000
    )

    assert artifact == "O" * 3000 + "E" * 300
    assert "E" * 100 in preview
    # The preview holds only the start of stdout, so continuation resumes right there.
    assert offset == preview.count("O")


# ---------------------------------------------------------------------------
# EXTRA-1: killing the docker CLI must not leave the sandbox container running
# ---------------------------------------------------------------------------


def _fake_docker(tmp_path: Path, log: Path) -> Path:
    """Write a stand-in ``docker`` CLI that records its arguments and hangs on ``run``."""
    script = tmp_path / "docker"
    script.write_text(
        f"#!{sys.executable}\n"
        "import sys, time\n"
        f"open({str(log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        "if sys.argv[1] == 'run':\n"
        "    sys.stdout.write('x' * 100000); sys.stdout.flush()\n"
        "    time.sleep(30)\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


@pytest.fixture
def fake_docker_sandbox(patched_config, monkeypatch, tmp_path):
    if sys.platform == "win32":
        pytest.skip("needs an executable script stand-in for docker")
    log = tmp_path / "docker.log"
    _fake_docker(tmp_path, log)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    monkeypatch.setattr(execution, "is_in_container", lambda: False)
    patched_config._settings.sandbox_enabled = True
    patched_config._settings.sandbox_mode = "host"
    return log


def _container_name_and_removal(log: Path) -> tuple[str, list[str]]:
    lines = log.read_text(encoding="utf-8").splitlines()
    run_args = lines[0].split()
    assert run_args[0] == "run"
    assert "--name" in run_args, "sandbox container must be named so it can be removed"
    return run_args[run_args.index("--name") + 1], lines[1:]


@pytest.mark.asyncio
async def test_extra1_timeout_removes_the_sandbox_container(fake_docker_sandbox):
    with pytest.raises(ExecutionTimeoutError):
        await execute_subprocess_async(["sleep", "41"], timeout=3)

    name, later_calls = _container_name_and_removal(fake_docker_sandbox)
    assert later_calls == [f"rm -f {name}"]


@pytest.mark.asyncio
async def test_extra1_cancellation_removes_the_sandbox_container(fake_docker_sandbox):
    task = asyncio.create_task(execute_subprocess_async(["sleep", "41"], timeout=30))
    for _ in range(200):
        if fake_docker_sandbox.exists():
            break
        await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    name, later_calls = _container_name_and_removal(fake_docker_sandbox)
    assert later_calls == [f"rm -f {name}"]


@pytest.mark.asyncio
async def test_extra1_output_limit_removes_the_sandbox_container(fake_docker_sandbox):
    *_, limit_reached = await execute_subprocess_bytes_async(
        ["yes"], lambda chunk: None, max_output_size=4096, timeout=20
    )

    assert limit_reached
    name, later_calls = _container_name_and_removal(fake_docker_sandbox)
    assert later_calls == [f"rm -f {name}"]


@pytest.mark.asyncio
async def test_extra1_stream_timeout_removes_the_sandbox_container(fake_docker_sandbox):
    with pytest.raises(ExecutionTimeoutError):
        await execute_subprocess_bytes_async(["sleep", "41"], lambda chunk: None, timeout=3)

    name, later_calls = _container_name_and_removal(fake_docker_sandbox)
    assert later_calls == [f"rm -f {name}"]


# ---------------------------------------------------------------------------
# A11: SAST must not flag safe Python calls or skip C statements starting with '*'
# ---------------------------------------------------------------------------


async def _audit(name: str, code: str, language: str | None = None) -> list[tuple[str, int]]:
    """Run audit_source_code on a workspace file; return (rule_id, line) pairs."""
    from reversecore_mcp.tools.analysis.source_auditor import audit_source_code

    path = get_workspace_config().workspace / name
    path.write_text(code, encoding="utf-8")
    with patch(
        "reversecore_mcp.tools.analysis.source_auditor.validate_file_path", return_value=path
    ):
        result = await audit_source_code(str(path), language=language)
    assert result.status == "success"
    return [(f["rule_id"], f["line"]) for f in result.metadata["structured_findings"]]


SAFE_PYTHON = '''"""Never call eval or os.system here."""
import subprocess
import yaml

# exec( is mentioned only in this comment
subprocess.run(["ls", "-l"])
subprocess.Popen(["ls"], shell=False)
a = yaml.load(data, Loader=yaml.SafeLoader)
b = yaml.load(data, yaml.SafeLoader)
c = yaml.load(data, Loader=yaml.CSafeLoader)
d = yaml.load(data, Loader=yaml.BaseLoader)
model.eval()
'''


@pytest.mark.asyncio
async def test_a11_safe_python_has_no_findings():
    assert await _audit("a11_safe.py", SAFE_PYTHON) == []


@pytest.mark.asyncio
async def test_a11_safe_python_stays_clean_behind_a_byte_order_mark():
    assert await _audit("a11_bom.py", "\ufeff" + SAFE_PYTHON) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("language", [None, "Python"])
async def test_a11_risky_python_is_still_reported(language):
    code = (
        "import os, pickle, subprocess, yaml, builtins\n"
        "eval(user)\n"
        "subprocess.run(cmd, shell=True)\n"
        "subprocess.call(cmd, shell=use_shell)\n"
        "subprocess.Popen(cmd, shell=1)\n"
        "yaml.load(data)\n"
        "yaml.load(data, Loader=yaml.Loader)\n"
        "builtins.exec(payload)\n"
        "list(map(pickle.loads, blobs))\n"
    )

    findings = await _audit("a11_risky.py", code, language)

    assert findings == [
        ("RCMCP-SAST-PY-001", 2),
        ("RCMCP-SAST-PY-006", 3),
        ("RCMCP-SAST-PY-007", 4),
        ("RCMCP-SAST-PY-005", 5),
        ("RCMCP-SAST-PY-008", 6),
        ("RCMCP-SAST-PY-008", 7),
        ("RCMCP-SAST-PY-002", 8),
        ("RCMCP-SAST-PY-003", 9),
    ]


@pytest.mark.asyncio
async def test_a11_unparseable_python_still_uses_the_line_scanner():
    code = "def broken(:\n*args, = eval(user)\n"

    assert await _audit("a11_broken.py", code) == [("RCMCP-SAST-PY-001", 2)]


def test_a11_custom_regex_rules_survive_an_ast_finding():
    from reversecore_mcp.core.sast.python_ast_scanner import PythonASTScanner
    from reversecore_mcp.core.sast.rule_manager import SASTRule

    rules = [
        SASTRule("AST-1", "python", "high", "eval", "ast", "Code", "eval"),
        SASTRule("RE-1", "python", "low", "password\\s*=", "regex", "Secrets", "secret"),
    ]

    findings = PythonASTScanner().scan("password = 'x'\neval(password)\n", rules)

    assert [(f["rule_id"], f["line"]) for f in findings] == [("RE-1", 1), ("AST-1", 2)]


C_STARS_AND_COMMENTS = """#include <string.h>
#define COPY(d, s) strcpy(d, s)
void f(char **out, char *b, char *s) {
  *out = strcpy(b, s);
  /* strcpy(b, s);
   * strcpy(b, s);
   strcpy(b, s);
  */ strcpy(b, s);
  // strcpy(b, s);
  puts("/*");
  strcpy(b, s);
  url = x.replace(/\\/*$/, ""); /* a regular expression is not a comment */
  strcpy(b, s);
  int n = 1; /* opens here
     strcpy(b, s);
  */
  strcpy(b, s);
}
"""


@pytest.mark.asyncio
async def test_a11_c_comments_are_tracked_without_hiding_code():
    findings = await _audit("a11.c", C_STARS_AND_COMMENTS)

    lines = [line for rule, line in findings if rule == "RCMCP-SAST-C-001"]
    assert lines == [2, 4, 8, 11, 13, 17]


@pytest.mark.asyncio
async def test_a11_unterminated_block_comment_is_scanned_conservatively():
    code = "int a;\nx = y /* never closed\n  strcpy(b, s);\n"

    findings = await _audit("a11_open.c", code)

    assert ("RCMCP-SAST-C-001", 3) in findings


# ---------------------------------------------------------------------------
# B3 / F9 / EXTRA-2: transactions
# ---------------------------------------------------------------------------


@pytest.fixture
def tx_env(tmp_path, monkeypatch):
    """Isolate every resource a transaction snapshots."""
    from reversecore_mcp.core import memory
    from reversecore_mcp.core.transaction import TransactionManager, get_transaction_manager
    from reversecore_mcp.tools.radare2 import r2_db
    from reversecore_mcp.tools.report import report_tools

    memory_db = tmp_path / "memory.db"
    r2_path = tmp_path / ".r2db"
    monkeypatch.setattr(memory, "DEFAULT_MEMORY_DB_PATH", memory_db)
    monkeypatch.setattr(memory, "_memory_store", None)
    monkeypatch.delenv("R2GHIDRA_DB_PATH", raising=False)
    monkeypatch.setattr(r2_db, "_DB_PATH", r2_path)
    monkeypatch.setattr(report_tools, "_default_report_tools", None)
    TransactionManager.reset_instance()
    yield SimpleNamespace(memory_db=memory_db, r2db=r2_path, mgr=get_transaction_manager())
    TransactionManager.reset_instance()


def _write(db: Path, value: str, table: str = "notes") -> None:
    conn = sqlite3.connect(db)
    with conn:
        conn.execute(f"CREATE TABLE IF NOT EXISTS {table} (text TEXT)")
        conn.execute(f"INSERT INTO {table} VALUES (?)", (value,))
    conn.close()


def _rows(db: Path, table: str = "notes") -> list[str]:
    conn = sqlite3.connect(db)
    try:
        return [row[0] for row in conn.execute(f"SELECT text FROM {table}")]
    finally:
        conn.close()


@pytest.mark.parametrize("database", ["memory_db", "r2db"])
def test_b3_undo_refuses_to_discard_later_writes(tx_env, database):
    db = getattr(tx_env, database)
    _write(db, "pre")
    tx_env.mgr.begin()
    _write(db, "inside")
    tx_env.mgr.commit()
    _write(db, "later")

    with pytest.raises(TransactionError, match="made after"):
        tx_env.mgr.undo()

    assert _rows(db) == ["pre", "inside", "later"]
    assert tx_env.mgr.status()["undo_depth"] == 1

    undone = tx_env.mgr.undo(force=True)

    assert _rows(db) == ["pre"]
    assert undone[0]["discarded_changes"]


def test_b3_redo_refuses_to_discard_later_writes(tx_env):
    _write(tx_env.memory_db, "pre")
    tx_env.mgr.begin()
    _write(tx_env.memory_db, "inside")
    tx_env.mgr.commit()
    tx_env.mgr.undo()
    _write(tx_env.memory_db, "later")

    with pytest.raises(TransactionError, match="made after"):
        tx_env.mgr.redo()

    assert _rows(tx_env.memory_db) == ["pre", "later"]
    tx_env.mgr.redo(force=True)
    assert _rows(tx_env.memory_db) == ["pre", "inside"]


def test_b3_multi_step_undo_sees_writes_between_transactions(tx_env):
    _write(tx_env.memory_db, "pre")
    for name in ("first", "second"):
        tx_env.mgr.begin()
        _write(tx_env.memory_db, name)
        tx_env.mgr.commit()
        if name == "first":
            _write(tx_env.memory_db, "between")

    with pytest.raises(TransactionError, match="made after"):
        tx_env.mgr.undo(steps=2)

    assert _rows(tx_env.memory_db) == ["pre", "first", "between", "second"]
    tx_env.mgr.undo(steps=1)
    assert _rows(tx_env.memory_db) == ["pre", "first", "between"]


def test_b3_analysis_cache_writes_do_not_block_undo(tx_env):
    _write(tx_env.r2db, "pre")
    tx_env.mgr.begin()
    _write(tx_env.r2db, "inside")
    tx_env.mgr.commit()
    _write(tx_env.r2db, "cached", table="analysis_cache")

    tx_env.mgr.undo()

    assert _rows(tx_env.r2db) == ["pre"]


def test_b3_begin_fails_when_a_database_cannot_be_backed_up(tx_env):
    damaged = b"this is not an sqlite database " * 64
    tx_env.memory_db.write_bytes(damaged)

    with pytest.raises(TransactionError, match="back up"):
        tx_env.mgr.begin()

    assert not tx_env.mgr.has_active_transaction()
    assert tx_env.memory_db.read_bytes() == damaged


def test_b3_rollback_never_deletes_a_database_whose_backup_is_gone(tx_env):
    _write(tx_env.memory_db, "pre")
    tx = tx_env.mgr.begin()
    _write(tx_env.memory_db, "inside")
    tx.memory_backup.unlink()

    with pytest.raises(TransactionError, match="restore"):
        tx_env.mgr.rollback()

    assert _rows(tx_env.memory_db) == ["pre", "inside"]
    assert tx_env.mgr.has_active_transaction()


def test_b3_commit_without_a_post_snapshot_is_not_silently_undoable(tx_env, monkeypatch):
    from reversecore_mcp.core import transaction

    _write(tx_env.memory_db, "pre")
    tx_env.mgr.begin()
    _write(tx_env.memory_db, "inside")

    def fail_backup(source, target):
        raise transaction.TransactionCheckpointError("Could not back up: disk full")

    monkeypatch.setattr(transaction, "_checkpoint_sqlite_file", fail_backup)
    committed = tx_env.mgr.commit()

    assert any("disk full" in warning for warning in committed.warnings)
    with pytest.raises(TransactionError, match="disk full"):
        tx_env.mgr.undo()
    assert _rows(tx_env.memory_db) == ["pre", "inside"]

    undone = tx_env.mgr.undo(force=True)
    assert _rows(tx_env.memory_db) == ["pre"]
    assert undone[0]["redo_available"] is False
    with pytest.raises(TransactionError, match="empty"):
        tx_env.mgr.redo()


@pytest.mark.asyncio
async def test_b3_transaction_uses_the_configured_memory_database(tx_env, tmp_path, monkeypatch):
    from reversecore_mcp.core import memory

    configured = tmp_path / "configured" / "memory.db"
    configured.parent.mkdir()
    monkeypatch.setattr(memory, "_memory_store", memory.MemoryStore(configured))
    _write(configured, "pre")
    tx_env.mgr.begin()
    _write(configured, "inside")

    tx_env.mgr.rollback()

    assert _rows(configured) == ["pre"]


@pytest.mark.asyncio
async def test_b3_tools_report_conflicts_and_accept_force(tx_env):
    from reversecore_mcp.tools.common import transaction_tools

    _write(tx_env.memory_db, "pre")
    await transaction_tools.transaction_begin()
    _write(tx_env.memory_db, "inside")
    await transaction_tools.transaction_commit()
    _write(tx_env.memory_db, "later")

    refused = await transaction_tools.transaction_undo()
    assert refused.error.code == "TRANSACTION_CONFLICT"
    assert "database:memory" in refused.error.message

    forced = await transaction_tools.transaction_undo(force=True)
    assert forced.data["discarded_changes"] == ["database:memory"]

    _write(tx_env.memory_db, "again")
    refused = await transaction_tools.transaction_redo()
    assert refused.error.code == "TRANSACTION_CONFLICT"
    assert (await transaction_tools.transaction_redo(force=True)).ok


@pytest.mark.asyncio
async def test_b3_begin_tool_reports_a_failed_checkpoint(tx_env):
    from reversecore_mcp.tools.common import transaction_tools

    tx_env.memory_db.write_bytes(b"this is not an sqlite database " * 64)

    result = await transaction_tools.transaction_begin()

    assert result.error.code == "TRANSACTION_CHECKPOINT_FAILED"


@pytest.mark.asyncio
async def test_f9_rollback_restores_the_sessions_the_report_tools_use(tx_env, tmp_path):
    from reversecore_mcp.tools.report import report_mcp_tools

    reports = report_mcp_tools.get_report_tools(output_dir=tmp_path / "reports")
    session_id = (await reports.start_session())["session_id"]
    tx_env.mgr.begin()
    await report_mcp_tools.add_ioc("ips", "6.6.6.6")
    await reports.start_session(owner_id="someone")

    tx_env.mgr.rollback()

    assert "6.6.6.6" not in await report_mcp_tools.get_report_session_status(session_id)
    assert list(reports.sessions) == [session_id]
    assert reports.current_session_id == session_id
    assert reports.session_owners == {}
    assert reports.current_sessions_by_owner == {}


@pytest.mark.asyncio
async def test_extra2_rollback_does_not_claim_to_restore_what_it_does_not(tx_env, tmp_path):
    from reversecore_mcp.tools.common import transaction_tools

    await transaction_tools.transaction_begin()
    written = tmp_path / "written_by_a_tool.txt"
    written.write_text("still here", encoding="utf-8")

    result = await transaction_tools.transaction_rollback()

    assert written.exists()
    assert "Pre-transaction state restored" not in result.data["message"]
    assert any("workspace" in item.lower() for item in result.data["not_restored"])


@pytest.mark.asyncio
async def test_extra2_strict_mode_says_what_it_does_not_enforce(tx_env):
    from reversecore_mcp.tools.common import transaction_tools

    result = await transaction_tools.transaction_begin(strict=True)

    assert any("not blocked" in warning for warning in result.data["warnings"])


# ---------------------------------------------------------------------------
# B8 / B12 / EXTRA-4 / EXTRA-5: case state
# ---------------------------------------------------------------------------


@pytest_asyncio.fixture(loop_scope="session")
async def case_env(tmp_path, monkeypatch):
    """A case manager on a temporary database with tmp_path as the workspace."""
    from reversecore_mcp.core import case_state, security
    from reversecore_mcp.core.memory import MemoryStore

    manager = case_state.CaseStateManager(memory_store=MemoryStore(tmp_path / "cases.db"))
    monkeypatch.setattr(case_state, "_case_state_manager", manager)
    monkeypatch.setattr(
        security,
        "_WORKSPACE_CONFIG",
        security.WorkspaceConfig(workspace=tmp_path.resolve(), read_only_dirs=()),
    )
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x7fELF" + b"\x00" * 32)
    yield SimpleNamespace(manager=manager, sample=sample)
    # aiosqlite runs a non-daemon thread per open connection.
    await manager.memory_store.close()


async def _new_case(case_env, **kwargs) -> str:
    from reversecore_mcp.tools.common.case_tools import create_case_state

    created = await create_case_state(sample_path=str(case_env.sample), **kwargs)
    assert created.ok, created
    return created.data["case_id"]


@pytest.mark.asyncio
async def test_b8_parallel_updates_to_one_case_all_persist(case_env):
    from reversecore_mcp.tools.common import case_tools, priority_queue_tools

    case_id = await _new_case(case_env, targets=[{"target": "sym.first"}])

    results = await asyncio.gather(
        *(
            case_tools.update_case_state(case_id, add_hypothesis={"title": f"H{i}"})
            for i in range(8)
        ),
        *(priority_queue_tools.add_priority_target(case_id, f"sym.t{i}") for i in range(4)),
        priority_queue_tools.populate_case_queue_from_triage(case_id, {"diff": ["sym.changed"]}),
        priority_queue_tools.update_priority_target(case_id, "sym.first", "completed"),
        priority_queue_tools.resolve_target_blocker(case_id, "sym.first"),
    )

    assert all(result.ok for result in results), results
    case = await case_env.manager.get_case(case_id)
    assert sorted(h.title for h in case.active_hypotheses) == [f"H{i}" for i in range(8)]
    targets = {t.target: t.status for t in case.next_targets}
    assert set(targets) == {"sym.first", "sym.changed", *(f"sym.t{i}" for i in range(4))}
    assert targets["sym.first"] == "completed"


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["typo-sample.exe", "/etc/passwd", "."])
async def test_b12_no_case_without_a_real_sample_hash(case_env, path):
    from reversecore_mcp.tools.common.case_tools import create_case_state

    result = await create_case_state(sample_path=path)

    assert not result.ok
    assert result.error.code == "VALIDATION_ERROR"
    assert await case_env.manager.list_cases() == []


@pytest.mark.asyncio
async def test_b12_an_explicit_hash_still_allows_a_case_for_an_absent_file(case_env):
    case = await case_env.manager.create_case("later.bin", explicit_sha256="a" * 64)

    assert case.sample.sha256 == "a" * 64


@pytest.mark.asyncio
async def test_b12_resume_says_whether_the_hash_was_verified(case_env):
    from reversecore_mcp.tools.common.case_tools import resume_case_state

    case_id = await _new_case(case_env)

    verified = await resume_case_state(case_id)
    assert verified.data["resumption"]["hash_verified"] is True

    skipped = await resume_case_state(case_id, verify_hash=False)
    assert skipped.data["resumption"]["hash_verified"] is False

    case_env.sample.unlink()
    missing = await resume_case_state(case_id)
    resumption = missing.data["resumption"]
    assert resumption["hash_verified"] is False
    assert "not available" in resumption["hash_verification_note"]
    assert "not verified" in resumption["guidance"]
    assert any("not verified" in warning for warning in missing.warnings)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "operation",
    [
        {"update_hypothesis": {"hyp_id": "hyp_nope", "status": "verified"}},
        {"update_hypothesis": {"hyp_id": "hyp_known", "status": "proven"}},
        {"update_hypothesis": {"status": "verified"}},
        {"update_target": {"target": "sym.nope", "status": "completed"}},
        {"update_target": {"target": "sym.known", "status": "done"}},
        {"update_target": {"target": "sym.known"}},
        {"add_target": {"target": "sym.new", "priority": "urgent"}},
        {"add_target": {"priority": "high"}},
        {"add_blocker": {"reason": "no target named"}},
        {"resolve_blocker": "sym.nope"},
    ],
)
async def test_extra4_invalid_case_updates_are_errors(case_env, operation):
    from reversecore_mcp.tools.common.case_tools import update_case_state

    case_id = await _new_case(case_env, targets=[{"target": "sym.known"}])
    await update_case_state(case_id, add_hypothesis={"title": "known", "hyp_id": "hyp_known"})
    before = (await case_env.manager.get_case(case_id)).to_dict()

    # A valid operation in the same call must not be half applied.
    result = await update_case_state(case_id, add_step={"step_id": "s1"}, **operation)

    assert not result.ok, result
    assert result.error.code == "VALIDATION_ERROR"
    assert (await case_env.manager.get_case(case_id)).to_dict() == before


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kwargs",
    [
        {"initial_phase": "triag"},
        {"targets": [{"target": "a", "priority": "urgent"}]},
    ],
)
async def test_extra4_invalid_case_creation_is_an_error(case_env, kwargs):
    from reversecore_mcp.tools.common.case_tools import create_case_state

    result = await create_case_state(sample_path=str(case_env.sample), **kwargs)

    assert result.error.code == "VALIDATION_ERROR"
    assert await case_env.manager.list_cases() == []


@pytest.mark.asyncio
async def test_extra4_add_priority_target_rejects_unknown_priority(case_env):
    from reversecore_mcp.tools.common.priority_queue_tools import add_priority_target

    case_id = await _new_case(case_env)

    result = await add_priority_target(case_id, "sym.x", priority="urgent")

    assert result.error.code == "VALIDATION_ERROR"
    assert (await case_env.manager.get_case(case_id)).next_targets == []


def _catalog() -> dict[str, dict]:
    """Input schemas of every registered tool, keyed by tool name."""
    path = Path(__file__).resolve().parents[2] / "mcp-tools.json"
    return {tool["name"]: tool["inputSchema"] for tool in json.loads(path.read_text("utf-8"))}


def _assert_callable_hint(hint) -> None:
    """A hint must name a real tool and pass it arguments it accepts."""
    schema = _catalog().get(hint["tool"])
    assert schema is not None, f"unknown tool {hint['tool']}"
    args = hint.get("suggested_args", {})
    assert set(args) <= set(schema.get("properties", {})), (hint["tool"], args)
    if args:
        assert set(schema.get("required", [])) <= set(args), (hint["tool"], args)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kind", "next_step", "expected_tool"),
    [
        ("function", "decompile", "r2_decompile"),
        ("function", "disasm the loop", "Radare2_disassemble_function"),
        ("function", "taint the input", "taint_trace"),
        ("import", "", "analyze_xrefs"),
        ("network", "", "plan_next_analysis_targets"),
    ],
)
async def test_extra4_resume_hints_can_actually_be_called(case_env, kind, next_step, expected_tool):
    from reversecore_mcp.tools.common.case_tools import resume_case_state

    case_id = await _new_case(
        case_env,
        targets=[{"target": "sym.x", "kind": kind, "expected_next_step": next_step}],
    )

    result = await resume_case_state(case_id)

    hint = result.recommended_next_tools[0]
    assert hint["tool"] == expected_tool
    _assert_callable_hint(hint)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["completed", "rejected", "deferred"])
async def test_extra5_resolving_a_blocker_keeps_a_settled_status(case_env, status):
    from reversecore_mcp.tools.common import priority_queue_tools

    case_id = await _new_case(case_env, targets=[{"target": "sym.done"}])
    await priority_queue_tools.update_priority_target(case_id, "sym.done", status)

    result = await priority_queue_tools.resolve_target_blocker(case_id, "sym.done")

    assert result.data["status"] == status
    assert result.data["unblocked"] is False
    case = await case_env.manager.get_case(case_id)
    assert case.next_targets[0].status == status


@pytest.mark.asyncio
async def test_extra5_resolving_by_id_clears_the_recorded_blocker(case_env):
    from reversecore_mcp.tools.common import priority_queue_tools

    case_id = await _new_case(case_env)
    added = await priority_queue_tools.add_priority_target(case_id, "sym.b", blockers=["dbg"])

    result = await priority_queue_tools.resolve_target_blocker(case_id, added.data["target"]["id"])

    assert result.data["resolved"] is True
    assert result.data["status"] == "pending"
    case = await case_env.manager.get_case(case_id)
    assert case.blocked == []


@pytest.mark.asyncio
async def test_extra5_resolving_an_unknown_target_is_an_error(case_env):
    from reversecore_mcp.tools.common import priority_queue_tools

    case_id = await _new_case(case_env)

    result = await priority_queue_tools.resolve_target_blocker(case_id, "sym.nope")

    assert not result.ok
    assert result.error.code == "VALIDATION_ERROR"


# ---------------------------------------------------------------------------
# B13: run_async=True must reach the queue
# ---------------------------------------------------------------------------


class _FakePool:
    """Records jobs instead of talking to Redis."""

    def __init__(self) -> None:
        self.jobs: list[tuple[str, tuple, dict]] = []

    async def enqueue_job(self, task_name, *args, **kwargs):
        self.jobs.append((task_name, args, kwargs))
        return SimpleNamespace(job_id=f"job-{len(self.jobs)}")


@pytest.fixture
def fake_queue(monkeypatch):
    from reversecore_mcp.core import task_queue

    pool = _FakePool()

    async def get_pool():
        return pool

    monkeypatch.setattr(task_queue, "get_arq_pool", get_pool)
    return pool


@pytest.mark.asyncio
async def test_b13_run_async_enqueues_despite_the_callers_bypass_flag(fake_queue):
    from reversecore_mcp.core.task_queue import run_task_or_fallback

    async def fallback(file_path, _bypass_queue=False):
        raise AssertionError("must not run in-process")

    result = await run_task_or_fallback(
        "task_run_strings", fallback, "a.bin", run_async=True, _bypass_queue=True
    )

    assert result.data["status"] == "queued"
    assert result.data["job_id"] == "job-1"
    assert fake_queue.jobs == [("task_run_strings", ("a.bin",), {})]


@pytest.mark.asyncio
async def test_b13_synchronous_calls_never_wait_on_the_queue(fake_queue):
    from reversecore_mcp.core.result import success
    from reversecore_mcp.core.task_queue import run_task_or_fallback

    async def fallback(file_path, _bypass_queue=False):
        return success({"file": file_path, "bypass": _bypass_queue})

    result = await run_task_or_fallback("task_run_strings", fallback, "a.bin", _bypass_queue=True)

    assert result.data == {"file": "a.bin", "bypass": True}
    assert fake_queue.jobs == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("module", "tool", "arguments"),
    [
        (
            "reversecore_mcp.tools.analysis.static_analysis",
            "run_strings",
            {"file_path": "a.bin", "min_length": 6, "max_output_size": 2000, "timeout": 30},
        ),
        (
            "reversecore_mcp.tools.malware.yara_tools",
            "run_yara",
            {"file_path": "a.bin", "rule_file": "r.yar", "category": "packer", "timeout": 30},
        ),
        (
            "reversecore_mcp.tools.malware.vulnerability_hunter",
            "vulnerability_hunter",
            {"file_path": "a.bin", "severity_filter": "high", "target_functions": ["main"]},
        ),
    ],
)
async def test_b13_queued_jobs_match_the_worker_and_run_there(
    fake_queue, monkeypatch, module, tool, arguments
):
    import importlib
    import pickle

    from reversecore_mcp.core import task_queue
    from reversecore_mcp.core.result import success

    tool_module = importlib.import_module(module)
    queued = await getattr(tool_module, tool)(**arguments, run_async=True)
    assert queued.data["status"] == "queued", queued

    task_name, args, kwargs = fake_queue.jobs[0]
    received: dict = {}

    async def fake_tool(**passed):
        received.update(passed)
        return success("done")

    monkeypatch.setattr(tool_module, tool, fake_tool)
    args, kwargs = pickle.loads(pickle.dumps((args, kwargs)))
    result = await getattr(task_queue, task_name)(None, *args, **kwargs)

    assert result.data == "done"
    assert received.pop("_bypass_queue") is True
    assert {name: received[name] for name in arguments} == arguments
    assert pickle.loads(pickle.dumps(result)).data == "done"


def test_b13_queued_jobs_are_not_cut_off_by_the_arq_default_timeout():
    from arq.worker import func

    from reversecore_mcp.core.task_queue import WorkerSettings

    timeouts = {f.name: f.timeout_s for f in map(func, WorkerSettings.functions)}

    assert set(timeouts) == {
        "task_smart_decompile",
        "task_run_yara",
        "task_run_strings",
        "task_vulnerability_hunter",
    }
    assert all(timeout and timeout >= 3600 for timeout in timeouts.values()), timeouts


# ---------------------------------------------------------------------------
# EXTRA-3: recommended tools and arguments must exist
# ---------------------------------------------------------------------------

_IOC_RESULT = {
    "ipv4": ["203.0.113.7"],
    "urls": ["http://c2.example/x"],
    "emails": [],
    "md5": ["0" * 32],
    "sha1": ["1" * 40],
    "sha256": ["2" * 64],
}


def _every_hint() -> list[dict]:
    from reversecore_mcp.core import next_tool_hints as hints

    return [
        *hints.build_decompile_hints("a.bin", "main", "strcpy(a); system(b); printf(c);"),
        *hints.build_decompile_hints("a.bin", "main", "syscall"),
        *hints.build_lief_hints("a.bin", [{"name": ".x", "entropy": 7.9}]),
        *hints.build_capa_hints(
            "a.bin", ["encrypt data", "inject thread", "persist via registry", "http connect"]
        ),
        *hints.build_dormant_hints("a.bin", [{"address": "0x1000"}] * 3),
        *hints.build_anti_analysis_hints("a.bin", 50, [{"function": "f"}], [{"patch": 1}]),
        *hints.build_ioc_hints("a.bin", _IOC_RESULT),
        *hints.build_vuln_hunter_hints(
            "a.bin", [{"severity": "critical", "type": "buffer_overflow"}] * 3
        ),
        *hints.build_autonomous_hunt_hints("a.bin", 3, [{}], []),
        *hints.build_autonomous_hunt_hints(
            "a.bin", 0, [], [{}], enable_fuzzing_was_off=True, taint_paths_found=2
        ),
    ]


def test_extra3_every_hint_names_a_real_tool_with_real_arguments():
    for hint in _every_hint():
        _assert_callable_hint(hint)


def test_extra3_ioc_hints_read_the_keys_extract_iocs_returns():
    from reversecore_mcp.core.next_tool_hints import build_ioc_hints

    hints = {h["tool"]: h for h in build_ioc_hints("a.bin", _IOC_RESULT)}

    assert set(hints["vt_lookup"]["suggested_args"]["iocs"]) == {
        "203.0.113.7",
        "http://c2.example/x",
        "0" * 32,
        "1" * 40,
        "2" * 64,
    }


def test_extra3_ioc_lookup_respects_the_vt_batch_limit():
    from reversecore_mcp.core.next_tool_hints import build_ioc_hints

    iocs = {
        key: [f"{key}{i}" for i in range(30)]
        for key in ("ipv4", "urls", "domains", "md5", "sha1", "sha256")
    }

    hint = build_ioc_hints("a.bin", iocs)[0]

    assert 0 < len(hint["suggested_args"]["iocs"]) <= 20


def test_extra3_text_only_ioc_hints_do_not_suggest_reading_a_file():
    from reversecore_mcp.core.next_tool_hints import build_ioc_hints

    assert [h["tool"] for h in build_ioc_hints("", _IOC_RESULT)] == ["vt_lookup"]


def test_extra3_priority_queue_recommends_only_real_tools():
    from reversecore_mcp.core.case_state import AnalysisTarget, CaseState, SampleMetadata
    from reversecore_mcp.core.priority_queue import KIND_TOOL_MAP, AnalysisPriorityQueue

    known = set(_catalog())
    text = "anti_debug evasion taint c2 network diff patch"
    for kind in [*KIND_TOOL_MAP, "unknown"]:
        target = AnalysisTarget(id="t", target="sym.x", kind=kind, reason=text)
        recommended = AnalysisPriorityQueue.get_recommended_tools(target)
        assert set(recommended) <= known, (kind, sorted(set(recommended) - known))

    case = CaseState(case_id="c", sample=SampleMetadata(path="a.bin", sha256="0" * 64))
    leads = AnalysisPriorityQueue.extract_targets_from_triage(
        {"anti_analysis": [{"address": "0x401000", "description": "IsDebuggerPresent"}]},
        case=case,
    )
    assert "emulate_machine_code" in leads[0].expected_next_step


# ---------------------------------------------------------------------------
# EXTRA-6: create_memory_session and workspace-relative binary paths
# ---------------------------------------------------------------------------


@pytest.fixture
def memory_session_tool(tmp_path, monkeypatch):
    """create_memory_session with a fake store, run from outside the workspace."""
    from reversecore_mcp.core import security
    from reversecore_mcp.tools.common import memory_tools

    workspace = tmp_path / "workspace"
    elsewhere = tmp_path / "elsewhere"
    workspace.mkdir()
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    monkeypatch.setattr(
        security,
        "_WORKSPACE_CONFIG",
        security.WorkspaceConfig(workspace=workspace.resolve(), read_only_dirs=()),
    )

    created: list[dict] = []

    class FakeStore:
        async def initialize(self):
            return None

        async def create_session(self, **kwargs):
            created.append(kwargs)
            return "session-1"

    monkeypatch.setattr(memory_tools, "get_memory_store", FakeStore)

    tools = {}
    mcp = SimpleNamespace(tool=lambda: lambda func: tools.setdefault(func.__name__, func))
    memory_tools.MemoryToolsPlugin().register(mcp)

    return SimpleNamespace(
        create=tools["create_memory_session"], workspace=workspace, created=created
    )


@pytest.mark.asyncio
async def test_extra6_workspace_relative_binary_path_is_hashed(memory_session_tool):
    content = b"MZ workspace sample"
    (memory_session_tool.workspace / "sample.bin").write_bytes(content)
    expected = hashlib.sha256(content).hexdigest()

    result = await memory_session_tool.create(name="s", binary_path="sample.bin")

    assert result["binary_hash"] == expected
    assert result["binary_name"] == "sample.bin"
    assert memory_session_tool.created[0]["binary_hash"] == expected
    assert "warnings" not in result


@pytest.mark.asyncio
@pytest.mark.parametrize("binary_path", ["missing.bin", "."])
async def test_extra6_an_unrecorded_hash_is_reported(memory_session_tool, binary_path):
    result = await memory_session_tool.create(name="s", binary_path=binary_path)

    assert result["status"] == "success"
    assert result["binary_hash"] is None
    assert "hash" in result["warnings"][0].lower()
    assert "hash" in result["message"].lower()


@pytest.mark.asyncio
async def test_extra6_no_binary_path_means_no_warning(memory_session_tool):
    result = await memory_session_tool.create(name="s")

    assert result["binary_hash"] is None
    assert "warnings" not in result
