"""Regression tests for the cross-file follow-ups in the core modules."""

from __future__ import annotations

import asyncio
import shutil
import sqlite3
import struct
import threading
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pydantic import ValidationError as PydanticValidationError

from reversecore_mcp.core import analysis_cache, case_state, execution, memory, transaction
from reversecore_mcp.core.annotation_transfer import CrossBinaryTransferEngine
from reversecore_mcp.core.config import Settings, get_config
from reversecore_mcp.core.result import failure, success
from reversecore_mcp.core.transaction import (
    TransactionCheckpointError,
    TransactionManager,
    TransactionRestoreError,
    get_transaction_manager,
)
from reversecore_mcp.resources import register_resources

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_HANG_AFTER_SECONDS = 15.0


def _write_locked(path: Path) -> bool:
    """Tell whether another connection is prevented from writing to the database."""
    conn = sqlite3.connect(str(path), timeout=0.2)
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("ROLLBACK")
        return False
    except sqlite3.OperationalError:
        return True
    finally:
        conn.close()


def _rows(path: Path) -> list[str]:
    conn = sqlite3.connect(str(path))
    try:
        return [row[0] for row in conn.execute("SELECT name FROM notes ORDER BY rowid")]
    finally:
        conn.close()


def _add_row(path: Path, name: str, journal_mode: str = "WAL") -> None:
    conn = sqlite3.connect(str(path))
    try:
        conn.execute(f"PRAGMA journal_mode={journal_mode}").fetchall()
        conn.execute("CREATE TABLE IF NOT EXISTS notes (name TEXT)")
        conn.execute("INSERT INTO notes VALUES (?)", (name,))
        conn.commit()
    finally:
        conn.close()


def _finishes_while_locked(holder: sqlite3.Connection, call: Callable[[], Any]) -> Any:
    """Run ``call`` while ``holder`` keeps its lock and return what it raised or returned.

    The lock is released afterwards in any case, so a call that would wait forever
    fails the test instead of stalling the whole run.
    """
    outcome: list[Any] = []

    def run() -> None:
        try:
            outcome.append(call())
        except BaseException as exc:  # handed back to the test
            outcome.append(exc)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(_HANG_AFTER_SECONDS)
    hung = worker.is_alive()
    holder.rollback()
    worker.join(_HANG_AFTER_SECONDS)
    assert not hung, "the call did not return while the database stayed locked"
    return outcome[0]


@pytest.fixture
def tx_env(tmp_path, monkeypatch):
    """A transaction manager working on databases of its own, with a short lock deadline."""
    memory_db = tmp_path / "memory.db"
    r2db = tmp_path / "annotations.db"
    monkeypatch.setattr(memory, "DEFAULT_MEMORY_DB_PATH", memory_db)
    monkeypatch.setattr(memory, "_memory_store", None)
    monkeypatch.setenv("R2GHIDRA_DB_PATH", str(r2db))
    monkeypatch.setattr(transaction, "_SQLITE_LOCK_TIMEOUT_SECONDS", 0.5, raising=False)
    TransactionManager.reset_instance()
    yield SimpleNamespace(memory_db=memory_db, r2db=r2db, mgr=get_transaction_manager())
    TransactionManager.reset_instance()


@pytest.fixture
def workspace(patched_config, patched_workspace_config) -> Path:
    path = patched_config.workspace
    (path / "sample.bin").write_bytes(b"\x7fELF" + b"\x00" * 64)
    return path


def _resources() -> dict[str, Any]:
    registered: dict[str, Any] = {}
    mcp = MagicMock()

    def capture(uri: str, **_kwargs: Any):
        def decorator(func):
            registered[uri.removeprefix("reversecore://{filename}/")] = func
            return func

        return decorator

    mcp.resource = capture
    register_resources(mcp)
    return registered


# ---------------------------------------------------------------------------
# 1. Locked databases must not stall transactions
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_new_memory_store_holds_no_lock(tmp_path):
    store = memory.MemoryStore(tmp_path / "memory.db")
    await store.initialize()
    try:
        assert not _write_locked(store.db_path)
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_failed_memory_write_releases_the_lock(tmp_path):
    store = memory.MemoryStore(tmp_path / "memory.db")
    await store.initialize()
    try:
        await store.create_session("first")
        with pytest.raises(sqlite3.IntegrityError):
            await store.create_session(None)  # type: ignore[arg-type]
        assert not _write_locked(store.db_path)
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_undo_works_after_a_failed_memory_write(tx_env):
    store = memory.get_memory_store()
    await store.initialize()
    try:
        await store.create_session("kept")
        tx_env.mgr.begin()
        tx_env.mgr.commit()
        with pytest.raises(sqlite3.IntegrityError):
            await store.create_session(None)  # type: ignore[arg-type]

        holder = sqlite3.connect(":memory:")
        try:
            undone = _finishes_while_locked(holder, tx_env.mgr.undo)
        finally:
            holder.close()

        assert not isinstance(undone, BaseException), undone
        assert len(undone) == 1
    finally:
        await store.close()


@pytest.mark.parametrize("operation", ["undo", "rollback"])
def test_restore_gives_up_on_a_database_held_by_a_writer(tx_env, operation):
    _add_row(tx_env.memory_db, "before")
    tx_env.mgr.begin()
    _add_row(tx_env.memory_db, "inside")
    if operation == "undo":
        tx_env.mgr.commit()

    holder = sqlite3.connect(str(tx_env.memory_db), check_same_thread=False)
    try:
        holder.execute("BEGIN IMMEDIATE")
        outcome = _finishes_while_locked(holder, getattr(tx_env.mgr, operation))
    finally:
        holder.close()

    assert isinstance(outcome, TransactionRestoreError), outcome
    assert "locked" in str(outcome)
    assert _rows(tx_env.memory_db) == ["before", "inside"]

    # Nothing was lost: the same operation succeeds once the lock is gone.
    getattr(tx_env.mgr, operation)()
    assert _rows(tx_env.memory_db) == ["before"]


def test_unreadable_because_locked_is_not_reported_as_changed(tx_env):
    _add_row(tx_env.memory_db, "before", journal_mode="DELETE")
    tx_env.mgr.begin()
    tx_env.mgr.commit()

    holder = sqlite3.connect(str(tx_env.memory_db), check_same_thread=False)
    try:
        holder.execute("BEGIN EXCLUSIVE")
        outcome = _finishes_while_locked(holder, tx_env.mgr.undo)
    finally:
        holder.close()

    assert isinstance(outcome, TransactionRestoreError), outcome
    assert "locked" in str(outcome)
    assert tx_env.mgr.status()["undo_depth"] == 1


def test_begin_gives_up_on_an_exclusively_locked_database(tx_env):
    _add_row(tx_env.memory_db, "before", journal_mode="DELETE")

    holder = sqlite3.connect(str(tx_env.memory_db), check_same_thread=False)
    try:
        holder.execute("BEGIN EXCLUSIVE")
        outcome = _finishes_while_locked(holder, tx_env.mgr.begin)
    finally:
        holder.close()

    assert isinstance(outcome, TransactionCheckpointError), outcome
    assert "locked" in str(outcome)
    assert not tx_env.mgr.has_active_transaction()


# ---------------------------------------------------------------------------
# 2. The test session never touches the user's memory database
# ---------------------------------------------------------------------------


def test_memory_database_is_redirected_for_tests():
    real = Path.home() / ".reversecore_mcp" / "memory.db"

    assert memory.DEFAULT_MEMORY_DB_PATH != real
    assert get_config().memory_db_path != real
    assert get_config().memory_db_path == memory.DEFAULT_MEMORY_DB_PATH


# ---------------------------------------------------------------------------
# 3. Resources
# ---------------------------------------------------------------------------

_LIEF = "reversecore_mcp.tools.analysis.lief_tools.parse_binary_with_lief"
_PACKER = "reversecore_mcp.tools.analysis.die_tools.detect_packer"
_YARA = "reversecore_mcp.tools.malware.yara_tools.run_yara"
_CAPA = "reversecore_mcp.tools.analysis.capa_tools.run_capa"
_DORMANT = "reversecore_mcp.tools.malware.dormant_detector.dormant_detector"


@pytest.mark.asyncio
async def test_metadata_names_undetermined_mitigations(workspace):
    lief = success(
        {
            "format": "elf",
            "mitigations": {"nx": True, "pie": False, "canary": None, "relro": "Full"},
        }
    )
    with (
        patch(_LIEF, return_value=lief),
        patch(_PACKER, AsyncMock(return_value=success({}))),
    ):
        result = await _resources()["metadata"]("sample.bin")

    assert "- **NX**: ✅ Enabled" in result
    assert "- **PIE**: ❌ Disabled" in result
    assert "- **CANARY**: not determined" in result
    assert "- **RELRO**: Full" in result


async def _signatures(capa_result: Any) -> str:
    with (
        patch(_YARA, AsyncMock(return_value=success({"matches": []}))),
        patch(_CAPA, AsyncMock(return_value=capa_result)),
        patch(
            _DORMANT,
            AsyncMock(return_value=success({"orphan_functions": [], "suspicious_logic": []})),
        ),
    ):
        return await _resources()["signatures"]("sample.bin")


@pytest.mark.asyncio
async def test_signatures_lists_capa_capabilities_by_name(workspace):
    result = await _signatures(
        success(
            {
                "capabilities": [
                    {
                        "name": "encrypt data using AES",
                        "namespace": "data-manipulation/encryption/aes",
                        "match_count": 2,
                    }
                ],
                "mitre_attack": ["Defense Evasion::Obfuscated Files [T1027]"],
                "scan_diagnostics": {"limitations": []},
            }
        )
    )

    assert "- encrypt data using AES (`data-manipulation/encryption/aes`)" in result
    assert "- Defense Evasion::Obfuscated Files [T1027]" in result
    assert "{'" not in result


@pytest.mark.asyncio
async def test_signatures_shows_why_capa_results_are_incomplete(workspace):
    note = "CAPA limitation rule matched: packed with UPX. Results are likely incomplete."
    result = await _signatures(
        success(
            {"capabilities": [], "mitre_attack": [], "scan_diagnostics": {"limitations": [note]}}
        )
    )

    assert note in result


@pytest.mark.asyncio
async def test_signatures_shows_the_capa_error(workspace):
    result = await _signatures(failure("CAPA_RULES_NOT_FOUND", "No CAPA rules directory"))

    assert "Analysis failed: No CAPA rules directory" in result
    assert "No CAPA capabilities detected" not in result


@pytest.mark.asyncio
async def test_function_context_shows_a_hexadecimal_address(workspace):
    with (
        patch(
            "reversecore_mcp.resources.r2_analyze_function",
            AsyncMock(return_value=success({"name": "main", "offset": 0x401000})),
        ),
        patch(
            "reversecore_mcp.resources.r2_recover_structures",
            AsyncMock(return_value=success({"structures": []})),
        ),
    ):
        result = await _resources()["func/{address}/context"]("sample.bin", "main")

    assert "- **Address / Offset**: `0x401000`" in result


# ---------------------------------------------------------------------------
# 4. Sandbox mode is validated when the settings are loaded
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [(" HOST ", "host"), ("Container\n", "container"), ("disabled", "disabled"), ("", "auto")],
)
def test_sandbox_mode_is_normalised_at_startup(monkeypatch, raw, expected):
    monkeypatch.setenv("REVERSECORE_SANDBOX_MODE", raw)

    assert Settings().sandbox_mode == expected


def test_settings_accept_every_mode_the_executor_knows(monkeypatch):
    for mode in execution._SANDBOX_MODES:
        monkeypatch.setenv("REVERSECORE_SANDBOX_MODE", mode)

        assert Settings().sandbox_mode == mode


@pytest.mark.parametrize("raw", ["contianer", "docker", "host,container"])
def test_unknown_sandbox_mode_is_rejected_at_startup(monkeypatch, raw):
    monkeypatch.setenv("REVERSECORE_SANDBOX_MODE", raw)

    with pytest.raises(PydanticValidationError, match="auto, host, container, disabled"):
        Settings()


# ---------------------------------------------------------------------------
# 5. Importing a case takes the case lock
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_bundle_import_waits_for_writers_of_the_same_case(workspace, tmp_path, monkeypatch):
    from reversecore_mcp.core import handoff_bundle

    sample = workspace / "sample.bin"
    sender = case_state.CaseStateManager(memory.MemoryStore(tmp_path / "sender.db"))
    receiver = case_state.CaseStateManager(memory.MemoryStore(tmp_path / "receiver.db"))
    try:
        monkeypatch.setattr(case_state, "_case_state_manager", sender)
        case = await sender.create_case(str(sample), case_name="shared")
        bundle = await handoff_bundle.build_bundle(str(sample), include_annotations=False)

        monkeypatch.setattr(case_state, "_case_state_manager", receiver)
        async with case_state.case_lock(case.case_id):
            importing = asyncio.create_task(handoff_bundle.import_bundle(bundle))
            await asyncio.wait({importing}, timeout=1.0)
            assert not importing.done(), "the import saved without holding the case lock"
            case.metadata = {"owner": "local"}
            await receiver.save_case(case)
        report = await importing

        assert report["case_state"]["case_id"] != case.case_id
        kept = await receiver.get_case(case.case_id)
        assert kept is not None and kept.metadata == {"owner": "local"}
    finally:
        await sender.memory_store.close()
        await receiver.memory_store.close()


# ---------------------------------------------------------------------------
# 6. A failed rollback of an atomic batch is reported
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_atomic_batch_reports_a_rollback_that_failed(tx_env):
    from reversecore_mcp.tools.common import batch_operations

    tool = MagicMock()
    tool.name = "breaks"
    tool.run = AsyncMock(return_value={"ok": False, "error": {"code": "BOOM", "message": "boom"}})
    server = MagicMock()
    server.list_tools = AsyncMock(return_value=[tool])

    with (
        patch.object(batch_operations, "_resolve_server", AsyncMock(return_value=server)),
        patch.object(
            TransactionManager,
            "rollback",
            side_effect=TransactionRestoreError("memory.db is still locked"),
        ),
    ):
        result = await batch_operations.batch_execute([{"tool": "breaks"}], atomic=True)

    assert not result.ok
    assert result.error_code == "TRANSACTION_RESTORE_FAILED"
    assert "memory.db is still locked" in result.message
    assert result.details is not None
    assert result.details["transaction_status"] == "ROLLBACK_FAILED"
    assert result.details["transaction_id"] == tx_env.mgr.active_transaction.id
    assert result.details["errors"][0]["error"]["code"] == "BOOM"


@pytest.mark.asyncio
async def test_atomic_batch_reports_a_transaction_that_ended_early(tx_env):
    from reversecore_mcp.tools.common import batch_operations

    async def end_transaction(_arguments):
        tx_env.mgr.commit()
        return {"ok": True}

    tool = MagicMock()
    tool.name = "commits"
    tool.run = end_transaction
    server = MagicMock()
    server.list_tools = AsyncMock(return_value=[tool])

    with patch.object(batch_operations, "_resolve_server", AsyncMock(return_value=server)):
        result = await batch_operations.batch_execute([{"tool": "commits"}], atomic=True)

    assert not result.ok
    assert result.error_code == "TRANSACTION_ERROR"
    assert result.details is not None
    assert result.details["completed"] == 1


# ---------------------------------------------------------------------------
# 7. A cache that cannot be read is not an empty cache
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_unreadable_cache_is_not_exported_as_empty(workspace):
    from reversecore_mcp.tools.analysis.cache_tools import export_analysis_cache

    (workspace / ".reversecore_cache.db").write_bytes(b"this is not an sqlite database " * 64)

    with pytest.raises(RuntimeError, match="decompilation cache"):
        await analysis_cache.export_cache_by_hash("a" * 64)

    result = await export_analysis_cache(str(workspace / "sample.bin"))

    assert not result.ok
    assert result.error_code != "CACHE_EXPORT_EMPTY"
    assert "decompilation cache" in result.message


# ---------------------------------------------------------------------------
# 8. radiff2 suggestions are read from the table every radare2 version prints
# ---------------------------------------------------------------------------

# radare2 5.x ignores -j together with -C and prints this table
_RADIFF_TABLE = (
    "sym.check 32 0x401000 |   MATCH  (1.000000) | 0x401100  32 sym.check\n"
    "     main 64 0x401040 | UNMATCH  (0.700000) | 0x401140  80 main\n"
    " sym.gone 16 0x401080 |     NEW  (0.000000)\n"
)


@pytest.mark.asyncio
async def test_radiff2_table_output_yields_matches(tmp_path):
    process = MagicMock()
    process.communicate = AsyncMock(return_value=(_RADIFF_TABLE.encode(), b""))
    module = "reversecore_mcp.core.annotation_transfer"
    with (
        patch(f"{module}.shutil.which", return_value="/usr/bin/radiff2"),
        patch(f"{module}.asyncio.create_subprocess_exec", AsyncMock(return_value=process)),
    ):
        diffs = await CrossBinaryTransferEngine()._run_radiff2_graphdiff(
            tmp_path / "a", tmp_path / "b"
        )

    assert diffs == [
        {"addr": 0x401000, "diff_addr": 0x401100, "dist": 1.0, "match": "MATCH"},
        {"addr": 0x401040, "diff_addr": 0x401140, "dist": 0.7, "match": "UNMATCH"},
    ]


def _tiny_elf(exit_call: int) -> bytes:
    """A static ELF64 executable radare2 can analyse (entry at 0x400078)."""
    code = bytes.fromhex(f"e807000000b8{exit_call:02x}0000000f05554889e531c05dc3")
    base, offset = 0x400000, 64 + 56
    size = offset + len(code)
    header = b"\x7fELF\x02\x01\x01" + bytes(9)
    header += struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, base + offset, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    program = struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, size, size, 0x1000)
    return header + program + code


@pytest.mark.asyncio
@pytest.mark.skipif(shutil.which("radiff2") is None, reason="radiff2 not available")
async def test_installed_radiff2_yields_matches(tmp_path):
    (tmp_path / "a.elf").write_bytes(_tiny_elf(0x3C))
    (tmp_path / "b.elf").write_bytes(_tiny_elf(0x3D))

    engine = CrossBinaryTransferEngine()
    identical = await engine._run_radiff2_graphdiff(tmp_path / "a.elf", tmp_path / "a.elf")
    if not identical:
        pytest.skip("this radiff2 cannot pair an ELF without sections even with itself (6.0.4)")

    diffs = await engine._run_radiff2_graphdiff(tmp_path / "a.elf", tmp_path / "b.elf")

    assert (0x400078, 0x400078) in [(d["addr"], d["diff_addr"]) for d in diffs]


# ---------------------------------------------------------------------------
# 10. Fingerprint provenance names real tools
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_fingerprint_provenance_names_registered_tools():
    from reversecore_mcp import server
    from reversecore_mcp.core.similarity_triage import derive_sample_fingerprint

    fingerprint = derive_sample_fingerprint(
        "s",
        "a.bin",
        "0" * 64,
        api_hashes=[{"algorithm": "ror13"}],
        persistence_mechanisms=["run key"],
        c2_indicators=["example.test"],
        crypto_constants=["AES S-box"],
        function_signatures={"main": "55 48"},
        capa_capabilities=["create mutex"],
        notable_iocs=[{"type": "ip", "value": "192.0.2.1"}],
        packer_name="UPX",
        imported_apis=["CreateFileA", "malloc", "printf"],
        strings=["error", "usage"],
    )
    registered = {tool.name for tool in await server.mcp.list_tools(run_middleware=False)}

    assert {s.provenance_tool for s in fingerprint.signals} <= registered
