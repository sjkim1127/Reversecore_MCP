"""Transaction and undo/rollback infrastructure for state-modifying operations.

Provides explicit transaction boundaries, snapshotting, and rollback capabilities
for Reversecore-owned state (annotation database, memory sessions, report sessions,
and tracked workspace file artifacts).
"""

from __future__ import annotations

import copy
import hashlib
import shutil
import sqlite3
import tempfile
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from reversecore_mcp.core.audit import AuditAction, AuditLogger
from reversecore_mcp.core.exceptions import (
    NoActiveTransactionError,
    NonReversibleOperationError,
    TransactionError,
)
from reversecore_mcp.core.logging_config import get_logger

logger = get_logger(__name__)

# Caches can be rebuilt, so writes to them never count as changes worth protecting.
_UNTRACKED_TABLES = frozenset({"analysis_cache"})

# How long to wait for another connection or process to release a database.
_SQLITE_LOCK_TIMEOUT_SECONDS = 10.0
_SQLITE_RETRY_SECONDS = 0.1
_SQLITE_DONE = 101  # SQLite result code; the sqlite3 module does not name it on 3.10


class TransactionCheckpointError(TransactionError):
    """Raised when current state cannot be backed up, so it could not be restored."""


class TransactionRestoreError(TransactionError):
    """Raised when checkpointed state could not be restored."""


class TransactionConflictError(TransactionError):
    """Raised when undo or redo would discard changes made after the checkpoint."""


class MutationClass(str, Enum):
    """Classes of mutations supported in Reversecore transactions."""

    ANNOTATION = "annotation"
    MEMORY = "memory"
    REPORT_SESSION = "report_session"
    WORKSPACE_ARTIFACT = "workspace_artifact"
    EXTERNAL = "external"


class TransactionState(str, Enum):
    """Lifecycle states of a transaction."""

    ACTIVE = "active"
    COMMITTED = "committed"
    ROLLED_BACK = "rolled_back"
    UNDONE = "undone"


@dataclass
class MutationRecord:
    """Record of a single mutation within a transaction."""

    mutation_class: str
    resource: str
    action: str
    reversible: bool
    timestamp: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class ReportState:
    """Checkpoint of the in-memory report sessions and their current-session pointers."""

    sessions: dict[str, Any]
    current_session_id: str | None
    session_owners: dict[str, str]
    current_sessions_by_owner: dict[str, str]
    last_ended_session_id: str | None
    last_ended_by_owner: dict[str, str]


@dataclass
class TransactionSnapshot:
    """Checkpoint metadata and saved file paths for rolling back a transaction."""

    id: str
    name: str
    description: str
    state: TransactionState
    started_at: str
    ended_at: str | None = None
    strict: bool = False
    auto_rollback_on_error: bool = False
    mutations: list[MutationRecord] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    has_unreversible_actions: bool = False

    # Checkpoint paths and state
    checkpoint_dir: Path | None = None
    r2db_backup: Path | None = None
    r2db_existed: bool = False
    memory_backup: Path | None = None
    memory_existed: bool = False
    report_backup: ReportState | None = None
    workspace_files_created: set[str] = field(default_factory=set)
    workspace_files_modified: dict[str, str] = field(default_factory=dict)

    # Post-commit checkpoint for redo
    post_commit_r2db_backup: Path | None = None
    post_commit_memory_backup: Path | None = None
    post_commit_report: ReportState | None = None
    # Set when the state after commit could not be captured.
    post_snapshot_error: str | None = None

    def affected_resources(self) -> list[str]:
        """Return unique resource identifiers modified in this transaction."""
        resources: set[str] = {m.resource for m in self.mutations}
        if self.r2db_existed or self.r2db_backup:
            resources.add("database:r2db")
        if self.memory_existed or self.memory_backup:
            resources.add("database:memory")
        if self.report_backup is not None:
            resources.add("session:report_sessions")
        for f in self.workspace_files_created:
            resources.add(f"file_created:{f}")
        for f in self.workspace_files_modified:
            resources.add(f"file_modified:{f}")
        return sorted(resources)

    def to_dict(self) -> dict[str, Any]:
        """Convert transaction snapshot to structured dictionary."""
        return {
            "transaction_id": self.id,
            "name": self.name,
            "description": self.description,
            "state": self.state.value
            if isinstance(self.state, TransactionState)
            else str(self.state),
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "strict": self.strict,
            "auto_rollback_on_error": self.auto_rollback_on_error,
            "mutations_count": len(self.mutations),
            "mutations": [asdict(m) for m in self.mutations],
            "affected_resources": self.affected_resources(),
            "warnings": list(self.warnings),
            "is_clean_reversible": not self.has_unreversible_actions,
        }


def _get_r2db_path() -> Path:
    from reversecore_mcp.tools.radare2 import r2_db

    return Path(r2_db._current_db_path()).resolve()


def _get_memory_db_path() -> Path:
    from reversecore_mcp.core import memory

    # The running store knows the configured path; the default applies otherwise.
    store = memory._memory_store
    path = store.db_path if store is not None else memory.DEFAULT_MEMORY_DB_PATH
    return Path(path).expanduser().resolve()


def _get_report_tools() -> Any | None:
    """Return the report tools instance that the MCP tools and dashboard use."""
    try:
        from reversecore_mcp.tools.report.report_mcp_tools import get_report_tools

        return get_report_tools()
    except Exception as exc:
        logger.warning("Report sessions are unavailable to transactions: %s", exc)
        return None


def _capture_report_state() -> ReportState | None:
    tools = _get_report_tools()
    if tools is None:
        return None
    return ReportState(
        sessions=copy.deepcopy(tools.sessions),
        current_session_id=tools.current_session_id,
        session_owners=dict(tools.session_owners),
        current_sessions_by_owner=dict(tools.current_sessions_by_owner),
        last_ended_session_id=tools.last_ended_session_id,
        last_ended_by_owner=dict(tools.last_ended_by_owner),
    )


def _restore_report_state(state: ReportState) -> None:
    """Restore report sessions in place, so existing references see the result."""
    tools = _get_report_tools()
    if tools is None:
        raise TransactionRestoreError("Could not restore report sessions: they are unavailable")
    tools.sessions.clear()
    tools.sessions.update(copy.deepcopy(state.sessions))
    tools.current_session_id = state.current_session_id
    tools.session_owners.clear()
    tools.session_owners.update(state.session_owners)
    tools.current_sessions_by_owner.clear()
    tools.current_sessions_by_owner.update(state.current_sessions_by_owner)
    tools.last_ended_session_id = state.last_ended_session_id
    tools.last_ended_by_owner.clear()
    tools.last_ended_by_owner.update(state.last_ended_by_owner)


def _copy_database(source: Path, target: Path) -> None:
    """Copy a database with the online backup API, waiting a bounded time for locks.

    ``Connection.backup`` retries a busy or locked database forever, whatever the
    connection timeout is, so the deadline is enforced between its attempts. An
    abandoned copy leaves the target as it was.

    Args:
        source: Database to read.
        target: Database to overwrite.

    Raises:
        sqlite3.Error: If the copy fails or either database stays locked.
    """
    deadline = time.monotonic() + _SQLITE_LOCK_TIMEOUT_SECONDS

    def give_up_when_overdue(status: int, _remaining: int, _total: int) -> None:
        if status != _SQLITE_DONE and time.monotonic() >= deadline:
            raise sqlite3.OperationalError(
                "database is still locked by another connection or process "
                f"after {_SQLITE_LOCK_TIMEOUT_SECONDS:g}s"
            )

    src = sqlite3.connect(str(source), timeout=_SQLITE_RETRY_SECONDS)
    try:
        dst = sqlite3.connect(str(target), timeout=_SQLITE_RETRY_SECONDS)
        try:
            src.backup(dst, progress=give_up_when_overdue, sleep=_SQLITE_RETRY_SECONDS)
        finally:
            dst.close()
    finally:
        src.close()


def _checkpoint_sqlite_file(source_path: Path, target_path: Path) -> bool:
    """Back up a SQLite database with the online backup API.

    Args:
        source_path: Database to back up.
        target_path: Where to write the backup.

    Returns:
        False when there is no database to back up, True once it is backed up.

    Raises:
        TransactionCheckpointError: If the database exists but cannot be backed up.
    """
    try:
        if not source_path.exists():
            return False
        target_path.parent.mkdir(parents=True, exist_ok=True)
        _copy_database(source_path, target_path)
    except (OSError, sqlite3.Error) as exc:
        raise TransactionCheckpointError(f"Could not back up {source_path}: {exc}") from exc
    return True


def _restore_sqlite_file(
    source_backup: Path | None, target_path: Path, existed_before: bool
) -> None:
    """Restore a database from its backup, or remove it if it did not exist before.

    Args:
        source_backup: Backup taken at the checkpoint.
        target_path: Live database.
        existed_before: Whether the database existed at the checkpoint.

    Raises:
        TransactionRestoreError: If the database could not be restored. A database
            that existed at the checkpoint is never deleted.
    """
    try:
        if existed_before:
            if source_backup is None or not source_backup.exists():
                raise TransactionRestoreError(
                    f"Could not restore {target_path}: its checkpoint is missing"
                )
            target_path.parent.mkdir(parents=True, exist_ok=True)
            _copy_database(source_backup, target_path)
        else:
            for suffix in ("", "-wal", "-shm"):
                target_path.with_name(target_path.name + suffix).unlink(missing_ok=True)
    except (OSError, sqlite3.Error) as exc:
        raise TransactionRestoreError(f"Could not restore {target_path}: {exc}") from exc

    try:
        from reversecore_mcp.tools.radare2 import r2_db

        # The restored schema may be older, so let it be initialised again.
        r2_db._initialized_db_paths.discard(str(target_path))
    except Exception as exc:
        logger.debug("Could not reset the annotation database cache: %s", exc)


def _restore_state(
    r2db: tuple[Path | None, bool] | None,
    memory_db: tuple[Path | None, bool] | None,
    report: ReportState | None,
) -> None:
    """Restore each checkpointed resource, attempting all of them before failing.

    Args:
        r2db: Annotation database backup and whether it existed, or None to skip.
        memory_db: Memory database backup and whether it existed, or None to skip.
        report: Report sessions checkpoint, or None to skip.

    Raises:
        TransactionRestoreError: Listing every resource that could not be restored.
    """
    errors: list[str] = []
    for checkpoint, locate in ((r2db, _get_r2db_path), (memory_db, _get_memory_db_path)):
        if checkpoint is not None:
            try:
                _restore_sqlite_file(checkpoint[0], locate(), checkpoint[1])
            except TransactionRestoreError as exc:
                errors.append(str(exc))
    if report is not None:
        try:
            _restore_report_state(report)
        except TransactionRestoreError as exc:
            errors.append(str(exc))
    if errors:
        raise TransactionRestoreError("; ".join(errors))


def _database_fingerprint(path: Path | None) -> dict[str, str]:
    """Return a digest of the rows in each table; an absent database is empty.

    Search indexes and caches are derived data and are left out, as are empty
    tables, so that creating a schema does not count as a change.

    Raises:
        TransactionRestoreError: If the database stays locked, so nothing can be
            said about what restoring over it would discard.
    """
    if path is None or not path.exists():
        return {}
    try:
        conn = sqlite3.connect(str(path), timeout=_SQLITE_LOCK_TIMEOUT_SECONDS)
        try:
            tables = conn.execute(
                "SELECT name, sql FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
            virtual = [
                name
                for name, sql in tables
                if (sql or "").lstrip().upper().startswith("CREATE VIRTUAL TABLE")
            ]
            derived = tuple(f"{name}_" for name in virtual)
            digests: dict[str, str] = {}
            for name, _ in tables:
                if (
                    name in virtual
                    or name in _UNTRACKED_TABLES
                    or name.startswith(("sqlite_", *derived))
                ):
                    continue
                quoted = name.replace('"', '""')
                rows = sorted(repr(row) for row in conn.execute(f'SELECT * FROM "{quoted}"'))  # nosec B608
                if rows:
                    joined = "\n".join(rows).encode("utf-8", errors="backslashreplace")
                    digests[name] = hashlib.sha256(joined).hexdigest()
            return digests
        finally:
            conn.close()
    except sqlite3.Error as exc:
        if isinstance(exc, sqlite3.OperationalError) and "locked" in str(exc):
            raise TransactionRestoreError(
                f"Could not read {path}: {exc} by another connection or process. "
                "Nothing was changed; try again once it is released."
            ) from exc
        # An unreadable database never matches a checkpoint.
        return {"<unreadable>": str(exc)}


def _state_fingerprint(
    r2db: Path | None, memory_db: Path | None, report_sessions: dict[str, Any] | None
) -> dict[str, Any]:
    return {
        "database:r2db": _database_fingerprint(r2db),
        "database:memory": _database_fingerprint(memory_db),
        "session:report_sessions": report_sessions,
    }


def _checkpoint_fingerprint(tx: TransactionSnapshot, *, after_commit: bool) -> dict[str, Any]:
    """Describe the state a transaction recorded before it began or after it committed."""
    report = tx.post_commit_report if after_commit else tx.report_backup
    return _state_fingerprint(
        tx.post_commit_r2db_backup if after_commit else tx.r2db_backup,
        tx.post_commit_memory_backup if after_commit else tx.memory_backup,
        None if report is None else report.sessions,
    )


def _find_overwritten(steps: list[TransactionSnapshot], *, redoing: bool) -> list[list[str]]:
    """List, for each undo or redo step, the resources holding changes it would discard.

    Args:
        steps: Transactions in the order they will be applied.
        redoing: True for redo, False for undo.

    Returns:
        One list of resource names per step.
    """
    tools = _get_report_tools()
    current = _state_fingerprint(
        _get_r2db_path(), _get_memory_db_path(), None if tools is None else tools.sessions
    )
    overwritten: list[list[str]] = []
    for tx in steps:
        assumed = _checkpoint_fingerprint(tx, after_commit=not redoing)
        overwritten.append(
            sorted(
                name
                for name, value in assumed.items()
                if value is not None and current[name] is not None and current[name] != value
            )
        )
        current = _checkpoint_fingerprint(tx, after_commit=redoing)
    return overwritten


def _conflict_error(
    action: str, steps: list[TransactionSnapshot], overwritten: list[list[str]]
) -> TransactionConflictError:
    details = "; ".join(
        f"{tx.id}: {', '.join(names)}"
        for tx, names in zip(steps, overwritten, strict=True)
        if names
    )
    return TransactionConflictError(
        f"Cannot {action}: it would discard changes made after the checkpoint ({details}). "
        "Nothing was changed. Pass force=true to restore the checkpoint and lose them."
    )


class TransactionManager:
    """Manages active transactions, state checkpoints, rollback, and undo/redo history."""

    _instance: TransactionManager | None = None
    _init_lock = threading.Lock()

    def __new__(cls) -> TransactionManager:
        if cls._instance is None:
            with cls._init_lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
        return cls._instance

    def __init__(self) -> None:
        if getattr(self, "_initialized", False):
            return
        self._lock = threading.RLock()
        self._active_transaction: TransactionSnapshot | None = None
        self._undo_stack: list[TransactionSnapshot] = []
        self._redo_stack: list[TransactionSnapshot] = []
        self._max_history: int = 20
        self._base_storage_dir: Path = Path(tempfile.gettempdir()) / "reversecore_tx"
        self._base_storage_dir.mkdir(parents=True, exist_ok=True)
        self._audit = AuditLogger()
        self._initialized = True

    @classmethod
    def reset_instance(cls) -> None:
        """Reset singleton state (primarily for isolated test executions)."""
        with cls._init_lock:
            if cls._instance is not None:
                with cls._instance._lock:
                    cls._instance._active_transaction = None
                    cls._instance._undo_stack.clear()
                    cls._instance._redo_stack.clear()
            cls._instance = None

    @property
    def active_transaction(self) -> TransactionSnapshot | None:
        """Return the currently active transaction, if any."""
        with self._lock:
            return self._active_transaction

    def has_active_transaction(self) -> bool:
        """Check whether a transaction is currently active."""
        with self._lock:
            return self._active_transaction is not None

    def begin(
        self,
        name: str | None = None,
        description: str | None = None,
        strict: bool = False,
        auto_rollback_on_error: bool = False,
    ) -> TransactionSnapshot:
        """Begin a new transaction and checkpoint current Reversecore state."""
        with self._lock:
            if self._active_transaction is not None:
                raise TransactionError(
                    f"A transaction is already active ({self._active_transaction.id}). "
                    "Commit or roll back before beginning a new transaction."
                )

            tx_id = f"tx_{uuid.uuid4().hex[:12]}"
            tx_name = name or tx_id
            tx_desc = (
                description or f"Transaction started at {datetime.now(timezone.utc).isoformat()}"
            )
            checkpoint_dir = self._base_storage_dir / tx_id
            checkpoint_dir.mkdir(parents=True, exist_ok=True)

            r2db_backup = checkpoint_dir / "r2db.sqlite"
            mem_backup = checkpoint_dir / "memory.sqlite"
            try:
                r2db_existed = _checkpoint_sqlite_file(_get_r2db_path(), r2db_backup)
                mem_existed = _checkpoint_sqlite_file(_get_memory_db_path(), mem_backup)
                report_backup = _capture_report_state()
            except Exception:
                shutil.rmtree(checkpoint_dir, ignore_errors=True)
                raise

            now_iso = datetime.now(timezone.utc).isoformat()
            tx = TransactionSnapshot(
                id=tx_id,
                name=tx_name,
                description=tx_desc,
                state=TransactionState.ACTIVE,
                started_at=now_iso,
                strict=strict,
                auto_rollback_on_error=auto_rollback_on_error,
                checkpoint_dir=checkpoint_dir,
                r2db_backup=r2db_backup if r2db_existed else None,
                r2db_existed=r2db_existed,
                memory_backup=mem_backup if mem_existed else None,
                memory_existed=mem_existed,
                report_backup=report_backup,
            )

            self._active_transaction = tx
            try:
                self._audit.log_event(
                    action=AuditAction.TRANSACTION_BEGIN,
                    resource=tx_id,
                    status="SUCCESS",
                    details={
                        "name": tx_name,
                        "strict": strict,
                        "auto_rollback": auto_rollback_on_error,
                    },
                )
            except Exception as exc:
                logger.debug(f"Audit log error during transaction.begin: {exc}")

            logger.info(f"Started transaction {tx_id} ({tx_name})")
            return tx

    def commit(self, tx_id: str | None = None) -> TransactionSnapshot:
        """Commit the active transaction and push to the undo history."""
        with self._lock:
            if self._active_transaction is None:
                raise NoActiveTransactionError("No active transaction to commit.")

            tx = self._active_transaction
            if tx_id is not None and tx.id != tx_id:
                raise TransactionError(
                    f"Transaction ID mismatch: active is {tx.id}, requested {tx_id}."
                )

            tx.state = TransactionState.COMMITTED
            tx.ended_at = datetime.now(timezone.utc).isoformat()

            # Take post-commit snapshot for redo support
            if tx.checkpoint_dir:
                try:
                    post_r2db = tx.checkpoint_dir / "post_r2db.sqlite"
                    if _checkpoint_sqlite_file(_get_r2db_path(), post_r2db):
                        tx.post_commit_r2db_backup = post_r2db

                    post_mem = tx.checkpoint_dir / "post_memory.sqlite"
                    if _checkpoint_sqlite_file(_get_memory_db_path(), post_mem):
                        tx.post_commit_memory_backup = post_mem
                except TransactionCheckpointError as exc:
                    tx.post_snapshot_error = str(exc)
                    tx.warnings.append(
                        "The state after this commit could not be checkpointed, so it cannot "
                        f"be redone and undoing it requires force=true: {exc}"
                    )
                tx.post_commit_report = _capture_report_state()

            # Push to undo stack
            self._undo_stack.append(tx)
            if len(self._undo_stack) > self._max_history:
                oldest = self._undo_stack.pop(0)
                if oldest.checkpoint_dir and oldest.checkpoint_dir.exists():
                    shutil.rmtree(oldest.checkpoint_dir, ignore_errors=True)

            # Redo stack is cleared on new commit
            self._redo_stack.clear()
            self._active_transaction = None

            try:
                self._audit.log_event(
                    action=AuditAction.TRANSACTION_COMMIT,
                    resource=tx.id,
                    status="SUCCESS",
                    details={
                        "mutations_count": len(tx.mutations),
                        "affected_resources": tx.affected_resources(),
                        "has_unreversible_actions": tx.has_unreversible_actions,
                    },
                )
            except Exception as exc:
                logger.debug(f"Audit log error during transaction.commit: {exc}")

            logger.info(f"Committed transaction {tx.id} with {len(tx.mutations)} mutations.")
            return tx

    def rollback(self, tx_id: str | None = None, reason: str | None = None) -> TransactionSnapshot:
        """Roll back the active transaction and restore pre-transaction state."""
        with self._lock:
            if self._active_transaction is None:
                raise NoActiveTransactionError("No active transaction to roll back.")

            tx = self._active_transaction
            if tx_id is not None and tx.id != tx_id:
                raise TransactionError(
                    f"Transaction ID mismatch: active is {tx.id}, requested {tx_id}."
                )

            errors: list[str] = []
            try:
                _restore_state(
                    (tx.r2db_backup, tx.r2db_existed),
                    (tx.memory_backup, tx.memory_existed),
                    tx.report_backup,
                )
            except TransactionRestoreError as exc:
                errors.append(str(exc))

            # Restore workspace files
            for created_path_str in list(tx.workspace_files_created):
                created_path = Path(created_path_str)
                if created_path.exists():
                    try:
                        created_path.unlink(missing_ok=True)
                    except OSError as exc:
                        errors.append(f"Could not remove {created_path}: {exc}")

            for orig_path_str, backup_path_str in tx.workspace_files_modified.items():
                orig_path = Path(orig_path_str)
                try:
                    orig_path.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(backup_path_str, orig_path)
                except OSError as exc:
                    errors.append(f"Could not restore {orig_path}: {exc}")

            if errors:
                raise TransactionRestoreError(
                    f"Rollback of {tx.id} is incomplete and the transaction is still active: "
                    + "; ".join(errors)
                )

            tx.state = TransactionState.ROLLED_BACK
            tx.ended_at = datetime.now(timezone.utc).isoformat()
            if reason:
                tx.warnings.append(f"Rollback reason: {reason}")

            self._active_transaction = None

            try:
                self._audit.log_event(
                    action=AuditAction.TRANSACTION_ROLLBACK,
                    resource=tx.id,
                    status="SUCCESS",
                    details={
                        "reason": reason or "explicit_rollback",
                        "affected_resources": tx.affected_resources(),
                    },
                )
            except Exception as exc:
                logger.debug(f"Audit log error during transaction.rollback: {exc}")

            logger.info(f"Rolled back transaction {tx.id}.")
            return tx

    def undo(self, steps: int = 1, force: bool = False) -> list[dict[str, Any]]:
        """Undo the last `steps` committed transactions.

        Undo restores whole-state checkpoints, so it is refused when that would
        discard changes made after a transaction was committed.

        Args:
            steps: Number of transactions to undo.
            force: Restore the checkpoints even though later changes are lost.

        Returns:
            The undone transactions, each listing the resources whose later
            changes were discarded.

        Raises:
            TransactionConflictError: If later changes would be lost and force is False.
            TransactionRestoreError: If a checkpoint could not be restored.
        """
        with self._lock:
            if self._active_transaction is not None:
                raise TransactionError(
                    "Cannot perform undo while a transaction is currently active."
                )
            if not self._undo_stack:
                raise TransactionError("Undo stack is empty; nothing to undo.")

            count = max(0, min(steps, len(self._undo_stack)))
            targets = self._undo_stack[len(self._undo_stack) - count :][::-1]
            if not force:
                for tx in targets:
                    if tx.post_snapshot_error:
                        raise TransactionConflictError(
                            f"Cannot undo {tx.id}: changes made since it was committed cannot "
                            f"be detected ({tx.post_snapshot_error}). Nothing was changed. "
                            "Pass force=true to restore its checkpoint anyway."
                        )
            overwritten = _find_overwritten(targets, redoing=False)
            if not force and any(overwritten):
                raise _conflict_error("undo", targets, overwritten)

            undone: list[dict[str, Any]] = []
            for tx, discarded in zip(targets, overwritten, strict=True):
                _restore_state(
                    (tx.r2db_backup, tx.r2db_existed),
                    (tx.memory_backup, tx.memory_existed),
                    tx.report_backup,
                )
                self._undo_stack.pop()
                tx.state = TransactionState.UNDONE
                redo_available = tx.post_snapshot_error is None
                if redo_available:
                    self._redo_stack.append(tx)
                undone.append(
                    {
                        **tx.to_dict(),
                        "discarded_changes": discarded,
                        "redo_available": redo_available,
                    }
                )

            return undone

    def redo(self, steps: int = 1, force: bool = False) -> list[dict[str, Any]]:
        """Redo the last `steps` undone transactions.

        Args:
            steps: Number of transactions to redo.
            force: Restore the checkpoints even though later changes are lost.

        Returns:
            The redone transactions, each listing the resources whose later
            changes were discarded.

        Raises:
            TransactionConflictError: If later changes would be lost and force is False.
            TransactionRestoreError: If a checkpoint could not be restored.
        """
        with self._lock:
            if self._active_transaction is not None:
                raise TransactionError(
                    "Cannot perform redo while a transaction is currently active."
                )
            if not self._redo_stack:
                raise TransactionError("Redo stack is empty; nothing to redo.")

            count = max(0, min(steps, len(self._redo_stack)))
            targets = self._redo_stack[len(self._redo_stack) - count :][::-1]
            overwritten = _find_overwritten(targets, redoing=True)
            if not force and any(overwritten):
                raise _conflict_error("redo", targets, overwritten)

            redone: list[dict[str, Any]] = []
            for tx, discarded in zip(targets, overwritten, strict=True):
                r2db = tx.post_commit_r2db_backup
                memory_db = tx.post_commit_memory_backup
                _restore_state(
                    None if r2db is None else (r2db, True),
                    None if memory_db is None else (memory_db, True),
                    tx.post_commit_report,
                )
                self._redo_stack.pop()
                tx.state = TransactionState.COMMITTED
                self._undo_stack.append(tx)
                redone.append({**tx.to_dict(), "discarded_changes": discarded})

            return redone

    def status(self, tx_id: str | None = None) -> dict[str, Any]:
        """Inspect the current transaction and undo/redo history."""
        with self._lock:
            active_info = None
            if self._active_transaction is not None:
                if tx_id is None or self._active_transaction.id == tx_id:
                    active_info = self._active_transaction.to_dict()

            return {
                "active_transaction": active_info,
                "has_active_transaction": self._active_transaction is not None,
                "undo_depth": len(self._undo_stack),
                "redo_depth": len(self._redo_stack),
                "supported_mutation_classes": [c.value for c in MutationClass],
                "recent_committed_transactions": [tx.to_dict() for tx in self._undo_stack[-5:]],
            }

    def record_mutation(
        self,
        mutation_class: MutationClass | str,
        resource: str,
        action: str,
        details: dict[str, Any] | None = None,
        reversible: bool = True,
    ) -> None:
        """Record a mutation within the active transaction (no-op if no active transaction)."""
        with self._lock:
            if self._active_transaction is None:
                return

            m_class = (
                mutation_class.value
                if isinstance(mutation_class, MutationClass)
                else str(mutation_class)
            )
            now_iso = datetime.now(timezone.utc).isoformat()

            if not reversible:
                if self._active_transaction.strict:
                    tx_id = self._active_transaction.id
                    if self._active_transaction.auto_rollback_on_error:
                        self.rollback(
                            tx_id,
                            reason=f"Strict transaction rejected non-reversible action {action} on {resource}",
                        )
                    raise NonReversibleOperationError(
                        f"Operation '{action}' on resource '{resource}' is non-reversible, "
                        f"and transaction '{tx_id}' was started in strict mode."
                    )
                self._active_transaction.has_unreversible_actions = True
                warning_msg = (
                    f"Non-reversible action '{action}' on '{resource}' performed. "
                    "External side effects cannot be guaranteed to roll back."
                )
                if warning_msg not in self._active_transaction.warnings:
                    self._active_transaction.warnings.append(warning_msg)

            self._active_transaction.mutations.append(
                MutationRecord(
                    mutation_class=m_class,
                    resource=resource,
                    action=action,
                    reversible=reversible,
                    timestamp=now_iso,
                    details=details or {},
                )
            )

    def record_workspace_file_created(self, file_path: str | Path) -> None:
        """Track a created workspace artifact for automatic deletion on rollback."""
        with self._lock:
            if self._active_transaction is None:
                return
            p = str(Path(file_path).resolve())
            self._active_transaction.workspace_files_created.add(p)
            self.record_mutation(
                MutationClass.WORKSPACE_ARTIFACT,
                resource=f"file:{p}",
                action="create_file",
                reversible=True,
            )

    def record_workspace_file_modified(self, file_path: str | Path) -> None:
        """Track a modified workspace artifact by snapshotting its pre-modification state."""
        with self._lock:
            if self._active_transaction is None:
                return
            p = Path(file_path).resolve()
            p_str = str(p)
            if p_str in self._active_transaction.workspace_files_modified:
                return
            if p.exists() and self._active_transaction.checkpoint_dir:
                backup_name = (
                    f"mod_{len(self._active_transaction.workspace_files_modified)}_{p.name}"
                )
                backup_path = self._active_transaction.checkpoint_dir / backup_name
                shutil.copy2(p, backup_path)
                self._active_transaction.workspace_files_modified[p_str] = str(backup_path)
                self.record_mutation(
                    MutationClass.WORKSPACE_ARTIFACT,
                    resource=f"file:{p_str}",
                    action="modify_file",
                    reversible=True,
                )


def get_transaction_manager() -> TransactionManager:
    """Return the global TransactionManager instance."""
    return TransactionManager()


__all__ = [
    "MutationClass",
    "MutationRecord",
    "ReportState",
    "TransactionCheckpointError",
    "TransactionConflictError",
    "TransactionManager",
    "TransactionRestoreError",
    "TransactionSnapshot",
    "TransactionState",
    "get_transaction_manager",
]
