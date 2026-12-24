"""
SQLite-based persistence layer for r2 annotations.

Replaces Ghidra's project database (structures, bookmarks, data types) with a
lightweight SQLite file stored at ``R2GHIDRA_DB_PATH`` (default: ``.r2db`` in
the configured workspace).

The database is keyed on the SHA-256 hash of the binary file, so annotations
survive binary renames and workspace reorganisation.

Available tools (MCP-registered):
    r2_list_structures   — List saved struct definitions for a binary
    r2_get_structure     — Retrieve a single struct by name
    r2_create_structure  — Save a new struct definition
    r2_list_types        — List custom type definitions
    r2_list_bookmarks    — List saved bookmarks / comments
    r2_add_bookmark      — Add an annotated bookmark at an address
    r2_read_memory       — Read raw bytes from a binary at an address
"""

import asyncio
import contextlib
import hashlib
import os
import sqlite3
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast

from reversecore_mcp.core import json_utils as json
from reversecore_mcp.core.config import get_config
from reversecore_mcp.core.decorators import log_execution
from reversecore_mcp.core.error_handling import handle_tool_errors
from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.metrics import track_metrics
from reversecore_mcp.core.r2_helpers import execute_r2_command as _execute_r2_command
from reversecore_mcp.core.r2_helpers import (
    is_literal_address,
    mapped_size,
    maps_commands,
    seek_commands,
    split_maps_output,
    split_seek_output,
    symbol_not_found,
    unmapped_address,
)
from reversecore_mcp.core.result import (
    PaginationMeta,
    ToolError,
    ToolResult,
    ToolSuccess,
    failure,
    success,
)
from reversecore_mcp.core.security import validate_file_path

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# DB helpers
# ---------------------------------------------------------------------------


class _DefaultDbPath(os.PathLike[str]):
    """Annotation DB location, resolved each time it is used as a path."""

    def __fspath__(self) -> str:
        return os.environ.get("R2GHIDRA_DB_PATH") or str(get_config().workspace / ".r2db")


# Used when R2GHIDRA_DB_PATH is unset; any path may be assigned instead.
_DB_PATH: os.PathLike[str] = _DefaultDbPath()
MAX_ANNOTATION_PAGE_SIZE = 500
_MAX_SQLITE_INTEGER = (1 << 63) - 1

_DDL = """
CREATE TABLE IF NOT EXISTS structures (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    binary_hash TEXT NOT NULL,
    name        TEXT NOT NULL,
    fields_json TEXT NOT NULL DEFAULT '[]',
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(binary_hash, name)
);
CREATE TABLE IF NOT EXISTS bookmarks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    binary_hash TEXT NOT NULL,
    address     TEXT NOT NULL,
    comment     TEXT NOT NULL DEFAULT '',
    category    TEXT NOT NULL DEFAULT 'note',
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(binary_hash, address)
);
CREATE TABLE IF NOT EXISTS types (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    binary_hash TEXT NOT NULL,
    name        TEXT NOT NULL,
    definition  TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(binary_hash, name)
);
CREATE TABLE IF NOT EXISTS analysis_cache (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    binary_hash TEXT NOT NULL,
    tool_name   TEXT NOT NULL,
    cache_key   TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at  REAL NOT NULL,
    expires_at  REAL,
    UNIQUE(binary_hash, cache_key)
);
CREATE TABLE IF NOT EXISTS annotation_transfers (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    source_binary_hash  TEXT NOT NULL,
    target_binary_hash  TEXT NOT NULL,
    source_function     TEXT NOT NULL,
    target_function     TEXT NOT NULL,
    source_address      TEXT NOT NULL,
    target_address      TEXT NOT NULL,
    item_type           TEXT NOT NULL,
    name                TEXT NOT NULL DEFAULT '',
    content_json        TEXT NOT NULL,
    match_state         TEXT NOT NULL,
    confidence          REAL NOT NULL,
    status              TEXT NOT NULL DEFAULT 'suggested',
    source_provenance   TEXT NOT NULL DEFAULT '{}',
    created_at          TEXT NOT NULL DEFAULT (datetime('now'))
);
"""


_db_init_lock = threading.Lock()
_initialized_db_paths: set[str] = set()


def _validate_annotation_pagination(limit: int, offset: int) -> ToolError | None:
    """Return a validation error when an annotation-list page is out of bounds."""
    if (
        not isinstance(limit, int)
        or isinstance(limit, bool)
        or not 1 <= limit <= MAX_ANNOTATION_PAGE_SIZE
    ):
        return failure(
            "VALIDATION_ERROR",
            f"limit must be an integer between 1 and {MAX_ANNOTATION_PAGE_SIZE}.",
        )
    if (
        not isinstance(offset, int)
        or isinstance(offset, bool)
        or not 0 <= offset <= _MAX_SQLITE_INTEGER
    ):
        return failure(
            "VALIDATION_ERROR",
            f"offset must be an integer between 0 and {_MAX_SQLITE_INTEGER}.",
        )
    return None


def _annotation_pagination(
    offset: int, limit: int, total_items: int, item_count: int
) -> PaginationMeta:
    """Build offset-pagination metadata for an annotation-list response."""
    has_more = offset + item_count < total_items
    next_offset = offset + item_count if has_more else None
    return PaginationMeta(
        has_more=has_more,
        next_cursor=str(next_offset) if next_offset is not None else None,
        total_items=total_items,
        page=(offset // limit) + 1,
        page_size=limit,
        truncated=has_more,
    )


def _ensure_schema_initialized(db_path: Path) -> None:
    """Ensure DDL schema is executed once per database path."""
    path_key = str(db_path.resolve()) if db_path.exists() else str(db_path)
    if path_key in _initialized_db_paths:
        return

    with _db_init_lock:
        if path_key in _initialized_db_paths:
            return
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_path), timeout=30.0)
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA busy_timeout=30000;")
            conn.executescript(_DDL)
            conn.commit()
            _initialized_db_paths.add(path_key)
        finally:
            conn.close()


def _current_db_path() -> Path:
    env_path = os.environ.get("R2GHIDRA_DB_PATH")
    if env_path:
        return Path(env_path)
    return Path(_DB_PATH)


def _get_db_sync() -> sqlite3.Connection:
    """Open (and initialise) the SQLite annotation DB synchronously with WAL mode and busy timeout."""
    db_path = _current_db_path()
    _ensure_schema_initialized(db_path)
    db = sqlite3.connect(str(db_path), timeout=30.0)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL;")
    db.execute("PRAGMA synchronous=NORMAL;")
    db.execute("PRAGMA busy_timeout=30000;")
    return db


@contextlib.contextmanager
def _db_session() -> Iterator[sqlite3.Connection]:
    """Yield a connection that is committed (or rolled back) and then closed.

    ``with sqlite3.connect(...)`` only manages the transaction; it never closes the
    connection, which leaks the file handle and the WAL/SHM descriptors.
    """
    db = _get_db_sync()
    try:
        with db:
            yield db
    finally:
        db.close()


def _sha256(path: Path) -> str:
    """Return the SHA-256 hex digest of *path*."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# r2_list_structures
# ---------------------------------------------------------------------------


def _list_structures_sync(bh: str, limit: int, offset: int) -> tuple[list[dict], int]:
    with _db_session() as db:
        total_items = db.execute(
            "SELECT COUNT(*) FROM structures WHERE binary_hash=?", (bh,)
        ).fetchone()[0]
        cursor = db.execute(
            "SELECT name, fields_json, created_at FROM structures "
            "WHERE binary_hash=? ORDER BY name LIMIT ? OFFSET ?",
            (bh, limit, offset),
        )
        rows = cursor.fetchall()
        structures = [
            {
                "name": row["name"],
                "fields": json.loads(row["fields_json"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]
        return structures, total_items


@log_execution(tool_name="r2_list_structures")
@track_metrics("r2_list_structures")
@handle_tool_errors
async def r2_list_structures(
    file_path: str,
    offset: int = 0,
    limit: int = 50,
) -> ToolResult:
    """List all saved C struct definitions for a binary."""
    pagination_error = _validate_annotation_pagination(limit, offset)
    if pagination_error is not None:
        return pagination_error

    validated = validate_file_path(file_path)
    bh = _sha256(validated)

    structs, total_items = await asyncio.to_thread(_list_structures_sync, bh, limit, offset)
    return success(
        {"structures": structs, "count": len(structs)},
        pagination=_annotation_pagination(offset, limit, total_items, len(structs)),
    )


# ---------------------------------------------------------------------------
# r2_get_structure
# ---------------------------------------------------------------------------


def _get_structure_sync(bh: str, name: str) -> dict | None:
    with _db_session() as db:
        cursor = db.execute(
            "SELECT name, fields_json, created_at FROM structures WHERE binary_hash=? AND name=?",
            (bh, name),
        )
        row = cursor.fetchone()
        if row is None:
            return None
        return {
            "name": row["name"],
            "fields": json.loads(row["fields_json"]),
            "created_at": row["created_at"],
        }


@log_execution(tool_name="r2_get_structure")
@track_metrics("r2_get_structure")
@handle_tool_errors
async def r2_get_structure(
    file_path: str,
    name: str,
) -> ToolResult:
    """Retrieve a single saved struct definition by name."""
    validated = validate_file_path(file_path)
    bh = _sha256(validated)

    struct_data = await asyncio.to_thread(_get_structure_sync, bh, name)
    if struct_data is None:
        return failure("NOT_FOUND", f"Structure '{name}' not found for this binary.")

    return success(struct_data)


# ---------------------------------------------------------------------------
# r2_create_structure
# ---------------------------------------------------------------------------


def _create_structure_sync(bh: str, name: str, fields_json: str) -> None:
    with _db_session() as db:
        db.execute(
            "INSERT INTO structures(binary_hash, name, fields_json) VALUES(?,?,?) "
            "ON CONFLICT(binary_hash, name) DO UPDATE SET fields_json=excluded.fields_json",
            (bh, name, fields_json),
        )
        db.commit()


@log_execution(tool_name="r2_create_structure")
@track_metrics("r2_create_structure")
@handle_tool_errors
async def r2_create_structure(
    file_path: str,
    name: str,
    fields: list[dict] | Any,
) -> ToolResult:
    """Save (or replace) a C struct definition in the annotation DB."""
    if not name or not name.isidentifier():
        return failure("VALIDATION_ERROR", "Struct name must be a valid C identifier.")
    if not isinstance(fields, list):
        return failure("VALIDATION_ERROR", "fields must be a list of dicts.")

    validated = validate_file_path(file_path)
    bh = _sha256(validated)
    fields_json = json.dumps(fields)

    await asyncio.to_thread(_create_structure_sync, bh, name, fields_json)
    try:
        from reversecore_mcp.core.transaction import (
            MutationClass,
            get_transaction_manager,
        )

        get_transaction_manager().record_mutation(
            MutationClass.ANNOTATION,
            resource=f"structure:{name}",
            action="r2_create_structure",
            details={
                "file_path": str(validated),
                "name": name,
                "field_count": len(fields),
            },
            reversible=True,
        )
    except Exception as exc:
        logger.debug(f"Transaction recording encountered: {exc}")

    return success({"created": name, "field_count": len(fields)})


# ---------------------------------------------------------------------------
# r2_list_types
# ---------------------------------------------------------------------------


def _list_types_sync(bh: str, limit: int, offset: int) -> tuple[list[dict], int]:
    with _db_session() as db:
        total_items = db.execute(
            "SELECT COUNT(*) FROM types WHERE binary_hash=?", (bh,)
        ).fetchone()[0]
        cursor = db.execute(
            "SELECT name, definition, created_at FROM types "
            "WHERE binary_hash=? ORDER BY name LIMIT ? OFFSET ?",
            (bh, limit, offset),
        )
        rows = cursor.fetchall()
        types = [
            {
                "name": row["name"],
                "definition": row["definition"],
                "source": "user",
                "created_at": row["created_at"],
            }
            for row in rows
        ]
        return types, total_items


@log_execution(tool_name="r2_list_types")
@track_metrics("r2_list_types")
@handle_tool_errors
async def r2_list_types(
    file_path: str,
    offset: int = 0,
    limit: int = 100,
) -> ToolResult:
    """List all custom type definitions saved for a binary."""
    pagination_error = _validate_annotation_pagination(limit, offset)
    if pagination_error is not None:
        return pagination_error

    validated = validate_file_path(file_path)
    bh = _sha256(validated)

    db_types, db_total = await asyncio.to_thread(_list_types_sync, bh, limit, offset)

    # r2 native types
    r2_output, _ = await _execute_r2_command(
        validated, ["tj"], analysis_level="aaa", max_output_size=1_000_000
    )
    r2_types: list[dict] = []
    try:
        parsed = json.loads(r2_output.strip())
        if isinstance(parsed, list):
            for t in parsed:
                if isinstance(t, dict):
                    r2_types.append(
                        {
                            "name": t.get("type", ""),
                            "definition": t.get("typestr", ""),
                            "source": "r2",
                        }
                    )
    except (json.JSONDecodeError, ValueError):
        pass

    r2_types.sort(
        key=lambda item: (
            str(item.get("name", "")).casefold(),
            str(item.get("name", "")),
            str(item.get("definition", "")),
        )
    )
    r2_offset = 0 if offset < db_total else offset - db_total
    remaining = max(0, limit - len(db_types))
    page_types = db_types + r2_types[r2_offset : r2_offset + remaining]
    total_items = db_total + len(r2_types)
    return success(
        {"types": page_types, "count": len(page_types)},
        pagination=_annotation_pagination(offset, limit, total_items, len(page_types)),
    )


# ---------------------------------------------------------------------------
# r2_list_bookmarks
# ---------------------------------------------------------------------------


def _list_bookmarks_sync(
    bh: str, category: str | None, limit: int, offset: int
) -> tuple[list[dict], int]:
    with _db_session() as db:
        if category:
            total_items = db.execute(
                "SELECT COUNT(*) FROM bookmarks WHERE binary_hash=? AND category=?",
                (bh, category),
            ).fetchone()[0]
            cursor = db.execute(
                "SELECT address, comment, category, created_at FROM bookmarks "
                "WHERE binary_hash=? AND category=? ORDER BY address LIMIT ? OFFSET ?",
                (bh, category, limit, offset),
            )
        else:
            total_items = db.execute(
                "SELECT COUNT(*) FROM bookmarks WHERE binary_hash=?", (bh,)
            ).fetchone()[0]
            cursor = db.execute(
                "SELECT address, comment, category, created_at FROM bookmarks "
                "WHERE binary_hash=? ORDER BY address LIMIT ? OFFSET ?",
                (bh, limit, offset),
            )
        rows = cursor.fetchall()
        bookmarks = [
            {
                "address": row["address"],
                "comment": row["comment"],
                "category": row["category"],
                "created_at": row["created_at"],
            }
            for row in rows
        ]
        return bookmarks, total_items


@log_execution(tool_name="r2_list_bookmarks")
@track_metrics("r2_list_bookmarks")
@handle_tool_errors
async def r2_list_bookmarks(
    file_path: str,
    category: str | None = None,
    offset: int = 0,
    limit: int = 100,
) -> ToolResult:
    """List all saved bookmarks / address annotations for a binary."""
    pagination_error = _validate_annotation_pagination(limit, offset)
    if pagination_error is not None:
        return pagination_error

    validated = validate_file_path(file_path)
    bh = _sha256(validated)

    bookmarks, total_items = await asyncio.to_thread(
        _list_bookmarks_sync, bh, category, limit, offset
    )
    return success(
        {"bookmarks": bookmarks, "count": len(bookmarks)},
        pagination=_annotation_pagination(offset, limit, total_items, len(bookmarks)),
    )


# ---------------------------------------------------------------------------
# r2_add_bookmark
# ---------------------------------------------------------------------------


def _add_bookmark_sync(bh: str, address: str, comment: str, category: str) -> None:
    with _db_session() as db:
        db.execute(
            "INSERT INTO bookmarks(binary_hash, address, comment, category) VALUES(?,?,?,?) "
            "ON CONFLICT(binary_hash, address) DO UPDATE SET comment=excluded.comment, category=excluded.category",
            (bh, address, comment, category),
        )
        db.commit()


@log_execution(tool_name="r2_add_bookmark")
@track_metrics("r2_add_bookmark")
@handle_tool_errors
async def r2_add_bookmark(
    file_path: str,
    address: str,
    comment: str,
    category: str = "note",
) -> ToolResult:
    """Add (or update) an annotated bookmark at a binary address."""
    from reversecore_mcp.core.exceptions import ValidationError
    from reversecore_mcp.core.validators import validate_address_format

    try:
        validate_address_format(address, "address")
    except ValidationError as exc:
        return failure("VALIDATION_ERROR", str(exc))

    if not comment:
        return failure("VALIDATION_ERROR", "comment must not be empty.")

    validated = validate_file_path(file_path)
    bh = _sha256(validated)

    await asyncio.to_thread(_add_bookmark_sync, bh, address, comment, category)
    try:
        from reversecore_mcp.core.transaction import (
            MutationClass,
            get_transaction_manager,
        )

        get_transaction_manager().record_mutation(
            MutationClass.ANNOTATION,
            resource=f"bookmark:{address}",
            action="r2_add_bookmark",
            details={
                "file_path": str(validated),
                "address": address,
                "category": category,
            },
            reversible=True,
        )
    except Exception as exc:
        logger.debug(f"Transaction recording encountered: {exc}")

    return success(
        {
            "address": address,
            "comment": comment,
            "category": category,
            "saved": True,
        }
    )


# ---------------------------------------------------------------------------
# r2_read_memory
# ---------------------------------------------------------------------------


@log_execution(tool_name="r2_read_memory")
@track_metrics("r2_read_memory")
@handle_tool_errors
async def r2_read_memory(
    file_path: str,
    address: str,
    size: int = 64,
) -> ToolResult:
    """Read raw bytes from a binary at a given virtual address.

    Only mapped bytes are returned. A range that runs past a mapping is cut there
    and marked ``truncated``; an address that is not mapped is an error.
    """
    from reversecore_mcp.core.exceptions import ValidationError
    from reversecore_mcp.core.validators import validate_address_format

    try:
        validate_address_format(address, "address")
    except ValidationError as exc:
        return failure("VALIDATION_ERROR", str(exc))

    if not isinstance(size, int) or size < 1 or size > 4096:
        return failure("VALIDATION_ERROR", "size must be between 1 and 4096 bytes.")

    validated = validate_file_path(file_path)

    cmds = [
        *seek_commands(address),
        *maps_commands(),
        f"pxj {size}",  # hex dump as JSON byte array
        f"px {size}",  # human-readable hex dump
    ]
    # Names such as fcn.* exist only after the full analysis other tools run
    output, _ = await _execute_r2_command(
        validated,
        cmds,
        analysis_level="aa" if is_literal_address(address) else "aaa",
        max_output_size=1_000_000,  # the map list grows with the number of sections
    )
    resolved, output = split_seek_output(output, address)
    if resolved is None:
        return symbol_not_found(address)
    listing, output = split_maps_output(output)
    mapped = mapped_size(listing, resolved, size)
    if not mapped:
        return unmapped_address(address, resolved)

    json_bytes: list[int] = []
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("["):
            try:
                json_bytes = json.loads(line)
                break
            except (json.JSONDecodeError, ValueError):
                pass

    if not json_bytes:
        return failure("READ_ERROR", f"radare2 returned no bytes for '{address}'.")

    # radare2 pads what is not mapped with 0xff, which is not the file's content
    json_bytes = json_bytes[:mapped]
    data: dict[str, Any] = {
        "address": address,
        "size": len(json_bytes),
        "bytes": " ".join(f"{b:02x}" for b in json_bytes),
        "json_bytes": json_bytes,
    }
    if mapped < size:
        data["requested_size"] = size
        data["truncated"] = True
    return success(data)


# ---------------------------------------------------------------------------
# analysis_cache (ToolResult caching)
# ---------------------------------------------------------------------------


def _get_cached_result_sync(bh: str, cache_key: str) -> dict | None:
    with _db_session() as db:
        cursor = db.execute(
            "SELECT result_json FROM analysis_cache "
            "WHERE binary_hash=? AND cache_key=? AND (expires_at IS NULL OR expires_at > ?)",
            (bh, cache_key, time.time()),
        )
        row = cursor.fetchone()
        if row:
            try:
                return cast(dict[Any, Any], json.loads(row["result_json"]))
            except json.JSONDecodeError:
                return None
        return None


def _set_cached_result_sync(
    bh: str, tool_name: str, cache_key: str, result_dict: dict, ttl: int | None = None
) -> None:
    now = time.time()
    expires_at = now + ttl if ttl else None

    with _db_session() as db:
        db.execute(
            """
            INSERT INTO analysis_cache (binary_hash, tool_name, cache_key, result_json, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(binary_hash, cache_key) DO UPDATE SET
                result_json=excluded.result_json,
                created_at=excluded.created_at,
                expires_at=excluded.expires_at
            """,
            (bh, tool_name, cache_key, json.dumps(result_dict), now, expires_at),
        )


async def get_cached_result(file_path: str, cache_key: str) -> ToolResult | None:
    """Retrieve a cached ToolResult if available and not expired."""
    try:
        bh = await asyncio.to_thread(_sha256, Path(file_path))
        result_dict = await asyncio.to_thread(_get_cached_result_sync, bh, cache_key)
        if result_dict:
            if result_dict.get("status") == "error":
                return ToolError(**result_dict)
            return ToolSuccess(**result_dict)
    except Exception as e:
        logger.warning(f"Cache read error: {e}")
    return None


async def set_cached_result(
    file_path: str,
    tool_name: str,
    cache_key: str,
    result: ToolResult,
    ttl: int | None = None,
) -> None:
    """Save a ToolResult to the cache."""
    try:
        if hasattr(result, "model_dump"):
            result_dict = result.model_dump()
        else:
            result_dict = dict(result)
        bh = await asyncio.to_thread(_sha256, Path(file_path))
        await asyncio.to_thread(_set_cached_result_sync, bh, tool_name, cache_key, result_dict, ttl)
    except Exception as e:
        logger.warning(f"Cache write error: {e}")


async def invalidate_cache(file_path: str) -> int:
    """Invalidate all cache entries for a given file."""

    def _invalidate(bh: str) -> int:
        with _db_session() as db:
            cursor = db.execute("DELETE FROM analysis_cache WHERE binary_hash=?", (bh,))
            return cursor.rowcount

    try:
        bh = await asyncio.to_thread(_sha256, Path(file_path))
        return await asyncio.to_thread(_invalidate, bh)
    except Exception:
        return 0


def purge_expired_cache() -> int:
    """Remove expired cache entries from the database (sync)."""
    try:
        with _db_session() as db:
            cursor = db.execute(
                "DELETE FROM analysis_cache WHERE expires_at IS NOT NULL AND expires_at <= ?",
                (time.time(),),
            )
            return cursor.rowcount
    except Exception:
        return 0


# ---------------------------------------------------------------------------
# Cross-binary annotation transfer persistence
# ---------------------------------------------------------------------------


def _apply_annotation_to_target_sync(db: sqlite3.Connection, item: dict[str, Any]) -> None:
    """Apply an active annotation directly to the target binary tables."""
    tgt_hash = item["target_binary_hash"]
    item_type = item["item_type"]
    content = item.get("content", {})
    if isinstance(content, str):
        try:
            content = json.loads(content)
        except Exception:
            content = {}

    if item_type == "bookmark" and item.get("target_address"):
        addr = item["target_address"]
        comment = content.get("comment", "")
        cat = content.get("category", "transferred")
        db.execute(
            """
            INSERT INTO bookmarks(binary_hash, address, comment, category) VALUES(?,?,?,?)
            ON CONFLICT(binary_hash, address) DO UPDATE SET comment=excluded.comment, category=excluded.category
            """,
            (tgt_hash, addr, comment, cat),
        )
    elif item_type == "structure" and item.get("name"):
        name = item["name"]
        fields = content.get("fields", [])
        fields_json = json.dumps(fields) if not isinstance(fields, str) else fields
        db.execute(
            """
            INSERT INTO structures(binary_hash, name, fields_json) VALUES(?,?,?)
            ON CONFLICT(binary_hash, name) DO UPDATE SET fields_json=excluded.fields_json
            """,
            (tgt_hash, name, fields_json),
        )
    elif item_type == "type" and item.get("name"):
        name = item["name"]
        defn = content.get("definition", "")
        db.execute(
            """
            INSERT INTO types(binary_hash, name, definition) VALUES(?,?,?)
            ON CONFLICT(binary_hash, name) DO UPDATE SET definition=excluded.definition
            """,
            (tgt_hash, name, defn),
        )


def save_transferred_annotations_sync(
    transfers: list[dict[str, Any]], auto_apply_exact: bool = False
) -> int:
    """Save transferred annotation records and optionally apply exact matches."""
    if not transfers:
        return 0

    with _db_session() as db:
        saved = 0
        for item in transfers:
            content_json = (
                json.dumps(item["content"])
                if isinstance(item.get("content"), (dict, list))
                else str(item.get("content", "{}"))
            )
            provenance_json = (
                json.dumps(item["source_provenance"])
                if isinstance(item.get("source_provenance"), (dict, list))
                else str(item.get("source_provenance", "{}"))
            )
            db.execute(
                """
                INSERT INTO annotation_transfers (
                    source_binary_hash, target_binary_hash, source_function,
                    target_function, source_address, target_address, item_type,
                    name, content_json, match_state, confidence, status,
                    source_provenance, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item["source_binary_hash"],
                    item["target_binary_hash"],
                    item["source_function"],
                    item["target_function"],
                    item["source_address"],
                    item["target_address"],
                    item["item_type"],
                    item.get("name", ""),
                    content_json,
                    item["match_state"],
                    float(item["confidence"]),
                    item["status"],
                    provenance_json,
                    item.get("created_at", ""),
                ),
            )
            saved += 1

            # Auto-apply exact matches if requested
            if auto_apply_exact and item.get("status") == "verified":
                _apply_annotation_to_target_sync(db, item)

        db.commit()
        return saved


def list_transferred_annotations_sync(
    target_hash: str, status: str | None = None, limit: int = 50, offset: int = 0
) -> tuple[list[dict[str, Any]], int]:
    """List transferred annotations for a target binary with pagination."""
    with _db_session() as db:
        if status:
            total = db.execute(
                "SELECT COUNT(*) FROM annotation_transfers WHERE target_binary_hash=? AND status=?",
                (target_hash, status),
            ).fetchone()[0]
            cursor = db.execute(
                """
                SELECT id, source_binary_hash, target_binary_hash, source_function,
                       target_function, source_address, target_address, item_type,
                       name, content_json, match_state, confidence, status,
                       source_provenance, created_at
                FROM annotation_transfers
                WHERE target_binary_hash=? AND status=?
                ORDER BY id LIMIT ? OFFSET ?
                """,
                (target_hash, status, limit, offset),
            )
        else:
            total = db.execute(
                "SELECT COUNT(*) FROM annotation_transfers WHERE target_binary_hash=?",
                (target_hash,),
            ).fetchone()[0]
            cursor = db.execute(
                """
                SELECT id, source_binary_hash, target_binary_hash, source_function,
                       target_function, source_address, target_address, item_type,
                       name, content_json, match_state, confidence, status,
                       source_provenance, created_at
                FROM annotation_transfers
                WHERE target_binary_hash=?
                ORDER BY id LIMIT ? OFFSET ?
                """,
                (target_hash, limit, offset),
            )
        rows = cursor.fetchall()
        results = []
        for r in rows:
            try:
                content = json.loads(r["content_json"])
            except Exception:
                content = r["content_json"]
            try:
                prov = json.loads(r["source_provenance"])
            except Exception:
                prov = r["source_provenance"]
            results.append(
                {
                    "id": r["id"],
                    "source_binary_hash": r["source_binary_hash"],
                    "target_binary_hash": r["target_binary_hash"],
                    "source_function": r["source_function"],
                    "target_function": r["target_function"],
                    "source_address": r["source_address"],
                    "target_address": r["target_address"],
                    "item_type": r["item_type"],
                    "name": r["name"],
                    "content": content,
                    "match_state": r["match_state"],
                    "confidence": r["confidence"],
                    "status": r["status"],
                    "source_provenance": prov,
                    "created_at": r["created_at"],
                }
            )
        return results, total


def apply_transferred_annotation_sync(
    transfer_id: int, verified: bool = True
) -> dict[str, Any] | None:
    """Accept or reject a suggested transferred annotation."""
    with _db_session() as db:
        row = db.execute(
            """
            SELECT id, source_binary_hash, target_binary_hash, source_function,
                   target_function, source_address, target_address, item_type,
                   name, content_json, match_state, confidence, status,
                   source_provenance, created_at
            FROM annotation_transfers WHERE id=?
            """,
            (transfer_id,),
        ).fetchone()
        if not row:
            return None

        new_status = "verified" if verified else "rejected"
        item = {
            "id": row["id"],
            "source_binary_hash": row["source_binary_hash"],
            "target_binary_hash": row["target_binary_hash"],
            "source_function": row["source_function"],
            "target_function": row["target_function"],
            "source_address": row["source_address"],
            "target_address": row["target_address"],
            "item_type": row["item_type"],
            "name": row["name"],
            "content": json.loads(row["content_json"]),
            "match_state": row["match_state"],
            "confidence": row["confidence"],
            "status": new_status,
            "source_provenance": json.loads(row["source_provenance"]),
            "created_at": row["created_at"],
        }

        db.execute(
            "UPDATE annotation_transfers SET status=? WHERE id=?",
            (new_status, transfer_id),
        )

        if verified:
            _apply_annotation_to_target_sync(db, item)

        db.commit()
        return item


def get_transferred_annotation_sync(transfer_id: int) -> dict[str, Any] | None:
    """Retrieve a single transferred annotation record by ID."""
    with _db_session() as db:
        row = db.execute(
            """
            SELECT id, source_binary_hash, target_binary_hash, source_function,
                   target_function, source_address, target_address, item_type,
                   name, content_json, match_state, confidence, status,
                   source_provenance, created_at
            FROM annotation_transfers WHERE id=?
            """,
            (transfer_id,),
        ).fetchone()
        if not row:
            return None
        return {
            "id": row["id"],
            "source_binary_hash": row["source_binary_hash"],
            "target_binary_hash": row["target_binary_hash"],
            "source_function": row["source_function"],
            "target_function": row["target_function"],
            "source_address": row["source_address"],
            "target_address": row["target_address"],
            "item_type": row["item_type"],
            "name": row["name"],
            "content": json.loads(row["content_json"]),
            "match_state": row["match_state"],
            "confidence": row["confidence"],
            "status": row["status"],
            "source_provenance": json.loads(row["source_provenance"]),
            "created_at": row["created_at"],
        }


# ---------------------------------------------------------------------------
# Analyst handoff bundle: bulk annotation export / conflict-safe import
# ---------------------------------------------------------------------------


def export_annotations_sync(bh: str) -> dict[str, list[dict[str, Any]]]:
    """Return every bookmark, structure and type stored for a binary hash.

    Args:
        bh: SHA-256 of the binary the annotations belong to.

    Returns:
        Dict with ``bookmarks``, ``structures`` and ``types`` lists (unpaginated).
    """
    with _db_session() as db:
        bookmarks = [
            {
                "address": r["address"],
                "comment": r["comment"],
                "category": r["category"],
                "created_at": r["created_at"],
            }
            for r in db.execute(
                "SELECT address, comment, category, created_at FROM bookmarks "
                "WHERE binary_hash=? ORDER BY address",
                (bh,),
            )
        ]
        structures = [
            {
                "name": r["name"],
                "fields": json.loads(r["fields_json"]),
                "created_at": r["created_at"],
            }
            for r in db.execute(
                "SELECT name, fields_json, created_at FROM structures "
                "WHERE binary_hash=? ORDER BY name",
                (bh,),
            )
        ]
        types = [
            {
                "name": r["name"],
                "definition": r["definition"],
                "created_at": r["created_at"],
            }
            for r in db.execute(
                "SELECT name, definition, created_at FROM types WHERE binary_hash=? ORDER BY name",
                (bh,),
            )
        ]
    return {"bookmarks": bookmarks, "structures": structures, "types": types}


def import_annotations_sync(
    bh: str,
    bookmarks: list[dict[str, Any]],
    structures: list[dict[str, Any]],
    types: list[dict[str, Any]],
) -> dict[str, Any]:
    """Import annotations for a binary hash without overwriting existing entries.

    Entries that already exist with identical content are counted as ``unchanged``.
    Entries that exist with *different* content are left untouched and reported as
    conflicts so the receiving analyst's own work is never silently replaced.

    Args:
        bh: SHA-256 the annotations are attached to.
        bookmarks: Bookmark dicts (``address``, ``comment``, ``category``).
        structures: Structure dicts (``name``, ``fields``).
        types: Type dicts (``name``, ``definition``).

    Returns:
        Dict with per-kind ``imported``/``unchanged`` counts and a ``conflicts`` list.
    """
    result: dict[str, Any] = {
        "bookmarks": {"imported": 0, "unchanged": 0},
        "structures": {"imported": 0, "unchanged": 0},
        "types": {"imported": 0, "unchanged": 0},
        "conflicts": [],
    }
    with _db_session() as db:
        for b in bookmarks:
            addr = str(b.get("address", ""))
            if not addr:
                continue
            comment = str(b.get("comment", ""))
            category = str(b.get("category", "note"))
            row = db.execute(
                "SELECT comment, category FROM bookmarks WHERE binary_hash=? AND address=?",
                (bh, addr),
            ).fetchone()
            if row is None:
                db.execute(
                    "INSERT INTO bookmarks(binary_hash, address, comment, category) "
                    "VALUES(?,?,?,?)",
                    (bh, addr, comment, category),
                )
                result["bookmarks"]["imported"] += 1
            elif row["comment"] == comment and row["category"] == category:
                result["bookmarks"]["unchanged"] += 1
            else:
                result["conflicts"].append(
                    {"kind": "bookmark", "key": addr, "kept": row["comment"], "incoming": comment}
                )
        for s in structures:
            name = str(s.get("name", ""))
            if not name:
                continue
            fields_json = json.dumps(s.get("fields", []))
            row = db.execute(
                "SELECT fields_json FROM structures WHERE binary_hash=? AND name=?",
                (bh, name),
            ).fetchone()
            if row is None:
                db.execute(
                    "INSERT INTO structures(binary_hash, name, fields_json) VALUES(?,?,?)",
                    (bh, name, fields_json),
                )
                result["structures"]["imported"] += 1
            elif json.loads(row["fields_json"]) == s.get("fields", []):
                result["structures"]["unchanged"] += 1
            else:
                result["conflicts"].append({"kind": "structure", "key": name})
        for t in types:
            name = str(t.get("name", ""))
            if not name:
                continue
            definition = str(t.get("definition", ""))
            row = db.execute(
                "SELECT definition FROM types WHERE binary_hash=? AND name=?",
                (bh, name),
            ).fetchone()
            if row is None:
                db.execute(
                    "INSERT INTO types(binary_hash, name, definition) VALUES(?,?,?)",
                    (bh, name, definition),
                )
                result["types"]["imported"] += 1
            elif row["definition"] == definition:
                result["types"]["unchanged"] += 1
            else:
                result["conflicts"].append({"kind": "type", "key": name})
        db.commit()
    return result
