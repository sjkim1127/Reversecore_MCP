"""
Web Dashboard for Reversecore MCP.

Provides a visual interface for binary analysis using FastAPI + Jinja2.

SECURITY NOTES:
- All user-provided data (filenames, binary strings) is auto-escaped by Jinja2
- Path traversal protection via validate_file_path()
- CSRF tokens required for state-changing operations
"""

import re
import secrets
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, cast

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markupsafe import Markup, escape
from starlette.concurrency import run_in_threadpool

from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.r2_helpers import r2_address

logger = get_logger(__name__)

# Setup paths
DASHBOARD_DIR = Path(__file__).parent
TEMPLATES_DIR = DASHBOARD_DIR / "templates"
STATIC_DIR = DASHBOARD_DIR / "static"

# Folder used by the HTTP upload endpoint, listed next to the workspace files
_UPLOADS_DIR_NAME = "uploads"
# How many indicators of each kind are copied into a generated report
_REPORT_IOCS_PER_KIND = 5
_HASH_KINDS = ("md5", "sha1", "sha256")

# Create router
router = APIRouter(prefix="/dashboard", tags=["dashboard"])

# Setup templates with auto-escaping enabled (default)
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

# CSRF token storage (in production, use Redis or database).
_CSRF_TOKEN_TTL_SECONDS = 60 * 60
_CSRF_TOKEN_MAX_SESSIONS = 10_000
_LEGACY_SESSION_ID = "default_session"
_csrf_tokens: OrderedDict[str, tuple[str, float]] = OrderedDict()


def _prune_csrf_tokens(now: float | None = None) -> None:
    """Remove expired tokens from the oldest end of the ordered token store."""
    current_time = time.monotonic() if now is None else now
    while _csrf_tokens:
        session_id, (_, expires_at) = next(iter(_csrf_tokens.items()))
        if expires_at > current_time:
            break
        _csrf_tokens.popitem(last=False)


def _resolve_csrf_session_id(request: Request) -> str:
    """Return an active server-issued session ID or mint a new one.

    Unknown IDs are not adopted from cookies. This also migrates clients that
    still carry the legacy shared ``default_session`` cookie.
    """
    now = time.monotonic()
    _prune_csrf_tokens(now)

    session_id = request.cookies.get("session_id")
    if session_id and session_id != _LEGACY_SESSION_ID and session_id in _csrf_tokens:
        return session_id

    return secrets.token_urlsafe(32)


def _generate_csrf_token(session_id: str) -> str:
    """Generate a CSRF token for a session."""
    now = time.monotonic()
    _prune_csrf_tokens(now)

    # Refreshing a session moves it to the newest end so expired sessions can
    # be pruned in order. Never evict a live session to make room for a new one.
    existing_token = _csrf_tokens.pop(session_id, None)
    if existing_token is None and len(_csrf_tokens) >= _CSRF_TOKEN_MAX_SESSIONS:
        raise HTTPException(
            status_code=503,
            detail="Dashboard CSRF session capacity reached; retry after inactive sessions expire.",
        )

    token = secrets.token_urlsafe(32)
    _csrf_tokens[session_id] = (token, now + _CSRF_TOKEN_TTL_SECONDS)
    return token


def _verify_csrf_token(session_id: str, token: str) -> bool:
    """Verify a CSRF token."""
    if not session_id or session_id == _LEGACY_SESSION_ID:
        return False

    entry = _csrf_tokens.get(session_id)
    if entry is None:
        return False

    expected, expires_at = entry
    if time.monotonic() >= expires_at:
        _csrf_tokens.pop(session_id, None)
        return False

    return secrets.compare_digest(expected.encode(), token.encode())


def _sanitize_for_display(text: Any, max_length: int = 1000) -> Markup:
    """
    Sanitize binary-extracted text for safe display.

    This is a defense-in-depth measure on top of Jinja2's auto-escaping: the text
    is escaped here and marked as such, so templates do not escape it again.
    """
    s = str(text) if not isinstance(text, str) else text
    # Truncate long strings
    if len(s) > max_length:
        s = s[:max_length] + "... [truncated]"
    return escape(s)


def _list_workspace_files(workspace: Path) -> list[dict[str, Any]]:
    """Return the files of the workspace and its uploads folder, newest first."""
    uploads = workspace / _UPLOADS_DIR_NAME
    folders = [(workspace, "")]
    # A symlinked uploads folder is refused by the upload endpoint too.
    if not uploads.is_symlink():
        folders.append((uploads, f"{_UPLOADS_DIR_NAME}/"))

    files: list[dict[str, Any]] = []
    for folder, prefix in folders:
        if not folder.is_dir():
            continue
        for f in folder.iterdir():
            if f.is_file() and not f.name.startswith("."):
                stat = f.stat()
                name = prefix + f.name
                files.append(
                    {
                        # Sanitize filename for display (defense in depth)
                        "name": _sanitize_for_display(name, 255),
                        "name_raw": name,  # For URL construction
                        "size": stat.st_size,
                        "modified": stat.st_mtime,
                    }
                )

    files.sort(key=lambda x: cast(float, x["modified"]), reverse=True)
    return files


def _resolve_workspace_file(name: str) -> Path:
    """Validate a file selected in the dashboard: ``name`` or ``uploads/name``."""
    from reversecore_mcp.core.config import get_config
    from reversecore_mcp.core.security import validate_file_path

    *folders, leaf = name.split("/")
    if folders not in ([], [_UPLOADS_DIR_NAME]) or leaf in ("", ".", ".."):
        raise ValueError("Only workspace files and uploaded files can be selected")

    return validate_file_path(str(get_config().workspace / name))


def _analyze_file_sync(file_path: Path) -> tuple[list[dict[str, Any]], str]:
    """Open, analyze, and close a binary with Radare2 in a worker thread."""
    from reversecore_mcp.tools.radare2.r2_session import R2Session

    session = R2Session(str(file_path))
    try:
        if not session.open(str(file_path)):
            raise RuntimeError(session.last_error or "Failed to open file with Radare2")

        session.analyze(level=1)

        functions = []
        funcs_json = session.cmdj("aflj") or []
        for func in funcs_json[:50]:
            address = r2_address(func)
            functions.append(
                {
                    "name": _sanitize_for_display(func.get("name", "unknown"), 100),
                    "offset": "unknown" if address is None else hex(address),
                    "size": func.get("size", 0),
                }
            )

        raw_disasm = session.cmd("pdf @ entry0") or "No disassembly available"
        return functions, _sanitize_for_display(raw_disasm, 50000)
    finally:
        session.close()


def get_router() -> APIRouter:
    """Get the dashboard router."""
    return router


def get_static_files() -> StaticFiles:
    """Get static files mount."""
    return StaticFiles(directory=str(STATIC_DIR))


@router.get("/", response_class=HTMLResponse)
async def dashboard_index(request: Request):
    """Dashboard overview page."""
    from reversecore_mcp.core.config import get_config

    workspace = get_config().workspace
    files = _list_workspace_files(workspace)

    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "files": files,
            "workspace": str(workspace),
            "file_count": len(files),
        },
    )


@router.get("/analysis/{filename:path}", response_class=HTMLResponse)
async def dashboard_analysis(request: Request, filename: str):
    """Analysis page for a specific file."""
    try:
        validated_path = _resolve_workspace_file(filename)
    except Exception as e:
        return templates.TemplateResponse(
            request,
            "error.html",
            {"error": _sanitize_for_display(str(e))},
        )

    # Get basic file info
    file_info = {
        "name": _sanitize_for_display(validated_path.name, 255),
        "name_raw": filename,
        "path": str(validated_path),
        "size": validated_path.stat().st_size,
    }

    try:
        functions, disasm = await run_in_threadpool(_analyze_file_sync, validated_path)

    except Exception as e:
        functions = []
        disasm = _sanitize_for_display(f"Error: {e}")

    return templates.TemplateResponse(
        request,
        "analysis.html",
        {
            "file": file_info,
            "functions": functions,
            "disasm": disasm,
        },
    )


@router.get("/iocs/{filename:path}", response_class=HTMLResponse)
async def dashboard_iocs(request: Request, filename: str):
    """IOC extraction page."""
    try:
        validated_path = _resolve_workspace_file(filename)
    except Exception as e:
        return templates.TemplateResponse(
            request,
            "error.html",
            {"error": _sanitize_for_display(str(e))},
        )

    iocs: dict[str, Any] = {}

    try:
        from reversecore_mcp.tools.malware.ioc_tools import extract_iocs

        # file_path= makes binaries go through string extraction first
        result = await run_in_threadpool(extract_iocs, file_path=str(validated_path))
        if result.status == "success" and isinstance(result.data, dict):
            data = result.data

            # SECURITY: Sanitize all IOC values extracted from binary
            def _clean(values: list[str], max_length: int) -> list[Markup]:
                return [_sanitize_for_display(v, max_length) for v in values]

            iocs = {
                "urls": _clean(data.get("urls", []), 500),
                "ips": _clean(data.get("ipv4", []), 50),
                "emails": _clean(data.get("emails", []), 100),
                "hashes": _clean(
                    [f"{kind.upper()}: {v}" for kind in _HASH_KINDS for v in data.get(kind, [])],
                    100,
                ),
                "cves": _clean(data.get("cves", []), 50),
                "registry_keys": _clean(data.get("registry_keys", []), 300),
                "bitcoin_addresses": _clean(data.get("bitcoin_addresses", []), 100),
                "mac_addresses": _clean(data.get("mac_addresses", []), 50),
            }
            metadata = result.metadata if isinstance(result.metadata, dict) else {}
            if metadata.get("partial_analysis"):
                iocs["partial"] = _sanitize_for_display(
                    metadata.get("truncation_reason", "input truncated")
                )
        else:
            # A failed extraction must not look like "nothing found"
            iocs["error"] = _sanitize_for_display(
                getattr(result, "message", "IOC extraction returned no data")
            )

    except Exception as e:
        iocs["error"] = _sanitize_for_display(str(e))

    return templates.TemplateResponse(
        request,
        "iocs.html",
        {
            "filename": _sanitize_for_display(filename, 255),
            "filename_raw": filename,
            "iocs": iocs,
        },
    )


# =============================================================================
# Report Management Routes
# =============================================================================


@router.get("/reports", response_class=HTMLResponse)
async def dashboard_reports(request: Request):
    """List all generated reports and available workspace files for creation."""
    from reversecore_mcp.core.config import get_config
    from reversecore_mcp.tools.report.report_mcp_tools import get_report_tools

    settings = get_config()
    report_tools = get_report_tools()

    # 1. Get reports list
    reports_res = await report_tools.list_reports()
    reports = reports_res.get("reports", [])

    # 2. Get workspace files list for the creation dropdown (temp files excluded)
    workspace_files = [
        f["name_raw"]
        for f in _list_workspace_files(settings.workspace)
        if not f["name_raw"].endswith(".tmp")
    ]

    # Use a unique, server-issued session for create/delete CSRF tokens.
    session_id = _resolve_csrf_session_id(request)
    csrf_token = _generate_csrf_token(session_id)

    # Format the reports list with human-readable values
    formatted_reports = []
    for r in reports:
        formatted_reports.append(
            {
                "id": r["report_id"],
                "path": r["path"],
                "size_kb": round(r["size"] / 1024, 2),
                "created": r["created"].replace("T", " ")[:19],
            }
        )

    # Refresh the cookie alongside the token expiry, including existing sessions.
    response = templates.TemplateResponse(
        request,
        "reports.html",
        {
            "reports": formatted_reports,
            "workspace_files": workspace_files,
            "csrf_token": csrf_token,
        },
    )
    response.set_cookie(
        "session_id",
        session_id,
        max_age=_CSRF_TOKEN_TTL_SECONDS,
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="lax",
    )
    return response


@router.get("/reports/{report_id}", response_class=HTMLResponse)
async def dashboard_report_view(request: Request, report_id: str):
    """View styled HTML report in the browser."""
    from reversecore_mcp.tools.report.converter import markdown_to_html
    from reversecore_mcp.tools.report.report_mcp_tools import get_report_tools

    report_tools = get_report_tools()
    report_res = await report_tools.get_report(report_id)

    if not report_res.get("success"):
        return templates.TemplateResponse(
            request,
            "error.html",
            {"error": f"Report not found: {report_id}"},
        )

    md_content = report_res["content"]
    # Convert markdown to html body (styled in the template)
    document = await run_in_threadpool(markdown_to_html, md_content, title=f"Report {report_id}")
    # The converter returns a standalone document whose inline <style> the CSP
    # blocks: embed its sanitized body only and style it from style.css.
    body = re.search(r"<body>(.*)</body>", document, re.DOTALL)
    html_content = body.group(1) if body else document

    return templates.TemplateResponse(
        request,
        "report_view.html",
        {
            "report_id": report_id,
            "html_content": html_content,
        },
    )


@router.get("/reports/{report_id}/download")
async def dashboard_report_download(report_id: str, format: str = "pdf"):
    """Download a report in pdf, html, json, or markdown formats."""
    from reversecore_mcp.tools.report.converter import convert_report
    from reversecore_mcp.tools.report.report_mcp_tools import get_report_tools
    from reversecore_mcp.tools.report.report_tools import resolve_report_path

    report_tools = get_report_tools()
    report_path = resolve_report_path(report_tools.output_dir, report_id)
    if report_path is None:
        from fastapi import HTTPException

        raise HTTPException(status_code=404, detail=f"Report {report_id} not found")
    try:
        report_path.resolve(strict=True).relative_to(report_tools.output_dir.resolve())
    except (OSError, RuntimeError, ValueError):
        from fastapi import HTTPException

        raise HTTPException(status_code=404, detail=f"Report {report_id} not found")

    try:
        converted_path = await run_in_threadpool(convert_report, report_path, format)
    except Exception as e:
        from fastapi import HTTPException

        raise HTTPException(status_code=500, detail=f"Failed to convert report: {str(e)}")

    # Map format to content type and file extension
    fmt = format.lower()
    media_types = {
        "pdf": "application/pdf",
        "html": "text/html",
        "json": "application/json",
        "markdown": "text/markdown",
        "md": "text/markdown",
    }
    media_type = media_types.get(fmt, "application/octet-stream")
    ext = "md" if fmt == "markdown" else fmt

    return FileResponse(
        path=converted_path,
        media_type=media_type,
        filename=f"{report_id}.{ext}",
    )


async def _add_extracted_iocs(report_tools: Any, path: Path, session_id: str) -> str:
    """Add the indicators found in a file to a report session.

    Returns:
        A note for the report that states what was added, or why nothing was.
    """
    from reversecore_mcp.tools.malware.ioc_tools import extract_iocs

    try:
        result = await run_in_threadpool(extract_iocs, file_path=str(path))
        if result.status != "success" or not isinstance(result.data, dict):
            raise RuntimeError(getattr(result, "message", "no data returned"))
    except Exception as e:
        logger.warning(f"Failed to auto-extract IOCs for new report: {e}")
        return f"Automatic IOC extraction failed, so no indicators are listed: {e}"

    data = result.data
    limit = _REPORT_IOCS_PER_KIND
    entries = [("ips", ip) for ip in data.get("ipv4", [])[:limit]]
    entries += [("urls", url) for url in data.get("urls", [])[:limit]]
    # Hashes quoted inside the file, as opposed to the hashes of the file itself
    entries += [
        ("hashes", f"{kind.upper()} found in file content: {value}")
        for kind in _HASH_KINDS
        for value in data.get(kind, [])[:limit]
    ]
    for ioc_type, value in entries:
        await report_tools.add_session_ioc(ioc_type, value, session_id)

    if entries:
        note = (
            f"Auto-extracted {len(entries)} indicators of compromise from the file content "
            f"(at most {limit} of each kind)."
        )
    else:
        note = "Automatic IOC extraction found no indicators (IP, URL or hash) in the file."
    metadata = result.metadata if isinstance(result.metadata, dict) else {}
    if metadata.get("partial_analysis"):
        note += " Only part of the file was analysed."
    return note


@router.post("/reports/create")
async def dashboard_report_create(
    request: Request,
    filename: str = Form(...),
    analyst: str = Form("Security Researcher"),
    severity: str = Form("medium"),
    malware_family: str = Form(""),
    tags: str = Form(""),
    csrf_token: str = Form(...),
):
    """Create a new report based on an existing file inside the workspace."""
    session_id = request.cookies.get("session_id", "")
    if not _verify_csrf_token(session_id, csrf_token):
        return templates.TemplateResponse(
            request,
            "error.html",
            {"error": "CSRF validation failed. Action rejected."},
        )

    from reversecore_mcp.tools.report.report_mcp_tools import get_report_tools

    report_tools = get_report_tools()

    try:
        validated_path = _resolve_workspace_file(filename)
    except Exception as e:
        return templates.TemplateResponse(
            request,
            "error.html",
            {"error": f"Invalid file path: {str(e)}"},
        )

    try:
        # Start a structured report session
        session_res = await report_tools.start_session(
            sample_path=str(validated_path),
            analyst=analyst,
            severity=severity,
            malware_family=malware_family or None,
            tags=[t.strip() for t in tags.split(",") if t.strip()] if tags else None,
        )

        current_sid = session_res["session_id"]

        # Enhance report with indicators found in the file, and say how that went
        note = await _add_extracted_iocs(report_tools, validated_path, current_sid)
        await report_tools.add_session_note(note, "general", current_sid)

        # Generate report and write markdown file
        report_res = await report_tools.create_report(
            template_type="full_analysis",
            session_id=current_sid,
            analyst=analyst,
            classification="TLP:AMBER",
        )

        # Close session
        await report_tools.end_session(
            session_id=current_sid,
            status="completed",
            summary="Automated static analysis report generated.",
        )
        if not report_res.get("success"):
            raise RuntimeError(report_res.get("error", "Report was not written"))

    except Exception as e:
        return templates.TemplateResponse(
            request,
            "error.html",
            {"error": f"Failed to generate report: {str(e)}"},
        )

    return RedirectResponse(url="/dashboard/reports", status_code=303)


@router.post("/reports/{report_id}/delete")
async def dashboard_report_delete(
    request: Request,
    report_id: str,
    csrf_token: str = Form(...),
):
    """Delete a generated report."""
    session_id = request.cookies.get("session_id", "")
    if not _verify_csrf_token(session_id, csrf_token):
        return templates.TemplateResponse(
            request,
            "error.html",
            {"error": "CSRF validation failed. Action rejected."},
        )

    from reversecore_mcp.tools.report.converter import report_copies
    from reversecore_mcp.tools.report.report_mcp_tools import get_report_tools
    from reversecore_mcp.tools.report.report_tools import resolve_report_path

    report_tools = get_report_tools()
    report_path = resolve_report_path(report_tools.output_dir, report_id)
    if report_path is None:
        return templates.TemplateResponse(
            request,
            "error.html",
            {"error": f"Report {report_id} does not exist."},
        )

    try:
        report_path.resolve(strict=True).relative_to(report_tools.output_dir.resolve())
        if report_path.is_symlink():
            raise ValueError("Report path must not be a symbolic link")
        # Copies first: a failure leaves the report listed, so it can be retried
        for copy in report_copies(report_path):
            copy.unlink(missing_ok=True)
        report_path.unlink()
    except Exception as e:
        return templates.TemplateResponse(
            request,
            "error.html",
            {"error": f"Failed to delete report: {str(e)}"},
        )

    return RedirectResponse(url="/dashboard/reports", status_code=303)


# =============================================================================
# HTMX Fragment Routes (Dynamic Updates)
# =============================================================================


def _process_memory_percent() -> float | None:
    """Share of physical memory used by this server process, if it can be read."""
    try:
        import psutil

        return float(round(psutil.Process().memory_percent(), 1))
    except Exception as e:  # psutil is optional and may be denied access
        logger.debug(f"Memory usage unavailable: {e}")
        return None


def _r2_pool_stats() -> dict[str, Any] | None:
    """Statistics of the radare2 connection pool, if they can be read."""
    try:
        from reversecore_mcp.core.container import get_r2_pool

        return dict(get_r2_pool().get_stats())
    except Exception as e:
        logger.debug(f"R2 pool statistics unavailable: {e}")
        return None


@router.get("/api/metrics-fragment", response_class=HTMLResponse)
async def metrics_fragment(request: Request):
    """Return HTML fragment for system metrics."""
    from reversecore_mcp.core.metrics import metrics_collector

    raw_metrics = metrics_collector.get_metrics()

    tool_metrics = raw_metrics.get("tools", {}).values()
    total_calls = sum(m.get("calls", 0) for m in tool_metrics)
    total_errors = sum(m.get("errors", 0) for m in tool_metrics)

    cache_metrics = raw_metrics.get("cache", {})
    total_cache_hits = sum(m.get("hits", 0) for m in cache_metrics.values())
    total_cache_misses = sum(m.get("misses", 0) for m in cache_metrics.values())

    processed_metrics = {
        "requests": {
            "total": total_calls,
            "success": total_calls - total_errors,
            "failed": total_errors,
        },
        "cache": {"hits": total_cache_hits, "misses": total_cache_misses},
        "system": {"memory_percent": _process_memory_percent()},
        "r2_pool": _r2_pool_stats(),
    }

    return templates.TemplateResponse(
        request,
        "fragments/metrics.html",
        {"metrics": processed_metrics},
    )


@router.get("/api/files-fragment", response_class=HTMLResponse)
async def files_fragment(request: Request):
    """Return HTML fragment for the file list."""
    from reversecore_mcp.core.config import get_config

    workspace = get_config().workspace
    files = _list_workspace_files(workspace)

    return templates.TemplateResponse(
        request,
        "fragments/file_list.html",
        {"files": files, "workspace": str(workspace)},
    )
