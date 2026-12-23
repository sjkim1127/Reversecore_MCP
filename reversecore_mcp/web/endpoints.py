"""
FastAPI endpoints for Reversecore MCP HTTP transport.
"""

import os
import platform
import re
import shutil
import sys
import time
import uuid
from importlib.metadata import PackageNotFoundError, version
from typing import Any

import aiofiles
from fastapi import APIRouter, File, UploadFile
from fastapi.responses import JSONResponse

from reversecore_mcp.core.audit import AuditAction, audit_logger
from reversecore_mcp.core.config import get_config
from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.metrics import metrics_collector
from reversecore_mcp.core.resource_manager import UPLOAD_PREFIX
from reversecore_mcp.core.security import invalidate_path_cache

logger = get_logger(__name__)

router = APIRouter()

# Global check for python-magic. The module is optional and dynamically typed.
magic: Any = None
try:
    import magic as _magic

    magic = _magic
except ImportError:
    pass


async def _validate_file_magic(file_path: str, filename: str):
    """
    Validate file content matches extension using libmagic or fallback signature checks.
    """
    ext = filename.lower().split(".")[-1] if "." in filename else ""
    is_safe_ext = ext in [
        "txt",
        "pdf",
        "json",
        "yml",
        "yaml",
        "md",
        "csv",
        "log",
        "png",
        "jpg",
        "jpeg",
        "gif",
    ]

    if not magic:
        logger.warning("python-magic not installed. Using fallback header validation.")
        try:
            async with aiofiles.open(file_path, "rb") as f:
                header = await f.read(8)

            EXECUTABLE_HEADERS = [
                (b"MZ", "DOS/PE executable"),
                (b"\x7fELF", "ELF executable"),
                (b"\xca\xfe\xba\xbe", "Mach-O universal"),
                (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit"),
                (b"\xce\xfa\xed\xfe", "Mach-O 32-bit"),
                (b"\xfe\xed\xfa\xce", "Mach-O 32-bit (BE)"),
                (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit (BE)"),
            ]

            for magic_bytes, desc in EXECUTABLE_HEADERS:
                if header.startswith(magic_bytes):
                    if is_safe_ext:
                        raise ValueError(
                            f"Security Alert: File {filename} contains {desc} code but has safe extension. Upload rejected."
                        )
                    return
            return
        except ValueError:
            raise
        except Exception as e:
            logger.warning(f"Fallback magic validation failed: {e}")
            return

    try:
        mime = magic.from_file(file_path, mime=True)
        is_executable = mime in [
            "application/x-dosexec",
            "application/x-executable",
            "application/x-elf",
            "application/x-mach-binary",
        ]
        if is_executable and is_safe_ext:
            logger.warning(f"SECURITY: Executable content detected in {filename} (MIME: {mime})")
            raise ValueError(
                f"Security Alert: File {filename} contains executable code but has safe extension. Upload rejected."
            )
    except Exception as e:
        if "Security Alert" in str(e):
            raise
        logger.warning(f"Magic validation failed for {filename}: {e}")
        raise


@router.get("/health")
async def health():
    """Health check endpoint. Publicly accessible."""
    return JSONResponse(content={"status": "alive"})


@router.get("/health/details")
async def health_details():
    """Detailed health check endpoint with dependency status. Requires authentication."""
    settings = get_config()

    if not settings.api_key:
        from fastapi import HTTPException

        raise HTTPException(
            status_code=403,
            detail="Detailed health requires MCP_API_KEY to be configured in the environment.",
        )

    # Dynamically resolve package version using importlib.metadata
    try:
        package_version = version("reversecore-mcp")
    except PackageNotFoundError:
        package_version = "2.1.0"  # fallback if not installed via pip/setuptools yet

    health_status: dict[str, Any] = {
        "status": "healthy",
        "service": "Reversecore_MCP",
        "transport": "http",
        "version": package_version,
        "timestamp": time.time(),
        "python_version": sys.version,
        "platform": platform.system(),
        "workspace": str(settings.workspace),
        "workspace_exists": settings.workspace.exists(),
        "dependencies": {},
    }

    deps: dict[str, dict[str, str]] = health_status["dependencies"]

    # radare2
    radare2_path = shutil.which("radare2")
    if radare2_path:
        deps["radare2"] = {
            "status": "available",
            "path": radare2_path,
        }
    else:
        deps["radare2"] = {"status": "unavailable"}
        health_status["status"] = "degraded"

    # Java (for Ghidra)
    java_path = shutil.which("java")
    if java_path:
        deps["java"] = {"status": "available", "path": java_path}
    else:
        deps["java"] = {"status": "unavailable"}

    # Graphviz
    graphviz_path = shutil.which("dot")
    if graphviz_path:
        deps["graphviz"] = {"status": "available", "path": graphviz_path}
    else:
        deps["graphviz"] = {"status": "unavailable"}

    # YARA
    yara_path = shutil.which("yara")
    if yara_path:
        deps["yara"] = {"status": "available", "path": yara_path}
    else:
        deps["yara"] = {"status": "unavailable"}

    # binwalk
    binwalk_path = shutil.which("binwalk")
    if binwalk_path:
        deps["binwalk"] = {
            "status": "available",
            "path": binwalk_path,
        }
    else:
        deps["binwalk"] = {"status": "unavailable"}

    return JSONResponse(content=health_status)


@router.get("/health/live")
async def liveness():
    """Kubernetes liveness probe endpoint."""
    return JSONResponse(content={"status": "alive"})


@router.get("/health/ready")
async def readiness():
    """Kubernetes readiness probe endpoint."""
    settings = get_config()
    is_ready = settings.workspace.exists() and shutil.which("radare2") is not None
    if is_ready:
        return JSONResponse(content={"status": "ready", "ready": True})
    return JSONResponse(
        status_code=503,
        content={
            "status": "not_ready",
            "ready": False,
            "reason": "Dependencies not available",
        },
    )


@router.get("/metrics")
async def metrics():
    """Metrics endpoint returning collected tool metrics."""
    return JSONResponse(content=metrics_collector.get_metrics())


@router.post("/upload")
async def upload_file(file: UploadFile = File(...)):
    """
    Upload a file to the workspace for analysis.
    """
    settings = get_config()

    # Dynamic capability to disable file upload via env / config
    upload_enabled = os.getenv("REVERSECORE_UPLOAD_ENABLED", "true").lower() == "true"
    if not upload_enabled:
        return JSONResponse(
            status_code=400,
            content={
                "status": "error",
                "message": "File upload is disabled on this server.",
            },
        )

    def _secure_filename(filename: str) -> str:
        """Sanitize filename to prevent path traversal and injection."""
        filename = filename.replace("/", "_").replace("\\", "_")
        # Strip path-traversal sequences: replace any run of dots longer than
        # one with a single underscore so "../../etc" cannot sneak through.
        filename = re.sub(r"\.{2,}", "_", filename)
        filename = re.sub(r"[^\w\-.]", "_", filename)
        # Remove any leading dots that would hide the file on UNIX systems.
        filename = filename.lstrip(".")
        if len(filename) > 200:
            name, ext = filename.rsplit(".", 1) if "." in filename else (filename, "")
            filename = name[:195] + ("." + ext if ext else "")
        return filename or "unnamed_file"

    try:
        upload_dir = settings.workspace / "uploads"
        # Do not follow a workspace-local symlink to an attacker-controlled
        # directory. The workspace boundary is meaningless if this component
        # itself resolves outside it.
        if upload_dir.is_symlink():
            raise ValueError("Upload directory must not be a symbolic link")
        upload_dir.mkdir(parents=True, exist_ok=True)

        original_filename = file.filename or "unnamed"
        # The prefix marks the file as a server-owned upload, so that retention
        # cleanup can never mistake one of the user's own files for it.
        safe_filename = (
            f"{UPLOAD_PREFIX}{uuid.uuid4().hex[:8]}_{_secure_filename(original_filename)}"
        )
        file_path = upload_dir / safe_filename

        max_size = getattr(settings, "max_upload_size", 100_000_000)
        total_size = 0
        async with aiofiles.open(file_path, "wb") as out_file:
            while content := await file.read(1024 * 64):  # 64KB chunks
                total_size += len(content)
                if total_size > max_size:
                    file_path.unlink(missing_ok=True)
                    invalidate_path_cache()
                    return JSONResponse(
                        status_code=413,
                        content={
                            "status": "error",
                            "message": f"File exceeds maximum upload size of {max_size} bytes",
                        },
                    )
                await out_file.write(content)

        try:
            await _validate_file_magic(str(file_path), safe_filename)
        except Exception as e:
            audit_logger.log_event(
                AuditAction.FILE_UPLOAD,
                safe_filename,
                "FAILURE",
                details={"error": str(e), "path": str(file_path)},
            )
            try:
                file_path.unlink()
            finally:
                invalidate_path_cache()
            raise

        audit_logger.log_event(
            AuditAction.FILE_UPLOAD,
            safe_filename,
            "SUCCESS",
            details={"path": str(file_path)},
        )
        invalidate_path_cache()

        logger.info(f"File uploaded successfully: {safe_filename} ({file_path})")
        return JSONResponse(
            content={
                "status": "success",
                "message": "File uploaded successfully",
                "filename": safe_filename,
                # Absolute path, ready to pass to any analysis tool.
                "path": str(file_path),
                "original_filename": original_filename,
                "size": file_path.stat().st_size,
            }
        )
    except Exception as e:
        logger.error(f"File upload failed: {e}")
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "message": "File upload failed due to an internal error.",
            },
        )
