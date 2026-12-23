"""
Reversecore_MCP Server

This module initializes the FastMCP server and registers all available tools.
It includes health and metrics endpoints for monitoring in HTTP mode.
"""

import asyncio
import shutil
import sys
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path

from fastmcp import FastMCP

from reversecore_mcp.core.config import get_config
from reversecore_mcp.core.container import get_r2_pool
from reversecore_mcp.core.logging_config import get_logger, setup_logging
from reversecore_mcp.core.resource_manager import (
    remove_stale_server_artifacts,
    resource_manager,
)
from reversecore_mcp.core.security import invalidate_path_cache

# Setup logging
setup_logging()
logger = get_logger(__name__)


@asynccontextmanager
async def server_lifespan(server: FastMCP) -> AsyncGenerator[None, None]:
    """Manage server lifecycle events.
    1. Initialize resources (DB, tools)
    2. Start background tasks (cleanup)
    3. Cleanup on shutdown (guaranteed via finally)
    """
    # Startup
    logger.info("🚀 Reversecore MCP Server starting...")
    settings = get_config()

    # Track initialized resources for clean partial unwinding (Issue #266)
    resource_manager_started = False
    cleanup_task: asyncio.Task | None = None
    worker = None
    worker_task: asyncio.Task | None = None

    try:
        # 1. Ensure workspace exists
        try:
            settings.workspace.mkdir(parents=True, exist_ok=True)
            logger.info(f"✅ Workspace ready: {settings.workspace}")
        except Exception as e:
            logger.error(f"❌ Failed to create workspace: {e}")
            raise

        # 2. Check critical dependencies
        dependencies_ok = True

        # Check radare2
        if not shutil.which("radare2"):
            logger.warning("⚠️ radare2 not found in PATH")
            dependencies_ok = False
        else:
            logger.info("✅ radare2 found")

        # Check Java (optional, only needed for standalone Ghidra scripts; r2ghidra operates natively)
        if not shutil.which("java"):
            logger.info(
                "ℹ️ Java not found - standalone Ghidra scripts unavailable (r2ghidra operates natively)"
            )
        else:
            logger.info("✅ Java found")

        # Check graphviz (for PNG CFG generation)
        if not shutil.which("dot"):
            logger.warning("⚠️ graphviz not found - PNG CFG generation unavailable")
        else:
            logger.info("✅ graphviz found")

        if not dependencies_ok:
            logger.warning("⚠️ Some dependencies missing, functionality may be limited")

        logger.info("✅ Server startup complete")

        # 3. Start Resource Manager
        await resource_manager.start()
        resource_manager_started = True

        # 4. Initialize AI Memory Store
        from reversecore_mcp.core.memory import initialize_memory_store

        try:
            await initialize_memory_store(settings.memory_db_path)
            logger.info("✅ AI Memory store initialized")
        except Exception as e:
            logger.warning(f"⚠️ Memory store initialization failed: {e}")

        # Note: Async resources are initialized lazily when first accessed
        logger.info("Async resources ready")

        # 5. Discover and activate extension plugins
        from reversecore_mcp.core.extension_registry import get_extension_registry

        _ext_registry = get_extension_registry()
        _ext_registry.discover_all()
        ext_summary = _ext_registry.list_extensions()
        if ext_summary["r2"] or ext_summary["ghidra"]:
            logger.info(
                "✅ Extension plugins active — R2: %s | Ghidra: %s",
                ext_summary["r2"] or "none",
                ext_summary["ghidra"] or "none",
            )
        else:
            logger.info(
                "ℹ️  No extension plugins registered (add via REVERSECORE_PLUGIN_DIRS or entry_points)"
            )

        # Start cleanup task
        cleanup_task = asyncio.create_task(_cleanup_old_files())

        # Start embedded task queue worker if queue is enabled
        from arq.worker import Worker

        from reversecore_mcp.core.task_queue import WorkerSettings, get_arq_pool

        pool = await get_arq_pool()
        if pool is not None:
            try:
                worker = Worker(
                    functions=WorkerSettings.functions,  # type: ignore[arg-type]
                    redis_pool=pool,
                    handle_signals=False,
                )
                worker_task = asyncio.create_task(worker.async_run())
                logger.info("✅ Embedded ARQ task queue worker started successfully.")
            except Exception as e:
                logger.warning(f"⚠️ Failed to start embedded task queue worker: {e}")

        # ============================================================================
        # SERVER RUNNING (yield control)
        # ============================================================================
        yield

    finally:
        # ============================================================================
        # SHUTDOWN (Always executed via finally on exit, server error, or startup failure)
        # ============================================================================
        logger.info("🛑 Reversecore MCP Server shutting down...")

        # Close task queue worker and pools
        if worker is not None:
            try:
                await worker.close()
                logger.info("Embedded ARQ worker stopped.")
            except Exception as e:
                logger.debug(f"Error stopping ARQ worker: {e}")

        if worker_task is not None:
            worker_task.cancel()
            try:
                await worker_task
            except asyncio.CancelledError:
                pass

        from reversecore_mcp.core.task_queue import close_arq_pool

        try:
            await close_arq_pool()
        except Exception as e:
            logger.debug(f"Error closing ARQ pool: {e}")

        from reversecore_mcp.core.analysis_cache import close_redis

        try:
            await close_redis()
        except Exception as e:
            logger.debug(f"Error closing Redis: {e}")

        # Stop Resource Manager
        if resource_manager_started:
            try:
                await resource_manager.stop()
            except Exception as e:
                logger.debug(f"Error stopping Resource Manager: {e}")

        # Close AI Memory Store
        try:
            from reversecore_mcp.core.memory import get_memory_store

            memory_store = get_memory_store()
            await memory_store.close()
            logger.info("💾 AI Memory store closed")
        except Exception as e:
            logger.debug(f"Memory store close: {e}")

        # Cancel cleanup task
        if cleanup_task is not None:
            cleanup_task.cancel()
            try:
                await cleanup_task
            except asyncio.CancelledError:
                pass

        # Close authoritative R2 Pool (Issue #272)
        try:
            get_r2_pool().close_all()
        except Exception as e:
            logger.debug(f"Error closing R2 pool: {e}")

        try:
            # Stop and cleanup plugins explicitly
            for plugin in plugins:
                if hasattr(plugin, "cleanup"):
                    try:
                        await plugin.cleanup()
                    except Exception as e:
                        logger.debug(f"Error during {plugin.name} cleanup: {e}")

        except Exception as e:
            logger.error(f"Error during shutdown cleanup: {e}")

        # Remove expired server artifacts only. The workspace may be the user's
        # project directory, and another server instance may be sharing it.
        try:
            removed = remove_stale_server_artifacts(
                settings.workspace, settings.file_retention_minutes * 60
            )
            if removed:
                logger.info(f"🧹 Cleaned up {removed} temporary files")
        except Exception as e:
            logger.error(f"Error during cleanup: {e}")

        logger.info("👋 Server shutdown complete")


def _is_open_in_r2_session(path: Path) -> bool:
    """Return True if a persistent radare2 session still has the file open."""
    try:
        for plugin in plugins:
            if plugin.name == "radare2_mcp_tools":
                file_to_session = getattr(plugin, "_file_to_session", None)
                if isinstance(file_to_session, dict) and str(path) in file_to_session:
                    return True
    except Exception as e:
        logger.debug(f"Error checking plugin sessions: {e}")
    return False


async def _cleanup_old_files():
    """Background task to delete server artifacts older than the retention period."""
    settings = get_config()
    retention_seconds = settings.file_retention_minutes * 60
    logger.info(f"Started workspace cleaner (Retention: {settings.file_retention_minutes} mins)")

    while True:
        try:
            # Check every hour (or frequent enough)
            await asyncio.sleep(3600)

            if not settings.workspace.exists():
                continue

            count = remove_stale_server_artifacts(
                settings.workspace,
                retention_seconds,
                include_uploads=True,
                in_use=_is_open_in_r2_session,
            )
            if count > 0:
                invalidate_path_cache()
                logger.info(f"Cleaner: Removed {count} old files")

        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.error(f"Cleaner task error: {e}")
            await asyncio.sleep(300)  # Retry sooner on error


# Initialize the FastMCP server with lifespan management
mcp = FastMCP(name="Reversecore_MCP", lifespan=server_lifespan)

# Modernize MCP protocol posture: suppress deprecated logging capability per ToolBench baseline
_orig_get_capabilities = mcp._mcp_server.get_capabilities


def _get_protocol_capabilities(notification_options, experimental_capabilities):
    caps = _orig_get_capabilities(notification_options, experimental_capabilities)
    return caps.model_copy(update={"logging": None})


mcp._mcp_server.get_capabilities = _get_protocol_capabilities  # type: ignore[method-assign]

# Register plugins dynamically
import os  # noqa: E402

from reversecore_mcp.core.loader import PluginLoader  # noqa: E402

# Initialize plugin loader
loader = PluginLoader()

# Discover and load plugins from the tools directory
# We assume tools are in the 'reversecore_mcp/tools' package
tools_dir = Path(__file__).resolve().parent / "tools"

plugins = loader.discover_plugins(str(tools_dir), "reversecore_mcp.tools")

# Register each plugin with the MCP server
for plugin in plugins:
    try:
        plugin.register(mcp)
        logger.info(f"Registered plugin: {plugin.name}")
    except Exception as e:
        logger.error(f"Failed to register plugin {plugin.name}: {e}")

# Register extension plugin tools (dynamically contributed by R2/Ghidra extensions)
# Note: discover_all() runs at server startup (lifespan), but we pre-call here
# so tools are available before the first request.
try:
    from reversecore_mcp.core.extension_registry import (
        get_extension_registry as _get_ext_reg,
    )

    _ext_reg = _get_ext_reg()
    _ext_reg.discover_all()  # idempotent — safe to call before lifespan too
    for _ext_tool in _ext_reg.get_all_extension_tools():
        try:
            mcp.tool()(_ext_tool)
            logger.info(f"Registered extension tool: {_ext_tool.__name__}")
        except Exception as _tool_err:
            logger.error(f"Failed to register extension tool {_ext_tool}: {_tool_err}")
except Exception as _ext_err:
    logger.warning(f"⚠️ Extension tool registration skipped: {_ext_err}")


# Register prompts
from reversecore_mcp import prompts  # noqa: E402

prompts.register_prompts(mcp)

# Register resources (reversecore:// URIs)
from reversecore_mcp import resources  # noqa: E402

resources.register_resources(mcp)

# Report tools are dynamically registered via ReportToolsPlugin in loader.py

# Register task queue get_job_result tool
from reversecore_mcp.core.task_queue import get_job_result  # noqa: E402

mcp.tool()(get_job_result)
logger.info("Registered get_job_result tool")

# Configure Tiered Tools & Multi-Agent mode if active
from reversecore_mcp.core.tiered import setup_tiered_mode  # noqa: E402

setup_tiered_mode(mcp, get_config().tool_profile)

# Configure Compact Schema Profile if active
from reversecore_mcp.core.compact_schema import setup_compact_schema_mode  # noqa: E402

setup_compact_schema_mode(mcp, get_config().schema_profile)


# ============================================================================
# Security & Authentication Middleware
# ============================================================================
from reversecore_mcp.web.auth import APIKeyAuthMiddleware  # noqa: E402
from reversecore_mcp.web.middleware import (  # noqa: E402
    HostOriginGuardMiddleware,
    LoopbackOnlyMiddleware,
    RateLimitMiddleware,
    SecurityHeadersMiddleware,
)


def main():
    """Run the MCP server."""
    # Support CLI subcommands: setup wizard
    if len(sys.argv) > 1 and sys.argv[1] in ("setup", "--setup"):
        from reversecore_mcp.setup import main as setup_main

        sys.exit(setup_main(sys.argv[2:]))

    # Get transport mode from settings (default: stdio)
    settings = get_config()

    # Validate paths at startup
    try:
        settings.validate_paths(strict=False)
        logger.info("Path validation successful")
    except ValueError as e:
        logger.error(f"Path validation failed: {e}")
        raise

    transport = settings.mcp_transport.lower()

    if transport in ("http", "sse", "streamable-http"):
        # HTTP transport mode for network-based AI agents
        import uvicorn
        from fastapi import FastAPI
        from fastapi.middleware.cors import CORSMiddleware

        from reversecore_mcp.web.endpoints import router as web_router

        # Setup authentication (if MCP_API_KEY is set)
        api_key = settings.api_key
        host = settings.host
        use_loopback_guard = False

        # Safe Bind Address Fallback (P0)
        if not api_key:
            if host != "127.0.0.1" and host != "localhost":
                if Path("/.dockerenv").exists():
                    logger.warning(
                        f"⚠️ Container binding to '{host}' without an API key. "
                        "Only public health endpoints and loopback clients will be allowed."
                    )
                    use_loopback_guard = True
                else:
                    logger.warning(
                        f"⚠️ Safety warning: Binding to external interface '{host}' without an API key is unsafe. "
                        "Overriding host binding to 127.0.0.1 (loopback) to prevent unauthorized access."
                    )
                    host = "127.0.0.1"

        # Legacy SSE remains opt-in; HTTP and streamable-http use FastMCP's
        # default Streamable HTTP transport. The inner path must be "/" because
        # this ASGI app is mounted by FastAPI at "/mcp" below.
        if transport == "sse":
            mcp_app = mcp.http_app(transport="sse")
        else:
            mcp_app = mcp.http_app(path="/")

        # No Swagger/ReDoc pages: they run scripts from a public CDN inside this
        # server's origin, which the Content-Security-Policy rightly blocks.
        # /openapi.json remains available to any external viewer.
        app = FastAPI(
            title="Reversecore_MCP",
            docs_url=None,
            redoc_url=None,
            openapi_url="/openapi.json",
            lifespan=mcp_app.lifespan,
        )

        app.mount("/mcp", mcp_app)
        app.include_router(web_router)

        # Mount dashboard
        try:
            from reversecore_mcp.dashboard import get_router, get_static_files

            app.include_router(get_router())
            app.mount("/dashboard/static", get_static_files(), name="dashboard_static")
            logger.info("📊 Dashboard available at /dashboard/")
        except ImportError as e:
            logger.warning(f"Dashboard not available: {e}")

        # CORS with restricted origins
        allowed_origins = ["http://localhost:3000", "http://127.0.0.1:3000"]
        allowed_origins_env = os.getenv("ALLOWED_ORIGINS")
        if allowed_origins_env:
            allowed_origins = allowed_origins_env.split(",")

        allow_creds = "*" not in allowed_origins

        # add_middleware() wraps each new layer around the previous ones, so the
        # layers are listed from the innermost to the outermost.
        from reversecore_mcp.web.upload_limit import UploadRequestLimitMiddleware

        # Bounds the body before FastAPI's multipart parser spools it.
        app.add_middleware(UploadRequestLimitMiddleware)

        # Enforce API Key globally if set (including on mounted sub-apps)
        if api_key:
            app.add_middleware(APIKeyAuthMiddleware, api_key=api_key)

        # Container health probes may be external, but all other unauthenticated
        # traffic must still originate from the container loopback interface.
        if use_loopback_guard:
            app.add_middleware(LoopbackOnlyMiddleware)

        # Rate limiting sits outside authentication so that key guessing is
        # throttled too. It needs the 'limits' package (installed with slowapi).
        try:
            # Checked now: the middleware is only built when the first request arrives
            import limits  # noqa: F401

            app.add_middleware(
                RateLimitMiddleware,
                limit=settings.rate_limit,
                mcp_limit=settings.mcp_rate_limit,
            )
            logger.info(
                f"Rate limiting enabled: {settings.rate_limit}/minute, "
                f"/mcp {settings.mcp_rate_limit}/minute"
            )
        except ImportError as e:
            _strict = os.getenv("REVERSECORE_RATE_LIMIT_STRICT", "").strip().lower() in {
                "1",
                "true",
                "yes",
                "on",
            }
            if _strict:
                raise RuntimeError(
                    "REVERSECORE_RATE_LIMIT_STRICT=true but the 'limits' package is not "
                    "installed. Install it with: pip install 'reversecore-mcp[http]'"
                ) from e
            logger.warning(
                "'limits' not installed: Rate limiting is DISABLED. "
                "Set REVERSECORE_RATE_LIMIT_STRICT=true to treat this as a fatal error, "
                "or install with: pip install 'reversecore-mcp[http]'"
            )

        # Without a key, reject foreign Host/Origin headers: a web page must not
        # reach the loopback server through DNS rebinding or a cross-site form.
        if not api_key:
            bind_hosts = [] if host in ("0.0.0.0", "::") else [host]  # nosec B104
            app.add_middleware(
                HostOriginGuardMiddleware,
                allowed_hosts=[*settings.allowed_hosts, *bind_hosts],
                allowed_origins=allowed_origins,
            )

        # Outside every layer that can reject, so 401/403/429 carry the headers too.
        app.add_middleware(SecurityHeadersMiddleware)

        app.add_middleware(
            CORSMiddleware,
            allow_origins=allowed_origins,
            allow_credentials=allow_creds,
            allow_methods=["*"],
            allow_headers=["*"],
            expose_headers=["mcp-session-id"],
        )

        # Run uvicorn with the FastMCP HTTP app
        uvicorn.run(app, host=host, port=settings.port, workers=1)
    else:
        # Stdio transport mode for local AI clients (default)
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
