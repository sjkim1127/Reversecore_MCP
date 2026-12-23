"""Regression tests for server, web transport and dashboard defects."""

from __future__ import annotations

import asyncio
import io
import os
import re
import sys
import time
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from fastmcp import FastMCP

from reversecore_mcp.core.config import reset_config
from reversecore_mcp.core.resource_manager import ResourceManager

MD5_IN_SAMPLE = "d41d8cd98f00b204e9800998ecf8427e"
IP_IN_SAMPLE = "185.220.101.45"
IOC_TEXT = f"beacon {IP_IN_SAMPLE} http://c2.example.test/gate md5 {MD5_IN_SAMPLE}\n"

SERVER_TMP_ARTIFACTS = (
    "tmp/strace_4242_1700000000000.log",
    "tmp/hook_4242_1700000000000.log",
    "tmp/crypto_hook_4242_1700000000000.log",
    "tmp/packed_4242_1700000000000000000",
    "tmp/report_cache/MAR-20250101-000000.pdf",
    "tmp/report_cache/MAR-20250101-000000.html",
    ".cache/binwalk_extract_ab12cd34/payload.bin",
)

USER_FILES = (
    "notes.tmp",
    ".r2_keep",
    "myscript.r2",
    "tmp/mywork/notes.txt",
    "tmp/pids/server.pid",
    "tmp/session.tmp",
    "tmp/deadbeef_notes.txt",
    "tmp/strace_notes.log",
    "tmp/report_cache/summary.html",
    "uploads/20241231_backup.sql",
    "uploads/avatar.png",
    "uploads/nested/0123abcd_photo.jpg",
    "uploads/draft.tmp",
)


def _age(path: Path, hours: int = 48) -> None:
    stamp = time.time() - hours * 3600
    os.utime(path, (stamp, stamp), follow_symlinks=False)


def _make(root: Path, relative: str, *, old: bool = True) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("data")
    if old:
        _age(path)
        parent = path.parent
        while parent != root:
            _age(parent)
            parent = parent.parent
    return path


@pytest.fixture
def server_env(tmp_path):
    """Point the whole configuration at an isolated workspace."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    rules = tmp_path / "rules"
    rules.mkdir()
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("REVERSECORE_WORKSPACE", str(workspace))
        mp.setenv("REVERSECORE_READ_DIRS", str(rules))
        mp.setenv("LOG_FILE", str(tmp_path / "app.log"))
        mp.setenv("MEMORY_DB_PATH", str(tmp_path / "memory.db"))
        for name in (
            "MCP_API_KEY",
            "MCP_HOST",
            "MCP_PORT",
            "MCP_TRANSPORT",
            "MCP_ALLOWED_HOSTS",
            "ALLOWED_ORIGINS",
            "REVERSECORE_RATE_LIMIT",
            "REVERSECORE_MCP_RATE_LIMIT",
            "REVERSECORE_RATE_LIMIT_STRICT",
            "REVERSECORE_UPLOAD_ENABLED",
        ):
            mp.delenv(name, raising=False)
        from reversecore_mcp.tools.report import report_mcp_tools

        mp.setattr(report_mcp_tools, "_report_tools", None)
        reset_config()
        yield mp, workspace
    reset_config()


def _lifespan_patches():
    """Keep the lifespan away from Redis and the shared R2 pool."""
    return (
        patch(
            "reversecore_mcp.core.task_queue.get_arq_pool",
            new_callable=AsyncMock,
            return_value=None,
        ),
        patch("reversecore_mcp.server.get_r2_pool"),
    )


# ============================================================================
# A1 / B1: only server-created artifacts may be deleted
# ============================================================================


class TestCleanupKeepsUserFiles:
    @pytest.mark.asyncio
    async def test_resource_manager_cleanup_keeps_user_files(self, server_env):
        _, workspace = server_env
        files = [_make(workspace, name) for name in USER_FILES]

        await ResourceManager().cleanup()

        assert [str(f) for f in files if not f.exists()] == []

    @pytest.mark.asyncio
    async def test_resource_manager_cleanup_removes_old_server_artifacts(self, server_env):
        _, workspace = server_env
        old = [_make(workspace, name) for name in SERVER_TMP_ARTIFACTS]
        recent = _make(workspace, "tmp/strace_4242_1800000000000.log", old=False)

        await ResourceManager().cleanup()

        assert [str(f) for f in old if f.exists()] == []
        assert recent.exists()

    @pytest.mark.asyncio
    async def test_server_start_and_stop_keeps_project_files(self, server_env, tmp_path):
        """Default configuration: the workspace is the user's current directory."""
        from reversecore_mcp.server import server_lifespan

        mp, _ = server_env
        project = tmp_path / "project"
        project.mkdir()
        mp.delenv("REVERSECORE_WORKSPACE")
        mp.chdir(project)
        reset_config()

        user = [_make(project, name) for name in USER_FILES]
        stale = [_make(project, name) for name in SERVER_TMP_ARTIFACTS]
        live = _make(project, "tmp/hook_999_1800000000000.log", old=False)

        arq, r2 = _lifespan_patches()
        with arq, r2:
            async with server_lifespan(FastMCP("cleanup-test")):
                pass

        assert [str(f) for f in user if not f.exists()] == []
        assert [str(f) for f in stale if f.exists()] == []
        # Another server instance sharing the workspace may still be writing it.
        assert live.exists()

    @pytest.mark.asyncio
    async def test_periodic_cleaner_keeps_user_files_and_in_use_uploads(self, server_env):
        from reversecore_mcp import server

        _, workspace = server_env
        user = [_make(workspace, name) for name in USER_FILES]
        stale_upload = _make(workspace, "uploads/rcmcp_0123abcd_old.bin")
        open_upload = _make(workspace, "uploads/rcmcp_4567cdef_open.bin")
        recent_upload = _make(workspace, "uploads/rcmcp_89abcdef_new.bin", old=False)

        plugin = MagicMock()
        plugin.name = "radare2_mcp_tools"
        plugin._file_to_session = {str(open_upload): "session-1"}

        with (
            patch.object(server, "plugins", [plugin]),
            patch(
                "reversecore_mcp.server.asyncio.sleep",
                new_callable=AsyncMock,
                side_effect=[None, asyncio.CancelledError()],
            ),
        ):
            await server._cleanup_old_files()

        assert [str(f) for f in user if not f.exists()] == []
        assert not stale_upload.exists()
        assert open_upload.exists()
        assert recent_upload.exists()

    @pytest.mark.asyncio
    async def test_cleanup_does_not_follow_a_symlinked_tmp_directory(self, server_env, tmp_path):
        _, workspace = server_env
        outside = tmp_path / "outside"
        target = _make(tmp_path, "outside/strace_1_1700000000000.log")
        (workspace / "tmp").symlink_to(outside, target_is_directory=True)

        await ResourceManager().cleanup()

        assert target.exists()

    def test_uploaded_files_are_recognised_by_the_cleaner(self, server_env):
        from reversecore_mcp.core.resource_manager import remove_stale_server_artifacts
        from reversecore_mcp.web.endpoints import router

        _, workspace = server_env
        app = FastAPI()
        app.include_router(router)
        with TestClient(app) as client:
            body = client.post(
                "/upload", files={"file": ("sample.bin", io.BytesIO(b"\x00" * 8))}
            ).json()
        uploaded = workspace / "uploads" / body["filename"]
        _age(uploaded)

        remove_stale_server_artifacts(workspace, 3600, include_uploads=True)

        assert not uploaded.exists()


# ============================================================================
# A4: dashboard must read radare2 6 'addr' as well as radare2 5 'offset'
# ============================================================================


class TestDashboardFunctionAddresses:
    @pytest.mark.parametrize("key", ["addr", "offset"])
    def test_function_addresses_are_read(self, key, tmp_path):
        from reversecore_mcp.dashboard import _analyze_file_sync

        session = MagicMock()
        session.open.return_value = True
        session.cmdj.return_value = [{"name": "entry0", key: 0x401000, "size": 4}]
        session.cmd.return_value = "ret"

        with patch(
            "reversecore_mcp.tools.radare2.r2_session.R2Session",
            return_value=session,
        ):
            functions, _ = _analyze_file_sync(tmp_path / "sample.bin")

        assert functions[0]["offset"] == "0x401000"

    def test_missing_address_is_not_reported_as_zero(self, tmp_path):
        from reversecore_mcp.dashboard import _analyze_file_sync

        session = MagicMock()
        session.open.return_value = True
        session.cmdj.return_value = [{"name": "entry0", "size": 4}]
        session.cmd.return_value = "ret"

        with patch(
            "reversecore_mcp.tools.radare2.r2_session.R2Session",
            return_value=session,
        ):
            functions, _ = _analyze_file_sync(tmp_path / "sample.bin")

        assert functions[0]["offset"] == "unknown"


# ============================================================================
# HTTP application built by server.main()
# ============================================================================

MCP_HEADERS = {"Accept": "application/json, text/event-stream"}
MCP_INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "1"},
    },
}


def _build_http_app(mp, transport: str = "http", **env):
    """Run server.main() with a stub uvicorn and return the application it serves."""
    from reversecore_mcp import server

    mp.setenv("MCP_TRANSPORT", transport)
    for name, value in env.items():
        mp.setenv(name, value)
    reset_config()

    served: dict = {}
    fake_uvicorn = MagicMock()
    fake_uvicorn.run = lambda app, **kwargs: served.update(app=app, **kwargs)
    mp.setitem(sys.modules, "uvicorn", fake_uvicorn)
    server.main()
    return served["app"]


def _upload(client: TestClient, headers: dict | None = None):
    return client.post(
        "/upload",
        files={"file": ("sample.bin", io.BytesIO(b"\x00" * 8))},
        headers=headers,
    )


# ============================================================================
# A7: Host / Origin validation when no API key protects the server
# ============================================================================


class TestKeylessHostAndOriginValidation:
    @pytest.mark.parametrize("path", ["/metrics", "/dashboard/", "/openapi.json", "/mcp/"])
    def test_foreign_host_is_rejected(self, server_env, path):
        mp, _ = server_env
        app = _build_http_app(mp)
        client = TestClient(app, base_url="http://evil.example")

        response = client.get(path)

        assert response.status_code == 403
        assert response.headers["x-content-type-options"] == "nosniff"

    def test_rebound_mcp_initialize_is_rejected(self, server_env):
        mp, _ = server_env
        app = _build_http_app(mp)
        arq, r2 = _lifespan_patches()
        with arq, r2, TestClient(app, base_url="http://evil.example") as client:
            response = client.post(
                "/mcp/",
                json=MCP_INITIALIZE,
                headers={**MCP_HEADERS, "Origin": "http://evil.example"},
            )

        assert response.status_code == 403

    @pytest.mark.parametrize("origin", ["http://evil.example", "null"])
    def test_cross_site_upload_is_rejected(self, server_env, origin):
        mp, workspace = server_env
        app = _build_http_app(mp)
        client = TestClient(app, base_url="http://127.0.0.1:8000")

        response = _upload(client, {"Origin": origin})

        assert response.status_code == 403
        assert not (workspace / "uploads").exists()

    @pytest.mark.parametrize("host", ["localhost:8000", "127.0.0.1:8000", "[::1]:8000"])
    def test_loopback_hosts_are_accepted(self, server_env, host):
        mp, _ = server_env
        app = _build_http_app(mp)
        # TestClient cannot parse an IPv6 literal in base_url, so set Host directly
        client = TestClient(app, base_url="http://localhost:8000", headers={"Host": host})

        assert client.get("/metrics").status_code == 200
        assert _upload(client, {"Origin": f"http://{host}"}).status_code == 200

    def test_loopback_mcp_initialize_still_works(self, server_env):
        mp, _ = server_env
        app = _build_http_app(mp)
        arq, r2 = _lifespan_patches()
        with arq, r2, TestClient(app, base_url="http://localhost:8000") as client:
            response = client.post("/mcp/", json=MCP_INITIALIZE, headers=MCP_HEADERS)

        assert response.status_code == 200

    def test_configured_hosts_and_origins_are_accepted(self, server_env):
        mp, _ = server_env
        app = _build_http_app(
            mp,
            MCP_ALLOWED_HOSTS="mcp.internal, other.internal",
            ALLOWED_ORIGINS="https://ui.example.test",
        )

        proxied = TestClient(app, base_url="http://mcp.internal")
        assert proxied.get("/metrics").status_code == 200

        local = TestClient(app, base_url="http://localhost:8000")
        assert _upload(local, {"Origin": "https://ui.example.test"}).status_code == 200

    def test_health_probes_accept_any_host(self, server_env):
        mp, _ = server_env
        app = _build_http_app(mp)
        client = TestClient(app, base_url="http://10.1.2.3:8000")

        assert client.get("/health").status_code == 200
        assert client.get("/health/live").status_code == 200

    def test_api_key_mode_does_not_restrict_hosts(self, server_env):
        mp, _ = server_env
        app = _build_http_app(mp, MCP_API_KEY="secret-key")
        client = TestClient(app, base_url="http://public.example")

        response = client.get("/metrics", headers={"X-API-Key": "secret-key"})

        assert response.status_code == 200


# ============================================================================
# A8: rate limiting must apply to the real endpoints
# ============================================================================


class TestRateLimiting:
    def _client(self, mp, **env) -> TestClient:
        app = _build_http_app(mp, REVERSECORE_RATE_LIMIT="3", **env)
        return TestClient(app, base_url="http://localhost:8000")

    @pytest.mark.parametrize(
        "path",
        ["/metrics", "/dashboard/api/metrics-fragment", "/openapi.json"],
    )
    def test_get_endpoints_are_throttled(self, server_env, path):
        mp, _ = server_env
        client = self._client(mp)

        statuses = [client.get(path).status_code for _ in range(5)]

        assert statuses == [200, 200, 200, 429, 429]

    def test_upload_is_throttled(self, server_env):
        mp, workspace = server_env
        client = self._client(mp)

        statuses = [_upload(client).status_code for _ in range(5)]

        assert statuses == [200, 200, 200, 429, 429]
        assert len(list((workspace / "uploads").iterdir())) == 3

    def test_mcp_has_its_own_higher_limit(self, server_env):
        mp, _ = server_env
        client = self._client(mp, MCP_API_KEY="secret-key")

        statuses = [client.post("/mcp/", json={}).status_code for _ in range(31)]

        # Unauthenticated attempts count, so key guessing is throttled too.
        assert statuses[:30] == [403] * 30
        assert statuses[30] == 429

    def test_mcp_limit_can_be_configured(self, server_env):
        mp, _ = server_env
        client = self._client(mp, MCP_API_KEY="secret-key", REVERSECORE_MCP_RATE_LIMIT="1")

        statuses = [client.post("/mcp/", json={}).status_code for _ in range(2)]

        assert statuses == [403, 429]

    def test_health_and_static_files_are_exempt(self, server_env):
        mp, _ = server_env
        client = self._client(mp)

        for path in ("/health", "/dashboard/static/css/style.css"):
            assert [client.get(path).status_code for _ in range(5)] == [200] * 5

    def test_429_response_is_usable(self, server_env):
        mp, _ = server_env
        client = self._client(mp)

        responses = [client.get("/metrics") for _ in range(4)]

        assert "Rate limit exceeded" in responses[-1].json()["error"]
        assert int(responses[-1].headers["retry-after"]) >= 1
        assert responses[-1].headers["x-frame-options"] == "DENY"

    def test_strict_mode_fails_when_limiter_is_unavailable(self, server_env):
        mp, _ = server_env
        mp.setitem(sys.modules, "reversecore_mcp.web.rate_limit", None)

        with pytest.raises(RuntimeError, match="REVERSECORE_RATE_LIMIT_STRICT"):
            _build_http_app(mp, REVERSECORE_RATE_LIMIT_STRICT="true")


# ============================================================================
# EXTRA: every transport server.py handles must be accepted by the config
# ============================================================================


class TestTransportModes:
    @pytest.mark.parametrize(
        ("transport", "inner_route"),
        [("http", "/"), ("streamable-http", "/"), ("sse", "/sse")],
    )
    def test_http_transports_build_an_application(self, server_env, transport, inner_route):
        mp, _ = server_env

        app = _build_http_app(mp, transport=transport)

        mount = next(r for r in app.routes if getattr(r, "path", "") == "/mcp")
        assert inner_route in [getattr(r, "path", "") for r in mount.app.routes]


# ============================================================================
# A13: the strict CSP must not block the dashboard
# ============================================================================


class _InlineContent(HTMLParser):
    """Collect markup that "default-src 'self'" would block."""

    def __init__(self):
        super().__init__()
        self.violations: list[str] = []
        self._inline_script = False

    def handle_starttag(self, tag, attrs):
        for name, _ in attrs:
            if name == "style" or name.startswith("on"):
                self.violations.append(f"<{tag} {name}=>")
        if tag == "style":
            self.violations.append("<style>")
        if tag == "script":
            self._inline_script = not dict(attrs).get("src")

    def handle_data(self, data):
        if self._inline_script and data.strip():
            self.violations.append("inline <script>")

    def handle_endtag(self, tag):
        if tag == "script":
            self._inline_script = False


def _violations(markup: str) -> list[str]:
    parser = _InlineContent()
    parser.feed(markup)
    return parser.violations


def _dashboard_client() -> TestClient:
    from reversecore_mcp.dashboard import get_router, get_static_files
    from reversecore_mcp.web.endpoints import router

    app = FastAPI()
    app.include_router(router)
    app.include_router(get_router())
    app.mount("/dashboard/static", get_static_files(), name="dashboard_static")
    return TestClient(app)


def _write_report(workspace: Path, report_id: str = "MAR-20250101-000000") -> str:
    reports = workspace / "reports"
    reports.mkdir(exist_ok=True)
    (reports / f"{report_id}.md").write_text("# Report\n\n| a | b |\n|---|---|\n| 1 | 2 |\n")
    return report_id


class TestDashboardContentSecurityPolicy:
    def test_pages_have_no_inline_script_style_or_handlers(self, server_env):
        _, workspace = server_env
        (workspace / "sample.bin").write_text(IOC_TEXT)
        report_id = _write_report(workspace)
        client = _dashboard_client()

        with patch(
            "reversecore_mcp.dashboard._analyze_file_sync",
            return_value=([], "disassembly"),
        ):
            pages = {
                path: client.get(path)
                for path in (
                    "/dashboard/",
                    "/dashboard/api/metrics-fragment",
                    "/dashboard/api/files-fragment",
                    "/dashboard/analysis/sample.bin",
                    "/dashboard/iocs/sample.bin",
                    "/dashboard/iocs/missing.bin",
                    "/dashboard/reports",
                    f"/dashboard/reports/{report_id}",
                )
            }

        assert {p: r.status_code for p, r in pages.items()} == dict.fromkeys(pages, 200)
        assert {p: _violations(r.text) for p, r in pages.items() if _violations(r.text)} == {}

    def test_htmx_does_not_inject_inline_styles(self, server_env):
        client = _dashboard_client()

        page = client.get("/dashboard/").text

        assert 'name="htmx-config"' in page
        assert '"includeIndicatorStyles": false' in page

    def test_delete_form_asks_for_confirmation_from_a_static_script(self, server_env):
        _, workspace = server_env
        _write_report(workspace)
        client = _dashboard_client()

        page = client.get("/dashboard/reports").text
        script = client.get("/dashboard/static/js/main.js").text

        form = re.search(r'<form[^>]*/delete"[^>]*>', page)
        assert form and "data-confirm=" in form.group(0)
        assert "confirm(" in script
        assert "preventDefault" in script

    def test_report_view_keeps_report_content(self, server_env):
        _, workspace = server_env
        report_id = _write_report(workspace)
        client = _dashboard_client()

        page = client.get(f"/dashboard/reports/{report_id}").text

        assert "<table>" in page
        assert "<td>1</td>" in page

    @pytest.mark.parametrize("path", ["/docs", "/redoc"])
    def test_cdn_backed_api_docs_are_not_served(self, server_env, path):
        mp, _ = server_env
        client = TestClient(_build_http_app(mp), base_url="http://localhost:8000")

        assert client.get(path).status_code == 404
        assert client.get("/openapi.json").status_code == 200


# ============================================================================
# A14: uploaded files must be usable by tools and visible in the dashboard
# ============================================================================


class TestUploadedFiles:
    def _upload_text(self, client: TestClient) -> dict:
        response = client.post(
            "/upload", files={"file": ("sample.txt", io.BytesIO(IOC_TEXT.encode()))}
        )
        assert response.status_code == 200
        return response.json()

    def test_returned_path_resolves_for_tools(self, server_env):
        from reversecore_mcp.core.security import validate_file_path

        client = _dashboard_client()

        body = self._upload_text(client)

        assert validate_file_path(body["path"]).name == body["filename"]

    def test_uploads_are_listed_and_can_be_analysed(self, server_env):
        _, workspace = server_env
        client = _dashboard_client()
        name = f"uploads/{self._upload_text(client)['filename']}"

        listing = client.get("/dashboard/api/files-fragment").text
        reports = client.get("/dashboard/reports").text
        with patch(
            "reversecore_mcp.dashboard._analyze_file_sync",
            return_value=([], "disassembly"),
        ) as analyze:
            analysis = client.get(f"/dashboard/analysis/{name}")
        iocs = client.get(f"/dashboard/iocs/{name}")

        assert f'href="/dashboard/analysis/{name}"' in listing
        assert f'value="{name}"' in reports
        assert analyze.call_args.args[0] == workspace / name
        assert f'href="/dashboard/iocs/{name}"' in analysis.text
        assert IP_IN_SAMPLE in iocs.text
        assert f'href="/dashboard/analysis/{name}"' in iocs.text

    def test_report_can_be_created_for_an_upload(self, server_env):
        _, workspace = server_env
        client = _dashboard_client()
        name = f"uploads/{self._upload_text(client)['filename']}"

        response = _create_report(client, name)

        assert response.status_code == 303
        assert IP_IN_SAMPLE in _only_report(workspace)

    @pytest.mark.parametrize(
        "name",
        ["../outside.txt", "uploads/../secret.txt", "tmp/secret.txt", "uploads/a/b.txt"],
    )
    def test_report_creation_rejects_other_paths(self, server_env, name):
        _, workspace = server_env
        _make(workspace, "secret.txt")
        _make(workspace, "tmp/secret.txt")
        _make(workspace, "uploads/a/b.txt")
        client = _dashboard_client()

        response = _create_report(client, name)

        assert response.status_code == 200
        assert "Invalid file path" in response.text
        assert not list((workspace / "reports").glob("*.md"))


def _create_report(client: TestClient, filename: str):
    page = client.get("/dashboard/reports")
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
    return client.post(
        "/dashboard/reports/create",
        data={"filename": filename, "csrf_token": token},
        follow_redirects=False,
    )


def _only_report(workspace: Path) -> str:
    (report,) = (workspace / "reports").glob("*.md")
    return report.read_text()


# ============================================================================
# B10: the dashboard must use the keys extract_iocs actually returns
# ============================================================================


class TestDashboardIocs:
    def _sample(self, workspace: Path, binary: bool) -> str:
        if binary:
            payload = b"\x7fELF" + b"\x00" * 600 + IOC_TEXT.encode() + b"\x00"
            (workspace / "sample.elf").write_bytes(payload)
            return "sample.elf"
        (workspace / "sample.txt").write_text(IOC_TEXT)
        return "sample.txt"

    @pytest.mark.parametrize("binary", [False, True])
    def test_ioc_page_shows_addresses_and_hashes(self, server_env, binary):
        _, workspace = server_env
        name = self._sample(workspace, binary)
        client = _dashboard_client()

        page = client.get(f"/dashboard/iocs/{name}").text

        assert IP_IN_SAMPLE in page
        assert MD5_IN_SAMPLE in page
        assert "http://c2.example.test/gate" in page

    @pytest.mark.parametrize("binary", [False, True])
    def test_report_includes_addresses_and_hashes(self, server_env, binary):
        _, workspace = server_env
        name = self._sample(workspace, binary)
        client = _dashboard_client()

        assert _create_report(client, name).status_code == 303

        report = _only_report(workspace)
        assert f"- `{IP_IN_SAMPLE}`" in report
        assert f"MD5 found in file content: {MD5_IN_SAMPLE}" in report
        assert "Auto-extracted" in report

    def test_extraction_failure_is_shown_on_page_and_report(self, server_env):
        _, workspace = server_env
        with open(workspace / "huge.bin", "wb") as handle:
            handle.truncate(11 * 1024 * 1024)
        client = _dashboard_client()

        page = client.get("/dashboard/iocs/huge.bin").text
        assert _create_report(client, "huge.bin").status_code == 303
        report = _only_report(workspace)

        assert "too large" in page
        assert "No URLs found" not in page
        assert "Automatic IOC extraction failed" in report
        assert "Auto-extracted" not in report

    def test_report_without_iocs_does_not_claim_any(self, server_env):
        _, workspace = server_env
        (workspace / "plain.txt").write_text("nothing to see\n")
        client = _dashboard_client()

        assert _create_report(client, "plain.txt").status_code == 303

        report = _only_report(workspace)
        assert "Auto-extracted" not in report
        assert "found no indicators" in report

    def test_failed_report_generation_is_not_reported_as_success(self, server_env):
        _, workspace = server_env
        (workspace / "plain.txt").write_text(IOC_TEXT)
        client = _dashboard_client()

        with patch(
            "reversecore_mcp.tools.report.report_tools.ReportTools.create_report",
            new_callable=AsyncMock,
            return_value={"success": False, "error": "Template not found: full_analysis"},
        ):
            response = _create_report(client, "plain.txt")

        assert response.status_code == 200
        assert "Template not found" in response.text


# ============================================================================
# EXTRA: dashboard metrics must show collected values
# ============================================================================


def _tiles(markup: str) -> dict[str, str]:
    pairs = re.findall(
        r'class="stat-value">([^<]*)</span>\s*<span class="stat-label">([^<]*)<', markup
    )
    return {label: value for value, label in pairs}


class TestDashboardMetrics:
    def test_tiles_show_real_values(self, server_env, monkeypatch):
        from reversecore_mcp.core.container import get_r2_pool
        from reversecore_mcp.core.metrics import metrics_collector

        metrics_collector.reset()
        metrics_collector.record_tool_execution("run_file", 0.1)
        metrics_collector.record_tool_execution("run_file", 0.1)
        metrics_collector.record_tool_execution("run_strings", 0.1, success=False)
        monkeypatch.setitem(get_r2_pool()._stats, "cache_hits", 7)

        try:
            tiles = _tiles(_dashboard_client().get("/dashboard/api/metrics-fragment").text)
        finally:
            metrics_collector.reset()

        assert tiles["Total Requests"] == "3"
        assert tiles["R2 Pool Hits"] == "7"
        assert float(tiles["Server Memory Usage"].rstrip("%")) > 0

    def test_memory_tile_is_omitted_without_a_reading(self, server_env, monkeypatch):
        monkeypatch.setitem(sys.modules, "psutil", None)

        tiles = _tiles(_dashboard_client().get("/dashboard/api/metrics-fragment").text)

        assert "Server Memory Usage" not in tiles
        assert "Total Requests" in tiles


# ============================================================================
# EXTRA: values are escaped exactly once
# ============================================================================


class TestDashboardEscaping:
    HOSTILE = "a&b<img src=x onerror=alert(1)>.txt"

    def _assert_escaped_once(self, markup: str) -> None:
        assert "<img" not in markup
        assert "<script>alert" not in markup
        assert "&amp;amp;" not in markup
        assert "&amp;lt;" not in markup

    def test_file_names_are_escaped_once(self, server_env):
        _, workspace = server_env
        (workspace / self.HOSTILE).write_text("x")
        client = _dashboard_client()

        with patch(
            "reversecore_mcp.dashboard._analyze_file_sync",
            return_value=([], "disassembly"),
        ):
            listing = client.get("/dashboard/api/files-fragment").text
            link = re.search(r'href="(/dashboard/analysis/[^"]+)"', listing).group(1)
            analysis = client.get(link).text
        reports = client.get("/dashboard/reports").text
        iocs = client.get(link.replace("/analysis/", "/iocs/")).text

        for page in (listing, analysis, reports, iocs):
            self._assert_escaped_once(page)
            assert "a&amp;b&lt;img" in page

    def test_binary_derived_text_is_escaped_once(self, server_env):
        _, workspace = server_env
        (workspace / "sample.bin").write_text("x")
        client = _dashboard_client()
        hostile = "a&b<script>alert(1)</script>"

        session = MagicMock()
        session.open.return_value = True
        session.cmdj.return_value = [{"name": hostile, "addr": 1, "size": 1}]
        session.cmd.return_value = hostile
        with patch(
            "reversecore_mcp.tools.radare2.r2_session.R2Session",
            return_value=session,
        ):
            analysis = client.get("/dashboard/analysis/sample.bin").text

        with patch("reversecore_mcp.tools.malware.ioc_tools.extract_iocs") as extract:
            extract.return_value = MagicMock(
                status="success", data={"urls": [hostile]}, metadata=None
            )
            iocs = client.get("/dashboard/iocs/sample.bin").text

        session.open.return_value = False
        session.last_error = hostile
        with patch(
            "reversecore_mcp.tools.radare2.r2_session.R2Session",
            return_value=session,
        ):
            failed = client.get("/dashboard/analysis/sample.bin").text

        for page in (analysis, iocs, failed):
            self._assert_escaped_once(page)
            assert "a&amp;b&lt;script&gt;" in page
