"""Regression tests for the packaging, report, dashboard and benchmark follow-ups."""

import glob
import importlib
import re
import shutil
from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from packaging.requirements import Requirement

from reversecore_mcp.benchmarks.engine_adapter import Radare2EngineAdapter
from reversecore_mcp.core.config import reset_config
from reversecore_mcp.tools.report import report_mcp_tools
from reversecore_mcp.tools.report import report_tools as report_tools_module
from reversecore_mcp.tools.report.converter import convert_report, markdown_to_html
from reversecore_mcp.tools.report.report_tools import ReportTools, default_template_dir
from scripts import check_release_metadata, run_cve_benchmark
from tests.unit.test_followup_r2 import _build_tiny_elf

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10
    import tomli as tomllib

ROOT = Path(__file__).resolve().parents[2]
PACKAGE_DIR = ROOT / "reversecore_mcp"


@pytest.fixture
def elf_binary(tmp_path: Path) -> Path:
    """Built here: the sample binaries under tests/fixtures are not all tracked by git."""
    path = tmp_path / "tiny.elf"
    path.write_bytes(_build_tiny_elf())
    return path


def _pyproject() -> dict:
    with (ROOT / "pyproject.toml").open("rb") as file:
        return tomllib.load(file)


# ============================================================================
# Wheel contents
# ============================================================================


def test_every_runtime_data_file_is_declared_as_package_data():
    patterns = _pyproject()["tool"]["setuptools"]["package-data"]["reversecore_mcp"]
    declared = {
        Path(match).as_posix()
        for pattern in patterns
        for match in glob.glob(pattern, root_dir=PACKAGE_DIR, recursive=True)
    }
    data_files = {
        path.relative_to(PACKAGE_DIR).as_posix()
        for path in PACKAGE_DIR.rglob("*")
        if path.is_file()
        and path.suffix not in (".py", ".pyc")
        and "__pycache__" not in path.parts
        and not path.name.startswith(".")
    }

    assert "core/sast/default_rules.yaml" in data_files
    assert sorted(data_files - declared) == []


# ============================================================================
# Declared dependencies
# ============================================================================


def _requirements(lines: list[str]) -> dict[str, Requirement]:
    parsed = [
        Requirement(line)
        for line in lines
        if line.strip() and not line.lstrip().startswith(("#", "-"))
    ]
    return {requirement.name.lower(): requirement for requirement in parsed}


def _runtime_manifest() -> dict[str, Requirement]:
    return _requirements((ROOT / "requirements-runtime.in").read_text("utf-8").splitlines())


def test_tomli_is_declared_for_python_without_tomllib():
    core = _requirements(_pyproject()["project"]["dependencies"])

    for requirements in (core, _runtime_manifest()):
        tomli = requirements["tomli"]
        assert tomli.marker.evaluate({"python_version": "3.10"})
        assert not tomli.marker.evaluate({"python_version": "3.11"})
        assert not tomli.specifier.contains("1.2.3")


@pytest.mark.parametrize("name", ["r2pipe", "lief", "pefile", "yara-python"])
def test_a_plain_install_provides_the_engines_of_the_default_server(name):
    """``uvx reversecore-mcp`` installs no extras, and that is what setup registers."""
    core = _requirements(_pyproject()["project"]["dependencies"])
    locked = (ROOT / "requirements-core.txt").read_text(encoding="utf-8")

    assert name in core
    assert re.search(rf"^{name}==", locked, re.MULTILINE)


def test_limits_is_declared_next_to_the_http_rate_limiter():
    http = _requirements(_pyproject()["project"]["optional-dependencies"]["http"])

    assert "limits" in http
    assert "limits" in _runtime_manifest()


def test_flare_capa_floor_excludes_the_older_api():
    analysis = _requirements(_pyproject()["project"]["optional-dependencies"]["analysis"])

    for requirements in (analysis, _runtime_manifest()):
        specifier = requirements["flare-capa"].specifier
        assert not specifier.contains("8.0.0")
        assert specifier.contains("9.0.0")


# ============================================================================
# Report sessions, templates and the shared ReportTools instance
# ============================================================================

IOC = "198.51.100.77"


@pytest.fixture
def tools(tmp_path):
    return ReportTools(template_dir=default_template_dir(), output_dir=tmp_path / "reports")


async def _finished_session(tools: ReportTools, **start_args) -> str:
    owner_id = start_args.get("owner_id")
    session_id = (await tools.start_session(**start_args))["session_id"]
    await tools.add_session_ioc("ips", IOC, owner_id=owner_id)
    await tools.end_session(owner_id=owner_id)
    return session_id


@pytest.mark.asyncio
async def test_report_after_ending_the_session_keeps_its_iocs(tools):
    session_id = await _finished_session(tools)

    report = await tools.create_report()

    assert report["success"] is True
    assert report["session_id"] == session_id
    assert IOC in report["report_content"]
    assert any(session_id in warning for warning in report["warnings"])


@pytest.mark.asyncio
async def test_ended_session_stays_private_to_its_owner(tools):
    await _finished_session(tools, owner_id="alice")

    report = await tools.create_report(owner_id="bob")
    trusted = await tools.create_report()

    for other in (report, trusted):
        assert other["session_id"] is None
        assert IOC not in other["report_content"]


@pytest.mark.asyncio
async def test_ended_session_is_not_mixed_into_another_sample(tools, tmp_path, monkeypatch):
    monkeypatch.setenv("REVERSECORE_WORKSPACE", str(tmp_path))
    reset_config()
    first = tmp_path / "first.bin"
    first.write_bytes(b"MZ first")
    second = tmp_path / "second.bin"
    second.write_bytes(b"MZ second")
    session_id = await _finished_session(tools, sample_path=str(first))

    other = await tools.create_report(sample_path=str(second))
    same = await tools.create_report(sample_path=str(first))
    reset_config()

    assert other["session_id"] is None
    assert IOC not in other["report_content"]
    assert any(session_id in warning for warning in other["warnings"])
    assert same["session_id"] == session_id
    assert IOC in same["report_content"]


@pytest.mark.asyncio
async def test_a_new_session_replaces_the_ended_one(tools):
    await _finished_session(tools)
    current = (await tools.start_session())["session_id"]

    report = await tools.create_report()

    assert report["session_id"] == current
    assert IOC not in report["report_content"]


@pytest.mark.asyncio
async def test_report_for_an_unknown_session_id_fails(tools):
    await _finished_session(tools)

    report = await tools.create_report(session_id="SES-MISSING1")

    assert report["success"] is False
    assert list(tools.output_dir.glob("*.md")) == []


@pytest.mark.asyncio
async def test_report_without_any_session_says_so(tools):
    report = await tools.create_report()

    assert report["session_id"] is None
    assert any("No analysis session" in warning for warning in report["warnings"])


def test_html_hides_the_template_description_but_keeps_later_comments():
    template = (default_template_dir() / "full_analysis.md").read_text(encoding="utf-8")

    html = markdown_to_html(template + "\nFound string: <!-- evidence -->\n")

    assert "Comprehensive technical malware analysis report" not in html
    assert "&lt;!-- evidence --&gt;" in html


def test_mcp_tools_share_the_environment_configured_instance(monkeypatch, tmp_path):
    monkeypatch.setenv("REPORT_DEFAULT_TIMEZONE", "UTC")
    monkeypatch.setenv("REPORT_QUICK_CONTACTS", "SOC:soc@example.com:Lead")
    report_tools_module.reset_report_tools()
    try:
        first = report_mcp_tools.get_report_tools(output_dir=tmp_path / "first")

        assert first.default_timezone == "UTC"
        assert first.quick_contacts["SOC"] == {"email": "soc@example.com", "role": "Lead"}
        assert report_tools_module.get_report_tools() is first

        report_tools_module.reset_report_tools()
        second = report_mcp_tools.get_report_tools(output_dir=tmp_path / "second")

        assert second is not first
        assert report_tools_module.get_report_tools() is second
    finally:
        report_tools_module.reset_report_tools()


# ============================================================================
# Dashboard report deletion
# ============================================================================


@pytest.mark.asyncio
async def test_dashboard_delete_removes_every_copy_of_the_report(tmp_path, monkeypatch):
    from reversecore_mcp import dashboard

    monkeypatch.setenv("REVERSECORE_WORKSPACE", str(tmp_path))
    reset_config()
    tools = ReportTools(template_dir=default_template_dir(), output_dir=tmp_path / "reports")
    monkeypatch.setattr(report_mcp_tools, "get_report_tools", lambda: tools)

    deleted = await tools.create_report(output_format="json")
    kept = await tools.create_report(output_format="json")
    for report in (deleted, kept):
        markdown_path = Path(report["markdown_path"])
        convert_report(markdown_path, "html")
        convert_report(markdown_path, "json")

    def copies(report: dict) -> list[str]:
        return sorted(
            path.relative_to(tmp_path).as_posix()
            for path in tmp_path.rglob(f"{report['report_id']}.*")
        )

    kept_before = copies(kept)
    assert len(copies(deleted)) == 4

    session_id = "followup-delete"
    request = MagicMock()
    request.cookies = {"session_id": session_id}
    token = dashboard._generate_csrf_token(session_id)
    try:
        response = await dashboard.dashboard_report_delete(request, deleted["report_id"], token)
    finally:
        dashboard._csrf_tokens.pop(session_id, None)
        reset_config()

    assert response.status_code == 303
    assert copies(deleted) == []
    assert copies(kept) == kept_before


# ============================================================================
# CVE benchmark thresholds
# ============================================================================


@pytest.fixture
def stub_benchmarks(monkeypatch):
    """Replace every benchmark domain; the CVE run reports 75% TPR and 50% CWE."""
    from reversecore_mcp.benchmarks.models import BenchmarkScorecardSummary

    scorecard = BenchmarkScorecardSummary(
        total_targets=4,
        discovered_count=3,
        discovery_rate_tpr_pct=75.0,
        cwe_exact_match_rate_pct=50.0,
    )
    monkeypatch.setattr(
        run_cve_benchmark.BenchmarkRunner, "run_suite", AsyncMock(return_value=scorecard)
    )
    for runner, method in (
        (run_cve_benchmark.TriageBenchmarkRunner, "run_suite"),
        (run_cve_benchmark.DynamicSandboxBenchmarkRunner, "run_suite"),
        (run_cve_benchmark.EngineBenchmarkRunner, "run_comparison"),
    ):
        monkeypatch.setattr(runner, method, AsyncMock(return_value=None))


async def _run_benchmark(tmp_path: Path, *args: str) -> int:
    parsed = run_cve_benchmark.parse_args(
        [
            "--mock",
            "--corpus-dir",
            str(ROOT / "tests/fixtures/benchmarks"),
            "--output-dir",
            str(tmp_path),
            *args,
        ]
    )
    return await run_cve_benchmark.async_main(parsed)


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["cve", "all"])
@pytest.mark.parametrize("threshold", ["--fail-under-tpr", "--fail-under-cwe"])
async def test_thresholds_apply_to_cve_results(stub_benchmarks, tmp_path, mode, threshold):
    assert await _run_benchmark(tmp_path, "--mode", mode, threshold, "90") == 2
    assert await _run_benchmark(tmp_path, "--mode", mode, threshold, "40") == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["triage", "dynamic", "engine"])
async def test_thresholds_are_refused_without_cve_results(stub_benchmarks, tmp_path, mode, capsys):
    assert await _run_benchmark(tmp_path, "--mode", mode, "--fail-under-tpr", "90") == 1
    assert "--fail-under" in capsys.readouterr().err


# ============================================================================
# Radare2 benchmark adapter
# ============================================================================


class _FakeR2:
    def __init__(self, functions: list[dict]):
        self.functions = functions
        self.commands: list[str] = []

    def cmd(self, command: str) -> str:
        return ""

    def cmdj(self, command: str):
        self.commands.append(command)
        return self.functions if command == "aflj" else {}


def _use_fake_r2(monkeypatch, r2: _FakeR2) -> None:
    class Pool:
        @asynccontextmanager
        async def async_session(self, path):
            yield r2

    # As a string, "reversecore_mcp.core.container" resolves to the ServiceContainer
    # instance the package re-exports, not to the module the adapter imports from.
    module = importlib.import_module("reversecore_mcp.core.container")
    monkeypatch.setattr(module, "get_r2_pool", Pool)
    monkeypatch.setattr(Radare2EngineAdapter, "is_available", AsyncMock(return_value=True))


@pytest.mark.asyncio
async def test_radare2_run_without_functions_is_an_error(monkeypatch, tmp_path):
    binary = tmp_path / "empty.bin"
    binary.write_bytes(b"\0" * 64)
    r2 = _FakeR2([])
    _use_fake_r2(monkeypatch, r2)

    result = await Radare2EngineAdapter().analyze(binary, expected_symbols=["main"])

    assert "aflj" in r2.commands
    assert result.error_message and "no functions" in result.error_message
    assert result.symbols_recovery_rate_pct == 0.0


@pytest.mark.asyncio
async def test_radare2_run_reports_skipped_analysis(monkeypatch, tmp_path):
    binary = tmp_path / "huge.bin"
    binary.write_bytes(b"\0" * 64)
    _use_fake_r2(monkeypatch, _FakeR2([{"name": "main"}]))
    monkeypatch.setattr(
        "reversecore_mcp.benchmarks.engine_adapter.get_adaptive_analysis_level",
        lambda *_: "-n",
    )

    result = await Radare2EngineAdapter().analyze(binary)

    assert result.error_message and "skipped" in result.error_message
    assert result.functions_count == 0


@pytest.mark.asyncio
@pytest.mark.skipif(shutil.which("radare2") is None, reason="radare2 is not installed")
async def test_radare2_adapter_analyses_before_listing_functions(elf_binary):
    result = await Radare2EngineAdapter().analyze(elf_binary)

    assert result.error_message is None
    assert result.functions_count > 0


@pytest.mark.asyncio
@pytest.mark.skipif(shutil.which("radare2") is None, reason="radare2 is not installed")
async def test_radare2_adapter_does_not_decompile_an_unknown_symbol(elf_binary):
    adapter = Radare2EngineAdapter()

    assert await adapter.decompile_function(elf_binary, "no_such_symbol") is None
    assert await adapter.decompile_function(elf_binary, "entry0;?e injected") is None


# ============================================================================
# Release metadata
# ============================================================================


@pytest.fixture
def release_tree(tmp_path, monkeypatch):
    """A copy of the files the release check reads."""
    for name in (
        "pyproject.toml",
        "server.json",
        "PYPI_README.md",
        "Dockerfile",
        "install.sh",
        "reversecore_mcp/__init__.py",
        "reversecore_mcp/setup.py",
    ):
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, target)
    monkeypatch.setattr(check_release_metadata, "ROOT", tmp_path)
    return tmp_path


def test_release_metadata_of_the_repository_is_consistent(release_tree):
    assert check_release_metadata.validate_release_metadata() == []


@pytest.mark.parametrize("name", ["reversecore_mcp/setup.py", "install.sh"])
def test_release_check_rejects_a_different_image_name(release_tree, name):
    path = release_tree / name
    text = path.read_text(encoding="utf-8")
    path.write_text(
        text.replace("ghcr.io/sjkim1127/reversecore_mcp:", "ghcr.io/sjkim1127/reversecore-mcp:"),
        encoding="utf-8",
    )

    errors = check_release_metadata.validate_release_metadata()

    assert len(errors) == 1
    assert Path(name).name in errors[0]


@pytest.mark.parametrize("name", ["reversecore_mcp/setup.py", "install.sh"])
def test_release_check_rejects_a_missing_image_name(release_tree, name):
    path = release_tree / name
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace("ghcr.io/", "example.invalid/"), encoding="utf-8")

    errors = check_release_metadata.validate_release_metadata()

    assert errors and Path(name).name in errors[0]
