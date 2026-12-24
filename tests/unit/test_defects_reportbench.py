"""Regression tests for defects in the report tools, packaging and benchmarks."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import yaml

import reversecore_mcp
from reversecore_mcp.benchmarks import engine_adapter as engine_module
from reversecore_mcp.benchmarks import runner as runner_module
from reversecore_mcp.benchmarks.compiler_runner import LiveTargetCompilerRunner
from reversecore_mcp.benchmarks.dynamic_benchmark import DynamicSandboxBenchmarkRunner
from reversecore_mcp.benchmarks.models import (
    DynamicSandboxGroundTruth,
    ExecutionOptions,
    TriageGroundTruth,
    UnifiedBenchmarkScorecardSummary,
)
from reversecore_mcp.benchmarks.reporter import BenchmarkReporter, UnifiedBenchmarkReporter
from reversecore_mcp.benchmarks.runner import BenchmarkRunner
from reversecore_mcp.benchmarks.triage_benchmark import TriageBenchmarkRunner
from reversecore_mcp.core.result import failure, success
from reversecore_mcp.tools.report import report_mcp_tools
from reversecore_mcp.tools.report import report_tools as report_tools_module
from reversecore_mcp.tools.report.converter import markdown_to_json
from reversecore_mcp.tools.report.sigma_generator import generate_sigma_rule
from reversecore_mcp.tools.report.vex_generator import generate_csaf_vex

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[2]
CORPUS_DIR = REPO_ROOT / "tests" / "fixtures" / "benchmarks"
TEMPLATE_NAMES = {"full_analysis", "executive_brief", "ioc_summary", "quick_triage"}
PLACEHOLDER = re.compile(r"\{\{\w+\}\}")

IP = "185.220.101.7"
MD5 = "44d88612fea8a8f36de82e1278abb02f"
DOMAIN = "evil.example.com"


# ============================================================================
# Sigma rules must be able to fire
# ============================================================================


def _sigma_rules(result) -> dict[str, dict]:
    """Return the generated rules keyed by log source category."""
    documents = list(yaml.safe_load_all(result.data["sigma_yaml"]))
    return {document["logsource"]["category"]: document for document in documents}


def _sigma_fires(rule: dict, event: dict[str, str]) -> bool:
    """Evaluate the subset of Sigma the generator emits against one log event."""
    detection = rule["detection"]

    def field_matches(key: str, expected) -> bool:
        name, _, modifier = key.partition("|")
        if name not in event:
            return False
        actual = event[name].lower()
        values = expected if isinstance(expected, list) else [expected]
        if modifier == "contains":
            return any(value.lower() in actual for value in values)
        return any(value.lower() == actual for value in values)

    def selection_matches(selection) -> bool:
        if isinstance(selection, list):  # keyword search over the whole event
            return any(k.lower() in v.lower() for k in selection for v in event.values())
        return all(field_matches(key, value) for key, value in selection.items())

    return any(selection_matches(detection[n]) for n in detection["condition"].split(" or "))


class TestSigmaRulesCanFire:
    @pytest.mark.asyncio
    async def test_each_indicator_fires_on_its_own_event(self):
        result = await generate_sigma_rule("t", iocs=[IP, MD5, DOMAIN])

        assert result.status == "success"
        rules = _sigma_rules(result)
        process, network = rules["process_creation"], rules["network_connection"]
        hashes = f"SHA1=0000,MD5={MD5.upper()},IMPHASH=1111"
        assert _sigma_fires(process, {"Hashes": hashes, "CommandLine": "x.exe"})
        assert _sigma_fires(process, {"CommandLine": f"curl http://{DOMAIN}/a"})
        assert _sigma_fires(network, {"DestinationIp": IP})
        assert "DestinationIp" not in json.dumps(process["detection"])
        assert len({rule["id"] for rule in rules.values()}) == 2

    @pytest.mark.asyncio
    async def test_api_calls_the_log_source_cannot_record_are_reported_not_emitted(self):
        result = await generate_sigma_rule("t", iocs=[MD5], api_calls=["VirtualAllocEx"])

        assert result.status == "success"
        assert "CallTrace" not in result.data["sigma_yaml"]
        assert "VirtualAllocEx" not in result.data["sigma_yaml"]
        assert any("VirtualAllocEx" in warning for warning in result.data["warnings"])

    @pytest.mark.asyncio
    async def test_api_only_request_without_a_capable_log_source_is_an_error(self):
        result = await generate_sigma_rule("t", api_calls=["VirtualAllocEx"])

        assert result.status == "error"
        assert "ps_script" in result.message

    @pytest.mark.asyncio
    async def test_ps_script_matches_api_names_in_script_blocks(self):
        result = await generate_sigma_rule("t", api_calls=["VirtualAlloc"], category="ps_script")

        rule = _sigma_rules(result)["ps_script"]
        assert _sigma_fires(rule, {"ScriptBlockText": "[W]::VirtualAlloc(0,4096,0x3000,0x40)"})

    @pytest.mark.asyncio
    async def test_network_category_matches_url_hosts_and_keeps_hashes(self):
        result = await generate_sigma_rule(
            "t",
            iocs=[f"http://{DOMAIN}/gate.php", IP, MD5],
            category="network_connection",
        )

        rules = _sigma_rules(result)
        assert _sigma_fires(rules["network_connection"], {"DestinationHostname": DOMAIN})
        assert _sigma_fires(rules["network_connection"], {"DestinationIp": IP})
        assert _sigma_fires(rules["process_creation"], {"Hashes": f"MD5={MD5}"})

    @pytest.mark.asyncio
    async def test_unknown_log_source_uses_keywords_instead_of_guessed_fields(self):
        result = await generate_sigma_rule("t", iocs=[IP, MD5], category="antivirus")

        rule = _sigma_rules(result)["antivirus"]
        assert _sigma_fires(rule, {"SomeVendorField": f"blocked {IP}"})
        assert _sigma_fires(rule, {"Other": MD5})
        assert result.data["warnings"]


# ============================================================================
# Report templates and output format
# ============================================================================


@pytest.fixture
def report_tools(tmp_path):
    """The ReportTools instance the MCP tool functions use, writing into tmp_path."""
    report_tools_module.reset_report_tools()
    yield report_mcp_tools.get_report_tools(output_dir=tmp_path / "reports")
    report_tools_module.reset_report_tools()


class TestReportTemplates:
    def test_default_templates_live_inside_the_package(self, report_tools):
        package_root = Path(reversecore_mcp.__file__).resolve().parent

        assert report_tools.template_dir.resolve().is_relative_to(package_root)
        assert {p.stem for p in report_tools.template_dir.glob("*.md")} == TEMPLATE_NAMES

    def test_both_factories_use_the_same_templates(self, report_tools, tmp_path):
        report_tools_module.reset_report_tools()
        try:
            other = report_tools_module.get_report_tools(output_dir=tmp_path / "other")
            assert other.template_dir == report_tools.template_dir
        finally:
            report_tools_module.reset_report_tools()

    @pytest.mark.asyncio
    async def test_every_documented_template_name_works(self, report_tools):
        documented = re.findall(
            r'^\s+- "(\w+)"', report_mcp_tools.create_analysis_report.__doc__, re.MULTILINE
        )
        assert set(documented) == TEMPLATE_NAMES

        for name in documented:
            result = json.loads(await report_mcp_tools.create_analysis_report(template_type=name))
            assert result["success"], result

    @pytest.mark.asyncio
    @pytest.mark.parametrize("name", ["executive_summary", "ioc_report", "quick_scan"])
    async def test_previously_documented_names_still_work(self, report_tools, name):
        result = json.loads(await report_mcp_tools.create_analysis_report(template_type=name))

        assert result["success"], result

    @pytest.mark.asyncio
    async def test_json_output_format_returns_json(self, report_tools):
        result = json.loads(await report_mcp_tools.create_analysis_report(output_format="json"))

        data = json.loads(result["report_content"])
        assert data["report_id"] == result["report_id"]
        assert data["title"] == "Malware Analysis Report"
        assert json.loads(Path(result["path"]).read_text(encoding="utf-8")) == data

    @pytest.mark.asyncio
    async def test_unsupported_output_format_is_an_error(self, report_tools):
        result = json.loads(await report_mcp_tools.create_analysis_report(output_format="pdf"))

        assert result["success"] is False
        assert "output_format" in result["error"]
        assert not list(report_tools.output_dir.iterdir())


# ============================================================================
# Report ids must not collide
# ============================================================================


def _freeze_clock(monkeypatch, report_tools) -> None:
    frozen = report_tools.get_timestamp_data()
    monkeypatch.setattr(report_tools, "get_timestamp_data", lambda tz_name=None: dict(frozen))


class TestReportIds:
    @pytest.mark.asyncio
    async def test_reports_from_the_same_second_are_all_kept(self, report_tools, monkeypatch):
        _freeze_clock(monkeypatch, report_tools)
        analysts = ["alice", "bob", "carol"]

        results = [await report_tools.create_report(analyst=name) for name in analysts]

        assert len({result["path"] for result in results}) == 3
        for name, result in zip(analysts, results, strict=True):
            path = Path(result["path"])
            assert name in path.read_text(encoding="utf-8")
            assert result["report_id"].startswith("MAR-")
            assert result["report_id"] in result["report_content"]
            resolved = report_tools_module.resolve_report_path(
                report_tools.output_dir, result["report_id"]
            )
            assert resolved == path.resolve()

    @pytest.mark.asyncio
    async def test_a_suffix_collision_never_overwrites(self, report_tools, monkeypatch):
        _freeze_clock(monkeypatch, report_tools)
        suffixes = iter(["a" * 32, "a" * 32, "b" * 32])
        monkeypatch.setattr(
            report_tools_module.uuid, "uuid4", lambda: SimpleNamespace(hex=next(suffixes))
        )

        first = await report_tools.create_report(analyst="alice")
        second = await report_tools.create_report(analyst="bob")

        assert first["path"] != second["path"]
        assert "alice" in Path(first["path"]).read_text(encoding="utf-8")


# ============================================================================
# Structured (JSON) report download
# ============================================================================


class TestMarkdownToJson:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("template", ["full_analysis", "ioc_summary", "quick_triage"])
    async def test_every_ioc_value_survives(self, report_tools, template):
        entries = [
            ("hashes", f"MD5: {MD5}"),
            ("ips", IP),
            ("ips", "2001:db8::1"),
            ("domains", DOMAIN),
            ("urls", f"http://{DOMAIN}/gate_v2.php"),
            ("files", "C:\\Users\\a_b\\drop.exe"),
            ("registry", "HKCU\\Software\\Run"),
        ]
        session_id = (await report_tools.start_session())["session_id"]
        for ioc_type, value in entries:
            await report_tools.add_session_ioc(ioc_type, value, session_id=session_id)

        report = await report_tools.create_report(template_type=template, session_id=session_id)
        data = markdown_to_json(report["report_content"], report["report_id"])

        parsed = {
            (ioc["type"], ioc["value"])
            for section in data["sections"].values()
            for ioc in section.get("iocs", [])
        }
        assert parsed == {("MD5", MD5), *entries[1:]}

    def test_metadata_keeps_underscores_inside_values(self):
        data = markdown_to_json("**Malware Family:** Agent_Tesla\n**Note:** _none_\n", "MAR-1")

        assert data["metadata"]["malware_family"] == "Agent_Tesla"
        assert data["metadata"]["note"] == "none"


# ============================================================================
# VEX documents
# ============================================================================


def _vex_entry(**vulnerability) -> dict:
    document = json.loads(generate_csaf_vex("product", "1", [vulnerability]))
    return document["vulnerabilities"][0]


class TestVex:
    def test_non_cve_identifiers_are_kept(self):
        entry = _vex_entry(id="VULN-STACK-BOF-main", confidence="confirmed")

        assert "cve" not in entry
        assert [item["text"] for item in entry["ids"]] == ["VULN-STACK-BOF-main"]

    def test_false_positive_without_evidence_gets_no_invented_justification(self):
        entry = _vex_entry(id="CVE-2023-0001", confidence="false_positive")

        assert entry["cve"] == "CVE-2023-0001"
        assert "known_not_affected" in entry["product_status"]
        assert "component_not_present" not in json.dumps(entry)
        assert "No evidence" in entry["threats"][0]["details"]


# ============================================================================
# Sample fields when the sample is absent or unreadable
# ============================================================================


class TestMissingSample:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("template", sorted(TEMPLATE_NAMES))
    async def test_report_without_a_sample_has_no_literal_placeholders(
        self, report_tools, template
    ):
        result = await report_tools.create_report(template_type=template)

        assert not PLACEHOLDER.findall(result["report_content"])

    @pytest.mark.asyncio
    async def test_session_with_a_bad_sample_path_says_so(
        self, report_tools, patched_workspace_config
    ):
        started = await report_tools.start_session(sample_path="/nonexistent/evil.exe")

        assert started["success"] is True
        assert "evil.exe" in started["warnings"][0]

        report = await report_tools.create_report(
            template_type="quick_triage", session_id=started["session_id"]
        )
        assert not PLACEHOLDER.findall(report["report_content"])
        assert "evil.exe" in report["warnings"][0]

    @pytest.mark.asyncio
    async def test_report_for_a_bad_sample_path_says_so(
        self, report_tools, patched_workspace_config
    ):
        report = await report_tools.create_report(sample_path="/nonexistent/evil.exe")

        assert not PLACEHOLDER.findall(report["report_content"])
        assert "evil.exe" in report["warnings"][0]

    @pytest.mark.asyncio
    async def test_readable_path_replaces_an_unreadable_session_sample(
        self, report_tools, patched_workspace_config, workspace_dir
    ):
        sample = workspace_dir / "sample.bin"
        sample.write_bytes(b"MZ" + b"\x00" * 64)
        started = await report_tools.start_session(sample_path="/nonexistent/evil.exe")

        report = await report_tools.create_report(
            session_id=started["session_id"], sample_path=str(sample)
        )

        assert report["warnings"] == []
        assert hashlib.sha256(sample.read_bytes()).hexdigest() in report["report_content"]

    @pytest.mark.asyncio
    async def test_readable_sample_is_hashed_without_warnings(
        self, report_tools, patched_workspace_config, workspace_dir
    ):
        sample = workspace_dir / "sample.bin"
        sample.write_bytes(b"MZ" + b"\x00" * 64)

        report = await report_tools.create_report(sample_path=str(sample))

        assert report["warnings"] == []
        assert "PE Executable" in report["report_content"]


# ============================================================================
# Files an installed wheel needs
# ============================================================================


@pytest.fixture(scope="module")
def installed_wheel(tmp_path_factory):
    """Build the wheel from a copy of the sources and unpack it, as pip would."""
    source = tmp_path_factory.mktemp("source")
    dist = tmp_path_factory.mktemp("dist")
    site = tmp_path_factory.mktemp("site")
    for name in ("pyproject.toml", "PYPI_README.md", "LICENSE", "MANIFEST.in"):
        if (REPO_ROOT / name).is_file():
            shutil.copy(REPO_ROOT / name, source / name)
    for name in ("reversecore_mcp", "scripts"):
        shutil.copytree(
            REPO_ROOT / name, source / name, ignore=shutil.ignore_patterns("__pycache__")
        )
    build = "import sys; from setuptools import build_meta; build_meta.build_wheel(sys.argv[1])"
    subprocess.run(
        [sys.executable, "-c", build, str(dist)],
        cwd=source,
        check=True,
        capture_output=True,
        timeout=100,
    )
    with zipfile.ZipFile(next(dist.glob("*.whl"))) as wheel:
        wheel.extractall(site)
    return site


def _run_installed(site: Path, workspace: Path, code: str) -> dict:
    """Run code against the unpacked wheel and return the JSON it prints last."""
    env = {**os.environ, "PYTHONPATH": str(site), "REVERSECORE_WORKSPACE": str(workspace)}
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=workspace,
        env=env,
        capture_output=True,
        text=True,
        timeout=100,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])


class TestInstalledWheel:
    def test_report_templates_are_shipped(self, installed_wheel, tmp_path):
        out = _run_installed(
            installed_wheel,
            tmp_path,
            "import asyncio, json\n"
            "from reversecore_mcp.tools.report import report_mcp_tools as m\n"
            "r = json.loads(asyncio.run(m.create_analysis_report()))\n"
            "print(json.dumps({'file': m.__file__, 'success': r['success'], 'r': r.get('error')}))\n",
        )

        assert Path(out["file"]).is_relative_to(installed_wheel.resolve())
        assert out["success"], out["r"]

    def test_angr_worker_is_shipped_where_it_is_looked_up(self, installed_wheel, tmp_path):
        out = _run_installed(
            installed_wheel,
            tmp_path,
            "import asyncio, json\n"
            "from reversecore_mcp.tools.analysis import symbolic_analysis as s\n"
            "r = asyncio.run(s.verify_path_and_get_args('/nonexistent/binary', 4096))\n"
            "print(json.dumps({'file': s.__file__, 'error': r.get('error')}))\n",
        )

        assert Path(out["file"]).is_relative_to(installed_wheel.resolve())
        assert out["error"] != "Worker script not found"


# ============================================================================
# CVE benchmark: no discovery without crash evidence
# ============================================================================


def _toolchain(monkeypatch, *, ready: bool) -> None:
    caps = SimpleNamespace(live_fuzzing_ready=ready, clang_available=ready, asan_supported=ready)
    monkeypatch.setattr(runner_module, "detect_capabilities", lambda **_: caps)


def _live_execution(monkeypatch, returncode: int, stderr: str) -> None:
    """Pretend the target compiled and its execution ended as given."""
    _toolchain(monkeypatch, ready=True)
    monkeypatch.setattr(
        LiveTargetCompilerRunner, "compile_target", lambda *a, **k: Path("/nonexistent/bin")
    )
    monkeypatch.setattr(
        LiveTargetCompilerRunner,
        "execute_live_target",
        lambda *a, **k: (returncode, stderr, 0.01),
    )


@pytest.fixture
def cve_runner() -> BenchmarkRunner:
    return BenchmarkRunner(corpus_dir=CORPUS_DIR)


@pytest.fixture
def cve_target(cve_runner):
    return cve_runner.corpus_loader.load_corpus()[0]


class TestCveBenchmarkEvidence:
    @pytest.mark.asyncio
    async def test_a_run_without_a_crash_discovers_nothing(
        self, monkeypatch, cve_runner, cve_target
    ):
        _live_execution(monkeypatch, 0, "")

        result = await cve_runner.run_target(cve_target)

        assert result.status == "MISSED"
        assert result.is_true_positive is False
        assert result.predicted_cwe == "UNKNOWN"
        assert result.predicted_cvss == 0.0
        assert "no crash evidence" in result.details["summary"]

    @pytest.mark.asyncio
    async def test_a_sanitizer_crash_is_discovered(self, monkeypatch, cve_runner, cve_target):
        log = (CORPUS_DIR / cve_target.fixtures.asan_crash_log).read_text(encoding="utf-8")
        _live_execution(monkeypatch, -6, log)

        result = await cve_runner.run_target(cve_target)

        assert result.status == "DISCOVERED"
        assert result.total_executions == 1
        assert result.details["execution_mode"] == "live"

    @pytest.mark.asyncio
    async def test_a_bare_fault_signal_does_not_borrow_the_ground_truth_rating(
        self, monkeypatch, cve_runner, cve_target
    ):
        _live_execution(monkeypatch, -11, "")

        result = await cve_runner.run_target(cve_target)

        assert result.status == "DISCOVERED"
        assert result.predicted_cwe == "UNKNOWN"
        assert result.predicted_cvss == 0.0

    @pytest.mark.asyncio
    async def test_a_timeout_is_an_error_not_a_verdict(self, monkeypatch, cve_runner, cve_target):
        _live_execution(monkeypatch, -1, "Live target execution timed out after 30.0s")

        result = await cve_runner.run_target(cve_target)

        assert result.status == "ERROR"
        assert result.is_true_positive is False

    def test_timeouts_do_not_count_as_crashes_while_minimizing(
        self, monkeypatch, cve_target, tmp_path
    ):
        _live_execution(monkeypatch, -1, "Live target execution timed out after 3.0s")

        data, ratio = LiveTargetCompilerRunner.run_live_poc_minimization(
            target=cve_target, compiled_bin=tmp_path, raw_poc=b"A" * 32
        )

        assert (data, ratio) == (b"A" * 32, 0.0)

    @pytest.mark.asyncio
    async def test_missing_poc_fixture_is_not_replaced_by_filler(
        self, monkeypatch, cve_runner, cve_target
    ):
        _live_execution(monkeypatch, 0, "")
        target = cve_target.model_copy(deep=True)
        target.fixtures.raw_crash_poc = "targets/missing.bin"

        result = await cve_runner.run_target(target, options=ExecutionOptions(auto_fallback=False))

        assert result.status == "ERROR"
        assert "fixture" in result.error_message

    @pytest.mark.asyncio
    async def test_missing_toolchain_without_fallback_is_an_error(
        self, monkeypatch, cve_runner, cve_target
    ):
        _toolchain(monkeypatch, ready=False)

        result = await cve_runner.run_target(
            cve_target, options=ExecutionOptions(auto_fallback=False)
        )

        assert result.status == "ERROR"
        assert result.is_true_positive is False

    @pytest.mark.asyncio
    async def test_fallback_results_are_labelled_as_simulated(self, monkeypatch, cve_runner):
        _toolchain(monkeypatch, ready=False)

        scorecard = await cve_runner.run_suite()

        assert scorecard.simulated_count == scorecard.total_targets
        assert {r.details["execution_mode"] for r in scorecard.target_results} == {"mock_fallback"}
        markdown = BenchmarkReporter.to_markdown(scorecard)
        assert f"Simulated (fixture replay):** {scorecard.total_targets}" in markdown
        # Nothing was executed, so no metric may be shown as passed.
        assert "`SIMULATED`" in markdown
        assert "`PASS`" not in markdown


# ============================================================================
# Engine comparison: a missing engine has no results
# ============================================================================


class TestEngineEvidence:
    @pytest.mark.asyncio
    async def test_missing_fission_reports_an_error(self, monkeypatch, tmp_path):
        monkeypatch.setattr(engine_module.shutil, "which", lambda *a, **k: None)
        adapter = engine_module.FissionEngineAdapter()

        result = await adapter.analyze(tmp_path / "absent.bin", ["main"])

        assert result.error_message
        assert result.functions_count == 0
        assert result.symbols_recovery_rate_pct == 0.0
        assert result.entry_point_found is False
        assert await adapter.decompile_function(tmp_path / "absent.bin", "main") is None

    @pytest.mark.asyncio
    async def test_failing_fission_run_reports_an_error(self, tmp_path):
        fake = tmp_path / "fission"
        fake.write_text("#!/bin/sh\nexit 3\n", encoding="utf-8")
        fake.chmod(0o755)
        binary = tmp_path / "sample.bin"
        binary.write_bytes(b"\x7fELF")

        result = await engine_module.FissionEngineAdapter(str(fake)).analyze(binary)

        assert result.error_message
        assert result.symbols_recovery_rate_pct == 0.0

    @pytest.mark.asyncio
    async def test_unavailable_engine_has_no_averages(self, monkeypatch, tmp_path):
        monkeypatch.setattr(engine_module.shutil, "which", lambda *a, **k: None)
        binary = tmp_path / "sample.bin"
        binary.write_bytes(b"\x7fELF")
        engines = engine_module.EngineBenchmarkRunner([engine_module.FissionEngineAdapter()])

        summary = await engines.run_comparison([(binary, ["main"])])

        metrics = summary.engine_metrics["fission"]
        assert metrics["status"] == "unavailable"
        assert metrics["avg_symbol_recovery_rate_pct"] is None
        markdown = UnifiedBenchmarkReporter.to_markdown(
            UnifiedBenchmarkScorecardSummary(engine_summary=summary)
        )
        assert "n/a" in markdown


# ============================================================================
# Triage and sandbox benchmarks: a missing fixture or failed tool scores nothing
# ============================================================================


def _triage_truth(path: Path, **overrides) -> TriageGroundTruth:
    values = {
        "target_id": "t",
        "target_file": str(path),
        "category": "binary",
        "expected_format": "ELF",
        "expected_arch": "x86_64",
        "expected_risk_level": "MEDIUM",
        "expected_mitigations": {"nx": False},
    }
    return TriageGroundTruth(**{**values, **overrides})


def _dynamic_truth(path: Path) -> DynamicSandboxGroundTruth:
    return DynamicSandboxGroundTruth(
        target_id="d",
        binary_path=str(path),
        expected_syscalls=["execve"],
        anti_debug_present=True,
    )


class TestTriageEvidence:
    @pytest.mark.asyncio
    async def test_missing_fixture_is_skipped_in_live_mode(self, tmp_path):
        summary = await TriageBenchmarkRunner().run_suite([_triage_truth(tmp_path / "absent")])

        assert summary.target_results[0].status == "SKIPPED"
        assert (summary.success_count, summary.skipped_count) == (0, 1)
        assert summary.triage_accuracy_pct == 0.0
        assert summary.avg_mitigations_accuracy_pct == 0.0

    @pytest.mark.asyncio
    async def test_failed_tool_is_an_error(self, monkeypatch, tmp_path):
        from reversecore_mcp.tools.common import meta_tools

        sample = tmp_path / "sample"
        sample.write_bytes(b"\x7fELF")
        monkeypatch.setattr(
            meta_tools, "analyze_binary", AsyncMock(return_value=failure("E", "r2 exploded"))
        )

        result = await TriageBenchmarkRunner().evaluate_target(_triage_truth(sample))

        assert result.status == "ERROR"
        assert "r2 exploded" in result.error_message
        assert result.mitigations_accuracy_pct == 0.0

    @pytest.mark.asyncio
    async def test_live_output_is_read_from_the_meta_tool_shape(self, monkeypatch, tmp_path):
        from reversecore_mcp.tools.common import meta_tools

        sample = tmp_path / "sample"
        sample.write_bytes(b"\x7fELF")
        data = {
            "file": {"format": "ELF", "architecture": "X86_64"},
            "mitigations": {},
            "dangerous_apis": [{"matched_api": "strcpy", "cwe": "CWE-120"}],
        }
        monkeypatch.setattr(meta_tools, "analyze_binary", AsyncMock(return_value=success(data)))
        truth = _triage_truth(
            sample, expected_dangerous_apis=["strcpy"], expected_cwe_candidates=["CWE-120"]
        )

        result = await TriageBenchmarkRunner().evaluate_target(truth)

        assert result.format_matched and result.arch_matched and result.cwe_matched
        assert result.dangerous_apis_recall_pct == 100.0
        # Neither value was reported, so neither may be scored as a match.
        assert result.risk_level_predicted == "UNKNOWN"
        assert result.mitigations_accuracy_pct == 0.0

    @pytest.mark.asyncio
    async def test_mock_mode_results_are_labelled(self, tmp_path):
        runner = TriageBenchmarkRunner(mock_mode=True)

        summary = await runner.run_suite([_triage_truth(tmp_path / "absent")])

        assert summary.simulated_count == 1
        assert summary.target_results[0].details["execution_mode"] == "mock"


class TestDynamicEvidence:
    @pytest.mark.asyncio
    async def test_missing_fixture_is_skipped_in_live_mode(self, tmp_path):
        runner = DynamicSandboxBenchmarkRunner()

        summary = await runner.run_suite([_dynamic_truth(tmp_path / "absent")])

        assert summary.target_results[0].status == "SKIPPED"
        assert (summary.success_count, summary.skipped_count) == (0, 1)
        assert summary.anti_debug_bypass_rate_pct == 0.0
        assert summary.containment_enforcement_rate_pct == 0.0

    @pytest.mark.asyncio
    async def test_failed_trace_is_an_error(self, monkeypatch, tmp_path):
        from reversecore_mcp.tools.dynamic import sandbox_tracer

        sample = tmp_path / "sample"
        sample.write_bytes(b"\x7fELF")
        monkeypatch.setattr(
            sandbox_tracer, "trace_execution", AsyncMock(return_value=failure("E", "no sandbox"))
        )

        result = await DynamicSandboxBenchmarkRunner().evaluate_target(_dynamic_truth(sample))

        assert result.status == "ERROR"
        assert result.anti_debug_bypassed is False
        assert result.seccomp_containment_verified is False

    @pytest.mark.asyncio
    async def test_unreported_evidence_is_not_filled_from_ground_truth(self, monkeypatch, tmp_path):
        from reversecore_mcp.tools.dynamic import sandbox_tracer

        sample = tmp_path / "sample"
        sample.write_bytes(b"\x7fELF")
        monkeypatch.setattr(
            sandbox_tracer,
            "trace_execution",
            AsyncMock(return_value=success({"isolation_backend": "bwrap"})),
        )

        result = await DynamicSandboxBenchmarkRunner().evaluate_target(_dynamic_truth(sample))

        assert result.status == "UNVERIFIED"
        assert result.anti_debug_bypassed is False
        assert result.seccomp_containment_verified is False
        assert "not report" in result.error_message
