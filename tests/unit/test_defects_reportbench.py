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

import pytest
import yaml

import reversecore_mcp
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
def report_tools(monkeypatch, tmp_path):
    """The ReportTools instance the MCP tool functions use, writing into tmp_path."""
    monkeypatch.setattr(report_mcp_tools, "_report_tools", None)
    return report_mcp_tools.get_report_tools(output_dir=tmp_path / "reports")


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
