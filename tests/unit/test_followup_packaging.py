"""Regression tests for the packaging, release check and CVE benchmark follow-ups."""

import glob
import shutil
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from packaging.requirements import Requirement

from scripts import check_release_metadata, run_cve_benchmark

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10
    import tomli as tomllib

ROOT = Path(__file__).resolve().parents[2]
PACKAGE_DIR = ROOT / "reversecore_mcp"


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
