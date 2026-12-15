#!/usr/bin/env python3
"""Keep numeric claims in the README files and AGENTS.md equal to the real project.

Facts are measured, never typed by hand:

* tool totals and per-profile tool counts / schema sizes -> the live FastMCP registry
  (via ``scripts/benchmark_profiles.py``),
* unit-test count -> ``pytest --collect-only`` over ``tests/unit``,
* enforced coverage floor -> ``--cov-fail-under`` in ``pytest.ini``,
* measured coverage -> an optional Cobertura ``coverage.xml`` (``--coverage-xml``),
* Python source file count -> ``reversecore_mcp/**/*.py``.

Usage:
    python scripts/sync_docs_stats.py --write                 # rewrite the docs
    python scripts/sync_docs_stats.py --check                 # fail on drift (CI)
    python scripts/sync_docs_stats.py --check --coverage-xml coverage.xml

Counts that change with every merged PR (tests) are written rounded down to a
hundred with a trailing ``+``; ``--check`` accepts any README value that is not
above the real count and not more than 10% below it, so adding one test never
breaks CI.
"""

from __future__ import annotations

import argparse
import importlib.util
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

READMES = [
    ROOT / "README.md",
    ROOT / "README.ko.md",
    ROOT / "README.ja.md",
    ROOT / "README.zh-CN.md",
]
AGENTS = ROOT / "AGENTS.md"
PYTEST_INI = ROOT / "pytest.ini"
from reversecore_mcp.core.tiered import TIER1_CORE_TOOLS  # noqa: E402

PROFILE_ROWS = ("tiered", "full", "vuln-research", "static", "malware", "forensics")


@dataclass(frozen=True)
class Facts:
    tools_total: int
    profiles: dict[str, dict[str, float]]
    unit_tests: int
    min_coverage: int
    coverage: int | None
    source_files: int
    core_tools: int

    @property
    def tests_floor(self) -> int:
        """Unit-test count rounded down to a hundred, for prose and badges."""
        return self.unit_tests // 100 * 100


# --------------------------------------------------------------------------- facts
def _load_benchmark_module():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(
        "_benchmark_profiles", ROOT / "scripts" / "benchmark_profiles.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _count_unit_tests() -> int:
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "tests/unit",
            "--collect-only",
            "-q",
            "--no-cov",
            "-p",
            "no:cacheprovider",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    match = re.search(r"(\d+) tests? collected", proc.stdout)
    if not match:
        raise RuntimeError(
            f"Could not count unit tests:\n{proc.stdout[-500:]}\n{proc.stderr[-500:]}"
        )
    return int(match.group(1))


def _min_coverage() -> int:
    match = re.search(r"--cov-fail-under=(\d+)", PYTEST_INI.read_text(encoding="utf-8"))
    if not match:
        raise RuntimeError("pytest.ini has no --cov-fail-under")
    return int(match.group(1))


def _measured_coverage(xml_path: Path | None) -> int | None:
    if xml_path is None:
        return None
    rate = float(ET.parse(xml_path).getroot().attrib["line-rate"])
    return round(rate * 100)


def gather_facts(coverage_xml: Path | None) -> Facts:
    bench = _load_benchmark_module()
    results = bench.run_all_benchmarks()
    profiles = {r["profile"]: r for r in results}
    return Facts(
        tools_total=int(profiles["full"]["tool_count"]),
        profiles=profiles,
        unit_tests=_count_unit_tests(),
        min_coverage=_min_coverage(),
        coverage=_measured_coverage(coverage_xml),
        source_files=sum(1 for _ in (ROOT / "reversecore_mcp").rglob("*.py")),
        core_tools=len(TIER1_CORE_TOOLS),
    )


# ------------------------------------------------------------------------ rewriting
@dataclass(frozen=True)
class Rule:
    """One numeric claim: ``pattern`` finds it, ``repl`` writes the measured value.

    ``files`` lists the docs in which the claim must exist; a rule that stops matching
    there means the wording changed and the rule needs updating (silent rot guard).
    """

    name: str
    pattern: str
    repl: Callable[[re.Match[str]], str]
    files: frozenset[str]
    flags: int = 0

    def apply(self, text: str) -> str:
        return re.sub(self.pattern, self.repl, text, flags=self.flags)

    def found(self, text: str) -> bool:
        return re.search(self.pattern, text, flags=self.flags) is not None


EN = "README.md"
KO = "README.ko.md"
JA = "README.ja.md"
ZH = "README.zh-CN.md"
ALL = frozenset({EN, KO, JA, ZH})


def _rules(f: Facts) -> list[Rule]:
    t = f.tools_total
    core = f.core_tools
    tiered_total = int(f.profiles["tiered"]["tool_count"])
    rules = [
        Rule(
            "tools: TOC anchor",
            r"#tool-catalog-\d+-tools",
            lambda m: f"#tool-catalog-{t}-tools",
            ALL,
        ),
        Rule(
            "tools: any of the N",
            r"(any of the )\d+( specialized tools)",
            lambda m: f"{m[1]}{t}{m[2]}",
            frozenset({EN}),
        ),
        Rule(
            "tiered: core (en)",
            r"\b\d+( daily core tools| core tools \+ 3 sub-agent)",
            lambda m: f"{core}{m[1]}",
            frozenset({EN}),
        ),
        Rule(
            "tiered: Tier-1 heading",
            r"(Tier-1: Daily Core Tools \()\d+( tools\))",
            lambda m: f"{m[1]}{core}{m[2]}",
            frozenset({EN}),
        ),
        Rule(
            "tiered: total (en)",
            r"(only |Tiered Mode: )\d+( (?:high-frequency|essential) tools)",
            lambda m: f"{m[1]}{tiered_total}{m[2]}",
            frozenset({EN}),
        ),
        Rule(
            "tiered: core (ko)",
            r"(핵심 (?:보안 )?도구 )\d+(개)|\d+(개 코어 도구)",
            lambda m: _core_ko(m, core),
            frozenset({KO}),
        ),
        Rule(
            "tiered: core (ja)",
            r"(コア(?:セキュリティ)?ツール)\d+(個)|（\d+(コア)",
            lambda m: _core_ja(m, core),
            frozenset({JA}),
        ),
        Rule(
            "tiered: core (zh)",
            r"\d+( 个日常核心工具| 核心工具| 个高频核心安全工具)",
            lambda m: f"{core}{m[1]}",
            frozenset({ZH}),
        ),
        Rule(
            "tools: all N tools",
            r"(?i)\b(all )\d+( tools)",
            lambda m: f"{m[1]}{t}{m[2]}",
            frozenset({EN}),
        ),
        Rule(
            "tools: catalog link",
            r"(\()\d+( Tools\)\]\(docs/TOOLS\.md)",
            lambda m: f"{m[1]}{t}{m[2]}",
            frozenset({EN}),
        ),
        Rule(
            "tools: ko",
            r"\d+(개 전체 도구|개\)\]|개의 전문)",
            lambda m: f"{t}{m[1]}",
            frozenset({KO}),
        ),
        Rule(
            "tools: ja",
            r"(全|\()\d+(個のツール|個の専門|個\)\])",
            lambda m: f"{m[1]}{t}{m[2]}",
            frozenset({JA}),
        ),
        Rule(
            "tools: zh",
            r"(全部 |\(|\*\*)\d+( 个工具|个\)\]| 个专业)",
            lambda m: f"{m[1]}{t}{m[2]}",
            frozenset({ZH}),
        ),
        Rule(
            "tests: badge",
            r"badge/tests-\d+(?:%2B)?(%20passed)",
            lambda m: f"badge/tests-{f.tests_floor}%2B{m[1]}",
            ALL,
        ),
        Rule(
            "tests: prose",
            r"(\*\*)[\d,]+\+? (unit tests\*\*)",
            lambda m: f"{m[1]}{f.tests_floor:,}+ {m[2]}",
            frozenset({EN}),
        ),
        Rule(
            "tests: tree",
            r"(unit/\s+# )[\d,]+\+? (unit tests)",
            lambda m: f"{m[1]}{f.tests_floor:,}+ {m[2]}",
            frozenset({EN}),
        ),
        Rule(
            "coverage: floor prose",
            r"\(\d+% minimum enforced in CI\)",
            lambda m: f"({f.min_coverage}% minimum enforced in CI)",
            frozenset({EN}),
        ),
        Rule(
            "coverage: floor contributing",
            r"(coverage must not drop below )\d+%",
            lambda m: f"{m[1]}{f.min_coverage}%",
            frozenset({EN}),
        ),
        Rule(
            "mypy: file count",
            r"(errors across |Mypy type check \()\d+( files)",
            lambda m: f"{m[1]}{f.source_files}{m[2]}",
            frozenset({EN}),
        ),
        Rule(
            "AGENTS: coverage + tests",
            r"(\*\*Test Coverage\*\*: )\d+%\+ with [\d,]+\+ tests",
            lambda m: f"{m[1]}{f.min_coverage}%+ with {f.tests_floor:,}+ tests",
            frozenset({"AGENTS.md"}),
        ),
        Rule(
            "AGENTS: must exceed",
            r"must (?:exceed|be at least) \d+%",
            lambda m: f"must be at least {f.min_coverage}%",
            frozenset({"AGENTS.md"}),
        ),
        Rule(
            "AGENTS: threshold",
            r"(coverage threshold is )\d+%",
            lambda m: f"{m[1]}{f.min_coverage}%",
            frozenset({"AGENTS.md"}),
        ),
    ]
    if f.coverage is not None:
        rules += [
            Rule(
                "coverage: badge",
                r"badge/coverage-\d+(%25)",
                lambda m: f"badge/coverage-{f.coverage}{m[1]}",
                ALL,
            ),
            Rule(
                "coverage: prose",
                r"\*\*\d+% code coverage\*\*",
                lambda m: f"**{f.coverage}% code coverage**",
                frozenset({EN}),
            ),
        ]
    return rules


def _core_ko(m: re.Match[str], core: int) -> str:
    return f"{m[1]}{core}{m[2]}" if m[1] else f"{core}{m[3]}"


def _core_ja(m: re.Match[str], core: int) -> str:
    return f"{m[1]}{core}{m[2]}" if m[1] else f"（{core}{m[3]}"


def _rewrite_profile_rows(text: str, f: Facts) -> str:
    out: list[str] = []
    for line in text.split("\n"):
        row = re.match(r"\| `(" + "|".join(PROFILE_ROWS) + r")` \| \*\*\d+\*\* \|", line)
        if row and row[1] in f.profiles:
            p = f.profiles[row[1]]
            count_kb = rf"\g<1>{int(p['tool_count'])}\g<2>{p['schema_kb']}\g<3>"
            line = re.sub(r"(\*\*)\d+(\*\* \| ~?)[\d.]+( KB)", count_kb, line, count=1)
            if row[1] != "full":
                line = re.sub(
                    r"\*\*-[\d.]+%\*\*", f"**-{p['schema_reduction_pct']}%**", line, count=1
                )
                saved = f"{int(round(p['tokens_saved'], -2)):,}"
                line = re.sub(r"\(~[\d,]+ (tokens|토큰)\)", rf"(~{saved} \g<1>)", line, count=1)
        out.append(line)
    return "\n".join(out)


def _rewrite_tiered_percent(text: str, pct: float) -> str:
    """Refresh the tiered reduction quoted in prose (the table row is handled above)."""
    out = []
    for line in text.split("\n"):
        if re.search(r"tiered|Tiered", line) and not line.lstrip().startswith("| `tiered`"):
            line = re.sub(r"(?<![\d.])(-?)9\d\.\d%", lambda m: f"{m[1]}{pct}%", line)
        out.append(line)
    return "\n".join(out)


def render(path: Path, text: str, facts: Facts) -> tuple[str, list[str]]:
    """Return (rewritten text, rules that should match in this file but do not)."""
    missing: list[str] = []
    for rule in _rules(facts):
        if path.name not in rule.files:
            continue
        if not rule.found(text):
            missing.append(rule.name)
            continue
        text = rule.apply(text)
    if path in READMES:
        text = _rewrite_profile_rows(text, facts)
        text = _rewrite_tiered_percent(text, facts.profiles["tiered"]["schema_reduction_pct"])
    return text, missing


# ------------------------------------------------------------------------------ check
# Values that move with every merged PR; --check tolerates drift in these instead of
# demanding an exact match, so adding one test never fails CI.
_VOLATILE = [
    r"badge/tests-(\d+)",
    r"\*\*([\d,]+)\+? unit tests\*\*",
    r"# ([\d,]+)\+? unit tests",
    r"\bwith ([\d,]+)\+ tests",
]
_VOLATILE_COVERAGE = [r"badge/coverage-(\d+)%25", r"\*\*(\d+)% code coverage\*\*"]


def _mask(text: str) -> str:
    for pat in (*_VOLATILE, *_VOLATILE_COVERAGE):
        text = re.sub(pat, lambda m: m[0].replace(m[1], "#"), text)
    return text


def _tolerance_errors(text: str, facts: Facts) -> list[str]:
    errors: list[str] = []
    for pat in _VOLATILE:
        for m in re.finditer(pat, text):
            claimed = int(m[1].replace(",", ""))
            if claimed > facts.unit_tests or claimed < facts.unit_tests * 0.9:
                errors.append(f"claims {claimed} tests, real unit-test count is {facts.unit_tests}")
    if facts.coverage is not None:
        for pat in _VOLATILE_COVERAGE:
            for m in re.finditer(pat, text):
                claimed = int(m[1])
                if not facts.coverage - 2 <= claimed <= facts.coverage + 1:
                    errors.append(f"claims {claimed}% coverage, measured {facts.coverage}%")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="rewrite the docs in place")
    mode.add_argument("--check", action="store_true", help="exit 1 if any doc is stale")
    parser.add_argument(
        "--coverage-xml", type=Path, help="Cobertura XML with the measured coverage"
    )
    args = parser.parse_args()

    facts = gather_facts(args.coverage_xml)
    print(
        f"facts: tools={facts.tools_total} unit_tests={facts.unit_tests} "
        f"min_cov={facts.min_coverage}% cov={facts.coverage} files={facts.source_files}"
    )

    problems: list[str] = []
    for path in [*READMES, AGENTS]:
        original = path.read_text(encoding="utf-8")
        updated, missing = render(path, original, facts)
        problems += [f"{path.name}: rule '{n}' matched nothing (wording changed?)" for n in missing]
        if args.check:
            if _mask(updated) != _mask(original):
                problems.append(f"{path.name}: numeric claims are out of date")
            problems += [f"{path.name}: {e}" for e in _tolerance_errors(original, facts)]
        elif updated != original:
            path.write_text(updated, encoding="utf-8")
            print(f"updated {path.name}")

    for line in problems:
        print(f"ERROR: {line}", file=sys.stderr)
    if problems:
        if args.check:
            print("Run: python scripts/sync_docs_stats.py --write", file=sys.stderr)
        return 1
    print("docs stats are in sync" if args.check else "done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
