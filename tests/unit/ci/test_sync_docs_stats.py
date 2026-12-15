"""Unit tests for scripts/sync_docs_stats.py (documentation statistics sync)."""

from __future__ import annotations

from pathlib import Path

import pytest

from scripts import sync_docs_stats as sds

PROFILES = {
    "full": {"tool_count": 196, "schema_kb": 161.2, "schema_reduction_pct": 0.0, "tokens_saved": 0},
    "tiered": {
        "tool_count": 18,
        "schema_kb": 12.8,
        "schema_reduction_pct": 92.0,
        "tokens_saved": 37981,
    },
}


def _facts(coverage: int | None = 86) -> sds.Facts:
    return sds.Facts(
        tools_total=196,
        profiles=PROFILES,  # type: ignore[arg-type]
        unit_tests=3879,
        min_coverage=85,
        coverage=coverage,
        source_files=197,
        core_tools=15,
    )


def _rule(name: str, facts: sds.Facts | None = None) -> sds.Rule:
    return next(r for r in sds._rules(facts or _facts()) if r.name == name)


def test_tests_floor_rounds_down_to_hundreds():
    assert _facts().tests_floor == 3800


@pytest.mark.parametrize(
    ("rule", "before", "after"),
    [
        ("tools: all N tools", "keeping all 186 tools callable", "keeping all 196 tools callable"),
        ("tools: TOC anchor", "(#tool-catalog-186-tools)", "(#tool-catalog-196-tools)"),
        ("tools: ko", "186개 전체 도구를", "196개 전체 도구를"),
        ("tools: ja", "全186個のツール", "全196個のツール"),
        ("tools: zh", "全部 186 个工具", "全部 196 个工具"),
        (
            "tests: badge",
            "badge/tests-3086%20passed-brightgreen",
            "badge/tests-3800%2B%20passed-brightgreen",
        ),
        ("tests: prose", "- **1,957 unit tests** passing", "- **3,800+ unit tests** passing"),
        ("coverage: badge", "badge/coverage-88%25-green", "badge/coverage-86%25-green"),
        ("tiered: core (en)", "Exposes 12 daily core tools", "Exposes 15 daily core tools"),
        (
            "tiered: total (en)",
            "exposing **only 15 high-frequency tools**",
            "exposing **only 18 high-frequency tools**",
        ),
        ("tiered: core (ko)", "일상 핵심 도구 12개 +", "일상 핵심 도구 15개 +"),
        ("tiered: core (ja)", "コアツール12個＋", "コアツール15個＋"),
        ("tiered: core (zh)", "12 个日常核心工具", "15 个日常核心工具"),
        ("AGENTS: must exceed", "(must exceed 54%)", "(must be at least 85%)"),
    ],
)
def test_rules_rewrite_known_phrasings(rule: str, before: str, after: str):
    assert _rule(rule).apply(before) == after


def test_profile_rows_are_rewritten_from_measured_values():
    row = "| `tiered` | **15** | ~11.5 KB | **-94.4%** (~28,500 tokens) | text |"
    out = sds._rewrite_profile_rows(row, _facts())
    assert out == "| `tiered` | **18** | ~12.8 KB | **-92.0%** (~38,000 tokens) | text |"
    full = "| `full` | **186** | 144.2 KB | Baseline (0%) | text |"
    assert sds._rewrite_profile_rows(full, _facts()) == (
        "| `full` | **196** | 161.2 KB | Baseline (0%) | text |"
    )


def test_tiered_percent_is_rewritten_only_on_tiered_prose_lines():
    text = "tiered mode saves 94.4%\nunrelated 97.5% line"
    assert (
        sds._rewrite_tiered_percent(text, 92.0) == "tiered mode saves 92.0%\nunrelated 97.5% line"
    )


def test_check_tolerates_test_count_drift_but_not_stale_numbers():
    facts = _facts()
    # Slightly below the real count is fine; adding tests must not fail CI.
    assert sds._tolerance_errors("badge/tests-3800%2B%20passed", facts) == []
    # Far below (stale) and above (impossible) are both errors.
    assert sds._tolerance_errors("badge/tests-3086%20passed", facts)
    assert sds._tolerance_errors("badge/tests-4000%2B%20passed", facts)
    # Measured coverage within tolerance passes, stale coverage fails.
    assert sds._tolerance_errors("badge/coverage-85%25-green", facts) == []
    assert sds._tolerance_errors("badge/coverage-88%25-green", facts)
    assert sds._tolerance_errors("badge/coverage-50%25-green", _facts(coverage=None)) == []


def test_mask_hides_volatile_numbers_only():
    a = "badge/tests-3086%20passed and 196 tools"
    b = "badge/tests-3800%2B%20passed and 196 tools"
    assert sds._mask(a).replace("%2B", "") == sds._mask(b).replace("%2B", "")
    assert sds._mask("196 tools") != sds._mask("186 tools")


def test_missing_rule_is_reported_instead_of_silently_skipped(tmp_path: Path):
    readme = tmp_path / "README.md"
    _, missing = sds.render(readme, "nothing numeric here", _facts())
    assert "tools: all N tools" in missing


def test_repo_docs_are_in_sync_with_static_facts():
    """The committed docs must contain every claim the script maintains."""
    for path in [*sds.READMES, sds.AGENTS]:
        _, missing = sds.render(path, path.read_text(encoding="utf-8"), _facts())
        assert missing == [], f"{path.name}: {missing}"
