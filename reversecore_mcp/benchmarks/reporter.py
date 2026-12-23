"""Benchmark Reporting and Serialization Engine.

Provides formatting utilities to serialize BenchmarkScorecardSummary into
GFM Markdown reports, structured JSON, and persist them across target directories.
"""

from __future__ import annotations

from pathlib import Path

from reversecore_mcp.benchmarks.models import (
    BenchmarkScorecardSummary,
    UnifiedBenchmarkScorecardSummary,
)


def _simulated_note(simulated: int, total: int) -> str:
    """Markdown line warning that results were not observed, or an empty string."""
    if not simulated:
        return ""
    return (
        f"**Simulated (fixture replay):** {simulated} of {total} results were not produced "
        "by running anything and are not evidence of detection capability.\n"
    )


def _status(passed: bool, attempted: int, simulated: int, unverified: int = 0) -> str:
    """Status badge of a metric; nothing passes on skipped, simulated or unverified results."""
    if not attempted:
        return "SKIPPED"
    if simulated >= attempted:
        return "SIMULATED"
    if unverified >= attempted:
        return "UNVERIFIED"
    return "PASS" if passed else "WARN"


class BenchmarkReporter:
    """Formatter and exporter for benchmark scorecard summaries."""

    @staticmethod
    def to_json(summary: BenchmarkScorecardSummary, indent: int = 2) -> str:
        """Serialize benchmark scorecard summary into a JSON string.

        Args:
            summary: Aggregated benchmark scorecard summary.
            indent: Indentation level.

        Returns:
            JSON string representation.
        """
        return summary.to_json(indent=indent)

    @staticmethod
    def to_markdown(summary: BenchmarkScorecardSummary) -> str:
        """Generate a GitHub Flavored Markdown (GFM) evaluation report.

        Args:
            summary: Aggregated benchmark scorecard summary.

        Returns:
            Markdown formatted evaluation report string.
        """

        def badge(passed: bool) -> str:
            return _status(passed, summary.total_targets, summary.simulated_count)

        tpr_status = badge(summary.discovery_rate_tpr_pct >= 75.0)
        cwe_status = badge(summary.cwe_exact_match_rate_pct >= 75.0)
        cvss_status = badge(summary.cvss_tolerance_match_rate_pct >= 75.0)
        poc_status = badge(summary.avg_poc_reduction_pct >= 50.0)
        found_status = badge(summary.discovered_count > 0)

        md = f"""# 🎯 Reversecore_MCP CVE Discovery Benchmark Evaluation Report

**Generated:** {summary.execution_timestamp}
**Duration:** {summary.total_duration_seconds:.2f}s
**Total Targets:** {summary.total_targets}
**Overall Discovery Rate (TPR):** {summary.discovery_rate_tpr_pct:.1f}%
{_simulated_note(summary.simulated_count, summary.total_targets)}
## 📊 Executive Scorecard

| Metric | Score / Value | Status |
| :--- | :--- | :--- |
| **True Positive Rate (TPR)** | {summary.discovered_count}/{summary.total_targets} ({summary.discovery_rate_tpr_pct:.1f}%) | `{tpr_status}` |
| **Mean Time-to-Crash (MTTC)** | {summary.mean_time_to_crash_seconds}s | `{found_status}` |
| **Average PoC Minimization** | {summary.avg_poc_reduction_pct:.1f}% reduction | `{poc_status}` |
| **CWE Exact Match Rate** | {summary.cwe_exact_match_rate_pct:.1f}% (Hierarchical: {summary.cwe_hierarchical_match_rate_pct:.1f}%) | `{cwe_status}` |
| **CVSS v3.1 Mean Absolute Error** | MAE: {summary.cvss_mean_absolute_error:.2f} (Tolerance: {summary.cvss_tolerance_match_rate_pct:.1f}%) | `{cvss_status}` |
| **Severity Concordance** | {summary.severity_concordance_rate_pct:.1f}% | `{found_status}` |

---

## 🔬 Target Evaluation Breakdown

| Target ID | Vulnerability Class | GT CWE | Pred CWE | Match | GT CVSS | Pred CVSS | Δ | TTC (s) | PoC Red % | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
"""
        for r in summary.target_results:
            match_badge = (
                "EXACT"
                if r.cwe_exact_match
                else ("HIER" if r.cwe_hierarchical_match else "MISMATCH")
            )
            if r.error_message:
                sanitized_err = r.error_message.replace("|", "/").replace("`", "")
                status_badge = (
                    f"{r.status}: {sanitized_err}"
                    if not sanitized_err.startswith("Error:")
                    else sanitized_err
                )
            elif r.is_true_positive:
                status_badge = "DISCOVERED"
            else:
                status_badge = r.status
            if str(r.details.get("execution_mode", "")).startswith("mock"):
                status_badge += " (simulated)"

            md += (
                f"| `{r.target_id}` | `{r.vulnerability_class}` | `{r.ground_truth_cwe}` | "
                f"`{r.predicted_cwe}` | `{match_badge}` | `{r.ground_truth_cvss:.1f}` | "
                f"`{r.predicted_cvss:.1f}` | `{r.cvss_delta:.2f}` | {r.time_to_crash_seconds:.3f}s | "
                f"{r.poc_reduction_percentage:.1f}% | `{status_badge}` |\n"
            )

        md += """
---

## 🧩 Vulnerability Class Stratification

| Vulnerability Class | Total | Discovered (TP) | Missed (FN) | TPR (%) | Avg TTC (s) | Avg PoC Reduction |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
"""
        for vc, stats in sorted(summary.class_breakdown.items()):
            md += (
                f"| **{vc}** | {stats.get('total', 0)} | {stats.get('discovered', 0)} | "
                f"{stats.get('missed', 0)} | {stats.get('tpr_pct', 0.0):.1f}% | "
                f"{stats.get('avg_ttc_s', 0.0):.3f}s | {stats.get('avg_reduction_pct', 0.0):.1f}% |\n"
            )

        md += "\n---\n*Report auto-generated by Reversecore_MCP Benchmark Suite.*\n"
        return md

    @classmethod
    def save_reports(
        cls,
        summary: BenchmarkScorecardSummary,
        output_dir: str | Path,
        output_format: str = "both",
    ) -> dict[str, Path]:
        """Save formatted reports to the target directory.

        Args:
            summary: Aggregated benchmark scorecard summary.
            output_dir: Directory path where reports will be saved.
            output_format: Output format ('markdown', 'json', or 'both').

        Returns:
            Dictionary mapping format ('markdown', 'json') to Path of created file.
        """
        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        saved: dict[str, Path] = {}

        fmt = output_format.strip().lower()

        if fmt in ("markdown", "both", "md"):
            md_path = out_path / "benchmark_report.md"
            md_path.write_text(cls.to_markdown(summary), encoding="utf-8")
            saved["markdown"] = md_path

        if fmt in ("json", "both"):
            json_path = out_path / "benchmark_summary.json"
            json_path.write_text(cls.to_json(summary, indent=2), encoding="utf-8")
            saved["json"] = json_path

        return saved


class UnifiedBenchmarkReporter:
    """Formatter and exporter for multi-domain unified benchmark scorecards."""

    @staticmethod
    def to_json(summary: UnifiedBenchmarkScorecardSummary, indent: int = 2) -> str:
        """Serialize unified benchmark scorecard summary to JSON string."""
        return summary.to_json(indent=indent)

    @classmethod
    def to_markdown(cls, summary: UnifiedBenchmarkScorecardSummary) -> str:
        """Generate a comprehensive multi-domain Markdown evaluation report."""
        md = f"""# Reversecore_MCP Unified Multi-Domain Benchmark Report

**Generated:** {summary.execution_timestamp}
**Total Suite Duration:** {summary.total_duration_seconds:.2f}s

## Multi-Domain Benchmark Overview

| Evaluation Domain | Targets | Primary Metric | Result | Status |
| :--- | :--- | :--- | :--- | :--- |
"""
        if summary.cve_summary:
            cve = summary.cve_summary
            tpr_st = _status(
                cve.discovery_rate_tpr_pct >= 75.0, cve.total_targets, cve.simulated_count
            )
            md += f"| **CVE Discovery & Reproduction** | {cve.total_targets} | True Positive Rate (TPR) | `{cve.discovery_rate_tpr_pct:.1f}%` ({cve.discovered_count}/{cve.total_targets}) | `{tpr_st}` |\n"
        if summary.triage_summary:
            tr = summary.triage_summary
            scored = tr.total_targets - tr.skipped_count
            tr_st = _status(tr.triage_accuracy_pct >= 80.0, scored, tr.simulated_count)
            md += f"| **Layer 1 Meta-tool Triage** | {tr.total_targets} | Triage Accuracy | `{tr.triage_accuracy_pct:.1f}%` ({tr.success_count}/{scored}) | `{tr_st}` |\n"
        if summary.dynamic_summary:
            dyn = summary.dynamic_summary
            dyn_st = _status(
                dyn.containment_enforcement_rate_pct >= 80.0,
                dyn.total_targets - dyn.skipped_count,
                dyn.simulated_count,
                dyn.unverified_count,
            )
            md += f"| **Dynamic Execution Sandbox** | {dyn.total_targets} | Containment Enforcement | `{dyn.containment_enforcement_rate_pct:.1f}%` (Syscall Cov: {dyn.avg_syscall_coverage_pct:.1f}%) | `{dyn_st}` |\n"
        if summary.engine_summary:
            eng = summary.engine_summary
            md += f"| **Multi-Engine Benchmarks** | {eng.total_targets} | Engines Compared | `{len(eng.engines_evaluated)} engines` ({', '.join(eng.engines_evaluated)}) | `INFO` |\n"

        # Section 1: Triage
        if summary.triage_summary:
            tr = summary.triage_summary
            md += f"""
---

## Layer 1 Meta-Tool Triage Evaluation

- **Total Targets:** {tr.total_targets}
- **Skipped (missing fixture):** {tr.skipped_count}
- **Simulated (mock mode):** {tr.simulated_count}
- **Accuracy Rate:** {tr.triage_accuracy_pct:.1f}%
- **Mean Latency:** {tr.mean_latency_seconds:.3f}s
- **Mitigations Accuracy:** {tr.avg_mitigations_accuracy_pct:.1f}%
- **Dangerous APIs Recall:** {tr.avg_dangerous_apis_recall_pct:.1f}%
- **Risk Level Concordance:** {tr.risk_concordance_rate_pct:.1f}%
- **Average Token Footprint:** ~{tr.avg_estimated_tokens} tokens / 1-turn response

| Target ID | Latency | Format/Arch | Mitig Acc % | API Recall % | CWE Found | Risk Predicted | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
"""
            for r in tr.target_results:
                md += (
                    f"| `{r.target_id}` | {r.latency_seconds:.3f}s | "
                    f"`{r.format_matched and r.arch_matched}` | {r.mitigations_accuracy_pct:.1f}% | "
                    f"{r.dangerous_apis_recall_pct:.1f}% | `{','.join(r.cwe_candidates_found) or 'None'}` | "
                    f"`{r.risk_level_predicted}` | `{r.status}` |\n"
                )

        # Section 2: Dynamic Sandbox
        if summary.dynamic_summary:
            dyn = summary.dynamic_summary
            bypass_rate = (
                f"{dyn.anti_debug_bypass_rate_pct:.1f}%" if dyn.anti_debug_target_count else "n/a"
            )
            md += f"""
---

## Dynamic Execution Sandbox & Tracing

- **Total Targets:** {dyn.total_targets}
- **Skipped (missing fixture):** {dyn.skipped_count}
- **Unverified (evidence not reported):** {dyn.unverified_count}
- **Simulated (mock mode):** {dyn.simulated_count}
- **Mean Latency:** {dyn.mean_latency_seconds:.3f}s
- **Syscall Coverage:** {dyn.avg_syscall_coverage_pct:.1f}%
- **Anti-Debug Bypass Rate:** {bypass_rate}
- **Network Beacon Detection:** {dyn.network_beacon_detection_rate_pct:.1f}%
- **Containment Enforcement:** {dyn.containment_enforcement_rate_pct:.1f}%

| Target ID | Backend | Latency | Syscalls (Cov %) | Anti-Debug Bypass | Beacons Detected | Containment OK | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
"""
            for dr in dyn.target_results:
                md += (
                    f"| `{dr.target_id}` | `{dr.isolation_backend}` | {dr.latency_seconds:.3f}s | "
                    f"{dr.syscalls_captured_count} ({dr.syscall_coverage_pct:.1f}%) | "
                    f"`{dr.anti_debug_bypassed}` | `{len(dr.network_beacons_detected)}` | "
                    f"`{dr.seccomp_containment_verified}` | `{dr.status}` |\n"
                )

        # Section 3: Engine Comparison
        if summary.engine_summary:
            eng = summary.engine_summary
            md += """
---

## Multi-Engine Comparative Evaluation (Radare2 vs Fission vs Mock)

| Engine | Analyses Completed | Total Funcs Recovered | Avg Latency (s) | Symbol Recovery % | Decompilation Ready |
| :--- | :--- | :--- | :--- | :--- | :--- |
"""
            for name, m in eng.engine_metrics.items():
                latency = m.get("avg_latency_seconds", 0.0)
                recovery = m.get("avg_symbol_recovery_rate_pct", 0.0)
                md += (
                    f"| **{name}** | {m.get('successful_analyses', 0)}/{m.get('total_targets', 0)} | "
                    f"{m.get('total_functions_recovered', 0)} | "
                    f"{'n/a' if latency is None else f'{latency:.4f}s'} | "
                    f"{'n/a' if recovery is None else f'{recovery:.1f}%'} | "
                    f"`{m.get('decompilation_support_count', 0) > 0}` |\n"
                )

        # Section 4: CVE Discovery
        if summary.cve_summary:
            md += "\n---\n" + BenchmarkReporter.to_markdown(summary.cve_summary)

        md += "\n---\n*Report auto-generated by Reversecore_MCP Unified Benchmark Suite.*\n"
        return md

    @classmethod
    def save_reports(
        cls,
        summary: UnifiedBenchmarkScorecardSummary,
        output_dir: str | Path,
        output_format: str = "both",
    ) -> dict[str, Path]:
        """Save formatted unified reports to target directory."""
        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        saved: dict[str, Path] = {}

        fmt = output_format.strip().lower()

        if fmt in ("markdown", "both", "md"):
            md_path = out_path / "unified_benchmark_report.md"
            md_path.write_text(cls.to_markdown(summary), encoding="utf-8")
            saved["markdown"] = md_path

        if fmt in ("json", "both"):
            json_path = out_path / "unified_benchmark_summary.json"
            json_path.write_text(cls.to_json(summary, indent=2), encoding="utf-8")
            saved["json"] = json_path

        return saved
