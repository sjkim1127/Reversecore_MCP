#!/usr/bin/env python3
"""Benchmark footprint and performance metrics across Reversecore MCP tool profiles.

Measures for each profile:
1. Registered tool count
2. MCP input schema size (compact JSON bytes & KB)
3. Schema token/bytes reduction vs. 'full' baseline
4. Cold-start import and registration latency (ms)
5. Count of imported reversecore_mcp modules (pre-import isolation efficiency)
6. Peak RSS memory (MB)

Outputs a comprehensive Markdown report to docs/benchmarks/profile_footprint.md
or machine-readable JSON via --json.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, cast

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DOCS_OUTPUT = ROOT / "docs" / "benchmarks" / "profile_footprint.md"

PROFILES = ["full", "static", "malware", "forensics", "vuln-research", "tiered"]

# Expected tool counts per profile (derived from plugin memberships + core task queue)
EXPECTED_PROFILE_TOOL_COUNTS = {
    "full": 196,
    "static": 135,
    "malware": 110,
    "forensics": 84,
    "vuln-research": 141,
    "tiered": 18,
}

SUBPROCESS_WORKER_CODE = """
import asyncio
import json
import os
import resource
import sys
import time
from pathlib import Path
from fastmcp import FastMCP
from reversecore_mcp.core.loader import PluginLoader

async def run_benchmark(profile: str) -> None:
    t0 = time.perf_counter()
    mcp = FastMCP(name=f"bench_{profile}")
    loader = PluginLoader(profile=profile)
    tools_dir = Path("reversecore_mcp/tools").resolve()
    plugins = loader.discover_plugins(str(tools_dir), "reversecore_mcp.tools")
    for p in plugins:
        p.register(mcp)

    # Core task queue tool
    from reversecore_mcp.core.task_queue import get_job_result
    mcp.tool()(get_job_result)

    # Setup tiered mode if profile is tiered
    from reversecore_mcp.core.tiered import setup_tiered_mode
    setup_tiered_mode(mcp, profile)

    tools_raw = await mcp.list_tools()
    tools_list = tools_raw if isinstance(tools_raw, list) else list(tools_raw.values())
    t1 = time.perf_counter()

    schema = [
        {
            "name": t.name,
            "description": t.description or "",
            "inputSchema": t.parameters,
        }
        for t in sorted(tools_list, key=lambda x: x.name)
    ]
    schema_json = json.dumps(schema, separators=(",", ":"), sort_keys=True)

    rc_modules = [m for m in sys.modules if m.startswith("reversecore_mcp")]
    maxrss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    rss_mb = (maxrss / (1024 * 1024)) if sys.platform == "darwin" else (maxrss / 1024)

    payload = {
        "profile": profile,
        "tool_count": len(tools_list),
        "schema_bytes": len(schema_json),
        "schema_kb": round(len(schema_json) / 1024, 1),
        "cold_start_ms": round((t1 - t0) * 1000, 1),
        "rc_modules": len(rc_modules),
        "rss_mb": round(rss_mb, 1),
    }
    print("BENCHMARK_RESULT:" + json.dumps(payload))

if __name__ == "__main__":
    asyncio.run(run_benchmark(sys.argv[1]))
"""


def measure_profile(profile: str) -> dict[str, Any]:
    """Execute benchmark in an isolated interpreter subprocess."""
    proc = subprocess.run(
        [sys.executable, "-c", SUBPROCESS_WORKER_CODE, profile],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    for line in proc.stdout.splitlines():
        if line.startswith("BENCHMARK_RESULT:"):
            payload = line.removeprefix("BENCHMARK_RESULT:")
            return cast(dict[str, Any], json.loads(payload))
    raise RuntimeError(
        f"Failed to extract benchmark result for profile '{profile}':\n{proc.stderr}"
    )


def run_all_benchmarks() -> list[dict[str, Any]]:
    """Run benchmarks across all standard profiles and calculate reductions."""
    results: list[dict[str, Any]] = []
    baseline_bytes = 0

    for profile in PROFILES:
        data = measure_profile(profile)
        if profile == "full":
            baseline_bytes = data["schema_bytes"]
            data["schema_reduction_pct"] = 0.0
            data["token_estimate"] = round(data["schema_bytes"] / 4)
            data["tokens_saved"] = 0
        else:
            diff = baseline_bytes - data["schema_bytes"]
            pct = round((diff / baseline_bytes) * 100, 1) if baseline_bytes else 0.0
            data["schema_reduction_pct"] = pct
            data["token_estimate"] = round(data["schema_bytes"] / 4)
            data["tokens_saved"] = round(diff / 4)
        results.append(data)

    return results


def render_markdown_report(results: list[dict[str, Any]]) -> str:
    """Generate professional Markdown documentation for profile footprint."""
    lines: list[str] = [
        "# Reversecore MCP Tool Profile Footprint & Benchmark",
        "",
        "Reversecore MCP provides **modular tool profiles** (`REVERSECORE_PROFILE`) that allow AI clients",
        "to load only the specific toolsets required for their analysis domain. This eliminates unnecessary",
        "LLM context window consumption, lowers API token costs, decreases cold-start latency, and avoids",
        "tool hallucinations caused by excessive schema exposure.",
        "",
        "---",
        "",
        "## Profile Benchmark Matrix",
        "",
        "| Profile | Registered Tools | Schema Size (Bytes) | Schema Size (KB) | Schema Reduction | Est. Context Tokens (~4B/tok) | Tokens Saved | Cold Start | Loaded Modules | Peak RSS |",
        "|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|",
    ]

    for r in results:
        prof = f"`{r['profile']}`"
        reduction = (
            "Baseline (0%)"
            if r["schema_reduction_pct"] == 0.0
            else f"**-{r['schema_reduction_pct']}%**"
        )
        tokens_saved = "—" if r["tokens_saved"] == 0 else f"**+{r['tokens_saved']:,} tok**"
        lines.append(
            f"| {prof} | {r['tool_count']} | {r['schema_bytes']:,} B | {r['schema_kb']} KB | "
            f"{reduction} | ~{r['token_estimate']:,} | {tokens_saved} | {r['cold_start_ms']} ms | "
            f"{r['rc_modules']} | {r['rss_mb']} MB |"
        )

    from reversecore_mcp.core.tiered import TIER1_CORE_TOOLS, TIER2_ROUTER_TOOLS

    by = {r["profile"]: r for r in results}
    full_count = by["full"]["tool_count"]
    tiered_core = len(TIER1_CORE_TOOLS)
    tiered_router = len(TIER2_ROUTER_TOOLS)

    def saved(profile: str) -> str:
        return f"~{int(round(by[profile]['tokens_saved'], -2)):,} tokens"

    def pct(profile: str) -> str:
        return f"{by[profile]['schema_reduction_pct']}%"

    bullet_makers = [
        (
            "tiered",
            lambda: (
                f"- **`tiered` profile (Router)**: Reduces schema size by **{pct('tiered')}**, exposing {tiered_core} core tools + {tiered_router} router tools ({by['tiered']['tool_count']} total) and freeing up **{saved('tiered')}** in every conversation context."
            ),
        ),
        (
            "forensics",
            lambda: (
                f"- **`forensics` profile**: Reduces schema size by **{pct('forensics')}**, freeing up **{saved('forensics')}**."
            ),
        ),
        (
            "malware",
            lambda: (
                f"- **`malware` profile**: Cuts tool count from {full_count} to {by['malware']['tool_count']} (**-{pct('malware')} schema reduction**), preserving **{saved('malware')}**."
            ),
        ),
        (
            "static",
            lambda: (
                f"- **`static` profile**: Focuses strictly on reverse engineering and decompilation, trimming **{saved('static')}** (**-{pct('static')}**)."
            ),
        ),
        (
            "vuln-research",
            lambda: (
                f"- **`vuln-research` profile**: Trims **{saved('vuln-research')}** (**-{pct('vuln-research')}**) while keeping full CVE hunter, fuzzing, and static analysis suites."
            ),
        ),
    ]
    profile_bullets = [make() for name, make in bullet_makers if name in by]

    lines.extend(
        [
            "",
            "---",
            "",
            "## Architectural Insights & Benefits",
            "",
            "### 1. LLM Context Window & Token Efficiency",
            "In MCP (Model Context Protocol), clients fetch the full tool list and JSON schema during session initialization.",
            f"With the `full` profile ({full_count} tools), the schema payload is approximately **{by['full']['schema_kb']} KB (~{by['full']['token_estimate']:,} tokens)**.",
            "By selecting a focused profile:",
            *profile_bullets,
            "",
            "### 2. Pre-Import Module Isolation",
            "Reversecore MCP implements a pre-import filter (`MODULE_TO_PLUGIN_NAME` manifest in `PluginLoader`).",
            "When a profile excludes a subsystem (such as Volatility or Scapy in the `static` profile),",
            "Python skips walking and importing those module trees entirely. This guarantees:",
            "- Faster cold-start initialization.",
            "- Zero import-time side effects from unneeded libraries.",
            "- Minimal memory footprint.",
            "",
            "---",
            "",
            "## Profile Recommendations by Domain",
            "",
            "| Analysis Task | Recommended Profile | Key Included Toolsets |",
            "|---|---|---|",
            f"| **Context-Optimized Orchestration (Router)** | `REVERSECORE_PROFILE=tiered` | {tiered_core} Core tools + {tiered_router} Router/Agent tools (`call_expert_agent`, `search_tools`, `execute_domain_tool`) with on-demand access to all {full_count} tools |",
            "| **Binary Reversing & Disassembly** | `REVERSECORE_PROFILE=static` | Radare2, r2ghidra, LIEF, strings, binwalk, static analysis, reports |",
            "| **Malware Triage & Reverse Engineering** | `REVERSECORE_PROFILE=malware` | Dynamic sandbox tracing, memory dumper, network capture, Seccomp profiles, API hooking, YARA, packer detection, dormant hunter, deobfuscator, anti-analysis, reports |",
            "| **Incident Response & Memory/PCAP** | `REVERSECORE_PROFILE=forensics` | Memory forensics (Volatility3), network PCAP (Scapy), disk forensics, artifacts |",
            "| **Vulnerability Hunting & Fuzzing** | `REVERSECORE_PROFILE=vuln-research` | CVE hunter, ASan triager, harness synthesizer, hybrid fuzzing, Radare2, source auditor |",
            f"| **Enterprise All-in-One** | `REVERSECORE_PROFILE=full` | All {full_count} tools across all domains (default) |",
            "",
            "---",
            "",
            "## How to Enable Profiles",
            "",
            "### Environment Variable",
            "```bash",
            "export REVERSECORE_PROFILE=tiered",
            "python server.py",
            "```",
            "",
            "### Docker",
            "```bash",
            "docker run -i --rm \\",
            "  -v /path/to/samples:/app/workspace \\",
            "  -e REVERSECORE_WORKSPACE=/app/workspace \\",
            "  -e REVERSECORE_PROFILE=tiered \\",
            "  -e MCP_TRANSPORT=stdio \\",
            "  ghcr.io/sjkim1127/reversecore_mcp:3.2.1",
            "```",
            "",
            "### MCP Client Configuration (`claude_desktop_config.json`)",
            "```json",
            "{",
            '  "mcpServers": {',
            '    "reversecore-tiered": {',
            '      "command": "docker",',
            '      "args": [',
            '        "run", "-i", "--rm",',
            '        "-v", "/Users/username/samples:/app/workspace",',
            '        "-e", "REVERSECORE_WORKSPACE=/app/workspace",',
            '        "-e", "REVERSECORE_PROFILE=tiered",',
            '        "-e", "MCP_TRANSPORT=stdio",',
            '        "ghcr.io/sjkim1127/reversecore_mcp:3.2.1"',
            "      ]",
            "    }",
            "  }",
            "}",
            "```",
        ]
    )

    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark Reversecore MCP tool profiles")
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_DOCS_OUTPUT,
        help="Path to write Markdown benchmark report",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON benchmark results")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Validate tool counts match expected definitions and report exists",
    )
    args = parser.parse_args()

    results = run_all_benchmarks()

    if args.check:
        errors: list[str] = []
        for r in results:
            prof = r["profile"]
            expected = EXPECTED_PROFILE_TOOL_COUNTS.get(prof)
            if r["tool_count"] != expected:
                errors.append(
                    f"Profile '{prof}' tool count mismatch: expected {expected}, got {r['tool_count']}"
                )
        if not args.output.exists():
            errors.append(f"Benchmark report missing at {args.output}")

        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        print("Profile benchmark check passed: all tool counts match expectations.")
        return 0

    if args.json:
        print(json.dumps(results, indent=2))
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    report_content = render_markdown_report(results)
    args.output.write_text(report_content, encoding="utf-8")
    print(f"Benchmark report written to {args.output}")
    for r in results:
        red = f"-{r['schema_reduction_pct']}%" if r["schema_reduction_pct"] else "baseline"
        print(
            f"  {r['profile']:<14}: {r['tool_count']:>3} tools | {r['schema_kb']:>5} KB ({red}) | {r['cold_start_ms']} ms"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
