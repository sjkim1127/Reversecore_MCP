# Reversecore MCP Tool Profile Footprint & Benchmark

Reversecore MCP provides **modular tool profiles** (`REVERSECORE_PROFILE`) that allow AI clients
to load only the specific toolsets required for their analysis domain. This eliminates unnecessary
LLM context window consumption, lowers API token costs, decreases cold-start latency, and avoids
tool hallucinations caused by excessive schema exposure.

---

## Profile Benchmark Matrix

| Profile | Registered Tools | Schema Size (Bytes) | Schema Size (KB) | Schema Reduction | Est. Context Tokens (~4B/tok) | Tokens Saved | Cold Start | Loaded Modules | Peak RSS |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| `full` | 196 | 165,071 B | 161.2 KB | Baseline (0%) | ~41,268 | — | 1410.5 ms | 176 | 200.1 MB |
| `static` | 135 | 105,866 B | 103.4 KB | **-35.9%** | ~26,466 | **+14,801 tok** | 1034.0 ms | 162 | 195.6 MB |
| `malware` | 110 | 108,760 B | 106.2 KB | **-34.1%** | ~27,190 | **+14,078 tok** | 1018.3 ms | 174 | 196.3 MB |
| `forensics` | 84 | 64,197 B | 62.7 KB | **-61.1%** | ~16,049 | **+25,218 tok** | 810.6 ms | 150 | 193.7 MB |
| `vuln-research` | 141 | 111,620 B | 109.0 KB | **-32.4%** | ~27,905 | **+13,363 tok** | 1023.8 ms | 162 | 197.6 MB |
| `tiered` | 18 | 13,148 B | 12.8 KB | **-92.0%** | ~3,287 | **+37,981 tok** | 1165.3 ms | 174 | 196.2 MB |

---

## Architectural Insights & Benefits

### 1. LLM Context Window & Token Efficiency
In MCP (Model Context Protocol), clients fetch the full tool list and JSON schema during session initialization.
With the `full` profile (196 tools), the schema payload is approximately **161.2 KB (~41,268 tokens)**.
By selecting a focused profile:
- **`tiered` profile (Router)**: Reduces schema size by **92.0%**, exposing 15 core tools + 3 router tools (18 total) and freeing up **~38,000 tokens** in every conversation context.
- **`forensics` profile**: Reduces schema size by **61.1%**, freeing up **~25,200 tokens**.
- **`malware` profile**: Cuts tool count from 196 to 110 (**-34.1% schema reduction**), preserving **~14,100 tokens**.
- **`static` profile**: Focuses strictly on reverse engineering and decompilation, trimming **~14,800 tokens** (**-35.9%**).
- **`vuln-research` profile**: Trims **~13,400 tokens** (**-32.4%**) while keeping full CVE hunter, fuzzing, and static analysis suites.

### 2. Pre-Import Module Isolation
Reversecore MCP implements a pre-import filter (`MODULE_TO_PLUGIN_NAME` manifest in `PluginLoader`).
When a profile excludes a subsystem (such as Volatility or Scapy in the `static` profile),
Python skips walking and importing those module trees entirely. This guarantees:
- Faster cold-start initialization.
- Zero import-time side effects from unneeded libraries.
- Minimal memory footprint.

---

## Profile Recommendations by Domain

| Analysis Task | Recommended Profile | Key Included Toolsets |
|---|---|---|
| **Context-Optimized Orchestration (Router)** | `REVERSECORE_PROFILE=tiered` | 15 Core tools + 3 Router/Agent tools (`call_expert_agent`, `search_tools`, `execute_domain_tool`) with on-demand access to all 196 tools |
| **Binary Reversing & Disassembly** | `REVERSECORE_PROFILE=static` | Radare2, r2ghidra, LIEF, strings, binwalk, static analysis, reports |
| **Malware Triage & Reverse Engineering** | `REVERSECORE_PROFILE=malware` | Dynamic sandbox tracing, memory dumper, network capture, Seccomp profiles, API hooking, YARA, packer detection, dormant hunter, deobfuscator, anti-analysis, reports |
| **Incident Response & Memory/PCAP** | `REVERSECORE_PROFILE=forensics` | Memory forensics (Volatility3), network PCAP (Scapy), disk forensics, artifacts |
| **Vulnerability Hunting & Fuzzing** | `REVERSECORE_PROFILE=vuln-research` | CVE hunter, ASan triager, harness synthesizer, hybrid fuzzing, Radare2, source auditor |
| **Enterprise All-in-One** | `REVERSECORE_PROFILE=full` | All 196 tools across all domains (default) |

---

## How to Enable Profiles

### Environment Variable
```bash
export REVERSECORE_PROFILE=tiered
python server.py
```

### Docker
```bash
docker run -i --rm \
  -v /path/to/samples:/app/workspace \
  -e REVERSECORE_WORKSPACE=/app/workspace \
  -e REVERSECORE_PROFILE=tiered \
  -e MCP_TRANSPORT=stdio \
  ghcr.io/sjkim1127/reversecore_mcp:3.3.0
```

### MCP Client Configuration (`claude_desktop_config.json`)
```json
{
  "mcpServers": {
    "reversecore-tiered": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm",
        "-v", "/Users/username/samples:/app/workspace",
        "-e", "REVERSECORE_WORKSPACE=/app/workspace",
        "-e", "REVERSECORE_PROFILE=tiered",
        "-e", "MCP_TRANSPORT=stdio",
        "ghcr.io/sjkim1127/reversecore_mcp:3.3.0"
      ]
    }
  }
}
```
