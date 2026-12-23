"""Tiered Tools & Multi-Agent Mode for Reversecore_MCP.

Exposes a compact, high-efficiency daily toolset (~15 tools) to LLM clients
(Cursor, Claude Code, Windsurf, Claude Desktop, Antigravity, etc.) instead of
exposing every registered tool simultaneously, reducing prompt context token consumption
by >90% while providing seamless on-demand access to every specialized tool
via domain expert sub-agents and a universal execution router.
"""

from __future__ import annotations

import difflib
import json
from abc import ABC, abstractmethod
from collections.abc import Sequence
from typing import Any

from fastmcp import FastMCP

from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.result import ToolResult, failure, success

logger = get_logger(__name__)

# ==============================================================================
# Tier 1: Daily Essential Core & Progressive Disclosure Meta Tools (15 tools)
# ==============================================================================
TIER1_CORE_TOOLS: list[str] = [
    # Layer 1 Progressive Disclosure Meta-Tools (1-Turn Orchestration Entrypoints)
    "analyze_binary",  # 1-turn unified binary triage, format, mitigations, decompilation preview
    "triage_incident",  # 1-turn DFIR incident triage (PCAP, Memory dump, Disk artifacts)
    "investigate_vulnerability",  # 1-turn exploitability scoring, crash triage, dangerous APIs
    # Essential Daily Tools
    "run_file",  # File type, arch, compiler, MIME
    "Radare2_open_file",  # Open binary session
    "Radare2_close_file",  # Close binary session
    "Radare2_list_functions",  # Enumerate functions & symbols
    "Radare2_disassemble_function",  # Disassemble assembly code
    "Radare2_decompile_function",  # Decompile pseudo-C via r2ghidra
    "Radare2_list_strings",  # Extract data strings
    "extract_iocs",  # Extract IP/URL/Domain/Host IOCs
    "run_yara",  # Scan against YARA detection rules
    "parse_binary_with_lief",  # Parse headers, imports, sections, security features
    "create_analysis_report",  # Generate structured summary report
    "get_server_health",  # Server health, uptime, workspace status
]

# ==============================================================================
# Tier 2: Tiered Router & Sub-Agent Tools (3 tools)
# ==============================================================================
TIER2_ROUTER_TOOLS: list[str] = [
    "call_expert_agent",  # High-level domain expert sub-agent dispatcher
    "search_tools",  # Dynamic capability search across every registered tool
    "execute_domain_tool",  # Universal on-demand router to execute any tool
]

TIERED_TOOL_NAMES: set[str] = set(TIER1_CORE_TOOLS + TIER2_ROUTER_TOOLS)


# ==============================================================================
# Sub-Agent Run Bookkeeping
# ==============================================================================
def _tool_error(payload: Any) -> dict[str, Any] | None:
    """Describe the failure a tool payload reports, or return None if it succeeded.

    Args:
        payload: Structured content of a tool call. FastMCP wraps ``ToolResult``
            return values as ``{"result": {...}}``.

    Returns:
        ``error_code``, ``message``, ``hint``, ``retryable``, ``recovery_hint`` and
        ``details`` of the failure, or None.
    """
    body = payload
    if isinstance(body, dict) and set(body) == {"result"}:
        body = body["result"]
    if not isinstance(body, dict) or (
        body.get("ok") is not False and body.get("status") != "error"
    ):
        return None

    info = body.get("error")
    nested: dict[str, Any] = info if isinstance(info, dict) else {}
    message = body.get("message") or nested.get("message") or info or "The tool reported an error."
    return {
        "error_code": str(body.get("error_code") or nested.get("code") or "TOOL_ERROR"),
        "message": str(message),
        "hint": body.get("hint"),
        "retryable": bool(nested.get("retryable", False)),
        "recovery_hint": nested.get("recovery_hint"),
        "details": body.get("details"),
    }


class _AgentRun:
    """Collects the steps of one sub-agent run and derives its status from them."""

    def __init__(self, server_mcp: FastMCP) -> None:
        self._server_mcp = server_mcp
        self._problems: list[str] = []
        self.invoked: list[str] = []
        self.findings: list[dict[str, Any]] = []
        self.needs_input: list[str] = []

    async def call(self, step: str, tool: str, arguments: dict[str, Any]) -> None:
        """Run one tool and record whether it succeeded."""
        result = await _call_tool_safe(self._server_mcp, tool, arguments)
        self.invoked.append(tool)
        error = _tool_error(result)
        if error:
            self._problems.append(f"{tool} failed: {error['message'][:200]}")
        self._record(step, tool, "error" if error else "success", result)

    def skip(self, step: str, tool: str, parameter: str, reason: str) -> None:
        """Record a step that cannot run because the caller did not supply an input."""
        self.needs_input.append(parameter)
        self._problems.append(f"{tool} not run: {reason}")
        self._record(step, tool, "needs_input", {"missing_parameter": parameter, "message": reason})

    def _record(self, step: str, tool: str, status: str, result: dict[str, Any]) -> None:
        self.findings.append({"step": step, "tool": tool, "status": status, "result": result})

    def report(
        self, agent: DomainSubAgent, task: str, file_path: str, activity: str
    ) -> dict[str, Any]:
        """Build the agent report.

        The status is ``success`` when every step succeeded, ``partial`` when only
        some did and ``error`` when none did.
        """
        succeeded = any(f["status"] == "success" for f in self.findings)
        if not self._problems:
            status = "success"
            summary = (
                f"Completed {activity} for {file_path}. Invoked tools: {', '.join(self.invoked)}."
            )
        else:
            status = "partial" if succeeded else "error"
            verdict = "Partially completed" if succeeded else "Could not complete"
            summary = f"{verdict} {activity} for {file_path}: {'; '.join(self._problems)}"
        return {
            "agent": agent.name,
            "display_name": agent.display_name,
            "status": status,
            "task": task,
            "file_path": file_path,
            "tools_invoked": self.invoked,
            "findings": self.findings,
            "needs_input": self.needs_input,
            "summary": summary,
        }


# ==============================================================================
# Domain Sub-Agents
# ==============================================================================
class DomainSubAgent(ABC):
    """Abstract base class for a specialized domain sub-agent."""

    name: str
    display_name: str
    domain: str
    description: str
    primary_tools: list[str]

    @abstractmethod
    async def run(
        self,
        server_mcp: FastMCP,
        task: str,
        file_path: str,
        parameters: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute domain-specific analysis workflow."""
        pass


class VulnerabilityHunterAgent(DomainSubAgent):
    """Specialist sub-agent for vulnerability research, exploitability, ROP, heap, and crashes."""

    name = "vulnerability_hunter"
    display_name = "Vulnerability Research & Exploit Hunter"
    domain = "vulnerability_research"
    description = (
        "Specializes in dangerous API scanning, ROP gadget collection, heap exploit analysis, "
        "ASan/GDB crash triage, and automated vulnerability hunting."
    )
    primary_tools = [
        "vulnerability_hunter",
        "autonomous_vuln_hunt",
        "analyze_heap_exploit",
        "triage_crash",
        "build_rop_chain",
        "generate_poc_exploit",
    ]

    async def run(
        self,
        server_mcp: FastMCP,
        task: str,
        file_path: str,
        parameters: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        params = parameters or {}
        run = _AgentRun(server_mcp)
        task_lower = task.lower()
        crash_file = params.get("crash_file") or params.get("crash_log")

        # 1. Run primary static vulnerability scan
        await run.call(
            "static_vulnerability_scan", "vulnerability_hunter", {"file_path": file_path}
        )

        # 2. Check for ROP gadgets if task suggests exploitability
        if any(w in task_lower for w in ("rop", "gadget", "exploit", "chain")):
            await run.call("rop_gadgets", "build_rop_chain", {"file_path": file_path})

        # 3. Crash triage if a crash input is provided or requested
        if crash_file:
            await run.call(
                "crash_triage",
                "triage_crash",
                {"binary_path": file_path, "crash_file": crash_file},
            )
        elif "crash" in task_lower:
            run.skip(
                "crash_triage",
                "triage_crash",
                "crash_file",
                "pass parameters.crash_file (a crash input file in the workspace)",
            )

        # 4. Heap analysis if heap requested
        if "heap" in task_lower:
            heap_args: dict[str, Any] = {"file_path": file_path}
            if crash_file:
                heap_args["crash_file"] = crash_file
            if params.get("target_object"):
                heap_args["target_object"] = params["target_object"]
            await run.call("heap_exploit_analysis", "analyze_heap_exploit", heap_args)

        return run.report(self, task, file_path, "vulnerability assessment")


class ForensicsAgent(DomainSubAgent):
    """Specialist sub-agent for network PCAP, memory dumps, and disk forensics."""

    name = "forensics"
    display_name = "Digital Forensics & Incident Response (DFIR) Agent"
    domain = "forensics"
    description = (
        "Specializes in PCAP network traffic analysis, C2 extraction, Volatility3 memory dumps, "
        "and SleuthKit disk partition and MFT analysis."
    )
    primary_tools = [
        "pcap_analyze",
        "pcap_extract_c2",
        "pcap_extract_dns",
        "memory_analyze",
        "memory_detect_injections",
        "disk_list_files",
        "disk_analyze_mft",
        "artifact_timeline",
    ]

    async def run(
        self,
        server_mcp: FastMCP,
        task: str,
        file_path: str,
        parameters: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        params = parameters or {}
        run = _AgentRun(server_mcp)
        fp_lower = file_path.lower()
        task_lower = task.lower()

        # Network PCAP workflow
        if (
            any(fp_lower.endswith(ext) for ext in (".pcap", ".pcapng", ".cap"))
            or "pcap" in task_lower
        ):
            pcap_args = {"pcap_path": file_path}
            await run.call("pcap_traffic_overview", "pcap_analyze", pcap_args)
            await run.call("c2_traffic_extraction", "pcap_extract_c2", pcap_args)
            await run.call("dns_queries_extraction", "pcap_extract_dns", pcap_args)

        # Memory Dump workflow
        elif (
            any(fp_lower.endswith(ext) for ext in (".dmp", ".raw", ".vmem"))
            or "memory" in task_lower
        ):
            await run.call(
                "memory_process_list",
                "memory_analyze",
                {"dump_path": file_path, "plugin": params.get("plugin", "windows.pslist")},
            )
            await run.call(
                "code_injection_scan", "memory_detect_injections", {"dump_path": file_path}
            )

        # Disk & Filesystem workflow
        else:
            await run.call("disk_files", "disk_list_files", {"image_path": file_path})

        return run.report(self, task, file_path, "forensic analysis")


class MalwareSpecialistAgent(DomainSubAgent):
    """Specialist sub-agent for advanced malware triage, anti-analysis, and vaccine generation."""

    name = "malware_analyst"
    display_name = "Malware Triage & Threat Intelligence Agent"
    domain = "malware"
    description = (
        "Specializes in dormant backdoor discovery, CAPA capabilities mapping, anti-analysis evasion, "
        "and adaptive vaccine generation."
    )
    primary_tools = [
        "extract_iocs",
        "dormant_detector",
        "run_capa",
        "detect_anti_analysis",
        "adaptive_vaccine",
        "generate_advanced_yara_rule",
    ]

    async def run(
        self,
        server_mcp: FastMCP,
        task: str,
        file_path: str,
        parameters: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        params = parameters or {}
        run = _AgentRun(server_mcp)
        target = {"file_path": file_path}

        # 1. Extract network & host IOCs
        await run.call("iocs_extraction", "extract_iocs", target)

        # 2. Check for anti-analysis / sandbox evasion
        await run.call("anti_analysis_evasion", "detect_anti_analysis", target)

        # 3. Check for dormant logic / time-bombs
        await run.call("dormant_backdoors", "dormant_detector", target)

        # 4. CAPA capabilities mapping
        await run.call("capa_capabilities", "run_capa_quick", target)

        # 5. Adaptive vaccine generation if requested
        if "vaccine" in task.lower() or params.get("generate_vaccine"):
            threat_report = params.get("threat_report")
            if isinstance(threat_report, dict) and threat_report:
                await run.call(
                    "adaptive_vaccine",
                    "adaptive_vaccine",
                    {"threat_report": threat_report, "file_path": file_path},
                )
            else:
                run.skip(
                    "adaptive_vaccine",
                    "adaptive_vaccine",
                    "threat_report",
                    "pass parameters.threat_report (function, address, instruction and reason "
                    "of the threat)",
                )

        return run.report(self, task, file_path, "malware threat assessment")


class DeobfuscationAgent(DomainSubAgent):
    """Specialist sub-agent for packing detection, string decoding, and control-flow recovery."""

    name = "deobfuscator"
    display_name = "Deobfuscation & Unpacking Specialist"
    domain = "deobfuscation"
    description = (
        "Specializes in packer detection (DIE), encrypted strings decoding, API hash resolution, "
        "and control flow unflattening."
    )
    primary_tools = [
        "detect_packer",
        "run_deobfuscation_pipeline",
        "deobfuscate_strings",
        "resolve_api_hashes",
        "eliminate_dead_code",
    ]

    async def run(
        self,
        server_mcp: FastMCP,
        task: str,
        file_path: str,
        parameters: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        run = _AgentRun(server_mcp)
        target = {"file_path": file_path}

        # 1. Detect packer
        await run.call("packer_detection", "detect_packer", target)

        # 2. Run deobfuscation pipeline or string decryption
        await run.call("deobfuscation_pipeline", "run_deobfuscation_pipeline", target)

        # 3. Resolve API hashes if requested or relevant
        if "hash" in task.lower() or "api" in task.lower():
            await run.call("api_hashing_resolution", "resolve_api_hashes", target)

        return run.report(self, task, file_path, "deobfuscation analysis")


class SymbolicEngineAgent(DomainSubAgent):
    """Specialist sub-agent for symbolic execution, constraint solving, and taint analysis."""

    name = "symbolic_engine"
    display_name = "Symbolic Execution & Taint Analysis Engine"
    domain = "symbolic_execution"
    description = (
        "Specializes in path reachability proofs via angr, concrete argument synthesis, "
        "and dataflow taint tracking from sources to sinks."
    )
    primary_tools = [
        "verify_path_and_get_args",
        "taint_trace",
        "emulate_binary",
        "emulate_machine_code",
    ]

    async def run(
        self,
        server_mcp: FastMCP,
        task: str,
        file_path: str,
        parameters: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        params = parameters or {}
        run = _AgentRun(server_mcp)
        args: dict[str, Any] = {"file_path": file_path}

        if "taint" in task.lower():
            for plural, singular in (("sources", "source"), ("sinks", "sink")):
                value = params.get(plural) or params.get(singular)
                if value:
                    args[plural] = [value] if isinstance(value, str) else list(value)
            await run.call("taint_tracing", "taint_trace", args)
        else:
            address = params.get("target_addr") or params.get("target_address")
            if address:
                args["target_addr"] = hex(address) if isinstance(address, int) else address
                await run.call("symbolic_path_verification", "verify_path_and_get_args", args)
            else:
                run.skip(
                    "symbolic_path_verification",
                    "verify_path_and_get_args",
                    "target_addr",
                    "pass parameters.target_addr (the instruction address to reach)",
                )

        return run.report(self, task, file_path, "symbolic verification")


class DiffAnalystAgent(DomainSubAgent):
    """Specialist sub-agent for semantic binary diffing, 1-day patch review, and transfer."""

    name = "diff_analyst"
    display_name = "Patch Diff & 1-Day Vulnerability Analyst"
    domain = "diff_analysis"
    description = (
        "Specializes in semantic binary diffing, variant change detection, 1-day vulnerability inference, "
        "and cross-binary annotation transfer."
    )
    primary_tools = [
        "diff_binaries",
        "analyze_variant_changes",
        "patch_diff_1day",
        "analyze_patch_diff_auto",
        "match_functions_across_binaries",
        "transfer_annotations_across_binaries",
    ]

    async def run(
        self,
        server_mcp: FastMCP,
        task: str,
        file_path: str,
        parameters: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        params = parameters or {}
        run = _AgentRun(server_mcp)
        target_path = params.get("target_path") or params.get("file_path_b") or params.get("file_b")

        if target_path:
            await run.call(
                "1day_patch_diff",
                "patch_diff_1day",
                {"file_path_a": file_path, "file_path_b": target_path},
            )
        else:
            run.skip(
                "1day_patch_diff",
                "patch_diff_1day",
                "target_path",
                "pass parameters.target_path (the patched binary to compare against)",
            )

        report = run.report(self, task, file_path, "binary diff analysis")
        report["target_path"] = target_path
        return report


class SourceAuditorAgent(DomainSubAgent):
    """Specialist sub-agent for AST-based source code audits and feature reconstruction."""

    name = "source_auditor"
    display_name = "Static Source Code Security Auditor & Feature Reconstructor"
    domain = "source_audit"
    description = "Specializes in Python AST vulnerability scanning, C/C++ regex pattern security auditing, and feature code reconstruction."
    primary_tools = ["audit_source_code", "reconstruct_feature_code"]

    async def run(
        self,
        server_mcp: FastMCP,
        task: str,
        file_path: str,
        parameters: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        run = _AgentRun(server_mcp)
        params = parameters or {}
        addr_or_sym = (
            params.get("address") or params.get("symbol") or params.get("address_or_symbol")
        )

        if addr_or_sym:
            await run.call(
                "feature_reconstruction",
                "reconstruct_feature_code",
                {
                    "file_path": file_path,
                    "address_or_symbol": (
                        hex(addr_or_sym) if isinstance(addr_or_sym, int) else addr_or_sym
                    ),
                    "target_language": params.get("target_language", "c"),
                    "test_inputs": params.get("test_inputs"),
                },
            )
        else:
            await run.call("source_code_audit", "audit_source_code", {"file_path": file_path})

        return run.report(self, task, file_path, "source code operation")


class ModernRuntimeAgent(DomainSubAgent):
    """Specialist sub-agent for Go/Rust binaries, Electron ASAR bundles, and Unity IL2CPP games."""

    name = "modern_runtime"
    display_name = "Modern Application Runtime Analyzer (Go/Rust, Electron ASAR, Unity IL2CPP)"
    domain = "modern_runtimes"
    description = (
        "Specializes in stripped Go/Rust symbol and crate recovery, Electron .asar unpacking "
        "and IPC auditing, and Unity IL2CPP global-metadata.dat analysis."
    )
    primary_tools = [
        "inspect_go_rust_binary",
        "inspect_electron_asar",
        "inspect_unity_il2cpp",
        "inspect_analysis_view",
        "search_guidance",
        "read_guidance_section",
    ]

    async def run(
        self,
        server_mcp: FastMCP,
        task: str,
        file_path: str,
        parameters: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        params = parameters or {}
        run = _AgentRun(server_mcp)
        fp_lower = file_path.lower()
        task_lower = task.lower()

        if fp_lower.endswith(".asar") or "asar" in task_lower or "electron" in task_lower:
            await run.call(
                "electron_asar_inspection",
                "inspect_electron_asar",
                {
                    "file_path": file_path,
                    "extract_path": params.get("extract_path"),
                    "search_pattern": params.get("search_pattern"),
                    "detail": params.get("detail", "summary"),
                },
            )
        elif (
            fp_lower.endswith("global-metadata.dat")
            or "il2cpp" in task_lower
            or "unity" in task_lower
        ):
            await run.call(
                "unity_il2cpp_inspection",
                "inspect_unity_il2cpp",
                {
                    "metadata_path": file_path,
                    "binary_path": params.get("binary_path"),
                    "detail": params.get("detail", "summary"),
                },
            )
        else:
            await run.call(
                "go_rust_binary_inspection",
                "inspect_go_rust_binary",
                {"file_path": file_path, "detail": params.get("detail", "summary")},
            )

        return run.report(self, task, file_path, "modern runtime analysis")


# ==============================================================================
# Agent Registry
# ==============================================================================
class AgentRegistry:
    """Registry managing domain sub-agents and tool routing."""

    def __init__(self) -> None:
        self._agents: dict[str, DomainSubAgent] = {}
        self._alias_map: dict[str, str] = {}
        self._register_defaults()

    def _register_defaults(self) -> None:
        agents: list[DomainSubAgent] = [
            VulnerabilityHunterAgent(),
            ForensicsAgent(),
            MalwareSpecialistAgent(),
            DeobfuscationAgent(),
            SymbolicEngineAgent(),
            DiffAnalystAgent(),
            SourceAuditorAgent(),
            ModernRuntimeAgent(),
        ]
        for a in agents:
            self.register(a)

        # Standard Aliases
        aliases = {
            "vuln": "vulnerability_hunter",
            "cve": "vulnerability_hunter",
            "exploit": "vulnerability_hunter",
            "vulnerability": "vulnerability_hunter",
            "dfir": "forensics",
            "memory": "forensics",
            "pcap": "forensics",
            "disk": "forensics",
            "malware": "malware_analyst",
            "threat": "malware_analyst",
            "threat_intel": "malware_analyst",
            "unpack": "deobfuscator",
            "deobfuscation": "deobfuscator",
            "symbolic": "symbolic_engine",
            "angr": "symbolic_engine",
            "taint": "symbolic_engine",
            "diff": "diff_analyst",
            "patch": "diff_analyst",
            "1day": "diff_analyst",
            "source": "source_auditor",
            "audit": "source_auditor",
            "sast": "source_auditor",
            "reconstruct": "source_auditor",
            "reconstruction": "source_auditor",
            "feature": "source_auditor",
            "decomp": "source_auditor",
            "go": "modern_runtime",
            "golang": "modern_runtime",
            "rust": "modern_runtime",
            "electron": "modern_runtime",
            "asar": "modern_runtime",
            "unity": "modern_runtime",
            "il2cpp": "modern_runtime",
            "runtime": "modern_runtime",
        }
        for alias, target in aliases.items():
            self._alias_map[alias.lower()] = target

    def register(self, agent: DomainSubAgent) -> None:
        self._agents[agent.name.lower()] = agent

    def get_agent(self, name_or_alias: str) -> DomainSubAgent | None:
        key = name_or_alias.strip().lower().replace("-", "_")
        target_name = self._alias_map.get(key, key)
        return self._agents.get(target_name)

    def list_agents(self) -> list[dict[str, Any]]:
        return [
            {
                "name": a.name,
                "display_name": a.display_name,
                "domain": a.domain,
                "description": a.description,
                "primary_tools": a.primary_tools,
            }
            for a in self._agents.values()
        ]


_GLOBAL_AGENT_REGISTRY = AgentRegistry()


# ==============================================================================
# Helper Functions
# ==============================================================================
async def _call_tool_safe(
    server_mcp: FastMCP, tool_name: str, arguments: dict[str, Any]
) -> dict[str, Any]:
    """Execute a tool on server_mcp and return dictionary result."""
    try:
        res = await server_mcp.call_tool(tool_name, arguments)
        if hasattr(res, "structured_content") and isinstance(res.structured_content, dict):
            return dict(res.structured_content)
        if hasattr(res, "content") and res.content:
            first = res.content[0]
            if hasattr(first, "text"):
                try:
                    loaded = json.loads(first.text)
                    if isinstance(loaded, dict):
                        return loaded
                    return {"result": loaded}
                except Exception:
                    return {"text": first.text}
        return {"result": str(res)}
    except Exception as exc:
        logger.warning(f"Tool {tool_name} failed during sub-agent run: {exc}")
        return {"error": str(exc), "status": "error"}


# ==============================================================================
# Tier 2 Tools: Implementation
# ==============================================================================
async def call_expert_agent(
    server_mcp: FastMCP,
    agent_name: str,
    task: str,
    file_path: str,
    parameters: dict[str, Any] | None = None,
) -> ToolResult:
    """Dispatch high-level analysis tasks to specialized domain sub-agents.

    Args:
        server_mcp: FastMCP instance.
        agent_name: Target agent name or alias (e.g. 'vulnerability_hunter', 'forensics',
                    'malware_analyst', 'deobfuscator', 'symbolic_engine', 'diff_analyst', 'source_auditor').
        task: Plain-text description of the analysis goal.
        file_path: Path to target binary, dump, or source file.
        parameters: Optional dictionary of fine-tuned parameters.

    Returns:
        ToolResult with structured findings and execution summary. A run in which
        some steps failed or lacked input succeeds with a warning and
        ``status="partial"``; a run in which no step succeeded is an error.
    """
    agent = _GLOBAL_AGENT_REGISTRY.get_agent(agent_name)
    if not agent:
        available = [a["name"] for a in _GLOBAL_AGENT_REGISTRY.list_agents()]
        return failure(
            "AGENT_NOT_FOUND",
            f"Expert agent '{agent_name}' not found. Available agents: {', '.join(available)}.",
        )

    try:
        result = await agent.run(server_mcp, task=task, file_path=file_path, parameters=parameters)
        if result["status"] == "error":
            step_failed = any(f["status"] == "error" for f in result["findings"])
            return failure(
                "AGENT_STEPS_FAILED" if step_failed else "AGENT_NEEDS_INPUT",
                result["summary"],
                **result,
            )
        warnings = [result["summary"]] if result["status"] == "partial" else None
        return success(data=result, message=result["summary"], warnings=warnings)
    except Exception as exc:
        logger.error(f"Expert agent {agent_name} failed: {exc}", exc_info=True)
        return failure("AGENT_EXECUTION_ERROR", f"Agent '{agent_name}' failed: {exc}")


async def search_tools(
    server_mcp: FastMCP,
    query: str,
    domain: str | None = None,
    limit: int = 10,
) -> ToolResult:
    """Dynamically search and inspect any of Reversecore's registered tools by keyword or domain.

    Args:
        server_mcp: FastMCP instance.
        query: Keyword query (e.g., 'rop', 'heap', 'pcap', 'mft', 'capa', 'firmware', 'unpacker').
        domain: Optional domain filter ('vulnerability', 'forensics', 'malware', 'radare2', etc.).
        limit: Maximum results to return (default: 10, max: 30).

    Returns:
        ToolResult with matching tools, descriptions, parameter schemas, and execution examples.
    """
    all_tools = await server_mcp._list_tools()
    query_lower = query.lower().strip()
    domain_lower = domain.lower().strip() if domain else None
    matches: list[dict[str, Any]] = []

    for t in all_tools:
        name = t.name
        desc = t.description or ""
        name_lower = name.lower()
        desc_lower = desc.lower()

        # Domain inference
        inferred_domain = "general"
        if name.startswith("Radare2_") or name.startswith("r2_"):
            inferred_domain = "radare2"
        elif any(w in name_lower for w in ("pcap", "disk", "memory", "artifact")):
            inferred_domain = "forensics"
        elif any(w in name_lower for w in ("vuln", "cve", "heap", "rop", "crash", "poc")):
            inferred_domain = "vulnerability"
        elif any(w in name_lower for w in ("yara", "ioc", "capa", "dormant", "vaccine", "malware")):
            inferred_domain = "malware"
        elif any(w in name_lower for w in ("deobf", "packer")):
            inferred_domain = "deobfuscation"
        elif any(w in name_lower for w in ("diff", "patch", "variant")):
            inferred_domain = "diff"
        elif any(w in name_lower for w in ("report", "vex", "sigma")):
            inferred_domain = "report"

        if domain_lower and domain_lower not in inferred_domain and domain_lower not in name_lower:
            continue

        score = 0
        if query_lower == name_lower:
            score = 100
        elif query_lower in name_lower:
            score = 50
        elif query_lower in desc_lower:
            score = 25

        if score > 0:
            params_schema = getattr(t, "parameters", {}) or {}
            props = params_schema.get("properties", {}) if isinstance(params_schema, dict) else {}
            req = params_schema.get("required", []) if isinstance(params_schema, dict) else []

            matches.append(
                {
                    "name": name,
                    "score": score,
                    "domain": inferred_domain,
                    "description": desc.split("\n")[0] if desc else "",
                    "required_parameters": req,
                    "optional_parameters": [p for p in props if p not in req],
                    "example_invocation": {
                        "tool_name": name,
                        "arguments": {p: f"<{p}>" for p in req},
                    },
                }
            )

    # Sort by score descending
    matches.sort(key=lambda x: x["score"], reverse=True)
    limit = max(1, min(limit, 30))
    truncated = matches[:limit]

    return success(
        data={
            "query": query,
            "total_matches": len(matches),
            "returned_matches": len(truncated),
            "tools": truncated,
        },
        message=f"Found {len(matches)} tool(s) matching '{query}'.",
    )


async def execute_domain_tool(
    server_mcp: FastMCP,
    tool_name: str,
    arguments: dict[str, Any] | None = None,
) -> ToolResult:
    """Execute any of Reversecore_MCP's registered tools on demand.

    Args:
        server_mcp: FastMCP instance.
        tool_name: Exact name of the specialized tool to run.
        arguments: Parameters dictionary to pass to the tool.

    Returns:
        ToolResult with the target tool's output.
    """
    if not tool_name or not tool_name.strip():
        return failure("INVALID_ARGUMENT", "tool_name is required.")

    target_name = tool_name.strip()
    all_tools = await server_mcp._list_tools()
    all_names = [t.name for t in all_tools]

    if target_name not in all_names:
        closest = difflib.get_close_matches(target_name, all_names, n=3, cutoff=0.4)
        msg = f"Tool '{target_name}' not found."
        if closest:
            msg += f" Did you mean: {', '.join(closest)}? Use 'search_tools' to discover tools."
        return failure("TOOL_NOT_FOUND", msg)

    try:
        res = await server_mcp.call_tool(target_name, arguments or {})
        # Extract structured content or text
        data: Any = {"output": str(res)}
        if hasattr(res, "structured_content") and res.structured_content:
            data = res.structured_content
        elif hasattr(res, "content") and res.content and hasattr(res.content[0], "text"):
            try:
                data = json.loads(res.content[0].text)
            except Exception:
                data = {"text": res.content[0].text}

        error = _tool_error(data)
        if error:
            return failure(
                error["error_code"],
                error["message"],
                error["hint"],
                retryable=error["retryable"],
                recovery_hint=error["recovery_hint"],
                tool_name=target_name,
                tool_details=error["details"],
            )
        return success(data=data, message=f"Successfully executed tool '{target_name}'.")
    except Exception as exc:
        logger.error(f"execute_domain_tool failed on {target_name}: {exc}", exc_info=True)
        return failure("EXECUTION_ERROR", f"Failed to execute '{target_name}': {exc}")


# ==============================================================================
# Setup Tiered Mode
# ==============================================================================
def setup_tiered_mode(mcp_server: FastMCP, profile: str | None = None) -> None:
    """Configure Tiered Tools and Multi-Agent Mode on the FastMCP instance.

    Args:
        mcp_server: The FastMCP server instance.
        profile: Active tool profile string. If in ('tiered', 'agents', 'core'),
                 tiered mode is activated, exposing only ~15 tools to clients while
                 keeping every registered tool accessible via the router and sub-agents.
    """
    normalized = (profile or "").strip().lower()

    if normalized not in ("tiered", "agents", "core"):
        logger.debug(f"Tiered mode inactive (profile={profile})")
        return

    logger.info(
        "Activating Tiered Tools / Agents Mode: Reducing LLM context tokens by >90% "
        "(Exposing 12 Core Tools + 3 Router/Agent Tools)."
    )

    # 1. Register Tier-2 Tools on mcp_server
    async def _call_expert_agent(
        agent_name: str,
        task: str,
        file_path: str,
        parameters: dict[str, Any] | None = None,
    ) -> ToolResult:
        return await call_expert_agent(mcp_server, agent_name, task, file_path, parameters)

    async def _search_tools(
        query: str,
        domain: str | None = None,
        limit: int = 10,
    ) -> ToolResult:
        return await search_tools(mcp_server, query, domain, limit)

    async def _execute_domain_tool(
        tool_name: str,
        arguments: dict[str, Any] | None = None,
    ) -> ToolResult:
        return await execute_domain_tool(mcp_server, tool_name, arguments)

    # Decorate tools on mcp_server
    mcp_server.tool(
        name="call_expert_agent",
        description=(
            "Dispatch high-level analysis tasks to specialized domain sub-agents: "
            "'vulnerability_hunter', 'forensics', 'malware_analyst', 'deobfuscator', "
            "'symbolic_engine', 'diff_analyst', 'source_auditor'."
        ),
    )(_call_expert_agent)

    mcp_server.tool(
        name="search_tools",
        description="Search across Reversecore_MCP's full catalog of registered tools by keyword or domain to inspect parameter schemas.",
    )(_search_tools)

    mcp_server.tool(
        name="execute_domain_tool",
        description="Execute any of Reversecore_MCP's registered tools on demand with custom arguments.",
    )(_execute_domain_tool)

    # 2. Wrap list_tools on mcp_server to filter public visibility to Tier-1 + Tier-2
    orig_list_tools = mcp_server.list_tools

    async def tiered_list_tools(*args: Any, **kwargs: Any) -> Sequence[Any]:
        all_tools = await orig_list_tools(*args, **kwargs)
        # Return only the tools in TIERED_TOOL_NAMES
        filtered = [t for t in all_tools if t.name in TIERED_TOOL_NAMES]
        return filtered

    mcp_server.list_tools = tiered_list_tools  # type: ignore[method-assign]
