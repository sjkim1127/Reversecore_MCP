"""Progressive Disclosure Layer 1 Meta-Tools for Reversecore_MCP.

Provides high-level, single-turn entrypoint tools for AI agents to obtain
comprehensive, actionable results without needing multi-turn tool chain calls:

1. analyze_binary: Unified binary inspection (format, architecture, sections,
   mitigations, entrypoint decompilation, risk strings, goal-specific triage).
2. triage_incident: Multi-source DFIR triage (PCAP traffic, memory dump injections,
   disk artifacts, IoC extraction, anomaly scoring).
3. investigate_vulnerability: Exploitability analysis (ASan/GDB crash triage,
   security mitigations, dangerous APIs, ROP/Heap potential, CWE mapping).
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Awaitable
from pathlib import Path
from typing import Any

from reversecore_mcp.core import json_utils as json
from reversecore_mcp.core.config import get_config
from reversecore_mcp.core.decorators import log_execution
from reversecore_mcp.core.error_handling import handle_tool_errors
from reversecore_mcp.core.execution import execute_subprocess_async
from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.metrics import track_metrics
from reversecore_mcp.core.r2_helpers import (
    execute_r2_command,
    r2_address,
    safe_parse_json_output,
)
from reversecore_mcp.core.result import ToolResult, failure, success
from reversecore_mcp.core.security import validate_file_path
from reversecore_mcp.core.validators import validate_address_format

logger = get_logger(__name__)
DEFAULT_TIMEOUT = get_config().default_tool_timeout

# Well-known dangerous C/C++ APIs and CWE mapping
_DANGEROUS_CALLS: dict[str, dict[str, str]] = {
    "strcpy": {"cwe": "CWE-120", "severity": "HIGH", "desc": "Unbounded string copy"},
    "strcat": {"cwe": "CWE-120", "severity": "HIGH", "desc": "Unbounded string concatenation"},
    "gets": {"cwe": "CWE-242", "severity": "CRITICAL", "desc": "Inherently dangerous input read"},
    "sprintf": {
        "cwe": "CWE-134",
        "severity": "HIGH",
        "desc": "Format string / unbounded buffer copy",
    },
    "vsprintf": {"cwe": "CWE-134", "severity": "HIGH", "desc": "Format string vulnerability"},
    "system": {"cwe": "CWE-78", "severity": "HIGH", "desc": "Command injection surface"},
    "popen": {"cwe": "CWE-78", "severity": "HIGH", "desc": "Command execution with pipe"},
    "scanf": {"cwe": "CWE-120", "severity": "MEDIUM", "desc": "Unchecked format input"},
    "mprotect": {
        "cwe": "CWE-732",
        "severity": "MEDIUM",
        "desc": "Memory permission modification (W^X bypass)",
    },
    "VirtualProtect": {
        "cwe": "CWE-732",
        "severity": "MEDIUM",
        "desc": "Windows page permission modification",
    },
}

# Suspicious anti-analysis and evasion APIs
_ANTI_ANALYSIS_APIS: set[str] = {
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "OutputDebugStringA",
    "OutputDebugStringW",
    "NtQueryInformationProcess",
    "ptrace",
    "getppid",
    "rdtsc",
}

# Suspicious string regex patterns
_IP_PATTERN = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
_URL_PATTERN = re.compile(r"https?://[a-zA-Z0-9_\-\./:\?#&=%]+")
_CMD_PATTERN = re.compile(
    r"\b(?:cmd\.exe|powershell(?:\.exe)?|/bin/sh|/bin/bash|wget|curl)\b", re.IGNORECASE
)


def _calculate_hashes(path: Path) -> dict[str, str]:
    """Calculate MD5 and SHA256 hashes of a file in streaming chunks."""
    md5 = hashlib.md5(usedforsecurity=False)
    sha256 = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            md5.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha256": sha256.hexdigest()}


# =============================================================================
# Security mitigations
# =============================================================================
# A value of None means "could not be determined". It is never read as "absent".
_MITIGATION_KEYS = ("nx", "pie", "canary", "relro", "aslr", "authenticode")
_PE_COOKIE_SYMBOLS = ("__security_check_cookie", "__GSHandlerCheck", "__stack_chk_fail")


def _symbol_names(binary: Any, attribute: str) -> list[str]:
    return [str(getattr(item, "name", item)) for item in getattr(binary, attribute, [])]


def _elf_binds_now(binary: Any) -> bool:
    for entry in binary.dynamic_entries:
        tag = str(entry.tag).rsplit(".", 1)[-1]
        if tag == "BIND_NOW":
            return True
        if tag == "FLAGS" and entry.value & 0x8:  # DF_BIND_NOW
            return True
        if tag == "FLAGS_1" and entry.value & 0x1:  # DF_1_NOW
            return True
    return False


def _elf_mitigations(binary: Any) -> dict[str, Any]:
    result: dict[str, Any] = dict.fromkeys(_MITIGATION_KEYS)
    result["authenticode"] = False
    segments = list(binary.segments)
    if segments:  # object files have no program headers to judge these by
        shared_object = str(binary.header.file_type).endswith("DYN")
        result["nx"] = bool(binary.has_nx)
        result["pie"] = result["aslr"] = shared_object or bool(binary.is_pie)
        if not any(str(segment.type).endswith("GNU_RELRO") for segment in segments):
            result["relro"] = "none"
        else:
            result["relro"] = "full" if _elf_binds_now(binary) else "partial"

    imports = _symbol_names(binary, "imported_functions")
    if any("__stack_chk_fail" in n for n in imports + _symbol_names(binary, "symbols")):
        result["canary"] = True
    elif (imports and list(binary.libraries)) or binary.has_section(".symtab"):
        # A stripped static binary has neither, so absence proves nothing there.
        result["canary"] = False
    return result


def _pe_mitigations(binary: Any) -> dict[str, Any]:
    result: dict[str, Any] = dict.fromkeys(_MITIGATION_KEYS)
    characteristics = binary.optional_header.dll_characteristics
    result["nx"] = bool(characteristics & 0x0100)  # NX_COMPAT
    result["aslr"] = result["pie"] = bool(characteristics & 0x0040)  # DYNAMIC_BASE
    result["authenticode"] = bool(binary.has_signatures)
    result["relro"] = "not_applicable"

    names = _symbol_names(binary, "imported_functions") + _symbol_names(binary, "symbols")
    if any(cookie in name for name in names for cookie in _PE_COOKIE_SYMBOLS):
        result["canary"] = True
    elif binary.has_configuration:
        # The MSVC cookie is linked statically; the load config points to it.
        result["canary"] = bool(binary.load_configuration.security_cookie)
    return result


def _macho_slice_mitigations(binary: Any) -> dict[str, Any]:
    import lief

    result: dict[str, Any] = dict.fromkeys(_MITIGATION_KEYS)
    result["authenticode"] = False
    result["relro"] = "not_applicable"
    header = binary.header
    file_type = str(header.file_type).rsplit(".", 1)[-1]
    if file_type != "OBJECT":
        result["nx"] = not header.has(lief.MachO.Header.FLAGS.ALLOW_STACK_EXECUTION)
        position_independent = file_type in ("DYLIB", "BUNDLE", "DYLINKER", "KEXT_BUNDLE")
        result["pie"] = position_independent or header.has(lief.MachO.Header.FLAGS.PIE)
        result["aslr"] = result["pie"]

    imports = _symbol_names(binary, "imported_functions")
    if any("__stack_chk_fail" in n for n in imports + _symbol_names(binary, "symbols")):
        result["canary"] = True
    elif imports:
        result["canary"] = False
    return result


def _weakest(values: list[Any]) -> Any:
    """Combine one mitigation across the slices of a universal binary."""
    if False in values:
        return False
    if None in values:
        return None
    return values[0]


def _detect_mitigations(path: str, parsed: Any) -> dict[str, Any]:
    """Read the security mitigations of a LIEF-parsed binary.

    Returns:
        A dict over ``_MITIGATION_KEYS``; None marks what could not be determined.
    """
    fmt = str(getattr(parsed, "format", "")).split(".")[-1].upper()
    try:
        if fmt == "ELF":
            return _elf_mitigations(parsed)
        if fmt == "PE":
            return _pe_mitigations(parsed)
        if fmt == "MACHO":
            import lief

            # The FatBinary owns its slices: iterating a temporary one segfaults.
            fat = lief.MachO.parse(path)
            slices = [_macho_slice_mitigations(fat.at(i)) for i in range(fat.size)] if fat else []
            if slices:
                return {key: _weakest([s[key] for s in slices]) for key in _MITIGATION_KEYS}
    except Exception as exc:
        logger.warning(f"Mitigation detection failed: {exc}")
    return dict.fromkeys(_MITIGATION_KEYS)


# =============================================================================
# 1. Layer 1 Meta-Tool: analyze_binary
# =============================================================================
@log_execution(tool_name="analyze_binary")
@track_metrics("analyze_binary")
@handle_tool_errors
async def analyze_binary(
    file_path: str,
    goal: str = "general",
    decompile: bool = True,
    timeout: int = DEFAULT_TIMEOUT,
) -> ToolResult:
    """Perform a comprehensive, 1-turn binary analysis and orchestration summary.

    Combines file metadata, LIEF structure parsing, section entropy, security
    mitigations, dangerous functions, suspicious strings, and entrypoint
    decompilation into a single structured report with next-step tool guidance.

    Args:
        file_path: Absolute or workspace-relative path to the binary.
        goal: Target analysis goal ('general', 'malware', 'vuln'). Default is 'general'.
        decompile: If True, attempts pseudo-C decompilation of entrypoint or main.
        timeout: Execution timeout in seconds.

    Returns:
        ToolResult containing unified binary report and recommended follow-up tools.
    """
    validated_path = validate_file_path(file_path)
    file_stat = validated_path.stat()
    file_size = file_stat.st_size
    hashes = _calculate_hashes(validated_path)

    # 1. Run file CLI inspection
    file_type_str = "application/octet-stream"
    try:
        out, _ = await execute_subprocess_async(
            ["file", str(validated_path)], timeout=min(timeout, 15)
        )
        file_type_str = out.strip()
    except Exception as exc:
        logger.debug(f"file utility check failed: {exc}")

    # 2. LIEF / Header metadata
    binary_info: dict[str, Any] = {
        "file_name": validated_path.name,
        "file_path": str(validated_path),
        "size_bytes": file_size,
        "hashes": hashes,
        "file_type": file_type_str,
        "format": "UNKNOWN",
        "architecture": "UNKNOWN",
        "bitness": 0,
        "endianness": "UNKNOWN",
        "entrypoint": "0x0",
    }
    sections_summary: list[dict[str, Any]] = []
    high_entropy_sections: list[dict[str, Any]] = []
    mitigations: dict[str, Any] = dict.fromkeys(_MITIGATION_KEYS)
    imported_libraries: list[str] = []
    imported_functions: list[str] = []

    try:
        import lief

        parsed = lief.parse(str(validated_path))
        if parsed is not None:
            fmt_str = str(getattr(parsed, "format", "")).split(".")[-1].upper()
            binary_info["format"] = fmt_str
            binary_info["entrypoint"] = hex(getattr(parsed, "entrypoint", 0))

            header = getattr(parsed, "header", None)
            if header is not None:
                arch_str = str(getattr(header, "architecture", "UNKNOWN")).split(".")[-1]
                binary_info["architecture"] = arch_str

            # Parse sections and entropy
            if hasattr(parsed, "sections"):
                for sec in parsed.sections:
                    sec_name = getattr(sec, "name", "")
                    sec_size = getattr(sec, "size", 0)
                    sec_entropy = getattr(sec, "entropy", 0.0)
                    is_exec = False
                    if hasattr(sec, "has_characteristic"):
                        try:
                            char_enum = getattr(lief.PE, "SECTION_CHARACTERISTICS", None)
                            if char_enum is not None:
                                is_exec = bool(sec.has_characteristic(char_enum.MEM_EXECUTE))
                        except Exception:
                            pass
                    elif hasattr(sec, "flags"):
                        is_exec = bool(int(sec.flags) & 0x4)

                    sec_data = {
                        "name": sec_name,
                        "size": sec_size,
                        "entropy": round(float(sec_entropy), 3),
                        "executable": is_exec,
                    }
                    sections_summary.append(sec_data)
                    if sec_entropy >= 7.0:
                        high_entropy_sections.append(sec_data)

            # Security mitigations
            mitigations = _detect_mitigations(str(validated_path), parsed)

            # Libraries & imports
            if hasattr(parsed, "libraries"):
                imported_libraries = [str(lib) for lib in parsed.libraries][:15]
            if hasattr(parsed, "imported_functions"):
                imported_functions = [str(fn) for fn in parsed.imported_functions][:50]
    except Exception as exc:
        logger.debug(f"LIEF parsing skipped or failed: {exc}")

    # 3. Radare2 Fast Inspection & Strings
    r2_functions: list[dict[str, Any]] = []
    suspicious_strings: dict[str, list[str]] = {
        "ips": [],
        "urls": [],
        "commands": [],
        "interesting": [],
    }
    dangerous_found: list[dict[str, Any]] = []
    anti_analysis_found: list[str] = []
    decompilation_snippet: str | None = None
    target_fn = "entry0"  # radare2 always flags the entry point

    try:
        # Query functions: aflj
        funcs_out, _ = await execute_r2_command(
            validated_path,
            ["aflj"],
            analysis_level="aa",
            base_timeout=min(timeout, 30),
        )
        try:
            parsed_funcs = json.loads(funcs_out.strip()) if funcs_out.strip() else []
            if isinstance(parsed_funcs, list):
                all_names = {fn.get("name", "") for fn in parsed_funcs}
                for candidate in ("main", "sym.main", "_main"):
                    if candidate in all_names:
                        target_fn = candidate
                        break
                for fn in parsed_funcs[:25]:
                    r2_functions.append(
                        {
                            "name": fn.get("name", ""),
                            "offset": hex(r2_address(fn, 0) or 0),
                            "size": fn.get("size", 0),
                            "nargs": fn.get("nargs", 0),
                        }
                    )
        except Exception:
            pass

        # Query strings: izj
        str_out, _ = await execute_r2_command(
            validated_path,
            ["izj"],
            analysis_level="-n",
            base_timeout=min(timeout, 20),
        )
        try:
            parsed_strs = json.loads(str_out.strip()) if str_out.strip() else []
            if isinstance(parsed_strs, list):
                seen_ips: set[str] = set()
                seen_urls: set[str] = set()
                for item in parsed_strs:
                    s_val = item.get("string", "")
                    if not s_val or len(s_val) < 4:
                        continue
                    # Match IPs
                    for ip in _IP_PATTERN.findall(s_val):
                        if (
                            ip not in seen_ips
                            and not ip.startswith("0.")
                            and not ip.startswith("127.")
                        ):
                            seen_ips.add(ip)
                            suspicious_strings["ips"].append(ip)
                    # Match URLs
                    for url in _URL_PATTERN.findall(s_val):
                        if url not in seen_urls:
                            seen_urls.add(url)
                            suspicious_strings["urls"].append(url)
                    # Match commands
                    if _CMD_PATTERN.search(s_val):
                        suspicious_strings["commands"].append(s_val[:120])
        except Exception:
            pass

        # Check dangerous calls in imported or r2 functions
        all_syms = set(imported_functions + [f["name"] for f in r2_functions])
        for call_name, meta in _DANGEROUS_CALLS.items():
            for sym in all_syms:
                if call_name in sym:
                    dangerous_found.append(
                        {
                            "function": sym,
                            "matched_api": call_name,
                            "cwe": meta["cwe"],
                            "severity": meta["severity"],
                            "description": meta["desc"],
                        }
                    )
                    break

        for api in _ANTI_ANALYSIS_APIS:
            for sym in all_syms:
                if api in sym:
                    anti_analysis_found.append(sym)
                    break

        # 4. Decompile entrypoint / main if requested
        if decompile:
            decomp_out, _ = await execute_r2_command(
                validated_path,
                ["pdgj " + target_fn],
                analysis_level="aa",
                base_timeout=min(timeout, 25),
            )
            clean_decomp = decomp_out.strip()
            if clean_decomp and not clean_decomp.startswith("Cannot"):
                lines = clean_decomp.splitlines()[:35]
                decompilation_snippet = "\n".join(lines)
            else:
                # Fallback to disassembly
                disasm_out, _ = await execute_r2_command(
                    validated_path,
                    ["pdf @" + target_fn],
                    analysis_level="aa",
                    base_timeout=min(timeout, 15),
                )
                disasm_lines = disasm_out.strip().splitlines()[:25]
                if disasm_lines:
                    decompilation_snippet = (
                        "/* Disassembly fallback for "
                        + target_fn
                        + " */\n"
                        + "\n".join(disasm_lines)
                    )

    except Exception as exc:
        logger.debug(f"Radare2 inspection step skipped or failed: {exc}")

    # Limit lists
    suspicious_strings["ips"] = suspicious_strings["ips"][:10]
    suspicious_strings["urls"] = suspicious_strings["urls"][:10]
    suspicious_strings["commands"] = suspicious_strings["commands"][:10]

    # Goal-oriented synthesis & recommendations
    goal_norm = goal.strip().lower()
    recommended_tools: list[dict[str, Any]] = []

    if goal_norm == "malware":
        packing_suspected = len(high_entropy_sections) > 0
        assessment = {
            "packing_suspected": packing_suspected,
            "high_entropy_sections_count": len(high_entropy_sections),
            "anti_analysis_detected": len(anti_analysis_found) > 0,
            "evasion_apis": anti_analysis_found,
            "extracted_iocs": {
                "ips": suspicious_strings["ips"],
                "urls": suspicious_strings["urls"],
            },
        }
        recommended_tools = [
            {"tool": "run_yara", "arguments": {"file_path": str(validated_path)}},
            {"tool": "detect_packer", "arguments": {"file_path": str(validated_path)}},
            {"tool": "extract_iocs", "arguments": {"file_path": str(validated_path)}},
            {"tool": "run_capa", "arguments": {"file_path": str(validated_path)}},
        ]
    elif goal_norm == "vuln":
        assessment = {
            "dangerous_functions_count": len(dangerous_found),
            "dangerous_functions": dangerous_found,
            "mitigations": mitigations,
            "exploitability_factors": {
                f"no_{key}": None if mitigations[key] is None else not mitigations[key]
                for key in ("nx", "pie", "canary")
            },
        }
        recommended_tools = [
            {"tool": "vulnerability_hunter", "arguments": {"file_path": str(validated_path)}},
            {"tool": "build_rop_chain", "arguments": {"file_path": str(validated_path)}},
            {
                "tool": "investigate_vulnerability",
                "arguments": {"binary_path": str(validated_path)},
            },
        ]
    else:  # general
        assessment = {
            "summary": f"{binary_info['format']} {binary_info['architecture']} binary ({binary_info['file_name']}) with {len(r2_functions)} detected functions.",
            "total_functions": len(r2_functions),
            "total_sections": len(sections_summary),
            "high_entropy_sections": len(high_entropy_sections),
            "dangerous_functions_detected": len(dangerous_found),
            "mitigations": mitigations,
        }
        recommended_tools = [
            {
                "tool": "Radare2_decompile_function",
                "arguments": {"file_path": str(validated_path), "address": target_fn},
            },
            {
                "tool": "create_analysis_report",
                "arguments": {"sample_path": str(validated_path)},
            },
            {"tool": "Radare2_list_functions", "arguments": {"file_path": str(validated_path)}},
        ]

    result_data = {
        "status": "success",
        "file": binary_info,
        "sections": sections_summary[:15],
        "high_entropy_sections": high_entropy_sections,
        "mitigations": mitigations,
        "undetermined_mitigations": [k for k, v in mitigations.items() if v is None],
        "imported_libraries": imported_libraries,
        "sample_functions": r2_functions[:15],
        "dangerous_apis": dangerous_found,
        "anti_analysis_apis": anti_analysis_found,
        "suspicious_strings": suspicious_strings,
        "decompilation_preview": decompilation_snippet,
        "goal_assessment": assessment,
        "recommended_tools": recommended_tools,
    }

    return success(
        data=result_data,
        message=(
            f"Completed binary analysis for '{validated_path.name}'. "
            f"Format: {binary_info['format']}/{binary_info['architecture']}, "
            f"Sections: {len(sections_summary)}, Functions: {len(r2_functions)}."
        ),
    )


# =============================================================================
# 2. Layer 1 Meta-Tool: triage_incident
# =============================================================================
async def _run_triage_step(
    step: str, call: Awaitable[ToolResult], failed_steps: list[dict[str, str]]
) -> dict[str, Any] | None:
    """Await a sub-tool and return its data, or record why there is none."""
    try:
        result = await call
    except Exception as exc:
        failed_steps.append({"step": step, "error_code": type(exc).__name__, "message": str(exc)})
        return None
    if result.status == "success" and isinstance(result.data, dict):
        return result.data
    failed_steps.append(
        {
            "step": step,
            "error_code": getattr(result, "error_code", "INVALID_RESULT"),
            "message": getattr(result, "message", "The step returned no structured data."),
        }
    )
    return None


def _require_rows(
    step: str,
    data: dict[str, Any] | None,
    key: str,
    failed_steps: list[dict[str, str]],
) -> list[Any] | None:
    """Return the parsed row list of a memory plugin, recording unparsed output."""
    if data is None:
        return None
    rows = data.get(key)
    if isinstance(rows, list):
        return rows
    failed_steps.append(
        {
            "step": step,
            "error_code": "UNPARSED_OUTPUT",
            "message": f"The plugin output could not be parsed: no '{key}' list.",
        }
    )
    return None


def _triage_failure(
    name: str, artifact_type: str, failed_steps: list[dict[str, str]]
) -> ToolResult:
    primary = failed_steps[0]
    return failure(
        primary["error_code"],
        f"Triage of '{name}' failed at {primary['step']}: {primary['message']}",
        hint="Check the artifact and that the analysis backend is installed.",
        artifact_type=artifact_type,
        failed_steps=failed_steps,
    )


@log_execution(tool_name="triage_incident")
@track_metrics("triage_incident")
@handle_tool_errors
async def triage_incident(
    artifact_path: str,
    artifact_type: str = "auto",
    focus: str = "auto",
    timeout: int = DEFAULT_TIMEOUT,
) -> ToolResult:
    """Triage digital incident artifacts (PCAP, Memory dump, or Disk image) in 1-turn.

    Automatically identifies artifact type, performs protocol/process/anomaly
    triage, extracts network and host IoCs, and assigns a preliminary threat score.
    Disk images are not analyzed; the result names the tools to run.

    Args:
        artifact_path: Path to capture file (.pcap/.pcapng), memory dump (.dmp/.raw/.vmem),
                       or disk image (.img/.vmdk/.E01).
        artifact_type: Artifact category ('auto', 'pcap', 'memory', 'disk').
        focus: Investigation focus ('auto', 'network_c2', 'injected_code', 'persistence').
        timeout: Execution timeout in seconds.

    Returns:
        ToolResult with incident triage findings, severity rating, and recommended next tools.
        ``overall_severity`` is 'UNKNOWN' when nothing was found but part of the
        analysis did not run (see ``triage_status`` and ``failed_steps``). An
        error is returned when the primary analysis fails.
    """
    validated_path = validate_file_path(artifact_path)
    stat = validated_path.stat()
    file_size = stat.st_size
    path_str = str(validated_path)
    path_lower = path_str.lower()

    # Determine artifact type
    inferred_type = artifact_type.strip().lower()
    if inferred_type in ("auto", ""):
        if any(path_lower.endswith(ext) for ext in (".pcap", ".pcapng", ".cap")):
            inferred_type = "pcap"
        elif any(path_lower.endswith(ext) for ext in (".dmp", ".raw", ".vmem")):
            inferred_type = "memory"
        elif any(path_lower.endswith(ext) for ext in (".img", ".vmdk", ".e01", ".iso")):
            inferred_type = "disk"
        else:
            inferred_type = "pcap"  # fallback default

    anomalies: list[str] = []
    extracted_iocs: dict[str, list[str]] = {"ips": [], "domains": [], "hashes": []}
    triage_details: dict[str, Any] = {}
    failed_steps: list[dict[str, str]] = []
    severity = "INFORMATIONAL"
    triage_status = "complete"
    recommended_tools: list[dict[str, Any]] = []

    # 1. PCAP Triage Workflow
    if inferred_type == "pcap":
        from reversecore_mcp.tools.forensics.network import (
            pcap_analyze,
            pcap_extract_c2,
            pcap_extract_dns,
        )

        pcap_data = await _run_triage_step(
            "pcap_analyze", pcap_analyze(pcap_path=path_str), failed_steps
        )
        if pcap_data is None:
            return _triage_failure(validated_path.name, inferred_type, failed_steps)
        c2_data = await _run_triage_step(
            "pcap_extract_c2", pcap_extract_c2(pcap_path=path_str), failed_steps
        )
        dns_data = await _run_triage_step(
            "pcap_extract_dns", pcap_extract_dns(pcap_path=path_str), failed_steps
        )

        # One entry per destination endpoint, whichever heuristic flagged it
        c2_candidates: dict[tuple[Any, Any], str] = {}
        for host in (c2_data or {}).get("suspected_c2_hosts", []):
            endpoint = (host.get("dst_ip"), host.get("dst_port"))
            c2_candidates.setdefault(
                endpoint, f"Periodic beaconing towards {endpoint[0]}:{endpoint[1]}"
            )
        for hit in (c2_data or {}).get("suspicious_port_hits", []):
            endpoint = (hit.get("dst_ip"), hit.get("dport"))
            c2_candidates.setdefault(
                endpoint, f"Traffic to a suspicious port: {endpoint[0]}:{endpoint[1]}"
            )
        dns_queries = (dns_data or {}).get("queries", [])

        triage_details = {
            "artifact_type": "network_pcap",
            "total_packets": pcap_data.get("total_packets", 0),
            "protocols": pcap_data.get("protocol_distribution", {}),
            "top_sources": pcap_data.get("top_sources", [])[:5],
            "top_destinations": pcap_data.get("top_destinations", [])[:5],
            "c2_candidates_count": None if c2_data is None else len(c2_candidates),
            "dns_queries_count": (
                None if dns_data is None else dns_data.get("total_queries", len(dns_queries))
            ),
        }

        if c2_candidates:
            severity = "HIGH"
            for (dst, _port), description in list(c2_candidates.items())[:5]:
                if dst:
                    extracted_iocs["ips"].append(str(dst))
                anomalies.append(description)

        for q in dns_queries[:10]:
            domain = q.get("domain") or q.get("query") or str(q)
            if len(domain) > 30 or any(tld in domain for tld in (".xyz", ".top", ".cc", ".onion")):
                extracted_iocs["domains"].append(domain)
                anomalies.append(f"High-risk or long DNS query: {domain}")

        recommended_tools = [
            {"tool": "pcap_list_connections", "arguments": {"pcap_path": path_str}},
            {"tool": "pcap_extract_c2", "arguments": {"pcap_path": path_str}},
        ]

    # 2. Memory Dump Triage Workflow
    elif inferred_type == "memory":
        from reversecore_mcp.tools.forensics.memory import (
            memory_analyze,
            memory_detect_injections,
        )

        ps_data = await _run_triage_step(
            "memory_analyze",
            memory_analyze(dump_path=path_str, plugin="windows.pslist"),
            failed_steps,
        )
        processes = _require_rows("memory_analyze", ps_data, "rows", failed_steps)
        inj_data = await _run_triage_step(
            "memory_detect_injections",
            memory_detect_injections(dump_path=path_str),
            failed_steps,
        )
        injections = _require_rows("memory_detect_injections", inj_data, "injections", failed_steps)
        if processes is None and injections is None:
            return _triage_failure(validated_path.name, inferred_type, failed_steps)

        triage_details = {
            "artifact_type": "memory_dump",
            "processes_count": None if processes is None else len(processes),
            "injected_regions_count": None if injections is None else len(injections),
            "sample_processes": [
                p.get("ImageFileName") or p.get("name") for p in (processes or [])[:10]
            ],
        }

        injected_names: list[str] = []
        if injections:
            severity = "CRITICAL"
            anomalies.append(
                f"Detected {len(injections)} injected or RWX unbacked code memory region(s)"
            )
            for inj in injections[:5]:
                pid = inj.get("PID", inj.get("pid"))
                proc = inj.get("Process") or inj.get("process") or inj.get("ImageFileName")
                anomalies.append(f"Injected process candidate: {proc} (PID {pid})")
                if proc:
                    injected_names.append(str(proc))

        if injected_names:
            next_step = {
                "tool": "memory_dump_module",
                "arguments": {"dump_path": path_str, "process_name": injected_names[0]},
            }
        else:
            next_step = {"tool": "memory_list_processes", "arguments": {"dump_path": path_str}}
        recommended_tools = [
            next_step,
            {"tool": "memory_extract_strings", "arguments": {"dump_path": path_str}},
        ]

    # 3. Disk Image Triage Workflow
    else:
        severity = "UNKNOWN"
        triage_status = "not_analyzed"
        triage_details = {
            "artifact_type": "disk_image",
            "file_size": file_size,
            "note": "The image content was not analyzed. Run the recommended tools.",
        }
        recommended_tools = [
            {"tool": "disk_list_files", "arguments": {"image_path": path_str}},
            {"tool": "disk_analyze_mft", "arguments": {"image_path": path_str}},
        ]

    if failed_steps:
        triage_status = "partial"
        if severity == "INFORMATIONAL":  # nothing found, but not everything was looked at
            severity = "UNKNOWN"

    # Deduplicate IoCs
    extracted_iocs["ips"] = list(dict.fromkeys(extracted_iocs["ips"]))
    extracted_iocs["domains"] = list(dict.fromkeys(extracted_iocs["domains"]))

    report = {
        "status": "success",
        "artifact_path": path_str,
        "artifact_name": validated_path.name,
        "artifact_type": inferred_type,
        "file_size_bytes": file_size,
        "overall_severity": severity,
        "triage_status": triage_status,
        "failed_steps": failed_steps,
        "anomalies": anomalies,
        "extracted_iocs": extracted_iocs,
        "details": triage_details,
        "recommended_tools": recommended_tools,
    }

    return success(
        data=report,
        message=(
            f"Incident triage for '{validated_path.name}' ({inferred_type}): {triage_status}. "
            f"Severity: {severity}."
        ),
    )


# =============================================================================
# 3. Layer 1 Meta-Tool: investigate_vulnerability
# =============================================================================
@log_execution(tool_name="investigate_vulnerability")
@track_metrics("investigate_vulnerability")
@handle_tool_errors
async def investigate_vulnerability(
    binary_path: str,
    target: str | None = None,
    crash_log: str | None = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> ToolResult:
    """Analyze vulnerability exploitability, crash traces, and dangerous APIs in 1-turn.

    Combines crash analysis (ASan/GDB triage), binary mitigation posture,
    dangerous C/C++ API calls, and ROP/Heap exploitability assessment.

    Args:
        binary_path: Absolute or workspace-relative path to target binary.
        target: Optional function symbol or hex address to focus analysis on (e.g. 'main', '0x401122').
        crash_log: Optional crash trace string (ASan, UBSan, or GDB backtrace) or path to crash file.
        timeout: Execution timeout in seconds.

    Returns:
        ToolResult with exploitability scoring, CWE mapping, and remediation advice.
        A mitigation that could not be determined is null and adds no score;
        ``assessment_complete`` is then False. With nothing to assess, the rating
        is 'UNKNOWN' and the score is null.
    """
    validated_path = validate_file_path(binary_path)
    path_str = str(validated_path)

    # 1. Binary Security Posture & Mitigations
    mitigations: dict[str, Any] = dict.fromkeys(("nx", "pie", "canary", "relro"))
    try:
        import lief

        detected = _detect_mitigations(path_str, lief.parse(path_str))
        mitigations = {key: detected[key] for key in mitigations}
    except Exception as exc:
        logger.debug(f"Mitigation extraction skipped: {exc}")

    # 2. Crash Triage Integration (if crash_log provided)
    crash_assessment: dict[str, Any] | None = None
    if crash_log and crash_log.strip():
        # First attempt file-based crash triage if it's an existing file
        log_str = crash_log.strip()
        try:
            from reversecore_mcp.tools.analysis.crash_triage import triage_crash

            crash_res = await triage_crash(binary_path=path_str, crash_file=log_str)
            if (
                hasattr(crash_res, "data")
                and isinstance(crash_res.data, dict)
                and getattr(crash_res, "status", "") == "success"
            ):
                crash_assessment = crash_res.data
        except Exception as exc:
            logger.debug(f"triage_crash attempt fallback: {exc}")

        # If not file-based or triage_crash did not return success, parse trace text directly
        if crash_assessment is None:
            trace_lower = log_str.lower()
            inferred_bug = "SEGV / Memory Corruption"
            cwe = "CWE-119"
            if "heap-use-after-free" in trace_lower:
                inferred_bug = "Heap Use-After-Free"
                cwe = "CWE-416"
            elif "heap-buffer-overflow" in trace_lower:
                inferred_bug = "Heap Buffer Overflow"
                cwe = "CWE-122"
            elif "stack-buffer-overflow" in trace_lower:
                inferred_bug = "Stack Buffer Overflow"
                cwe = "CWE-121"
            elif "null-dereference" in trace_lower:
                inferred_bug = "NULL Pointer Dereference"
                cwe = "CWE-476"

            crash_assessment = {
                "parsed_crash_type": inferred_bug,
                "cwe": cwe,
                "raw_snippet": log_str[:300],
            }

    if target and target.strip():
        validate_address_format(target.strip(), "target")

    # 3. Dangerous API Detection via radare2
    dangerous_calls_found: list[dict[str, Any]] = []
    target_function_details: dict[str, Any] | None = None
    dangerous_api_scan = "failed"
    target_analyzed = not target

    try:
        # Search symbols: isj
        syms_out, _ = await execute_r2_command(
            validated_path,
            ["isj"],
            analysis_level="-n",
            base_timeout=min(timeout, 20),
        )
        parsed_syms = safe_parse_json_output(syms_out)
        if isinstance(parsed_syms, list):
            dangerous_api_scan = "completed"
            seen_apis: set[str] = set()
            for s in parsed_syms:
                s_name = s.get("name", "")
                for d_api, meta in _DANGEROUS_CALLS.items():
                    if d_api in s_name and d_api not in seen_apis:
                        seen_apis.add(d_api)
                        dangerous_calls_found.append(
                            {
                                "api": d_api,
                                "symbol": s_name,
                                "cwe": meta["cwe"],
                                "severity": meta["severity"],
                                "description": meta["desc"],
                            }
                        )

        # If a target function is requested, examine it with pdf / pdgj
        if target:
            target_clean = target.strip()
            pdf_out, _ = await execute_r2_command(
                validated_path,
                [f"pdf @ {target_clean}"],
                analysis_level="aa",
                base_timeout=min(timeout, 15),
            )
            snippet = "\n".join(pdf_out.strip().splitlines()[:25])
            target_analyzed = bool(snippet)
            target_function_details = {
                "target": target_clean,
                "disassembly_snippet": snippet,
            }
    except Exception as exc:
        logger.debug(f"Vulnerability search via r2 failed: {exc}")

    # 4. Exploitability Scoring (0.0 to 10.0 scale)
    cwe_list: list[str] = [d["cwe"] for d in dangerous_calls_found]
    if crash_assessment and "cwe" in crash_assessment:
        cwe_list.append(crash_assessment["cwe"])

    undetermined = [key for key, value in mitigations.items() if value is None]
    assessment_complete = not undetermined and dangerous_api_scan == "completed" and target_analyzed
    nothing_to_assess = (
        all(mitigations[key] is None for key in ("nx", "pie", "canary"))
        and not dangerous_calls_found
        and not crash_assessment
    )

    score: float | None = None
    rating = "UNKNOWN"
    if not nothing_to_assess:
        score = 2.0  # Base line
        # Protections reduction / penalty
        if mitigations["nx"] is False:
            score += 3.0  # Shellcode on stack/heap possible
        if mitigations["pie"] is False:
            score += 2.0  # Fixed ROP addresses
        if mitigations["canary"] is False:
            score += 1.5  # Direct return address overwrite
        if dangerous_calls_found:
            score += min(len(dangerous_calls_found) * 0.5, 2.0)
        if crash_assessment:
            score += 2.0
        score = min(max(round(score, 1), 0.0), 10.0)

        # Rating category
        if score >= 8.5:
            rating = "CRITICAL"
        elif score >= 6.5:
            rating = "HIGH"
        elif score >= 4.0:
            rating = "MEDIUM"
        else:
            rating = "LOW"

    # Remediation recommendations
    remediation: list[str] = []
    if mitigations["nx"] is False:
        remediation.append(
            "Compile with NX/DEP enabled (-z noexecstack on GCC/Clang, /NXCOMPAT on MSVC)."
        )
    if mitigations["pie"] is False:
        remediation.append(
            "Enable Position Independent Executable (-fPIE -pie on GCC/Clang, /DYNAMICBASE on MSVC)."
        )
    if mitigations["canary"] is False:
        remediation.append(
            "Enable Stack Canaries (-fstack-protector-strong on GCC/Clang, /GS on MSVC)."
        )
    for d in dangerous_calls_found[:3]:
        remediation.append(
            f"Replace unsafe '{d['api']}' with bounds-checked alternatives (e.g. strncpy, snprintf)."
        )

    recommended_tools = [
        {"tool": "build_rop_chain", "arguments": {"file_path": path_str}},
        {"tool": "vulnerability_hunter", "arguments": {"file_path": path_str}},
        {"tool": "generate_poc_exploit", "arguments": {"file_path": path_str}},
    ]

    report = {
        "status": "success",
        "binary_path": path_str,
        "binary_name": validated_path.name,
        "exploitability_score": score,
        "exploitability_rating": rating,
        "assessment_complete": assessment_complete,
        "mitigations": mitigations,
        "undetermined_mitigations": undetermined,
        "dangerous_api_scan": dangerous_api_scan,
        "identified_cwes": list(dict.fromkeys(cwe_list)),
        "dangerous_apis_found": dangerous_calls_found,
        "crash_triage": crash_assessment,
        "target_analysis": target_function_details,
        "remediation_recommendations": remediation,
        "recommended_tools": recommended_tools,
    }

    if score is None:
        message = (
            f"Vulnerability assessment for '{validated_path.name}': UNKNOWN. Neither mitigations "
            "nor dangerous APIs could be determined."
        )
    else:
        message = (
            f"Vulnerability assessment for '{validated_path.name}': Score {score}/10.0 ({rating})."
        )
        if not assessment_complete:
            message += " Incomplete: parts of the binary could not be assessed."

    return success(data=report, message=message)
