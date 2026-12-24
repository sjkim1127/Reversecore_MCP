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
from collections.abc import Awaitable, Container, Iterable
from pathlib import Path
from typing import Any

from reversecore_mcp.core.config import get_config
from reversecore_mcp.core.decorators import log_execution
from reversecore_mcp.core.error_handling import handle_tool_errors
from reversecore_mcp.core.execution import execute_subprocess_async
from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.metrics import track_metrics
from reversecore_mcp.core.r2_helpers import (
    LARGE_FILE_MB,
    analysis_is_skipped,
    execute_r2_command,
    r2_address,
    safe_parse_json_output,
    seek_commands,
    split_seek_output,
)
from reversecore_mcp.core.result import ToolResult, failure, success
from reversecore_mcp.core.security import validate_file_path
from reversecore_mcp.core.validators import validate_address_format

logger = get_logger(__name__)
DEFAULT_TIMEOUT = get_config().default_tool_timeout
_R2_LIST_OUTPUT_LIMIT = 10_000_000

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

# Other names of the calls listed above. A name that is neither there nor here
# (fgets, snprintf, strcpy_s, __strcpy_chk) is a different function.
_API_ALIASES: dict[str, str] = {
    "lstrcpy": "strcpy",
    "lstrcpyA": "strcpy",
    "lstrcpyW": "strcpy",
    "lstrcat": "strcat",
    "lstrcatA": "strcat",
    "lstrcatW": "strcat",
    "IO_gets": "gets",
    "getws": "gets",
    "wsprintf": "sprintf",
    "wsprintfA": "sprintf",
    "wsprintfW": "sprintf",
    "wvsprintfA": "vsprintf",
    "wvsprintfW": "vsprintf",
    # MSVC's C runtime compiles the printf and scanf families into these
    "stdio_common_vsprintf": "vsprintf",
    "stdio_common_vswprintf": "vsprintf",
    "stdio_common_vsscanf": "scanf",
    "stdio_common_vfscanf": "scanf",
    "stdio_common_vswscanf": "scanf",
    "stdio_common_vfwscanf": "scanf",
    # glibc keeps these two even when the destination size is unknown
    "sprintf_chk": "sprintf",
    "vsprintf_chk": "vsprintf",
    "wsystem": "system",
    "wpopen": "popen",
    "fscanf": "scanf",
    "sscanf": "scanf",
    "vscanf": "scanf",
    "vfscanf": "scanf",
    "vsscanf": "scanf",
    "wscanf": "scanf",
    "fwscanf": "scanf",
    "swscanf": "scanf",
    "VirtualProtectEx": "VirtualProtect",
    "pkey_mprotect": "mprotect",
    "rdtscp": "rdtsc",
}
_SYMBOL_PREFIX_PATTERN = re.compile(r"^(?:(?:sym|imp|reloc|loc|dbg|fcn)\.)+")
_PE_LIBRARY_PATTERN = re.compile(r"^.*?\.(?:dll|drv|ocx|sys|exe)_", re.IGNORECASE)


def _api_name(symbol: str) -> str:
    """Reduce a symbol to the name of the library function it refers to.

    Removes radare2 flag prefixes, the DLL prefix of PE imports, import thunk
    and leading underscores, symbol versions and glibc's C99/C23 scanf prefix.
    """
    name = _SYMBOL_PREFIX_PATTERN.sub("", symbol)
    name = _PE_LIBRARY_PATTERN.sub("", name)
    name = name.split("@", 1)[0].split("$", 1)[0]
    name = name.removeprefix("__imp_").lstrip("_")
    name = re.sub(r"^isoc(?:99|23)_", "", name)
    return _API_ALIASES.get(name, name)


def _match_apis(symbols: Iterable[str], apis: Container[str]) -> dict[str, str]:
    """Map each of ``apis`` that ``symbols`` refer to onto the first such symbol."""
    found: dict[str, str] = {}
    for symbol in symbols:
        name = _api_name(symbol)
        if name in apis:
            found.setdefault(name, symbol)
    return found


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
    fmt = _binary_format(parsed)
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
    return dict.fromkeys(_MITIGATION_KEYS)


# =============================================================================
# Analysis steps: each one records why it produced nothing
# =============================================================================
# Header attribute that holds the CPU type in each format LIEF can parse
_ARCHITECTURE_ATTRIBUTES = {"ELF": "machine_type", "PE": "machine", "MACHO": "cpu_type"}


def _step_error(step: str, error_code: str, message: str) -> dict[str, str]:
    return {"step": step, "error_code": error_code, "message": message}


def _skipped_step(step: str) -> dict[str, str]:
    return {
        "step": step,
        "reason": f"The file is at least {LARGE_FILE_MB} MB, so radare2 analysis is skipped.",
    }


def _enum_name(value: Any) -> str:
    return str(value).rsplit(".", 1)[-1]


def _binary_format(parsed: Any) -> str:
    return _enum_name(getattr(parsed, "format", "")).upper()


def _parse_headers(path: str, failed_steps: list[dict[str, str]]) -> Any:
    """Parse a PE, ELF or Mach-O with LIEF; None (with the reason recorded) otherwise."""
    try:
        import lief

        parsed = lief.parse(path)
    except Exception as exc:
        failed_steps.append(_step_error("parse_headers", type(exc).__name__, str(exc)))
        return None
    if _binary_format(parsed) in _ARCHITECTURE_ATTRIBUTES:
        return parsed
    failed_steps.append(
        _step_error(
            "parse_headers",
            "UNSUPPORTED_FORMAT",
            "LIEF does not recognize a PE, ELF or Mach-O, so headers, sections, mitigations "
            "and imports were not analyzed. fcn.* functions may be radare2 disassembling "
            "raw data.",
        )
    )
    return None


def _header_summary(parsed: Any) -> dict[str, Any]:
    fmt = _binary_format(parsed)
    header = parsed.abstract.header
    architecture = _enum_name(header.architecture)
    if architecture in ("UNKNOWN", "NONE"):
        architecture = _enum_name(getattr(parsed.header, _ARCHITECTURE_ATTRIBUTES[fmt]))
    return {
        "format": fmt,
        "architecture": architecture,
        "bitness": 64 if header.is_64 else 32 if header.is_32 else 0,
        "endianness": _enum_name(header.endianness),
        "entrypoint": hex(parsed.entrypoint),
    }


def _section_summaries(parsed: Any) -> list[dict[str, Any]]:
    from reversecore_mcp.tools.analysis.lief_tools import _extract_sections

    return [
        {
            "name": section["name"],
            "size": section["size"],
            "entropy": section["entropy"],
            "executable": section["is_executable"],
        }
        for section in _extract_sections(parsed)
    ]


async def _r2_records(
    step: str,
    path: Path,
    command: str,
    analysis_level: str,
    timeout: int,
    failed_steps: list[dict[str, str]],
) -> list[dict[str, Any]] | None:
    """Run a radare2 JSON list command; None (with the reason recorded) if it gave no list."""
    try:
        output, bytes_read = await execute_r2_command(
            path,
            [command],
            analysis_level=analysis_level,
            max_output_size=_R2_LIST_OUTPUT_LIMIT,
            base_timeout=timeout,
        )
    except Exception as exc:
        failed_steps.append(_step_error(step, type(exc).__name__, str(exc)))
        return None
    records = safe_parse_json_output(output)
    if isinstance(records, list) and bytes_read <= _R2_LIST_OUTPUT_LIMIT:
        return [record for record in records if isinstance(record, dict)]
    failed_steps.append(
        _step_error(step, "UNPARSED_OUTPUT", f"radare2 '{command}' returned no complete JSON list.")
    )
    return None


async def _code_preview(
    path: Path, target: str, timeout: int, failed_steps: list[dict[str, str]]
) -> str | None:
    """Pseudo-C of ``target``, or its disassembly when the decompiler gives nothing."""
    errors: list[str] = []
    try:
        output, _ = await execute_r2_command(
            path, ["pdgj @ " + target], analysis_level="aa", base_timeout=min(timeout, 25)
        )
        # Without r2ghidra, pdgj prints an installation message instead of JSON
        decompiled = safe_parse_json_output(output)
        code = decompiled.get("code") if isinstance(decompiled, dict) else None
        if isinstance(code, str) and code.strip():
            return "\n".join(code.strip().splitlines()[:35])
    except Exception as exc:
        errors.append(str(exc))
    try:
        output, _ = await execute_r2_command(
            path, ["pdf @" + target], analysis_level="aa", base_timeout=min(timeout, 15)
        )
        lines = output.strip().splitlines()[:25]
        if lines:
            return "\n".join([f"/* Disassembly fallback for {target} */", *lines])
    except Exception as exc:
        errors.append(str(exc))
    failed_steps.append(
        _step_error(
            "decompile",
            "NO_OUTPUT",
            f"Neither the decompiler nor the disassembler produced output for '{target}'. "
            + "; ".join(errors),
        )
    )
    return None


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
        ``analysis_status`` is 'partial' when a step failed or was skipped (see
        ``failed_steps`` and ``skipped_steps``); values that could not be
        determined are null, never zero or empty. An error is returned when the
        format is not recognized and neither strings nor named functions were found.
    """
    validated_path = validate_file_path(file_path)
    file_stat = validated_path.stat()
    file_size = file_stat.st_size
    hashes = _calculate_hashes(validated_path)
    failed_steps: list[dict[str, str]] = []
    skipped_steps: list[dict[str, str]] = []

    # 1. Run file CLI inspection
    file_type_str: str | None = None
    try:
        out, _ = await execute_subprocess_async(
            ["file", str(validated_path)], timeout=min(timeout, 15)
        )
        file_type_str = out.strip()
    except Exception as exc:
        failed_steps.append(_step_error("file_type", type(exc).__name__, str(exc)))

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
        "entrypoint": None,
    }
    sections_summary: list[dict[str, Any]] | None = None
    mitigations: dict[str, Any] = dict.fromkeys(_MITIGATION_KEYS)
    imported_libraries: list[str] | None = None
    imported_functions: list[str] | None = None

    parsed = _parse_headers(str(validated_path), failed_steps)
    if parsed is not None:
        try:
            binary_info.update(_header_summary(parsed))
        except Exception as exc:
            failed_steps.append(_step_error("read_header", type(exc).__name__, str(exc)))
        try:
            sections_summary = _section_summaries(parsed)
        except Exception as exc:
            failed_steps.append(_step_error("read_sections", type(exc).__name__, str(exc)))
        try:
            mitigations = _detect_mitigations(str(validated_path), parsed)
        except Exception as exc:
            failed_steps.append(_step_error("detect_mitigations", type(exc).__name__, str(exc)))
        try:
            imported_libraries = _symbol_names(parsed, "libraries")
            imported_functions = _symbol_names(parsed, "imported_functions")
        except Exception as exc:
            failed_steps.append(_step_error("read_imports", type(exc).__name__, str(exc)))

    # 3. Radare2 Fast Inspection & Strings
    functions: list[dict[str, Any]] | None = None
    if analysis_is_skipped(validated_path):
        skipped_steps.append(_skipped_step("list_functions"))
        if decompile:
            skipped_steps.append(_skipped_step("decompile"))
    else:
        functions = await _r2_records(
            "list_functions", validated_path, "aflj", "aa", min(timeout, 30), failed_steps
        )
    # radare2's izj finds nothing in a file it loads as raw bytes; izzj scans all of it
    strings = await _r2_records(
        "list_strings",
        validated_path,
        "izj" if parsed is not None else "izzj",
        "-n",
        min(timeout, 20),
        failed_steps,
    )

    # For an unrecognized file, auto-named functions alone are no analysis result
    if (
        binary_info["format"] == "UNKNOWN"
        and not strings
        and all(fn.get("name", "").startswith("fcn.") for fn in functions or [])
    ):
        return failure(
            "ANALYSIS_FAILED" if functions is None and strings is None else "UNSUPPORTED_FORMAT",
            f"'{validated_path.name}' could not be analyzed: its headers were not parsed and "
            "radare2 reported no strings and no named functions.",
            hint="Identify the file with run_file, or look for embedded files with run_binwalk.",
            failed_steps=failed_steps,
        )

    function_names = [fn.get("name", "") for fn in functions or []]
    target_fn = "entry0"  # radare2 always flags the entry point
    for candidate in ("main", "sym.main", "_main"):
        if candidate in function_names:
            target_fn = candidate
            break
    sample_functions = (
        None
        if functions is None
        else [
            {
                "name": fn.get("name", ""),
                "offset": hex(r2_address(fn, 0) or 0),
                "size": fn.get("size", 0),
                "nargs": fn.get("nargs", 0),
            }
            for fn in functions[:15]
        ]
    )

    suspicious_strings: dict[str, list[str]] | None = None
    if strings is not None:
        ips: dict[str, None] = {}
        urls: dict[str, None] = {}
        commands: list[str] = []
        for item in strings:
            s_val = item.get("string", "")
            if not s_val or len(s_val) < 4:
                continue
            for ip in _IP_PATTERN.findall(s_val):
                if not ip.startswith(("0.", "127.")):
                    ips[ip] = None
            urls.update(dict.fromkeys(_URL_PATTERN.findall(s_val)))
            if _CMD_PATTERN.search(s_val):
                commands.append(s_val[:120])
        suspicious_strings = {
            "ips": list(ips)[:10],
            "urls": list(urls)[:10],
            "commands": commands[:10],
            "interesting": [],
        }

    # Check dangerous calls in all imported and all radare2 functions
    symbols = list(dict.fromkeys([*(imported_functions or []), *function_names]))
    sources = sum(source is not None for source in (imported_functions, functions))
    dangerous_api_scan = ("failed", "partial", "completed")[sources]
    matched = _match_apis(symbols, _DANGEROUS_CALLS)
    dangerous_found: list[dict[str, Any]] = [
        {
            "function": matched[api],
            "matched_api": api,
            "cwe": meta["cwe"],
            "severity": meta["severity"],
            "description": meta["desc"],
        }
        for api, meta in _DANGEROUS_CALLS.items()
        if api in matched
    ]
    anti_analysis = _match_apis(symbols, _ANTI_ANALYSIS_APIS)
    anti_analysis_found = [anti_analysis[api] for api in sorted(anti_analysis)]

    # 4. Decompile entrypoint / main if requested
    decompilation_snippet: str | None = None
    if decompile and not analysis_is_skipped(validated_path):
        decompilation_snippet = await _code_preview(
            validated_path, target_fn, timeout, failed_steps
        )

    # Goal-oriented synthesis & recommendations
    goal_norm = goal.strip().lower()
    recommended_tools: list[dict[str, Any]] = []
    high_entropy_sections = (
        None
        if sections_summary is None
        else [s for s in sections_summary if (s["entropy"] or 0.0) >= 7.0]
    )
    # A count of zero only means something if everything was looked at
    total_functions = None if functions is None else len(functions)
    total_sections = None if sections_summary is None else len(sections_summary)
    high_entropy_count = len(high_entropy_sections or []) if sections_summary else None
    dangerous_count = (
        len(dangerous_found) if dangerous_found or dangerous_api_scan == "completed" else None
    )

    assessment: dict[str, Any]
    if goal_norm == "malware":
        assessment = {
            "packing_suspected": None if high_entropy_count is None else high_entropy_count > 0,
            "high_entropy_sections_count": high_entropy_count,
            "anti_analysis_detected": (
                bool(anti_analysis_found)
                if anti_analysis_found or dangerous_api_scan == "completed"
                else None
            ),
            "evasion_apis": anti_analysis_found,
            "extracted_iocs": {
                key: None if suspicious_strings is None else suspicious_strings[key]
                for key in ("ips", "urls")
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
            "dangerous_functions_count": dangerous_count,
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
        detected = (
            "an unknown number of functions"
            if total_functions is None
            else f"{total_functions} detected functions"
        )
        assessment = {
            "summary": f"{binary_info['format']} {binary_info['architecture']} binary ({binary_info['file_name']}) with {detected}.",
            "total_functions": total_functions,
            "total_sections": total_sections,
            "high_entropy_sections": high_entropy_count,
            "dangerous_functions_detected": dangerous_count,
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

    analysis_status = "partial" if failed_steps or skipped_steps else "complete"
    result_data = {
        "status": "success",
        "analysis_status": analysis_status,
        "failed_steps": failed_steps,
        "skipped_steps": skipped_steps,
        "file": binary_info,
        "sections": None if sections_summary is None else sections_summary[:15],
        "high_entropy_sections": high_entropy_sections,
        "mitigations": mitigations,
        "undetermined_mitigations": [k for k, v in mitigations.items() if v is None],
        "imported_libraries": None if imported_libraries is None else imported_libraries[:15],
        "sample_functions": sample_functions,
        "dangerous_api_scan": dangerous_api_scan,
        "dangerous_apis": dangerous_found,
        "anti_analysis_apis": anti_analysis_found,
        "suspicious_strings": suspicious_strings,
        "decompilation_preview": decompilation_snippet,
        "goal_assessment": assessment,
        "recommended_tools": recommended_tools,
    }

    counts = (
        f"Format: {binary_info['format']}/{binary_info['architecture']}, "
        f"Sections: {'unknown' if total_sections is None else total_sections}, "
        f"Functions: {'unknown' if total_functions is None else total_functions}."
    )
    if analysis_status == "complete":
        message = f"Completed binary analysis for '{validated_path.name}'. {counts}"
    else:
        not_done = ", ".join(step["step"] for step in failed_steps + skipped_steps)
        message = (
            f"Binary analysis of '{validated_path.name}' is incomplete. {counts} "
            f"Not done: {not_done} (see failed_steps and skipped_steps)."
        )

    return success(data=result_data, message=message)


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
_CRASH_SIGNATURES = (
    ("heap-use-after-free", "Heap Use-After-Free", "CWE-416"),
    ("heap-buffer-overflow", "Heap Buffer Overflow", "CWE-122"),
    ("stack-buffer-overflow", "Stack Buffer Overflow", "CWE-121"),
    ("null-dereference", "NULL Pointer Dereference", "CWE-476"),
)
# Evidence that a text is a crash report at all: signals, sanitizer and libc
# messages, Windows exceptions and backtrace frames
_CRASH_MARKER_PATTERN = re.compile(
    r"sig(?:segv|abrt|bus|ill|fpe|trap)|\bsegv\b|segmentation fault|sanitizer|runtime error:"
    r"|\bk[am]san\b|exc_bad_access|exc_crash|bus error|illegal instruction"
    r"|floating point exception|^aborted(?:\s*\(|\s*$)|panicked at"
    r"|stack smashing|stack overflow|double free|free\(\): |malloc\(\): |core dumped"
    r"|invalid pointer|invalid size|corrupted (?:size|double-linked|top size)"
    r"|access violation|(?:0x|\b)c0000(?:005|374|409|0fd)\b"
    r"|exception_(?:stack_overflow|access_violation|illegal_instruction)"
    r"|^\s*#\d+\s+(?:0x[0-9a-f]+|\S+ \()",
    re.IGNORECASE | re.MULTILINE,
)


def _parse_crash_trace(text: str) -> dict[str, Any] | None:
    """Classify a crash trace; None if the text does not look like one."""
    lowered = text.lower()
    match = next(((bug, cwe) for marker, bug, cwe in _CRASH_SIGNATURES if marker in lowered), None)
    if match is None:
        if not _CRASH_MARKER_PATTERN.search(text):
            return None
        match = ("SEGV / Memory Corruption", "CWE-119")
    return {"parsed_crash_type": match[0], "cwe": match[1], "raw_snippet": text[:300]}


def _existing_file(value: str) -> Path | None:
    """``value`` as a readable workspace file, or None if it is not the path of one."""
    if "\n" in value:
        return None
    try:
        return validate_file_path(value)
    except Exception:
        return None


async def _assess_crash(
    binary_path: str, crash_log: str, failed_steps: list[dict[str, str]]
) -> dict[str, Any] | None:
    """Assess an inline crash trace, a saved trace file or a crash input file.

    A path is never classified as if it were the trace itself.
    """
    crash_file = _existing_file(crash_log)
    if crash_file is None:
        assessment = _parse_crash_trace(crash_log)
        if assessment is None:
            failed_steps.append(
                _step_error(
                    "crash_triage",
                    "UNRECOGNIZED_CRASH_LOG",
                    "crash_log is neither a readable file in the workspace nor a "
                    "recognizable crash trace.",
                )
            )
        return assessment

    triaged: dict[str, Any] | None = None
    error_code, reason = "INVALID_RESULT", "triage_crash returned no structured data."
    try:
        from reversecore_mcp.tools.analysis.crash_triage import triage_crash

        result = await triage_crash(binary_path=binary_path, crash_file=str(crash_file))
        if result.status == "success" and isinstance(result.data, dict):
            triaged = result.data
        elif result.status == "error":
            error_code, reason = result.error_code, result.message
    except Exception as exc:
        error_code, reason = type(exc).__name__, str(exc)
    if triaged and triaged.get("crashed"):
        return triaged

    # The file may be a saved trace rather than an input that reproduces a crash
    with open(crash_file, "rb") as f:
        saved_trace = _parse_crash_trace(f.read(65536).decode("utf-8", errors="replace"))
    if saved_trace is None and triaged is None:
        failed_steps.append(_step_error("crash_triage", error_code, reason))
    return saved_trace or triaged


async def _target_disassembly(
    path: Path,
    target: str,
    timeout: int,
    failed_steps: list[dict[str, str]],
    skipped_steps: list[dict[str, str]],
) -> str | None:
    """Disassembly of the requested function; None (with the reason recorded) otherwise."""
    if analysis_is_skipped(path):
        skipped_steps.append(_skipped_step("target_analysis"))
        return None
    try:
        output, _ = await execute_r2_command(
            path,
            [*seek_commands(target), "pdf"],
            analysis_level="aa",
            base_timeout=min(timeout, 15),
        )
        resolved, output = split_seek_output(output, target)
    except Exception as exc:
        failed_steps.append(_step_error("target_analysis", type(exc).__name__, str(exc)))
        return None
    snippet = "\n".join(output.strip().splitlines()[:25])
    if resolved is None:
        error = ("SYMBOL_NOT_FOUND", f"'{target}' does not resolve to an address in this binary.")
    elif not snippet:
        error = ("NO_FUNCTION", f"radare2 found no function at '{target}'.")
    else:
        return snippet
    failed_steps.append(_step_error("target_analysis", *error))
    return None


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
        A mitigation that could not be determined is null and adds no score.
        ``assessment_complete`` is False then, and whenever a step failed or was
        skipped (see ``failed_steps`` and ``skipped_steps``). With nothing to
        assess, the rating is 'UNKNOWN' and the score is null; if the analysis
        engine failed as well, an error is returned.
    """
    validated_path = validate_file_path(binary_path)
    path_str = str(validated_path)

    failed_steps: list[dict[str, str]] = []
    skipped_steps: list[dict[str, str]] = []
    if target and target.strip():
        validate_address_format(target.strip(), "target")

    # 1. Binary Security Posture & Mitigations
    mitigations: dict[str, Any] = dict.fromkeys(("nx", "pie", "canary", "relro"))
    parsed = _parse_headers(path_str, failed_steps)
    if parsed is not None:
        try:
            detected = _detect_mitigations(path_str, parsed)
            mitigations = {key: detected[key] for key in mitigations}
        except Exception as exc:
            failed_steps.append(_step_error("detect_mitigations", type(exc).__name__, str(exc)))

    # 2. Crash Triage Integration (if crash_log provided)
    crash_assessment: dict[str, Any] | None = None
    if crash_log and crash_log.strip():
        crash_assessment = await _assess_crash(path_str, crash_log.strip(), failed_steps)

    # 3. Dangerous API Detection via radare2 symbols (isj)
    symbols = await _r2_records(
        "dangerous_api_scan", validated_path, "isj", "-n", min(timeout, 20), failed_steps
    )
    dangerous_api_scan = "failed" if symbols is None else "completed"
    matched = _match_apis((s.get("name", "") for s in symbols or []), _DANGEROUS_CALLS)
    dangerous_calls_found: list[dict[str, Any]] = [
        {
            "api": api,
            "symbol": matched[api],
            "cwe": meta["cwe"],
            "severity": meta["severity"],
            "description": meta["desc"],
        }
        for api, meta in _DANGEROUS_CALLS.items()
        if api in matched
    ]

    # If a target function is requested, examine it
    target_function_details: dict[str, Any] | None = None
    if target and target.strip():
        target_clean = target.strip()
        target_function_details = {
            "target": target_clean,
            "disassembly_snippet": await _target_disassembly(
                validated_path, target_clean, timeout, failed_steps, skipped_steps
            ),
        }

    # 4. Exploitability Scoring (0.0 to 10.0 scale)
    cwe_list: list[str] = [d["cwe"] for d in dangerous_calls_found]
    if crash_assessment and "cwe" in crash_assessment:
        cwe_list.append(crash_assessment["cwe"])

    undetermined = [key for key, value in mitigations.items() if value is None]
    assessment_complete = not (undetermined or failed_steps or skipped_steps)
    nothing_to_assess = (
        all(mitigations[key] is None for key in ("nx", "pie", "canary"))
        and not dangerous_calls_found
        and not crash_assessment
    )
    if nothing_to_assess and dangerous_api_scan == "failed":
        return failure(
            "ANALYSIS_FAILED",
            f"Nothing about '{validated_path.name}' could be assessed: "
            + "; ".join(f"{step['step']}: {step['message']}" for step in failed_steps),
            hint="Check the binary and that radare2 is installed.",
            failed_steps=failed_steps,
        )
    # An input that was run and did not crash is no evidence of a vulnerability
    crashed = bool(crash_assessment and crash_assessment.get("crashed", True))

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
        if crashed:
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
        "failed_steps": failed_steps,
        "skipped_steps": skipped_steps,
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
    if failed_steps or skipped_steps:
        not_done = ", ".join(step["step"] for step in failed_steps + skipped_steps)
        message += f" Not done: {not_done} (see failed_steps and skipped_steps)."

    return success(data=report, message=message)
