"""AddressSanitizer (ASan) and UBSan Crash Triager and Root Cause Analyzer."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.result import ToolResult, failure, success

logger = get_logger(__name__)

# ASan error line regex: ==12345==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x...
_ASAN_ERROR_PATTERN = re.compile(
    r"ERROR:\s+(?:AddressSanitizer|LeakSanitizer|UndefinedBehaviorSanitizer|ThreadSanitizer):\s+([a-zA-Z0-9\-_]+)(?:\s+on\s+address\s+([0-9a-fA-Fx]+))?",
    re.IGNORECASE,
)

# Headlines that are sentences, so their first word does not name the bug class
_SENTENCE_HEADLINES: tuple[tuple[str, str], ...] = (
    ("attempting double-free", "double-free"),
    ("attempting free on address which was not malloc()-ed", "bad-free"),
    ("attempting to call malloc_usable_size()", "bad-malloc_usable_size"),
    ("attempting to call __sanitizer_get_allocated_size()", "bad-__sanitizer_get_allocated_size"),
    ("detected memory leaks", "memory-leak"),
    ("requested allocation size", "allocation-size-too-big"),
    ("calloc parameters overflow", "calloc-overflow"),
    ("allocator is out of memory", "out-of-memory"),
)
_HEADLINE_WORD = re.compile(r"[a-zA-Z0-9\-_]*")

# Access type regex: READ of size 4 at 0x... thread T0 / WRITE of size 8 at 0x...
_ACCESS_PATTERN = re.compile(
    r"(READ|WRITE)\s+of\s+size\s+(\d+)\s+at\s+([0-9a-fA-Fx]+)",
    re.IGNORECASE,
)

# Stack frame regex: #0 0x555555555123 in ns::Parser::parse(char const*) /app/p.cpp:45:12
_STACK_FRAME_PATTERN = re.compile(r"#(\d+)\s+([0-9a-fA-Fx]+)\s+in\s+(\S.*?)\s*$")
_BUILD_ID_SUFFIX = re.compile(r"\s*\(BuildId: [0-9a-fA-F]+\)$")
_MODULE_OFFSET_SUFFIX = re.compile(r"^(.*?)\s+\([^()]*\+0x[0-9a-fA-F]+\)$")
_SOURCE_SUFFIX = re.compile(r"^(.*\S)\s+(\S+?):(\d+)(?::\d+)?$")
_PATH_SUFFIX = re.compile(r"^(.*\S)\s+(/\S*)$")
_TRAILING_QUALIFIER = re.compile(r"\s*(?:const|volatile|noexcept|&&|&)$")

# UBSan diagnostic: /src/m.c:12:7: runtime error: signed integer overflow: ...
_UBSAN_PATTERN = re.compile(
    r"^(?P<file>[^\n]+?):(?P<line>\d+)(?::\d+)?:\s+runtime error:\s+(?P<message>[^\n]*)$",
    re.MULTILINE,
)
_UBSAN_SUMMARY_FUNCTION = re.compile(
    r"SUMMARY: UndefinedBehaviorSanitizer: [^\n]*?\sin\s+(\S[^\n]*?)\s*$", re.MULTILINE
)

# libFuzzer's own findings: ==7== ERROR: libFuzzer: deadly signal
_LIBFUZZER_PATTERN = re.compile(
    r"ERROR:\s+libFuzzer:\s+(deadly signal|timeout|out-of-memory|fuzz target exited"
    r"|fuzz target overwrites its const input)[^\n]*"
)
_LIBFUZZER_BUG_TYPES: dict[str, str] = {
    "deadly signal": "deadly-signal",
    "timeout": "timeout",
    "out-of-memory": "out-of-memory",
    "fuzz target exited": "fuzz-target-exit",
    "fuzz target overwrites its const input": "const-input-overwrite",
}

# Frames of the sanitizer/fuzzer runtime and of the abort path, never the faulty code
_RUNTIME_NAMESPACES = (
    "asan",
    "interceptor",
    "sanitizer",
    "ubsan",
    "lsan",
    "tsan",
    "msan",
    "libfuzzer",
)
_ABORT_SYMBOLS = frozenset(
    {
        "raise",
        "abort",
        "gsignal",
        "__GI_raise",
        "__GI_abort",
        "pthread_kill",
        "__pthread_kill",
        "__pthread_kill_implementation",
        "__pthread_kill_internal",
        "__assert_fail",
        "__assert_fail_base",
    }
)
# Skipped only without application source: a program may define its own
_ALLOCATOR_SYMBOLS = frozenset(
    {
        "malloc",
        "calloc",
        "realloc",
        "free",
        "operator new",
        "operator new[]",
        "operator delete",
        "operator delete[]",
        "memcpy",
        "memmove",
        "memset",
        "strcpy",
    }
)
_RUNTIME_SOURCE_PREFIXES = (
    "asan_",
    "lsan_",
    "ubsan_",
    "tsan_",
    "msan_",
    "hwasan_",
    "sanitizer_",
)

# CWE Mapping based on Sanitizer Error Type
CWE_MAP: dict[str, dict[str, Any]] = {
    "heap-buffer-overflow": {
        "cwe_id": "CWE-122",
        "cwe_name": "Heap-based Buffer Overflow",
        "base_severity": "HIGH",
    },
    "heap-use-after-free": {
        "cwe_id": "CWE-416",
        "cwe_name": "Use After Free",
        "base_severity": "HIGH",
    },
    "use-after-free": {
        "cwe_id": "CWE-416",
        "cwe_name": "Use After Free",
        "base_severity": "HIGH",
    },
    "double-free": {
        "cwe_id": "CWE-415",
        "cwe_name": "Double Free",
        "base_severity": "HIGH",
    },
    "bad-free": {
        "cwe_id": "CWE-761",
        "cwe_name": "Free of Pointer not at Start of Buffer",
        "base_severity": "HIGH",
    },
    "global-buffer-overflow": {
        "cwe_id": "CWE-125",
        "cwe_name": "Out-of-bounds Read / Global Buffer Overflow",
        "base_severity": "MEDIUM",
    },
    "stack-buffer-overflow": {
        "cwe_id": "CWE-121",
        "cwe_name": "Stack-based Buffer Overflow",
        "base_severity": "HIGH",
    },
    "stack-use-after-return": {
        "cwe_id": "CWE-562",
        "cwe_name": "Use of Stack Variable After Return",
        "base_severity": "MEDIUM",
    },
    "null-dereference": {
        "cwe_id": "CWE-476",
        "cwe_name": "NULL Pointer Dereference",
        "base_severity": "MEDIUM",
    },
    "segv": {
        "cwe_id": "CWE-119",
        "cwe_name": "Improper Restriction of Operations within the Bounds of a Memory Buffer",
        "base_severity": "MEDIUM",
    },
}


def sanitizer_bug_type(headline: str) -> str:
    """Name the bug class of a sanitizer report.

    Args:
        headline: The text following ``AddressSanitizer:`` (or another sanitizer's name).

    Returns:
        The lower-case bug class, e.g. ``heap-buffer-overflow`` or ``double-free``.
    """
    text = headline.lower()
    for sentence, bug_type in _SENTENCE_HEADLINES:
        if text.startswith(sentence):
            return bug_type
    word = _HEADLINE_WORD.match(text)
    return word.group(0) if word else ""


def _split_frame(rest: str) -> tuple[str, str, int | None]:
    """Split the text after ``in`` into symbol, source file and line."""
    rest = _BUILD_ID_SUFFIX.sub("", rest)
    if match := _MODULE_OFFSET_SUFFIX.match(rest):
        return match.group(1), "unknown", None
    if match := _SOURCE_SUFFIX.match(rest):
        return match.group(1), match.group(2), int(match.group(3))
    if match := _PATH_SUFFIX.match(rest):
        return match.group(1), match.group(2), None
    return rest, "unknown", None


def _strip_parameters(signature: str) -> str:
    """``ns::Parser::parse(char const*) const`` -> ``ns::Parser::parse``."""
    name = signature
    while (match := _TRAILING_QUALIFIER.search(name)) and match.start() > 0:
        name = name[: match.start()]
    if not name.endswith(")"):
        return signature
    depth = 0
    for index in range(len(name) - 1, -1, -1):
        depth += {")": 1, "(": -1}.get(name[index], 0)
        if depth == 0:
            head = name[:index]
            # "operator()" is itself the name
            return name if not head or head.endswith("operator") else head
    return signature


def _is_runtime_frame(symbol: str, source_file: str) -> bool:
    """Whether a frame belongs to the sanitizer/fuzzer runtime rather than the target."""
    if symbol.startswith("__") and symbol.lstrip("_").startswith(_RUNTIME_NAMESPACES):
        return True
    if symbol.startswith(("fuzzer::", "asan_", "lsan_")) or symbol in _ABORT_SYMBOLS:
        return True
    if symbol in _ALLOCATOR_SYMBOLS:
        return (
            source_file == "unknown"
            or "compiler-rt" in source_file
            or source_file.rsplit("/", 1)[-1].startswith(_RUNTIME_SOURCE_PREFIXES)
        )
    return False


def parse_asan_stack_trace(lines: list[str]) -> list[dict[str, Any]]:
    """Extract individual stack frames from ASan log lines.

    Args:
        lines: Lines of the ASan crash log.

    Returns:
        List of parsed stack frame dictionaries.
    """
    frames: list[dict[str, Any]] = []
    for line in lines:
        match = _STACK_FRAME_PATTERN.search(line)
        if match:
            frame_num = int(match.group(1))
            pc_addr = match.group(2)
            signature, source_file, line_num = _split_frame(match.group(3))
            symbol = _strip_parameters(signature)

            frames.append(
                {
                    "frame": frame_num,
                    "address": pc_addr,
                    "symbol": symbol,
                    "signature": signature,
                    "source_file": source_file,
                    "line": line_num,
                    "is_sanitizer_internal": _is_runtime_frame(symbol, source_file),
                }
            )
    return frames


def find_ubsan_diagnostics(output: str) -> list[dict[str, Any]]:
    """Return the distinct UBSan ``runtime error`` diagnostics in a log.

    Args:
        output: Fuzzer or program output.

    Returns:
        One record per source location and message, in order of appearance.
    """
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for match in _UBSAN_PATTERN.finditer(output):
        location = f"{match.group('file').strip()}:{match.group('line')}"
        message = match.group("message").strip()
        found.setdefault(
            (location, message),
            {"bug_type": "undefined-behavior", "location": location, "message": message},
        )
    return list(found.values())


def calculate_cvss_score(bug_type: str, access_type: str, access_size: int) -> dict[str, Any]:
    """Calculate CVSS v3.1 score and vector based on crash severity attributes.

    Args:
        bug_type: Sanitizer bug class (e.g. 'heap-buffer-overflow').
        access_type: 'READ' or 'WRITE'.
        access_size: Size in bytes of illegal memory access.

    Returns:
        Dictionary with CVSS score, severity rating, and vector string.
    """
    bug_lower = bug_type.lower()
    is_write = access_type.upper() == "WRITE"

    if "heap-buffer-overflow" in bug_lower or "use-after-free" in bug_lower:
        if is_write:
            score = 8.8
            rating = "HIGH"
            vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
        else:
            score = 6.5 if access_size >= 4 else 5.3
            rating = "MEDIUM"
            vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:H"
    elif "double-free" in bug_lower or "bad-free" in bug_lower:
        score = 8.1
        rating = "HIGH"
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:H"
    elif "stack-buffer-overflow" in bug_lower:
        score = 9.8 if is_write else 7.5
        rating = "CRITICAL" if is_write else "HIGH"
        vector = (
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            if is_write
            else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:H"
        )
    else:
        score = 5.5
        rating = "MEDIUM"
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"

    return {
        "cvss_v31_score": score,
        "severity": rating,
        "cvss_vector": vector,
    }


def _non_asan_report(asan_output: str, lines: list[str]) -> dict[str, Any] | None:
    """Triage a UBSan or libFuzzer finding that carries no ``ERROR: ...Sanitizer`` line."""
    libfuzzer = _LIBFUZZER_PATTERN.search(asan_output)
    diagnostics = find_ubsan_diagnostics(asan_output)
    # A trap after a UB diagnostic reports as "deadly signal": the diagnostic is the cause.
    # A timeout or memory exhaustion is a finding of its own.
    if libfuzzer and libfuzzer.group(1) in ("timeout", "out-of-memory"):
        diagnostics = []
    if not libfuzzer and not diagnostics:
        return None

    frames = parse_asan_stack_trace(lines)
    user_frames = [f for f in frames if not f["is_sanitizer_internal"]]
    function = user_frames[0]["symbol"] if user_frames else "unknown"
    location = (
        f"{user_frames[0]['source_file']}:{user_frames[0]['line'] or 0}"
        if user_frames
        else "unknown"
    )
    if diagnostics:
        bug_type = diagnostics[0]["bug_type"]
        message = diagnostics[0]["message"]
        location = diagnostics[0]["location"]
        if function == "unknown" and (summary := _UBSAN_SUMMARY_FUNCTION.search(asan_output)):
            function = _strip_parameters(summary.group(1))
        classification = "unknown_sanitizer_error"
    else:
        assert libfuzzer is not None
        bug_type = _LIBFUZZER_BUG_TYPES[libfuzzer.group(1)]
        message = libfuzzer.group(0).strip()
        classification = "libfuzzer_finding"

    components = [f"{f['symbol']}@{f['source_file']}:{f['line']}" for f in user_frames[:3]] or [
        bug_type,
        location,
    ]
    return {
        "crash_signature_id": hashlib.sha256(":".join(components).encode()).hexdigest()[:16],
        "bug_type": bug_type,
        "is_sanitizer_report": bool(diagnostics),
        "is_libfuzzer_report": not diagnostics,
        "classification_status": classification,
        "error_message": message,
        "cwe_id": None,
        "cwe_name": None,
        "access_type": "UNKNOWN",
        "access_size": 0,
        "fault_address": None,
        "faulting_function": function,
        "faulting_source_location": location,
        "cvss": None,
        "crash_callstack": frames,
        "allocation_callstack": [],
        "free_callstack": [],
        "is_heap_corruption": False,
        "exploitability_assessment": "Not assessed because this finding has no CWE mapping.",
    }


def triage_asan_log(asan_output: str) -> dict[str, Any]:
    """Parse sanitizer or libFuzzer output into structured crash triage data.

    Recognizes AddressSanitizer-style ``ERROR:`` reports, UBSan ``runtime error``
    diagnostics and libFuzzer's own findings (deadly signal, timeout, out-of-memory).

    Args:
        asan_output: Raw stderr/stdout containing the crash trace.

    Returns:
        Structured triage data, with CWE and CVSS fields populated only for
        recognized error classes that have an explicit mapping.
    """
    lines = asan_output.splitlines()
    error_match = next(
        (match for line in lines if (match := _ASAN_ERROR_PATTERN.search(line))),
        None,
    )
    if error_match is None:
        if report := _non_asan_report(asan_output, lines):
            return report
        return {
            "crash_signature_id": None,
            "bug_type": "unknown_crash",
            "is_sanitizer_report": False,
            "is_libfuzzer_report": False,
            "classification_status": "no_crash_evidence",
            "error_message": None,
            "cwe_id": None,
            "cwe_name": None,
            "access_type": "UNKNOWN",
            "access_size": 0,
            "fault_address": None,
            "faulting_function": "unknown",
            "faulting_source_location": "unknown",
            "cvss": None,
            "crash_callstack": [],
            "allocation_callstack": [],
            "free_callstack": [],
            "is_heap_corruption": False,
            "exploitability_assessment": (
                "Not assessed because no recognized sanitizer diagnostic was found."
            ),
        }

    bug_type = sanitizer_bug_type(error_match.string[error_match.start(1) :])
    fault_address = error_match.group(2)
    access_type = "UNKNOWN"
    access_size = 0

    # Parse access type only after a sanitizer error record has been recognized.
    for line in lines:
        m_acc = _ACCESS_PATTERN.search(line)
        if m_acc:
            access_type = m_acc.group(1).upper()
            access_size = int(m_acc.group(2))
            fault_address = m_acc.group(3)
            break

    # Split into sections: Crash trace, Allocation trace, Free trace.
    crash_lines: list[str] = []
    alloc_lines: list[str] = []
    free_lines: list[str] = []

    current_section = "crash"
    for line in lines:
        if "allocated by thread" in line or "previously allocated by" in line:
            current_section = "alloc"
        elif "freed by thread" in line:
            current_section = "free"
        elif "SUMMARY: AddressSanitizer:" in line or "Shadow bytes around" in line:
            current_section = "other"

        if current_section == "crash":
            crash_lines.append(line)
        elif current_section == "alloc":
            alloc_lines.append(line)
        elif current_section == "free":
            free_lines.append(line)

    crash_frames = parse_asan_stack_trace(crash_lines)
    alloc_frames = parse_asan_stack_trace(alloc_lines)
    free_frames = parse_asan_stack_trace(free_lines)

    # Generate a signature only for a recognized sanitizer diagnostic.
    # Based on top 3 non-sanitizer stack frames
    user_frames = [f for f in crash_frames if not f.get("is_sanitizer_internal")]
    sig_components = [
        f"{f.get('symbol')}@{f.get('source_file')}:{f.get('line')}" for f in user_frames[:3]
    ]
    if not sig_components:
        sig_components = [bug_type, fault_address or "unknown"]
    crash_signature = hashlib.sha256(":".join(sig_components).encode()).hexdigest()[:16]

    # Assign CWE and CVSS only when the sanitizer class has a known mapping.
    cwe_info = CWE_MAP.get(bug_type)
    cvss_info = calculate_cvss_score(bug_type, access_type, access_size) if cwe_info else None

    faulting_function = user_frames[0].get("symbol", "unknown") if user_frames else "unknown"
    faulting_source = (
        f"{user_frames[0].get('source_file', 'unknown')}:{user_frames[0].get('line', 0)}"
        if user_frames
        else "unknown"
    )

    return {
        "crash_signature_id": crash_signature,
        "bug_type": bug_type,
        "is_sanitizer_report": True,
        "is_libfuzzer_report": False,
        "classification_status": "classified" if cwe_info else "unknown_sanitizer_error",
        "error_message": error_match.string.strip(),
        "cwe_id": cwe_info["cwe_id"] if cwe_info else None,
        "cwe_name": cwe_info["cwe_name"] if cwe_info else None,
        "access_type": access_type,
        "access_size": access_size,
        "fault_address": fault_address,
        "faulting_function": faulting_function,
        "faulting_source_location": faulting_source,
        "cvss": cvss_info,
        "crash_callstack": crash_frames,
        "allocation_callstack": alloc_frames,
        "free_callstack": free_frames,
        "is_heap_corruption": bool(cwe_info) and ("heap" in bug_type or "free" in bug_type),
        "exploitability_assessment": (
            "High likelihood of Remote Code Execution (RCE) via arbitrary memory write"
            if cwe_info and access_type == "WRITE" and ("heap" in bug_type or "stack" in bug_type)
            else (
                "Potential Information Disclosure or Denial of Service (Crash)"
                if cwe_info
                else "Not assessed because the sanitizer error class has no CWE mapping."
            )
        ),
    }


async def triage_crash_impl(
    crash_log_or_text: str,
    timeout: int | None = None,
) -> ToolResult:
    """Triage and analyze a sanitizer or libFuzzer crash log or text.

    Args:
        crash_log_or_text: Raw ASan/UBSan/libFuzzer log text or path to a crash log file.
        timeout: Maximum execution timeout in seconds.

    Returns:
        ToolResult with structured diagnostics or a NOT_SANITIZER_LOG error.
    """
    raw_text = crash_log_or_text.strip()
    if not raw_text:
        return failure("INVALID_INPUT", "Crash log content cannot be empty.")

    # Check if input is a file path
    if (
        len(raw_text) < 1024
        and "\n" not in raw_text
        and ("/" in raw_text or "\\" in raw_text or "." in raw_text)
    ):
        try:
            from reversecore_mcp.core.security import validate_file_path

            log_path = validate_file_path(raw_text)
            if log_path.exists() and log_path.is_file():
                raw_text = log_path.read_text(errors="ignore")
        except Exception:
            pass  # Treat as direct raw log string

    triage_result = triage_asan_log(raw_text)
    if not (triage_result["is_sanitizer_report"] or triage_result["is_libfuzzer_report"]):
        return failure(
            "NOT_SANITIZER_LOG",
            "Input does not contain a recognized sanitizer diagnostic.",
            hint=(
                "Provide an ASan, UBSan, LeakSanitizer, ThreadSanitizer or libFuzzer error record."
            ),
        )

    if triage_result["cvss"] is None:
        kind = (
            "libFuzzer finding" if triage_result["is_libfuzzer_report"] else "sanitizer diagnostic"
        )
        summary = (
            f"Recognized {kind} {triage_result['bug_type']} in "
            f"{triage_result['faulting_function']} "
            f"[{triage_result['faulting_source_location']}]; no CWE/CVSS mapping is available."
        )
    else:
        summary = (
            f"Triaged {triage_result['bug_type'].upper()} "
            f"({triage_result['cwe_id']}: {triage_result['cwe_name']}) "
            f"in {triage_result['faulting_function']} "
            f"[{triage_result['faulting_source_location']}]. "
            f"CVSS v3.1: {triage_result['cvss']['cvss_v31_score']} "
            f"({triage_result['cvss']['severity']})."
        )

    triage_result["summary"] = summary
    return success(triage_result)
