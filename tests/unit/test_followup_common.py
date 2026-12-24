"""Follow-up regression tests for the common meta tools, planner hint and prompts.

radare2 is mocked with the output shapes radare2 6 produces, and binaries are
built by hand, so neither a compiler nor r2ghidra is needed.
"""

from __future__ import annotations

import json
import re
import struct
from unittest.mock import AsyncMock, patch

import pytest

from reversecore_mcp.core import r2_helpers
from reversecore_mcp.core.exceptions import ToolExecutionError
from reversecore_mcp.core.result import failure, success
from reversecore_mcp.prompts.cve_research import heap_exploit_mode
from reversecore_mcp.prompts.planning import auto_planning_mode
from reversecore_mcp.prompts.reconstruct_feature import reconstruct_feature_mode
from reversecore_mcp.tools.analysis.feature_reconstruction import _parse_vector
from reversecore_mcp.tools.common import (
    file_operations,
    meta_tools,
    patch_explainer,
    planning_tools,
)
from reversecore_mcp.tools.common.guidance_tools import read_guidance_section

# =============================================================================
# Hand-built binaries
# =============================================================================


def _elf(machine: int = 62) -> bytes:
    """A 64-bit little-endian ELF executable header without segments."""
    ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    return ident + struct.pack(
        "<HHIQQQIHHHHHH", 2, machine, 1, 0x400000, 0, 0, 0, 64, 56, 0, 64, 0, 0
    )


def _pe(machine: int = 0x8664) -> bytes:
    """A PE32+ image with one executable ``.text`` section."""
    dos = b"MZ" + b"\x00" * 58 + struct.pack("<I", 64)
    coff = b"PE\0\0" + struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, 0xF0, 0x22)
    optional = bytearray(struct.pack("<H", 0x20B) + b"\x00" * 0xEE)
    for offset, value in ((16, 0x1000), (32, 0x1000), (36, 0x200), (56, 0x2000), (60, 0x200)):
        struct.pack_into("<I", optional, offset, value)
    struct.pack_into("<I", optional, 108, 16)
    section = b".text\0\0\0" + struct.pack(
        "<IIIIIIHHI", 0x100, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020
    )
    return (dos + coff + bytes(optional) + section).ljust(0x200, b"\0") + b"\xc3" * 0x200


def _macho(
    cputype: int = 0x0100000C, imports: tuple[str, ...] = (), library: str | None = None
) -> bytes:
    cmds, ncmds, tail = b"", 0, b""
    dylib = b""
    if library:
        name = library.encode().ljust((len(library) // 8 + 1) * 8, b"\0")
        dylib = struct.pack("<IIIIII", 0xC, 24 + len(name), 24, 0, 0, 0) + name
    if imports:
        strtab, nlist = b"\x00", b""
        for name in imports:
            nlist += struct.pack("<IBBHQ", len(strtab), 0x01, 0, 0x0100, 0)
            strtab += name.encode() + b"\x00"
        symoff = 32 + 24 + len(dylib)
        stroff = symoff + len(nlist)
        cmds = struct.pack("<IIIIII", 0x2, 24, symoff, len(imports), stroff, len(strtab))
        ncmds, tail = 1, nlist + strtab
    cmds, ncmds = cmds + dylib, ncmds + bool(library)
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, cputype, 0, 2, ncmds, len(cmds), 0x200085, 0)
    return header + cmds + tail


_NOISE = b"\x13\x37" * 1500


@pytest.fixture
def make(workspace_dir, patched_workspace_config):
    def _make(name: str, content: bytes) -> str:
        path = workspace_dir / name
        path.write_bytes(content)
        return str(path)

    return _make


@pytest.fixture
def large_file_thresholds(monkeypatch):
    """Make every file count as too large for radare2 analysis."""
    for name in ("SMALL_FILE_MB", "MEDIUM_FILE_MB", "LARGE_FILE_MB"):
        monkeypatch.setattr(r2_helpers, name, 0)
    r2_helpers.get_adaptive_analysis_level.cache_clear()
    yield
    r2_helpers.get_adaptive_analysis_level.cache_clear()


def _r2(**responses):
    """Fake ``execute_r2_command`` answering by the last command's first word."""

    async def run(path, commands, **kwargs):
        word = commands[-1].split()[0]
        value = responses.get(word, "[]")
        if isinstance(value, Exception):
            raise value
        return value, len(value)

    return AsyncMock(side_effect=run)


def _functions(*names: str) -> str:
    return json.dumps([{"name": name, "addr": 0x1000 + i * 16} for i, name in enumerate(names)])


def _symbols(*names: str) -> str:
    return json.dumps([{"name": name} for name in names])


def _steps(data: dict, key: str = "failed_steps") -> set[str]:
    return {step["step"] for step in data[key]}


async def _analyze(path: str, fake: AsyncMock | None = None, **kwargs):
    kwargs.setdefault("decompile", False)
    with patch.object(meta_tools, "execute_r2_command", new=fake or _r2()):
        return await meta_tools.analyze_binary(path, **kwargs)


async def _investigate(path: str, fake: AsyncMock | None = None, **kwargs):
    with patch.object(meta_tools, "execute_r2_command", new=fake or _r2()):
        return await meta_tools.investigate_vulnerability(path, **kwargs)


# =============================================================================
# 1. analyze_binary: header fields
# =============================================================================


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("content", "fmt", "architecture"),
    [
        (_elf(), "ELF", "X86_64"),
        (_elf(183), "ELF", "ARM64"),
        (_pe(), "PE", "X86_64"),
        (_macho(), "MACHO", "ARM64"),
        # LIEF's cross-format header has no name for BPF; the raw constant is used
        (_elf(247), "ELF", "BPF"),
    ],
)
async def test_architecture_is_read_from_the_header(make, content, fmt, architecture):
    res = await _analyze(make("prog", content))

    info = res.data["file"]
    assert (info["format"], info["architecture"]) == (fmt, architecture)
    assert (info["bitness"], info["endianness"]) == (64, "LITTLE")


@pytest.mark.asyncio
async def test_pe_code_section_is_executable(make):
    res = await _analyze(make("prog.exe", _pe()))

    assert [(s["name"], s["executable"]) for s in res.data["sections"]] == [(".text", True)]


# =============================================================================
# 1. analyze_binary: failed and skipped analysis
# =============================================================================


@pytest.mark.asyncio
async def test_complete_analysis_says_so(make):
    res = await _analyze(make("prog", _elf()), _r2(aflj=_functions("main")))

    assert res.data["analysis_status"] == "complete"
    assert res.data["failed_steps"] == []
    assert res.data["skipped_steps"] == []
    assert res.data["goal_assessment"]["total_functions"] == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [ToolExecutionError("r2 crashed"), "", '[{"name": "fcn.1"'])
async def test_failed_function_listing_is_not_zero_functions(make, answer):
    res = await _analyze(make("prog", _elf()), _r2(aflj=answer))

    assert res.status == "success"
    assert res.data["analysis_status"] == "partial"
    assert "list_functions" in _steps(res.data)
    assert res.data["sample_functions"] is None
    assert res.data["goal_assessment"]["total_functions"] is None
    assert "incomplete" in res.metadata["message"].lower()
    assert "Functions: 0" not in res.metadata["message"]


@pytest.mark.asyncio
async def test_failed_string_listing_is_not_zero_strings(make):
    fake = _r2(izj=ToolExecutionError("r2 crashed"))
    res = await _analyze(make("prog", _elf()), fake, goal="malware")

    assert res.data["analysis_status"] == "partial"
    assert "list_strings" in _steps(res.data)
    assert res.data["suspicious_strings"] is None
    assert res.data["goal_assessment"]["extracted_iocs"] == {"ips": None, "urls": None}


@pytest.mark.asyncio
async def test_skipped_analysis_is_reported(make, large_file_thresholds):
    fake = _r2()
    res = await _analyze(make("prog", _elf()), fake, decompile=True)

    assert res.data["analysis_status"] == "partial"
    assert _steps(res.data, "skipped_steps") == {"list_functions", "decompile"}
    assert res.data["sample_functions"] is None
    assert res.data["goal_assessment"]["total_functions"] is None
    assert res.data["goal_assessment"]["dangerous_functions_detected"] is None
    # Only the commands that need no analysis ran
    assert [call.args[1] for call in fake.await_args_list] == [["izj"]]


@pytest.mark.asyncio
async def test_header_parser_crash_is_reported(make):
    with patch("lief.parse", side_effect=RuntimeError("parser crashed")):
        res = await _analyze(make("prog", _elf()), _r2(aflj=_functions("main")), goal="malware")

    assert res.data["analysis_status"] == "partial"
    assert "parse_headers" in _steps(res.data)
    assert res.data["file"]["entrypoint"] is None
    assert res.data["goal_assessment"]["packing_suspected"] is None
    assert res.data["goal_assessment"]["high_entropy_sections_count"] is None


@pytest.mark.asyncio
@pytest.mark.parametrize("functions", ["[]", _functions("fcn.00000000")])
async def test_unknown_format_with_nothing_extracted_is_an_error(make, functions):
    res = await _analyze(make("noise.bin", _NOISE), _r2(aflj=functions))

    assert res.status == "error"
    assert res.error_code == "UNSUPPORTED_FORMAT"


@pytest.mark.asyncio
async def test_unknown_format_with_strings_is_partial(make):
    strings = json.dumps([{"string": "http://evil.example.com/a"}])
    # radare2 only finds strings in a raw file with the whole-file scan
    res = await _analyze(make("noise.bin", _NOISE), _r2(izzj=strings))

    assert res.data["analysis_status"] == "partial"
    assert "parse_headers" in _steps(res.data)
    assert res.data["goal_assessment"]["total_sections"] is None
    assert res.data["suspicious_strings"]["urls"] == ["http://evil.example.com/a"]


@pytest.mark.asyncio
async def test_failed_file_utility_is_not_a_default_type(make):
    with patch.object(
        meta_tools,
        "execute_subprocess_async",
        new=AsyncMock(side_effect=ToolExecutionError("no file")),
    ):
        res = await _analyze(make("prog", _elf()))

    assert res.data["file"]["file_type"] is None
    assert "file_type" in _steps(res.data)


@pytest.mark.asyncio
async def test_dangerous_apis_are_searched_past_the_display_limits(make):
    names = [f"fcn.{i:08x}" for i in range(30)] + ["sym.imp.gets"]
    res = await _analyze(make("prog", _elf()), _r2(aflj=_functions(*names)))

    assert res.data["goal_assessment"]["total_functions"] == 31
    assert [a["matched_api"] for a in res.data["dangerous_apis"]] == ["gets"]


@pytest.mark.asyncio
async def test_missing_decompiler_message_is_not_a_preview(make):
    fake = _r2(
        pdgj="You need to install the plugin with r2pm -ci r2ghidra\n",
        pdf="0x1000 ret\n",
    )
    res = await _analyze(make("prog", _elf()), fake, decompile=True)

    assert res.data["decompilation_preview"].startswith("/* Disassembly fallback")


@pytest.mark.asyncio
async def test_decompiler_runs_at_the_target_function(make):
    fake = _r2(aflj=_functions("main"), pdgj=json.dumps({"code": "int main() {\n  return 0;\n}"}))
    res = await _analyze(make("prog", _elf()), fake, decompile=True)

    assert res.data["decompilation_preview"] == "int main() {\n  return 0;\n}"
    assert ["pdgj @ main"] in [call.args[1] for call in fake.await_args_list]


@pytest.mark.asyncio
async def test_failed_decompilation_and_disassembly_is_reported(make):
    fake = _r2(pdgj=ToolExecutionError("boom"), pdf=ToolExecutionError("boom"))
    res = await _analyze(make("prog", _elf()), fake, decompile=True)

    assert res.data["decompilation_preview"] is None
    assert "decompile" in _steps(res.data)


# =============================================================================
# 1. investigate_vulnerability
# =============================================================================


@pytest.mark.asyncio
async def test_failed_crash_triage_does_not_invent_a_segfault(make):
    target = make("prog", _macho(imports=("_puts",)))
    crash_input = make("crash-input", b"A" * 64)
    broken = AsyncMock(return_value=failure("TOOL_NOT_FOUND", "gdb is not installed"))

    with patch("reversecore_mcp.tools.analysis.crash_triage.triage_crash", new=broken):
        res = await _investigate(target, crash_log=crash_input)

    assert res.data["crash_triage"] is None
    assert "CWE-119" not in res.data["identified_cwes"]
    assert res.data["assessment_complete"] is False
    [step] = res.data["failed_steps"]
    assert (step["step"], step["error_code"]) == ("crash_triage", "TOOL_NOT_FOUND")


@pytest.mark.asyncio
async def test_saved_trace_file_is_read_when_triage_fails(make):
    target = make("prog", _macho(imports=("_puts",)))
    log = make("asan.log", b"==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n")
    broken = AsyncMock(return_value=failure("GDB_ERROR", "not an input"))

    with patch("reversecore_mcp.tools.analysis.crash_triage.triage_crash", new=broken):
        res = await _investigate(target, crash_log=log)

    assert res.data["crash_triage"]["cwe"] == "CWE-122"
    assert res.data["failed_steps"] == []


@pytest.mark.asyncio
async def test_unrecognized_crash_log_is_reported(make):
    target = make("prog", _macho(imports=("_puts",)))

    res = await _investigate(target, crash_log="/nowhere/crash.log")

    assert res.data["crash_triage"] is None
    assert "crash_triage" in _steps(res.data)


@pytest.mark.asyncio
async def test_input_that_did_not_crash_adds_no_score(make):
    target = make("prog", _macho(imports=("_puts",)))
    crash_input = make("crash-input", b"A" * 64)
    no_crash = AsyncMock(return_value=success({"crashed": False}))

    baseline = await _investigate(target)
    with patch("reversecore_mcp.tools.analysis.crash_triage.triage_crash", new=no_crash):
        res = await _investigate(target, crash_log=crash_input)

    assert res.data["exploitability_score"] == baseline.data["exploitability_score"]


@pytest.mark.asyncio
async def test_unknown_target_is_reported(make):
    target = make("prog", _macho(imports=("_puts",)))
    marker = r2_helpers.SEEK_MARKER
    unresolved = f"{marker}\n{r2_helpers.SEEK_SENTINEL:#x}\n{marker}\n0x1000 ret\n"

    res = await _investigate(target, _r2(pdf=unresolved), target="no_such_function")

    [step] = res.data["failed_steps"]
    assert (step["step"], step["error_code"]) == ("target_analysis", "SYMBOL_NOT_FOUND")
    assert res.data["target_analysis"]["disassembly_snippet"] is None
    assert res.data["assessment_complete"] is False


@pytest.mark.asyncio
async def test_resolved_target_is_disassembled(make):
    target = make("prog", _macho(imports=("___stack_chk_fail",)))
    marker = r2_helpers.SEEK_MARKER
    resolved = f"{marker}\n0x1000\n{marker}\n0x1000 ret\n"

    res = await _investigate(target, _r2(pdf=resolved), target="main")

    assert res.data["target_analysis"]["disassembly_snippet"] == "0x1000 ret"
    assert res.data["assessment_complete"] is True


@pytest.mark.asyncio
async def test_skipped_target_analysis_is_reported(make, large_file_thresholds):
    target = make("prog", _macho(imports=("_puts",)))

    res = await _investigate(target, target="0x1000")

    assert _steps(res.data, "skipped_steps") == {"target_analysis"}
    assert res.data["assessment_complete"] is False


@pytest.mark.asyncio
async def test_unparsed_headers_are_reported(make):
    res = await _investigate(make("noise.bin", _NOISE))

    assert "parse_headers" in _steps(res.data)


@pytest.mark.asyncio
async def test_nothing_assessable_because_engines_failed_is_an_error(make):
    broken = _r2(isj=ToolExecutionError("radare2 is not installed"))

    res = await _investigate(make("noise.bin", _NOISE), broken)

    assert res.status == "error"
    assert res.error_code == "ANALYSIS_FAILED"


# =============================================================================
# 2. Dangerous APIs are matched by name, not by substring
# =============================================================================


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "symbol",
    [
        "sym.imp.fgets",
        "sym.imp.gets_s",
        "sym.imp.snprintf",
        "sym.imp.strcpy_s",
        "sym.imp.__strcpy_chk",
        "sym.filesystem_init",
        "sym.imp.KERNEL32.dll_GetSystemTime",
        "method.Shell.system_info",
    ],
)
async def test_similar_names_are_not_dangerous_apis(make, symbol):
    res = await _investigate(make("prog", _elf()), _r2(isj=_symbols(symbol)))
    analyzed = await _analyze(make("prog2", _elf()), _r2(aflj=_functions(symbol)))

    assert res.data["dangerous_apis_found"] == []
    assert analyzed.data["dangerous_apis"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("symbol", "api"),
    [
        ("gets", "gets"),
        ("sym.imp.gets", "gets"),
        ("imp._gets", "gets"),
        ("reloc.strcpy", "strcpy"),
        ("sym.imp.strcpy@GLIBC_2.2.5", "strcpy"),
        ("sym.imp.KERNEL32.dll_lstrcpyA", "strcpy"),
        ("sym.imp.msvcrt.dll__popen", "popen"),
        ("sym.imp.msvcrt.dll__wsystem", "system"),
        ("sym.imp.USER32.dll_wsprintfW", "sprintf"),
        ("sym.imp.__isoc99_scanf", "scanf"),
        ("sym.imp.__isoc23_sscanf", "scanf"),
        ("sym.imp._system$UNIX2003", "system"),
        ("sym.imp.__sprintf_chk", "sprintf"),
        ("sym.imp.vsprintf", "vsprintf"),
        ("sym.imp.KERNEL32.dll_VirtualProtectEx", "VirtualProtect"),
        ("__imp__strcat", "strcat"),
    ],
)
async def test_dangerous_api_name_variants_are_matched(make, symbol, api):
    res = await _investigate(make("prog", _elf()), _r2(isj=_symbols(symbol)))

    assert [(d["api"], d["symbol"]) for d in res.data["dangerous_apis_found"]] == [(api, symbol)]


@pytest.mark.asyncio
async def test_anti_analysis_apis_are_matched_by_name(make):
    names = ("sym.imp.ptrace", "sym.imp.KERNEL32.dll_IsDebuggerPresent", "sym.my_ptrace_log")

    res = await _analyze(make("prog", _elf()), _r2(aflj=_functions(*names)))

    assert sorted(res.data["anti_analysis_apis"]) == sorted(names[:2])


@pytest.mark.asyncio
async def test_header_imports_are_matched_and_named(make):
    content = _macho(imports=("_gets", "___strcpy_chk"), library="/usr/lib/libSystem.B.dylib")

    res = await _analyze(make("prog", content))

    [found] = res.data["dangerous_apis"]
    assert (found["matched_api"], found["function"]) == ("gets", "_gets")
    assert res.data["imported_libraries"] == ["/usr/lib/libSystem.B.dylib"]


# =============================================================================
# 3. explain_patch decompiles each binary at its own address
# =============================================================================


def _change(address_a, address_b, function="sym.parse", kind="code_change"):
    return {
        "address": address_b or "0x9000",
        "type": kind,
        "function": function,
        "address_a": address_a,
        "address_b": address_b,
    }


async def _explain(make, changes, *, byte_level=(), code=None, **kwargs):
    a, b = make("a.bin", b"a"), make("b.bin", b"b")
    diff = success(
        {
            "changes": changes,
            "byte_level_differences": list(byte_level),
            "summary": {"byte_level_differences": len(byte_level), "functions_compared": 4},
        }
    )

    async def decompile(path, address):
        if code is None:
            return failure("DECOMPILE_ERROR", "no decompiler")
        return success({"pseudo_c": code[(path, address)]})

    decompiler = AsyncMock(side_effect=decompile)
    with (
        patch.object(patch_explainer, "diff_binaries", new=AsyncMock(return_value=diff)),
        patch.object(patch_explainer, "r2_decompile", new=decompiler),
    ):
        return await patch_explainer.explain_patch(a, b, **kwargs), a, b, decompiler


@pytest.mark.asyncio
async def test_explain_patch_uses_one_address_per_binary(make, workspace_dir):
    a, b = str(workspace_dir / "a.bin"), str(workspace_dir / "b.bin")
    code = {(a, "0x1000"): "strcpy(d, s);", (b, "0x2000"): "strncpy(d, s, n);"}

    res, *_ = await _explain(make, [_change("0x1000", "0x2000")], code=code)

    [explanation] = res.data["explanations"]
    assert explanation["explanation"]["summary"] == "Unsafe APIs were replaced."
    assert explanation["function"] == "sym.parse"
    assert (explanation["address_a"], explanation["address_b"]) == ("0x1000", "0x2000")


@pytest.mark.asyncio
async def test_explain_patch_does_not_decompile_unpaired_functions(make):
    changes = [_change(None, None, "sym.added", "unpaired_function")]

    res, _, _, decompiler = await _explain(make, changes)

    decompiler.assert_not_awaited()
    assert [f["function"] for f in res.data["unpaired_functions"]] == ["sym.added"]
    assert "only one binary" in res.data["summary"]


@pytest.mark.asyncio
async def test_explain_patch_reports_byte_level_differences(make):
    byte_level = [_change("0x1000", "0x2000", kind="byte_level_difference")]

    res, *_ = await _explain(make, [], byte_level=byte_level)

    assert res.data["summary"] != "No significant code changes detected."
    assert "1 function(s) differ in address-encoding bytes" in res.data["summary"]
    assert res.data["byte_level_differences"] == byte_level


@pytest.mark.asyncio
async def test_explain_patch_fails_when_nothing_decompiles(make):
    res, *_ = await _explain(make, [_change("0x1000", "0x2000")])

    assert res.status == "error"
    assert res.error_code == "DECOMPILATION_FAILED"


@pytest.mark.parametrize("name", ["fgets", "memcpy_s", "sym.imp.fgets"])
def test_unchanged_safe_call_is_not_an_api_replacement(name):
    code = f"{name}(a, b, c);"

    result = patch_explainer._generate_explanation(code, code)

    assert not any("API Hardening" in detail for detail in result["details"])


def test_fortified_call_replaced_by_bounded_call():
    result = patch_explainer._generate_explanation(
        "sym.imp.__strcpy_chk(d, s, n);", "sym.imp.strncpy(d, s, n);"
    )

    assert result["summary"] == "Unsafe APIs were replaced."


# =============================================================================
# 4. A plan step with missing arguments is not ready to run
# =============================================================================


@pytest.mark.asyncio
async def test_first_step_without_a_target_is_not_ready():
    res = await planning_tools.recommend_analysis_plan()

    [hint] = res.recommended_next_tools
    assert hint["needs_input"] == ["file_path"]
    assert hint["confidence"] == "low"
    assert "file_path" in hint["reason"]
    assert any("file_path" in warning for warning in res.warnings)


@pytest.mark.asyncio
async def test_first_step_with_a_target_is_ready(make):
    res = await planning_tools.recommend_analysis_plan(target_file=make("prog", _elf()))

    [hint] = res.recommended_next_tools
    assert hint["needs_input"] == []
    assert hint["confidence"] == "high"
    assert res.warnings == []


@pytest.mark.asyncio
async def test_unavailable_first_step_is_not_ready():
    with patch("reversecore_mcp.core.planner.check_dependency", return_value=False):
        res = await planning_tools.recommend_analysis_plan(target_file="sample.exe")

    [hint] = res.recommended_next_tools
    assert hint["confidence"] == "low"
    assert "file" in res.warnings[0]


def test_planning_prompt_mentions_missing_arguments():
    assert "needs_input" in auto_planning_mode()


# =============================================================================
# 5. Guidance and prompts describe the current contracts
# =============================================================================


@pytest.mark.asyncio
async def test_reconstruction_playbook_matches_the_tool():
    res = await read_guidance_section("playbook:feature-reconstruction#equivalence-loop")
    content = res.data["content"]

    example = re.search(r"test_inputs=(\[[^\]]*\])", content)
    assert example, content
    vectors = json.loads(example.group(1).replace("'", '"'))
    assert vectors
    assert all(isinstance(v, str) and _parse_vector(v) for v in vectors)
    for removed in (
        "decompilation_completeness",
        "structural_branch_parity",
        "api_call_preservation",
        "esil_behavioral_equivalence",
    ):
        assert removed not in content
    for status in ("VERIFIED", "MISMATCH", "UNVERIFIED"):
        assert status in content


def test_reconstruction_prompt_lists_current_statuses():
    prompt = reconstruct_feature_mode("a.bin", "main", "python")

    assert "[VERIFIED | MISMATCH | UNVERIFIED]" in prompt
    assert "STRUCTURALLY_EQUIVALENT" not in prompt
    assert "PARTIAL_HYPOTHESIS" not in prompt


def test_heap_prompt_lists_unknown_difficulty():
    assert "exploit_difficulty: easy / medium / hard / unknown" in heap_exploit_mode()


# =============================================================================
# 6. scan_workspace does not claim a YARA scan
# =============================================================================


def test_scan_workspace_does_not_claim_a_yara_scan():
    doc = " ".join(file_operations.scan_workspace.__doc__.split())

    assert "(if rules exist)" not in doc
    assert "Run 'YARA' scan" not in doc
    assert "detect threats" not in doc
    assert "YARA is not run" in doc
