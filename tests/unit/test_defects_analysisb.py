"""Regression tests for confirmed defects in the static/triage analysis tools.

Each section names the defect it pins. The binaries are built byte by byte here,
so the tests need no compiler and behave the same on Linux and macOS.
"""

from __future__ import annotations

import gzip
import os
import shutil
import struct
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from reversecore_mcp.core.sast.rule_manager import SASTRule
from reversecore_mcp.tools.analysis import (
    capa_tools,
    crash_triage,
    emulation_tools,
    lief_tools,
    source_auditor,
    static_analysis,
    vt_lookup,
)
from reversecore_mcp.tools.analysis.die_tools import (
    _analyze_binary_with_lief,
    _scan_signatures_chunked,
    detect_packer,
    inspect_binary_overlay,
)
from reversecore_mcp.tools.analysis.modern_runtimes import inspect_go_rust_binary

# =============================================================================
# Binary builders
# =============================================================================

_EM_X86_64 = 0x3E
_EM_AARCH64 = 0xB7
_CPU_ARM64 = 0x0100000C
_CPU_X86_64 = 0x01000007


def _build_elf(machine: int = _EM_X86_64) -> bytes:
    """Minimal 64-bit ELF with one code section; the section table ends the file."""
    base = 0x400000
    code = bytes.fromhex("554889e5b8010000005dc3")  # push rbp; mov ...; pop rbp; ret
    names = b"\x00.text\x00.shstrtab\x00"
    ehsize, phsize, shsize = 64, 56, 64
    code_off = ehsize + phsize
    names_off = code_off + len(code)
    shoff = (names_off + len(names) + 7) & ~7
    total = shoff + 3 * shsize

    ident = b"\x7fELF" + bytes([2, 1, 1, 3]) + b"\x00" * 8
    ehdr = ident + struct.pack(
        "<HHIQQQIHHHHHH",
        *(2, machine, 1, base + code_off, ehsize, shoff, 0, ehsize, phsize, 1, shsize, 3, 2),
    )
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, total, total, 0x1000)

    def section(name: int, kind: int, flags: int, addr: int, off: int, size: int) -> bytes:
        return struct.pack("<IIQQQQIIQQ", name, kind, flags, addr, off, size, 0, 0, 1, 0)

    blob = ehdr + phdr + code + names
    blob += b"\x00" * (shoff - len(blob))
    blob += section(0, 0, 0, 0, 0, 0)
    blob += section(1, 1, 6, base + code_off, code_off, len(code))
    blob += section(7, 3, 0, 0, names_off, len(names))
    return blob


def _build_macho(*, canary: bool = True, text_prot: int = 5, cputype: int = _CPU_ARM64) -> bytes:
    """Minimal PIE Mach-O whose symbol table lives in __LINKEDIT, after the sections."""
    base = 0x100000000
    code_off, linkedit_off = 0x300, 0x400
    code = bytes.fromhex("00008052c0035fd6")
    symbol = b"___stack_chk_fail" if canary else b"_puts"
    strtab = b"\x00" + symbol + b"\x00"
    strtab += b"\x00" * (-len(strtab) % 8)
    symtab = struct.pack("<IBBHQ", 1, 0x01, 0, 0x0100, 0)
    linkedit = symtab + strtab

    def segment(name, vmaddr, vmsize, fileoff, filesize, prot, sections=b"", nsects=0):
        head = struct.pack(
            "<II16sQQQQIIII",
            *(0x19, 72 + len(sections), name, vmaddr, vmsize, fileoff, filesize),
            *(prot, prot, nsects, 0),
        )
        return head + sections

    text = struct.pack(
        "<16s16sQQIIIIIIII",
        *(b"__text", b"__TEXT", base + code_off, len(code), code_off, 2, 0, 0),
        *(0x80000400, 0, 0, 0),
    )
    commands = [
        segment(b"__PAGEZERO", 0, base, 0, 0, 0),
        segment(b"__TEXT", base, 0x4000, 0, linkedit_off, text_prot, text, 1),
        segment(b"__LINKEDIT", base + 0x4000, 0x4000, linkedit_off, len(linkedit), 1),
        struct.pack("<IIIIII", 0x2, 24, linkedit_off, 1, linkedit_off + 16, len(strtab)),
        struct.pack("<II18I", 0xB, 80, 0, 0, 0, 0, 0, 1, *([0] * 12)),
        struct.pack("<IIQQ", 0x80000028, 24, code_off, 0),
    ]
    blob = b"".join(commands)
    header = struct.pack(
        "<IIIIIIII", 0xFEEDFACF, cputype, 0, 2, len(commands), len(blob), 0x00200085, 0
    )
    out = header + blob
    out += b"\x00" * (code_off - len(out)) + code
    out += b"\x00" * (linkedit_off - len(out)) + linkedit
    return out


def _build_universal() -> bytes:
    """Universal (fat) Mach-O holding an arm64 and an x86_64 slice."""
    slices = [(_CPU_ARM64, _build_macho()), (_CPU_X86_64, _build_macho(cputype=_CPU_X86_64))]
    offsets = [0x1000, 0x2000]
    out = struct.pack(">II", 0xCAFEBABE, len(slices))
    for offset, (cputype, body) in zip(offsets, slices, strict=True):
        out += struct.pack(">IIIII", cputype, 0, offset, len(body), 12)
    for offset, (_, body) in zip(offsets, slices, strict=True):
        out += b"\x00" * (offset - len(out)) + body
    return out


def _write(directory: Path, name: str, data: bytes) -> Path:
    path = directory / name
    path.write_bytes(data)
    return path


# =============================================================================
# B9: a clean Python AST result must not be overridden by the regex fallback
# =============================================================================


@pytest.mark.asyncio
async def test_b9_clean_python_file_has_no_findings(patched_workspace_config, workspace_dir):
    source = _write(
        workspace_dir,
        "clean.py",
        b"import subprocess\n"
        b"import yaml\n"
        b'subprocess.run(["ls", "-l"], check=True)\n'
        b"yaml.load(stream, Loader=yaml.SafeLoader)\n"
        b'MESSAGE = "never call eval or exec on user input"\n',
    )

    result = await source_auditor.audit_source_code(str(source))

    assert result.status == "success"
    assert result.metadata["static_findings"] == {}


@pytest.mark.asyncio
async def test_b9_regex_rules_still_apply_to_parseable_python(
    patched_workspace_config, workspace_dir
):
    rule = SASTRule(
        id="CUSTOM-1",
        language="python",
        severity="high",
        pattern=r"AKIA[0-9A-Z]{16}",
        match_type="regex",
        category="Secrets",
        message="Hard-coded access key",
    )
    fake_key = b"AKIA" + b"A" * 16  # assembled so secret scanners do not flag this file
    source = _write(workspace_dir, "keys.py", b'KEY = "' + fake_key + b'"\n')

    with patch.object(source_auditor.rule_manager, "get_rules_for_language", return_value=[rule]):
        result = await source_auditor.audit_source_code(str(source))

    assert list(result.metadata["static_findings"]) == ["Secrets"]


@pytest.mark.parametrize(
    "signature",
    [
        "double compute(int x) {",
        "doRequest(void) {",
        "iface_t *iface_open(const char *name) {",
        "format_reply(char *out) {",
        "whileaway(void) {",
        "switcher(int v) {",
        "elsewhere_init(void) {",
    ],
)
def test_extra2_functions_starting_with_a_keyword_prefix_are_functions(signature):
    assert source_auditor._looks_like_function_signature(signature)


@pytest.mark.parametrize(
    "statement",
    [
        "if (ready(x)) {",
        "for (i = 0; i < len(a); i++) {",
        "while(next(it)) {",
        "switch (kind(v)) {",
        "else if (check(v)) {",
        "do { step(); } while (more()) {",
    ],
)
def test_extra2_control_statements_are_still_rejected(statement):
    assert not source_auditor._looks_like_function_signature(statement)


# =============================================================================
# E7: signature markers must be case-exact and bounded
# =============================================================================


@pytest.mark.parametrize(
    "benign",
    [
        b"uncompress2 decompress compress COMPRESSION UNCOMPRESS",
        b"inconsistent state while consisting of parts",
        b"TrustCenter Class 2 CA",
        b"GNSPACK aspackage SPEC2000 petite upx0 msvcrt_like_name MSVCrtInit",
        b"DeFPCalc BEFORE AFTERFSGROUP somewhat mew delphic autoit_disabled",
    ],
)
def test_e7_ordinary_words_are_not_signatures(benign):
    packers, compilers, _ = _scan_signatures_chunked(benign)

    assert packers == []
    assert compilers == []


@pytest.mark.parametrize(
    ("marker", "label"),
    [
        (b"\x00.MPRESS1\x00", "MPRESS"),
        (b"\x00MPRESS2\x00", "MPRESS"),
        (b"UPX!", "UPX"),
        (b"\x00UPX0\x00", "UPX"),
        (b"\x00.aspack\x00ASPack\x00", "ASPack"),
        (b"\x00PEC2\x00", "PECompact"),
        (b"\x00NsPack\x00", "NsPack"),
        (b"\x00FSG!\x00", "FSG"),
        (b"\x00.petite\x00", "Petite"),
        (b"\x00MEW 11 SE\x00", "MEW"),
    ],
)
def test_e7_real_packer_markers_still_match(marker, label):
    packers, _, _ = _scan_signatures_chunked(marker)

    assert label in packers


@pytest.mark.parametrize(
    ("marker", "label"),
    [
        (b"NullsoftInst", "NSIS"),
        (b"\x00NSIS Error\x00", "NSIS"),
        (b"\x00MSVCR140.dll\x00", "MSVC"),
        (b"\x00msvcp140.dll\x00", "MSVC"),
        (b"Microsoft Visual C++ Runtime Library", "MSVC"),
        (b"Borland Delphi", "Delphi"),
        (b"rustc version 1.75.0", "Rust"),
        (b"/rustc/1.75.0/library", "Rust"),
        (b"\x00MSCOREE.DLL\x00", ".NET"),
        (b"\x00AutoIt3\x00", "AutoIt"),
        (b"FPC 3.2.2 [2021/05/19] for x86_64", "Free Pascal"),
        (b"\x00FPC_INITIALIZEUNITS\x00", "Free Pascal"),
        (b"\x00mingw_app_type\x00", "MinGW"),
        (b"GCC: (MinGW-W64) 13.2.0", "MinGW"),
    ],
)
def test_e7_real_compiler_markers_still_match(marker, label):
    _, compilers, _ = _scan_signatures_chunked(marker)

    assert label in compilers


@pytest.mark.asyncio
async def test_e7_detect_packer_does_not_flag_compress_strings(
    patched_workspace_config, workspace_dir
):
    sample = _write(workspace_dir, "zlib_user.bin", b"uncompress\x00inflate\x00" * 40)

    result = await detect_packer(str(sample))

    assert result.status == "success"
    assert result.data["packer"] is None
    assert result.data["compiler"] is None
    assert result.data["is_packed"] is False


# =============================================================================
# E8: C++ is not Rust, and name-like strings are not Go
# =============================================================================


async def _inspect(path: Path) -> dict:
    result = await inspect_go_rust_binary(str(path), detail="full")
    assert result.status == "success"
    return result.data


@pytest.mark.asyncio
async def test_e8_itanium_cpp_symbols_are_not_rust(patched_workspace_config, workspace_dir):
    sample = _write(
        workspace_dir,
        "cpp_app",
        b"\x7fELF\x00_ZN6engine6Player6updateEv\x00_ZN6engine6Player4drawEv\x00"
        b"_ZN6engine5World4tickE\x00_ZN6engine5World4loadE\x00_ZN6engine5World4saveE\x00",
    )

    data = await _inspect(sample)

    assert data["detected_runtime"].startswith("unknown")
    assert data["rust"]["crates"] == []
    assert data["rust"]["demangled_symbols"] == []


@pytest.mark.asyncio
async def test_e8_file_names_alone_are_not_go(patched_workspace_config, workspace_dir):
    sample = _write(
        workspace_dir,
        "c_app",
        b"\x7fELF\x00main.cpp\x00crypto.cpp\x00io.hpp\x00requires go1.2 or later\x00",
    )

    data = await _inspect(sample)

    assert data["detected_runtime"].startswith("unknown")
    assert data["go"]["all_functions"] == []
    assert data["summary"]["go_compiler_versions"] == []
    assert any("not classified as Go" in note for note in data["residual_unknowns"])
    assert not any("pclntab)" in note for note in data["inferences"])


@pytest.mark.asyncio
async def test_e8_go_buildinfo_alone_confirms_go(patched_workspace_config, workspace_dir):
    sample = _write(
        workspace_dir,
        "go_app",
        b"\x7fELF\x00\xff Go buildinf:\x08\x02\x00go1.22.3\x00main.main\x00",
    )

    data = await _inspect(sample)

    assert data["detected_runtime"] == "go"
    assert "main.main" in data["go"]["all_functions"]
    [inference] = data["inferences"]
    assert "Go buildinfo" in inference
    assert "pclntab" not in inference


@pytest.mark.asyncio
async def test_e8_later_pclntab_header_is_found_after_a_false_hit(
    patched_workspace_config, workspace_dir
):
    magic = b"\xf1\xff\xff\xff\x00\x00"
    sample = _write(
        workspace_dir, "go_stripped", b"\x7fELF" + magic + b"\x09\x09" + magic + b"\x01\x08"
    )

    data = await _inspect(sample)

    assert data["detected_runtime"] == "go"
    assert data["summary"]["go_pclntab_count"] == 1


# =============================================================================
# E9: Mach-O mitigations and unknown formats
# =============================================================================


def _mitigations_of(path: Path) -> dict:
    return lief_tools._run_lief_in_process(str(path), 100, 100, None)


def test_e9_macho_mitigations_are_read(tmp_path):
    result = _mitigations_of(_write(tmp_path, "hardened", _build_macho()))

    mitigations = result["mitigations"]
    assert mitigations["nx"] is True
    assert mitigations["pie"] is True
    assert mitigations["canary"] is True
    # ELF- and PE-only protections do not apply to Mach-O.
    assert mitigations["relro"] is None
    assert mitigations["cfg"] is None
    assert mitigations["safeseh"] is None
    assert mitigations["dynamic_base"] is None


def test_e9_macho_without_stack_guard_reports_no_canary(tmp_path):
    result = _mitigations_of(_write(tmp_path, "plain", _build_macho(canary=False)))

    assert result["mitigations"]["canary"] is False


def test_e9_macho_section_permissions_come_from_the_segment(tmp_path):
    path = _write(tmp_path, "perms", _build_macho())
    wx_path = _write(tmp_path, "perms_wx", _build_macho(text_prot=7))

    for sections in (
        _mitigations_of(path)["sections"],
        _analyze_binary_with_lief(path)["sections"],
    ):
        [text] = [s for s in sections if s["name"] == "__text"]
        assert (text["is_executable"], text["is_writable"]) == (True, False)

    for sections in (
        _mitigations_of(wx_path)["sections"],
        _analyze_binary_with_lief(wx_path)["sections"],
    ):
        [text] = [s for s in sections if s["name"] == "__text"]
        assert (text["is_executable"], text["is_writable"]) == (True, True)


def test_e9_unknown_format_reports_undetermined_not_disabled():
    mitigations = lief_tools._extract_mitigations(MagicMock())

    assert set(mitigations) == {
        "nx",
        "pie",
        "canary",
        "relro",
        "cfg",
        "safeseh",
        "dynamic_base",
    }
    assert set(mitigations.values()) == {None}


# =============================================================================
# E10: run_capa must drive the flare-capa 9.x API for real
# =============================================================================

_CAPA_RULE = """\
rule:
  meta:
    name: {name}
    namespace: {namespace}
    authors:
      - tests
    scopes:
      static: function
      dynamic: unsupported
    att&ck:
      - Execution::Command and Scripting Interpreter [T1059]
{extra}  features:
    - mnemonic: mov
"""


@pytest.fixture
def capa_environment(tmp_path, monkeypatch, patched_workspace_config):
    """Isolate capa's cache directory and drop any operator configuration."""
    pytest.importorskip("capa")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    (tmp_path / "xdg").mkdir()
    monkeypatch.delenv("REVERSECORE_CAPA_RULES_PATH", raising=False)
    monkeypatch.delenv("REVERSECORE_CAPA_SIGNATURES_PATH", raising=False)
    return monkeypatch


def _capa_rules(directory: Path, *rules: tuple[str, str, str]) -> Path:
    directory.mkdir()
    for index, (name, namespace, extra) in enumerate(rules):
        (directory / f"rule{index}.yml").write_text(
            _CAPA_RULE.format(name=name, namespace=namespace, extra=extra), encoding="utf-8"
        )
    return directory


@pytest.mark.asyncio
async def test_e10_capa_reports_matches_end_to_end(capa_environment, tmp_path, workspace_dir):
    rules = _capa_rules(
        tmp_path / "capa-rules",
        ("contains mov instruction", "load-code/smoke", ""),
        ("library helper", "linking/static", "    lib: true\n"),
    )
    capa_environment.setenv("REVERSECORE_CAPA_RULES_PATH", str(rules))
    sample = _write(workspace_dir, "sample.elf", _build_elf())

    result = await capa_tools.run_capa(str(sample), output_format="detailed")

    assert result.status == "success", getattr(result, "message", None)
    names = [c["name"] for c in result.data["capabilities"]]
    assert names == ["contains mov instruction"]
    assert result.data["capabilities"][0]["match_count"] >= 1
    assert result.data["capabilities"][0]["matches"][0].startswith("0x40")
    assert result.data["capabilities"][0]["scope"] == "function"
    assert result.data["mitre_attack"] == ["Execution::Command and Scripting Interpreter [T1059]"]
    assert result.data["summary"]["total_capabilities"] == 1
    assert "signatures" in " ".join(result.data["scan_diagnostics"]["limitations"])


@pytest.mark.asyncio
async def test_e10_capa_without_rules_says_how_to_configure(capa_environment, workspace_dir):
    capa_main = pytest.importorskip("capa.main")
    sample = _write(workspace_dir, "sample.elf", _build_elf())

    with patch.object(capa_main, "get_default_root", return_value=workspace_dir / "nowhere"):
        result = await capa_tools.run_capa(str(sample))

    assert result.status == "error"
    assert result.error_code == "CAPA_RULES_NOT_FOUND"
    assert "REVERSECORE_CAPA_RULES_PATH" in result.message


@pytest.mark.asyncio
async def test_e10_capa_rejects_macho_explicitly(capa_environment, tmp_path, workspace_dir):
    rules = _capa_rules(tmp_path / "capa-rules", ("contains mov instruction", "a/b", ""))
    capa_environment.setenv("REVERSECORE_CAPA_RULES_PATH", str(rules))
    sample = _write(workspace_dir, "sample.macho", _build_macho())

    result = await capa_tools.run_capa(str(sample))

    assert result.status == "error"
    assert result.error_code == "CAPA_UNSUPPORTED_FORMAT"


# =============================================================================
# E11: binwalk arguments must work with binwalk 2.x and 3.x
# =============================================================================


def _fake_binwalk(help_text: str, commands: list[list[str]], extracted: int = 0):
    async def execute(cmd, **kwargs):
        commands.append(list(cmd))
        if cmd[0] == "file":
            return "data\n", 5
        if cmd[1:] == ["-h"]:
            return help_text, len(help_text)
        if "-C" in cmd:
            target = Path(cmd[cmd.index("-C") + 1])
            for index in range(extracted):
                (target / f"part{index}.bin").write_bytes(b"x")
        return "DECIMAL HEXADECIMAL DESCRIPTION\n", 36

    return execute


@pytest.mark.asyncio
async def test_e11_signature_scan_uses_no_version_specific_flags(
    patched_workspace_config, workspace_dir
):
    sample = _write(workspace_dir, "fw.bin", b"firmware")
    commands: list[list[str]] = []

    with patch.object(static_analysis, "execute_subprocess_async", _fake_binwalk("", commands)):
        result = await static_analysis.run_binwalk(str(sample))

    assert result.status == "success"
    assert commands == [["binwalk", str(sample.resolve())]]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("help_text", "expects_depth"),
    [
        ("Binwalk v2.3.3\n    -d, --depth=<int>    Limit matryoshka recursion depth\n", True),
        ("Usage: binwalk [OPTIONS] [FILE_NAME]\n  -e, --extract\n  -M, --matryoshka\n", False),
    ],
)
async def test_e11_extraction_depth_is_passed_only_when_supported(
    patched_workspace_config, workspace_dir, help_text, expects_depth
):
    sample = _write(workspace_dir, "fw.bin", b"firmware")
    commands: list[list[str]] = []

    with patch.object(
        static_analysis, "execute_subprocess_async", _fake_binwalk(help_text, commands)
    ):
        result = await static_analysis.run_binwalk_extract(str(sample), depth=3)

    assert result.status == "success"
    [extract] = [c for c in commands if "-e" in c]
    assert ("-d" in extract) is expects_depth
    assert result.data["depth_limit_applied"] is expects_depth


@pytest.mark.asyncio
@pytest.mark.skipif(shutil.which("binwalk") is None, reason="binwalk not installed")
async def test_e11_installed_binwalk_reports_an_embedded_gzip_stream(
    patched_workspace_config, workspace_dir
):
    stream = bytearray(gzip.compress(b"A" * 4096, mtime=0))
    stream[9] = 3  # OS byte "Unix"; binwalk 3 ignores streams tagged "unknown"
    sample = _write(workspace_dir, "fw.bin", b"\x00" * 1024 + bytes(stream) + b"\x00" * 64)

    result = await static_analysis.run_binwalk(str(sample))

    assert result.status == "success", getattr(result, "message", None)
    assert "gzip" in result.data.lower()


# =============================================================================
# EXTRA 3: version scan years and extraction totals
# =============================================================================


@pytest.mark.asyncio
async def test_extra3_copyright_reports_the_full_year(patched_workspace_config, workspace_dir):
    sample = _write(workspace_dir, "lib.so", b"x")

    async def strings(cmd, **kwargs):
        text = "Copyright (C) 1998-2019 The Project\nCopyright 2004 Someone\n"
        return text, len(text)

    with patch.object(static_analysis, "execute_subprocess_async", strings):
        result = await static_analysis.scan_for_versions(str(sample))

    assert sorted(result.data["Copyright"]) == ["2004", "2019"]


@pytest.mark.asyncio
async def test_extra3_truncated_extraction_reports_the_real_total(
    patched_workspace_config, workspace_dir
):
    sample = _write(workspace_dir, "fw.bin", b"firmware")
    count = static_analysis.MAX_EXTRACTED_FILES + 50

    with patch.object(
        static_analysis, "execute_subprocess_async", _fake_binwalk("", [], extracted=count)
    ):
        result = await static_analysis.run_binwalk_extract(str(sample))

    assert result.data["truncated"] is True
    assert len(result.data["extracted_files"]) == static_analysis.MAX_EXTRACTED_FILES
    assert result.data["total_files"] == count


# =============================================================================
# EXTRA 4: container data described by headers is not an overlay
# =============================================================================


@pytest.mark.parametrize(
    "build", [_build_macho, _build_universal, _build_elf], ids=["macho", "universal", "elf"]
)
def test_extra4_complete_binary_has_no_overlay(tmp_path, build):
    path = _write(tmp_path, "sample", build())

    info = _analyze_binary_with_lief(path)
    overlay = inspect_binary_overlay(path, path.read_bytes(), info)

    assert overlay["has_overlay"] is False, overlay
    assert _mitigations_of(path)["overlay"]["has_overlay"] is False


@pytest.mark.parametrize(
    "build", [_build_macho, _build_universal, _build_elf], ids=["macho", "universal", "elf"]
)
def test_extra4_appended_data_is_still_an_overlay(tmp_path, build):
    body = build()
    payload = b"PK\x03\x04" + b"payload" * 32
    path = _write(tmp_path, "sample", body + payload)

    overlay = inspect_binary_overlay(path, path.read_bytes(), _analyze_binary_with_lief(path))

    assert overlay["has_overlay"] is True
    assert overlay["offset"] == len(body)
    assert overlay["size"] == len(payload)
    assert overlay["payload_type"] == "ZIP_Archive"


def test_extra4_java_class_magic_is_not_read_as_a_universal_binary():
    # 0xCAFEBABE followed by minor=0, major=61 (Java 17).
    data = b"\xca\xfe\xba\xbe\x00\x00\x00\x3d" + b"\x01" * 4096

    overlay = inspect_binary_overlay(None, data, {"physical_extent": 0})

    assert overlay["has_overlay"] is False


# =============================================================================
# EXTRA 1: a run that does not crash must not abort the GDB script
# =============================================================================


def _crash_inputs(workspace: Path) -> tuple[Path, Path]:
    binary = _write(workspace, "target", b"\x7fELF")
    binary.chmod(0o700)
    return binary, _write(workspace, "crash.bin", b"input")


@pytest.mark.asyncio
async def test_extra1_gdb_inspects_registers_only_while_a_process_exists(
    patched_workspace_config, workspace_dir
):
    binary, crash = _crash_inputs(workspace_dir)
    scripts: list[str] = []

    async def gdb(cmd, **kwargs):
        scripts.append(Path(cmd[cmd.index("-x") + 1]).read_text(encoding="utf-8"))
        return "[Inferior 1 (process 7) exited normally]\n", 40

    with patch.object(crash_triage, "execute_subprocess_async", gdb):
        result = await crash_triage.triage_crash(str(binary), str(crash))

    assert result.data["crashed"] is False
    lines = scripts[0].splitlines()
    guard = lines.index("if $_isvoid($_exitcode) && $_isvoid($_exitsignal)")
    end = lines.index("end")
    for command in ("info program", "info registers", "bt full", "x/i $pc"):
        assert guard < lines.index(command) < end
    assert lines.index("quit") > end


@pytest.mark.asyncio
async def test_extra1_killed_process_is_not_reported_as_a_verdict(
    patched_workspace_config, workspace_dir
):
    binary, crash = _crash_inputs(workspace_dir)

    async def gdb(cmd, **kwargs):
        return "\nProgram terminated with signal SIGKILL, Killed.\n", 50

    with patch.object(crash_triage, "execute_subprocess_async", gdb):
        result = await crash_triage.triage_crash(str(binary), str(crash))

    assert result.status == "error"
    assert result.error_code == "GDB_ERROR"
    assert "SIGKILL" in result.message


@pytest.mark.asyncio
@pytest.mark.skipif(
    sys.platform != "linux" or shutil.which("gdb") is None, reason="needs GDB on Linux"
)
async def test_extra1_real_gdb_reports_no_crash(patched_workspace_config, workspace_dir):
    binary = workspace_dir / "true"
    shutil.copy(os.path.realpath(shutil.which("true") or "/bin/true"), binary)
    binary.chmod(0o700)
    crash = _write(workspace_dir, "crash.bin", b"input")

    result = await crash_triage.triage_crash(str(binary), str(crash))

    if result.status == "error" and "ptrace" in str(result).lower():
        pytest.skip("this environment forbids ptrace")
    assert result.status == "success", result
    assert result.data["crashed"] is False


# =============================================================================
# EXTRA 5: emulation timeout units and architecture detection
# =============================================================================


@pytest.fixture
def fake_qiling(monkeypatch, patched_workspace_config):
    """Install a stand-in qiling package and return the engine instance."""
    engine = MagicMock()
    engine.arch.regs.read.return_value = 0
    module = MagicMock()
    module.Qiling = MagicMock(return_value=engine)
    monkeypatch.setitem(sys.modules, "qiling", module)
    monkeypatch.setitem(sys.modules, "qiling.const", MagicMock())
    return engine


@pytest.mark.asyncio
async def test_extra5_timeout_is_passed_in_microseconds(fake_qiling, workspace_dir):
    sample = _write(workspace_dir, "sample.elf", _build_elf())

    result = await emulation_tools.emulate_binary(str(sample), timeout=5)

    assert result.status == "success"
    fake_qiling.run.assert_called_once_with(begin=None, end=None, timeout=5_000_000)


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (_build_elf(_EM_X86_64), ("linux", "x86_64")),
        (_build_elf(_EM_AARCH64), ("linux", "arm64")),
        (_build_macho(), ("macos", "arm64")),
        (_build_macho(cputype=_CPU_X86_64), ("macos", "x86_64")),
    ],
    ids=["elf-x86_64", "elf-aarch64", "macho-arm64", "macho-x86_64"],
)
def test_extra5_architecture_is_read_from_the_header(tmp_path, data, expected):
    assert emulation_tools._detect_binary_type(_write(tmp_path, "s", data)) == expected


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (_build_elf(_EM_AARCH64), ("linux", "arm64")),
        (_build_macho(), ("macos", "arm64")),
    ],
    ids=["elf", "macho"],
)
def test_extra5_header_fallback_reads_the_machine_field(tmp_path, data, expected):
    path = _write(tmp_path, "s", data)

    with patch("lief.parse", return_value=None):
        assert emulation_tools._detect_binary_type(path) == expected


@pytest.mark.asyncio
async def test_extra5_unsupported_architecture_is_an_error(fake_qiling, workspace_dir):
    sample = _write(workspace_dir, "ppc.elf", _build_elf(machine=0x15))  # EM_PPC64

    result = await emulation_tools.emulate_binary(str(sample))

    assert result.status == "error"
    assert "architecture" in result.message
    fake_qiling.run.assert_not_called()


# =============================================================================
# EXTRA 6: IOCs beyond the per-call limit must be reported
# =============================================================================


class _NotFoundClient:
    def __init__(self, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def get(self, url):
        return MagicMock(status_code=404)


@pytest.mark.asyncio
async def test_extra6_dropped_iocs_are_returned_to_the_caller():
    iocs = [f"10.0.0.{index}" for index in range(25)]

    with patch("httpx.AsyncClient", _NotFoundClient):
        result = await vt_lookup.vt_lookup(iocs, api_key="test-key")

    assert result.status == "success"
    assert result.data["queried"] == 20
    assert result.data["truncated"] is True
    assert result.data["not_queried"] == iocs[20:]
    assert result.metadata["not_queried_count"] == 5


@pytest.mark.asyncio
async def test_extra6_nothing_dropped_within_the_limit():
    with patch("httpx.AsyncClient", _NotFoundClient):
        result = await vt_lookup.vt_lookup(["10.0.0.1"], api_key="test-key")

    assert result.data["truncated"] is False
    assert result.data["not_queried"] == []
