"""Regression tests for release defects in the deobfuscation and common meta tools.

radare2 is mocked with the record shapes radare2 6 emits (``addr`` instead of
``offset``), and binaries are built by hand, so no compiler is needed.
"""

from __future__ import annotations

import asyncio
import json
import struct
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

# scapy is imported at collection time on purpose: the pcap tools import it
# lazily, and once another test has imported pwnlib, its ``sys.meta_path`` hook
# turns a first-time import into an ImportWarning (an error under pytest.ini).
from scapy.all import IP, TCP, wrpcap

from reversecore_mcp.core import case_state as cs_mod
from reversecore_mcp.core.case_state import CaseStateManager
from reversecore_mcp.core.memory import MemoryStore
from reversecore_mcp.core.result import failure, success
from reversecore_mcp.server import mcp
from reversecore_mcp.tools.common import file_operations, meta_tools
from reversecore_mcp.tools.common.handoff_tools import export_handoff_bundle
from reversecore_mcp.tools.deobfuscation import (
    api_hash_resolver,
    dead_code_eliminator,
    string_decryptor,
)
from reversecore_mcp.tools.deobfuscation.deobfuscation_pipeline import (
    run_deobfuscation_pipeline_impl,
)
from reversecore_mcp.tools.radare2 import r2_db

_STRINGS = string_decryptor.__name__
_APIS = api_hash_resolver.__name__
_DEAD = dead_code_eliminator.__name__


@pytest.fixture
def sample(workspace_dir, patched_workspace_config, patched_config) -> Path:
    path = workspace_dir / "sample.bin"
    path.write_bytes(b"\x90" * 100)
    return path


def _fake_r2(*, aflj=None, pdfj=None, afbj=None, pDj=None, pxj=None, commands=None):
    """Build a ``_run_r2_command`` replacement that answers by command name."""

    async def run(path, cmd, timeout=30):
        if commands is not None:
            commands.append(cmd)
        for key, value in (
            ("aflj", aflj),
            ("pxj", pxj),
            ("afbj", afbj),
            ("pDj", pDj),
            ("pdfj", pdfj),
        ):
            if key in cmd:
                return "" if value is None else json.dumps(value)
        return ""

    return run


@contextmanager
def _patched_r2(**kwargs):
    """Patch radare2 in all three deobfuscation engines."""
    fake = _fake_r2(**kwargs)
    with (
        patch(f"{_STRINGS}._run_r2_command", side_effect=fake),
        patch(f"{_APIS}._run_r2_command", side_effect=fake),
        patch(f"{_DEAD}._run_r2_command", side_effect=fake),
    ):
        yield


def _ops(start: int, *lines: str) -> list[dict]:
    """radare2 6 instruction records for consecutive two-byte instructions."""
    ops = []
    for index, line in enumerate(lines):
        mnemonic = line.split()[0]
        op = {"addr": start + index * 2, "size": 2, "disasm": line, "type": "mov"}
        if mnemonic == "jmp":
            op["type"] = "jmp"
        elif mnemonic.startswith("j"):
            op["type"] = "cjmp"
        elif mnemonic in ("call", "ret"):
            op["type"] = mnemonic
        if mnemonic.startswith("j") and line.split()[-1].startswith("0x"):
            op["jump"] = int(line.split()[-1], 16)
        ops.append(op)
    return ops


# =============================================================================
# C1: radare2 6 records carry 'addr', not 'offset'
# =============================================================================

_AFLJ_R2_6 = [{"addr": 0x401000, "name": "sym.build", "size": 0x40}]


def _stack_string_ops(text: str) -> list[dict]:
    lines = [f"mov byte [rbp - {0x20 - i:#x}], {byte:#x}" for i, byte in enumerate(text.encode())]
    return _ops(0x401000, *lines)


@pytest.mark.asyncio
async def test_string_scan_reads_radare2_6_addresses(sample):
    with _patched_r2(aflj=_AFLJ_R2_6, pdfj={"ops": _stack_string_ops("evil.com")}):
        res = await string_decryptor.deobfuscate_strings_impl(str(sample))

    assert res.status == "success"
    assert [s["string"] for s in res.data["recovered_strings"]] == ["evil.com"]
    assert res.data["recovered_strings"][0]["address"] == "0x401000"
    assert res.data["functions_scanned"] == 1
    assert res.data["analysis_complete"] is True


@pytest.mark.asyncio
async def test_loop_emulation_starts_at_the_looping_function(sample):
    ops = _ops(0x401000, "xor eax, eax", "inc eax", "jl 0x401002")
    commands: list[str] = []
    fake = _fake_r2(
        aflj=_AFLJ_R2_6,
        pdfj={"ops": ops},
        pxj=list(b"decrypted-in-loop\x00"),
        commands=commands,
    )
    with patch(f"{_STRINGS}._run_r2_command", side_effect=fake):
        res = await string_decryptor.deobfuscate_strings_impl(str(sample))

    assert [s["type"] for s in res.data["recovered_strings"]] == ["emulated_loop"]
    emulation = [c for c in commands if "aes" in c]
    assert len(emulation) == 1
    # ``aeip`` without ``@`` leaves the PC at the entry point.
    assert f"aeip @ {0x401000}" in emulation[0]


@pytest.mark.asyncio
async def test_failed_loop_emulation_is_reported(sample):
    ops = _ops(0x401000, "inc eax", "jl 0x401000")
    with patch(
        f"{_STRINGS}._run_r2_command",
        side_effect=_fake_r2(aflj=_AFLJ_R2_6, pdfj={"ops": ops}),
    ):
        res = await string_decryptor.deobfuscate_strings_impl(str(sample))

    assert res.status == "success"
    assert res.data["analysis_complete"] is False
    assert res.data["emulation_failed_functions"] == ["sym.build"]


@pytest.mark.asyncio
async def test_loop_emulation_reads_the_aarch64_stack(sample):
    ops = [
        {"addr": 0x401000, "size": 4, "disasm": "sub sp, sp, 0x30", "type": "sub"},
        {"addr": 0x401004, "size": 4, "disasm": "eor w8, w8, w9", "type": "xor"},
        {"addr": 0x401008, "size": 4, "disasm": "b.lt 0x401004", "type": "cjmp", "jump": 0x401004},
    ]
    commands: list[str] = []
    fake = _fake_r2(aflj=_AFLJ_R2_6, pdfj={"ops": ops}, pxj=[0] * 16, commands=commands)
    with patch(f"{_STRINGS}._run_r2_command", side_effect=fake):
        await string_decryptor.deobfuscate_strings_impl(str(sample))

    # There is no 'esp' on ARM: radare2 rejects the address and prints nothing
    assert [c.rsplit("@ ", 1)[1] for c in commands if "aes" in c] == ["sp"]


@pytest.mark.asyncio
async def test_api_resolver_reads_radare2_6_addresses(sample):
    ops = _ops(0x401000, "mov eax, dword fs:[0x30]", "mov edi, 0x12345678")
    with patch(
        f"{_APIS}._run_r2_command",
        side_effect=_fake_r2(aflj=_AFLJ_R2_6, pdfj={"ops": ops}),
    ):
        res = await api_hash_resolver.resolve_api_hashes_impl(
            str(sample), custom_hashes={"0x12345678": "custom.dll!Secret"}
        )

    assert res.status == "success"
    secret = [a for a in res.data["resolved_apis"] if a["api_name"] == "Secret"]
    assert secret[0]["locations"] == ["0x401002: mov edi, 0x12345678"]
    assert res.data["peb_walking_indicators"][0]["address"] == "0x401000"
    assert res.data["functions_scanned"] == 1
    assert res.data["analysis_complete"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "engine",
    [
        string_decryptor.deobfuscate_strings_impl,
        api_hash_resolver.resolve_api_hashes_impl,
        dead_code_eliminator.eliminate_dead_code_impl,
    ],
)
async def test_engine_that_scanned_no_function_reports_an_error(sample, engine):
    with _patched_r2(aflj=[]):
        res = await engine(str(sample))

    assert res.status == "error"
    assert res.error_code == "NO_FUNCTIONS_ANALYZED"


@pytest.mark.asyncio
async def test_pipeline_is_not_low_when_nothing_was_scanned(sample):
    with _patched_r2(aflj=[]):
        res = await run_deobfuscation_pipeline_impl(str(sample))

    assert res.status == "error"
    assert res.error_code == "ANALYSIS_FAILED"


@pytest.mark.asyncio
async def test_pipeline_treats_incomplete_engine_as_partial(sample):
    with (
        patch(
            f"{run_deobfuscation_pipeline_impl.__module__}.deobfuscate_strings_impl",
            new=AsyncMock(return_value=success({"recovered_strings": []})),
        ),
        patch(
            f"{run_deobfuscation_pipeline_impl.__module__}.resolve_api_hashes_impl",
            new=AsyncMock(return_value=success({"resolved_apis": [], "analysis_complete": False})),
        ),
        patch(
            f"{run_deobfuscation_pipeline_impl.__module__}.eliminate_dead_code_impl",
            new=AsyncMock(return_value=success({"opaque_predicates": []})),
        ),
    ):
        res = await run_deobfuscation_pipeline_impl(str(sample))

    assert res.data["pipeline_status"] == "partial"
    assert res.data["obfuscation_level"] == "INCOMPLETE"
    assert res.data["engine_status"]["apis"]["status"] == "incomplete"


@pytest.mark.asyncio
async def test_analyze_binary_function_addresses_on_radare2_6(sample):
    async def fake_r2(path, commands, **kwargs):
        if commands == ["aflj"]:
            return json.dumps(_AFLJ_R2_6), 1
        return "[]", 2

    with patch.object(meta_tools, "execute_r2_command", side_effect=fake_r2):
        res = await meta_tools.analyze_binary(str(sample), decompile=False)

    assert res.data["sample_functions"][0]["offset"] == "0x401000"


# =============================================================================
# C4: fabricated dead code
# =============================================================================


async def _dead_code(sample, *, ops, blocks, linear=None, size=0x100):
    functions = [{"addr": ops[0]["addr"], "name": "sym.f", "size": size}]
    fake = _fake_r2(
        aflj=functions,
        afbj=blocks,
        pdfj={"ops": ops},
        pDj=ops if linear is None else linear,
    )
    with patch(f"{_DEAD}._run_r2_command", side_effect=fake):
        res = await dead_code_eliminator.eliminate_dead_code_impl(str(sample))
    assert res.status == "success", res
    return res.data


def _switch_function() -> tuple[list[dict], list[dict]]:
    ops = _ops(
        0x1000,
        "cmp edi, 1",  # 0x1000
        "ja 0x100a",  # 0x1002
        "jmp rax",  # 0x1004  dispatcher
        "ret",  # 0x1006  case 0
        "ret",  # 0x1008  case 1
        "ret",  # 0x100a  default
    )
    ops[2].update(type="rjmp")
    blocks = [
        {"addr": 0x1000, "size": 4, "jump": 0x100A, "fail": 0x1004},
        {"addr": 0x1004, "size": 2},
        {"addr": 0x1006, "size": 2},
        {"addr": 0x1008, "size": 2},
        {"addr": 0x100A, "size": 2},
    ]
    return ops, blocks


@pytest.mark.asyncio
async def test_switch_cases_are_reachable(sample):
    ops, blocks = _switch_function()
    blocks[1]["switch_op"] = {
        "addr": 0x1004,
        "def_val": 0x100A,
        "cases": [
            {"addr": 0x1006, "jump": 0x1006, "value": 0},
            {"addr": 0x1008, "jump": 0x1008, "value": 1},
        ],
    }

    data = await _dead_code(sample, ops=ops, blocks=blocks, size=12)

    assert data["dead_blocks"] == []
    assert data["analysis_complete"] is True


@pytest.mark.asyncio
async def test_unresolved_jump_table_is_not_reported_as_dead_code(sample):
    ops, blocks = _switch_function()
    # radare2 found no case targets: the case blocks are only in the linear sweep.
    cfg_blocks = [blocks[0], blocks[1], blocks[4]]

    data = await _dead_code(sample, ops=ops, blocks=cfg_blocks, linear=ops, size=12)

    assert data["dead_blocks"] == []
    assert data["analysis_complete"] is False
    assert "indirect jump" in data["linear_sweep_skipped_functions"][0]["reason"]


_ORDINARY_CODE = {
    "call_clobbers_register": (
        "xor eax, eax",
        "call sym.imp.printf",
        "test eax, eax",
        "je 0x2000",
    ),
    "sub_register_write": ("xor eax, eax", "mov al, 1", "test eax, eax", "je 0x2000"),
    "load_overwrites": ("xor eax, eax", "mov eax, dword [rbx]", "test eax, eax", "jne 0x2000"),
    "pop_overwrites": ("xor eax, eax", "pop rax", "test eax, eax", "je 0x2000"),
    "flags_overwritten_after_stc": ("stc", "add ebx, 1", "jnc 0x2000"),
    "compare_overwrites_carry": ("clc", "cmp eax, ebx", "jb 0x2000"),
    "jbe_also_reads_zero_flag": ("clc", "jbe 0x2000"),
    "constant_then_call": ("mov eax, 5", "call sym.f", "cmp eax, 5", "je 0x2000"),
    "constant_then_increment": ("mov eax, 5", "inc eax", "cmp eax, 5", "je 0x2000"),
    "different_constants": ("mov eax, 5", "cmp eax, 6", "je 0x2000"),
    "different_registers": ("xor eax, eax", "test ebx, ebx", "je 0x2000"),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("lines", _ORDINARY_CODE.values(), ids=_ORDINARY_CODE.keys())
async def test_ordinary_code_is_not_an_opaque_predicate(sample, lines):
    ops = _ops(0x1000, *lines)
    data = await _dead_code(sample, ops=ops, blocks=[{"addr": 0x1000, "size": len(ops) * 2}])
    assert data["opaque_predicates"] == []


@pytest.mark.asyncio
async def test_opaque_predicate_does_not_span_basic_blocks(sample):
    ops = _ops(0x1000, "xor eax, eax", "test eax, eax", "je 0x2000")
    blocks = [{"addr": 0x1000, "size": 2, "jump": 0x1002}, {"addr": 0x1002, "size": 4}]
    data = await _dead_code(sample, ops=ops, blocks=blocks)
    assert data["opaque_predicates"] == []


_OPAQUE_CODE = {
    "zero_xor_test": (
        "xor eax, eax",
        "mov ebx, 1",
        "lea rcx, [rax + 1]",
        "test eax, eax",
        "je 0x2000",
    ),
    "zero_xor_jnz": ("xor ecx, ecx", "push rbx", "cmp ecx, 0", "jne 0x2000"),
    "stc_jnc": ("stc", "mov eax, 1", "jae 0x2000"),
    "clc_jc": ("clc", "mov eax, 1", "jb 0x2000"),
    "const_mov_cmp_je": ("mov eax, 0x1337", "add ebx, 2", "cmp eax, 0x1337", "je 0x2000"),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("name", _OPAQUE_CODE.keys())
async def test_real_opaque_predicates_are_still_reported(sample, name):
    ops = _ops(0x1000, *_OPAQUE_CODE[name])
    data = await _dead_code(sample, ops=ops, blocks=[{"addr": 0x1000, "size": len(ops) * 2}])

    assert [p["type"] for p in data["opaque_predicates"]] == [name]
    assert data["opaque_predicates"][0]["address"] == "0x1000"
    assert data["opaque_predicates"][0]["instruction_sequence"].endswith(_OPAQUE_CODE[name][-1])


# =============================================================================
# C5: mitigations that were never checked must not count as absent
# =============================================================================

_ARM64, _X86_64 = 0x0100000C, 0x01000007
_MH_PIE_FLAGS, _MH_EXEC_STACK_FLAGS = 0x200085, 0x20085


def _macho(flags: int, imports: tuple[str, ...] = (), cputype: int = _ARM64) -> bytes:
    cmds, ncmds, tail = b"", 0, b""
    if imports:
        strtab, nlist = b"\x00", b""
        for name in imports:
            nlist += struct.pack("<IBBHQ", len(strtab), 0x01, 0, 0x0100, 0)
            strtab += name.encode() + b"\x00"
        symoff = 32 + 24
        stroff = symoff + len(nlist)
        cmds = struct.pack("<IIIIII", 0x2, 24, symoff, len(imports), stroff, len(strtab))
        ncmds, tail = 1, nlist + strtab
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, cputype, 0, 2, ncmds, len(cmds), flags, 0)
    return header + cmds + tail


def _fat_macho(*slices: tuple[int, bytes]) -> bytes:
    header = struct.pack(">II", 0xCAFEBABE, len(slices))
    body = b""
    for index, (cputype, data) in enumerate(slices):
        offset = 0x1000 * (index + 1)
        header += struct.pack(">IIIII", cputype, 0, offset, len(data), 12)
        body += data.ljust(0x1000, b"\x00")
    return header.ljust(0x1000, b"\x00") + body


def _elf(*, etype=2, stack_flags=6, relro=False, bind_now=False) -> bytes:
    phdrs = [(0x6474E551, stack_flags)]
    if relro:
        phdrs.append((0x6474E552, 4))
    dyn = struct.pack("<QQ", 30, 8) if bind_now else b""
    dyn += struct.pack("<QQ", 0, 0)
    count = len(phdrs) + 2
    dyn_off = 64 + 56 * count
    total = dyn_off + len(dyn)
    out = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    out += struct.pack("<HHIQQQIHHHHHH", etype, 62, 1, 0x400000, 64, 0, 0, 64, 56, count, 64, 0, 0)
    out += struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, total, total, 0x1000)
    address = 0x400000 + dyn_off
    out += struct.pack("<IIQQQQQQ", 2, 6, dyn_off, address, address, len(dyn), len(dyn), 8)
    for ptype, flags in phdrs:
        out += struct.pack("<IIQQQQQQ", ptype, flags, 0, 0, 0, 0, 0, 8)
    return out + dyn


async def _investigate(workspace_dir, name: str, content: bytes, r2_output: str = "[]"):
    target = workspace_dir / name
    target.write_bytes(content)
    with patch.object(
        meta_tools,
        "execute_r2_command",
        new=AsyncMock(return_value=(r2_output, len(r2_output))),
    ):
        res = await meta_tools.investigate_vulnerability(str(target))
    assert res.status == "success", res
    return res.data


@pytest.mark.asyncio
async def test_hardened_macho_is_not_critical(workspace_dir, patched_workspace_config):
    content = _macho(_MH_PIE_FLAGS, ("___stack_chk_fail", "_puts"))
    data = await _investigate(workspace_dir, "hardened", content)

    assert data["mitigations"] == {
        "nx": True,
        "pie": True,
        "canary": True,
        "relro": "not_applicable",
    }
    assert data["exploitability_rating"] == "LOW"
    assert data["assessment_complete"] is True
    assert data["remediation_recommendations"] == []


@pytest.mark.asyncio
async def test_weak_macho_is_reported(workspace_dir, patched_workspace_config):
    content = _macho(_MH_EXEC_STACK_FLAGS, ("_puts",))
    data = await _investigate(workspace_dir, "weak", content)

    assert data["mitigations"]["nx"] is False
    assert data["mitigations"]["pie"] is False
    assert data["mitigations"]["canary"] is False
    assert data["exploitability_rating"] == "CRITICAL"


@pytest.mark.asyncio
async def test_fat_macho_reports_the_weakest_slice(workspace_dir, patched_workspace_config):
    content = _fat_macho(
        (_ARM64, _macho(_MH_PIE_FLAGS, ("___stack_chk_fail",))),
        (_X86_64, _macho(_MH_EXEC_STACK_FLAGS, ("_puts",), cputype=_X86_64)),
    )
    data = await _investigate(workspace_dir, "universal", content)

    assert data["mitigations"]["nx"] is False
    assert data["mitigations"]["pie"] is False
    assert data["mitigations"]["canary"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"relro": True, "bind_now": True}, {"relro": "full", "nx": True, "pie": False}),
        ({"relro": True}, {"relro": "partial"}),
        ({}, {"relro": "none"}),
        ({"stack_flags": 7}, {"nx": False}),
        ({"etype": 3}, {"pie": True}),
    ],
)
async def test_elf_mitigations(workspace_dir, patched_workspace_config, kwargs, expected):
    data = await _investigate(workspace_dir, "prog.elf", _elf(**kwargs))

    assert {key: data["mitigations"][key] for key in expected} == expected
    # No imports and no symbol table: a stack canary cannot be ruled out.
    assert data["mitigations"]["canary"] is None
    assert data["undetermined_mitigations"] == ["canary"]
    assert data["assessment_complete"] is False
    assert not any("Canaries" in r for r in data["remediation_recommendations"])


@pytest.mark.asyncio
async def test_unparsable_file_has_no_verdict(workspace_dir, patched_workspace_config):
    data = await _investigate(workspace_dir, "noise.bin", b"\x13\x37" * 1500)

    assert data["mitigations"] == {"nx": None, "pie": None, "canary": None, "relro": None}
    assert data["exploitability_score"] is None
    assert data["exploitability_rating"] == "UNKNOWN"
    assert data["assessment_complete"] is False
    assert data["remediation_recommendations"] == []


@pytest.mark.asyncio
async def test_failed_symbol_scan_is_reported(workspace_dir, patched_workspace_config):
    content = _macho(_MH_PIE_FLAGS, ("___stack_chk_fail",))
    data = await _investigate(workspace_dir, "hardened", content, r2_output="")

    assert data["dangerous_api_scan"] == "failed"
    assert data["assessment_complete"] is False


@pytest.mark.asyncio
async def test_analyze_binary_leaves_unknown_mitigations_unknown(
    workspace_dir, patched_workspace_config
):
    target = workspace_dir / "noise.bin"
    target.write_bytes(b"\x13\x37" * 1500)

    # One string, so that there is something to report for the unrecognized file
    async def fake_r2(path, commands, **kwargs):
        output = json.dumps([{"string": "plain text"}]) if commands == ["izzj"] else "[]"
        return output, len(output)

    with patch.object(meta_tools, "execute_r2_command", side_effect=fake_r2):
        res = await meta_tools.analyze_binary(str(target), goal="vuln", decompile=False)

    assert res.data["mitigations"]["nx"] is None
    assert res.data["goal_assessment"]["exploitability_factors"] == {
        "no_nx": None,
        "no_pie": None,
        "no_canary": None,
    }


# =============================================================================
# C11: export_handoff_bundle must not overwrite anything but a previous bundle
# =============================================================================


@pytest.fixture
def handoff_env(workspace_dir, patched_workspace_config, patched_config, tmp_path, monkeypatch):
    store = MemoryStore(db_path=tmp_path / "memory.db")
    monkeypatch.setattr(cs_mod, "_case_state_manager", CaseStateManager(memory_store=store))
    db_file = tmp_path / "annotations.db"
    monkeypatch.setenv("R2GHIDRA_DB_PATH", str(db_file))
    monkeypatch.setattr(r2_db, "_DB_PATH", db_file)
    r2_db._ensure_schema_initialized(db_file)
    target = workspace_dir / "sample.bin"
    target.write_bytes(b"\x7fELF" + b"\x11" * 64)
    return workspace_dir, target


@pytest.mark.asyncio
async def test_export_requires_the_bundle_suffix(handoff_env):
    _, target = handoff_env
    original = target.read_bytes()

    res = await export_handoff_bundle(str(target), output_name="sample.bin")

    assert res.status == "error"
    assert res.error_code == "INVALID_PARAMETER"
    assert target.read_bytes() == original


@pytest.mark.asyncio
async def test_export_keeps_a_file_that_is_not_a_bundle(handoff_env):
    workspace, target = handoff_env
    other = workspace / "evidence.rchandoff.json"
    other.write_text('{"format": "something-else"}')

    res = await export_handoff_bundle(str(target), output_name=other.name)

    assert res.status == "error"
    assert res.error_code == "OUTPUT_EXISTS"
    assert other.read_text() == '{"format": "something-else"}'


@pytest.mark.asyncio
async def test_export_replaces_a_previous_bundle(handoff_env):
    workspace, target = handoff_env
    first = await export_handoff_bundle(str(target), output_name="h.rchandoff.json")
    second = await export_handoff_bundle(str(target), output_name="h.rchandoff.json")

    assert first.status == second.status == "success"
    bundle = json.loads((workspace / "h.rchandoff.json").read_text())
    assert bundle["bundle_sha256"] == second.data["bundle_sha256"]
    assert not list(workspace.glob("*.tmp"))


@pytest.mark.asyncio
async def test_export_never_replaces_the_sample_or_an_artifact(handoff_env):
    workspace, target = handoff_env
    await export_handoff_bundle(str(target), output_name="old.rchandoff.json")
    old_bundle = workspace / "old.rchandoff.json"
    original = old_bundle.read_bytes()

    as_sample = await export_handoff_bundle(str(old_bundle), output_name=old_bundle.name)
    as_artifact = await export_handoff_bundle(
        str(target), artifact_paths=[str(old_bundle)], output_name=old_bundle.name
    )

    assert as_sample.error_code == as_artifact.error_code == "OUTPUT_EXISTS"
    assert old_bundle.read_bytes() == original


@pytest.mark.asyncio
async def test_export_does_not_follow_a_link_onto_the_sample(handoff_env):
    workspace, target = handoff_env
    original = target.read_bytes()
    (workspace / "link.rchandoff.json").symlink_to(target)

    res = await export_handoff_bundle(str(target), output_name="link.rchandoff.json")

    assert res.status == "error"
    assert target.read_bytes() == original


# =============================================================================
# C12: failed sub-tools must not become a successful INFORMATIONAL triage
# =============================================================================


@pytest.fixture
def capture(workspace_dir, patched_workspace_config, patched_config):
    def write(name: str, content: bytes) -> Path:
        path = workspace_dir / name
        path.write_bytes(content)
        return path

    return write


@pytest.mark.asyncio
async def test_unparsable_capture_is_an_error(capture):
    path = capture("garbage.pcap", b"not a capture at all" * 50)

    res = await meta_tools.triage_incident(str(path))

    assert res.status == "error"
    assert res.error_code == "PCAP_PARSE_ERROR"
    assert res.details["failed_steps"][0]["step"] == "pcap_analyze"


@pytest.mark.asyncio
async def test_capture_with_c2_traffic_is_reported(workspace_dir, capture):
    path = workspace_dir / "c2.pcap"
    packets = [
        IP(src="10.0.0.5", dst="203.0.113.9") / TCP(sport=50000 + i, dport=4444) for i in range(3)
    ]
    wrpcap(str(path), packets)

    res = await meta_tools.triage_incident(str(path))

    assert res.status == "success"
    assert res.data["overall_severity"] == "HIGH"
    assert res.data["extracted_iocs"]["ips"] == ["203.0.113.9"]
    assert res.data["details"]["c2_candidates_count"] == 1
    assert res.data["details"]["protocols"] == {"TCP": 3}
    assert res.data["triage_status"] == "complete"


@pytest.mark.asyncio
async def test_failed_secondary_step_gives_unknown_severity(capture):
    path = capture("x.pcap", b"")
    with (
        patch(
            "reversecore_mcp.tools.forensics.network.pcap_analyze",
            new=AsyncMock(return_value=success({"total_packets": 7})),
        ),
        patch(
            "reversecore_mcp.tools.forensics.network.pcap_extract_c2",
            new=AsyncMock(return_value=failure("PCAP_PARSE_ERROR", "boom")),
        ),
        patch(
            "reversecore_mcp.tools.forensics.network.pcap_extract_dns",
            new=AsyncMock(side_effect=RuntimeError("dns crashed")),
        ),
    ):
        res = await meta_tools.triage_incident(str(path))

    assert res.status == "success"
    assert res.data["overall_severity"] == "UNKNOWN"
    assert res.data["triage_status"] == "partial"
    assert [s["step"] for s in res.data["failed_steps"]] == [
        "pcap_extract_c2",
        "pcap_extract_dns",
    ]
    assert res.data["details"]["c2_candidates_count"] is None
    assert res.data["details"]["dns_queries_count"] is None


@contextmanager
def _patched_volatility(pslist, malfind):
    module = "reversecore_mcp.tools.forensics.memory"
    with (
        patch(f"{module}.memory_analyze", new=AsyncMock(return_value=pslist)),
        patch(f"{module}.memory_detect_injections", new=AsyncMock(return_value=malfind)),
    ):
        yield


@pytest.mark.asyncio
async def test_memory_triage_fails_when_both_plugins_fail(capture):
    path = capture("dump.raw", b"\x00" * 64)
    error = failure("VOLATILITY_ERROR", "no symbol table")
    with _patched_volatility(error, error):
        res = await meta_tools.triage_incident(str(path))

    assert res.status == "error"
    assert res.error_code == "VOLATILITY_ERROR"


@pytest.mark.asyncio
async def test_memory_triage_counts_volatility_rows(capture):
    path = capture("dump.raw", b"\x00" * 64)
    pslist = success({"rows": [{"ImageFileName": "evil.exe", "PID": 4}]})
    malfind = success({"injections": [{"PID": 4, "Process": "evil.exe"}]})
    with _patched_volatility(pslist, malfind):
        res = await meta_tools.triage_incident(str(path))

    assert res.data["overall_severity"] == "CRITICAL"
    assert res.data["details"]["processes_count"] == 1
    assert res.data["details"]["sample_processes"] == ["evil.exe"]
    assert "Injected process candidate: evil.exe (PID 4)" in res.data["anomalies"]


@pytest.mark.asyncio
async def test_unparsed_volatility_output_is_a_failed_step(capture):
    path = capture("dump.raw", b"\x00" * 64)
    pslist = success({"raw_output": "Volatility 3 Framework", "plugin": "windows.pslist"})
    with _patched_volatility(pslist, success({"injections": []})):
        res = await meta_tools.triage_incident(str(path))

    assert res.data["overall_severity"] == "UNKNOWN"
    assert res.data["failed_steps"][0]["error_code"] == "UNPARSED_OUTPUT"
    assert res.data["details"]["processes_count"] is None


@pytest.mark.asyncio
async def test_disk_image_is_marked_as_not_analyzed(capture):
    path = capture("disk.img", b"\x00" * 64)

    res = await meta_tools.triage_incident(str(path))

    assert res.data["overall_severity"] == "UNKNOWN"
    assert res.data["triage_status"] == "not_analyzed"


# =============================================================================
# C14: scan_workspace result keys and partial results
# =============================================================================


@pytest.mark.asyncio
async def test_scan_keeps_same_named_files_apart(
    workspace_dir, patched_workspace_config, patched_config
):
    for folder in ("a", "b"):
        (workspace_dir / folder).mkdir()
        (workspace_dir / folder / "dup.txt").write_text(folder)

    res = await file_operations.scan_workspace(file_patterns=["**/*.txt", "a/../b/*.txt"])

    assert sorted(res.data["files"]) == ["a/dup.txt", "b/dup.txt"]
    assert res.metadata["file_count"] == 2


def _stalling_run_file(stalled: set[str]):
    async def run(path, timeout=30):
        if Path(path).name in stalled:
            await asyncio.sleep(30)
        return success({"file_type": "data"})

    return run


@pytest.mark.asyncio
async def test_scan_timeout_keeps_finished_files(
    workspace_dir, patched_workspace_config, patched_config
):
    (workspace_dir / "fast.txt").write_text("1")
    (workspace_dir / "slow.txt").write_text("2")

    with patch.object(file_operations, "run_file", new=_stalling_run_file({"slow.txt"})):
        res = await file_operations.scan_workspace(timeout=1)

    assert res.status == "success"
    assert res.metadata["status"] == "timeout"
    assert res.metadata["scanned_count"] == 1
    assert list(res.data["partial_results"]) == ["fast.txt"]
    assert res.data["unfinished_files"] == ["slow.txt"]


@pytest.mark.asyncio
async def test_scan_timeout_with_nothing_finished_is_an_error(
    workspace_dir, patched_workspace_config, patched_config
):
    (workspace_dir / "slow.txt").write_text("2")

    with patch.object(file_operations, "run_file", new=_stalling_run_file({"slow.txt"})):
        res = await file_operations.scan_workspace(timeout=1)

    assert res.status == "error"
    assert res.error_code == "TIMEOUT"
    assert res.details["unfinished_files"] == ["slow.txt"]


# =============================================================================
# run_file: the path must not decide the MIME type
# =============================================================================

_PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("name", "content", "mime"),
    [
        ("context/blob.bin", b"\x00\x01\x02\x03" * 64, "application/octet-stream"),
        ("executable_image/blob.bin", b"\x00\x01\x02\x03" * 64, "application/octet-stream"),
        ("picture.bin", _PNG, "image/png"),
        ("image_of_executable.bin", b"plain words\n" * 8, "text/plain"),
        ("text/program", _elf(), "application/x-executable"),
    ],
)
async def test_mime_type_ignores_the_path(
    workspace_dir, patched_workspace_config, name, content, mime
):
    path = workspace_dir / name
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(content)

    res = await file_operations.run_file(str(path))

    assert res.data["mime_type"] == mime
    assert res.data["file_type"].startswith(f"{path}: ")


@pytest.mark.asyncio
async def test_scan_does_not_treat_a_path_as_an_executable(
    workspace_dir, patched_workspace_config, patched_config
):
    (workspace_dir / "executable").mkdir()
    (workspace_dir / "executable" / "notes.txt").write_text("plain words\n")

    res = await file_operations.scan_workspace(file_patterns=["**/*.txt"])

    entry = res.data["files"]["executable/notes.txt"]
    assert "lief_metadata" not in entry
    assert "lief_error" not in entry


# =============================================================================
# Next-step hints must name registered tools and their parameters
# =============================================================================


@pytest.mark.asyncio
async def test_recommended_tools_are_callable(capture):
    schemas = {tool.name: tool.parameters for tool in await mcp.list_tools()}
    elf = capture("prog.elf", _elf())
    results = []
    with patch.object(meta_tools, "execute_r2_command", new=AsyncMock(return_value=("[]", 2))):
        for goal in ("general", "malware", "vuln"):
            results.append(await meta_tools.analyze_binary(str(elf), goal=goal, decompile=False))
        results.append(await meta_tools.investigate_vulnerability(str(elf)))

    results.append(await meta_tools.triage_incident(str(capture("disk.img", b"\x00" * 8))))
    with patch(
        "reversecore_mcp.tools.forensics.network.pcap_analyze",
        new=AsyncMock(return_value=success({"total_packets": 0})),
    ):
        results.append(await meta_tools.triage_incident(str(capture("a.pcap", b""))))
    for injections in ([], [{"PID": 4, "Process": "evil.exe"}]):
        with _patched_volatility(success({"rows": []}), success({"injections": injections})):
            results.append(await meta_tools.triage_incident(str(capture("d.raw", b"\x00"))))

    hints = [hint for res in results for hint in res.data["recommended_tools"]]
    assert hints
    problems = []
    for hint in hints:
        name, arguments = hint["tool"], set(hint["arguments"])
        if name not in schemas:
            problems.append(f"{name}: not a registered tool")
            continue
        schema = schemas[name]
        unknown = arguments - set(schema.get("properties", {}))
        missing = set(schema.get("required", [])) - arguments
        if unknown or missing:
            problems.append(f"{name}: unknown={sorted(unknown)} missing={sorted(missing)}")
    assert sorted(set(problems)) == []
