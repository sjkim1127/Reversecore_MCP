import json
from pathlib import Path
from unittest.mock import patch

import pytest

from reversecore_mcp.tools.analysis.advanced_yara import (
    _mask_instruction,
    generate_advanced_yara_rule,
)


@pytest.fixture(autouse=True)
def resolved_address():
    """These tests mock radare2 output, so the address lookup is mocked too."""
    with patch(
        "reversecore_mcp.tools.analysis.advanced_yara._resolve_address",
        return_value=(0x1000, 4096),
    ):
        yield


@pytest.mark.unit
def test_mask_instruction():
    # Regular instruction
    inst_mov = {"mnemonic": "mov rax, rbx", "opcode": "mov rax, rbx", "bytes": "4889d8"}
    assert _mask_instruction(inst_mov, True) == "48 89 d8"
    assert _mask_instruction(inst_mov, False) == "48 89 d8"

    # CALL instruction (5 bytes typically)
    inst_call = {
        "mnemonic": "call 0x123456",
        "opcode": "call 0x123456",
        "bytes": "e811223344",
    }
    assert _mask_instruction(inst_call, True) == "e8 ?? ?? ?? ??"
    assert _mask_instruction(inst_call, False) == "e8 11 22 33 44"

    # Conditional JMP (2 bytes)
    inst_je = {"mnemonic": "je 0x1234", "opcode": "je 0x1234", "bytes": "740a"}
    assert _mask_instruction(inst_je, True) == "74 ??"
    assert _mask_instruction(inst_je, False) == "74 0a"

    # Conditional JMP (6 bytes)
    inst_je_long = {
        "mnemonic": "je 0x123456",
        "opcode": "je 0x123456",
        "bytes": "0f8411223344",
    }
    assert _mask_instruction(inst_je_long, True) == "0f 84 ?? ?? ?? ??"


@pytest.mark.unit
@pytest.mark.asyncio
@patch("reversecore_mcp.tools.analysis.advanced_yara.validate_file_path")
@patch("reversecore_mcp.tools.analysis.advanced_yara._execute_r2_command")
async def test_generate_advanced_yara_rule_success(mock_execute, mock_validate):
    mock_validate.return_value = Path("test.bin")

    mock_instructions = [
        {"mnemonic": "mov rax, rbx", "bytes": "4889d8"},
        {"mnemonic": "call 0x1000", "bytes": "e811223344"},
        {"mnemonic": "xor rcx, rcx", "bytes": "4831c9"},
    ]
    mock_execute.return_value = (json.dumps(mock_instructions), 0)

    result = await generate_advanced_yara_rule(
        file_path="test.bin",
        address="0x1000",
        rule_name="test_rule",
        num_instructions=3,
        mask_operands=True,
    )

    assert result.status == "success"
    content_json = result.data
    assert "rule_name" in content_json
    assert content_json["rule_name"] == "test_rule"
    assert "48 89 d8 e8 ?? ?? ?? ?? 48 31 c9" in content_json["yara_rule"]


@pytest.mark.unit
@pytest.mark.asyncio
@patch("reversecore_mcp.tools.analysis.advanced_yara.validate_file_path")
@patch("reversecore_mcp.tools.analysis.advanced_yara._execute_r2_command")
async def test_generate_advanced_yara_rule_no_mask(mock_execute, mock_validate):
    mock_validate.return_value = Path("test.bin")

    mock_instructions = [
        {"mnemonic": "call 0x1000", "bytes": "e811223344"},
    ]
    mock_execute.return_value = (json.dumps(mock_instructions), 0)

    result = await generate_advanced_yara_rule(
        file_path="test.bin",
        address="0x1000",
        rule_name="test_rule",
        num_instructions=1,
        mask_operands=False,
    )

    assert result.status == "success"
    content_json = result.data
    assert "e8 11 22 33 44" in content_json["yara_rule"]


@pytest.mark.unit
@pytest.mark.asyncio
@patch("reversecore_mcp.tools.analysis.advanced_yara.validate_file_path")
async def test_generate_advanced_yara_rule_invalid_name(mock_validate):
    mock_validate.return_value = Path("test.bin")
    result = await generate_advanced_yara_rule(
        file_path="test.bin",
        address="0x1000",
        rule_name="123-bad-name!",
    )
    assert result.status == "error"
    assert result.error_code == "VALIDATION_ERROR"


@pytest.mark.unit
def test_mask_instruction_relocatable_memory_operands():
    """Verify Issue #276: RIP-relative and absolute memory operands are masked."""
    # 1. RIP-relative LEA: lea rax, [rip + 0x1234] -> 48 8d 05 34 12 00 00
    inst_lea_rip = {
        "mnemonic": "lea rax, [rip + 0x1234]",
        "bytes": "488d0534120000",
    }
    assert _mask_instruction(inst_lea_rip, True) == "48 8d 05 ?? ?? ?? ??"
    assert _mask_instruction(inst_lea_rip, False) == "48 8d 05 34 12 00 00"

    # 2. RIP-relative MOV: mov rax, [rip + 0x12345678] -> 48 8b 05 78 56 34 12
    inst_mov_rip = {
        "mnemonic": "mov rax, [rip + 0x12345678]",
        "bytes": "488b0578563412",
    }
    assert _mask_instruction(inst_mov_rip, True) == "48 8b 05 ?? ?? ?? ??"

    # 3. Absolute memory address with SIB: mov rax, [0x12345678] -> 48 8b 04 25 78 56 34 12
    # Opcode and ModRM/SIB (48 8b 04 25) must NOT be masked; only displacement (78 56 34 12)
    inst_mov_abs = {
        "mnemonic": "mov rax, [0x12345678]",
        "bytes": "488b042578563412",
    }
    assert _mask_instruction(inst_mov_abs, True) == "48 8b 04 25 ?? ?? ?? ??"

    # 4. 32-bit absolute address: mov eax, [0x12345678] -> a1 78 56 34 12
    inst_mov_abs32 = {
        "mnemonic": "mov eax, [0x12345678]",
        "bytes": "a178563412",
    }
    assert _mask_instruction(inst_mov_abs32, True) == "a1 ?? ?? ?? ??"

    # 5. Non-relocatable stack displacement: mov [rbp - 0x10], rax -> 48 89 45 f0
    inst_mov_stack = {
        "mnemonic": "mov [rbp - 0x10], rax",
        "bytes": "488945f0",
    }
    assert _mask_instruction(inst_mov_stack, True) == "48 89 45 f0"


@pytest.mark.unit
@pytest.mark.asyncio
@patch("reversecore_mcp.tools.analysis.advanced_yara.validate_file_path")
@patch("reversecore_mcp.tools.analysis.advanced_yara._execute_r2_command")
async def test_generate_advanced_yara_rule_masked_metadata(mock_execute, mock_validate):
    """Verify masked=true only when documented operand classes were actually normalized."""
    mock_validate.return_value = Path("test.bin")

    # Case 1: Only register-to-register instructions (nothing normalized)
    mock_instructions_no_reloc = [
        {"mnemonic": "mov rax, rbx", "bytes": "4889d8"},
        {"mnemonic": "xor rcx, rcx", "bytes": "4831c9"},
    ]
    mock_execute.return_value = (json.dumps(mock_instructions_no_reloc), 0)

    res_no_reloc = await generate_advanced_yara_rule(
        file_path="test.bin",
        address="0x1000",
        rule_name="no_reloc_rule",
        num_instructions=2,
        mask_operands=True,
    )
    assert res_no_reloc.status == "success"
    assert res_no_reloc.data["masked"] is False
    assert "masked = false" in res_no_reloc.data["yara_rule"]

    # Case 2: Memory operand normalized (lea with RIP-rel)
    mock_instructions_with_reloc = [
        {"mnemonic": "lea rax, [rip + 0x1234]", "bytes": "488d0534120000"},
    ]
    mock_execute.return_value = (json.dumps(mock_instructions_with_reloc), 0)

    res_with_reloc = await generate_advanced_yara_rule(
        file_path="test.bin",
        address="0x1000",
        rule_name="reloc_rule",
        num_instructions=1,
        mask_operands=True,
    )
    assert res_with_reloc.status == "success"
    assert res_with_reloc.data["masked"] is True
    assert "masked = true" in res_with_reloc.data["yara_rule"]
    assert "48 8d 05 ?? ?? ?? ??" in res_with_reloc.data["yara_rule"]
