"""Unit tests for Feature Reconstruction and Equivalence Verification."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from reversecore_mcp.core.result import success
from reversecore_mcp.tools.analysis.feature_reconstruction import (
    _clean_decompiler_artifacts,
    _extract_called_apis,
    _synthesize_c_code,
    _synthesize_python_code,
    reconstruct_feature_code,
)


@pytest.mark.unit
def test_clean_decompiler_artifacts():
    dirty_pseudo_c = """
    undefined8 main(void) {
        long in_FS_OFFSET;
        long local_10;

        local_10 = *(long *)(in_FS_OFFSET + 0x28);
        puts("Hello World");
        if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
            __stack_chk_fail();
        }
        return 0;
    }
    """
    cleaned = _clean_decompiler_artifacts(dirty_pseudo_c)
    cleaned_str = "\n".join(cleaned)
    assert "in_FS_OFFSET" not in cleaned_str
    assert "__stack_chk_fail" not in cleaned_str
    assert 'puts("Hello World");' in cleaned_str


@pytest.mark.unit
def test_extract_called_apis():
    disasm = """
    0x401000  call sym.imp.printf
    0x401010  call sym.imp.malloc
    0x401020  call 0x401050
    """
    pseudo_c = 'printf("Hello %s", name); malloc(100);'
    apis = _extract_called_apis(disasm, pseudo_c)
    assert "printf" in apis
    assert "malloc" in apis


@pytest.mark.unit
def test_synthesize_python_code():
    c_lines = [
        'puts("Starting analysis");',
        "int x = 42;",
        "return x;",
    ]
    code = _synthesize_python_code("test_func", c_lines, ["puts"])
    assert "def test_func(" in code
    assert "return x" in code
    assert "puts" in code


@pytest.mark.unit
def test_synthesize_c_code():
    c_lines = [
        'printf("Result: %d\\n", val);',
        "return 0;",
    ]
    code = _synthesize_c_code("my_calc", c_lines, ["printf"])
    assert "#include <stdint.h>" in code
    assert "my_calc" in code
    assert "return 0;" in code


@pytest.mark.unit
@pytest.mark.asyncio
async def test_reconstruct_feature_code_workflow(tmp_path):
    bin_file = tmp_path / "sample.exe"
    bin_file.write_bytes(b"\x7fELF" + b"\x00" * 100)

    looping = """int calculate_hash(char *input) {
        int hash = 5381;
        while (*input != 0) {
            hash = hash * 33 + *input;
            input++;
        }
        return hash;
    }"""
    straight = "int add_seed(int x)\n{\n    return x + 0x1505;\n}"

    disasm_output = """
    0x401000  mov eax, 0x1505
    0x401005  cmp byte [rdi], 0
    0x401008  je 0x401020
    0x40100a  jmp 0x401005
    0x401020  ret
    RCMCP_INFO
    {"arch": "x86", "bits": 64, "bintype": "elf"}
    """
    esil_output = "RCMCP_VECTOR0\n0x7ffffff0\n0x00001547\n"

    module = "reversecore_mcp.tools.analysis.feature_reconstruction"
    with (
        patch(f"{module}.validate_file_path", return_value=bin_file),
        patch(f"{module}.validate_address_format"),
        patch(f"{module}._resolve_address", new_callable=AsyncMock, return_value=(0x401000, 64)),
        patch(f"{module}.r2_decompile", new_callable=AsyncMock) as m_decomp,
        patch(f"{module}.execute_r2_command", new_callable=AsyncMock) as m_r2,
    ):
        # 1. C code is never executed, so nothing is claimed about its behaviour
        m_decomp.return_value = success({"pseudo_c": looping, "full_pseudo_c": looping})
        m_r2.return_value = (disasm_output, 100)
        res_c = await reconstruct_feature_code(str(bin_file), "calculate_hash", target_language="c")
        assert res_c.status == "success"
        assert res_c.data["target_language"] == "c"
        assert res_c.data["equivalence_status"] == "UNVERIFIED"
        assert "calculate_hash" in res_c.data["reconstructed_code"]

        # 2. Straight-line Python reconstruction compared with the emulated result
        m_decomp.return_value = success({"full_pseudo_c": straight})
        m_r2.side_effect = [(disasm_output, 100), (esil_output, 50)]
        res_py = await reconstruct_feature_code(
            str(bin_file), "add_seed", target_language="python", test_inputs=["0x42"]
        )
        assert res_py.status == "success"
        assert res_py.data["equivalence_status"] == "VERIFIED"
        emul_ver = res_py.data["verification_ledger"]["emulation_verification"]
        assert emul_ver["emulation_successful"] is True
        assert len(emul_ver["obligation_ledger"]) == 1
        assert emul_ver["obligation_ledger"][0]["esil_return"] == "0x1547"
        assert emul_ver["obligation_ledger"][0]["status"] == "PASSED"
