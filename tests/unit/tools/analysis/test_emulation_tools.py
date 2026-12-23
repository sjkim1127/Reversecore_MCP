"""Unit tests for the emulation_tools module."""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from reversecore_mcp.tools.analysis.emulation_tools import (
    _detect_binary_type,
    emulate_binary,
)


class TestDetectBinaryType:
    """Tests for _detect_binary_type helper function."""

    @patch("lief.parse")
    def test_detect_elf_x86_64(self, mock_lief_parse):
        """Test detecting ELF x86-64 binary."""
        mock_binary = MagicMock()
        mock_binary.format = MagicMock()
        mock_binary.format.__str__.return_type = "FORMAT.ELF"
        mock_binary.format = "FORMAT.ELF"
        mock_binary.header = MagicMock()
        mock_binary.header.machine = "ARCH_x86_64"
        mock_lief_parse.return_value = mock_binary

        ostype, archtype = _detect_binary_type(Path("/app/workspace/sample.elf"))
        assert ostype == "linux"
        assert archtype == "x86_64"

    @patch("lief.parse")
    def test_detect_pe_x86(self, mock_lief_parse):
        """Test detecting PE x86 binary."""
        mock_binary = MagicMock()
        mock_binary.format = "FORMAT.PE"
        mock_binary.header = MagicMock()
        mock_binary.header.machine = "ARCH_i386"
        mock_lief_parse.return_value = mock_binary

        ostype, archtype = _detect_binary_type(Path("/app/workspace/sample.exe"))
        assert ostype == "windows"
        assert archtype == "x86"

    @patch("lief.parse", side_effect=Exception("LIEF error"))
    def test_detect_fallback_pe(self, mock_lief_parse):
        """Test fallback detection for PE binary via magic bytes."""
        with patch("builtins.open", MagicMock()) as mock_file_open:
            mock_file = MagicMock()
            mock_file.read.return_value = b"MZ\x90\x00"
            mock_file_open.return_value.__enter__.return_value = mock_file

            ostype, archtype = _detect_binary_type(Path("/app/workspace/sample.exe"))
            assert ostype == "windows"


class TestEmulateBinary:
    """Tests for emulate_binary tool."""

    @pytest.mark.asyncio
    @patch("reversecore_mcp.tools.analysis.emulation_tools.validate_file_path")
    async def test_emulate_binary_invalid_address(self, mock_validate_file_path):
        """Test that ValidationError is raised for invalid hex/int addresses."""
        mock_validate_file_path.return_value = Path("/app/workspace/sample.elf")

        # Invalid start address
        result = await emulate_binary("sample.elf", start_address="invalid_addr")
        assert result.status == "error"
        assert "VALIDATION_ERROR" in result.error_code

        # Invalid end address
        result = await emulate_binary("sample.elf", end_address="invalid_addr")
        assert result.status == "error"
        assert "VALIDATION_ERROR" in result.error_code

    @pytest.mark.asyncio
    @patch("reversecore_mcp.tools.analysis.emulation_tools.validate_file_path")
    async def test_emulate_binary_qiling_not_installed(self, mock_validate_file_path):
        """Test emulation fails gracefully when Qiling is not installed."""
        mock_validate_file_path.return_value = Path("/app/workspace/sample.elf")

        with patch.dict("sys.modules", {"qiling": None}):
            result = await emulate_binary("sample.elf")
            assert result.status == "error"
            assert result.error_code == "EMULATION_ERROR"
            assert "Qiling is optional" in result.message
            assert "docs/EMULATION.md" in result.message

    @pytest.mark.asyncio
    @patch("reversecore_mcp.tools.analysis.emulation_tools.validate_file_path")
    @patch("reversecore_mcp.tools.analysis.emulation_tools._detect_binary_type")
    async def test_emulate_binary_success(self, mock_detect, mock_validate_file_path):
        """Test successful emulation with mocked Qiling engine."""
        mock_validate_file_path.return_value = Path("/app/workspace/sample.elf")
        mock_detect.return_value = ("linux", "x86_64")

        # Mock Qiling class and its registers/stack/run APIs
        mock_ql = MagicMock()
        mock_ql.arch = MagicMock()
        mock_ql.arch.regs = MagicMock()
        mock_ql.arch.regs.read.side_effect = lambda reg: 0x1234 if reg == "rax" else 0

        mock_ql_class = MagicMock()
        mock_ql_class.return_value = mock_ql

        mock_qiling_module = MagicMock()
        mock_qiling_module.Qiling = mock_ql_class

        mock_qiling_const_module = MagicMock()
        mock_qiling_const_module.QL_VERBOSE = MagicMock()

        # Patch sys.modules to mock imports of qiling
        with patch.dict(
            sys.modules,
            {"qiling": mock_qiling_module, "qiling.const": mock_qiling_const_module},
        ):
            result = await emulate_binary(
                "sample.elf",
                registers={"rax": 10},
                stack_inputs=[1, 2],
                mock_files={"/etc/config": "test_content"},
                timeout=5,
            )

            assert result.status == "success"
            assert result.data["ostype"] == "linux"
            assert result.data["archtype"] == "x86_64"
            assert result.data["final_registers"]["rax"] == "0x1234"

            # Check that Qiling was instantiated and run
            mock_ql_class.assert_called_once()
            # Qiling/Unicorn timeouts are in microseconds
            mock_ql.run.assert_called_once_with(begin=None, end=None, timeout=5_000_000)
            mock_ql.arch.regs.write.assert_called_with("rax", 10)
            mock_ql.arch.stack_push.assert_any_call(1)
            mock_ql.arch.stack_push.assert_any_call(2)

    @pytest.mark.asyncio
    @patch("reversecore_mcp.tools.analysis.emulation_tools.validate_file_path")
    @patch("reversecore_mcp.tools.analysis.emulation_tools._detect_binary_type")
    async def test_emulate_binary_rootfs_isolation_and_cleanup(
        self, mock_detect, mock_validate_file_path, tmp_path, monkeypatch
    ):
        """Test that mock files are isolated per run, do not contaminate base rootfs, and are cleaned up."""
        from reversecore_mcp.core.config import get_config

        config = get_config()
        monkeypatch.setattr(config, "workspace", tmp_path)

        mock_validate_file_path.return_value = tmp_path / "sample.elf"
        mock_detect.return_value = ("linux", "x86_64")

        observed_rootfs_runs = []

        mock_ql = MagicMock()
        mock_ql.arch = MagicMock()
        mock_ql.arch.regs = MagicMock()
        mock_ql.arch.regs.read.return_value = 0

        def fake_qiling_init(*args, **kwargs):
            rootfs = Path(kwargs.get("rootfs", ""))
            observed_rootfs_runs.append(
                {
                    "path": rootfs,
                    "has_test_conf": (rootfs / "etc" / "test.conf").exists(),
                    "conf_content": (
                        (rootfs / "etc" / "test.conf").read_text()
                        if (rootfs / "etc" / "test.conf").exists()
                        else None
                    ),
                }
            )
            return mock_ql

        mock_ql_class = MagicMock(side_effect=fake_qiling_init)
        mock_qiling_module = MagicMock()
        mock_qiling_module.Qiling = mock_ql_class
        mock_qiling_const_module = MagicMock()

        with patch.dict(
            sys.modules,
            {"qiling": mock_qiling_module, "qiling.const": mock_qiling_const_module},
        ):
            # Run A with mock file
            res_a = await emulate_binary(
                "sample.elf", mock_files={"/etc/test.conf": "config_payload_a"}
            )
            assert res_a.status == "success"

            # Base rootfs should NOT have test.conf
            base_rootfs = tmp_path / ".cache" / "qiling_rootfs" / "linux" / "x86_64"
            assert not (base_rootfs / "etc" / "test.conf").exists()

            # Run A's scratch rootfs should have had test.conf during run, but now be cleaned up
            run_a_rootfs = observed_rootfs_runs[0]["path"]
            assert observed_rootfs_runs[0]["has_test_conf"] is True
            assert observed_rootfs_runs[0]["conf_content"] == "config_payload_a"
            assert not run_a_rootfs.exists()

            # Run B without mock files should NOT see Run A's test.conf
            res_b = await emulate_binary("sample.elf")
            assert res_b.status == "success"

            assert len(observed_rootfs_runs) == 2
            run_b_rootfs = observed_rootfs_runs[1]["path"]
            assert observed_rootfs_runs[1]["has_test_conf"] is False
            assert not run_b_rootfs.exists()

    @pytest.mark.asyncio
    @patch("reversecore_mcp.tools.analysis.emulation_tools.validate_file_path")
    @patch("reversecore_mcp.tools.analysis.emulation_tools._detect_binary_type")
    async def test_emulate_binary_rootfs_cleanup_on_error(
        self, mock_detect, mock_validate_file_path, tmp_path, monkeypatch
    ):
        """Test that per-run scratch rootfs is cleaned up even when emulation raises an exception."""
        from reversecore_mcp.core.config import get_config

        config = get_config()
        monkeypatch.setattr(config, "workspace", tmp_path)

        mock_validate_file_path.return_value = tmp_path / "sample.elf"
        mock_detect.return_value = ("linux", "x86_64")

        created_rootfs_path = None

        def erroring_qiling_init(*args, **kwargs):
            nonlocal created_rootfs_path
            created_rootfs_path = Path(kwargs.get("rootfs", ""))
            raise RuntimeError("Engine explosion during setup")

        mock_ql_class = MagicMock(side_effect=erroring_qiling_init)
        mock_qiling_module = MagicMock()
        mock_qiling_module.Qiling = mock_ql_class
        mock_qiling_const_module = MagicMock()

        with patch.dict(
            sys.modules,
            {"qiling": mock_qiling_module, "qiling.const": mock_qiling_const_module},
        ):
            res = await emulate_binary("sample.elf", mock_files={"/etc/test.conf": "dummy"})
            assert res.status == "error"
            assert created_rootfs_path is not None
            assert not created_rootfs_path.exists()
