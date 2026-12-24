"""radare2 behaviour the rest of the code base relies on."""

import shutil
import sys
from pathlib import Path

import pytest

from reversecore_mcp.core.r2_helpers import build_r2_cmd, execute_r2_command, r2_address


class TestR2Address:
    """radare2 6 renamed the JSON 'offset' key to 'addr'."""

    def test_reads_radare2_6_addr_key(self):
        assert r2_address({"addr": 4096}) == 4096

    def test_reads_radare2_5_offset_key(self):
        assert r2_address({"offset": 4096}) == 4096

    def test_address_zero_is_not_treated_as_missing(self):
        assert r2_address({"addr": 0, "offset": 8}) == 0

    def test_default_when_record_has_no_address(self):
        assert r2_address({}) is None
        assert r2_address({"addr": None}, default=0) == 0


class TestNoAnalysisCommand:
    """'-n' as an analysis level means "do not analyse", not "do not load the binary"."""

    def test_does_not_pass_radare2_no_load_flag(self, tmp_path: Path):
        target = tmp_path / "sample.bin"
        target.write_bytes(b"\x90" * 16)

        cmd = build_r2_cmd(str(target), ["iI"], "-n")

        assert "-n" not in cmd
        script = cmd[cmd.index("-c") + 1].split(";")
        assert script[-1] == "iI"
        assert not {"aa", "aaa", "aab"} & set(script)

    @pytest.mark.asyncio
    @pytest.mark.skipif(shutil.which("r2") is None, reason="radare2 is not installed")
    async def test_info_command_returns_binary_headers(self, tmp_path: Path):
        target = tmp_path / "host_binary"
        shutil.copyfile(Path(sys.executable).resolve(), target)

        output, _ = await execute_r2_command(target, ["iI"], analysis_level="-n")

        assert "arch" in output
