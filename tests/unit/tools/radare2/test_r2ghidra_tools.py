"""
Unit tests for r2ghidra_tools — r2ghidra decompilation and analysis tools.

All radare2/r2ghidra calls are mocked so tests run without any binary tools installed.
"""

from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from reversecore_mcp.core.r2_helpers import SEEK_MARKER


def _resolved(output: str) -> str:
    """radare2 output for a symbolic target: the address it resolved to, then ``output``."""
    return f"{SEEK_MARKER}\n0x401000\n{SEEK_MARKER}\n{output}"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def mock_r2_run():
    """Patch _execute_r2_command to return controlled output."""
    with patch(
        "reversecore_mcp.tools.radare2.r2ghidra_tools._execute_r2_command",
        new_callable=AsyncMock,
    ) as mock:
        yield mock


@pytest.fixture()
def mock_validate_file_path():
    """Patch validate_file_path to return a fake path."""
    from pathlib import Path

    with patch(
        "reversecore_mcp.tools.radare2.r2ghidra_tools.validate_file_path",
        return_value=Path("/workspace/test.elf"),
    ) as mock:
        yield mock


@pytest.fixture()
def mock_validate_addr():
    """Patch validate_address_format to succeed by default."""
    with patch(
        "reversecore_mcp.core.validators.validate_address_format",
        return_value=None,
    ) as mock:
        yield mock


# ---------------------------------------------------------------------------
# r2_decompile tests
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestR2Decompile:
    """Tests for r2_decompile tool."""

    @pytest.mark.asyncio
    async def test_success_returns_pseudo_c(self, mock_r2_run, mock_validate_file_path):
        """r2_decompile returns pseudo_c from pdg output."""
        from reversecore_mcp.tools.radare2.r2ghidra_tools import r2_decompile

        mock_r2_run.return_value = (
            _resolved("int main(int argc, char **argv) {\n    return 0;\n}\n"),
            100,
        )

        result = await r2_decompile("/workspace/test.elf", "main")

        assert result.status == "success"
        data = result.data
        assert "pseudo_c" in data
        assert "main" in data["pseudo_c"] or "return" in data["pseudo_c"]
        assert data["decompiler"] == "r2ghidra"

    @pytest.mark.asyncio
    async def test_empty_output_returns_error(self, mock_r2_run, mock_validate_file_path):
        """r2_decompile returns failure when pdg produces no output."""
        from reversecore_mcp.tools.radare2.r2ghidra_tools import r2_decompile

        mock_r2_run.return_value = ("", 0)

        result = await r2_decompile("/workspace/test.elf", "0x401000")

        assert result.status == "error"
        assert "r2ghidra" in result.message.lower() or "failed" in result.message.lower()

    @pytest.mark.asyncio
    async def test_error_prefix_returns_failure(self, mock_r2_run, mock_validate_file_path):
        """r2_decompile returns failure when output starts with ERROR."""
        from reversecore_mcp.tools.radare2.r2ghidra_tools import r2_decompile

        mock_r2_run.return_value = ("ERROR: cannot find function at 0xdeadbeef\n", 50)

        result = await r2_decompile("/workspace/test.elf", "0xdeadbeef")

        assert result.status == "error"

    @pytest.mark.asyncio
    async def test_invalid_address_returns_error(self, mock_validate_file_path):
        """r2_decompile fails fast on invalid address."""
        from reversecore_mcp.core.exceptions import ValidationError
        from reversecore_mcp.tools.radare2.r2ghidra_tools import r2_decompile

        with patch(
            "reversecore_mcp.core.validators.validate_address_format",
            side_effect=ValidationError("Invalid address"),
        ):
            result = await r2_decompile("/workspace/test.elf", "INVALID!!ADDR")

        assert result.status == "error"
        assert "VALIDATION_ERROR" in result.error_code or "invalid" in result.message.lower()

    @pytest.mark.asyncio
    async def test_decompilation_caching(
        self, mock_r2_run, mock_validate_file_path, patched_config
    ):
        """r2_decompile uses the caching layer to avoid redundant decompiler invocations."""
        from reversecore_mcp.tools.radare2.r2ghidra_tools import r2_decompile

        workspace_dir = patched_config.workspace

        # Create a dummy binary file so sha256 calculation works
        test_file = workspace_dir / "test.elf"
        test_file.write_bytes(b"dummy elf content")
        mock_validate_file_path.return_value = test_file

        mock_r2_run.return_value = (
            _resolved("int main() { return 0; }"),
            100,
        )

        with patch("reversecore_mcp.core.analysis_cache.get_redis_client", return_value=None):
            # 1. First invocation (cache miss)
            res1 = await r2_decompile(str(test_file), "main")
            assert res1.status == "success"
            assert mock_r2_run.call_count == 1
            assert res1.metadata is None or not res1.metadata.get("cache_hit")

            # 2. Second invocation (cache hit)
            res2 = await r2_decompile(str(test_file), "main")
            assert res2.status == "success"
            # Invocations to r2 should still be 1 (meaning it was loaded from cache)
            assert mock_r2_run.call_count == 1
            assert res2.metadata.get("cache_hit") is True
            assert res2.data["pseudo_c"] == "int main() { return 0; }"

    @pytest.mark.asyncio
    async def test_decompilation_pagination_from_cache(
        self, mock_r2_run, mock_validate_file_path, patched_config
    ):
        """r2_decompile performs line windowing from full cached result on different offsets."""
        from reversecore_mcp.tools.radare2.r2ghidra_tools import r2_decompile

        workspace_dir = patched_config.workspace
        test_file = workspace_dir / "test_pagination.elf"
        test_file.write_bytes(b"dummy elf content pagination")
        mock_validate_file_path.return_value = test_file

        full_code = "line 1\nline 2\nline 3\nline 4\nline 5\n"
        mock_r2_run.return_value = (_resolved(full_code), len(full_code))

        with patch("reversecore_mcp.core.analysis_cache.get_redis_client", return_value=None):
            # 1. First invocation: page 1 (lines 0-2)
            res1 = await r2_decompile(str(test_file), "main", line_offset=0, max_lines=2)
            assert res1.status == "success"
            assert mock_r2_run.call_count == 1
            assert res1.data["pseudo_c"] == "line 1\nline 2"
            assert res1.data["summary"]["window_lines"] == "1-2"
            assert res1.data["total_lines"] == 5
            assert res1.data["has_more"] is True

            # 2. Second invocation: page 2 (lines 2-4) should slice from cached full code without calling r2 again
            res2 = await r2_decompile(str(test_file), "main", line_offset=2, max_lines=2)
            assert res2.status == "success"
            assert mock_r2_run.call_count == 1  # No additional r2 call
            assert res2.metadata.get("cache_hit") is True
            assert res2.data["pseudo_c"] == "line 3\nline 4"
            assert res2.data["summary"]["window_lines"] == "3-4"
            assert res2.data["total_lines"] == 5

            # 3. Third invocation: offset beyond total lines
            res3 = await r2_decompile(str(test_file), "main", line_offset=10, max_lines=2)
            assert res3.status == "success"
            assert res3.data["pseudo_c"] == ""
            assert res3.data["summary"]["window_lines"] == "0-0"


# ---------------------------------------------------------------------------
# r2_recover_structures tests
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestR2RecoverStructures:
    """Tests for r2_recover_structures tool."""

    @pytest.mark.asyncio
    async def test_parses_afvfj_json(self, mock_r2_run, mock_validate_file_path):
        """r2_recover_structures parses afvfj JSON correctly."""
        from reversecore_mcp.tools.radare2.r2ghidra_tools import r2_recover_structures

        mock_r2_run.return_value = (
            _resolved('[{"name":"local_10h","type":"int","delta":-16,"size":4}]\n[]\n[]\n'),
            200,
        )

        result = await r2_recover_structures("/workspace/test.elf", "main")

        assert result.status == "success"
        data = result.data
        assert isinstance(data["structures"], list)
        assert data["field_count"] >= 0

    @pytest.mark.asyncio
    async def test_empty_output_returns_empty_structures(
        self, mock_r2_run, mock_validate_file_path
    ):
        """r2_recover_structures returns empty list on empty r2 output."""
        from reversecore_mcp.tools.radare2.r2ghidra_tools import r2_recover_structures

        mock_r2_run.return_value = ("null\n", 10)

        result = await r2_recover_structures("/workspace/test.elf", "0x401000")

        assert result.status == "success"
        data = result.data
        assert data["structures"] == []

    @pytest.mark.asyncio
    async def test_recover_structures_caching(
        self, mock_r2_run, mock_validate_file_path, patched_config
    ):
        """r2_recover_structures uses the caching layer to avoid redundant analysis."""
        from reversecore_mcp.tools.radare2.r2ghidra_tools import r2_recover_structures

        workspace_dir = patched_config.workspace

        # Create a dummy binary file so sha256 calculation works
        test_file = workspace_dir / "test.elf"
        test_file.write_bytes(b"dummy elf content")
        mock_validate_file_path.return_value = test_file

        mock_r2_run.return_value = (
            _resolved('[{"name":"local_10h","type":"int","delta":-16,"size":4}]\n'),
            100,
        )

        with patch("reversecore_mcp.core.analysis_cache.get_redis_client", return_value=None):
            # 1. First invocation (cache miss)
            res1 = await r2_recover_structures(str(test_file), "main")
            assert res1.status == "success"
            assert mock_r2_run.call_count == 1
            assert res1.metadata is None or not res1.metadata.get("cache_hit")

            # 2. Second invocation (cache hit)
            res2 = await r2_recover_structures(str(test_file), "main")
            assert res2.status == "success"
            assert mock_r2_run.call_count == 1
            assert res2.metadata.get("cache_hit") is True


# ---------------------------------------------------------------------------
# r2_analyze_function tests
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestR2AnalyzeFunction:
    """Tests for r2_analyze_function tool."""

    @pytest.mark.asyncio
    async def test_success_returns_metadata(self, mock_r2_run, mock_validate_file_path):
        """r2_analyze_function returns structured function metadata."""
        from reversecore_mcp.tools.radare2.r2ghidra_tools import r2_analyze_function

        fn_json = (
            '[{"name":"main","offset":4198400,"size":120,"cc":5,'
            '"edges":10,"nbbs":4,"nlocals":3,"nargs":2,'
            '"signature":"int main(int argc, char **argv)","calltype":"cdecl"}]\n'
        )
        mock_r2_run.return_value = (_resolved(fn_json), 300)

        result = await r2_analyze_function("/workspace/test.elf", "main")

        assert result.status == "success"
        data = result.data
        assert data["name"] == "main"
        assert data["size"] == 120
        assert data["complexity"] == 5
        assert data["nargs"] == 2

    @pytest.mark.asyncio
    async def test_empty_afij_returns_error(self, mock_r2_run, mock_validate_file_path):
        """r2_analyze_function returns error when afij gives no data."""
        from reversecore_mcp.tools.radare2.r2ghidra_tools import r2_analyze_function

        mock_r2_run.return_value = ("", 0)

        result = await r2_analyze_function("/workspace/test.elf", "0xdeadbeef")

        assert result.status == "error"


# ---------------------------------------------------------------------------
# r2_get_call_graph tests
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestR2GetCallGraph:
    """Tests for r2_get_call_graph tool."""

    @pytest.mark.asyncio
    async def test_returns_nodes_and_edges(self, mock_r2_run, mock_validate_file_path):
        """r2_get_call_graph builds nodes and edges from the agCj records."""
        from reversecore_mcp.tools.radare2.r2ghidra_tools import (
            _GRAPH_MARKER,
            r2_get_call_graph,
        )

        mock_r2_run.return_value = (
            _resolved(
                '[{"name":"main","addr":4198400}]\n'
                f"{_GRAPH_MARKER}\n"
                '[{"name":"caller","size":8,"imports":["main"]},'
                '{"name":"main","size":8,"imports":["printf"]}]\n'
            ),
            400,
        )

        result = await r2_get_call_graph("/workspace/test.elf", "main", depth=2)

        assert result.status == "success"
        data = result.data
        assert data["nodes"] == ["caller", "main", "printf"]
        assert data["edges"] == [
            {"from": "main", "to": "printf"},
            {"from": "caller", "to": "main"},
        ]

    @pytest.mark.asyncio
    async def test_invalid_depth_returns_error(self, mock_validate_file_path):
        """r2_get_call_graph rejects depth out of range."""
        from reversecore_mcp.tools.radare2.r2ghidra_tools import r2_get_call_graph

        result = await r2_get_call_graph("/workspace/test.elf", "main", depth=99)

        assert result.status == "error"
        assert "depth" in result.message.lower()


# ---------------------------------------------------------------------------
# r2_simulate_patch tests
# ---------------------------------------------------------------------------


# The map listing radare2 prints ahead of the original bytes
_MAPPED = '[{"from": 4198400, "to": 4202495, "name": "fmap.LOAD0"}]\nRCMCP_MAPS\n'


@pytest.mark.unit
class TestR2SimulatePatch:
    """Tests for r2_simulate_patch tool."""

    @pytest.mark.asyncio
    async def test_invalid_hex_returns_error(self, mock_validate_file_path):
        """r2_simulate_patch rejects non-hex patch_bytes."""
        from reversecore_mcp.tools.radare2.r2ghidra_tools import r2_simulate_patch

        result = await r2_simulate_patch("/workspace/test.elf", "0x401000", "ZZZZ")

        assert result.status == "error"
        assert "hex" in result.message.lower()

    @pytest.mark.asyncio
    async def test_odd_length_hex_returns_error(self, mock_validate_file_path):
        """r2_simulate_patch rejects odd-length hex strings."""
        from reversecore_mcp.tools.radare2.r2ghidra_tools import r2_simulate_patch

        result = await r2_simulate_patch("/workspace/test.elf", "0x401000", "909")

        assert result.status == "error"

    @pytest.mark.asyncio
    async def test_success_with_nop_patch(
        self, mock_r2_run, mock_validate_file_path, patched_config
    ):
        """r2_simulate_patch succeeds with valid NOP patch and mocked r2."""

        from reversecore_mcp.tools.radare2.r2ghidra_tools import r2_simulate_patch

        mock_r2_run.return_value = (_MAPPED + "0x401000  90 90  nop; nop\n", 50)
        source = patched_config.workspace / "test.elf"
        source.write_bytes(b"test binary")
        mock_validate_file_path.return_value = source

        with patch("shutil.which", return_value="/usr/bin/r2"):
            with patch(
                "reversecore_mcp.tools.radare2.r2ghidra_tools.execute_subprocess_async",
                new_callable=AsyncMock,
                return_value=(
                    "0x401000  90 90  nop; nop\nint main() { return 0; }\n",
                    70,
                ),
            ) as mock_execute:
                result = await r2_simulate_patch("/workspace/test.elf", "0x401000", "9090")

        assert result.status == "success"
        data = result.data
        assert data["byte_count"] == 2
        assert "NOT modified" in data["note"]
        assert source.read_bytes() == b"test binary"
        mock_execute.assert_awaited_once()
        executed_command = mock_execute.await_args.args[0]
        assert executed_command[-1] != str(source)
        assert not Path(executed_command[-1]).exists()

    @pytest.mark.asyncio
    async def test_timeout_returns_timeout_error(
        self, mock_r2_run, mock_validate_file_path, patched_config
    ):
        """r2_simulate_patch reports the shared executor's timeout."""

        from reversecore_mcp.core.exceptions import ExecutionTimeoutError
        from reversecore_mcp.tools.radare2.r2ghidra_tools import r2_simulate_patch

        mock_r2_run.return_value = (_MAPPED + "0x401000  90 90  nop; nop\n", 50)
        source = patched_config.workspace / "test.elf"
        source.write_bytes(b"test binary")
        mock_validate_file_path.return_value = source

        with patch("shutil.which", return_value="/usr/bin/r2"):
            with patch(
                "reversecore_mcp.tools.radare2.r2ghidra_tools.execute_subprocess_async",
                new_callable=AsyncMock,
                side_effect=ExecutionTimeoutError(1),
            ) as mock_execute:
                result = await r2_simulate_patch(
                    "/workspace/test.elf", "0x401000", "9090", timeout=1
                )

        assert result.status == "error"
        assert result.error_code == "TIMEOUT"
        mock_execute.assert_awaited_once()
        assert source.read_bytes() == b"test binary"


# ---------------------------------------------------------------------------
# Ghidra Extension Integration tests (Issue #271)
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestGhidraExtensionIntegration:
    """Tests verifying GhidraExtensionPoint lifecycle hooks and headless scripts are wired into r2ghidra tools."""

    @pytest.fixture(autouse=True)
    def reset_registry(self):
        from reversecore_mcp.core.extension_registry import get_extension_registry

        reg = get_extension_registry()
        reg.reset()
        yield reg
        reg.reset()

    @pytest.mark.asyncio
    async def test_decompile_hook_transforms_returned_code(
        self, reset_registry, mock_r2_run, mock_validate_file_path
    ):
        """A registered Ghidra extension's on_after_decompile visibly transforms decompiled output."""
        from reversecore_mcp.core.extension import GhidraExtensionPoint
        from reversecore_mcp.tools.radare2.r2ghidra_tools import r2_decompile

        class TransformDecompileExt(GhidraExtensionPoint):
            name = "transform_decompile_ext"

            async def on_after_decompile(self, ctx, decompiled_code):
                return decompiled_code.replace("original_function", "transformed_function")

        reset_registry.register_ghidra(TransformDecompileExt())
        mock_r2_run.return_value = (
            _resolved("void original_function() {\n    return;\n}\n"),
            60,
        )

        result = await r2_decompile("/workspace/test.elf", "original_function")
        assert result.status == "success"
        assert "transformed_function" in result.data["pseudo_c"]
        assert "original_function" not in result.data["pseudo_c"]

    @pytest.mark.asyncio
    async def test_function_analysis_hook_enriches_result(
        self, reset_registry, mock_r2_run, mock_validate_file_path
    ):
        """A registered Ghidra extension's on_after_function_analysis enriches function metadata."""
        from reversecore_mcp.core.extension import GhidraExtensionPoint
        from reversecore_mcp.tools.radare2.r2ghidra_tools import r2_analyze_function

        class EnrichFunctionExt(GhidraExtensionPoint):
            name = "enrich_function_ext"

            async def on_after_function_analysis(self, ctx, functions):
                for f in functions:
                    f["analyst_tag"] = "SECURITY_CRITICAL"
                return functions

        reset_registry.register_ghidra(EnrichFunctionExt())
        mock_r2_run.return_value = (
            _resolved('{"name": "sym.crypto", "offset": 4096, "size": 64, "cc": 3}\n'),
            50,
        )

        result = await r2_analyze_function("/workspace/test.elf", "sym.crypto")
        assert result.status == "success"
        assert result.data["analyst_tag"] == "SECURITY_CRITICAL"
        assert result.data["name"] == "sym.crypto"

    @pytest.mark.asyncio
    async def test_headless_scripts_execute_once_per_target(
        self, reset_registry, mock_r2_run, mock_validate_file_path, tmp_path
    ):
        """Headless scripts requested by an extension execute once per target project."""
        from reversecore_mcp.core.extension import GhidraExtensionPoint
        from reversecore_mcp.tools.radare2.r2ghidra_tools import r2_decompile

        counter_file = tmp_path / "script_counter.txt"
        counter_file.write_text("0")

        script_file = tmp_path / "sample_headless.py"
        script_file.write_text(f"""
from pathlib import Path
c_path = Path({repr(str(counter_file))})
count = int(c_path.read_text()) + 1
c_path.write_text(str(count))
""")

        class HeadlessScriptExt(GhidraExtensionPoint):
            name = "headless_script_ext"

            def get_headless_scripts(self):
                return [str(script_file)]

        reset_registry.register_ghidra(HeadlessScriptExt())
        mock_r2_run.return_value = (_resolved("int main() { return 0; }\n"), 40)

        # First call triggers script execution
        res1 = await r2_decompile("/workspace/test.elf", "main")
        assert res1.status == "success"
        assert counter_file.read_text() == "1"

        # Second call for the same file should NOT re-execute the script
        res2 = await r2_decompile("/workspace/test.elf", "main")
        assert res2.status == "success"
        assert counter_file.read_text() == "1"

    @pytest.mark.asyncio
    async def test_extension_hook_failure_isolated(
        self, reset_registry, mock_r2_run, mock_validate_file_path
    ):
        """Exceptions in Ghidra extension hooks do not abort decompile or function analysis."""
        from reversecore_mcp.core.extension import GhidraExtensionPoint
        from reversecore_mcp.tools.radare2.r2ghidra_tools import (
            r2_analyze_function,
            r2_decompile,
        )

        class FailingExt(GhidraExtensionPoint):
            name = "failing_ext"

            async def on_after_decompile(self, ctx, decompiled_code):
                raise RuntimeError("Decompile hook crashed!")

            async def on_after_function_analysis(self, ctx, functions):
                raise RuntimeError("Function analysis hook crashed!")

        reset_registry.register_ghidra(FailingExt())
        mock_r2_run.return_value = (_resolved("int target() { return 1; }\n"), 30)

        decompile_res = await r2_decompile("/workspace/test.elf", "target")
        assert decompile_res.status == "success"
        assert "target" in decompile_res.data["pseudo_c"]

        mock_r2_run.return_value = (
            _resolved('{"name": "target", "offset": 100, "size": 10}\n'),
            40,
        )
        analysis_res = await r2_analyze_function("/workspace/test.elf", "target")
        assert analysis_res.status == "success"
        assert analysis_res.data["name"] == "target"
