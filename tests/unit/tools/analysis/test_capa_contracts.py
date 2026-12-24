"""Unit tests for capa_tools response contracts, format enums, and structured errors."""

from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from reversecore_mcp.core.result import ToolError, ToolSuccess
from reversecore_mcp.tools.analysis.capa_tools import (
    CapaOutputFormat,
    run_capa,
    run_capa_quick,
)


@pytest.mark.asyncio
async def test_run_capa_invalid_output_format():
    """Verify invalid output_format returns structured VALIDATION_ERROR."""
    result = await run_capa("/path/to/binary", output_format="unsupported_format")
    assert isinstance(result, ToolError)
    assert result.ok is False
    assert result.error_code == "VALIDATION_ERROR"
    assert result.error is not None
    assert result.error.retryable is False
    assert "summary" in result.error.recovery_hint


@contextmanager
def _fake_capa(tmp_path, rules, matches):
    """Stand in for the capa engine. autospec keeps every call true to the real API."""
    pytest.importorskip("capa")
    import capa.capabilities.common
    import capa.helpers
    import capa.loader
    import capa.rules
    import capa.rules.cache  # noqa: F401

    fake_bin = tmp_path / "sample.exe"
    fake_bin.write_bytes(b"\x90" * 100)
    module = "reversecore_mcp.tools.analysis.capa_tools"
    with (
        patch(f"{module}.validate_file_path", return_value=fake_bin),
        patch(f"{module}._rules_directory", return_value=tmp_path),
        patch("capa.helpers.get_auto_format", autospec=True, return_value="pe"),
        patch("capa.rules.get_rules", autospec=True, return_value=rules),
        patch("capa.loader.get_extractor", autospec=True),
        patch(
            "capa.capabilities.common.find_capabilities",
            autospec=True,
            return_value=SimpleNamespace(matches=matches),
        ),
    ):
        yield str(fake_bin)


@pytest.mark.asyncio
async def test_run_capa_detailed_format(tmp_path):
    """Verify detailed format includes match locations and rule metadata."""
    rule = MagicMock(
        meta={
            "namespace": "anti-analysis/anti-debugging",
            "description": "Check for debugger present",
            "scopes": {"static": "function"},
            "authors": ["flare-team"],
            "examples": ["sample.exe"],
        }
    )

    with _fake_capa(tmp_path, {"anti_dbg": rule}, {"anti_dbg": [(0x401000, None)]}) as sample:
        result = await run_capa(sample, output_format=CapaOutputFormat.DETAILED)

    assert isinstance(result, ToolSuccess), result
    assert result.ok is True
    assert len(result.data["capabilities"]) == 1
    cap = result.data["capabilities"][0]
    assert cap["name"] == "anti_dbg"
    assert cap["matches"] == ["0x401000"]
    assert cap["authors"] == ["flare-team"]
    assert cap["examples"] == ["sample.exe"]


@pytest.mark.asyncio
async def test_run_capa_quick_filtering(tmp_path):
    """Verify run_capa_quick returns only high-risk capabilities."""
    rules = {
        "bypass": MagicMock(meta={"namespace": "defense-evasion", "description": "Bypass AV"}),
        "read": MagicMock(meta={"namespace": "file-system", "description": "Read file"}),
    }
    matches = {"bypass": [(0x401000, None)], "read": [(0x402000, None)]}

    with _fake_capa(tmp_path, rules, matches) as sample:
        result = await run_capa_quick(sample)

    assert isinstance(result, ToolSuccess), result
    assert result.ok is True
    assert result.data["total_filtered"] == 1
    assert result.data["high_risk_capabilities"][0]["name"] == "bypass"
