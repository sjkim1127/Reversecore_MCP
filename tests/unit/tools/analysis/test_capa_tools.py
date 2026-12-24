"""Unit tests for capa_tools module."""

from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from reversecore_mcp.core.result import ToolError, ToolSuccess, failure, success


def _rule(**meta):
    return MagicMock(meta=meta)


@contextmanager
def _fake_capa(
    rules_dir, rules=None, matches=None, rules_error=None, extractor_error=None, analysis_error=None
):
    """Stand in for the capa engine. autospec keeps every call true to the real API."""
    pytest.importorskip("capa")
    import capa.capabilities.common
    import capa.helpers
    import capa.loader
    import capa.rules
    import capa.rules.cache  # noqa: F401

    module = "reversecore_mcp.tools.analysis.capa_tools"
    with (
        patch(f"{module}.validate_file_path", return_value="/mock/bin"),
        patch(f"{module}._rules_directory", return_value=rules_dir),
        patch("capa.helpers.get_auto_format", autospec=True, return_value="pe"),
        patch("capa.rules.get_rules", autospec=True) as get_rules,
        patch("capa.loader.get_extractor", autospec=True) as get_extractor,
        patch("capa.capabilities.common.find_capabilities", autospec=True) as find,
    ):
        get_rules.return_value = rules or {}
        get_rules.side_effect = rules_error
        get_extractor.side_effect = extractor_error
        find.return_value = SimpleNamespace(matches=matches or {})
        find.side_effect = analysis_error
        yield


class TestCapaAvailability:
    """Tests for CAPA availability check."""

    def test_is_capa_available_returns_bool(self):
        """Test that _is_capa_available returns a boolean."""
        from reversecore_mcp.tools.analysis.capa_tools import _is_capa_available

        result = _is_capa_available()
        assert isinstance(result, bool)

    def test_is_capa_available_true(self):
        """Test _is_capa_available when capa is available."""
        import sys

        # Mocking sys.modules to simulate presence of capa
        with patch.dict(sys.modules, {"capa": patch}):
            from reversecore_mcp.tools.analysis.capa_tools import _is_capa_available

            assert _is_capa_available() is True

    def test_is_capa_available_false(self):
        """Test _is_capa_available when capa is not available."""
        import sys

        # Mocking sys.modules to simulate absence of capa
        with patch.dict(sys.modules, {"capa": None}):
            from reversecore_mcp.tools.analysis.capa_tools import _is_capa_available

            assert _is_capa_available() is False


class TestRunCapa:
    """Tests for run_capa tool."""

    @pytest.mark.asyncio
    async def test_run_capa_not_installed(self):
        """Test when CAPA is not installed."""
        from reversecore_mcp.tools.analysis.capa_tools import run_capa

        with patch(
            "reversecore_mcp.tools.analysis.capa_tools._is_capa_available",
            return_value=False,
        ):
            with patch(
                "reversecore_mcp.tools.analysis.capa_tools.validate_file_path",
                return_value="/path/to/file.exe",
            ):
                result = await run_capa("/path/to/file.exe")
                assert isinstance(result, ToolError)
                assert "not installed" in result.message.lower()

    @pytest.mark.asyncio
    async def test_run_capa_success(self, tmp_path):
        """Test the successful CAPA analysis path against the real capa signatures."""
        from reversecore_mcp.tools.analysis.capa_tools import run_capa

        rules = {
            # High-risk namespace, MITRE ATT&CK technique and MBC technique
            "rule1": _rule(
                namespace="defense-evasion/obfuscation",
                description="Obfuscated code",
                scopes={"static": "basic block"},
                **{"att&ck": ["T1027"], "mbc": ["B0002"]},
            ),
            # Duplicate MITRE ATT&CK technique to verify deduplication
            "rule2": _rule(
                namespace="persistence/registry",
                description="Registry Run Key",
                scopes={"static": "function"},
                **{"att&ck": ["T1027"], "mbc": ["B0003"]},
            ),
            # Not high-risk, no att&ck or mbc metadata
            "rule3": _rule(
                namespace="file-system",
                description="Check file exists",
                scopes={"static": "function"},
            ),
        }
        matches = {
            "rule1": [(0x401000, None)],
            "rule2": [(0x401000, None), (0x402000, None)],
            "rule3": [(0x403000, None)],
        }

        with _fake_capa(tmp_path, rules=rules, matches=matches):
            result = await run_capa("/mock/bin")

        assert isinstance(result, ToolSuccess), result
        data = result.data
        assert len(data["capabilities"]) == 3

        # Verify MITRE ATT&CK mapping and deduplication
        assert data["mitre_attack"] == ["T1027"]

        # Verify MBC mapping
        assert sorted(data["mbc"]) == ["B0002", "B0003"]

        # defense-evasion and persistence are high-risk
        assert result.metadata["high_risk_count"] == 2
        assert result.metadata["mitre_count"] == 1
        assert "2 high-risk" in result.metadata["message"]

        caps_by_name = {cap["name"]: cap for cap in data["capabilities"]}
        assert caps_by_name["rule1"]["match_count"] == 1
        assert caps_by_name["rule1"]["namespace"] == "defense-evasion/obfuscation"
        assert caps_by_name["rule1"]["scope"] == "basic block"
        assert caps_by_name["rule2"]["match_count"] == 2
        assert caps_by_name["rule2"]["namespace"] == "persistence/registry"
        assert caps_by_name["rule3"]["description"] == "Check file exists"
        assert caps_by_name["rule3"]["scope"] == "function"

    @pytest.mark.asyncio
    async def test_run_capa_limitation_rule_is_reported_not_listed(self, tmp_path):
        """A file-limitation rule (e.g. packed sample) must warn that results are incomplete."""
        from reversecore_mcp.tools.analysis.capa_tools import run_capa

        rules = {"packed sample": _rule(namespace="internal/limitation/static")}

        with _fake_capa(tmp_path, rules=rules, matches={"packed sample": [(0, None)]}):
            result = await run_capa("/mock/bin")

        assert result.data["capabilities"] == []
        assert any(
            "packed sample" in note for note in result.data["scan_diagnostics"]["limitations"]
        )

    @pytest.mark.asyncio
    async def test_run_capa_rules_load_failed(self, tmp_path):
        """Test failure when get_rules raises an exception."""
        from reversecore_mcp.tools.analysis.capa_tools import run_capa

        error = Exception("Rules database not found or corrupted")
        with _fake_capa(tmp_path, rules_error=error):
            result = await run_capa("/mock/bin")

        assert isinstance(result, ToolError)
        assert result.error_code == "CAPA_RULES_LOAD_FAILED"
        assert "Rules database not found or corrupted" in result.message

    @pytest.mark.asyncio
    async def test_run_capa_file_load_failed(self, tmp_path):
        """Test failure when get_extractor raises an exception."""
        from reversecore_mcp.tools.analysis.capa_tools import run_capa

        with _fake_capa(tmp_path, extractor_error=Exception("Invalid binary format")):
            result = await run_capa("/mock/bin")

        assert isinstance(result, ToolError)
        assert result.error_code == "CAPA_LOAD_FILE_FAILED"
        assert "Invalid binary format" in result.message

    @pytest.mark.asyncio
    async def test_run_capa_general_exception(self, tmp_path):
        """Test general exception handling (find_capabilities raises unexpectedly)."""
        from reversecore_mcp.tools.analysis.capa_tools import run_capa

        error = RuntimeError("Fatal hardware memory fault")
        with _fake_capa(tmp_path, analysis_error=error):
            result = await run_capa("/mock/bin")

        assert isinstance(result, ToolError)
        assert result.error_code == "CAPA_ANALYSIS_FAILED"
        assert "Fatal hardware memory fault" in result.message


class TestRunCapaQuick:
    """Tests for run_capa_quick tool."""

    @pytest.mark.asyncio
    async def test_run_capa_quick_filters_high_risk(self):
        """Test that quick scan filters to high-risk capabilities."""
        from reversecore_mcp.tools.analysis.capa_tools import run_capa_quick

        mock_result = success(
            data={
                "capabilities": [
                    {"name": "encrypt data", "namespace": "defense-evasion"},
                    {"name": "delete file", "namespace": "impact"},
                    {
                        "name": "read file size",
                        "namespace": "file-system",
                    },  # Not high-risk
                ],
                "mitre_attack": ["T1486"],
            },
            message="test",
        )

        with patch(
            "reversecore_mcp.tools.analysis.capa_tools.run_capa",
            return_value=mock_result,
        ):
            result = await run_capa_quick("/path/to/file.exe")
            assert isinstance(result, ToolSuccess)
            # Should have filtered out non-high-risk
            assert len(result.data["high_risk_capabilities"]) == 2

    @pytest.mark.asyncio
    async def test_run_capa_quick_propagates_error(self):
        """Test that errors from run_capa are propagated."""
        from reversecore_mcp.tools.analysis.capa_tools import run_capa_quick

        mock_result = failure(
            error_code="CAPA_ERROR",
            message="CAPA analysis failed",
        )

        with patch(
            "reversecore_mcp.tools.analysis.capa_tools.run_capa",
            return_value=mock_result,
        ):
            result = await run_capa_quick("/path/to/file.exe")
            assert isinstance(result, ToolError)


class TestHighRiskNamespaces:
    """Tests for high-risk namespace filtering."""

    @pytest.mark.asyncio
    async def test_anti_analysis_is_high_risk(self):
        """Test that anti-analysis is marked as high risk."""
        from reversecore_mcp.tools.analysis.capa_tools import run_capa_quick

        mock_result = success(
            data={
                "capabilities": [
                    {
                        "name": "detect debugger",
                        "namespace": "anti-analysis/anti-debugging",
                    },
                ],
                "mitre_attack": [],
            },
            message="test",
        )

        with patch(
            "reversecore_mcp.tools.analysis.capa_tools.run_capa",
            return_value=mock_result,
        ):
            result = await run_capa_quick("/path/to/file.exe")
            assert isinstance(result, ToolSuccess)
            assert len(result.data["high_risk_capabilities"]) == 1

    @pytest.mark.asyncio
    async def test_persistence_is_high_risk(self):
        """Test that persistence is marked as high risk."""
        from reversecore_mcp.tools.analysis.capa_tools import run_capa_quick

        mock_result = success(
            data={
                "capabilities": [
                    {"name": "create service", "namespace": "persistence/service"},
                ],
                "mitre_attack": [],
            },
            message="test",
        )

        with patch(
            "reversecore_mcp.tools.analysis.capa_tools.run_capa",
            return_value=mock_result,
        ):
            result = await run_capa_quick("/path/to/file.exe")
            assert isinstance(result, ToolSuccess)
            assert len(result.data["high_risk_capabilities"]) == 1
