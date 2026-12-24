"""Unit tests for run_fuzzing_campaign tool."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import patch

import pytest

from reversecore_mcp.tools.analysis.fuzzing_campaign import (
    _afl_available,
    _collect_crashes,
    _crash_signature,
    _triage_crashes,
    _validate_afl_extra_args,
    run_fuzzing_campaign,
)


def _configure_seed_campaign(monkeypatch, workspace_dir, config):
    """Use real workspace validation while replacing external AFL execution."""
    from reversecore_mcp.tools.analysis import fuzzing_campaign

    monkeypatch.setattr(fuzzing_campaign, "get_config", lambda: config)
    monkeypatch.setattr(fuzzing_campaign, "_afl_available", lambda: True)
    captured = {"afl_called": False}

    async def fake_run_afl(**kwargs):
        captured["afl_called"] = True
        captured["seeds"] = {path.name: path.read_bytes() for path in kwargs["seed_dir"].iterdir()}
        return 0, ""

    monkeypatch.setattr(fuzzing_campaign, "_run_afl", fake_run_afl)
    binary = workspace_dir / "target"
    binary.write_bytes(b"\x7fELF")
    binary.chmod(0o755)
    return binary, captured


class TestCrashSignature:
    """Tests for _crash_signature helper."""

    def test_returns_hex_string(self, tmp_path):
        crash = tmp_path / "crash1"
        crash.write_bytes(b"AAAA" * 10)
        sig = _crash_signature(crash)
        assert isinstance(sig, str)
        assert len(sig) == 64  # SHA256 full hex digest
        assert all(c in "0123456789abcdef" for c in sig)

    def test_different_contents_differ(self, tmp_path):
        c1 = tmp_path / "c1"
        c1.write_bytes(b"A" * 50)
        c2 = tmp_path / "c2"
        c2.write_bytes(b"B" * 50)
        assert _crash_signature(c1) != _crash_signature(c2)

    def test_same_contents_same_sig(self, tmp_path):
        c1 = tmp_path / "c1"
        c1.write_bytes(b"PAYLOAD")
        c2 = tmp_path / "c2"
        c2.write_bytes(b"PAYLOAD")
        assert _crash_signature(c1) == _crash_signature(c2)

    def test_identical_prefix_different_suffix_differ(self, tmp_path):
        """Files sharing identical first 4096 bytes but different suffixes must have distinct signatures."""
        prefix = b"P" * 4096
        c1 = tmp_path / "crash_prefix_1"
        c1.write_bytes(prefix + b"SUFFIX_ONE")
        c2 = tmp_path / "crash_prefix_2"
        c2.write_bytes(prefix + b"SUFFIX_TWO")

        sig1 = _crash_signature(c1)
        sig2 = _crash_signature(c2)
        assert sig1 != sig2

    def test_streaming_chunk_size(self, tmp_path):
        """Streaming hash with smaller chunk_size behaves identically to default."""
        crash = tmp_path / "large_payload"
        crash.write_bytes(b"DATA" * 5000)
        sig_default = _crash_signature(crash)
        sig_small_chunk = _crash_signature(crash, chunk_size=128)
        assert sig_default == sig_small_chunk

    @pytest.mark.parametrize("arg", ["-o=/tmp/out", "-i", "-f", "--output=/tmp/out", "--"])
    def test_rejects_path_redirecting_afl_options(self, arg):
        with pytest.raises(ValueError):
            _validate_afl_extra_args([arg])

    def test_missing_file_returns_name(self, tmp_path):
        ghost = tmp_path / "ghost_crash"
        # File doesn't exist
        sig = _crash_signature(ghost)
        assert "ghost_crash" in sig


class TestCollectCrashes:
    """Tests for _collect_crashes helper."""

    def test_returns_empty_for_nonexistent(self, tmp_path):
        assert _collect_crashes(tmp_path) == []

    def test_collects_from_default_crashes_dir(self, tmp_path):
        crashes_dir = tmp_path / "crashes"
        crashes_dir.mkdir()
        # Create 3 unique crash files
        (crashes_dir / "crash1").write_bytes(b"A" * 100)
        (crashes_dir / "crash2").write_bytes(b"B" * 100)
        (crashes_dir / "crash3").write_bytes(b"C" * 100)
        # README should be ignored
        (crashes_dir / "README.txt").write_text("AFL++ crashes")

        result = _collect_crashes(tmp_path)
        assert len(result) == 3
        assert all(f.name != "README.txt" for f in result)

    def test_collects_from_afl_default_subdir(self, tmp_path):
        crashes_dir = tmp_path / "default" / "crashes"
        crashes_dir.mkdir(parents=True)
        for i in range(5):
            (crashes_dir / f"id:00000{i}").write_bytes(bytes([i]) * 20)

        result = _collect_crashes(tmp_path)
        assert len(result) == 5

    def test_deduplicates_by_content(self, tmp_path):
        crashes_dir = tmp_path / "crashes"
        crashes_dir.mkdir()
        # Two files with same content = 1 unique
        (crashes_dir / "crash1").write_bytes(b"DUPLICATE")
        (crashes_dir / "crash2").write_bytes(b"DUPLICATE")
        (crashes_dir / "crash3").write_bytes(b"UNIQUE")

        result = _collect_crashes(tmp_path)
        assert len(result) == 2  # 2 unique content

    def test_respects_max_crashes(self, tmp_path):
        crashes_dir = tmp_path / "crashes"
        crashes_dir.mkdir()
        for i in range(20):
            (crashes_dir / f"crash{i:02d}").write_bytes(bytes([i]) * 10)

        result = _collect_crashes(tmp_path, max_crashes=5)
        assert len(result) == 5

    def test_collects_crashes_with_identical_prefix_and_different_suffix(self, tmp_path):
        """Crash files with identical first 4096 bytes and different suffixes must both be preserved."""
        crashes_dir = tmp_path / "crashes"
        crashes_dir.mkdir()
        prefix = b"\x90" * 4096
        (crashes_dir / "crash_a").write_bytes(prefix + b"\xcc\xcc")
        (crashes_dir / "crash_b").write_bytes(prefix + b"\x90\x90")

        result = _collect_crashes(tmp_path)
        assert len(result) == 2
        names = {p.name for p in result}
        assert names == {"crash_a", "crash_b"}


class TestTriageCrashes:
    """Tests for normalizing the real triage_crash result contract."""

    @pytest.mark.asyncio
    async def test_normalizes_nested_assessment_and_faulting_address(self, tmp_path):
        from reversecore_mcp.core.result import success

        binary = tmp_path / "target"
        binary.write_bytes(b"ELF")
        crash_file = tmp_path / "crash"
        crash_file.write_bytes(b"AAAA")
        triage_data = {
            "crashed": True,
            "signal": "SIGSEGV",
            "faulting_address": "0x41414141",
            "exploitability": {
                "status": "CRITICAL",
                "description": "Instruction pointer controlled by payload",
                "tags": ["pc_control"],
            },
            "backtrace": ["#0 target"],
        }

        with patch(
            "reversecore_mcp.tools.analysis.crash_triage.triage_crash",
            return_value=success(triage_data),
        ):
            results = await _triage_crashes(
                binary_path=binary,
                crash_files=[crash_file],
                use_stdin=True,
                triage_timeout=5,
                ctx=None,
            )

        assert results[0]["exploitability"] == "CONFIRMED"
        assert results[0]["exploitability_score"] == 100
        assert results[0]["is_exploitable"] is True
        assert results[0]["crash_address"] == "0x41414141"
        assert results[0]["triage_details"] == triage_data


class TestAflAvailable:
    """Tests for _afl_available."""

    def test_returns_bool(self):
        result = _afl_available()
        assert isinstance(result, bool)


class TestRunFuzzingCampaign:
    """Tests for run_fuzzing_campaign MCP tool."""

    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign.validate_file_path")
    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign._afl_available")
    def test_fails_when_afl_not_available(self, mock_afl, mock_validate, tmp_path):
        mock_afl.return_value = False
        binary = tmp_path / "vuln"
        binary.write_bytes(b"ELF")
        mock_validate.return_value = binary

        result = asyncio.run(run_fuzzing_campaign(str(binary)))
        assert result.status == "error"
        assert "DEPENDENCY_ERROR" in str(result) or "error" in result.status

    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign.validate_file_path")
    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign._afl_available")
    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign._run_afl")
    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign._triage_crashes")
    def test_success_no_crashes(
        self, mock_triage, mock_afl_run, mock_avail, mock_validate, tmp_path
    ):
        """When AFL finds no crashes, should return success with 0 crashes."""

        binary = tmp_path / "vuln"
        binary.write_bytes(b"\x7fELF")
        binary.chmod(0o755)
        mock_validate.return_value = binary
        mock_avail.return_value = True
        # AFL runs, returns success, no crashes
        mock_afl_run.return_value = (0, "AFL finished")
        mock_triage.return_value = []

        result = asyncio.run(run_fuzzing_campaign(str(binary), timeout_seconds=1))
        assert result.status == "success"
        assert result.data["unique_crashes"] == 0
        assert result.data["exploitable_count"] == 0

    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign.validate_file_path")
    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign._afl_available")
    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign._run_afl")
    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign._triage_crashes")
    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign._collect_crashes")
    def test_success_with_exploitable_crashes(
        self,
        mock_collect,
        mock_triage,
        mock_afl_run,
        mock_avail,
        mock_validate,
        tmp_path,
    ):
        """When crashes are found and exploitable, report should reflect them."""
        binary = tmp_path / "vuln"
        binary.write_bytes(b"\x7fELF")
        binary.chmod(0o755)
        mock_validate.return_value = binary
        mock_avail.return_value = True
        mock_afl_run.return_value = (0, "")

        crash_file = tmp_path / "crash1"
        crash_file.write_bytes(b"AAAA" * 50)
        mock_collect.return_value = [crash_file]

        mock_triage.return_value = [
            {
                "crash_file": "crash1",
                "crash_signature": "abc123",
                "exploitability": "CONFIRMED",
                "exploitability_score": 100,
                "signal": "SIGSEGV",
                "crash_address": "0x41414141",
                "backtrace": [],
                "is_exploitable": True,
            }
        ]

        result = asyncio.run(run_fuzzing_campaign(str(binary), timeout_seconds=1))
        assert result.status == "success"
        assert result.data["exploitable_count"] == 1
        assert result.data["confirmed_exploitable"] == 1
        top = result.data["top_crash"]
        assert top["exploitability"] == "CONFIRMED"

    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign.validate_file_path")
    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign._afl_available")
    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign._run_afl")
    def test_afl_launch_error(self, mock_afl_run, mock_avail, mock_validate, tmp_path):
        """If afl-fuzz cannot be launched, return error."""
        binary = tmp_path / "vuln"
        binary.write_bytes(b"\x7fELF")
        binary.chmod(0o755)
        mock_validate.return_value = binary
        mock_avail.return_value = True
        mock_afl_run.return_value = (-1, "afl-fuzz not found in PATH")

        result = asyncio.run(run_fuzzing_campaign(str(binary), timeout_seconds=1))
        assert result.status == "error"

    @pytest.mark.asyncio
    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign.validate_file_path")
    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign._afl_available")
    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign._run_afl")
    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign._triage_crashes")
    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign._collect_crashes")
    async def test_next_steps_populated(
        self,
        mock_collect,
        mock_triage,
        mock_afl_run,
        mock_avail,
        mock_validate,
        tmp_path,
    ):
        binary = tmp_path / "vuln"
        binary.write_bytes(b"\x7fELF")
        binary.chmod(0o755)
        mock_validate.return_value = binary
        mock_avail.return_value = True
        mock_afl_run.return_value = (0, "")
        mock_collect.return_value = []
        mock_triage.return_value = []

        result = await run_fuzzing_campaign(str(binary), timeout_seconds=1)
        assert result.status == "success"
        assert isinstance(result.data["next_steps"], list)
        assert len(result.data["next_steps"]) > 0

    @pytest.mark.asyncio
    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign.validate_file_path")
    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign._afl_available")
    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign._run_afl")
    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign._triage_crashes")
    @patch("reversecore_mcp.tools.analysis.fuzzing_campaign._collect_crashes")
    @patch("reversecore_mcp.tools.analysis.fuzz_tools.generate_fuzzing_harness")
    async def test_automatic_harness_generation(
        self,
        mock_gen_harness,
        mock_collect,
        mock_triage,
        mock_afl_run,
        mock_avail,
        mock_validate,
        tmp_path,
    ):
        """A generated harness is returned for completion instead of being fuzzed unfinished."""
        binary = tmp_path / "vuln"
        binary.write_bytes(b"\x7fELF")
        binary.chmod(0o755)

        # Mock successful binary validation
        mock_validate.side_effect = lambda x: Path(x)
        mock_avail.return_value = True
        mock_afl_run.return_value = (0, "")
        mock_collect.return_value = []
        mock_triage.return_value = []

        # Mock successful harness generation
        harness_path = tmp_path / "fuzz_vuln.py"
        harness_path.write_text("dummy")

        from reversecore_mcp.core.result import success

        mock_gen_harness.return_value = success(
            {"harness_code": "dummy", "saved_path": str(harness_path)}
        )

        result = await run_fuzzing_campaign(
            str(binary), timeout_seconds=1, target_function_or_addr="0x401000"
        )

        if result.status == "error":
            print(f"FAILED WITH: {result.message}")
        assert result.status == "success"
        mock_gen_harness.assert_called_once()
        kwargs = mock_gen_harness.call_args.kwargs
        assert kwargs["target_function_or_addr"] == "0x401000"
        assert kwargs["save_to_workspace"] is True
        assert result.data["campaign_status"] == "NOT_RUN"
        mock_afl_run.assert_not_called()

    @pytest.mark.asyncio
    async def test_accepts_seed_corpus_directory(
        self,
        workspace_dir,
        patched_workspace_config,
        patched_config,
        monkeypatch,
    ):
        binary, captured = _configure_seed_campaign(monkeypatch, workspace_dir, patched_config)
        seed_dir = workspace_dir / "seeds"
        seed_dir.mkdir()
        (seed_dir / "empty-input").write_bytes(b"")
        (seed_dir / "sample").write_bytes(b"seed data")

        result = await run_fuzzing_campaign(str(binary), seed_corpus=str(seed_dir))

        assert result.status == "success"
        assert captured["afl_called"] is True
        assert captured["seeds"] == {"empty-input": b"", "sample": b"seed data"}

    @pytest.mark.asyncio
    async def test_still_accepts_single_seed_file(
        self,
        workspace_dir,
        patched_workspace_config,
        patched_config,
        monkeypatch,
    ):
        binary, captured = _configure_seed_campaign(monkeypatch, workspace_dir, patched_config)
        seed_file = workspace_dir / "seed"
        seed_file.write_bytes(b"single seed")

        result = await run_fuzzing_campaign(str(binary), seed_corpus=str(seed_file))

        assert result.status == "success"
        assert captured["seeds"] == {"seed": b"single seed"}

    @pytest.mark.asyncio
    async def test_rejects_empty_seed_corpus_directory(
        self,
        workspace_dir,
        patched_workspace_config,
        patched_config,
        monkeypatch,
    ):
        binary, captured = _configure_seed_campaign(monkeypatch, workspace_dir, patched_config)
        seed_dir = workspace_dir / "empty-seeds"
        seed_dir.mkdir()

        result = await run_fuzzing_campaign(str(binary), seed_corpus=str(seed_dir))

        assert result.status == "error"
        assert result.error_code == "EMPTY_SEED_CORPUS"
        assert captured["afl_called"] is False

    @pytest.mark.asyncio
    async def test_rejects_seed_corpus_outside_workspace(
        self,
        workspace_dir,
        patched_workspace_config,
        patched_config,
        monkeypatch,
    ):
        binary, captured = _configure_seed_campaign(monkeypatch, workspace_dir, patched_config)
        outside_dir = workspace_dir.parent / "outside-seeds"
        outside_dir.mkdir()
        (outside_dir / "seed").write_bytes(b"outside")

        result = await run_fuzzing_campaign(
            str(binary), seed_corpus=str(workspace_dir / ".." / outside_dir.name)
        )

        assert result.status == "error"
        assert result.error_code == "VALIDATION_ERROR"
        assert captured["afl_called"] is False

    @pytest.mark.asyncio
    async def test_rejects_seed_corpus_directory_symlink_outside_workspace(
        self,
        workspace_dir,
        patched_workspace_config,
        patched_config,
        monkeypatch,
    ):
        binary, captured = _configure_seed_campaign(monkeypatch, workspace_dir, patched_config)
        outside_dir = workspace_dir.parent / "outside-seeds"
        outside_dir.mkdir()
        (outside_dir / "seed").write_bytes(b"outside")
        linked_dir = workspace_dir / "linked-seeds"
        try:
            linked_dir.symlink_to(outside_dir, target_is_directory=True)
        except (NotImplementedError, OSError) as exc:
            pytest.skip(f"directory symlinks are unavailable: {exc}")

        result = await run_fuzzing_campaign(str(binary), seed_corpus=str(linked_dir))

        assert result.status == "error"
        assert result.error_code == "VALIDATION_ERROR"
        assert captured["afl_called"] is False
