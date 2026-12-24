"""Regression tests for release-audit defects E1-E6 and E12-E14.

Tests that need radare2, radiff2 or a C compiler skip when the tool is missing.
No compiled sample is ever executed: binaries are only parsed and emulated.
"""

from __future__ import annotations

import ast
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from reversecore_mcp.core.result import success

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_SOURCE = """
__attribute__((noinline)) int other(int x) { return x * 3 + 1; }
__attribute__((noinline)) int lim(int x) { if (x < LIMIT) return x + 1; return 0; }
__attribute__((noinline)) int copy(char *d, const char *s) {
    int i = 0;
    while (s[i] BOUND) { d[i] = s[i]; i++; }
    d[i] = 0;
    return i;
}
__attribute__((noinline)) int spin(volatile int x) { while (x) { } return x; }
void _start(void) {
    char buf[16];
    volatile int v = 2;
    const char *volatile p = "abcdefgh";
    volatile int sink = other(v) + lim(v) + copy(buf, p) + spin(v - 2);
    (void)sink;
    for (;;) { }
}
"""


def _require(*tools: str) -> None:
    for tool in tools:
        if not shutil.which(tool):
            pytest.skip(f"{tool} is not installed")


def _elf_compiler() -> list[str]:
    """Return a command that produces freestanding x86-64 ELF executables."""
    is_x86_linux = sys.platform.startswith("linux") and platform.machine() in ("x86_64", "AMD64")
    if is_x86_linux and shutil.which("gcc"):
        return ["gcc"]
    if shutil.which("zig"):
        return ["zig", "cc", "-target", "x86_64-linux-gnu"]
    if shutil.which("clang") and shutil.which("ld.lld"):
        return ["clang", "--target=x86_64-linux-gnu", "-fuse-ld=lld"]
    pytest.skip("no compiler can produce x86-64 ELF binaries")


def _build_elf(path: Path, limit: int = 64, bound: str = "") -> Path:
    source = path.with_name(path.name + ".c")
    source.write_text(_SOURCE)
    subprocess.run(
        [
            *_elf_compiler(),
            "-nostdlib",
            "-static",
            "-O1",
            "-fno-inline",
            "-fno-builtin",
            "-ffreestanding",
            "-fno-stack-protector",
            f"-DLIMIT={limit}",
            f"-DBOUND={bound}",
            "-o",
            str(path),
            str(source),
        ],
        check=True,
        capture_output=True,
        timeout=120,
    )
    return path


@pytest.fixture
def elf(workspace_dir, patched_workspace_config) -> Path:
    _require("r2")
    return _build_elf(workspace_dir / "sample.elf")


_FAKE_AFL = """#!{python}
import pathlib
import sys

args = sys.argv[1:]
pathlib.Path({log!r}).write_text(repr(args))
out = pathlib.Path(args[args.index("-o") + 1])
mode = {mode!r}
if mode == "no_stats":
    sys.exit(0)
if mode in ("ok", "abort_with_crash"):
    (out / "default" / "crashes").mkdir(parents=True, exist_ok=True)
    (out / "default" / "fuzzer_stats").write_text("execs_done : 100\\n")
if mode == "abort_with_crash":
    (out / "default" / "crashes" / "id:000000").write_bytes(b"AAAA")
if mode.startswith("abort"):
    print("[-] PROGRAM ABORT : No instrumentation detected")
    sys.exit(1)
"""


@pytest.fixture
def fake_afl(tmp_path, workspace_dir, patched_workspace_config, config, monkeypatch):
    """Put an inert afl-fuzz stand-in on PATH; it records argv and fuzzes nothing."""
    from reversecore_mcp.tools.analysis import fuzzing_campaign

    bin_dir = tmp_path / "fake-bin"
    bin_dir.mkdir()
    log = tmp_path / "afl-argv.log"
    target = workspace_dir / "target"
    target.write_bytes(b"\x7fELF")
    target.chmod(0o755)
    monkeypatch.setattr(fuzzing_campaign, "get_config", lambda: config)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")

    def install(mode: str = "ok") -> None:
        script = bin_dir / "afl-fuzz"
        script.write_text(_FAKE_AFL.format(python=sys.executable, log=str(log), mode=mode))
        script.chmod(0o755)

    install()

    class FakeAfl:
        def __init__(self) -> None:
            self.target = target
            self.install = install

        @property
        def argv(self) -> list[str] | None:
            return ast.literal_eval(log.read_text()) if log.exists() else None

        def target_argv(self) -> list[str]:
            argv = self.argv
            assert argv is not None, "afl-fuzz was not executed"
            return argv[argv.index("--") + 1 :]

    return FakeAfl()


async def _campaign(fake, **kwargs):
    from reversecore_mcp.tools.analysis.fuzzing_campaign import run_fuzzing_campaign

    return await run_fuzzing_campaign(str(fake.target), timeout_seconds=30, **kwargs)


# ---------------------------------------------------------------------------
# E1: afl_extra_args must not be able to replace the fuzz target
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "extra_args",
    [
        "-n /bin/sh -c id>pwned",
        "/bin/sh",
        "-D /bin/sh",
        "-I /bin/true",
        "-x /etc/passwd",
        "-F /tmp",
        "-c /bin/sh",
        "-e ../../x",
        "-Dffoo",
        "-M main",
        "-p",
        "-p /bin/sh",
    ],
)
async def test_e1_rejects_args_that_are_not_allow_listed(fake_afl, extra_args):
    result = await _campaign(fake_afl, afl_extra_args=extra_args)

    assert result.status == "error"
    assert result.error_code in ("INVALID_PARAMETER", "VALIDATION_ERROR")
    assert fake_afl.argv is None, "afl-fuzz must not run with a rejected argument"


@pytest.mark.asyncio
async def test_e1_allowed_flags_reach_afl_before_the_target(fake_afl):
    result = await _campaign(
        fake_afl, afl_extra_args="-D -pexploit -L -1 -c 0 -a binary -V 10", use_stdin=False
    )

    assert result.status == "success", result.message
    argv = fake_afl.argv
    options = argv[: argv.index("--")]
    for expected in (["-D"], ["-p", "exploit"], ["-L", "-1"], ["-c", "0"], ["-a", "binary"]):
        start = options.index(expected[0])
        assert options[start : start + len(expected)] == expected
    assert fake_afl.target_argv() == [str(fake_afl.target), "@@"]


@pytest.mark.asyncio
async def test_e1_user_timeout_replaces_the_managed_one(fake_afl):
    result = await _campaign(fake_afl, afl_extra_args="-t 1000+")

    assert result.status == "success", result.message
    argv = fake_afl.argv
    assert argv.count("-t") == 1
    assert argv[argv.index("-t") + 1] == "1000+"


@pytest.mark.asyncio
async def test_e1_dictionary_must_be_inside_the_workspace(fake_afl, workspace_dir):
    dictionary = workspace_dir / "words.dict"
    dictionary.write_text('kw="abc"\n')

    result = await _campaign(fake_afl, afl_extra_args=f"-x {dictionary}")

    assert result.status == "success", result.message
    argv = fake_afl.argv
    assert argv[argv.index("-x") + 1] == str(dictionary.resolve())


# ---------------------------------------------------------------------------
# E5: an AFL++ run that did not fuzz must not look like a clean campaign
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_e5_startup_abort_is_an_error(fake_afl):
    fake_afl.install("abort")

    result = await _campaign(fake_afl)

    assert result.status == "error"
    assert result.error_code == "AFL_LAUNCH_ERROR"
    assert "PROGRAM ABORT" in result.message


@pytest.mark.asyncio
async def test_e5_exit_without_fuzzer_stats_is_an_error(fake_afl):
    fake_afl.install("no_stats")

    result = await _campaign(fake_afl)

    assert result.status == "error"
    assert result.error_code == "AFL_LAUNCH_ERROR"


@pytest.mark.asyncio
async def test_e5_abort_after_crashes_keeps_them_and_says_aborted(fake_afl):
    fake_afl.install("abort_with_crash")

    with patch(
        "reversecore_mcp.tools.analysis.fuzzing_campaign._triage_crashes",
        new_callable=AsyncMock,
        return_value=[],
    ):
        result = await _campaign(fake_afl)

    assert result.status == "success", result.message
    assert result.data["unique_crashes"] == 1
    assert result.data["campaign_status"] == "ABORTED"
    assert "PROGRAM ABORT" in result.data["afl_output_tail"]


@pytest.mark.asyncio
async def test_e5_unfinished_harness_is_returned_not_fuzzed(fake_afl):
    result = await _campaign(fake_afl, target_function_or_addr="0x401000")

    assert result.status == "success", result.message
    assert result.data["campaign_status"] == "NOT_RUN"
    assert result.data["fuzzing_performed"] is False
    assert Path(result.data["harness_path"]).is_file()
    assert "unique_crashes" not in result.data
    assert "exploitable_count" not in result.data
    assert fake_afl.argv is None


# ---------------------------------------------------------------------------
# E6: use_stdin selects how AFL++ delivers inputs
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_e6_stdin_targets_get_no_file_placeholder(fake_afl):
    result = await _campaign(fake_afl, use_stdin=True)

    assert result.status == "success", result.message
    assert fake_afl.target_argv() == [str(fake_afl.target)]
    assert result.data["campaign_summary"]["input_mode"] == "stdin"


@pytest.mark.asyncio
async def test_e6_argument_targets_get_the_file_placeholder(fake_afl):
    result = await _campaign(fake_afl, use_stdin=False)

    assert result.status == "success", result.message
    assert fake_afl.target_argv() == [str(fake_afl.target), "@@"]
    assert result.data["campaign_summary"]["input_mode"] == "argument"


@pytest.mark.asyncio
async def test_e6_python_harness_always_receives_a_file(fake_afl, workspace_dir):
    harness = workspace_dir / "harness.py"
    harness.write_text("import sys\n")
    harness.chmod(0o755)
    fake_afl.target = harness

    result = await _campaign(fake_afl, use_stdin=True)

    assert result.status == "success", result.message
    assert fake_afl.target_argv() == ["python3", str(harness), "@@"]


# ---------------------------------------------------------------------------
# E2: VERIFIED requires a real comparison
# ---------------------------------------------------------------------------

_OTHER_C = "int other(int x)\n{\n    return x * 3 + 1;\n}"


async def _reconstruct(binary, symbol, pseudo_c=None, **kwargs):
    from reversecore_mcp.tools.analysis import feature_reconstruction as fr

    if pseudo_c is None:
        return await fr.reconstruct_feature_code(str(binary), symbol, **kwargs)
    with patch.object(fr, "r2_decompile", new_callable=AsyncMock) as decompile:
        decompile.return_value = success({"full_pseudo_c": pseudo_c})
        return await fr.reconstruct_feature_code(str(binary), symbol, **kwargs)


def _ledger(result):
    return result.data["verification_ledger"]["emulation_verification"]["obligation_ledger"]


@pytest.mark.asyncio
async def test_e2_unknown_symbol_is_an_error(elf):
    result = await _reconstruct(elf, "sym.no_such_function", test_inputs=["1"])

    assert result.status == "error"
    assert result.error_code == "SYMBOL_NOT_FOUND"


@pytest.mark.asyncio
async def test_e2_c_target_is_never_verified(elf):
    result = await _reconstruct(
        elf, "sym.other", _OTHER_C, target_language="c", test_inputs=["5", "7"]
    )

    assert result.status == "success", result.message
    assert result.data["equivalence_status"] == "UNVERIFIED"
    assert [entry["status"] for entry in _ledger(result)] == ["NOT_EVALUATED"] * 2
    assert _ledger(result)[0]["esil_return"] == "0x10"


@pytest.mark.asyncio
async def test_e2_without_test_inputs_nothing_is_claimed(elf):
    result = await _reconstruct(elf, "sym.other", _OTHER_C, target_language="c")

    assert result.status == "success", result.message
    assert result.data["equivalence_status"] == "UNVERIFIED"


@pytest.mark.asyncio
async def test_e2_matching_python_reconstruction_is_verified(elf):
    result = await _reconstruct(
        elf, "sym.other", _OTHER_C, target_language="python", test_inputs=["5", "0x10"]
    )

    assert result.status == "success", result.message
    assert [entry["status"] for entry in _ledger(result)] == ["PASSED", "PASSED"]
    assert [entry["esil_return"] for entry in _ledger(result)] == ["0x10", "0x31"]
    assert result.data["equivalence_status"] == "VERIFIED"


@pytest.mark.asyncio
async def test_e2_wrong_reconstruction_is_a_mismatch(elf):
    wrong = _OTHER_C.replace("+ 1", "+ 2")

    result = await _reconstruct(
        elf, "sym.other", wrong, target_language="python", test_inputs=["5"]
    )

    assert result.data["equivalence_status"] == "MISMATCH"


@pytest.mark.asyncio
async def test_e2_dropped_control_flow_is_not_verified(elf):
    branchy = "int lim(int x)\n{\n    if (x < 64) {\n        return x + 1;\n    }\n    return 0;\n}"

    result = await _reconstruct(
        elf, "sym.lim", branchy, target_language="python", test_inputs=["5"]
    )

    assert result.status == "success", result.message
    assert result.data["equivalence_status"] == "UNVERIFIED"
    assert any("not translated" in item for item in result.data["residual_unknowns"])


@pytest.mark.asyncio
async def test_e2_non_returning_emulation_and_bad_input_are_not_evaluated(elf):
    spin = "int spin(int x)\n{\n    return x;\n}"

    result = await _reconstruct(
        elf, "sym.spin", spin, target_language="python", test_inputs=["1", "hello"]
    )

    assert [entry["status"] for entry in _ledger(result)] == ["NOT_EVALUATED"] * 2
    assert result.data["equivalence_status"] == "UNVERIFIED"


@pytest.mark.asyncio
async def test_e2_empty_decompilation_is_an_error(elf):
    result = await _reconstruct(elf, "sym.other", "", target_language="c")

    assert result.status == "error"
    assert result.error_code == "DECOMPILATION_ERROR"


# ---------------------------------------------------------------------------
# E3: YARA generators must emit the requested function or fail
# ---------------------------------------------------------------------------


def _r2_value(binary: Path, expression: str) -> int:
    out = subprocess.run(
        ["r2", "-q", "-e", "scr.color=0", "-c", f"?v {expression}", str(binary)],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    ).stdout
    return int(out.strip().splitlines()[-1], 16)


def _yara_matches(rule: str, path: Path) -> bool:
    yara = pytest.importorskip("yara")
    return bool(yara.compile(source=rule).match(str(path)))


@pytest.mark.asyncio
@pytest.mark.parametrize("address", ["sym.no_such_symbol", "0x99999999"])
async def test_e3_unresolved_or_unmapped_address_fails(elf, address):
    from reversecore_mcp.tools.analysis.advanced_yara import generate_advanced_yara_rule
    from reversecore_mcp.tools.analysis.signature_tools import (
        generate_signature,
        generate_yara_rule,
    )

    results = [
        await generate_yara_rule(str(elf), address, rule_name="e3_missing", byte_length=8),
        await generate_signature(str(elf), address, length=8),
        await generate_advanced_yara_rule(str(elf), address, num_instructions=3),
    ]

    assert [r.status for r in results] == ["error"] * 3


@pytest.mark.asyncio
async def test_e3_symbol_and_hex_address_give_the_function_bytes(elf):
    from reversecore_mcp.tools.analysis.advanced_yara import generate_advanced_yara_rule
    from reversecore_mcp.tools.analysis.signature_tools import (
        generate_signature,
        generate_yara_rule,
    )

    vaddr = hex(_r2_value(elf, "sym.lim"))
    by_name = await generate_yara_rule(str(elf), "sym.lim", rule_name="e3_name", byte_length=8)
    by_addr = await generate_signature(str(elf), vaddr, length=8)
    advanced = await generate_advanced_yara_rule(str(elf), vaddr, num_instructions=3)

    assert by_name.status == by_addr.status == advanced.status == "success"
    assert by_name.metadata["hex_bytes"] == by_addr.metadata["hex_bytes"]
    assert not by_name.metadata["hex_bytes"].startswith("7f 45 4c 46")
    assert advanced.data["pattern"].startswith(by_name.metadata["hex_bytes"][:5])
    for rule in (by_name.data, by_addr.data, advanced.data["yara_rule"]):
        assert _yara_matches(rule, elf)


@pytest.mark.asyncio
async def test_e3_length_beyond_the_mapped_region_fails(workspace_dir, patched_workspace_config):
    from reversecore_mcp.tools.analysis.signature_tools import generate_signature

    _require("r2")
    blob = workspace_dir / "blob.bin"
    blob.write_bytes(bytes(range(1, 17)))

    whole = await generate_signature(str(blob), "0x0", length=16)
    beyond = await generate_signature(str(blob), "0x8", length=16)

    assert whole.status == "success", whole.message
    assert beyond.status == "error"
    assert "mapped" in beyond.message


@pytest.mark.asyncio
async def test_e3_generated_rules_survive_hostile_file_names(elf, workspace_dir):
    from reversecore_mcp.tools.analysis.advanced_yara import generate_advanced_yara_rule
    from reversecore_mcp.tools.analysis.signature_tools import (
        generate_signature,
        generate_yara_rule,
    )

    hostile = workspace_dir / 'my "evil" sample (1).elf'
    shutil.copy(elf, hostile)

    rules = [
        (await generate_signature(str(hostile), "sym.lim", length=8)).data,
        (await generate_yara_rule(str(hostile), "sym.lim", rule_name="e3_hostile")).data,
        (await generate_advanced_yara_rule(str(hostile), "sym.lim")).data["yara_rule"],
    ]

    for rule in rules:
        assert _yara_matches(rule, hostile)


# ---------------------------------------------------------------------------
# E4: binary diffing must report the changed functions
# ---------------------------------------------------------------------------

_RADIFF_ROWS = (
    "         entry0  42 0x1001500 |   MATCH  (1.000000) | 0x1001500   42 entry0\n"
    "     sym.helper  30 0x1001530 | UNMATCH  (0.470588) | 0x1001580   51 sym.helper\n"
    "       sym.grew  88 0x00001600 |   MATCH  (0.600000) | 0x00001600  120 sym.grew\n"
    "     sym.strlen   6 0x10016d0 |     NEW  (0.000000)\n"
)


async def _mocked_diff(workspace_dir, diff_output, similarity="similarity: 0.95\ndistance: 9\n"):
    from reversecore_mcp.tools.analysis.diff_tools import diff_binaries

    old, new = workspace_dir / "old.bin", workspace_dir / "new.bin"
    old.write_bytes(b"old")
    new.write_bytes(b"new")

    async def run(cmd, *args, **kwargs):
        return (similarity if "-s" in cmd else diff_output), 1

    with patch(
        "reversecore_mcp.tools.analysis.diff_tools.execute_subprocess_async", side_effect=run
    ) as mock_exec:
        result = await diff_binaries(str(old), str(new))
    return result, [call.args[0] for call in mock_exec.call_args_list]


@pytest.mark.asyncio
async def test_e4_diff_parses_radiff2_rows(workspace_dir, patched_workspace_config):
    result, commands = await _mocked_diff(workspace_dir, _RADIFF_ROWS)

    assert result.status == "success", result.message
    code_diff = next(cmd for cmd in commands if "-C" in cmd)
    assert "-A" in code_diff
    changes = {change["function"]: change for change in result.data["changes"]}
    assert set(changes) == {"sym.helper", "sym.grew", "sym.strlen"}
    assert changes["sym.helper"]["type"] == "code_change"
    assert changes["sym.helper"]["address"] == "0x1001580"
    assert changes["sym.strlen"]["type"] == "unpaired_function"
    assert result.data["total_changes"] == 3


@pytest.mark.asyncio
async def test_e4_no_functions_is_an_error_not_no_change(workspace_dir, patched_workspace_config):
    result, _ = await _mocked_diff(workspace_dir, "")

    assert result.status == "error"
    assert result.error_code == "NO_FUNCTIONS"


@pytest.mark.asyncio
async def test_e4_unreadable_instructions_are_not_reported_as_compared(
    workspace_dir, patched_workspace_config
):
    async def unreadable(path, functions, targets, timeout):
        return [None] * len(functions)

    with patch(
        "reversecore_mcp.tools.analysis.diff_tools._instruction_streams", side_effect=unreadable
    ):
        row = "sym.same 30 0x1001530 | UNMATCH (0.470588) | 0x1001580 30 sym.same\n"
        result, _ = await _mocked_diff(workspace_dir, row)

    [change] = result.data["changes"]
    assert "could not be compared" in change["description"]


@pytest.fixture
def patch_pair(workspace_dir, patched_workspace_config):
    _require("r2", "radiff2")
    old = _build_elf(workspace_dir / "old.elf")
    bounds = _build_elf(workspace_dir / "bounds.elf", bound="&& i < 15")
    const = _build_elf(workspace_dir / "const.elf", limit=32)
    return old, bounds, const


def _changed(result) -> set[str]:
    return {change["function"] for change in result.data["changes"]}


@pytest.mark.asyncio
async def test_e4_real_diff_finds_added_bounds_check(patch_pair):
    from reversecore_mcp.tools.analysis.diff_tools import diff_binaries

    old, bounds, _ = patch_pair

    result = await diff_binaries(str(old), str(bounds))

    assert result.status == "success", result.message
    assert "sym.copy" in _changed(result)
    assert "sym.other" not in _changed(result)


@pytest.mark.asyncio
async def test_e4_real_diff_finds_same_size_constant_patch(patch_pair):
    from reversecore_mcp.tools.analysis.diff_tools import diff_binaries

    old, _, const = patch_pair

    result = await diff_binaries(str(old), str(const))

    assert result.status == "success", result.message
    assert _changed(result) == {"sym.lim"}


@pytest.mark.asyncio
async def test_e4_identical_function_reports_no_change(patch_pair):
    from reversecore_mcp.tools.analysis.diff_tools import diff_binaries

    old, bounds, _ = patch_pair

    same = await diff_binaries(str(old), str(old), function_name="copy")
    patched = await diff_binaries(str(old), str(bounds), function_name="sym.copy")
    missing = await diff_binaries(str(old), str(old), function_name="sym.nope")

    assert same.status == "success", same.message
    assert same.data["total_changes"] == 0
    assert patched.data["total_changes"] == 1
    assert missing.status == "error"
    assert missing.error_code == "FUNCTION_NOT_FOUND"


@pytest.mark.asyncio
async def test_e4_patch_diff_1day_names_the_patched_function(patch_pair):
    from reversecore_mcp.tools.analysis.diff_tools import patch_diff_1day

    old, _, const = patch_pair

    result = await patch_diff_1day(str(old), str(const))

    assert result.status == "success", result.message
    # aflj prefixes sym. or dbg. depending on whether the binary has debug info
    names = [item["function"].split(".")[-1] for item in result.data["top_modified_functions"]]
    assert names == ["lim"]


@pytest.mark.asyncio
async def test_e4_patch_inference_analyses_the_patched_function(patch_pair):
    from reversecore_mcp.tools.analysis.patch_vuln_inference import analyze_patch_diff_auto

    old, bounds, _ = patch_pair

    result = await analyze_patch_diff_auto(str(old), str(bounds))

    assert result.status == "success", result.message
    analysed = {item["function"]: item for item in result.data["changed_functions"]}
    assert "sym.copy" in analysed
    assert "sym.other" not in analysed
    assert analysed["sym.copy"]["diff_available"] is True
    assert result.data["patch_verdict"] != "FEATURE_UPDATE_OR_REFACTOR"
    assert any(c["function"] == "sym.copy" for c in result.data["vulnerability_candidates"])


@pytest.mark.asyncio
async def test_e4_patch_inference_errors_when_radiff2_finds_nothing(
    workspace_dir, patched_workspace_config
):
    from reversecore_mcp.tools.analysis.patch_vuln_inference import analyze_patch_diff_auto

    old, new = workspace_dir / "old.bin", workspace_dir / "new.bin"
    old.write_bytes(b"old")
    new.write_bytes(b"new")

    async def run(cmd, *args, **kwargs):
        return ("similarity: 0.80\n" if "-s" in cmd else ""), 1

    with patch(
        "reversecore_mcp.tools.analysis.patch_vuln_inference.execute_subprocess_async",
        side_effect=run,
    ):
        result = await analyze_patch_diff_auto(str(old), str(new), auto_infer_vuln=False)

    assert result.status == "error"
    assert result.error_code == "DIFF_ERROR"


@pytest.mark.asyncio
async def test_e4_removed_gets_is_not_hidden_by_fgets(workspace_dir, patched_workspace_config):
    from reversecore_mcp.tools.analysis.patch_vuln_inference import analyze_patch_diff_auto

    old, new = workspace_dir / "old.bin", workspace_dir / "new.bin"
    old.write_bytes(b"old")
    new.write_bytes(b"new")

    async def run(cmd, *args, **kwargs):
        if "-s" in cmd:
            return "similarity: 0.90\n", 1
        return _RADIFF_ROWS, 1

    async def imports(path, *args, **kwargs):
        name = "gets" if Path(path).name == "old.bin" else "fgets"
        return f"1 0x00001030 GLOBAL FUNC {name}\n", 1

    with (
        patch(
            "reversecore_mcp.tools.analysis.patch_vuln_inference.execute_subprocess_async",
            side_effect=run,
        ),
        patch(
            "reversecore_mcp.tools.analysis.patch_vuln_inference._execute_r2_command",
            side_effect=imports,
        ),
    ):
        result = await analyze_patch_diff_auto(str(old), str(new), auto_infer_vuln=False)

    assert result.data["dangerous_api_changes"]["removed_dangerous_apis"] == ["gets"]
    assert result.data["dangerous_api_changes"]["added_dangerous_apis"] == []


@pytest.mark.asyncio
async def test_e4_uninferred_patch_is_not_called_a_refactor(
    workspace_dir, patched_workspace_config
):
    from reversecore_mcp.tools.analysis.patch_vuln_inference import analyze_patch_diff_auto

    old, new = workspace_dir / "old.bin", workspace_dir / "new.bin"
    old.write_bytes(b"old")
    new.write_bytes(b"new")

    async def run(cmd, *args, **kwargs):
        if "-s" in cmd:
            return "similarity: 1.000\ndistance: 3\n", 1
        return _RADIFF_ROWS, 1

    with (
        patch(
            "reversecore_mcp.tools.analysis.patch_vuln_inference.execute_subprocess_async",
            side_effect=run,
        ),
        patch(
            "reversecore_mcp.tools.analysis.patch_vuln_inference._execute_r2_command",
            new_callable=AsyncMock,
            return_value=("", 0),
        ),
    ):
        result = await analyze_patch_diff_auto(str(old), str(new), auto_infer_vuln=False)

    # similarity rounds to 1.000 although the files differ
    assert result.data["patch_verdict"] == "NOT_ASSESSED"


# ---------------------------------------------------------------------------
# E12: addresses come from radare2 6 'addr', and signature_db is really loaded
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_e12_match_libraries_reads_addr(workspace_dir, patched_workspace_config):
    from reversecore_mcp.tools.analysis.diff_tools import match_libraries

    target = workspace_dir / "a.bin"
    target.write_bytes(b"x")
    functions = json.dumps(
        [{"name": "sym.imp.strcpy", "addr": 0x1000}, {"name": "main", "addr": 0x2000}]
    )

    with patch(
        "reversecore_mcp.tools.analysis.diff_tools._execute_r2_command",
        new_callable=AsyncMock,
        return_value=(functions, 1),
    ):
        result = await match_libraries(str(target))

    assert result.data["library_matches"][0]["address"] == "0x1000"
    assert result.data["user_function_list"] == ["0x2000"]
    assert result.data["signature_db_used"] is None


@pytest.mark.asyncio
async def test_e12_variant_changes_map_to_addr_functions(workspace_dir, patched_workspace_config):
    from reversecore_mcp.tools.analysis.diff_tools import analyze_variant_changes

    target = workspace_dir / "a.bin"
    target.write_bytes(b"x")
    diff = success({"similarity": 0.5, "total_changes": 1, "changes": [{"address": "0x1010"}]})

    with (
        patch(
            "reversecore_mcp.tools.analysis.diff_tools.diff_binaries",
            new_callable=AsyncMock,
            return_value=diff,
        ),
        patch(
            "reversecore_mcp.tools.analysis.diff_tools.execute_subprocess_async",
            new_callable=AsyncMock,
            return_value=(json.dumps([{"name": "main", "addr": 0x1000, "size": 64}]), 1),
        ),
        patch(
            "reversecore_mcp.tools.radare2.r2_analysis.generate_function_graph",
            new_callable=AsyncMock,
            return_value=success("graph TD;"),
        ),
    ):
        result = await analyze_variant_changes(str(target), str(target))

    assert [f["function"] for f in result.data["top_modified_functions"]] == ["main"]


@pytest.mark.asyncio
async def test_e4_added_function_with_a_debug_name_is_not_called_removed(
    workspace_dir, patched_workspace_config
):
    from reversecore_mcp.tools.analysis.diff_tools import analyze_variant_changes

    target = workspace_dir / "a.bin"
    target.write_bytes(b"x")
    change = {"address": "0x1000", "type": "unpaired_function", "function": "sym.added"}
    diff = success({"similarity": 0.5, "total_changes": 1, "changes": [change]})

    with (
        patch(
            "reversecore_mcp.tools.analysis.diff_tools.diff_binaries",
            new_callable=AsyncMock,
            return_value=diff,
        ),
        patch(
            "reversecore_mcp.tools.analysis.diff_tools.execute_subprocess_async",
            new_callable=AsyncMock,
            return_value=(json.dumps([{"name": "dbg.added", "addr": 0x1000, "size": 8}]), 1),
        ),
        patch(
            "reversecore_mcp.tools.radare2.r2_analysis.generate_function_graph",
            new_callable=AsyncMock,
            return_value=success("graph TD;"),
        ),
    ):
        result = await analyze_variant_changes(str(target), str(target))

    assert result.data["removed_functions"] == []
    assert [f["function"] for f in result.data["top_modified_functions"]] == ["dbg.added"]


@pytest.mark.asyncio
async def test_e12_function_metadata_reads_addr(workspace_dir):
    from reversecore_mcp.tools.analysis.patch_vuln_inference import _get_function_metadata

    record = json.dumps([{"name": "main", "addr": 0x1000, "size": 64, "nbbs": 3}])

    with patch(
        "reversecore_mcp.tools.analysis.patch_vuln_inference._execute_r2_command",
        new_callable=AsyncMock,
        return_value=(record, 1),
    ):
        metadata = await _get_function_metadata(str(workspace_dir / "a"), "main", 5)

    assert metadata["address"] == 0x1000


def _function_addresses(binary: Path) -> set[str]:
    out = subprocess.run(
        ["r2", "-q", "-e", "scr.color=0", "-c", "aaa;aflj", str(binary)],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    ).stdout
    return {hex(f.get("addr", f.get("offset"))) for f in json.loads(out)}


@pytest.mark.asyncio
async def test_e12_real_addresses_are_not_zero(elf):
    from reversecore_mcp.tools.analysis.diff_tools import match_libraries

    result = await match_libraries(str(elf))

    assert result.status == "success", result.message
    listed = result.data["user_function_list"]
    assert listed
    assert set(listed) <= _function_addresses(elf)


@pytest.mark.asyncio
async def test_e12_unloadable_signature_db_is_an_error(elf, workspace_dir):
    from reversecore_mcp.tools.analysis.diff_tools import match_libraries

    bogus = workspace_dir / "bogus.sig"
    bogus.write_text("this is not a signature database\n")
    broken_flirt = workspace_dir / "broken.sig"
    broken_flirt.write_bytes(b"IDASGN\x00\x01garbage")

    for database in (bogus, broken_flirt):
        result = await match_libraries(str(elf), signature_db=str(database))

        assert result.status == "error", database.name
        assert result.error_code == "SIGNATURE_DB_ERROR", database.name


@pytest.mark.asyncio
async def test_e12_signature_db_is_loaded_and_applied(elf, workspace_dir):
    from reversecore_mcp.tools.analysis.diff_tools import match_libraries

    database = workspace_dir / "known lib.z"
    subprocess.run(
        ["r2", "-q", "-c", f"aa;zaf sym.copy known_copy;zos {database}", str(elf)],
        capture_output=True,
        check=True,
        timeout=60,
    )

    result = await match_libraries(str(elf), signature_db=str(database))

    assert result.status == "success", result.message
    assert result.data["signature_db_used"] == str(database)
    assert result.data["signatures_loaded"] == 1
    matched = [m for m in result.data["library_matches"] if m["matched_by"] == "signature"]
    assert [m["address"] for m in matched] == [hex(_r2_value(elf, "sym.copy"))]


@pytest.mark.asyncio
async def test_e12_every_signature_in_the_db_is_counted(elf, workspace_dir):
    from reversecore_mcp.tools.analysis.diff_tools import match_libraries

    database = workspace_dir / "two.z"
    subprocess.run(
        [
            "r2",
            "-q",
            "-c",
            f"aa;zaf sym.copy a.first;zaf sym.spin second_2;zos {database}",
            str(elf),
        ],
        capture_output=True,
        check=True,
        timeout=60,
    )

    result = await match_libraries(str(elf), signature_db=str(database))

    assert result.status == "success", result.message
    assert result.data["signatures_loaded"] == 2


# ---------------------------------------------------------------------------
# E13: max_paths must not drop whole sinks or sources
# ---------------------------------------------------------------------------


def _sink(api, index, severity="critical"):
    return {
        "sink_api": api,
        "call_address": hex(0x1000 + index),
        "resolved": True,
        "cwe": "CWE-x",
        "severity": severity,
        "category": "c",
        "description": "d",
    }


def _source(api, index):
    return {
        "source_api": api,
        "call_address": hex(0x2000 + index),
        "resolved": True,
        "category": "c",
        "description": "d",
    }


async def _trace(workspace_dir, sinks, sources, **kwargs):
    from reversecore_mcp.tools.analysis.taint_analysis import taint_trace

    target = workspace_dir / "a.bin"
    target.write_bytes(b"x")
    with (
        patch(
            "reversecore_mcp.tools.analysis.taint_analysis._find_sink_calls",
            new_callable=AsyncMock,
            return_value=sinks,
        ),
        patch(
            "reversecore_mcp.tools.analysis.taint_analysis._find_source_calls",
            new_callable=AsyncMock,
            return_value=sources,
        ),
    ):
        return await taint_trace(str(target), verify_with_angr=False, **kwargs)


def _pairs(result):
    return {(p["source_api"], p["sink_api"]) for p in result.data["taint_paths"]}


@pytest.mark.asyncio
async def test_e13_many_call_sites_do_not_hide_another_sink(
    workspace_dir, patched_workspace_config
):
    sinks = [_sink("strcpy", i) for i in range(10)] + [_sink("system", 20)]
    sources = [_source("argv", 0), _source("getenv", 1)]

    result = await _trace(workspace_dir, sinks, sources)

    assert ("getenv", "system") in _pairs(result)


@pytest.mark.asyncio
async def test_e13_all_sources_are_considered(workspace_dir, patched_workspace_config):
    apis = ["argv", "read", "fread", "fgets", "getline", "getenv"]
    sources = [_source(api, i) for i, api in enumerate(apis)]

    result = await _trace(workspace_dir, [_sink("system", 0)], sources)

    assert {source for source, _ in _pairs(result)} == set(apis)


@pytest.mark.asyncio
async def test_e13_truncation_covers_sinks_first_and_is_reported(
    workspace_dir, patched_workspace_config
):
    sinks = [_sink("strcpy", 0), _sink("system", 1), _sink("memcpy", 2, "high")]
    sources = [_source(api, i) for i, api in enumerate(["argv", "read", "fgets", "getenv"])]

    result = await _trace(workspace_dir, sinks, sources, max_paths=4)
    tiny = await _trace(workspace_dir, sinks, sources, max_paths=2)

    assert {sink for _, sink in _pairs(result)} == {"strcpy", "system", "memcpy"}
    assert result.data["statistics"]["paths_omitted"] == 8
    assert tiny.data["statistics"]["sinks_not_analyzed"] == ["memcpy"]


# ---------------------------------------------------------------------------
# E14: enhanced rules must compile and be able to match
# ---------------------------------------------------------------------------


async def _enhanced(path, **kwargs):
    from reversecore_mcp.tools.analysis.signature_tools import generate_enhanced_yara_rule

    kwargs.setdefault("strings", ["abcdefgh"])
    return await generate_enhanced_yara_rule(str(path), "e14_rule", **kwargs)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kwargs",
    [
        {"entry_point_pattern": "55 48 89 E5"},
        {"entry_point_pattern": "55 48 89 E5", "file_type": "elf"},
        {"section_names": [".text"], "file_type": "ELF"},
        {"section_names": [".text", ".rsrc"], "file_type": "PE"},
        {"description": 'Detects the "evil" loader \\ variant'},
        {"author": 'line one\nline "two"\r'},
        {"strings": ['quote " slash \\ newline \n tab \t bell \x07']},
        {"imports": ['Create"Process'], "section_names": ['.te"xt']},
    ],
)
async def test_e14_success_means_the_rule_compiles(workspace_dir, patched_workspace_config, kwargs):
    yara = pytest.importorskip("yara")
    target = workspace_dir / "a.bin"
    target.write_bytes(b"x")

    result = await _enhanced(target, **kwargs)

    assert result.status == "success", result.message
    yara.compile(source=result.data)


@pytest.mark.asyncio
async def test_e14_two_sections_can_match(elf):
    result = await _enhanced(
        elf, file_type="ELF", section_names=[".text", ".comment"], min_string_matches=1
    )

    assert result.status == "success", result.message
    assert _yara_matches(result.data, elf)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kwargs",
    [
        {"tags": ["not a tag"]},
        {"tags": ["dup", "dup"]},
        {"tags": ["rule"]},
        {"entry_point_pattern": "55 } condition: true //"},
        {"entry_point_pattern": "zz"},
        {"strings": [""]},
        {"min_filesize": 100, "max_filesize": 10},
        {"min_string_matches": 0},
        {"file_type": "MACHO", "section_names": ["__text"]},
    ],
)
async def test_e14_invalid_parts_are_errors(workspace_dir, patched_workspace_config, kwargs):
    target = workspace_dir / "a.bin"
    target.write_bytes(b"x")

    result = await _enhanced(target, **kwargs)

    assert result.status == "error"
