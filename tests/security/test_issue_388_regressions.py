"""Regression tests for the injection and boundary issues reported in #388."""

from pathlib import Path

import pytest

from reversecore_mcp.core import security
from reversecore_mcp.core.command_spec import validate_r2_command
from reversecore_mcp.core.exceptions import ValidationError
from reversecore_mcp.core.validators import (
    validate_address_format,
    validate_output_name,
    validate_r2_path,
)
from reversecore_mcp.tools.analysis.feature_reconstruction import _build_pure_evaluator
from reversecore_mcp.tools.analysis.fuzzing_campaign import _validate_afl_extra_args
from reversecore_mcp.tools.analysis.vt_lookup import _classify_ioc
from reversecore_mcp.tools.forensics.disk import disk_list_files, disk_recover_deleted
from reversecore_mcp.tools.forensics.memory import _parse_extra_args
from reversecore_mcp.tools.malware.yara_tools import run_yara


@pytest.fixture
def workspace(tmp_path, monkeypatch) -> Path:
    """Use an isolated workspace with no read-only directories."""
    root = tmp_path.resolve() / "workspace"
    root.mkdir()
    monkeypatch.setattr(
        security,
        "_WORKSPACE_CONFIG",
        security.WorkspaceConfig(workspace=root, read_only_dirs=()),
    )
    return root


@pytest.mark.parametrize(
    "command",
    [
        "pdf |}sh",
        "pdf & id",
        "pdf > /tmp/out",
        "pdf < /etc/passwd",
        "pdf~main>/tmp/out",
        "pdf @ main>/tmp/out",
        "pdf @@f",
        "pdf @@c:!id",
        "s\noo+",
        "pd\n!id",
        "pdf `id",
    ],
)
def test_r2_command_metacharacters_are_rejected(command):
    with pytest.raises(ValidationError):
        validate_r2_command(command)


@pytest.mark.parametrize(
    "command",
    ["pdf @ main", "afl~sym.main", "iz~{}", "pd 10 @ 0x401000", "aflj~[0]", "s sym.imp.puts"],
)
def test_r2_read_commands_still_work(command):
    assert validate_r2_command(command) == command


@pytest.mark.parametrize(
    "address",
    ["main>out", "main<in", "main~x", "a&b", "a@b", "a|b", "a;b", "a\n", "$(id)", "a b", "*0"],
)
def test_address_metacharacters_are_rejected(address):
    with pytest.raises(ValidationError):
        validate_address_format(address)


@pytest.mark.parametrize("path", ["/ws/a;!id", "/ws/a|sh", "/ws/a>b", "/ws/$(id)"])
def test_r2_paths_with_metacharacters_are_rejected(path):
    with pytest.raises(ValidationError):
        validate_r2_path(path)


@pytest.mark.parametrize("name", ["../x", "/etc/passwd", "a/b", ".hidden", ""])
def test_output_names_must_be_plain_file_names(name):
    with pytest.raises(ValidationError):
        validate_output_name(name)


@pytest.mark.parametrize(
    "extra_args",
    [
        "--plugin-dirs /tmp/evil",
        "--plugin-d /tmp/evil",
        "-l /tmp/log",
        "-u http://host/",
        "--dump",
        "--pid=1",
        "--pid abc",
        "--name -u",
        "stray",
        "--pid",
    ],
)
def test_volatility_extra_args_outside_allowlist_are_rejected(extra_args):
    with pytest.raises(ValueError):
        _parse_extra_args(extra_args)


def test_volatility_extra_args_allowlist_accepts_filters():
    assert _parse_extra_args("--pid 4 8 --ignore-case --name lsass") == [
        "--pid",
        "4",
        "8",
        "--ignore-case",
        "--name",
        "lsass",
    ]


@pytest.mark.asyncio
async def test_disk_tools_reject_non_inode_arguments(workspace, monkeypatch):
    image = workspace / "disk.img"
    image.write_bytes(b"\0" * 16)
    monkeypatch.setattr("reversecore_mcp.tools.forensics.disk._check_tsk_available", lambda: True)

    listing = await disk_list_files(str(image), directory="/etc/passwd")
    recovery = await disk_recover_deleted(str(image), "/etc/passwd", "out.bin")

    assert listing.error_code == "INVALID_ARGUMENT"
    assert recovery.error_code == "INVALID_ARGUMENT"


@pytest.mark.asyncio
async def test_yara_include_cannot_read_outside_workspace(workspace, tmp_path):
    secret = tmp_path / "secret.yar"
    secret.write_text("rule leaked { condition: true }")
    sample = workspace / "sample.bin"
    sample.write_bytes(b"data")
    rule = workspace / "rule.yar"
    rule.write_text(f'include "{secret.resolve()}"')

    result = await run_yara(str(sample), rule_file=str(rule), _bypass_queue=True)

    assert result.status == "error"
    assert "leaked" not in str(getattr(result, "data", ""))


@pytest.mark.asyncio
async def test_yara_relative_include_inside_workspace_works(workspace):
    (workspace / "sub").mkdir()
    (workspace / "sub" / "a.yar").write_text('include "b.yar"')
    (workspace / "sub" / "b.yar").write_text("rule nested { condition: true }")
    sample = workspace / "sample.bin"
    sample.write_bytes(b"data")
    rule = workspace / "top.yar"
    rule.write_text('include "sub/a.yar"')

    result = await run_yara(str(sample), rule_file=str(rule), _bypass_queue=True)

    assert result.status == "success"
    assert "nested" in str(result.data)


def test_reconstructed_code_is_interpreted_not_executed(tmp_path):
    marker = tmp_path / "pwned"
    source = f"def f(a=0):\n    return __import__('pathlib').Path({str(marker)!r}).touch()"

    evaluate = _build_pure_evaluator(source, "f")

    assert evaluate is not None
    with pytest.raises(ValueError):
        evaluate(1)
    assert not marker.exists()


def test_reconstructed_arithmetic_is_evaluated():
    source = "def f(a=0, *args, **kwargs):\n    b = (a + 2) & 0xFF\n    return b << 1"

    evaluate = _build_pure_evaluator(source, "f")

    assert evaluate is not None
    assert evaluate(3) == 10


def test_evaluator_bounds_integer_growth():
    source = "def f(a=0):\n    return 1 << 100000000"

    evaluate = _build_pure_evaluator(source, "f")

    assert evaluate is not None
    with pytest.raises(ValueError):
        evaluate(0)


@pytest.mark.parametrize("arg", ["-o/tmp/out", "-i/etc", "-f/tmp/x", "-mnone", "--output=/tmp"])
def test_afl_managed_options_are_rejected(arg):
    with pytest.raises(ValueError):
        _validate_afl_extra_args([arg])


@pytest.mark.parametrize("ioc", ["fe80::1%?x=1", "fe80::1%#frag"])
def test_ipv6_scope_ids_are_not_treated_as_ips(ioc):
    assert _classify_ioc(ioc) != "ip"
