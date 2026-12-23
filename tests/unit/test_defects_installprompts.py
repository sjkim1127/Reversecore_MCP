"""Regression tests for installer, client-config, plugin-manifest and prompt defects."""

from __future__ import annotations

import ast
import inspect
import json
import re
import shutil
import subprocess
import sys
from functools import cache
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml
from fastmcp import Client, FastMCP

from reversecore_mcp import prompts, server
from reversecore_mcp.core.config import Settings
from reversecore_mcp.setup import ClientDefinition, configure_client, resolve_server_command

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALL_SH = REPO_ROOT / "install.sh"
INSTALL_PS1 = REPO_ROOT / "install.ps1"
USER_DOCS = [
    *(REPO_ROOT / name for name in ("README.md", "README.ko.md", "README.ja.md")),
    REPO_ROOT / "README.zh-CN.md",
    REPO_ROOT / "PYPI_README.md",
    *sorted(
        p
        for p in (REPO_ROOT / "docs").rglob("*.md")
        if "benchmarks" not in p.relative_to(REPO_ROOT).parts
    ),
]


# ---------------------------------------------------------------------------
# B2: Codex config.toml must stay valid TOML
# ---------------------------------------------------------------------------


def _codex(tmp_path: Path, content: str | None = None) -> ClientDefinition:
    cfg = tmp_path / ".codex" / "config.toml"
    if content is not None:
        cfg.parent.mkdir(parents=True, exist_ok=True)
        cfg.write_text(content, encoding="utf-8")
    return ClientDefinition(
        name="codex", display_name="Codex", default_config_path=cfg, format_type="toml"
    )


def _entry(client: ClientDefinition) -> dict[str, Any]:
    data = tomllib.loads(client.default_config_path.read_text(encoding="utf-8"))
    return data["mcp_servers"]["reversecore"]


TIERED = {"REVERSECORE_PROFILE": "tiered"}


def test_codex_second_tiered_run_keeps_single_env_table(tmp_path: Path):
    client = _codex(tmp_path)
    assert configure_client(client, "reversecore-mcp", [], env=TIERED).status == "configured"

    result = configure_client(client, "uvx", ["reversecore-mcp"], env=TIERED)

    assert result.status == "configured"
    assert _entry(client) == {"command": "uvx", "args": ["reversecore-mcp"], "env": TIERED}


@pytest.mark.parametrize(
    "command",
    [
        r"C:\Users\Jane Doe\AppData\Local\Programs\reversecore-mcp.exe",
        '/opt/"quoted"/reversecore-mcp',
        "/home/j\u00fcrgen/\U0001f600/bin/reversecore-mcp",
        "/tmp/odd\x7fname/reversecore-mcp",
    ],
)
def test_codex_command_is_escaped_as_toml(tmp_path: Path, command: str):
    client = _codex(tmp_path)

    result = configure_client(client, command, [command], env={"REVERSECORE_WORKSPACE": command})

    assert result.status == "configured"
    entry = _entry(client)
    assert entry["command"] == command
    assert entry["args"] == [command]
    assert entry["env"] == {"REVERSECORE_WORKSPACE": command}
    again = configure_client(client, command, [command], env={"REVERSECORE_WORKSPACE": command})
    assert again.status == "unchanged"


def test_codex_rerun_without_tiered_removes_stale_env(tmp_path: Path):
    client = _codex(tmp_path)
    configure_client(client, "reversecore-mcp", [], env=TIERED)

    result = configure_client(client, "reversecore-mcp", [], env={})

    assert result.status == "configured"
    assert "env" not in _entry(client)


USER_CONFIG = """\
# personal settings
model = "o4"

[mcp_servers.other]
command = "other"
args = [
  [1, 2],
["[mcp_servers.reversecore]"],
]

[mcp_servers.reversecore]
# keep the slow start allowance
startup_timeout_sec = 30
command = "old"
args = [
  "--stale",
]

[mcp_servers.reversecore.env]
REVERSECORE_PROFILE = "tiered"

[mcp_servers.reversecore.tools.run_file]
approval_mode = "prompt"

# trailing section
[profiles.work]
note = \"\"\"
[mcp_servers.reversecore]
\"\"\"
"""


def test_codex_update_preserves_other_settings_and_comments(tmp_path: Path):
    client = _codex(tmp_path, USER_CONFIG)
    before = tomllib.loads(USER_CONFIG)

    result = configure_client(client, "new-cmd", ["--fresh"])

    assert result.status == "configured"
    text = client.default_config_path.read_text(encoding="utf-8")
    after = tomllib.loads(text)
    assert after["model"] == "o4"
    assert after["profiles"] == before["profiles"]
    assert after["mcp_servers"]["other"] == before["mcp_servers"]["other"]
    assert after["mcp_servers"]["reversecore"] == {
        "startup_timeout_sec": 30,
        "command": "new-cmd",
        "args": ["--fresh"],
        "tools": {"run_file": {"approval_mode": "prompt"}},
    }
    for comment in ("# personal settings", "# keep the slow start allowance", "# trailing section"):
        assert comment in text
    assert result.backup_path is not None
    assert result.backup_path.read_text(encoding="utf-8") == USER_CONFIG


def test_codex_remove_drops_every_reversecore_table(tmp_path: Path):
    client = _codex(tmp_path, USER_CONFIG)
    before = tomllib.loads(USER_CONFIG)

    result = configure_client(client, "unused", [], remove=True)

    assert result.status == "removed"
    after = tomllib.loads(client.default_config_path.read_text(encoding="utf-8"))
    assert "reversecore" not in after["mcp_servers"]
    assert after["mcp_servers"]["other"] == before["mcp_servers"]["other"]
    assert after["profiles"] == before["profiles"]
    assert configure_client(client, "unused", [], remove=True).status == "unchanged"


@pytest.mark.parametrize(
    "broken",
    [
        # What a second ``--tiered`` run of the previous release left behind.
        '[mcp_servers.reversecore]\ncommand = "b"\nargs = []\n\n'
        '[mcp_servers.reversecore.env]\nREVERSECORE_PROFILE = "tiered"\n\n'
        '[mcp_servers.reversecore.env]\nREVERSECORE_PROFILE = "tiered"\n',
        # What the previous release wrote on Windows.
        '[mcp_servers.reversecore]\ncommand = "C:\\Users\\me\\reversecore-mcp.exe"\nargs = []\n',
    ],
)
def test_codex_repairs_config_broken_by_previous_release(tmp_path: Path, broken: str):
    with pytest.raises(tomllib.TOMLDecodeError):
        tomllib.loads(broken)
    client = _codex(tmp_path, 'model = "o4"\n\n' + broken)

    result = configure_client(client, "reversecore-mcp", [], env=TIERED)

    assert result.status == "configured"
    assert _entry(client) == {"command": "reversecore-mcp", "args": [], "env": TIERED}


@pytest.mark.parametrize("remove", [False, True])
@pytest.mark.parametrize("dry_run", [False, True])
def test_codex_unrepairable_config_is_reported_and_untouched(
    tmp_path: Path, remove: bool, dry_run: bool
):
    original = '[mcp_servers.reversecore]\ncommand = "a"\n\n[broken\nkey = \n'
    client = _codex(tmp_path, original)

    result = configure_client(client, "b", [], remove=remove, dry_run=dry_run)

    assert result.status == "failed"
    assert "TOML" in result.message
    assert client.default_config_path.read_text(encoding="utf-8") == original


def test_codex_inline_server_table_is_not_corrupted(tmp_path: Path):
    original = 'mcp_servers = { other = { command = "x" } }\n'
    client = _codex(tmp_path, original)

    result = configure_client(client, "reversecore-mcp", [])

    assert result.status == "failed"
    assert client.default_config_path.read_text(encoding="utf-8") == original


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_codex_update_writes_through_symlink(tmp_path: Path):
    real = tmp_path / "dotfiles" / "config.toml"
    real.parent.mkdir()
    real.write_text('model = "o4"\n', encoding="utf-8")
    real.chmod(0o640)
    client = _codex(tmp_path)
    client.default_config_path.parent.mkdir()
    client.default_config_path.symlink_to(real)

    assert configure_client(client, "reversecore-mcp", []).status == "configured"

    assert client.default_config_path.is_symlink()
    assert real.stat().st_mode & 0o777 == 0o640
    assert tomllib.loads(real.read_text(encoding="utf-8"))["model"] == "o4"


def test_codex_write_error_is_reported_not_raised(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    original = 'model = "o4"\n'
    client = _codex(tmp_path, original)

    def refuse(source: str, destination: str) -> None:
        raise PermissionError("file is in use")

    monkeypatch.setattr("reversecore_mcp.setup.os.replace", refuse)

    result = configure_client(client, "reversecore-mcp", [])

    assert result.status == "failed"
    assert "file is in use" in result.message
    assert client.default_config_path.read_text(encoding="utf-8") == original
    assert not list(client.default_config_path.parent.glob("*.tmp"))


# ---------------------------------------------------------------------------
# F4: Docker image name
# ---------------------------------------------------------------------------


def _published_image() -> str:
    server_json = json.loads((REPO_ROOT / "server.json").read_text(encoding="utf-8"))
    oci = next(p for p in server_json["packages"] if p["registryType"] == "oci")
    return oci["identifier"].rsplit(":", 1)[0] + ":latest"


def test_docker_mode_uses_published_image(tmp_path: Path):
    _, args, _ = resolve_server_command(mode="docker", workspace_dir=tmp_path)

    assert args[-1] == _published_image()


def test_install_sh_docker_fallback_uses_published_image():
    references = re.findall(r"ghcr\.io/[\w./-]+(?::[\w.-]+)?", INSTALL_SH.read_text("utf-8"))

    assert references
    assert set(references) == {_published_image()}


# ---------------------------------------------------------------------------
# F12: never write an ephemeral uvx / pipx executable into client configs
# ---------------------------------------------------------------------------


def _resolve_from(monkeypatch: pytest.MonkeyPatch, prefix: Path, on_path: tuple[str, ...]):
    launchers = {name: f"/usr/local/bin/{name}" for name in on_path}
    launchers["reversecore-mcp"] = str(prefix / "bin" / "reversecore-mcp")
    monkeypatch.setattr(sys, "prefix", str(prefix))
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: launchers.get(name))
    monkeypatch.delenv("PIPX_HOME", raising=False)
    command, args, _ = resolve_server_command(mode="auto")
    return command, args


@pytest.mark.parametrize(
    "prefix",
    [
        ".cache/uv/archive-v0/FkdiOBeecf6FFeQN",
        "custom-uv-cache/environments-v2/reversecore-mcp-1a2b",
        "uv/builds-v0/.tmp123",
    ],
)
def test_auto_mode_under_uvx_writes_uvx_launcher(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prefix: str
):
    command, args = _resolve_from(monkeypatch, tmp_path / prefix, ("uvx", "pipx"))

    assert (command, args) == ("/usr/local/bin/uvx", ["reversecore-mcp"])


@pytest.mark.parametrize(
    "prefix",
    [
        ".local/pipx/.cache/0f1e2d3c4b5a697",
        ".local/share/pipx/.cache/0f1e2d3c4b5a697",
        ".cache/pipx/0f1e2d3c4b5a697",
        "Library/Caches/pipx/0f1e2d3c4b5a697",
        "AppData/Local/pipx/pipx/Cache/0f1e2d3c4b5a697",
    ],
)
def test_auto_mode_under_pipx_run_writes_pipx_launcher(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prefix: str
):
    command, args = _resolve_from(monkeypatch, tmp_path / prefix, ("uvx", "pipx"))

    assert (command, args) == ("/usr/local/bin/pipx", ["run", "reversecore-mcp"])


def test_auto_mode_under_custom_pipx_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    prefix = tmp_path / "tools" / ".cache" / "0f1e2d3c4b5a697"
    monkeypatch.setattr(sys, "prefix", str(prefix))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "tools"))
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: f"/usr/local/bin/{name}")

    command, args, _ = resolve_server_command(mode="auto")

    assert (command, args) == ("/usr/local/bin/pipx", ["run", "reversecore-mcp"])


def test_auto_mode_uses_the_launcher_that_exists(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # pipx's uv backend runs apps out of the uv cache without putting uvx on PATH.
    command, args = _resolve_from(monkeypatch, tmp_path / "uv/archive-v0/abc", ("pipx",))

    assert (command, args) == ("/usr/local/bin/pipx", ["run", "reversecore-mcp"])


@pytest.mark.parametrize(
    "prefix",
    [
        "project/.venv",
        ".local/share/uv/tools/reversecore-mcp",
        ".local/pipx/venvs/reversecore-mcp",
        ".local/share/pipx/venvs/reversecore-mcp",
        ".reversecore-mcp/venv",
    ],
)
def test_auto_mode_keeps_persistent_installation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prefix: str
):
    command, args = _resolve_from(monkeypatch, tmp_path / prefix, ("uvx", "pipx"))

    assert (command, args) == (str(tmp_path / prefix / "bin" / "reversecore-mcp"), [])


# ---------------------------------------------------------------------------
# B14: plugin manifests only set variables the server reads
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("manifest", [".claude-plugin/plugin.json", ".codex-plugin/mcp.json"])
def test_plugin_manifest_env_variables_are_read_by_the_server(manifest: str):
    data = json.loads((REPO_ROOT / manifest).read_text(encoding="utf-8"))
    known = {field.alias for field in Settings.model_fields.values() if field.alias}

    for name, definition in data["mcpServers"].items():
        unknown = set(definition.get("env", {})) - known
        assert not unknown, f"{manifest}:{name} sets variables nothing reads: {unknown}"


# ---------------------------------------------------------------------------
# F3: prompts must only instruct calls the server accepts
# ---------------------------------------------------------------------------

# snake_case words that share a prefix with a tool name but are result fields or
# identifiers inside example code, not tools.
NON_TOOL_TERMS = {
    "parse_header",
    "patch_confirmed",
    "patch_verdict",
    "start_target",
    "taint_paths",
    "taint_paths_found",
    "taint_sources",
    "vulnerability_candidates",
}


def _rendered_prompts() -> dict[str, str]:
    rendered = {}
    for name in prompts.__all__:
        if name == "register_prompts":
            continue
        function = getattr(prompts, name)
        rendered[name] = function()
        arguments = {p: f"SAMPLE_{p}" for p in inspect.signature(function).parameters}
        if arguments:
            rendered[f"{name}#args"] = function(**arguments)
    return rendered


async def _registry() -> dict[str, dict[str, Any]]:
    return {tool.name: tool.parameters for tool in await server.mcp.list_tools()}


def _balanced(text: str, start: int) -> str:
    """Return the parenthesised argument list that opens at ``text[start]``."""
    depth, quote, index = 0, "", start
    while index < len(text):
        char = text[index]
        if quote:
            if char == "\\":
                index += 1
            elif char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == "#":
            index = text.find("\n", index)
            continue
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth == 0:
                return text[start : index + 1]
        index += 1
    raise AssertionError(f"Unbalanced call: {text[start : start + 80]!r}")


def _to_python(arguments: str) -> str:
    """Drop comments and turn ``<placeholders>`` into names, outside string literals."""
    token = re.compile(r"""("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|(#[^\n]*)|(<[^<>\n]*>)""")
    return token.sub(lambda m: m[1] or ("" if m[2] else "PLACEHOLDER"), arguments)


@cache
def _calls_in(text: str, tool_names: frozenset[str]) -> tuple[tuple[str, str], ...]:
    return tuple(
        (match[1], _balanced(text, match.end() - 1))
        for match in re.finditer(r"(?<![\w.])([A-Za-z]\w*)\(", text)
        if match[1] in tool_names
    )


def _parse_call(arguments: str) -> ast.Call:
    node = ast.parse("f" + _to_python(arguments), mode="eval").body
    assert isinstance(node, ast.Call)
    return node


def _bound_arguments(call: ast.Call, schema: dict[str, Any]) -> list[tuple[str, ast.expr]]:
    order = list(schema.get("properties", {}))
    bound = list(zip(order, call.args, strict=False))
    bound += [(keyword.arg or "**", keyword.value) for keyword in call.keywords]
    return bound


@pytest.mark.asyncio
async def test_prompt_tool_calls_match_registered_signatures():
    registry = await _registry()
    problems = set()
    for name, text in _rendered_prompts().items():
        for tool, arguments in _calls_in(text, frozenset(registry)):
            schema = registry[tool]
            properties = schema.get("properties", {})
            try:
                call = _parse_call(arguments)
            except SyntaxError:
                problems.add(f"{name}: unparseable call {tool}{arguments}")
                continue
            unknown = [k.arg for k in call.keywords if k.arg not in properties]
            if unknown:
                problems.add(f"{name}: {tool} has no parameter {unknown}")
            if len(call.args) > len(properties):
                problems.add(f"{name}: {tool} takes at most {len(properties)} arguments")
            # ``tool()`` is a mention of the tool, not a call to copy.
            if not (call.args or call.keywords):
                continue
            bound = _bound_arguments(call, schema)
            missing = set(schema.get("required", [])) - {key for key, _ in bound}
            if missing:
                problems.add(f"{name}: {tool} is missing required {sorted(missing)}")
            for key, value in bound:
                if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
                    continue
                if re.fullmatch(r"SAMPLE_\w*(file|binary|filename)\w*", value.value):
                    if not re.search(r"path|file|binary", key):
                        problems.add(f"{name}: {tool} receives a file path as {key!r}")

    assert not problems, "\n".join(sorted(problems))


@pytest.mark.asyncio
async def test_prompts_do_not_name_unregistered_tools():
    registry = await _registry()
    prefixes = {name.split("_")[0] for name in registry if "_" in name}
    parameters = {p for schema in registry.values() for p in schema.get("properties", {})}
    known = set(registry) | parameters | NON_TOOL_TERMS
    unknown = set()
    for name, text in _rendered_prompts().items():
        for word in re.findall(r"(?<![\w.])([A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+)\b", text):
            if word.split("_")[0] in prefixes and word not in known:
                unknown.add(f"{name}: {word}")

    assert not unknown, "\n".join(sorted(unknown))


@pytest.mark.asyncio
async def test_prompt_literal_values_are_accepted_by_the_tools():
    from reversecore_mcp.tools.deobfuscation.data.hash_algorithms import SUPPORTED_ALGORITHMS
    from reversecore_mcp.tools.malware.poc_generator import _POC_TEMPLATES
    from reversecore_mcp.tools.report.report_tools import default_template_dir
    from reversecore_mcp.tools.report.session import AnalysisSession

    allowed = {
        ("add_ioc", "ioc_type"): set(AnalysisSession(session_id="x").iocs),
        ("build_rop_chain", "objective"): {"shell", "ret2libc", "leak_libc"},
        ("generate_poc_exploit", "vulnerability_class"): set(_POC_TEMPLATES),
        ("resolve_api_hashes", "algorithm"): set(SUPPORTED_ALGORITHMS) | {"auto"},
        ("set_severity", "severity"): {"low", "medium", "high", "critical"},
        ("create_analysis_report", "template_type"): {
            p.stem for p in default_template_dir().glob("*.md")
        },
    }
    registry = await _registry()
    problems = set()
    for name, text in _rendered_prompts().items():
        for tool, arguments in _calls_in(text, frozenset(registry)):
            for key, value in _bound_arguments(_parse_call(arguments), registry[tool]):
                if not isinstance(value, ast.Constant):
                    continue
                if (tool, key) in allowed and value.value not in allowed[tool, key]:
                    problems.add(f"{name}: {tool}({key}={value.value!r})")
                if (tool, key) == ("run_yara", "rule_file"):
                    if not (REPO_ROOT / "rules" / value.value).exists():
                        problems.add(f"{name}: no such YARA rule file {value.value!r}")

    assert not problems, "\n".join(sorted(problems))


def test_prompts_do_not_suggest_unsupported_values_in_comments():
    taint_heap = prompts.heap_exploit_mode()
    assert "write_what_where" not in taint_heap
    deobfuscation = prompts.malware_deobfuscation_mode()
    assert "fnv1a, murmur\n" not in deobfuscation
    assert "murmurhash3" in deobfuscation
    report = prompts.report_generation_mode()
    assert "Valid confidences" not in report
    listed = re.search(r"Valid ioc_types: (.+)", report)
    assert listed
    assert {"hashes", "ips", "domains", "urls"} <= {v.strip() for v in listed[1].split(",")}


@pytest.mark.asyncio
async def test_following_the_report_prompt_puts_iocs_in_the_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Replay every call of the report prompt, in order, against the real report tools."""
    from reversecore_mcp.tools.report import report_mcp_tools, report_tools

    monkeypatch.setattr(
        report_tools,
        "_default_report_tools",
        report_tools.ReportTools(
            template_dir=report_tools.default_template_dir(), output_dir=tmp_path
        ),
    )
    mcp = FastMCP("report-prompt")
    report_mcp_tools.register_report_tools(mcp)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"sample")
    text = prompts.report_generation_mode(str(sample))

    async with Client(mcp) as client:
        registry = {t.name: t.inputSchema for t in await client.list_tools()}
        session_id = ""
        iocs: list[str] = []
        report = ""
        for tool, arguments in _calls_in(text, frozenset(registry)):
            call = _parse_call(arguments)
            params = {
                key: ast.literal_eval(value)
                for key, value in _bound_arguments(call, registry[tool])
            }
            if params.get("session_id") == "<session_id>" or "PLACEHOLDER" == params.get(
                "session_id"
            ):
                params["session_id"] = session_id
            response = await client.call_tool(tool, params)
            payload = json.loads(response.content[0].text)
            assert payload.get("success", True), f"{tool}{arguments}: {payload}"
            if tool == "start_report_session":
                session_id = payload["session_id"]
            if tool == "add_ioc":
                iocs.append(params["value"])
            if tool == "create_analysis_report":
                report = payload["report_content"]

    assert len(iocs) >= 4
    for value in iocs:
        assert value in report


# ---------------------------------------------------------------------------
# EXTRA: install.sh
# ---------------------------------------------------------------------------

bash_only = pytest.mark.skipif(sys.platform == "win32", reason="install.sh needs bash")


def _run_install_sh(tmp_path: Path, *args: str, installed: bool = False):
    """Run install.sh on a fake host that only has a stub ``python3``."""
    bash = shutil.which("bash")
    assert bash
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in ("cat", "mkdir", "ln", "cp", "chmod"):
        (bin_dir / tool).symlink_to(shutil.which(tool))  # type: ignore[arg-type]
    log = tmp_path / "calls.log"
    log.touch()
    home = tmp_path / "home"
    home.mkdir()
    python_stub = bin_dir / "python3"
    python_stub.write_text(
        f"""#!{bash}
echo "python $*" >> "{log}"
if [ "$1" = "-m" ] && [ "$2" = "venv" ]; then
    mkdir -p "$3/bin"
    cp "$0" "$3/bin/python"
    printf '#!{bash}\\necho "pip $*" >> "{log}"\\n' > "$3/bin/pip"
    chmod +x "$3/bin/pip"
fi
""",
        encoding="utf-8",
    )
    python_stub.chmod(0o755)
    if installed:
        subprocess.run(
            [str(python_stub), "-m", "venv", str(home / ".reversecore-mcp" / "venv")],
            env={"PATH": str(bin_dir)},
            check=True,
        )
        log.write_text("", encoding="utf-8")
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    completed = subprocess.run(
        [bash, str(INSTALL_SH), *args],
        cwd=cwd,
        env={"PATH": str(bin_dir), "HOME": str(home)},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        start_new_session=True,  # no controlling terminal, as in CI
    )
    return completed, log.read_text(encoding="utf-8"), home


@bash_only
def test_install_sh_runs_without_a_controlling_terminal(tmp_path: Path):
    completed, calls, _ = _run_install_sh(tmp_path, "--all")

    assert completed.returncode == 0, completed.stderr
    assert "pip install" in calls
    assert "python -m reversecore_mcp.setup --all" in calls


@bash_only
@pytest.mark.parametrize("flag", ["--dry-run", "--list", "--help", "-h", "--dry"])
def test_install_sh_read_only_flags_never_install(tmp_path: Path, flag: str):
    completed, calls, home = _run_install_sh(tmp_path, flag)

    assert "pip " not in calls
    assert "-m venv" not in calls
    assert not (home / ".reversecore-mcp").exists()
    assert completed.returncode != 0
    assert "Nothing was installed" in completed.stderr


@bash_only
def test_install_sh_read_only_flags_reuse_an_existing_install(tmp_path: Path):
    completed, calls, _ = _run_install_sh(tmp_path, "--list", installed=True)

    assert completed.returncode == 0, completed.stderr
    assert "pip " not in calls
    assert "python -m reversecore_mcp.setup --list" in calls


# ---------------------------------------------------------------------------
# EXTRA: install.ps1 (no PowerShell in the test environment, so static checks)
# ---------------------------------------------------------------------------


def _ps1_code() -> str:
    lines = INSTALL_PS1.read_text(encoding="utf-8").splitlines()
    return "\n".join(line for line in lines if not line.lstrip().startswith("#"))


def test_install_ps1_forwards_mode_and_server_args():
    code = _ps1_code()

    assert '@("--mode", $Mode)' in code
    assert '"--args"' in code
    # ``$args`` is a PowerShell automatic variable; the parameter is ``-Args`` by alias.
    assert not re.search(r"\$args\b", code, flags=re.IGNORECASE)
    assert re.search(r'\[Alias\("Args"\)\]', code)


def test_install_ps1_does_not_exit_the_host_shell_under_iex():
    exits = [
        line.strip()
        for line in _ps1_code().splitlines()
        if re.search(r"\bexit\b", re.sub(r'"[^"]*"', '""', line))  # ignore message text
    ]

    assert exits == ["if ($PSCommandPath) { exit $exitCode }"]


def test_install_ps1_read_only_flags_do_not_install():
    code = _ps1_code()
    guard = code.find("Nothing was installed")

    assert guard != -1
    assert guard < code.find("pip install")


# ---------------------------------------------------------------------------
# EXTRA: documented commands and URLs
# ---------------------------------------------------------------------------


def test_documented_compose_up_commands_select_a_profile():
    compose_file = REPO_ROOT / "docker-compose.yml"
    services = yaml.safe_load(compose_file.read_text(encoding="utf-8"))["services"]
    assert all(service.get("profiles") for service in services.values()), (
        "a plain 'docker compose up' now selects a service; revisit this test"
    )

    problems = []
    for path in [compose_file, *USER_DOCS]:
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            command = re.search(r"docker[ -]compose\b([^`\n]*?)\sup\b", line)
            if command and "--profile" not in command[1] and "COMPOSE_PROFILES" not in line:
                problems.append(f"{path.relative_to(REPO_ROOT)}:{number}: {line.strip()}")

    assert not problems, "\n".join(problems)


def _served_paths(monkeypatch: pytest.MonkeyPatch, transport: str) -> set[str]:
    """Build the HTTP app exactly as ``server.main`` does and list its MCP paths."""
    import uvicorn

    captured: dict[str, Any] = {}
    settings = SimpleNamespace(
        mcp_transport=transport,
        api_key=None,
        host="127.0.0.1",
        port=8000,
        rate_limit=60,
        mcp_rate_limit=600,
        allowed_hosts=[],
        validate_paths=lambda strict=False: None,
    )
    monkeypatch.setattr(server, "get_config", lambda: settings)
    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: captured.update(app=app))
    monkeypatch.setattr(sys, "argv", ["reversecore-mcp"])
    server.main()
    mount = next(r for r in captured["app"].routes if getattr(r, "path", "") == "/mcp")
    return {mount.path + route.path for route in mount.app.routes}


def test_documented_mcp_urls_are_served(monkeypatch: pytest.MonkeyPatch):
    http_paths = _served_paths(monkeypatch, "http")
    sse_paths = _served_paths(monkeypatch, "sse")
    pattern = re.compile(r'"url":\s*"https?://(?:localhost|127\.0\.0\.1):\d+(/[^"]*)"')

    documented = 0
    for path in USER_DOCS:
        text = path.read_text(encoding="utf-8")
        for url in pattern.findall(text):
            documented += 1
            where = f"{path.relative_to(REPO_ROOT)}: {url}"
            if url.endswith("/sse"):
                assert url in sse_paths, where
                assert "MCP_TRANSPORT=sse" in text, f"{where} needs the legacy SSE transport"
            else:
                assert url in http_paths, f"{where} is not served with MCP_TRANSPORT=http"

    assert documented, "no MCP URL is documented; this check no longer covers anything"
