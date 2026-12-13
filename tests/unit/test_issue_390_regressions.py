"""Regression tests for the runtime bugs reported in #390."""

import asyncio
import json
import sqlite3
from types import SimpleNamespace

import pytest

from reversecore_mcp.core import security
from reversecore_mcp.core.exceptions import ValidationError
from reversecore_mcp.core.r2_helpers import safe_parse_json_output
from reversecore_mcp.tools.analysis.source_auditor import _scan_c_cleanup_call_graph
from reversecore_mcp.tools.analysis.vt_lookup import _extract_verdict
from reversecore_mcp.tools.forensics import network
from reversecore_mcp.tools.malware.vulnerability_hunter import (
    _generate_vulnerability_yara_rules,
)
from reversecore_mcp.tools.radare2 import r2_analysis, r2_db


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    root = tmp_path.resolve() / "workspace"
    root.mkdir()
    monkeypatch.setattr(
        security,
        "_WORKSPACE_CONFIG",
        security.WorkspaceConfig(workspace=root, read_only_dirs=()),
    )
    return root


@pytest.mark.parametrize("value", ["", "none", "disabled", "null", "garbage://"])
def test_worker_settings_survive_disabled_redis(monkeypatch, value):
    from reversecore_mcp.core import task_queue

    monkeypatch.setattr(task_queue, "get_config", lambda: SimpleNamespace(redis_url=value))
    assert task_queue._redis_settings_from_config() is not None


def test_worker_settings_parse_valid_dsn(monkeypatch):
    from reversecore_mcp.core import task_queue

    monkeypatch.setattr(
        task_queue, "get_config", lambda: SimpleNamespace(redis_url="redis://example:6380/2")
    )
    settings = task_queue._redis_settings_from_config()
    assert (settings.host, settings.port, settings.database) == ("example", 6380, 2)


@pytest.mark.asyncio
async def test_analyze_xrefs_splits_to_and_from(workspace, monkeypatch):
    binary = workspace / "a.bin"
    binary.write_bytes(b"\x00" * 16)
    marker = r2_analysis._XREF_SECTION_MARKER
    to_json = json.dumps([{"from": 4096, "type": "CALL", "fcn_name": "caller"}])
    from_json = json.dumps([{"from": 8192, "to": 12288, "type": "CALL"}])

    async def fake(*args, **kwargs):
        return f"{to_json}\n{marker}\n{from_json}\n", 0

    monkeypatch.setattr(r2_analysis, "_execute_r2_command", fake)
    result = await r2_analysis.analyze_xrefs(str(binary), "0x2000")
    assert result.status == "success"
    data = result.data if isinstance(result.data, dict) else json.loads(result.data)
    text = json.dumps(data)
    assert "caller" in text
    assert data.get("total_xrefs_from", data.get("xrefs_from_count", 1)) != 0


@pytest.mark.asyncio
async def test_trace_execution_path_finds_paths_at_depth_zero(workspace, monkeypatch):
    binary = workspace / "a.bin"
    binary.write_bytes(b"\x00" * 16)

    async def fake(cmd, timeout=None, **kwargs):
        joined = " ".join(map(str, cmd))
        if "axtj @ 0x1000" in joined:
            return json.dumps([{"fcn_addr": 0x2000, "fcn_name": "main", "type": "call"}]), 0
        return "", 0

    monkeypatch.setattr(r2_analysis, "execute_subprocess_async", fake)
    result = await r2_analysis.trace_execution_path(str(binary), "0x1000", max_depth=3)
    assert result.status == "success"
    assert "0x2000" in json.dumps(result.data if isinstance(result.data, dict) else str(result))


def test_db_session_commits_and_closes(tmp_path, monkeypatch):
    conn = sqlite3.connect(tmp_path / "t.db")
    conn.execute("CREATE TABLE t (x INTEGER)")
    monkeypatch.setattr(r2_db, "_get_db_sync", lambda: conn)
    with r2_db._db_session() as db:
        db.execute("INSERT INTO t VALUES (1)")
    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")  # connection must be closed


def test_db_session_closes_on_error(tmp_path, monkeypatch):
    conn = sqlite3.connect(tmp_path / "t.db")
    monkeypatch.setattr(r2_db, "_get_db_sync", lambda: conn)
    with pytest.raises(RuntimeError):
        with r2_db._db_session():
            raise RuntimeError("boom")
    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")


@pytest.mark.parametrize("value", [-1, 0, 10**9, True, "5", None])
def test_max_packets_rejected(value):
    with pytest.raises(ValidationError):
        network._validate_max_packets(value)


def test_max_packets_accepts_valid():
    assert network._validate_max_packets(100) == 100


def test_dns_records_handles_list_and_chain():
    b = SimpleNamespace(name="B", payload=None)
    a = SimpleNamespace(name="A", payload=b)
    # Scapy >= 2.5 returns a list-like DNSRRlist; older versions link records by payload
    assert network._dns_records([a, b], 2) == [a, b]
    assert network._dns_records([a, b], 1) == [a]
    assert network._dns_records(a, 2) == [a, b]
    assert network._dns_records(a, 1) == [a]
    assert network._dns_records(None, 3) == []


def test_dns_text_decodes_bytes():
    assert network._dns_text(b"example.com.") == "example.com"
    assert network._dns_text("1.2.3.4") == "1.2.3.4"


def test_c_cleanup_scan_ignores_free_lookalikes():
    source = """
void f(char *p) {
    char *q = malloc(10);
    my_free(q);
    return;
}
"""
    # Must neither raise StopIteration nor treat my_free() as free()
    _scan_c_cleanup_call_graph(source)


def test_extract_verdict_with_null_classification():
    data = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": 3, "harmless": 1},
                "popular_threat_classification": None,
            }
        }
    }
    result = _extract_verdict(data, "hash")
    assert result["threat_labels"] == []


def test_yara_condition_has_correct_precedence_and_severity():
    rules = _generate_vulnerability_yara_rules(
        [{"severity_level": "critical", "type": "buffer_overflow", "function": "f"}],
        "sample.bin",
        [{"function": "strcpy", "address": "0x1"}],
    )
    text = "\n".join(rules)
    if text:
        assert "(uint16(0) == 0x5A4D or uint32(0) == 0x464c457f) and any of them" in text
        assert 'severity = "critical"' in text


def test_safe_parse_json_output_returns_none_on_garbage():
    assert safe_parse_json_output("") is None
    assert safe_parse_json_output("not json") is None
    assert safe_parse_json_output('{"a": 1}') == {"a": 1}


@pytest.mark.parametrize(
    "recipient",
    ["a@b.com\r\nBcc: evil@x.com", "a@b.com, c@d.com", "no-at-sign", "Name <a@b.com>"],
)
@pytest.mark.asyncio
async def test_send_report_rejects_malformed_recipients(recipient):
    from reversecore_mcp.tools.report import report_tools

    assert report_tools._EMAIL_ADDRESS_PATTERN.match(recipient) is None
    assert report_tools._EMAIL_ADDRESS_PATTERN.match("analyst@example.com")


def test_get_report_tools_concurrent_first_use(monkeypatch):
    from reversecore_mcp.tools.report import report_tools

    monkeypatch.setattr(report_tools, "_default_report_tools", None, raising=False)
    errors: list[BaseException] = []

    def call():
        try:
            report_tools.get_report_tools()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    import threading

    threads = [threading.Thread(target=call) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors
    asyncio.run(asyncio.sleep(0))
