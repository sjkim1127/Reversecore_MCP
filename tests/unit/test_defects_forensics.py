"""Regression tests for defects in the forensics tools.

The Sleuth Kit, Volatility3 and Scapy inputs mirror what the real engines emit:
``fls`` lines were captured from Sleuth Kit, Volatility3 cells follow its JSON
renderer, and network cases are real captures written with Scapy.
"""

import json
import struct
import subprocess
import threading
from pathlib import Path
from unittest.mock import patch

import pytest

from reversecore_mcp.tools.forensics import artifact, disk, memory, network

pytestmark = pytest.mark.unit


@pytest.fixture()
def workspace(workspace_dir, patched_workspace_config):
    """Writable workspace that path validation accepts."""
    return workspace_dir


# ── Disk: fls parsing ─────────────────────────────────────────────────────────

# Captured from Sleuth Kit 4.15 `fls -r` on the FAT12 image built by _fat12_image,
# plus an NTFS-style reallocated entry.
_FLS_RECURSIVE_OUTPUT = (
    "r/r 3:\tLIVE.TXT\n"
    "r/r * 4:\t_ONE.TXT\n"
    "d/d 5:\tSUBDIR\n"
    "+ r/r 261:\tNESTED.BIN\n"
    "++ -/r * 35-128-3(realloc):\told report.doc\n"
    "v/v 45779:\t$MBR\n"
    "V/V 45782:\t$OrphanFiles\n"
)


def _fls_stream(output: str, commands: list | None = None, returncode: int = 0):
    async def stream(cmd, on_line, **_kwargs):
        if commands is not None:
            commands.append(cmd)
        for line in output.splitlines():
            on_line(line, False)
        return returncode, "", len(output), False, False

    return stream


async def _list_files(workspace: Path, output: str, commands: list | None = None, **kwargs):
    image = workspace / "disk.img"
    image.write_bytes(b"\0" * 512)
    with (
        patch.object(disk, "_check_tsk_available", return_value=True),
        patch.object(
            disk, "execute_subprocess_lines_async", side_effect=_fls_stream(output, commands)
        ),
    ):
        return await disk.disk_list_files(str(image), **kwargs)


@pytest.mark.asyncio
async def test_f1_fls_entries_keep_inode_name_and_deleted_flag(workspace):
    result = await _list_files(workspace, _FLS_RECURSIVE_OUTPUT, recursive=True)

    assert result.status == "success"
    by_name = {entry["name"]: entry for entry in result.data["files"]}
    assert list(by_name) == [
        "LIVE.TXT",
        "_ONE.TXT",
        "SUBDIR",
        "NESTED.BIN",
        "old report.doc",
        "$MBR",
        "$OrphanFiles",
    ]
    assert by_name["_ONE.TXT"]["inode"] == "4"
    assert by_name["_ONE.TXT"]["deleted"] is True
    assert by_name["LIVE.TXT"]["deleted"] is False
    assert by_name["NESTED.BIN"]["inode"] == "261"
    assert by_name["NESTED.BIN"]["type"] == "r/r"
    assert by_name["NESTED.BIN"]["depth"] == 1
    assert by_name["old report.doc"]["inode"] == "35-128-3"
    assert by_name["old report.doc"]["depth"] == 2
    assert by_name["old report.doc"]["realloc"] is True
    assert by_name["SUBDIR"]["is_directory"] is True
    assert by_name["$OrphanFiles"]["is_directory"] is True
    assert result.data["deleted_count"] == 2
    assert result.data["count_complete"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("include_deleted", [True, False])
async def test_f1_include_deleted_selects_fls_flags(workspace, include_deleted):
    commands: list = []
    await _list_files(workspace, "r/r 3:\tLIVE.TXT\n", commands, include_deleted=include_deleted)

    # `-a` only adds "." and "..", `-u` is what restricts fls to allocated entries.
    assert "-a" not in commands[0]
    assert ("-u" in commands[0]) is not include_deleted


@pytest.mark.asyncio
async def test_f1_unrecognised_fls_output_is_an_error(workspace):
    result = await _list_files(workspace, "something fls never prints\n")

    assert result.status == "error"
    assert result.error_code == "TSK_PARSE_ERROR"


@pytest.mark.asyncio
async def test_f1_partly_unrecognised_output_is_marked_incomplete(workspace):
    result = await _list_files(workspace, "r/r 3:\tLIVE.TXT\ngarbage line\n")

    assert result.status == "success"
    assert result.data["unparsed_count"] == 1
    assert result.data["count_complete"] is False


def _fat12_image() -> bytes:
    """A 1.44 MB FAT12 volume with a live file, a deleted file and a subdirectory."""
    image = bytearray(2880 * 512)
    image[0:11] = b"\xeb\x3c\x90MSDOS5.0"
    struct.pack_into("<HBHBHHBHHHII", image, 11, 512, 1, 1, 2, 224, 2880, 0xF0, 9, 18, 2, 0, 0)
    image[38] = 0x29
    image[43:62] = b"NO NAME    FAT12   "
    image[510:512] = b"\x55\xaa"
    fat = bytes([0xF0, 0xFF, 0xFF, 0xFF, 0x0F, 0x00, 0xFF, 0xFF, 0xFF])
    image[512 : 512 + len(fat)] = fat
    image[5120 : 5120 + len(fat)] = fat

    def entry(name: bytes, attributes: int, cluster: int, size: int) -> bytes:
        record = bytearray(32)
        record[0:11] = name
        record[11] = attributes
        struct.pack_into("<HI", record, 26, cluster, size)
        return bytes(record)

    root = 19 * 512
    image[root : root + 96] = (
        entry(b"LIVE    TXT", 0x20, 2, 5)
        + b"\xe5"
        + entry(b"GONE    TXT", 0x20, 3, 6)[1:]
        + entry(b"SUBDIR     ", 0x10, 4, 0)
    )
    subdirectory = 35 * 512
    image[subdirectory : subdirectory + 96] = (
        entry(b".          ", 0x10, 4, 0)
        + entry(b"..         ", 0x10, 0, 0)
        + entry(b"NESTED  BIN", 0x20, 5, 3)
    )
    return bytes(image)


@pytest.mark.asyncio
async def test_f1_against_installed_sleuthkit(workspace):
    try:
        subprocess.run(["fls", "-V"], capture_output=True, check=True, timeout=30)
    except FileNotFoundError:
        pytest.skip("Sleuth Kit is not installed")
    image = workspace / "fat.img"
    image.write_bytes(_fat12_image())

    everything = await disk.disk_list_files(str(image), recursive=True)
    live_only = await disk.disk_list_files(str(image), include_deleted=False)

    assert everything.status == "success"
    deleted = [entry for entry in everything.data["files"] if entry["deleted"]]
    assert [(entry["name"], entry["inode"].isdigit()) for entry in deleted] == [("_ONE.TXT", True)]
    nested = [entry for entry in everything.data["files"] if entry["name"] == "NESTED.BIN"]
    assert [entry["depth"] for entry in nested] == [1]
    assert not {".", ".."} & {entry["name"] for entry in everything.data["files"]}
    assert "_ONE.TXT" not in {entry["name"] for entry in live_only.data["files"]}
    assert live_only.data["deleted_count"] == 0


@pytest.mark.asyncio
async def test_disk_hash_verify_does_not_block_the_event_loop(workspace):
    image = workspace / "evidence.img"
    image.write_bytes(b"evidence")
    hashing_threads: set[int] = set()
    real_new = disk.hashlib.new

    class RecordingHash:
        def __init__(self, algorithm: str) -> None:
            self._hash = real_new(algorithm)

        def update(self, data: bytes) -> None:
            hashing_threads.add(threading.get_ident())
            self._hash.update(data)

        def hexdigest(self) -> str:
            return self._hash.hexdigest()

    with patch.object(disk.hashlib, "new", RecordingHash):
        result = await disk.disk_hash_verify(str(image))

    assert result.status == "success"
    assert hashing_threads and threading.get_ident() not in hashing_threads


# ── Artifacts: IoC correlation ────────────────────────────────────────────────


async def _correlate(*values: tuple[str, str], metadata: dict | None = None):
    artifacts = [
        {"type": kind, "value": value, "metadata": metadata or {}} for kind, value in values
    ]
    result = await artifact.artifact_correlate_ioc(artifacts)
    assert result.status == "success"
    return result.data, {
        item["value"]: item["ioc_tags"] for item in result.data["enriched_artifacts"]
    }


@pytest.mark.asyncio
async def test_f2_ip_and_hash_indicators_are_flagged():
    md5 = "44D88612FEA8A8F36DE82E1278ABB02F"
    sha1 = "3395856ce81f2b7382dee72602f798b642f14140"
    sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

    data, tags = await _correlate(
        ("ip", "185.220.101.7"),
        ("network_conn", "185.220.101.8:4444"),
        ("ip", "2001:db8::bad"),
        ("hash", md5),
        ("hash", sha1),
        ("hash", sha256),
    )

    assert tags["185.220.101.7"] == ["IP_IOC"]
    assert tags["185.220.101.8:4444"] == ["IP_IOC"]
    assert tags["2001:db8::bad"] == ["IP_IOC"]
    assert tags[md5] == tags[sha1] == tags[sha256] == ["HASH_IOC"]
    assert data["flagged_count"] == 6
    assert data["risk_level"] == "HIGH"
    assert {"185.220.101.7", "2001:db8::bad"} <= set(data["extracted_iocs"]["ips"])
    assert {md5, sha1, sha256} <= set(data["extracted_iocs"]["hashes"])


@pytest.mark.asyncio
async def test_f2_domains_and_urls_match_exactly_not_as_substrings():
    data, tags = await _correlate(
        ("string", "http"),
        ("string", "e"),
        ("string", "example"),
        ("string", "kernel32.dll"),
        ("url", "http://evil.example.com:8000/a"),
        ("string", "EVIL.example.com."),
        ("dga_domain", "kq3v9xzlpa.ru"),
        ("dns_query", "c2.bad-domain.net"),
    )

    assert tags["http"] == tags["e"] == tags["example"] == tags["kernel32.dll"] == []
    assert tags["http://evil.example.com:8000/a"] == ["URL_IOC"]
    assert tags["EVIL.example.com."] == ["URL_IOC"]
    assert tags["kq3v9xzlpa.ru"] == ["URL_IOC"]
    assert tags["c2.bad-domain.net"] == ["URL_IOC"]
    assert data["flagged_count"] == 4


@pytest.mark.asyncio
async def test_f2_large_artifact_sets_are_fully_scanned():
    hashes = [f"{index:032x}" for index in range(1, 4001)]  # over 100 KiB of input

    data, tags = await _correlate(*(("hash", value) for value in hashes))

    assert data["flagged_count"] == len(hashes)
    assert data["partial_analysis"] is False


@pytest.mark.asyncio
async def test_f2_long_single_line_artifact_is_scanned_in_full():
    data, _ = await _correlate(("string", "A" * 200_000 + " 185.220.101.7"))

    assert data["partial_analysis"] is False
    assert data["extracted_iocs"]["ips"] == ["185.220.101.7"]


@pytest.mark.asyncio
async def test_f2_oversized_artifact_reports_partial_analysis(monkeypatch):
    monkeypatch.setattr("reversecore_mcp.tools.malware.ioc_tools.MAX_IOC_SCAN_CHARS", 1000)

    data, _ = await _correlate(("string", "A" * 2000 + " 185.220.101.7"))

    assert data["partial_analysis"] is True
    assert data["risk_level"] == "UNKNOWN"


# ── Memory: Volatility3 handling ──────────────────────────────────────────────

# Cells as Volatility 2.28's JsonRenderer writes them: LayerData as spaced hex and
# Disassembly as a quoted, newline-separated listing.
_MZ_ROW = {
    "PID": 1234,
    "Process": "evil.exe",
    "Protection": "PAGE_EXECUTE_READWRITE",
    "Notes": "MZ header",
    "Hexdump": "4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00",
    "Disasm": '"\n0x1000:\tpop\tr10\n0x1002:\tnop\t\n0x1003:\tadd\tbyte ptr [rbx], al"',
}
_SHELLCODE_ROW = {
    "PID": 4321,
    "Process": "svchost.exe",
    "Protection": "PAGE_EXECUTE_READWRITE",
    "Notes": "N/A",
    "Hexdump": "fc 48 83 e4 f0 e8 c0 00 00 00 41 51 41 50 52 51",
    "Disasm": '"\n0x2000:\tcld\t\n0x2001:\tand\trsp, 0xfffffffffffffff0\n0x2005:\tcall\t0x20ca"',
}


def _vol_result(stdout: str, returncode: int = 0, stderr: str = ""):
    return subprocess.CompletedProcess(["vol"], returncode, stdout, stderr)


def _dump(workspace: Path) -> str:
    dump = workspace / "memory.raw"
    dump.write_bytes(b"\0" * 4096)
    return str(dump)


@pytest.mark.asyncio
async def test_f5_pe_header_and_shellcode_are_detected_in_renderer_output(workspace):
    rows = [dict(_MZ_ROW, Notes="N/A"), _SHELLCODE_ROW]
    with patch.object(memory.subprocess, "run", return_value=_vol_result(json.dumps(rows))):
        result = await memory.memory_detect_injections(_dump(workspace), _bypass_queue=True)

    assert result.status == "success"
    injected, shellcode = result.data["injections"]
    assert (injected["has_pe_header"], injected["risk"]) == (True, "HIGH")
    assert (shellcode["has_pe_header"], shellcode["risk"]) == (False, "MEDIUM")
    assert shellcode["has_shellcode"] is True
    assert result.data["high_risk_count"] == 1
    assert result.data["severity"] == "CRITICAL"


@pytest.mark.asyncio
@pytest.mark.parametrize("hexdump", ["N/A", "__ __ 4d 5a", "", None])
async def test_f5_unreadable_hexdump_is_not_a_pe_header(workspace, hexdump):
    rows = [dict(_SHELLCODE_ROW, Hexdump=hexdump, Disasm=None)]
    with patch.object(memory.subprocess, "run", return_value=_vol_result(json.dumps(rows))):
        result = await memory.memory_detect_injections(_dump(workspace), _bypass_queue=True)

    assert result.status == "success"
    assert result.data["injections"][0]["has_pe_header"] is False
    assert result.data["injections"][0]["has_shellcode"] is False


# What `vol -r json windows.malfind` prints on stdout, with exit status 1, for a
# dump it cannot analyse.
_VOL_UNSATISFIED = (
    "\nUnsatisfied requirement plugins.Malfind.kernel.layer_name: \n"
    "Unsatisfied requirement plugins.Malfind.kernel.symbol_table_name: \n\n"
    "A translation layer requirement was not fulfilled.\n"
)


@pytest.mark.asyncio
@pytest.mark.parametrize("returncode", [1, 0])
@pytest.mark.parametrize("tool", ["detect_injections", "list_processes", "analyze"])
async def test_failed_volatility_run_is_never_reported_as_a_result(workspace, returncode, tool):
    if tool == "analyze" and returncode == 0:
        pytest.skip("memory_analyze passes through non-JSON output of successful runs")
    dump = _dump(workspace)
    calls = {
        "detect_injections": lambda: memory.memory_detect_injections(dump, _bypass_queue=True),
        "list_processes": lambda: memory.memory_list_processes(dump),
        "analyze": lambda: memory.memory_analyze(dump, _bypass_queue=True),
    }
    output = _vol_result(_VOL_UNSATISFIED, returncode)
    with patch.object(memory.subprocess, "run", return_value=output):
        result = await calls[tool]()

    assert result.status == "error"
    assert result.error_code == "VOLATILITY_ERROR"
    assert "requirement" in result.message


# ── Memory: plugin output files ───────────────────────────────────────────────


def _vol_writing(filename: str | None, commands: list):
    """Fake `vol` that records its command and writes into the `-o` directory."""

    def run(cmd, **_kwargs):
        commands.append(cmd)
        if filename and "-o" in cmd:
            (Path(cmd[cmd.index("-o") + 1]) / filename).write_bytes(b"MZ dumped")
        return _vol_result("[]")

    return run


@pytest.mark.asyncio
async def test_f13_plugin_output_is_confined_to_the_workspace_and_reported(workspace):
    commands: list = []
    with patch.object(memory.subprocess, "run", _vol_writing("file.0x1.dat", commands)):
        result = await memory.memory_analyze(
            _dump(workspace), plugin="windows.dumpfiles", extra_args="--pid 4", _bypass_queue=True
        )

    assert result.status == "success"
    command = commands[0]
    assert command.index("-o") < command.index("windows.dumpfiles")
    output_dir = Path(command[command.index("-o") + 1])
    assert output_dir.is_relative_to(workspace.resolve())
    assert result.data["output_dir"] == str(output_dir)
    assert result.data["output_files"] == [str(output_dir / "file.0x1.dat")]
    assert result.data["output_file_count"] == 1


@pytest.mark.asyncio
async def test_f13_unused_output_directory_is_removed(workspace):
    commands: list = []
    with patch.object(memory.subprocess, "run", _vol_writing(None, commands)):
        result = await memory.memory_analyze(_dump(workspace), _bypass_queue=True)

    assert result.status == "success"
    assert "output_dir" not in result.data
    assert not Path(commands[0][commands[0].index("-o") + 1]).exists()


@pytest.mark.asyncio
async def test_f13_output_directory_cannot_escape_through_a_symlink(workspace, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (workspace / "forensics_dumps").symlink_to(outside, target_is_directory=True)

    with patch.object(memory.subprocess, "run") as run:
        result = await memory.memory_analyze(
            _dump(workspace), plugin="windows.dumpfiles", _bypass_queue=True
        )

    assert result.error_code == "PATH_TRAVERSAL_DETECTED"
    run.assert_not_called()


@pytest.mark.asyncio
async def test_f13_without_an_output_directory_only_non_writing_plugins_run(workspace):
    (workspace / "forensics_dumps").write_text("a file blocks the directory")
    dump = _dump(workspace)
    commands: list = []

    with patch.object(memory.subprocess, "run", _vol_writing(None, commands)):
        dumping = await memory.memory_analyze(dump, plugin="windows.dumpfiles", _bypass_queue=True)
        listing = await memory.memory_analyze(dump, _bypass_queue=True)

    assert dumping.error_code == "OUTPUT_DIR_UNAVAILABLE"
    assert listing.status == "success"
    assert [command[-1] for command in commands] == ["windows.pslist"]


# ── Memory: processes, symbols, strings ───────────────────────────────────────


@pytest.mark.asyncio
async def test_exited_processes_are_not_counted_as_hidden(workspace):
    running = {"PID": 4, "ImageFileName": "System", "ExitTime": None}
    exited = {"PID": 900, "ImageFileName": "done.exe", "ExitTime": "2024-01-01T00:00:00+00:00"}
    unlinked = {"PID": 1337, "ImageFileName": "rootkit.exe", "ExitTime": None}

    def run(cmd, **_kwargs):
        rows = [running, exited, unlinked] if cmd[-1] == "windows.psscan" else [running]
        return _vol_result(json.dumps(rows))

    with patch.object(memory.subprocess, "run", run):
        result = await memory.memory_list_processes(_dump(workspace))

    assert [row["PID"] for row in result.data["hidden_processes"]] == [1337]
    assert result.data["hidden_count"] == 1
    assert [row["PID"] for row in result.data["exited_processes"]] == [900]


@pytest.mark.asyncio
async def test_failed_psscan_does_not_claim_zero_hidden_processes(workspace):
    def run(cmd, **_kwargs):
        if cmd[-1] == "windows.psscan":
            return _vol_result(_VOL_UNSATISFIED, 1)
        return _vol_result('[{"PID": 4, "ImageFileName": "System"}]')

    with patch.object(memory.subprocess, "run", run):
        result = await memory.memory_list_processes(_dump(workspace))

    assert result.status == "success"
    assert result.data["hidden_count"] is None
    assert result.data["psscan_error"]


@pytest.mark.asyncio
async def test_list_symbols_uses_the_isfinfo_plugin(workspace):
    rows = [{"URI": "file:///symbols/windows/ntkrnlmp.pdb/A.json.xz", "Valid": "Unknown"}]
    commands: list = []

    def run(cmd, **_kwargs):
        commands.append(cmd)
        return _vol_result(json.dumps(rows))

    with patch.object(memory.subprocess, "run", run):
        result = await memory.memory_list_symbols(_dump(workspace))

    assert result.status == "success"
    assert commands[0][-1] == "isfinfo.IsfInfo"
    assert "--info" not in commands[0]
    assert result.data["symbol_tables"] == [rows[0]["URI"]]
    assert result.data["symbol_table_count"] == 1
    assert "memory_load_symbols" not in result.data["hint"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "output",
    [
        _vol_result("", 2, "vol: error: unrecognized arguments"),
        _vol_result("usage: vol [-h]"),
    ],
)
async def test_list_symbols_reports_a_rejected_command(workspace, output):
    with patch.object(memory.subprocess, "run", return_value=output):
        result = await memory.memory_list_symbols(_dump(workspace))

    assert result.status == "error"
    assert result.error_code == "VOLATILITY_ERROR"


@pytest.mark.asyncio
@pytest.mark.parametrize("use_strings_binary", [True, False])
async def test_extract_strings_finds_utf16le(workspace, use_strings_binary):
    url = "http://evil-c2.example/gate.php"
    dump = workspace / "wide.raw"
    # An odd leading byte and a chunk-boundary crossing exercise both alignments.
    dump.write_bytes(b"\x01" * 65_531 + url.encode("utf-16-le") + b"\0\0\0ascii_marker_string\0")
    if use_strings_binary:
        try:
            subprocess.run(["strings", "--version"], capture_output=True, timeout=30)
        except FileNotFoundError:
            pytest.skip("strings is not installed")

    # None selects the pure-Python ASCII fallback.
    executable = "strings" if use_strings_binary else None
    with patch.object(memory.shutil, "which", return_value=executable):
        result = await memory.memory_extract_strings(str(dump))

    assert result.status == "success"
    assert result.data["utf16le_strings"] == [url]
    assert result.data["utf16le_string_count"] == 1
    assert "ascii_marker_string" in result.data["strings"]
    assert result.data["string_count"] == result.data["ascii_string_count"] + 1
    assert url in result.data["notable"]["urls"]


@pytest.mark.parametrize("chunk_size", [1, 2, 3, 5, 8, 64])
def test_utf16le_strings_are_independent_of_chunk_boundaries(tmp_path, chunk_size):
    dump = tmp_path / "wide.raw"
    dump.write_bytes(
        b"Z" + "first string".encode("utf-16-le") + b"\x07junk" + "second".encode("utf-16-le")
    )

    values = list(memory._iter_utf16le_strings(dump, 4, chunk_size=chunk_size))

    assert values == [("first string", False), ("second", False)]


@pytest.mark.asyncio
@pytest.mark.parametrize("min_length", [0, -1])
async def test_extract_strings_rejects_non_positive_min_length(workspace, min_length):
    result = await memory.memory_extract_strings(_dump(workspace), min_length=min_length)

    assert result.status == "error"
    assert result.error_code == "INVALID_PARAMETER"


# ── Network ───────────────────────────────────────────────────────────────────


@pytest.fixture()
def scapy():
    return pytest.importorskip("scapy.all")


def _capture(scapy, workspace: Path, packets: list) -> str:
    """Write packets as Ethernet frames so short ones carry link padding."""
    path = workspace / "capture.pcap"
    frames = []
    for timestamp, packet in packets:
        raw = bytes(scapy.Ether(src="aa:aa:aa:aa:aa:aa", dst="bb:bb:bb:bb:bb:bb") / packet)
        frame = scapy.Ether(raw + b"\0" * max(0, 60 - len(raw)))
        frame.time = timestamp
        frames.append(frame)
    scapy.wrpcap(str(path), frames)
    return str(path)


def _tcp(scapy, src, dst, sport, dport, flags="PA", seq=1, payload=b""):
    layer = scapy.IPv6 if ":" in src else scapy.IP
    packet = layer(src=src, dst=dst) / scapy.TCP(sport=sport, dport=dport, flags=flags, seq=seq)
    return packet / scapy.Raw(payload) if payload else packet


def _connection(scapy, start, client, server, sport, dport):
    """One short HTTP-like check-in: handshake, request, response, teardown."""
    return [
        (start, _tcp(scapy, client, server, sport, dport, "S", 100)),
        (start + 0.02, _tcp(scapy, server, client, dport, sport, "SA", 500)),
        (start + 0.04, _tcp(scapy, client, server, sport, dport, "A", 101)),
        (start + 0.05, _tcp(scapy, client, server, sport, dport, "PA", 101, b"GET /b")),
        (start + 0.30, _tcp(scapy, server, client, dport, sport, "PA", 501, b"OK")),
        (start + 0.32, _tcp(scapy, client, server, sport, dport, "FA", 107)),
    ]


async def _c2(path: str):
    result = await network.pcap_extract_c2(path)
    assert result.status == "success"
    return result.data


@pytest.mark.asyncio
async def test_f6_beacon_over_new_connections_is_detected(scapy, workspace):
    packets = []
    for index in range(10):
        packets += _connection(
            scapy, 1000 + 60 * index, "10.0.0.5", "203.0.113.9", 40000 + index, 443
        )

    data = await _c2(_capture(scapy, workspace, packets))

    assert data["beaconing_count"] == 1
    beacon = data["suspected_c2_hosts"][0]
    assert (beacon["src_ip"], beacon["dst_ip"], beacon["dst_port"]) == (
        "10.0.0.5",
        "203.0.113.9",
        443,
    )
    assert beacon["avg_interval_sec"] == 60.0
    assert beacon["detection_basis"] == "connection_starts"
    assert beacon["connection_count"] == 10


@pytest.mark.asyncio
async def test_f6_two_hosts_beaconing_to_one_server_are_both_detected(scapy, workspace):
    packets = []
    for index in range(6):
        packets += _connection(
            scapy, 1000 + 60 * index, "10.0.0.5", "203.0.113.9", 40000 + index, 443
        )
        packets += _connection(
            scapy, 1017 + 60 * index, "10.0.0.6", "203.0.113.9", 41000 + index, 443
        )

    data = await _c2(_capture(scapy, workspace, sorted(packets, key=lambda item: item[0])))

    assert {beacon["src_ip"] for beacon in data["suspected_c2_hosts"]} == {"10.0.0.5", "10.0.0.6"}


@pytest.mark.asyncio
async def test_f6_beacon_by_data_bursts_on_one_connection_is_detected(scapy, workspace):
    client, server = "10.0.0.5", "203.0.113.9"
    packets = []
    for index in range(8):
        start = 1000 + 60 * index
        for part in range(3):
            sequence = 1 + 30 * index + 10 * part
            packets.append(
                (
                    start + part * 0.05,
                    _tcp(scapy, client, server, 50000, 443, "PA", sequence, b"x" * 10),
                )
            )
        packets.append((start + 0.5, _tcp(scapy, server, client, 443, 50000, "PA", 1, b"ok")))

    data = await _c2(_capture(scapy, workspace, packets))

    assert data["beaconing_count"] == 1
    assert data["suspected_c2_hosts"][0]["detection_basis"] == "data_bursts"
    assert data["suspected_c2_hosts"][0]["dst_ip"] == server


@pytest.mark.asyncio
async def test_f6_one_session_to_a_suspicious_port_is_one_indicator(scapy, workspace):
    packets = [
        (1000 + index * index * 0.7, _tcp(scapy, "10.0.0.5", "10.0.0.80", 50000, 8080, seq=index))
        for index in range(6)
    ]

    data = await _c2(_capture(scapy, workspace, packets))

    assert data["suspicious_port_count"] == 1
    assert data["suspicious_port_hits"][0]["packet_count"] == 6
    assert data["c2_indicator_count"] == 1
    assert data["risk_level"] == "HIGH"


@pytest.mark.asyncio
async def test_f6_server_replies_do_not_make_the_client_a_suspect(scapy, workspace):
    # A client using an ephemeral port that is also on the suspicious list.
    packets = _connection(scapy, 1000, "10.0.0.5", "203.0.113.9", 54321, 443)

    data = await _c2(_capture(scapy, workspace, packets))

    assert data["c2_indicator_count"] == 0
    assert data["risk_level"] == "LOW"


@pytest.mark.asyncio
async def test_f6_capture_without_ip_traffic_is_not_rated_low_risk(scapy, workspace):
    data = await _c2(_capture(scapy, workspace, [(1000, scapy.ARP())]))

    assert data["risk_level"] == "UNKNOWN"
    assert data["analyzed_packets"] == 0


@pytest.mark.asyncio
async def test_f11_ipv6_traffic_is_analysed_by_every_tool(scapy, workspace):
    client, server = "2001:db8::5", "2001:db8::bad"
    packets = [
        (
            1000 + 60 * index,
            _tcp(scapy, client, server, 50000, 4444, seq=1 + 7 * index, payload=b"cmd.exe"),
        )
        for index in range(8)
    ]
    query = scapy.IPv6(src=client, dst="2001:db8::53") / scapy.UDP(sport=5000, dport=53)
    packets.append((1600, query / scapy.DNS(qd=scapy.DNSQR(qname="example.org"))))
    path = _capture(scapy, workspace, packets)

    summary = await network.pcap_analyze(path)
    connections = await network.pcap_list_connections(path)
    dns = await network.pcap_extract_dns(path)
    c2 = await _c2(path)
    stream = await network.pcap_reconstruct_stream(
        path, "2001:0db8:0000::0005", "2001:DB8::BAD", 4444
    )

    assert summary.data["unique_sessions"] == 2
    assert summary.data["top_sources"][0]["ip"] == client
    assert connections.data["total_connections"] == 2
    assert dns.data["queries"][0]["src_ip"] == client
    assert c2["beaconing_count"] == 1
    assert c2["suspicious_port_count"] == 1
    assert stream.data["payload_bytes"] == 56
    assert stream.data["printable_ascii"] == "cmd.exe" * 8


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("port", "payload"),
    [
        (80, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
        (445, b"\x00\x00\x00\x20\xfeSMB" + b"A" * 28),
        (
            53,
            b"\x00\x1c\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            b"\x07example\x03com\x00\x00\x01\x00\x01",
        ),
        (389, b"0\x0c\x02\x01\x01`\x07\x02\x01\x03\x04\x00\x80\x00"),
        (88, b"\x00\x00\x00\x0aABCDEFGHIJ"),
        (4444, b"hi"),
    ],
)
@pytest.mark.parametrize("client", ["10.0.0.5", "2001:db8::5"])
async def test_f11_stream_bytes_survive_protocol_dissection(
    scapy, workspace, client, port, payload
):
    server = "2001:db8::9" if ":" in client else "10.0.0.9"
    packets = [
        (1000, _tcp(scapy, client, server, 50000, port, "PA", 1, payload)),
        (1001, _tcp(scapy, client, server, 50000, port, "A", 1 + len(payload))),
    ]

    result = await network.pcap_reconstruct_stream(
        _capture(scapy, workspace, packets), client, server, port
    )

    assert result.data["payload_bytes"] == len(payload)
    assert bytes.fromhex(result.data["hex_dump"]) == payload
    assert result.data["forward_stream"]["gaps"] == []


@pytest.mark.asyncio
async def test_f11_stream_addresses_must_be_ip_addresses(scapy, workspace):
    path = _capture(scapy, workspace, [(1000, _tcp(scapy, "10.0.0.5", "10.0.0.9", 1, 2))])

    result = await network.pcap_reconstruct_stream(path, "host.example", "10.0.0.9", 2)

    assert result.status == "error"
    assert result.error_code == "INVALID_PARAMETER"


@pytest.mark.asyncio
async def test_pcap_analyze_counts_http_and_tls(scapy, workspace):
    packets = [
        (1000, _tcp(scapy, "10.0.0.5", "10.0.0.9", 50000, 80, payload=b"GET / HTTP/1.1\r\n\r\n")),
        (
            1001,
            _tcp(scapy, "10.0.0.9", "10.0.0.5", 8000, 50002, payload=b"HTTP/1.1 200 OK\r\n\r\n"),
        ),
        (
            1002,
            _tcp(
                scapy,
                "10.0.0.5",
                "10.0.0.9",
                50001,
                443,
                payload=b"\x16\x03\x01\x00\x05\x01\0\0\x01\0",
            ),
        ),
        (1003, _tcp(scapy, "10.0.0.5", "10.0.0.9", 50003, 22, payload=b"SSH-2.0-OpenSSH")),
    ]

    result = await network.pcap_analyze(_capture(scapy, workspace, packets))

    assert result.data["protocol_distribution"]["HTTP"] == 2
    assert result.data["protocol_distribution"]["TLS/SSL"] == 1


@pytest.mark.asyncio
async def test_dga_heuristic_needs_a_random_looking_label(scapy, workspace):
    benign = [
        "windowsupdate.com",
        "googleapis.com",
        "cloudflare.com",
        "googleusercontent.com",
        "letsencrypt.org",
        "stackoverflow.com",
        "digitalocean.com",
        "bankofamerica.com",
    ]
    random_looking = [
        "kq3v9xzlpa.ru",
        "abcdefghijklmnop.com",
        "xjwqkzvbtrnm.net",
        "q7h2k9d4f1s8.cc",
        "vhqxoeuwzkjd.io",
    ]
    packets = [
        (
            1000 + index,
            scapy.IP(src="10.0.0.5", dst="10.0.0.1")
            / scapy.UDP(sport=5000 + index, dport=53)
            / scapy.DNS(qd=scapy.DNSQR(qname=name)),
        )
        for index, name in enumerate(benign + random_looking)
    ]

    result = await network.pcap_extract_dns(_capture(scapy, workspace, packets))

    assert [query["domain"] for query in result.data["possible_dga_domains"]] == random_looking
