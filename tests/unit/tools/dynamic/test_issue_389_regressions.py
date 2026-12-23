"""Regression tests for the dynamic/crypto runtime bugs reported in #389."""

from __future__ import annotations

import asyncio
import os
import platform
import shutil
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from reversecore_mcp.tools.crypto import dynamic_extractor, scanner
from reversecore_mcp.tools.dynamic import api_hooker, memory_dumper, network_capture

HAS_CC = shutil.which("clang") or shutil.which("gcc")


# ---------------------------------------------------------------- api_hooker
def test_hook_log_uses_real_fopen():
    src = api_hooker.C_HOOK_TEMPLATE
    start = src.index("static FILE* get_hook_log")
    body = src[start : src.index("}", start)]
    # The log opener must go through dlsym(RTLD_NEXT, "fopen"), never the hooked fopen
    assert "real_fopen()" in body
    assert "return fopen(" not in body


def test_hook_connect_checks_addrlen_and_always_closes():
    src = api_hooker.C_HOOK_TEMPLATE
    connect = src[src.index("int HOOK_FN(connect)(") : src.index("long ptrace(")]
    assert "addrlen >= sizeof(struct sockaddr_in)" in connect
    # The log is opened only after the family check, so non-IPv4 calls leak nothing
    assert connect.index("AF_INET") < connect.index("get_hook_log()")


@pytest.mark.skipif(not HAS_CC, reason="C compiler required")
def test_compile_honors_output_name_and_is_atomic(tmp_path):
    lib, err = api_hooker.compile_api_hook(tmp_path, "my_hook")
    assert err is None and lib is not None
    assert lib.name.startswith("my_hook")
    assert (tmp_path / "hooks" / "my_hook.c").exists()
    assert not list((tmp_path / "hooks").glob(".*.tmp"))


@pytest.mark.skipif(not HAS_CC, reason="C compiler required")
def test_failed_compile_leaves_no_partial_library(tmp_path, monkeypatch):
    def boom(*args, **kwargs):
        # Simulate the compiler writing the output and then failing
        out = Path(args[0][args[0].index("-o") + 1])
        out.write_bytes(b"partial")
        return SimpleNamespace(returncode=1, stderr="boom")

    monkeypatch.setattr(api_hooker.subprocess, "run", boom)
    lib, err = api_hooker.compile_api_hook(tmp_path)
    assert lib is None and "boom" in err
    assert not list((tmp_path / "hooks").glob("*.so")) + list((tmp_path / "hooks").glob("*.dylib"))
    assert not list((tmp_path / "hooks").glob(".*.tmp"))


@pytest.mark.asyncio
async def test_generate_api_hook_library_rejects_path_in_output_name(tmp_path, monkeypatch):
    from reversecore_mcp.core import security

    root = tmp_path.resolve() / "ws"
    root.mkdir()
    monkeypatch.setattr(
        security, "_WORKSPACE_CONFIG", security.WorkspaceConfig(workspace=root, read_only_dirs=())
    )
    result = await api_hooker.generate_api_hook_library(output_name="../evil")
    assert result.status == "error"


@pytest.mark.skipif(
    platform.system() != "Linux" or not HAS_CC, reason="LD_PRELOAD interposition is Linux-only"
)
def test_hook_runs_without_recursion_and_escapes_json(tmp_path):
    import json

    lib, err = api_hooker.compile_api_hook(tmp_path)
    assert lib is not None, err
    prog = tmp_path / "t.c"
    prog.write_text(
        '#include <stdio.h>\nint main(void){ FILE*f=fopen("a\\"b\\nc","r"); if(f) fclose(f);'
        " return 0; }\n"
    )
    exe = tmp_path / "t"
    subprocess.run([shutil.which("gcc") or "cc", str(prog), "-o", str(exe)], check=True)
    log = tmp_path / "log.jsonl"
    env = {**os.environ, "LD_PRELOAD": str(lib), "REVERSECORE_HOOK_LOG": str(log)}
    proc = subprocess.run([str(exe)], env=env, timeout=10)
    assert proc.returncode == 0  # no SIGSEGV from infinite recursion
    records = [json.loads(line) for line in log.read_text().splitlines()]
    assert any(r.get("path") == 'a"b\nc' for r in records)
    assert len(records) == len(log.read_text().splitlines())  # no forged/split lines


# ------------------------------------------------------------ macOS interpose (#398)
def test_hook_templates_register_interpose_tables_for_macos():
    for n in ("fopen", "system", "execve", "connect", "ptrace"):
        assert f"RC_INTERPOSE({n});" in api_hooker.C_HOOK_TEMPLATE
    for n in ("CCCrypt", "CCCryptorCreate", "EVP_EncryptInit_ex", "AES_set_encrypt_key"):
        assert f"RC_INTERPOSE({n});" in dynamic_extractor.CRYPTO_HOOK_TEMPLATE
    # dlsym(RTLD_NEXT) is Linux-only now; macOS resolves originals via the interposee
    assert 'section("__DATA,__interpose")' in api_hooker.C_HOOK_TEMPLATE
    assert 'section("__DATA,__interpose")' in dynamic_extractor.CRYPTO_HOOK_TEMPLATE


@pytest.mark.skipif(platform.system() != "Darwin" or not HAS_CC, reason="macOS only")
def test_macos_api_hook_logs_and_forwards_original_calls(tmp_path):
    lib, err = api_hooker.compile_api_hook(tmp_path)
    assert lib is not None, err
    prog = tmp_path / "t.c"
    prog.write_text(
        "#include <stdio.h>\n#include <stdlib.h>\nint main(void){"
        ' FILE*f=fopen("/etc/hosts","r"); if(!f) return 2; fclose(f);'
        ' return system("exit 7") == (7 << 8) ? 0 : 3; }\n'
    )
    exe = tmp_path / "t"
    subprocess.run(["clang", str(prog), "-o", str(exe)], check=True)
    log = tmp_path / "log.jsonl"
    env = {**os.environ, "DYLD_INSERT_LIBRARIES": str(lib), "REVERSECORE_HOOK_LOG": str(log)}
    proc = subprocess.run([str(exe)], env=env, timeout=10)
    assert proc.returncode == 0  # original fopen/system ran, not just the logger
    apis = log.read_text().splitlines()
    assert any('"api":"fopen"' in line and "/etc/hosts" in line for line in apis)
    assert any('"api":"system"' in line for line in apis)


@pytest.mark.skipif(platform.system() != "Darwin" or not HAS_CC, reason="macOS only")
def test_macos_crypto_hook_logs_cccrypt_and_forwards(tmp_path):
    lib, _, err = dynamic_extractor.compile_crypto_hook(tmp_path)
    assert lib is not None, err
    prog = tmp_path / "t.c"
    prog.write_text(
        "#include <stdio.h>\n#include <CommonCrypto/CommonCryptor.h>\n"
        'int main(void){ unsigned char key[16]="0123456789abcdef", iv[16]={0}, in[16]={1}, out[64];'
        " size_t n=0; int r=CCCrypt(kCCEncrypt,kCCAlgorithmAES,kCCOptionPKCS7Padding,key,16,iv,in,16,out,64,&n);"
        " return (r==0 && n==32) ? 0 : 1; }\n"
    )
    exe = tmp_path / "t"
    subprocess.run(["clang", str(prog), "-o", str(exe)], check=True)
    log = tmp_path / "crypto.jsonl"
    env = {**os.environ, "DYLD_INSERT_LIBRARIES": str(lib), "REVERSECORE_CRYPTO_LOG": str(log)}
    assert subprocess.run([str(exe)], env=env, timeout=10).returncode == 0
    assert "30313233343536373839616263646566" in log.read_text()


# ------------------------------------------------------------ dynamic_extractor
def test_crypto_hook_has_no_fixed_size_reads_or_removed_macros():
    src = dynamic_extractor.CRYPTO_HOOK_TEMPLATE
    assert '"EVP_CIPHER_key_length"' not in src.replace("lookup2", "") or "lookup2" in src
    assert "key ? 32 : 0" not in src
    assert "iv ? 16 : 0" not in src
    assert "EVP_CIPHER_CTX_get_key_length" in src  # OpenSSL 3 spelling is tried first


def test_crypto_hook_never_leaks_file_handles():
    src = dynamic_extractor.CRYPTO_HOOK_TEMPLATE
    for api in (
        "EVP_EncryptUpdate",
        "EVP_DecryptUpdate",
        "AES_set_encrypt_key",
        "AES_set_decrypt_key",
    ):
        body = src[src.index(f"int HOOK_FN({api})(") : src.index(f"int HOOK_FN({api})(") + 400]
        assert "get_crypto_log()" not in body  # logging moved into helpers that close the file


@pytest.mark.skipif(not HAS_CC, reason="C compiler required")
def test_crypto_hook_compiles_without_warnings(tmp_path):
    cc = shutil.which("clang") or shutil.which("gcc")
    (tmp_path / "h.c").write_text(dynamic_extractor.CRYPTO_HOOK_TEMPLATE)
    darwin = platform.system() == "Darwin"
    flags = ["-dynamiclib", "-Wl,-undefined,dynamic_lookup"] if darwin else ["-shared"]
    proc = subprocess.run(
        [
            cc,
            "-Wall",
            "-Wextra",
            *flags,
            "-fPIC",
            "-o",
            str(tmp_path / "h.lib"),
            str(tmp_path / "h.c"),
            "-ldl",
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0 and proc.stderr == ""


def test_parse_crypto_log_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(dynamic_extractor, "_MAX_LOG_EVENTS", 5)
    log = tmp_path / "log"
    log.write_text('{"api":"x"}\n' * 50)
    assert len(dynamic_extractor.parse_crypto_log(log)) == 5
    monkeypatch.setattr(dynamic_extractor, "_MAX_LOG_BYTES", 26)
    monkeypatch.setattr(dynamic_extractor, "_MAX_LOG_EVENTS", 1000)
    assert len(dynamic_extractor.parse_crypto_log(log)) <= 3


@pytest.mark.asyncio
async def test_drain_stream_keeps_only_limit():
    reader = asyncio.StreamReader()
    reader.feed_data(b"a" * 200_000)
    reader.feed_eof()
    out = await dynamic_extractor._drain_stream(reader, 1000)
    assert len(out) == 1000


@pytest.mark.asyncio
async def test_extract_crypto_keys_reports_compile_failure_as_error(tmp_path, monkeypatch):
    from reversecore_mcp.core import security

    root = tmp_path.resolve() / "ws"
    root.mkdir()
    monkeypatch.setattr(
        security, "_WORKSPACE_CONFIG", security.WorkspaceConfig(workspace=root, read_only_dirs=())
    )
    target = root / "prog"
    target.write_text("#!/bin/sh\nexit 0\n")
    target.chmod(0o755)
    monkeypatch.setattr(
        dynamic_extractor,
        "compile_crypto_hook",
        lambda ws: (None, ws / "hooks" / "x.c", "no compiler"),
    )
    result = await dynamic_extractor.extract_crypto_keys_dynamic(str(target))
    assert result.status == "error"


@pytest.mark.asyncio
async def test_extract_crypto_keys_kills_process_group_on_timeout(tmp_path, monkeypatch):
    from reversecore_mcp.core import security

    root = tmp_path.resolve() / "ws"
    root.mkdir()
    monkeypatch.setattr(
        security, "_WORKSPACE_CONFIG", security.WorkspaceConfig(workspace=root, read_only_dirs=())
    )
    marker = root / "child_alive"
    target = root / "prog"
    target.write_text(f"#!/bin/sh\n(sleep 3; touch {marker}) &\nsleep 30\n")
    target.chmod(0o755)
    fake_lib = root / "hooks" / "fake.so"
    fake_lib.parent.mkdir()
    fake_lib.write_bytes(b"")
    monkeypatch.setattr(
        dynamic_extractor, "compile_crypto_hook", lambda ws: (fake_lib, ws / "x.c", None)
    )
    result = await dynamic_extractor.extract_crypto_keys_dynamic(str(target), timeout=1)
    assert result.status == "success" and result.data["timed_out"] is True
    await asyncio.sleep(3.5)
    assert not marker.exists(), "the forked child outlived the timeout"


# --------------------------------------------------------------------- scanner
def test_custom_base64_ignores_standard_alphabet_with_padding():
    std = scanner.STANDARD_B64_ALPHABET
    assert scanner._detect_custom_base64_alphabets(b"\0" * 4 + std + b"=" + b"\0" * 4) == []
    assert scanner._detect_custom_base64_alphabets(b"\0" + std + b"\0") == []


def test_custom_base64_finds_substituted_alphabet_and_offset():
    custom = bytearray(scanner.STANDARD_B64_ALPHABET)
    custom[0], custom[1] = custom[1], custom[0]
    found = scanner._detect_custom_base64_alphabets(b"xx\0" + bytes(custom) + b"\0yy")
    assert [f["file_offset"] for f in found] == [3]


def test_lief_sections_skip_nobits_and_use_rva_only_for_pe(tmp_path, monkeypatch):
    sec = lambda **kw: SimpleNamespace(**kw)  # noqa: E731
    elf = SimpleNamespace(
        imagebase=0x400000,
        sections=[
            sec(name=".bss", offset=0x100, size=0x1000, virtual_address=0x601000, type="NOBITS"),
            sec(name=".data", offset=0x100, size=0x10, virtual_address=0x601000, type="PROGBITS"),
        ],
    )
    fake_lief = SimpleNamespace(
        parse=lambda path: elf, PE=SimpleNamespace(Binary=type("PE", (), {}))
    )
    monkeypatch.setitem(__import__("sys").modules, "lief", fake_lief)
    secs = scanner._extract_lief_sections(tmp_path / "x")
    assert [s["name"] for s in secs] == [".data"]
    assert secs[0]["va"] == 0x601000  # ELF addresses are absolute: imagebase is not added


@pytest.mark.asyncio
async def test_scan_rejects_bad_max_matches_and_oversized_files(tmp_path, monkeypatch):
    from reversecore_mcp.core import security

    root = tmp_path.resolve() / "ws"
    root.mkdir()
    monkeypatch.setattr(
        security, "_WORKSPACE_CONFIG", security.WorkspaceConfig(workspace=root, read_only_dirs=())
    )
    sample = root / "s.bin"
    sample.write_bytes(b"\0" * 1024)
    assert (await scanner.scan_crypto_constants(str(sample), max_matches="5")).status == "error"
    monkeypatch.setattr(scanner, "_MAX_SCAN_BYTES", 100)
    assert (await scanner.scan_crypto_constants(str(sample))).status == "error"


# -------------------------------------------------------------- network_capture
def test_recorder_keeps_packets_when_sniffer_already_stopped(tmp_path):
    written = {}

    class FakeSniffer:
        running = False  # Scapy stops itself at packet_limit
        results = None  # filled in below with real Scapy packets

        def stop(self):
            raise RuntimeError("Not running!")

    class FakePacket:
        """Minimal packet: other tests replace scapy in sys.modules, so avoid real layers."""

        def haslayer(self, name):
            return False

    packets = [FakePacket(), FakePacket()]
    FakeSniffer.results = packets
    recorder = network_capture.LivePcapRecorder(tmp_path / "c.pcap", packet_limit=2)
    recorder.sniffer = FakeSniffer()
    recorder.is_active = True
    recorder.scapy = SimpleNamespace(
        wrpcap=lambda path, pkts: (written.update(pkts=list(pkts)), Path(path).write_bytes(b"x"))
    )
    recorder.stop()
    assert written["pkts"] == packets


@pytest.mark.asyncio
async def test_capture_stops_recorder_on_cancellation(tmp_path, monkeypatch):
    from reversecore_mcp.core import security

    root = tmp_path.resolve() / "ws"
    root.mkdir()
    monkeypatch.setattr(
        security, "_WORKSPACE_CONFIG", security.WorkspaceConfig(workspace=root, read_only_dirs=())
    )
    stopped = []
    monkeypatch.setattr(network_capture.LivePcapRecorder, "start", lambda self: None)
    monkeypatch.setattr(
        network_capture.LivePcapRecorder,
        "stop",
        lambda self: stopped.append(True) or {"total_packets": 0, "protocol_breakdown": {}},
    )
    task = asyncio.create_task(network_capture.capture_network_traffic(duration_seconds=30))
    await asyncio.sleep(0.2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert stopped == [True]


# ---------------------------------------------------------------- memory_dumper
def test_entropy_matches_reference_implementation():
    import math
    from collections import Counter

    data = os.urandom(5000) + b"A" * 3000
    counts = Counter(data)
    expected = round(-sum(c / len(data) * math.log2(c / len(data)) for c in counts.values()), 3)
    assert memory_dumper._calculate_entropy(data) == expected
    assert memory_dumper._calculate_entropy(b"") == 0.0


def test_dump_segment_read_is_bounded(monkeypatch):
    class FakeFile:
        def __init__(self):
            self.reads = []

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def seek(self, pos):
            pass

        def read(self, n):
            self.reads.append(n)
            return b"\0" * n

    fake = FakeFile()
    monkeypatch.setattr("builtins.open", lambda *a, **k: fake)
    out = memory_dumper._dump_linux_segment(1, 0x1000, 10**12, max_bytes=3 * 1024 * 1024 + 5)
    assert len(out) == 3 * 1024 * 1024 + 5
    assert max(fake.reads) <= memory_dumper._READ_CHUNK


@pytest.mark.asyncio
async def test_dump_process_memory_does_not_chmod_sample(tmp_path, monkeypatch):
    from reversecore_mcp.core import security

    root = tmp_path.resolve() / "ws"
    root.mkdir()
    monkeypatch.setattr(
        security, "_WORKSPACE_CONFIG", security.WorkspaceConfig(workspace=root, read_only_dirs=())
    )
    sample = root / "sample.sh"
    sample.write_text("#!/bin/sh\nsleep 5\n")
    sample.chmod(0o644)
    if not memory_dumper._proc_maps_supported():  # stand in for /proc off Linux
        maps = "00400000-00401000 r-xp 00000000 08:01 11 /bin/sh\n"
        monkeypatch.setattr(memory_dumper, "_proc_maps_supported", lambda: True)
        monkeypatch.setattr(memory_dumper, "_read_proc_maps", lambda pid: maps)
        monkeypatch.setattr(memory_dumper, "_dump_linux_segment", lambda *a: b"\x90")
    result = await memory_dumper.dump_process_memory(
        str(sample), filter_permissions="rx", wait_ms=50, timeout=5
    )
    assert result.status == "success"
    assert stat.S_IMODE(sample.stat().st_mode) == 0o644
    assert not [p for p in (root / "tmp").iterdir() if p.name.startswith("sample_")]
