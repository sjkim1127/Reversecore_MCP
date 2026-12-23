"""Dynamic cryptographic key and IV extraction via user-space API hooking.

Extends LD_PRELOAD (Linux) and DYLD_INSERT_LIBRARIES (macOS) instrumentation
to intercept cryptographic library APIs (OpenSSL EVP/AES, Apple CommonCrypto
CCCrypt/CCCryptorCreate) and capture runtime keys, IVs, and payload buffers.
"""

from __future__ import annotations

import asyncio
import json
import os
import platform
import shlex
import shutil
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any

from reversecore_mcp.core.decorators import log_execution
from reversecore_mcp.core.error_handling import handle_tool_errors
from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.metrics import track_metrics
from reversecore_mcp.core.result import ToolResult, failure, success
from reversecore_mcp.core.security import get_workspace_config, validate_file_path
from reversecore_mcp.tools.dynamic.api_hooker import HOOK_LOADED_EVENT, is_statically_linked
from reversecore_mcp.tools.dynamic.process_supervision import TRACE_ID_ENV, supervise
from reversecore_mcp.tools.dynamic.trace_analysis import CappedBuffer

logger = get_logger(__name__)

CRYPTO_HOOK_TEMPLATE = r"""
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <dlfcn.h>
#include <unistd.h>

/* Platform glue.
 * Linux (LD_PRELOAD): hooks carry the real symbol names; originals come from
 * dlsym(RTLD_NEXT).
 * macOS (DYLD_INSERT_LIBRARIES): dlsym(RTLD_NEXT) returns NULL under the flat
 * namespace, so hooks are registered in a __DATA,__interpose table. dyld does not
 * interpose calls made from the interposing image itself, so calling the plain
 * symbol inside a hook reaches the original. OpenSSL symbols are declared
 * weak_import and resolved with -undefined dynamic_lookup, so this library does not
 * depend on any OpenSSL install; hooks for symbols the target lacks stay inert. */
#ifdef __APPLE__
#define HOOK_FN(n) rc_hook_##n
#define RC_INTERPOSE(n) \
    __attribute__((used)) static struct { const void *hook; const void *orig; } \
    rc_interpose_##n __attribute__((section("__DATA,__interpose"))) = \
    { (const void *)(unsigned long)&rc_hook_##n, (const void *)(unsigned long)&n }
#define RC_RESOLVE(var, n) ((var) = (n))
#else
#define HOOK_FN(n) n
#define RC_INTERPOSE(n)
#define RC_RESOLVE(var, n) do { if (!(var)) (var) = dlsym(RTLD_NEXT, #n); } while (0)
#endif

#define MAX_KEY_BYTES 64
#define MAX_IV_BYTES 32
#define MAX_DATA_PREVIEW 64

static FILE* get_crypto_log(void) {
    const char* path = getenv("REVERSECORE_CRYPTO_LOG");
    if (!path) return NULL;
    return fopen(path, "a");
}

/* Announce that the library is really loaded into the process. Without this,
 * "no calls intercepted" cannot be told apart from "never loaded". */
__attribute__((constructor)) static void announce_loaded(void) {
    FILE* f = get_crypto_log();
    if (!f) return;
    fprintf(f, "{\"api\":\"__hook_loaded\",\"pid\":%d}\n", (int)getpid());
    fclose(f);
}

/* Emit at most max_len bytes of buf as a hex string; never reads past len. */
static void write_hex_field(FILE* f, const unsigned char* buf, size_t len, size_t max_len) {
    if (!buf || len == 0) {
        fprintf(f, "\"\"");
        return;
    }
    size_t n = len < max_len ? len : max_len;
    fprintf(f, "\"");
    for (size_t i = 0; i < n; i++) {
        fprintf(f, "%02x", buf[i]);
    }
    fprintf(f, "\"");
}

#ifdef __APPLE__
extern int EVP_EncryptInit_ex(void*, const void*, void*, const unsigned char*, const unsigned char*) __attribute__((weak_import));
extern int EVP_DecryptInit_ex(void*, const void*, void*, const unsigned char*, const unsigned char*) __attribute__((weak_import));
extern int EVP_CipherInit_ex(void*, const void*, void*, const unsigned char*, const unsigned char*, int) __attribute__((weak_import));
extern int EVP_EncryptUpdate(void*, unsigned char*, int*, const unsigned char*, int) __attribute__((weak_import));
extern int EVP_DecryptUpdate(void*, unsigned char*, int*, const unsigned char*, int) __attribute__((weak_import));
extern int AES_set_encrypt_key(const unsigned char*, const int, void*) __attribute__((weak_import));
extern int AES_set_decrypt_key(const unsigned char*, const int, void*) __attribute__((weak_import));
#endif

/* JSON-escape an identifier coming from the target process (cipher names). */
static void write_json_string(FILE* f, const char* s) {
    fputc('"', f);
    for (; s && *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { fputc('\\', f); fputc(c, f); }
        else if (c < 0x20 || c >= 0x7f) fprintf(f, "\\u%04x", c);
        else fputc(c, f);
    }
    fputc('"', f);
}

/* Look a symbol up under its OpenSSL 3 name first, then the OpenSSL 1.1 name.
 * The 1.1 names are macros in OpenSSL 3, so they may not exist as symbols. */
static void* lookup2(const char* name3, const char* name11) {
    void* p = dlsym(RTLD_DEFAULT, name3);
    return p ? p : dlsym(RTLD_DEFAULT, name11);
}

/* Length of the key/IV the cipher context really uses, or -1 if unknown.
 * Unknown lengths are never guessed: reading a fixed 32/16 bytes from a 16-byte
 * key or 12-byte GCM nonce would over-read the caller's buffer. */
static int ctx_length(void* ctx, const char* name3, const char* name11, int max_len) {
    int (*fn)(const void*) = (int (*)(const void*))lookup2(name3, name11);
    if (!ctx || !fn) return -1;
    int n = fn(ctx);
    return (n > 0 && n <= max_len) ? n : -1;
}

/* Same, but from the cipher object passed to Init_ex (first-step init). */
static int cipher_length(const void* type, const char* name3, const char* name11, int max_len) {
    int (*fn)(const void*) = (int (*)(const void*))lookup2(name3, name11);
    if (!type || !fn) return -1;
    int n = fn(type);
    return (n > 0 && n <= max_len) ? n : -1;
}

static const char* ctx_cipher_name(void* ctx) {
    const void* (*get_cipher)(const void*) =
        (const void* (*)(const void*))lookup2("EVP_CIPHER_CTX_get0_cipher", "EVP_CIPHER_CTX_cipher");
    if (!ctx || !get_cipher) return NULL;
    const void* cipher = get_cipher(ctx);
    if (!cipher) return NULL;
    const char* (*get_name)(const void*) = (const char* (*)(const void*))dlsym(RTLD_DEFAULT, "EVP_CIPHER_get0_name");
    if (get_name) return get_name(cipher);
    int (*get_nid)(const void*) = (int (*)(const void*))lookup2("EVP_CIPHER_get_nid", "EVP_CIPHER_nid");
    const char* (*nid2sn)(int) = (const char* (*)(int))dlsym(RTLD_DEFAULT, "OBJ_nid2sn");
    return (get_nid && nid2sn) ? nid2sn(get_nid(cipher)) : NULL;
}

/* Record one EVP *Init_ex call. enc < 0 means "not applicable". */
static void log_evp_init(const char* api_name, void* ctx, const void* type, const unsigned char* key, const unsigned char* iv, int enc) {
    if (!key && !iv) return;
    FILE* f = get_crypto_log();
    if (!f) return;
    int key_len = key ? ctx_length(ctx, "EVP_CIPHER_CTX_get_key_length", "EVP_CIPHER_CTX_key_length", MAX_KEY_BYTES) : -1;
    int iv_len = iv ? ctx_length(ctx, "EVP_CIPHER_CTX_get_iv_length", "EVP_CIPHER_CTX_iv_length", MAX_IV_BYTES) : -1;
    if (key && key_len < 0) key_len = cipher_length(type, "EVP_CIPHER_get_key_length", "EVP_CIPHER_key_length", MAX_KEY_BYTES);
    if (iv && iv_len < 0) iv_len = cipher_length(type, "EVP_CIPHER_get_iv_length", "EVP_CIPHER_iv_length", MAX_IV_BYTES);
    const char* cname = ctx_cipher_name(ctx);

    fprintf(f, "{\"api\":\"%s\",\"algorithm\":", api_name);
    write_json_string(f, cname ? cname : "EVP_CIPHER");
    if (enc >= 0) fprintf(f, ",\"enc\":%d", enc);
    fprintf(f, ",\"key_bits\":%d,\"key_hex\":", key_len > 0 ? key_len * 8 : 0);
    write_hex_field(f, key, key_len > 0 ? (size_t)key_len : 0, MAX_KEY_BYTES);
    fprintf(f, ",\"iv_hex\":");
    write_hex_field(f, iv, iv_len > 0 ? (size_t)iv_len : 0, MAX_IV_BYTES);
    fprintf(f, "}\n");
    fclose(f);
}

int HOOK_FN(EVP_EncryptInit_ex)(void* ctx, const void* type, void* impl, const unsigned char* key, const unsigned char* iv) {
    static int (*orig_fn)(void*, const void*, void*, const unsigned char*, const unsigned char*) = NULL;
    RC_RESOLVE(orig_fn, EVP_EncryptInit_ex);
    int ret = orig_fn ? orig_fn(ctx, type, impl, key, iv) : 0;
    log_evp_init("EVP_EncryptInit_ex", ctx, type, key, iv, 1);
    return ret;
}

int HOOK_FN(EVP_DecryptInit_ex)(void* ctx, const void* type, void* impl, const unsigned char* key, const unsigned char* iv) {
    static int (*orig_fn)(void*, const void*, void*, const unsigned char*, const unsigned char*) = NULL;
    RC_RESOLVE(orig_fn, EVP_DecryptInit_ex);
    int ret = orig_fn ? orig_fn(ctx, type, impl, key, iv) : 0;
    log_evp_init("EVP_DecryptInit_ex", ctx, type, key, iv, 0);
    return ret;
}

int HOOK_FN(EVP_CipherInit_ex)(void* ctx, const void* type, void* impl, const unsigned char* key, const unsigned char* iv, int enc) {
    static int (*orig_fn)(void*, const void*, void*, const unsigned char*, const unsigned char*, int) = NULL;
    RC_RESOLVE(orig_fn, EVP_CipherInit_ex);
    int ret = orig_fn ? orig_fn(ctx, type, impl, key, iv, enc) : 0;
    log_evp_init("EVP_CipherInit_ex", ctx, type, key, iv, enc);
    return ret;
}

static void log_evp_update(const char* api_name, const unsigned char* in, int inl) {
    if (!in || inl <= 0) return;
    FILE* f = get_crypto_log();
    if (!f) return;
    fprintf(f, "{\"api\":\"%s\",\"data_len\":%d,\"data_preview_hex\":", api_name, inl);
    write_hex_field(f, in, (size_t)inl, MAX_DATA_PREVIEW);
    fprintf(f, "}\n");
    fclose(f);
}

int HOOK_FN(EVP_EncryptUpdate)(void* ctx, unsigned char* out, int* outl, const unsigned char* in, int inl) {
    static int (*orig_fn)(void*, unsigned char*, int*, const unsigned char*, int) = NULL;
    RC_RESOLVE(orig_fn, EVP_EncryptUpdate);
    log_evp_update("EVP_EncryptUpdate", in, inl);
    return orig_fn ? orig_fn(ctx, out, outl, in, inl) : 0;
}

int HOOK_FN(EVP_DecryptUpdate)(void* ctx, unsigned char* out, int* outl, const unsigned char* in, int inl) {
    static int (*orig_fn)(void*, unsigned char*, int*, const unsigned char*, int) = NULL;
    RC_RESOLVE(orig_fn, EVP_DecryptUpdate);
    log_evp_update("EVP_DecryptUpdate", in, inl);
    return orig_fn ? orig_fn(ctx, out, outl, in, inl) : 0;
}

/* OpenSSL low-level AES key schedule */
static void log_aes_key(const char* api_name, const unsigned char* userKey, int bits) {
    if (!userKey || (bits != 128 && bits != 192 && bits != 256)) return;
    FILE* f = get_crypto_log();
    if (!f) return;
    fprintf(f, "{\"api\":\"%s\",\"algorithm\":\"AES\",\"key_bits\":%d,\"key_hex\":", api_name, bits);
    write_hex_field(f, userKey, (size_t)(bits / 8), MAX_KEY_BYTES);
    fprintf(f, ",\"iv_hex\":\"\"}\n");
    fclose(f);
}

int HOOK_FN(AES_set_encrypt_key)(const unsigned char* userKey, const int bits, void* key) {
    static int (*orig_fn)(const unsigned char*, const int, void*) = NULL;
    RC_RESOLVE(orig_fn, AES_set_encrypt_key);
    log_aes_key("AES_set_encrypt_key", userKey, bits);
    return orig_fn ? orig_fn(userKey, bits, key) : -1;
}

int HOOK_FN(AES_set_decrypt_key)(const unsigned char* userKey, const int bits, void* key) {
    static int (*orig_fn)(const unsigned char*, const int, void*) = NULL;
    RC_RESOLVE(orig_fn, AES_set_decrypt_key);
    log_aes_key("AES_set_decrypt_key", userKey, bits);
    return orig_fn ? orig_fn(userKey, bits, key) : -1;
}

/* Apple CommonCrypto CCCrypt / CCCryptorCreate */
static const char* cc_alg_name(uint32_t alg) {
    switch (alg) {
        case 0: return "AES";
        case 1: return "DES";
        case 2: return "3DES";
        case 3: return "CAST";
        case 4: return "RC4";
        case 5: return "RC2";
        case 6: return "Blowfish";
        default: return "CommonCrypto";
    }
}

#ifdef __APPLE__
/* Prototypes for the interposed originals (CommonCrypto.h is not included, so these
 * must not clash with it; the enum arguments are plain 32-bit values in the ABI). */
extern int32_t CCCrypt(uint32_t, uint32_t, uint32_t, const void*, size_t, const void*,
                       const void*, size_t, void*, size_t, size_t*);
extern int32_t CCCryptorCreate(uint32_t, uint32_t, uint32_t, const void*, size_t,
                               const void*, void**);
#endif

/* IV size in bytes for a CommonCrypto algorithm. ECB mode and RC4 take no IV. */
static size_t cc_iv_len(uint32_t alg, uint32_t options) {
    const uint32_t kCCOptionECBMode = 0x0002;
    if ((options & kCCOptionECBMode) || alg == 4) return 0;
    return alg == 0 ? 16 : 8;  /* AES block is 16 bytes; DES/3DES/CAST/RC2/Blowfish are 8 */
}

int32_t HOOK_FN(CCCrypt)(
    uint32_t op, uint32_t alg, uint32_t options,
    const void* key, size_t keyLength, const void* iv,
    const void* dataIn, size_t dataInLength,
    void* dataOut, size_t dataOutAvailable, size_t* dataOutMoved
) {
    static int32_t (*orig_fn)(
        uint32_t, uint32_t, uint32_t,
        const void*, size_t, const void*,
        const void*, size_t, void*, size_t, size_t*
    ) = NULL;
    RC_RESOLVE(orig_fn, CCCrypt);
    FILE* f = get_crypto_log();
    if (f) {
        fprintf(f, "{\"api\":\"CCCrypt\",\"algorithm\":\"%s\",\"op\":%u,\"key_bits\":%zu,\"key_hex\":",
                cc_alg_name(alg), op, keyLength * 8);
        write_hex_field(f, (const unsigned char*)key, keyLength, MAX_KEY_BYTES);
        fprintf(f, ",\"iv_hex\":");
        write_hex_field(f, (const unsigned char*)iv, iv ? cc_iv_len(alg, options) : 0, MAX_IV_BYTES);
        fprintf(f, ",\"data_len\":%zu,\"data_preview_hex\":", dataInLength);
        write_hex_field(f, (const unsigned char*)dataIn, dataInLength, MAX_DATA_PREVIEW);
        fprintf(f, "}\n");
        fclose(f);
    }
    return orig_fn ? orig_fn(op, alg, options, key, keyLength, iv, dataIn, dataInLength, dataOut, dataOutAvailable, dataOutMoved) : -1;
}

int32_t HOOK_FN(CCCryptorCreate)(
    uint32_t op, uint32_t alg, uint32_t options,
    const void* key, size_t keyLength, const void* iv, void** cryptorRef
) {
    static int32_t (*orig_fn)(uint32_t, uint32_t, uint32_t, const void*, size_t, const void*, void**) = NULL;
    RC_RESOLVE(orig_fn, CCCryptorCreate);
    FILE* f = get_crypto_log();
    if (f) {
        fprintf(f, "{\"api\":\"CCCryptorCreate\",\"algorithm\":\"%s\",\"op\":%u,\"key_bits\":%zu,\"key_hex\":",
                cc_alg_name(alg), op, keyLength * 8);
        write_hex_field(f, (const unsigned char*)key, keyLength, MAX_KEY_BYTES);
        fprintf(f, ",\"iv_hex\":");
        write_hex_field(f, (const unsigned char*)iv, iv ? cc_iv_len(alg, options) : 0, MAX_IV_BYTES);
        fprintf(f, "}\n");
        fclose(f);
    }
    return orig_fn ? orig_fn(op, alg, options, key, keyLength, iv, cryptorRef) : -1;
}

RC_INTERPOSE(EVP_EncryptInit_ex);
RC_INTERPOSE(EVP_DecryptInit_ex);
RC_INTERPOSE(EVP_CipherInit_ex);
RC_INTERPOSE(EVP_EncryptUpdate);
RC_INTERPOSE(EVP_DecryptUpdate);
RC_INTERPOSE(AES_set_encrypt_key);
RC_INTERPOSE(AES_set_decrypt_key);
RC_INTERPOSE(CCCrypt);
RC_INTERPOSE(CCCryptorCreate);
"""

HOOKED_CRYPTO_APIS = [
    "EVP_EncryptInit_ex",
    "EVP_DecryptInit_ex",
    "EVP_CipherInit_ex",
    "EVP_EncryptUpdate",
    "EVP_DecryptUpdate",
    "AES_set_encrypt_key",
    "AES_set_decrypt_key",
    "CCCrypt",
    "CCCryptorCreate",
]


def compile_crypto_hook(workspace: Path) -> tuple[Path | None, Path, str | None]:
    """Compile the cryptographic API hooking shared library.

    Returns:
        Tuple of (compiled_lib_path_or_none, c_source_path, error_message_or_none).
    """
    hooks_dir = workspace / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)

    is_darwin = platform.system() == "Darwin"
    ext = ".dylib" if is_darwin else ".so"
    lib_path = hooks_dir / f"librecore_crypto_hook{ext}"
    c_path = hooks_dir / "recore_crypto_hook.c"
    tmp_lib = hooks_dir / f".{lib_path.name}.{os.getpid()}.tmp"

    try:
        c_path.write_text(CRYPTO_HOOK_TEMPLATE, encoding="utf-8")
    except Exception as exc:
        return None, c_path, f"Failed to write crypto hook C source: {exc}"

    compiler = shutil.which("clang") or shutil.which("gcc")
    if not compiler:
        return None, c_path, "No C compiler (clang or gcc) found in PATH."

    compile_cmd: list[str] = [compiler]
    if is_darwin:
        compile_cmd.extend(
            [
                "-dynamiclib",
                "-Wl,-undefined,dynamic_lookup",
                "-o",
                str(tmp_lib),
                str(c_path),
                "-ldl",
            ]
        )
    else:
        compile_cmd.extend(["-shared", "-fPIC", "-o", str(tmp_lib), str(c_path), "-ldl"])

    try:
        proc = subprocess.run(
            compile_cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15
        )
        if proc.returncode != 0:
            return None, c_path, f"Compilation error: {proc.stderr.strip()}"
        os.replace(tmp_lib, lib_path)
        return lib_path, c_path, None
    except Exception as exc:
        return None, c_path, f"Compilation failed: {exc}"
    finally:
        tmp_lib.unlink(missing_ok=True)


_MAX_LOG_BYTES = 8 * 1024 * 1024
_MAX_LOG_EVENTS = 5000
_MAX_CAPTURE_BYTES = 64 * 1024


def _hook_was_loaded(log_path: Path) -> bool:
    """Whether the library's constructor wrote its announcement to the log."""
    try:
        with log_path.open("rb") as handle:
            head = handle.read(_MAX_CAPTURE_BYTES)
    except OSError:
        return False
    return f'{{"api":"{HOOK_LOADED_EVENT}"'.encode() in head


def parse_crypto_log(log_path: Path) -> list[dict[str, Any]]:
    """Parse the intercepted-call records emitted by the crypto hook library.

    The log is written by an untrusted process, so at most ``_MAX_LOG_BYTES`` are
    read and at most ``_MAX_LOG_EVENTS`` records are returned.
    """
    if not log_path.exists():
        return []
    events: list[dict[str, Any]] = []
    try:
        with log_path.open("rb") as handle:
            raw = handle.read(_MAX_LOG_BYTES)
        for line in raw.decode("utf-8", errors="replace").splitlines():
            line_str = line.strip()
            if line_str.startswith("{") and line_str.endswith("}"):
                try:
                    record = json.loads(line_str)
                except Exception:
                    continue
                if isinstance(record, dict) and record.get("api") != HOOK_LOADED_EVENT:
                    events.append(record)
                    if len(events) >= _MAX_LOG_EVENTS:
                        break
    except Exception as exc:
        logger.debug(f"Failed to read crypto hook log: {exc}")
    return events


def _summarize_crypto_events(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Deduplicate extracted keys, IVs, and observed algorithms."""
    unique_keys: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str, str]] = set()
    algorithms: set[str] = set()

    for ev in events:
        alg = str(ev.get("algorithm", "") or "")
        if alg:
            algorithms.add(alg)
        key_hex = str(ev.get("key_hex", "") or "")
        iv_hex = str(ev.get("iv_hex", "") or "")
        if key_hex:
            sig = (alg, key_hex, iv_hex)
            if sig not in seen_pairs:
                seen_pairs.add(sig)
                unique_keys.append(
                    {
                        "api": ev.get("api"),
                        "algorithm": alg or "unknown",
                        "key_bits": ev.get("key_bits"),
                        "key_hex": key_hex,
                        "iv_hex": iv_hex or None,
                    }
                )

    return {
        "total_events": len(events),
        "unique_keys_count": len(unique_keys),
        "algorithms_observed": sorted(algorithms),
        "unique_keys": unique_keys,
    }


@log_execution(tool_name="extract_crypto_keys_dynamic")
@track_metrics("extract_crypto_keys_dynamic")
@handle_tool_errors
async def extract_crypto_keys_dynamic(
    file_path: str | None = None,
    arguments: list[str] | str | None = None,
    stdin_input: str | None = None,
    timeout: int = 15,
    compile_only: bool = False,
) -> ToolResult:
    """Extract runtime cryptographic keys, IVs, and buffers using API hooking.

    Compiles an LD_PRELOAD (Linux) or DYLD_INSERT_LIBRARIES (macOS) shared library
    targeting OpenSSL (EVP_EncryptInit_ex, EVP_DecryptInit_ex, EVP_CipherInit_ex,
    EVP_EncryptUpdate, EVP_DecryptUpdate, AES_set_encrypt_key, AES_set_decrypt_key)
    and Apple CommonCrypto (CCCrypt, CCCryptorCreate). When a target binary is
    provided and compile_only is False, executes it under the hook and parses
    captured keys and IVs.

    Args:
        file_path: Optional path to target executable inside the workspace.
        arguments: Optional CLI arguments to pass to the target executable.
        stdin_input: Optional stdin string to feed to the target executable.
        timeout: Maximum execution time in seconds (1-60).
        compile_only: If True, build the crypto hook library without running a binary.

    Returns:
        ToolResult containing extracted keys, IVs, observed algorithms, and raw events,
        or HOOK_NOT_LOADED when the sample's calls could not be intercepted at all.

    Example:
        >>> result = await extract_crypto_keys_dynamic("/app/workspace/ransom_sim")
        >>> print(result.status)
        'success'
    """
    workspace = get_workspace_config().workspace.resolve()
    timeout = max(1, min(timeout, 60))

    lib_path, c_source_path, compile_err = compile_crypto_hook(workspace)
    is_darwin = platform.system() == "Darwin"
    preload_var = "DYLD_INSERT_LIBRARIES" if is_darwin else "LD_PRELOAD"

    if compile_only or file_path is None:
        data: dict[str, Any] = {
            "status": "success" if lib_path else "warning",
            "c_source_path": str(c_source_path),
            "library_path": str(lib_path) if lib_path else None,
            "compiler_available": lib_path is not None,
            "compilation_warning": compile_err,
            "preload_variable": preload_var,
            "hooked_apis": HOOKED_CRYPTO_APIS,
        }
        msg = (
            f"Compiled crypto key extraction hook library at '{lib_path.name}'."
            if lib_path
            else f"Generated crypto hook source at '{c_source_path.name}'. Compilation warning: {compile_err}"
        )
        return success(data=data, message=msg)

    validated_path = validate_file_path(file_path)
    if lib_path is None or not lib_path.exists():
        return failure(
            "COMPILATION_ERROR",
            f"Cannot execute dynamic key extraction: hook compilation failed ({compile_err}).",
            hint="Install clang or gcc, or call with compile_only=True to inspect the C source.",
        )

    args_list: list[str] = []
    if isinstance(arguments, str):
        args_list = shlex.split(arguments)
    elif isinstance(arguments, list):
        args_list = [str(a) for a in arguments]

    tmp_dir = workspace / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    log_file = tmp_dir / f"crypto_hook_{os.getpid()}_{int(time.time() * 1000)}.log"

    trace_id = uuid.uuid4().hex
    safe_env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(workspace),
        "TMPDIR": str(tmp_dir),
        "LANG": "C.UTF-8",
        preload_var: str(lib_path),
        "REVERSECORE_CRYPTO_LOG": str(log_file),
        TRACE_ID_ENV: trace_id,
    }

    stdout_buf = CappedBuffer(_MAX_CAPTURE_BYTES)
    stderr_buf = CappedBuffer(_MAX_CAPTURE_BYTES)
    t_start = time.perf_counter()
    try:
        proc = await asyncio.create_subprocess_exec(
            str(validated_path),
            *args_list,
            # Never the server's own stdin, which carries the MCP protocol
            stdin=asyncio.subprocess.DEVNULL if stdin_input is None else asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=str(workspace),
            env=safe_env,
            start_new_session=True,
        )
    except Exception as exc:
        return failure(
            "EXECUTION_ERROR",
            f"Execution failed for '{validated_path.name}': {exc}",
            hint="Verify the target is an executable binary for this platform.",
        )

    # Bounded even when a background child keeps the output pipes open; also covers
    # cancellation, so the target and its children are never left running.
    timed_out, survivors = await supervise(
        proc,
        stdin_input.encode("utf-8", errors="replace") if stdin_input else None,
        stdout_buf,
        stderr_buf,
        timeout,
        trace_id,
    )
    duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
    exit_code = -1 if timed_out or proc.returncode is None else proc.returncode
    stdout_text = bytes(stdout_buf.data).decode("utf-8", errors="replace")[:2048]
    stderr_text = bytes(stderr_buf.data).decode("utf-8", errors="replace")[:2048]

    events = parse_crypto_log(log_file)
    hook_loaded = _hook_was_loaded(log_file)
    try:
        log_file.unlink(missing_ok=True)
    except Exception:
        pass

    static = is_statically_linked(validated_path)
    if not events and (static or not hook_loaded):
        reason = (
            "the sample is statically linked, so a preload library cannot intercept its calls"
            if static
            else "the hook library was built but never loaded into the sample "
            "(SIP-protected or hardened binary, incompatible architecture, or the "
            "sample did not start)"
        )
        return failure(
            "HOOK_NOT_LOADED",
            f"No cryptographic calls could be observed: {reason}.",
            hint="Use a static method such as scan_for_crypto_primitives for this sample.",
            exit_code=exit_code,
            timed_out=timed_out,
            stderr_preview=stderr_text,
            surviving_processes=survivors,
        )

    warnings: list[str] = []
    if static:
        warnings.append(
            "The sample is statically linked: these calls were made by programs it started, "
            "and its own calls could not be intercepted."
        )
    if survivors["detected"]:
        warnings.append("The sample left background processes running; see surviving_processes.")

    summary = _summarize_crypto_events(events)

    payload: dict[str, Any] = {
        "file_path": str(validated_path),
        "library_path": str(lib_path),
        "exit_code": exit_code,
        "timed_out": timed_out,
        "duration_ms": duration_ms,
        "hooked_apis": HOOKED_CRYPTO_APIS,
        **summary,
        "events": events[:100],
        "stdout_preview": stdout_text,
        "stderr_preview": stderr_text,
        "surviving_processes": survivors,
    }

    if summary["unique_keys_count"] > 0:
        msg = (
            f"Extracted {summary['unique_keys_count']} unique cryptographic key(s) "
            f"across {summary['total_events']} intercepted call(s) "
            f"({', '.join(summary['algorithms_observed'])})."
        )
    else:
        msg = (
            f"Executed '{validated_path.name}' in {duration_ms} ms (exit code: {exit_code}); "
            f"no hooked cryptographic API calls were intercepted. Statically linked "
            f"crypto code and other APIs are not visible to these hooks."
        )

    return success(data=payload, message=msg, warnings=warnings)
