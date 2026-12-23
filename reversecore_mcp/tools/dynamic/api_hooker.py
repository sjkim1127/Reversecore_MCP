"""User-space API call hooking and runtime instrumentation library.

Provides lightweight LD_PRELOAD (Linux) and DYLD_INSERT_LIBRARIES (macOS)
shared library generation to monitor and intercept high-level API calls:
- File I/O: fopen, open, unlink
- Process execution: system, execve, popen
- Network calls: connect, socket, getaddrinfo
- Anti-analysis bypass: ptrace (spoofs debugger non-presence)
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
from pathlib import Path
from typing import Any, Literal

from reversecore_mcp.core.decorators import log_execution
from reversecore_mcp.core.error_handling import handle_tool_errors
from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.metrics import track_metrics
from reversecore_mcp.core.result import ToolResult, success
from reversecore_mcp.core.security import get_workspace_config, validate_file_path
from reversecore_mcp.core.validators import validate_output_name

logger = get_logger(__name__)

# Standard C hook source code
C_HOOK_TEMPLATE = r"""
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

/* Platform glue.
 * Linux (LD_PRELOAD): the hooks carry the real symbol names and the originals are
 * found with dlsym(RTLD_NEXT).
 * macOS (DYLD_INSERT_LIBRARIES): dlsym(RTLD_NEXT) returns NULL under the flat
 * namespace, so hooks are registered in a __DATA,__interpose table instead. dyld
 * does not interpose calls made from the interposing image itself, so calling the
 * plain symbol from inside a hook reaches the original function. */
#ifdef __APPLE__
#include <sys/ptrace.h>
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

/* The log file must be opened with the REAL fopen: calling the hooked fopen from
 * here would recurse forever. */
static FILE* (*real_fopen(void))(const char *, const char *) {
    static FILE* (*fn)(const char *, const char *) = NULL;
    RC_RESOLVE(fn, fopen);
    return fn;
}

static FILE* get_hook_log(void) {
    const char* path = getenv("REVERSECORE_HOOK_LOG");
    FILE* (*fn)(const char *, const char *) = real_fopen();
    if (!path || !fn) return NULL;
    return fn(path, "a");
}

/* Write a JSON string literal, escaping quotes, backslashes and control bytes so a
 * hostile path or command cannot break out of its field or forge log lines. */
static void put_json_string(FILE *f, const char *s) {
    fputc('"', f);
    for (; s && *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { fputc('\\', f); fputc(c, f); }
        else if (c < 0x20 || c == 0x7f) fprintf(f, "\\u%04x", c);
        else if (c >= 0x80) fprintf(f, "\\u%04x", c);  /* never emit invalid UTF-8 */
        else fputc(c, f);
    }
    fputc('"', f);
}

static void log_string_event(const char *api, const char *key, const char *value, const char *key2, const char *value2) {
    FILE *f = get_hook_log();
    if (!f) return;
    fprintf(f, "{\"api\":\"%s\",\"%s\":", api, key);
    put_json_string(f, value ? value : "");
    if (key2) {
        fprintf(f, ",\"%s\":", key2);
        put_json_string(f, value2 ? value2 : "");
    }
    fputs("}\n", f);
    fclose(f);
}

/* Announce that the library is really loaded into the process. Without this,
 * "no calls intercepted" cannot be told apart from "never loaded". */
__attribute__((constructor)) static void announce_loaded(void) {
    FILE *f = get_hook_log();
    if (!f) return;
    fprintf(f, "{\"api\":\"__hook_loaded\",\"pid\":%d}\n", (int)getpid());
    fclose(f);
}

/* Intercept fopen */
FILE* HOOK_FN(fopen)(const char *pathname, const char *mode) {
    FILE* (*orig_fopen)(const char *, const char *) = real_fopen();
    log_string_event("fopen", "path", pathname, "mode", mode);
    return orig_fopen ? orig_fopen(pathname, mode) : NULL;
}

/* Intercept system */
int HOOK_FN(system)(const char *command) {
    static int (*orig_system)(const char *) = NULL;
    RC_RESOLVE(orig_system, system);
    log_string_event("system", "command", command, NULL, NULL);
    return orig_system ? orig_system(command) : -1;
}

/* Intercept execve */
int HOOK_FN(execve)(const char *pathname, char *const argv[], char *const envp[]) {
    static int (*orig_execve)(const char *, char *const[], char *const[]) = NULL;
    RC_RESOLVE(orig_execve, execve);
    log_string_event("execve", "pathname", pathname, NULL, NULL);
    return orig_execve ? orig_execve(pathname, argv, envp) : -1;
}

/* Intercept connect (IPv4) */
int HOOK_FN(connect)(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    static int (*orig_connect)(int, const struct sockaddr *, socklen_t) = NULL;
    RC_RESOLVE(orig_connect, connect);
    /* Only read sockaddr_in fields when the caller really passed that much memory */
    if (addr && addrlen >= sizeof(struct sockaddr_in) && addr->sa_family == AF_INET) {
        FILE *f = get_hook_log();
        if (f) {
            const struct sockaddr_in *in = (const struct sockaddr_in *)addr;
            char ip[INET_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET, &(in->sin_addr), ip, INET_ADDRSTRLEN);
            fprintf(f, "{\"api\":\"connect\",\"ip\":\"%s\",\"port\":%d}\n", ip, ntohs(in->sin_port));
            fclose(f);
        }
    }
    return orig_connect ? orig_connect(sockfd, addr, addrlen) : -1;
}

/* Anti-debugging bypass: spoof ptrace to always succeed */
#ifdef __APPLE__
int rc_hook_ptrace(int request, pid_t pid, caddr_t addr, int data) {
#else
long ptrace(int request, pid_t pid, void *addr, void *data) {
#endif
    (void)pid; (void)addr; (void)data;
    FILE *f = get_hook_log();
    if (f) {
        fprintf(f, "{\"api\":\"ptrace\",\"request\":%d,\"spoofed\":true}\n", request);
        fclose(f);
    }
    return 0; // Pretend debugger check passed cleanly
}

RC_INTERPOSE(fopen);
RC_INTERPOSE(system);
RC_INTERPOSE(execve);
RC_INTERPOSE(connect);
RC_INTERPOSE(ptrace);
"""

SUPPORTED_APIS = ["fopen", "system", "execve", "connect", "ptrace"]

# Written by the library's constructor; not an intercepted call
HOOK_LOADED_EVENT = "__hook_loaded"


def compile_api_hook(
    workspace: Path, output_name: str | None = None
) -> tuple[Path | None, str | None]:
    """Compile the API hooking C source into a shared library.

    The library is built under a temporary name and moved into place only after a
    successful compile, so a failed or interrupted build never leaves a truncated
    library that a later ``LD_PRELOAD`` would load.

    Args:
        workspace: Workspace directory; output goes to ``<workspace>/hooks``.
        output_name: Optional bare base name for the generated files.

    Returns:
        Tuple of (path_to_compiled_library, error_message_if_failed).
    """
    hooks_dir = workspace / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)

    is_darwin = platform.system() == "Darwin"
    ext = ".dylib" if is_darwin else ".so"
    base = output_name or "recore_hook"
    lib_path = hooks_dir / (f"lib{base}{ext}" if not output_name else f"{base}{ext}")
    c_path = hooks_dir / f"{base}.c"
    tmp_lib = hooks_dir / f".{lib_path.name}.{os.getpid()}.tmp"

    try:
        c_path.write_text(C_HOOK_TEMPLATE, encoding="utf-8")
    except Exception as exc:
        return None, f"Failed to write C hook source: {exc}"

    # Locate compiler (clang or gcc)
    compiler = shutil.which("clang") or shutil.which("gcc")
    if not compiler:
        return None, "No C compiler (clang or gcc) found in PATH."

    compile_cmd: list[str] = [compiler]
    if is_darwin:
        compile_cmd.extend(["-dynamiclib", "-o", str(tmp_lib), str(c_path), "-ldl"])
    else:
        compile_cmd.extend(["-shared", "-fPIC", "-o", str(tmp_lib), str(c_path), "-ldl"])

    try:
        proc = subprocess.run(
            compile_cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10
        )
        if proc.returncode != 0:
            return None, f"Compilation error: {proc.stderr.strip()}"
        os.replace(tmp_lib, lib_path)
        return lib_path, None
    except Exception as exc:
        return None, f"Compilation failed: {exc}"
    finally:
        tmp_lib.unlink(missing_ok=True)


def is_statically_linked(path: Path) -> bool:
    """Whether ``path`` is an ELF executable without a dynamic loader (PT_INTERP).

    Such a program never loads a preload library.
    """
    try:
        with path.open("rb") as handle:
            header = handle.read(64)
            if len(header) < 52 or header[:4] != b"\x7fELF":
                return False
            is_64 = header[4] == 2
            order: Literal["little", "big"] = "big" if header[5] == 2 else "little"

            def field(offset: int, size: int) -> int:
                return int.from_bytes(header[offset : offset + size], order)

            table = field(0x20, 8) if is_64 else field(0x1C, 4)
            entry_size = field(0x36, 2) if is_64 else field(0x2A, 2)
            count = field(0x38, 2) if is_64 else field(0x2C, 2)
            if not count or entry_size < 4:
                return False
            for index in range(count):
                handle.seek(table + index * entry_size)
                if int.from_bytes(handle.read(4), order) == 3:  # PT_INTERP
                    return False
            return True
    except OSError:
        return False


def parse_hook_log(log_path: Path) -> list[dict[str, Any]]:
    """Parse JSON lines emitted by the hook library into structured records."""
    if not log_path.exists():
        return []

    calls: list[dict[str, Any]] = []
    try:
        for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line_str = line.strip()
            if line_str.startswith("{") and line_str.endswith("}"):
                try:
                    calls.append(json.loads(line_str))
                except Exception:
                    pass
    except Exception as exc:
        logger.debug(f"Failed to read hook log: {exc}")
    return calls


@log_execution(tool_name="generate_api_hook_library")
@track_metrics("generate_api_hook_library")
@handle_tool_errors
async def generate_api_hook_library(
    output_name: str | None = None,
) -> ToolResult:
    """Generate and compile a user-space API hooking shared library for sandbox dynamic analysis.

    Produces an LD_PRELOAD (Linux) or DYLD_INSERT_LIBRARIES (macOS) shared library that
    intercepts high-risk API calls (filesystem, process execution, socket connects) and
    spoofs anti-debugging checks (ptrace) to observe binary behavior without virtualization.

    Args:
        output_name: Optional prefix or name for the generated hook files.

    Returns:
        ToolResult with source code path, compiled library path, supported APIs, and usage command.

    Example:
        >>> result = await generate_api_hook_library()
        >>> print(result.status)
        'success'
    """
    if output_name is not None:
        validate_output_name(output_name)
    workspace = get_workspace_config().workspace.resolve()
    hooks_dir = workspace / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)

    lib_path, err = compile_api_hook(workspace, output_name)
    c_source_path = hooks_dir / f"{output_name or 'recore_hook'}.c"

    validated_src = validate_file_path(str(c_source_path))
    validated_lib = validate_file_path(str(lib_path)) if lib_path and lib_path.exists() else None

    is_darwin = platform.system() == "Darwin"
    preload_var = "DYLD_INSERT_LIBRARIES" if is_darwin else "LD_PRELOAD"
    usage_example = (
        f"{preload_var}={validated_lib} REVERSECORE_HOOK_LOG=/tmp/hook.log <binary>"
        if validated_lib
        else f"{preload_var}=<compiled_library> <binary>"
    )

    data: dict[str, Any] = {
        "status": "success" if validated_lib else "warning",
        "c_source_path": str(validated_src),
        "library_path": str(validated_lib) if validated_lib else None,
        "compiler_available": validated_lib is not None,
        "compilation_warning": err,
        "supported_apis": SUPPORTED_APIS,
        "usage_example": usage_example,
        "features": [
            "File open/access logging (fopen)",
            "Command execution logging (system, execve)",
            "Network connection logging (connect)",
            "Anti-debugging bypass (ptrace spoofing)",
        ],
    }

    msg = (
        f"Generated API hook library at '{validated_lib.name}' with {len(SUPPORTED_APIS)} intercepted APIs."
        if validated_lib
        else f"Generated C hook source at '{validated_src.name}'. Compilation warning: {err}"
    )

    return success(data=data, message=msg)
