"""
Stack String & Emulation-Based String Decryption Engine.

Recovers dynamically constructed stack strings (byte-by-byte or dword-by-dword local variables)
and extracts decrypted strings from obfuscated loops (XOR, additive, rolling ciphers) via
micro-emulation and disassembly heuristics.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.metrics import track_metrics
from reversecore_mcp.core.r2_helpers import (
    calculate_dynamic_timeout,
    parse_json_output,
    r2_address,
    safe_parse_json_output,
)
from reversecore_mcp.core.result import ToolResult, failure, success
from reversecore_mcp.core.security import validate_file_path
from reversecore_mcp.core.validators import validate_address_format

logger = get_logger(__name__)

_STACK_STORE_BYTE_PATTERN = re.compile(
    r"mov\s+(?:byte\s+)?(?:ptr\s+)?\[\s*(?:r|e)?(?:bp|sp)\s*([+-]\s*0x[0-9a-fA-F]+|[+-]\s*\d+)\s*\]\s*,\s*(0x[0-9a-fA-F]+|\d+)",
    re.IGNORECASE,
)
_STACK_STORE_DWORD_PATTERN = re.compile(
    r"mov\s+(?:dword\s+)?(?:ptr\s+)?\[\s*(?:r|e)?(?:bp|sp)\s*([+-]\s*0x[0-9a-fA-F]+|[+-]\s*\d+)\s*\]\s*,\s*(0x[0-9a-fA-F]+|\d+)",
    re.IGNORECASE,
)
_STACK_STORE_QWORD_PATTERN = re.compile(
    r"mov\s+(?:qword\s+)?(?:ptr\s+)?\[\s*(?:r|e)?(?:bp|sp)\s*([+-]\s*0x[0-9a-fA-F]+|[+-]\s*\d+)\s*\]\s*,\s*(0x[0-9a-fA-F]+|\d+)",
    re.IGNORECASE,
)

_PRINTABLE_ASCII_PATTERN = re.compile(rb"[\x20-\x7e]{4,}")
_PRINTABLE_WIDE_PATTERN = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


async def _run_r2_command(file_path: str | Path, command: str, timeout: int = 30) -> str:
    """Execute a radare2 command using async execution."""
    from reversecore_mcp.core.execution import execute_subprocess_async

    cmd = ["radare2", "-q", "-0", "-c", f"e scr.color=0; {command}", str(file_path)]
    stdout, _ = await execute_subprocess_async(cmd, timeout=timeout)
    return stdout


def _parse_offset(offset_str: str) -> int:
    """Parse stack offset string like '- 0x20' or '+16' into an integer."""
    clean = offset_str.replace(" ", "")
    if clean.startswith("+"):
        val_str = clean[1:]
        return int(val_str, 16) if val_str.startswith("0x") else int(val_str)
    elif clean.startswith("-"):
        val_str = clean[1:]
        return -(int(val_str, 16) if val_str.startswith("0x") else int(val_str))
    else:
        return int(clean, 16) if clean.startswith("0x") else int(clean)


def _parse_val(val_str: str) -> int:
    """Parse integer value from hex or decimal string."""
    clean = val_str.strip()
    return int(clean, 16) if clean.startswith("0x") else int(clean)


def _extract_printable_strings(raw_bytes: bytes, min_len: int = 4) -> list[dict[str, str]]:
    """Extract ASCII and UTF-16LE printable strings from raw bytes buffer."""
    results: list[dict[str, str]] = []

    # ASCII matches
    for m in _PRINTABLE_ASCII_PATTERN.finditer(raw_bytes):
        s = m.group(0).decode("latin-1", errors="ignore").strip()
        if len(s) >= min_len:
            results.append({"type": "ascii", "string": s})

    # Wide matches
    for m in _PRINTABLE_WIDE_PATTERN.finditer(raw_bytes):
        try:
            s = m.group(0).decode("utf-16le", errors="ignore").strip()
            if len(s) >= min_len:
                results.append({"type": "utf-16le", "string": s})
        except Exception:
            pass

    return results


def _stack_pointer_register(ops: list[dict[str, Any]]) -> str:
    """Select the stack-pointer register used by the function's disassembly."""
    text = "\n".join(str(op.get("disasm", "")) for op in ops)
    for pattern, register in (
        (r"\b(?:rsp|rbp)\b", "rsp"),
        (r"\b(?:esp|ebp)\b", "esp"),
        (r"\b(?:sp|[wx]\d{1,2})\b", "sp"),  # ARM and AArch64
    ):
        if re.search(pattern, text, re.IGNORECASE):
            return register
    return "esp"


@track_metrics(tool_name="deobfuscate_strings")
async def deobfuscate_strings_impl(
    file_path: str,
    function_address: str | None = None,
    timeout: int | None = None,
) -> ToolResult:
    """Deobfuscate stack strings and emulated loop strings in a binary.

    Args:
        file_path: Path to the target binary file.
        function_address: Optional function address/name to limit scope (e.g. '0x140001000' or 'main').
        timeout: Maximum execution timeout in seconds.

    Returns:
        ToolResult containing recovered stack strings and emulated loop strings.
        ``analysis_complete`` is False when a function could not be disassembled
        or emulated; an error is returned when no function could be scanned.
    """
    safe_path = validate_file_path(file_path)
    if function_address:
        validate_address_format(function_address, "function_address")
    if not safe_path.exists() or not safe_path.is_file():
        return failure("INVALID_PATH", f"Target file does not exist: {file_path}")

    calc_timeout = calculate_dynamic_timeout(safe_path, base_timeout=timeout or 60)

    recovered_strings: list[dict[str, Any]] = []
    seen_strings: set[str] = set()

    # Step 1: Query functions from radare2
    if function_address:
        functions = [{"offset": function_address, "name": str(function_address)}]
    else:
        afl_output = await _run_r2_command(safe_path, "aa; aflj", timeout=calc_timeout)
        functions = safe_parse_json_output(afl_output) or []

    func_limit = min(len(functions), 100) if functions else 0
    functions_scanned = 0
    disassembly_failed: list[str] = []
    emulation_failed: list[str] = []

    for i in range(func_limit):
        f = functions[i]
        f_offset: Any = r2_address(f)
        f_name = f.get("name", "func")
        if f_offset is None:
            continue

        pdf_cmd = f"af @ {f_offset}; pdfj @ {f_offset}"
        pdf_output = await _run_r2_command(safe_path, pdf_cmd, timeout=min(calc_timeout, 10))
        pdf_data = safe_parse_json_output(pdf_output)
        ops = pdf_data.get("ops", []) if isinstance(pdf_data, dict) else []
        if not ops:
            disassembly_failed.append(f_name)
            continue
        functions_scanned += 1

        # --- Sub-Engine A: Stack String Scanner ---
        # Map stack offset -> byte value
        stack_bytes: dict[int, int] = {}
        has_loop = False

        for op in ops:
            disasm = op.get("disasm", "")
            op_type = op.get("type", "")

            jump_target = op.get("jump")
            op_address = r2_address(op)
            if (
                op_type in ("cjmp", "jmp")
                and jump_target is not None
                and op_address is not None
                and jump_target <= op_address
            ):
                has_loop = True

            # Check byte stores
            m_byte = _STACK_STORE_BYTE_PATTERN.search(disasm)
            if m_byte:
                try:
                    off = _parse_offset(m_byte.group(1))
                    val = _parse_val(m_byte.group(2)) & 0xFF
                    stack_bytes[off] = val
                except (ValueError, IndexError):
                    pass
                continue

            # Check dword stores
            m_dword = _STACK_STORE_DWORD_PATTERN.search(disasm)
            if m_dword:
                try:
                    off = _parse_offset(m_dword.group(1))
                    val = _parse_val(m_dword.group(2)) & 0xFFFFFFFF
                    for b_idx in range(4):
                        stack_bytes[off + b_idx] = (val >> (b_idx * 8)) & 0xFF
                except (ValueError, IndexError):
                    pass
                continue

            # Check qword stores
            m_qword = _STACK_STORE_QWORD_PATTERN.search(disasm)
            if m_qword:
                try:
                    off = _parse_offset(m_qword.group(1))
                    val = _parse_val(m_qword.group(2)) & 0xFFFFFFFFFFFFFFFF
                    for b_idx in range(8):
                        stack_bytes[off + b_idx] = (val >> (b_idx * 8)) & 0xFF
                except (ValueError, IndexError):
                    pass
                continue

        # Reconstruct contiguous chunks from stack_bytes
        if len(stack_bytes) >= 4:
            sorted_offsets = sorted(stack_bytes.keys())
            # Group consecutive offsets
            chunks: list[bytearray] = []
            curr_chunk = bytearray()
            last_off = None

            for off in sorted_offsets:
                b = stack_bytes[off]
                if last_off is None or off == last_off + 1:
                    curr_chunk.append(b)
                else:
                    if len(curr_chunk) >= 4:
                        chunks.append(curr_chunk)
                    curr_chunk = bytearray([b])
                last_off = off

            if len(curr_chunk) >= 4:
                chunks.append(curr_chunk)

            for chunk in chunks:
                extracted = _extract_printable_strings(bytes(chunk))
                for item in extracted:
                    s_val = item["string"]
                    if s_val not in seen_strings:
                        seen_strings.add(s_val)
                        recovered_strings.append(
                            {
                                "address": (
                                    hex(f_offset) if isinstance(f_offset, int) else str(f_offset)
                                ),
                                "function": f_name,
                                "type": "stack_string",
                                "encoding": item["type"],
                                "string": s_val,
                                "confidence": 0.95,
                            }
                        )

        # --- Sub-Engine B: Emulated Loop String Extraction ---
        # If loop was found with arithmetic/XOR, run short ESIL emulation step
        if has_loop:
            try:
                # Emulate and inspect memory in the same Radare2 process so the
                # read observes the ESIL register and memory state.
                stack_register = _stack_pointer_register(ops)
                # ``aeip @`` puts the emulated PC on this function; without
                # it emulation would start at the entry point.
                esil_cmd = f"aei; aeim; aeip @ {f_offset}; aes 500; pxj 128 @ {stack_register}"
                px_output = await _run_r2_command(safe_path, esil_cmd, timeout=min(calc_timeout, 5))
                px_bytes = parse_json_output(px_output)
                if not px_bytes or not isinstance(px_bytes, list):
                    emulation_failed.append(f_name)
                else:
                    raw_stack = bytes(px_bytes)
                    emul_strings = _extract_printable_strings(raw_stack)
                    for item in emul_strings:
                        s_val = item["string"]
                        if s_val not in seen_strings:
                            seen_strings.add(s_val)
                            recovered_strings.append(
                                {
                                    "address": (
                                        hex(f_offset)
                                        if isinstance(f_offset, int)
                                        else str(f_offset)
                                    ),
                                    "function": f_name,
                                    "type": "emulated_loop",
                                    "encoding": item["type"],
                                    "string": s_val,
                                    "confidence": 0.88,
                                }
                            )
            except Exception as e:
                logger.debug(f"ESIL emulation loop scan: {e}")
                emulation_failed.append(f_name)

    if functions_scanned == 0:
        return failure(
            "NO_FUNCTIONS_ANALYZED",
            "No function could be disassembled, so no strings were searched for.",
            hint="Check that radare2 can load the file, or pass a valid function_address.",
        )

    summary = (
        f"Recovered {len(recovered_strings)} deobfuscated strings (stack strings and emulated "
        f"loops) from {functions_scanned} of {len(functions)} functions."
    )
    if disassembly_failed or emulation_failed:
        summary += (
            f" Incomplete: {len(disassembly_failed)} function(s) could not be disassembled and "
            f"{len(emulation_failed)} loop(s) could not be emulated."
        )

    result_payload = {
        "file_path": str(safe_path),
        "total_strings_recovered": len(recovered_strings),
        "recovered_strings": recovered_strings,
        "functions_total": len(functions),
        "functions_scanned": functions_scanned,
        "analysis_complete": not (disassembly_failed or emulation_failed),
        "disassembly_failed_functions": disassembly_failed,
        "emulation_failed_functions": emulation_failed,
        "summary": summary,
    }

    return success(result_payload)
