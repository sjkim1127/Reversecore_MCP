import atexit
import concurrent.futures
import copy
import threading
from collections import OrderedDict
from concurrent.futures.process import BrokenProcessPool
from itertools import islice
from typing import Any, cast

from reversecore_mcp.core import json_utils as json
from reversecore_mcp.core.config import get_config
from reversecore_mcp.core.decorators import log_execution
from reversecore_mcp.core.error_handling import handle_tool_errors
from reversecore_mcp.core.metrics import track_metrics
from reversecore_mcp.core.next_tool_hints import build_lief_hints, finalize_hints

# Use high-performance JSON implementation (3-5x faster)
from reversecore_mcp.core.process_pool import isolated_process_pool
from reversecore_mcp.core.result import ToolResult, failure, success
from reversecore_mcp.core.security import validate_file_path
from reversecore_mcp.tools.analysis.die_tools import (
    _macho_section_permissions,
    calculate_shannon_entropy,
    detect_section_anomalies,
    get_entropy_category,
    inspect_binary_overlay,
    is_standard_section_name,
)


class _LIEFResultCache:
    """Thread-safe in-memory LRU cache for parsed LIEF metadata."""

    def __init__(self, maxsize: int = 32):
        self._maxsize = maxsize
        self._cache: OrderedDict[tuple[str, int, int], dict[str, Any]] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: tuple[str, int, int]) -> dict[str, Any] | None:
        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
                return self._cache[key]
            return None

    def set(self, key: tuple[str, int, int], value: dict[str, Any]) -> None:
        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
            self._cache[key] = value
            if len(self._cache) > self._maxsize:
                self._cache.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._cache)


_lief_cache = _LIEFResultCache(maxsize=32)

_lief_pool: concurrent.futures.ProcessPoolExecutor | None = None
_lief_pool_lock = threading.Lock()


def _get_lief_pool() -> concurrent.futures.ProcessPoolExecutor:
    """Get or create the shared ProcessPoolExecutor for LIEF isolation."""
    global _lief_pool
    with _lief_pool_lock:
        if _lief_pool is None:
            _lief_pool = isolated_process_pool()
        return _lief_pool


def _reset_lief_pool(shutdown_old: bool = True) -> None:
    """Reset the shared ProcessPoolExecutor after a crash or timeout."""
    global _lief_pool
    with _lief_pool_lock:
        if _lief_pool is not None:
            if shutdown_old:
                try:
                    _lief_pool.shutdown(wait=False, cancel_futures=True)
                except Exception:
                    pass
            _lief_pool = None


@atexit.register
def _cleanup_lief_pool() -> None:
    """Clean shutdown of the shared process pool on interpreter exit."""
    _reset_lief_pool(shutdown_old=True)


def _extract_sections(binary: Any) -> list[dict[str, Any]]:
    """Extract enhanced section information from binary."""
    if not hasattr(binary, "sections") or not binary.sections:
        return []

    sections = []
    format_name = str(getattr(binary, "format", "")).split(".")[-1].upper()

    for section in binary.sections:
        name = getattr(section, "name", "")
        v_addr = getattr(section, "virtual_address", 0)
        size = getattr(section, "size", 0)
        v_size = getattr(section, "virtual_size", size)
        entropy = getattr(section, "entropy", None)
        offset = getattr(section, "offset", 0)

        is_writable = False
        is_executable = False
        if hasattr(section, "has_characteristic"):
            try:
                import lief

                char_enum = getattr(
                    lief.PE,
                    "SECTION_CHARACTERISTICS",
                    getattr(getattr(lief.PE, "Section", None), "CHARACTERISTICS", None),
                )
                if char_enum is not None:
                    is_writable = bool(section.has_characteristic(char_enum.MEM_WRITE))
                    is_executable = bool(section.has_characteristic(char_enum.MEM_EXECUTE))
            except Exception:
                pass
        elif format_name == "MACHO" and getattr(section, "has_segment", False) is True:
            is_writable, is_executable = _macho_section_permissions(section)
        elif hasattr(section, "flags"):
            try:
                flags_val = int(section.flags)
                is_writable = bool(flags_val & 0x1)
                is_executable = bool(flags_val & 0x4)
            except Exception:
                pass

        is_std = is_standard_section_name(name, format_name)

        sections.append(
            {
                "name": name,
                "virtual_address": (hex(v_addr) if isinstance(v_addr, int) else str(v_addr)),
                "size": size,
                "virtual_size": v_size,
                "raw_size": size,
                "raw_offset": offset,
                "entropy": round(entropy, 2) if entropy is not None else None,
                "is_writable": is_writable,
                "is_executable": is_executable,
                "is_standard_name": is_std,
            }
        )

    return sections


def _check_dyn_flag(entry: Any, expected_flag: Any, bitmask: int) -> bool:
    """Check whether a dynamic flags entry contains an eager-binding flag."""
    if entry is None:
        return False

    # 1. LIEF has() method (e.g. DynamicEntryFlags.has())
    if hasattr(entry, "has") and callable(entry.has) and expected_flag is not None:
        try:
            if entry.has(expected_flag):
                return True
        except Exception:
            pass

    # 2. Check flags attribute or entry directly (iterable / __contains__)
    flags_val = getattr(entry, "flags", entry)
    if flags_val is not None:
        if hasattr(flags_val, "__contains__") and expected_flag is not None:
            try:
                if expected_flag in flags_val:
                    return True
            except Exception:
                pass
        if isinstance(flags_val, (list, tuple, set)):
            for f in flags_val:
                if (
                    f == expected_flag
                    or str(f).endswith("BIND_NOW")
                    or str(f).endswith(".NOW")
                    or f == bitmask
                ):
                    return True

    # 3. Bitwise mask check on integer value
    val = getattr(entry, "value", entry if isinstance(entry, int) else None)
    if isinstance(val, int) and (val & bitmask) != 0:
        return True

    return False


def _extract_mitigations(binary: Any) -> dict[str, Any]:
    """Extract exploit mitigations from binary.

    ``False`` (``"None"`` for relro) means the protection is absent. ``None``
    means it was not determined: unsupported format, a parse failure, or a
    protection that the format does not have.
    """
    mitigations: dict[str, Any] = dict.fromkeys(
        ("nx", "pie", "canary", "relro", "cfg", "safeseh", "dynamic_base")
    )

    try:
        import lief

        # Resolve enum classes safely across LIEF versions (0.13 - 0.17+)
        elf_dyn_tags = getattr(
            lief.ELF,
            "DYNAMIC_TAGS",
            getattr(getattr(lief.ELF, "DynamicEntry", None), "TAG", None),
        )
        elf_dyn_flags = getattr(
            lief.ELF,
            "DYNAMIC_FLAGS",
            getattr(getattr(lief.ELF, "DynamicEntryFlags", None), "FLAG", None),
        )
        elf_dyn_flags_1 = getattr(
            lief.ELF,
            "DYNAMIC_FLAGS_1",
            getattr(getattr(lief.ELF, "DynamicEntryFlags", None), "FLAG", None),
        )
        elf_seg_types = getattr(
            lief.ELF,
            "SEGMENT_TYPES",
            getattr(getattr(lief.ELF, "Segment", None), "TYPE", None),
        )
        pe_dll_chars = getattr(
            lief.PE,
            "DLL_CHARACTERISTICS",
            getattr(getattr(lief.PE, "OptionalHeader", None), "DLL_CHARACTERISTICS", None),
        )

        if isinstance(binary, lief.ELF.Binary):
            # PE-only protections keep their historical False for ELF
            mitigations.update(cfg=False, safeseh=False, dynamic_base=False)
            mitigations["nx"] = binary.has_nx
            mitigations["pie"] = binary.is_pie

            # Check for canary (__stack_chk_fail)
            if hasattr(binary, "imported_symbols"):
                mitigations["canary"] = any(
                    sym.name == "__stack_chk_fail" for sym in binary.imported_symbols
                )

            # Check for RELRO
            has_bind_now = False
            has_relro = False
            if hasattr(binary, "segments") and elf_seg_types is not None:
                for segment in binary.segments:
                    if segment.type == getattr(elf_seg_types, "GNU_RELRO", None):
                        has_relro = True

            try:
                dyn_entry_cls = getattr(lief.ELF, "DynamicEntry", None)
                typed_dyn_tags = getattr(dyn_entry_cls, "TAG", None)
                dyn_flags_cls = getattr(lief.ELF, "DynamicEntryFlags", None)
                typed_dyn_flags = getattr(dyn_flags_cls, "FLAG", None)

                flags_tag = getattr(elf_dyn_tags, "FLAGS", None) or getattr(
                    typed_dyn_tags, "FLAGS", None
                )
                flags_1_tag = getattr(elf_dyn_tags, "FLAGS_1", None) or getattr(
                    typed_dyn_tags, "FLAGS_1", None
                )
                bind_now_tag = getattr(elf_dyn_tags, "BIND_NOW", None) or getattr(
                    typed_dyn_tags, "BIND_NOW", None
                )

                bind_now_flag = getattr(elf_dyn_flags, "BIND_NOW", None) or getattr(
                    typed_dyn_flags, "BIND_NOW", None
                )
                now_flag = (
                    getattr(elf_dyn_flags_1, "NOW", None)
                    or getattr(elf_dyn_flags, "NOW", None)
                    or getattr(typed_dyn_flags, "NOW", None)
                )

                # 1. Standalone DT_BIND_NOW dynamic tag
                if bind_now_tag is not None and hasattr(binary, "has"):
                    try:
                        if binary.has(cast(Any, bind_now_tag)):
                            has_bind_now = True
                    except Exception:
                        pass

                # 2. DT_FLAGS with DF_BIND_NOW (0x8)
                if not has_bind_now and flags_tag is not None and hasattr(binary, "has"):
                    try:
                        if binary.has(cast(Any, flags_tag)):
                            flags_entry = binary.get(cast(Any, flags_tag))
                            if _check_dyn_flag(flags_entry, bind_now_flag, bitmask=0x8):
                                has_bind_now = True
                    except Exception:
                        pass

                # 3. DT_FLAGS_1 with DF_1_NOW (0x1)
                if not has_bind_now and flags_1_tag is not None and hasattr(binary, "has"):
                    try:
                        if binary.has(cast(Any, flags_1_tag)):
                            flags_1_entry = binary.get(cast(Any, flags_1_tag))
                            if _check_dyn_flag(flags_1_entry, now_flag, bitmask=0x1):
                                has_bind_now = True
                    except Exception:
                        pass

                # 4. Fallback search across dynamic_entries if present
                if not has_bind_now and hasattr(binary, "dynamic_entries"):
                    try:
                        for entry in binary.dynamic_entries:
                            etag = getattr(entry, "tag", None)
                            if (
                                (bind_now_tag is not None and etag == bind_now_tag)
                                or str(etag).endswith("BIND_NOW")
                                or etag == 24
                            ):
                                has_bind_now = True
                                break
                            if (
                                (flags_tag is not None and etag == flags_tag)
                                or str(etag).endswith(".FLAGS")
                            ) and _check_dyn_flag(entry, bind_now_flag, bitmask=0x8):
                                has_bind_now = True
                                break
                            if (
                                (flags_1_tag is not None and etag == flags_1_tag)
                                or str(etag).endswith("FLAGS_1")
                            ) and _check_dyn_flag(entry, now_flag, bitmask=0x1):
                                has_bind_now = True
                                break
                    except Exception:
                        pass
            except Exception:  # nosec B110
                pass

            if has_relro and has_bind_now:
                mitigations["relro"] = "Full"
            elif has_relro:
                mitigations["relro"] = "Partial"
            else:
                mitigations["relro"] = "None"

        elif isinstance(binary, lief.MachO.Binary):
            mitigations["nx"] = bool(binary.has_nx)
            mitigations["pie"] = bool(binary.is_pie)
            mitigations["canary"] = any(
                sym.name in ("___stack_chk_fail", "___stack_chk_guard")
                for sym in binary.imported_symbols
            )

        elif isinstance(binary, lief.PE.Binary):
            mitigations["relro"] = "None"  # ELF-only protection
            has_opt = bool(getattr(binary, "has_opt_header", hasattr(binary, "optional_header")))
            if has_opt:
                opt_hdr = getattr(binary, "optional_header", None)
                if opt_hdr is not None and pe_dll_chars is not None:
                    dll_chars = getattr(opt_hdr, "dll_characteristics_lists", [])
                    nx_compat = getattr(pe_dll_chars, "NX_COMPAT", None)
                    dyn_base = getattr(pe_dll_chars, "DYNAMIC_BASE", None)
                    guard_cf = getattr(pe_dll_chars, "GUARD_CF", None)
                    mitigations["nx"] = nx_compat in dll_chars if nx_compat else False
                    mitigations["dynamic_base"] = dyn_base in dll_chars if dyn_base else False
                    mitigations["cfg"] = guard_cf in dll_chars if guard_cf else False
                    mitigations["pie"] = mitigations["dynamic_base"]  # ASLR essentially

            has_config = bool(
                getattr(binary, "has_load_config", getattr(binary, "has_configuration", False))
            )
            # Check for SafeSEH
            try:
                safeseh = False
                if has_config:
                    load_config = getattr(binary, "load_configuration", None)
                    if load_config is not None:
                        table = getattr(load_config, "se_handler_table", 0)
                        count = getattr(load_config, "se_handler_count", 0)
                        safeseh = bool(table != 0 and count > 0)
                mitigations["safeseh"] = safeseh
            except Exception:  # nosec B110
                pass

            # Check for stack cookie (__security_cookie)
            try:
                cookie = 0
                if has_config:
                    load_config = getattr(binary, "load_configuration", None)
                    if load_config is not None:
                        cookie = getattr(load_config, "security_cookie", 0)
                mitigations["canary"] = cookie != 0
            except Exception:  # nosec B110
                pass
    except Exception:  # nosec B110
        pass

    return mitigations


def _extract_symbols(binary: Any, max_imports: int = 100, max_exports: int = 100) -> dict[str, Any]:
    """Extract symbol information (imports/exports) from binary.

    Args:
        binary: LIEF binary object
        max_imports: Maximum number of imports to extract (P2 memory protection)
        max_exports: Maximum number of exports to extract (P2 memory protection)
    """
    symbols: dict[str, Any] = {}

    if hasattr(binary, "imported_functions") and binary.imported_functions:
        # Use islice with configurable limit
        symbols["imported_functions"] = [
            str(func) for func in islice(binary.imported_functions, max_imports)
        ]

    if hasattr(binary, "exported_functions") and binary.exported_functions:
        # Use islice with configurable limit
        symbols["exported_functions"] = [
            str(func) for func in islice(binary.exported_functions, max_exports)
        ]

    # PE-specific imports/exports
    if hasattr(binary, "imports") and binary.imports:
        # Use islice to avoid creating intermediate list
        # OPTIMIZATION: Extract function list creation outside the dict to avoid
        # nested comprehension inside loop
        formatted_imports: list[dict[str, Any]] = []
        for imp in islice(binary.imports, min(20, max_imports // 5)):
            entries = getattr(imp, "entries", [])
            # Process entries directly without intermediate list conversion
            # Build function list separately for better performance
            func_list = []
            if entries:
                for f in islice(entries, 20):
                    func_list.append(str(f))

            formatted_imports.append(
                {
                    "name": getattr(imp, "name", "unknown"),
                    "functions": func_list,
                }
            )
        if formatted_imports:
            symbols["imports"] = formatted_imports

    if hasattr(binary, "exports") and binary.exports:
        # Use islice to avoid creating intermediate list
        formatted_exports: list[dict[str, Any]] = []
        for exp in islice(binary.exports, 100):
            formatted_exports.append(
                {
                    "name": getattr(exp, "name", "unknown"),
                    "address": hex(exp.address) if hasattr(exp, "address") else None,
                }
            )
        if formatted_exports:
            symbols["exports"] = formatted_exports

    return symbols


def _format_lief_output(result: dict[str, Any], format: str) -> str:
    """Format LIEF parsing result as JSON or text."""
    if format.lower() == "json":
        return json.dumps(result, indent=2)

    # Text format - optimize by using list comprehension and avoiding repeated slicing
    lines = [f"Format: {result.get('format', 'Unknown')}"]
    if result.get("entry_point"):
        lines.append(f"Entry Point: {result['entry_point']}")

    entropy_info = result.get("entropy")
    if entropy_info and isinstance(entropy_info, dict):
        lines.append(
            f"Entropy: {entropy_info.get('overall_file')} ({entropy_info.get('category')})"
        )

    overlay_info = result.get("overlay")
    if overlay_info and isinstance(overlay_info, dict) and overlay_info.get("has_overlay"):
        ratio = overlay_info.get("ratio", 0.0) or 0.0
        lines.append(
            f"Overlay: {overlay_info.get('payload_type')} ({overlay_info.get('size')} bytes, {ratio * 100:.1f}%)"
        )

    anomalies = result.get("section_anomalies")
    if anomalies and isinstance(anomalies, list):
        lines.append(f"\nSection Anomalies ({len(anomalies)}):")
        for a in anomalies[:5]:
            lines.append(f"  - [{a.get('severity', '').upper()}] {a.get('description')}")

    mitigations = result.get("mitigations")
    if mitigations:
        lines.append("\nExploit Mitigations:")
        for k, v in mitigations.items():
            lines.append(f"  - {k.upper()}: {'n/a' if v is None else v}")

    sections = result.get("sections")
    if sections:
        section_count = len(sections)
        lines.append(f"\nSections ({section_count}):")
        # Iterate directly with limit instead of slicing
        for i, section in enumerate(sections):
            if i >= 20:
                break
            wx_flag = (
                " [W+X]" if section.get("is_writable") and section.get("is_executable") else ""
            )
            lines.append(
                f"  - {section['name']}: VA={section['virtual_address']}, Size={section['size']}{wx_flag}"
            )

    imported_funcs = result.get("imported_functions")
    if imported_funcs:
        func_count = len(imported_funcs)
        lines.append(f"\nImported Functions ({func_count}):")
        for i, func in enumerate(imported_funcs):
            if i >= 20:
                break
            lines.append(f"  - {func}")

    exported_funcs = result.get("exported_functions")
    if exported_funcs:
        func_count = len(exported_funcs)
        lines.append(f"\nExported Functions ({func_count}):")
        for i, func in enumerate(exported_funcs):
            if i >= 20:
                break
            lines.append(f"  - {func}")

    return "\n".join(lines)


# P2: Memory protection thresholds for LIEF parsing
LIEF_WARN_SIZE_MB = 100  # Warn user about memory usage
LIEF_LIMIT_SIZE_MB = 500  # Limit extraction to prevent OOM


@log_execution(tool_name="parse_binary_with_lief")
@track_metrics("parse_binary_with_lief")
@handle_tool_errors
def parse_binary_with_lief(file_path: str, format: str = "json") -> ToolResult:
    """Parse binary metadata using LIEF and return structured results.

    Memory-safe implementation with progressive limits:
    - Under 100MB: Full parsing with all details
    - 100-500MB: Warning + reduced extraction limits
    - Over 500MB: Minimal parsing (headers only)
    - Over config limit: Rejected
    """

    validated_path = validate_file_path(file_path)

    max_file_size = get_config().lief_max_file_size
    file_size = validated_path.stat().st_size
    file_size_mb = file_size / (1024 * 1024)

    if file_size > max_file_size:
        return failure(
            "FILE_TOO_LARGE",
            f"File size ({file_size} bytes) exceeds maximum allowed size ({max_file_size} bytes)",
            hint="Set LIEF_MAX_FILE_SIZE environment variable to increase limit",
        )

    # P2: Determine extraction limits based on file size
    extraction_warning = None
    is_headers_only = False
    if file_size_mb > LIEF_LIMIT_SIZE_MB:
        # Very large file (>500MB): minimal parsing (headers only)
        max_imports = 0
        max_exports = 0
        max_sections = 10
        is_headers_only = True
        extraction_warning = f"Large file ({file_size_mb:.0f}MB): minimal parsing (headers only)"
    elif file_size_mb > LIEF_WARN_SIZE_MB:
        # Large file (100MB-500MB): reduced extraction
        max_imports = 50
        max_exports = 50
        max_sections = 20
        extraction_warning = f"Large file ({file_size_mb:.0f}MB): some details may be truncated"
    else:
        # Normal file: full extraction
        max_imports = 100
        max_exports = 100
        max_sections = None  # No limit

    cache_key = (
        str(validated_path),
        validated_path.stat().st_mtime_ns,
        file_size,
    )
    cached_result = _lief_cache.get(cache_key)

    if cached_result is not None:
        result_data = copy.deepcopy(cached_result)
    else:
        try:
            executor = _get_lief_pool()
            future = executor.submit(
                _run_lief_in_process,
                str(validated_path),
                max_imports,
                max_exports,
                max_sections,
                is_headers_only,
            )

            # Wait for result with timeout
            try:
                result_data = future.result(timeout=60)  # 60s timeout for LIEF
                _lief_cache.set(cache_key, result_data)
            except concurrent.futures.TimeoutError:
                try:
                    if hasattr(executor, "_processes") and executor._processes:
                        for p in list(executor._processes.values()):
                            p.terminate()
                            p.join(timeout=1.0)
                except Exception:  # nosec B110
                    pass
                try:
                    executor.shutdown(wait=False, cancel_futures=True)
                except Exception:
                    pass
                _reset_lief_pool(shutdown_old=False)
                return failure(
                    "TIMEOUT",
                    "LIEF parsing timed out (possible hang in C++ library)",
                )
            except BrokenProcessPool:
                try:
                    executor.shutdown(wait=False)
                except Exception:
                    pass
                _reset_lief_pool(shutdown_old=False)
                return failure(
                    "CRASH_DETECTED",
                    "LIEF parser crashed (segmentation fault detected). Analysis aborted safely.",
                    hint="The file may be malformed intentionally to crash analysis tools.",
                )
            except Exception as e:
                try:
                    executor.shutdown(wait=False)
                except Exception:
                    pass
                _reset_lief_pool(shutdown_old=False)
                return failure("LIEF_ERROR", f"LIEF failed to parse binary: {e}")

        except Exception as e:
            return failure("EXECUTION_ERROR", f"Failed to run LIEF isolation: {e}")

    # P2: Add warning if extraction was limited
    if extraction_warning:
        result_data["_warning"] = extraction_warning

    # ------------------------------------------------------------------
    # _diagnostics: helps callers understand empty-looking results
    # e.g. 0 sections = packer/firmware, not a parse error
    # ------------------------------------------------------------------
    sections_list = result_data.get("sections", [])
    imports_list = result_data.get("imports", result_data.get("imported_functions", []))
    exports_list = result_data.get("exports", result_data.get("exported_functions", []))
    result_data["_diagnostics"] = {
        "format_detected": result_data.get("format", "unknown"),
        "file_size_mb": round(file_size_mb, 1),
        "parse_mode": (
            "headers_only (file > 500MB)"
            if file_size_mb > 500
            else (
                "reduced_detail (file > 100MB, some fields truncated)"
                if file_size_mb > LIEF_WARN_SIZE_MB
                else "full_detail"
            )
        ),
        "sections_found": len(sections_list),
        "imports_found": len(imports_list),
        "exports_found": len(exports_list),
        "empty_sections_note": (
            "No sections found in the section table. "
            "The binary may be: raw shellcode, a firmware blob, a DOS stub, "
            "or a packer that moves sections at runtime."
            if not sections_list
            else None
        ),
        "empty_imports_note": (
            "No imports found. "
            "The binary may be statically linked, obfuscated, or a position-independent shellcode blob."
            if not imports_list
            else None
        ),
    }

    _hints = finalize_hints(build_lief_hints(file_path, sections_list))
    metadata_kwargs: dict[str, Any] = {
        "parse_mode": result_data["_diagnostics"]["parse_mode"],
        "partial_analysis": file_size_mb > LIEF_WARN_SIZE_MB,
        "file_size_mb": round(file_size_mb, 1),
    }

    if format.lower() == "json":
        return success(result_data, hints=_hints or None, **metadata_kwargs)

    formatted_text = _format_lief_output(result_data, format)
    return success(formatted_text, hints=_hints or None, **metadata_kwargs)


def _run_lief_in_process(
    file_path: str,
    max_imports: int,
    max_exports: int,
    max_sections: int | None,
    headers_only: bool = False,
) -> dict[str, Any]:
    """
    Worker function to run LIEF parsing in a separate process.
    Must be a standalone function (not closure) to be picklable.
    """
    from pathlib import Path

    import lief

    binary = None
    if headers_only:
        # Avoid reading whole 500+MB file into RAM: try bounded header buffer first
        try:
            with open(file_path, "rb") as f:
                header_bytes = f.read(2 * 1024 * 1024)
            binary = lief.parse(header_bytes)
        except Exception:
            binary = None

    if binary is None:
        try:
            binary = lief.parse(file_path)
        except Exception as exc:
            raise RuntimeError(f"LIEF parse failed: {exc}")

    if binary is None:
        raise ValueError("Unsupported binary format")

    result_data: dict[str, Any] = {
        "format": str(getattr(binary, "format", "unknown")).split(".")[-1].lower(),
        "entry_point": (hex(binary.entrypoint) if hasattr(binary, "entrypoint") else None),
    }

    # Extract sections
    sections = _extract_sections(binary)
    if sections:
        if max_sections is not None:
            sections = sections[:max_sections]
        result_data["sections"] = sections

    # Extract mitigations
    result_data["mitigations"] = _extract_mitigations(binary)

    # Extract symbols (if not headers_only)
    if not headers_only:
        symbols = _extract_symbols(binary, max_imports=max_imports, max_exports=max_exports)
        result_data.update(symbols)

    # Calculate file entropy, anomalies, and overlay
    if not headers_only:
        try:
            file_bytes = Path(file_path).read_bytes()
            overall_entropy = calculate_shannon_entropy(file_bytes)
            entropy_cat = get_entropy_category(overall_entropy)

            ep_val = None
            if result_data.get("entry_point"):
                try:
                    ep_val = int(result_data["entry_point"], 16)
                except ValueError:
                    ep_val = None

            section_anomalies = detect_section_anomalies(
                sections=result_data.get("sections", []),
                entrypoint=ep_val,
                file_size=len(file_bytes),
                format_type=result_data.get("format", "pe"),
            )

            max_extent = 0
            for s in result_data.get("sections", []):
                off = s.get("raw_offset", 0) or 0
                sz = s.get("raw_size", 0) or 0
                if (off + sz) > max_extent:
                    max_extent = off + sz

            overlay_info = inspect_binary_overlay(
                file_path=Path(file_path),
                data=file_bytes,
                binary_info={"physical_extent": max_extent},
            )

            result_data["entropy"] = {
                "overall_file": overall_entropy,
                "category": entropy_cat,
            }
            result_data["section_anomalies"] = section_anomalies
            result_data["overlay"] = overlay_info
        except Exception:
            pass
    else:
        # In headers-only mode (>500MB), avoid reading whole file for entropy/overlay
        result_data["entropy"] = {
            "overall_file": None,
            "category": "unknown",
            "note": "Skipped in headers-only mode (file > 500MB)",
        }
        result_data["section_anomalies"] = []
        result_data["overlay"] = {
            "has_overlay": False,
            "note": "Skipped in headers-only mode (file > 500MB)",
        }

    return result_data
