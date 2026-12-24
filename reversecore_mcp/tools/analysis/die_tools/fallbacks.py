"""Zero-dependency pure Python PE and ELF header parsing fallbacks using standard library struct."""

from __future__ import annotations

import struct
from typing import Any

from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.tools.analysis.die_tools.anomalies import is_standard_section_name
from reversecore_mcp.tools.analysis.die_tools.entropy import calculate_shannon_entropy

logger = get_logger(__name__)


def _pure_python_pe_fallback(data: bytes) -> dict[str, Any] | None:
    """Parse PE binary headers and sections using standard library `struct`."""
    if len(data) < 64 or data[:2] != b"MZ":
        return None

    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
            return None

        # COFF File Header
        machine, num_sections, _, _, _, opt_hdr_size, characteristics = struct.unpack_from(
            "<HHIIIHH", data, e_lfanew + 4
        )

        is_64 = False
        if machine == 0x8664:  # AMD64
            file_type = "PE32+"
            arch = "x64"
            is_64 = True
        elif machine == 0x14C:  # I386
            file_type = "PE32"
            arch = "x86"
        elif machine == 0xAA64:  # ARM64
            file_type = "PE32+"
            arch = "arm64"
            is_64 = True
        elif machine in (0x1C0, 0x1C4):  # ARM
            file_type = "PE32"
            arch = "arm"
        else:
            file_type = "PE32"
            arch = "unknown"

        entry_point = 0
        size_of_headers = 0
        sec_dir_offset = 0
        sec_dir_size = 0

        opt_offset = e_lfanew + 24
        if opt_hdr_size >= 2:
            magic = struct.unpack_from("<H", data, opt_offset)[0]
            if magic == 0x20B:  # PE32+
                is_64 = True
                file_type = "PE32+"
                if arch == "unknown":
                    arch = "x64"

            if not is_64 and opt_hdr_size >= 96:
                entry_point = struct.unpack_from("<I", data, opt_offset + 16)[0]
                size_of_headers = struct.unpack_from("<I", data, opt_offset + 60)[0]
                rva_count = struct.unpack_from("<I", data, opt_offset + 92)[0]
                if rva_count >= 5 and (opt_offset + 96 + 4 * 8 + 8) <= len(data):
                    sec_dir_offset, sec_dir_size = struct.unpack_from(
                        "<II", data, opt_offset + 96 + 4 * 8
                    )
            elif is_64 and opt_hdr_size >= 112:
                entry_point = struct.unpack_from("<I", data, opt_offset + 16)[0]
                size_of_headers = struct.unpack_from("<I", data, opt_offset + 60)[0]
                rva_count = struct.unpack_from("<I", data, opt_offset + 108)[0]
                if rva_count >= 5 and (opt_offset + 112 + 4 * 8 + 8) <= len(data):
                    sec_dir_offset, sec_dir_size = struct.unpack_from(
                        "<II", data, opt_offset + 112 + 4 * 8
                    )

        sec_table_offset = opt_offset + opt_hdr_size
        sections: list[dict[str, Any]] = []
        max_extent = size_of_headers

        for i in range(num_sections):
            sec_offset = sec_table_offset + (i * 40)
            if sec_offset + 40 > len(data):
                break

            name_raw = data[sec_offset : sec_offset + 8]
            name = name_raw.split(b"\x00")[0].decode("ascii", errors="ignore").strip()

            v_size, v_addr, r_size, r_ptr, _, _, _, _, chars = struct.unpack_from(
                "<IIIIIIHHI", data, sec_offset + 8
            )

            is_readable = bool(chars & 0x40000000)
            is_writable = bool(chars & 0x80000000)
            is_executable = bool(chars & 0x20000000)

            # Section raw bytes entropy
            sec_entropy = 0.0
            if r_size > 0 and r_ptr < len(data):
                sec_slice = data[r_ptr : min(r_ptr + r_size, len(data))]
                sec_entropy = calculate_shannon_entropy(sec_slice)
                if (r_ptr + r_size) > max_extent:
                    max_extent = r_ptr + r_size

            sections.append(
                {
                    "name": name,
                    "virtual_address": hex(v_addr),
                    "virtual_size": v_size,
                    "raw_size": r_size,
                    "raw_offset": r_ptr,
                    "size": max(v_size, r_size),
                    "entropy": sec_entropy,
                    "is_readable": is_readable,
                    "is_writable": is_writable,
                    "is_executable": is_executable,
                    "characteristics": chars,
                    "is_standard_name": is_standard_section_name(name, "PE"),
                }
            )

        return {
            "format": file_type,
            "file_type": file_type,
            "arch": arch,
            "entry_point": hex(entry_point) if entry_point else None,
            "sections": sections,
            "security_directory": {
                "offset": sec_dir_offset,
                "size": sec_dir_size,
            },
            "physical_extent": max_extent,
        }
    except Exception as exc:
        logger.debug(f"Pure Python PE fallback error: {exc}")
        return None


def _pure_python_elf_fallback(
    data: bytes, *, measure_entropy: bool = True
) -> dict[str, Any] | None:
    """Parse ELF binary headers and sections using standard library `struct`."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return None

    try:
        ei_class = data[4]  # 1=32-bit, 2=64-bit
        ei_data = data[5]  # 1=LSB, 2=MSB
        endian = "<" if ei_data == 1 else ">"

        is_64 = ei_class == 2
        file_type = "ELF64" if is_64 else "ELF32"

        if is_64:
            if len(data) < 64:
                return None
            (
                e_type,
                e_machine,
                _,
                e_entry,
                e_phoff,
                e_shoff,
                _,
                e_ehsize,
                e_phentsize,
                e_phnum,
                e_shentsize,
                e_shnum,
                e_shstrndx,
            ) = struct.unpack_from(endian + "HHIQQQIHHHHHH", data, 16)
        else:
            (
                e_type,
                e_machine,
                _,
                e_entry,
                e_phoff,
                e_shoff,
                _,
                e_ehsize,
                e_phentsize,
                e_phnum,
                e_shentsize,
                e_shnum,
                e_shstrndx,
            ) = struct.unpack_from(endian + "HHIIIIIHHHHHH", data, 16)

        # Architecture mapping
        if e_machine in (0x3E, 62):  # x86-64
            arch = "x64"
        elif e_machine in (0x03, 3):  # 386
            arch = "x86"
        elif e_machine in (0xB7, 183):  # AArch64
            arch = "arm64"
        elif e_machine in (0x28, 40):  # ARM
            arch = "arm"
        else:
            arch = "unknown"

        # Calculate extent from program headers and section headers
        max_extent = max(
            e_ehsize,
            e_phoff + (e_phentsize * e_phnum) if e_phoff > 0 else 0,
            e_shoff + (e_shentsize * e_shnum) if e_shoff > 0 else 0,
        )

        # Program headers extent
        if e_phoff > 0 and e_phnum > 0 and e_phentsize >= (32 if not is_64 else 56):
            for i in range(e_phnum):
                ph_off = e_phoff + (i * e_phentsize)
                if ph_off + e_phentsize > len(data):
                    break
                if is_64:
                    (
                        p_type,
                        p_flags,
                        p_offset,
                        p_vaddr,
                        p_paddr,
                        p_filesz,
                        p_memsz,
                        p_align,
                    ) = struct.unpack_from(endian + "IIQQQQQQ", data, ph_off)
                else:
                    (
                        p_type,
                        p_offset,
                        p_vaddr,
                        p_paddr,
                        p_filesz,
                        p_memsz,
                        p_flags,
                        p_align,
                    ) = struct.unpack_from(endian + "IIIIIIII", data, ph_off)
                if p_offset + p_filesz > max_extent:
                    max_extent = p_offset + p_filesz

        # Read section string table
        shstrtab_data = b""
        if e_shstrndx < e_shnum and e_shoff > 0 and e_shentsize >= (40 if not is_64 else 64):
            shstr_hdr_off = e_shoff + (e_shstrndx * e_shentsize)
            if shstr_hdr_off + e_shentsize <= len(data):
                if is_64:
                    sh_off = struct.unpack_from(endian + "Q", data, shstr_hdr_off + 24)[0]
                    sh_sz = struct.unpack_from(endian + "Q", data, shstr_hdr_off + 32)[0]
                else:
                    sh_off = struct.unpack_from(endian + "I", data, shstr_hdr_off + 16)[0]
                    sh_sz = struct.unpack_from(endian + "I", data, shstr_hdr_off + 20)[0]
                if sh_off + sh_sz <= len(data):
                    shstrtab_data = data[sh_off : sh_off + sh_sz]

        # Extract sections
        sections: list[dict[str, Any]] = []
        if e_shoff > 0 and e_shnum > 0 and e_shentsize >= (40 if not is_64 else 64):
            for i in range(e_shnum):
                sh_hdr_off = e_shoff + (i * e_shentsize)
                if sh_hdr_off + e_shentsize > len(data):
                    break
                if is_64:
                    sh_name_idx, sh_type, sh_flags, sh_addr, sh_offset, sh_size = (
                        struct.unpack_from(endian + "IIQQQQ", data, sh_hdr_off)
                    )
                else:
                    sh_name_idx, sh_type, sh_flags, sh_addr, sh_offset, sh_size = (
                        struct.unpack_from(endian + "IIIIII", data, sh_hdr_off)
                    )

                sec_name = ""
                if shstrtab_data and sh_name_idx < len(shstrtab_data):
                    sec_name = (
                        shstrtab_data[sh_name_idx:]
                        .split(b"\x00")[0]
                        .decode("utf-8", errors="ignore")
                    )

                sec_entropy = 0.0
                if sh_size > 0 and sh_offset < len(data) and sh_type != 8:  # SHT_NOBITS
                    if measure_entropy:
                        sec_slice = data[sh_offset : min(sh_offset + sh_size, len(data))]
                        sec_entropy = calculate_shannon_entropy(sec_slice)
                    if (sh_offset + sh_size) > max_extent:
                        max_extent = sh_offset + sh_size

                is_writable = bool(sh_flags & 0x1)  # SHF_WRITE
                is_alloc = bool(sh_flags & 0x2)  # SHF_ALLOC
                is_executable = bool(sh_flags & 0x4)  # SHF_EXECINSTR

                sections.append(
                    {
                        "name": sec_name,
                        "virtual_address": hex(sh_addr),
                        "virtual_size": sh_size if is_alloc else 0,
                        "raw_size": sh_size if sh_type != 8 else 0,
                        "raw_offset": sh_offset,
                        "size": sh_size,
                        "entropy": sec_entropy,
                        "is_writable": is_writable,
                        "is_executable": is_executable,
                        "flags": sh_flags,
                        "is_standard_name": is_standard_section_name(sec_name, "ELF"),
                    }
                )

        return {
            "format": file_type,
            "file_type": file_type,
            "arch": arch,
            "entry_point": hex(e_entry) if e_entry else None,
            "sections": sections,
            "security_directory": None,
            "physical_extent": max_extent,
        }
    except Exception as exc:
        logger.debug(f"Pure Python ELF fallback error: {exc}")
        return None


def _pure_python_header_fallback(data: bytes) -> dict[str, Any] | None:
    """Zero-dependency parser fallback for PE and ELF headers using `struct`."""
    if not data:
        return None
    if data.startswith(b"MZ"):
        return _pure_python_pe_fallback(data)
    elif data.startswith(b"\x7fELF"):
        return _pure_python_elf_fallback(data)
    return None


# Thin Mach-O magics mapped to (struct byte order, is 64-bit)
_MACHO_THIN_MAGICS: dict[bytes, tuple[str, bool]] = {
    b"\xce\xfa\xed\xfe": ("<", False),
    b"\xcf\xfa\xed\xfe": ("<", True),
    b"\xfe\xed\xfa\xce": (">", False),
    b"\xfe\xed\xfa\xcf": (">", True),
}
_MACHO_FAT_MAGIC = b"\xca\xfe\xba\xbe"
_MACHO_FAT_MAGIC_64 = b"\xca\xfe\xba\xbf"
# Java class files also start with 0xCAFEBABE; their version field reads as >= 45
# where a universal binary stores its (small) architecture count.
_MACHO_MAX_FAT_ARCHS = 30
# linkedit_data_command: code signature, split info, function starts, data in code,
# code signing DRs, optimization hints, exports trie, chained fixups
_MACHO_LINKEDIT_DATA_COMMANDS = frozenset(
    {0x1D, 0x1E, 0x26, 0x29, 0x2B, 0x2E, 0x80000033, 0x80000034}
)


def _macho_slice_extent(data: bytes) -> int:
    """Return the end of the data a thin Mach-O's load commands refer to, else 0."""
    layout = _MACHO_THIN_MAGICS.get(data[:4])
    if layout is None:
        return 0
    endian, is_64 = layout
    header_size = 32 if is_64 else 28
    if len(data) < header_size:
        return 0

    ncmds, sizeofcmds = struct.unpack_from(endian + "II", data, 16)
    extent = header_size + sizeofcmds
    offset = header_size

    for _ in range(ncmds):
        if offset + 8 > len(data):
            return 0
        command, size = struct.unpack_from(endian + "II", data, offset)
        if size < 8 or offset + size > len(data):
            return 0
        body = data[offset : offset + size]

        if command in (0x1, 0x19):  # LC_SEGMENT / LC_SEGMENT_64
            wide = command == 0x19
            segment_size, section_size = (72, 80) if wide else (56, 68)
            if size < segment_size:
                return 0
            fileoff, filesize = struct.unpack_from(
                endian + ("QQ" if wide else "II"), body, 40 if wide else 32
            )
            extent = max(extent, fileoff + filesize)
            # Object files keep relocations outside the segment's file range.
            for start in range(segment_size, size - section_size + 1, section_size):
                reloff, nreloc = struct.unpack_from(
                    endian + "II", body, start + (56 if wide else 48)
                )
                if nreloc:
                    extent = max(extent, reloff + nreloc * 8)
        elif command == 0x2 and size >= 24:  # LC_SYMTAB
            symoff, nsyms, stroff, strsize = struct.unpack_from(endian + "IIII", body, 8)
            extent = max(extent, symoff + nsyms * (16 if is_64 else 12), stroff + strsize)
        elif command in _MACHO_LINKEDIT_DATA_COMMANDS and size >= 16:
            dataoff, datasize = struct.unpack_from(endian + "II", body, 8)
            extent = max(extent, dataoff + datasize)

        offset += size

    return int(extent)


def _macho_extent(data: bytes) -> int:
    """Return the on-disk extent of a thin or universal Mach-O, else 0."""
    magic = data[:4]
    if magic not in (_MACHO_FAT_MAGIC, _MACHO_FAT_MAGIC_64):
        return _macho_slice_extent(data)

    if len(data) < 8:
        return 0
    count = struct.unpack_from(">I", data, 4)[0]
    # fat_arch / fat_arch_64: cputype, cpusubtype, offset, size, align[, reserved]
    entry = struct.Struct(">IIQQII" if magic == _MACHO_FAT_MAGIC_64 else ">IIIII")
    table_end = 8 + count * entry.size
    if not 0 < count < _MACHO_MAX_FAT_ARCHS or table_end > len(data):
        return 0

    extent = table_end
    for index in range(count):
        _, _, offset, size, *_ = entry.unpack_from(data, 8 + index * entry.size)
        extent = max(extent, offset + size)
    return int(extent)


def _on_disk_extent(data: bytes) -> int:
    """Return how much of an ELF or Mach-O file its own headers account for, else 0.

    A section table alone is the wrong measure for these formats: it leaves out
    Mach-O ``__LINKEDIT``, further universal slices and the ELF header tables, and
    it counts sections that occupy no file bytes (ELF ``.bss``).
    """
    if data.startswith(b"\x7fELF"):
        parsed = _pure_python_elf_fallback(data, measure_entropy=False)
        return int(parsed["physical_extent"]) if parsed else 0
    return _macho_extent(data)


__all__ = [
    "_on_disk_extent",
    "_pure_python_elf_fallback",
    "_pure_python_header_fallback",
    "_pure_python_pe_fallback",
]
