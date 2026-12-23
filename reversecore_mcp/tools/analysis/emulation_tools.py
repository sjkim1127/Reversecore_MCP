"""Tool wrapper for binary emulation using the Qiling framework."""

from __future__ import annotations

import io
import logging
import os
import shutil
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Literal

from reversecore_mcp.core.config import get_config
from reversecore_mcp.core.decorators import log_execution
from reversecore_mcp.core.error_handling import handle_tool_errors
from reversecore_mcp.core.exceptions import EmulationError, ValidationError
from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.metrics import track_metrics
from reversecore_mcp.core.resilience import circuit_breaker
from reversecore_mcp.core.result import ToolResult, success
from reversecore_mcp.core.security import validate_file_path

logger = get_logger(__name__)


def _prepare_run_rootfs(base_rootfs: Path, run_rootfs: Path) -> None:
    """Populate run_rootfs with directory structure and links from base_rootfs."""
    for root, dirs, files in os.walk(base_rootfs):
        rel = Path(root).relative_to(base_rootfs)
        dest_dir = run_rootfs / rel
        dest_dir.mkdir(parents=True, exist_ok=True)
        for d in dirs:
            (dest_dir / d).mkdir(parents=True, exist_ok=True)
        for f in files:
            src_file = Path(root) / f
            dest_file = dest_dir / f
            try:
                dest_file.symlink_to(src_file)
            except OSError:
                shutil.copy2(src_file, dest_file)


_UNKNOWN = "unknown"

# e_machine / Mach-O cputype / PE Machine values for the magic-byte fallback
_ELF_MACHINES = {
    0x03: "x86",
    0x08: "mips",
    0x28: "arm",
    0x3E: "x86_64",
    0xB7: "arm64",
    0xF3: "riscv",
}
_MACHO_CPU_TYPES = {0x7: "x86", 0x01000007: "x86_64", 0xC: "arm", 0x0100000C: "arm64"}
_PE_MACHINES = {0x14C: "x86", 0x8664: "x86_64", 0x1C0: "arm", 0x1C4: "arm", 0xAA64: "arm64"}


def _arch_from_name(machine: object) -> str:
    """Map a LIEF machine/CPU enum name to an emulator architecture."""
    name = str(machine).lower()
    if any(x in name for x in ("x86_64", "amd64", "x64")):
        return "x86_64"
    if any(x in name for x in ("i386", "x86", "i686")):
        return "x86"
    if any(x in name for x in ("arm64", "aarch64")):
        return "arm64"
    for arch in ("arm", "mips", "riscv"):
        if arch in name:
            return arch
    return _UNKNOWN


def _detect_from_header(file_path: Path) -> tuple[str, str]:
    """Read OS and architecture straight from the file header."""
    with open(file_path, "rb") as f:
        header = f.read(64)
        if header.startswith(b"MZ") and len(header) >= 64:
            f.seek(int.from_bytes(header[0x3C:0x40], "little"))
            pe_header = f.read(6)
            machine = int.from_bytes(pe_header[4:6], "little") if len(pe_header) == 6 else 0
            return "windows", _PE_MACHINES.get(machine, _UNKNOWN)

    if header.startswith(b"MZ"):
        return "windows", _UNKNOWN
    if header.startswith(b"\x7fELF"):
        order: Literal["big", "little"] = "big" if header[5:6] == b"\x02" else "little"
        return "linux", _ELF_MACHINES.get(int.from_bytes(header[18:20], order), _UNKNOWN)
    if header[:4] in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "macos", _MACHO_CPU_TYPES.get(int.from_bytes(header[4:8], "little"), _UNKNOWN)
    if header[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"):
        return "macos", _MACHO_CPU_TYPES.get(int.from_bytes(header[4:8], "big"), _UNKNOWN)
    return _UNKNOWN, _UNKNOWN


def _detect_binary_type(file_path: Path) -> tuple[str, str]:
    """Detect ostype and archtype of the binary using LIEF or fallback magic bytes.

    Either element is ``"unknown"`` when it cannot be determined; nothing is guessed.
    """
    # Try using LIEF
    try:
        import lief

        binary = lief.parse(str(file_path))
        if binary is not None:
            ostype = _UNKNOWN
            fmt_str = str(getattr(binary, "format", "")).lower()
            if "pe" in fmt_str:
                ostype = "windows"
            elif "elf" in fmt_str:
                ostype = "linux"
            elif "macho" in fmt_str:
                ostype = "macos"

            # PE, ELF and Mach-O headers each name the field differently
            header = binary.header
            machine = (
                getattr(header, "machine", None)
                or getattr(header, "machine_type", None)
                or getattr(header, "cpu_type", None)
            )
            return ostype, _arch_from_name(machine)
    except Exception as e:
        logger.debug("LIEF detection failed, using fallback magic headers: %s", e)

    # Fallback to magic bytes
    try:
        return _detect_from_header(file_path)
    except OSError as e:
        logger.warning("Fallback magic byte detection failed: %s", e)

    return _UNKNOWN, _UNKNOWN


@log_execution(tool_name="emulate_binary")
@track_metrics("emulate_binary")
@circuit_breaker(
    tool_name="emulation", failure_threshold=3, recovery_timeout=45, per_argument="file_path"
)
@handle_tool_errors
async def emulate_binary(
    file_path: str,
    start_address: str | None = None,
    end_address: str | None = None,
    registers: dict[str, int] | None = None,
    stack_inputs: list[int] | None = None,
    mock_files: dict[str, str] | None = None,
    timeout: int = 10,
) -> ToolResult:
    """Emulate the execution of a binary using the Qiling framework.

    Allows running PE, ELF, and Mach-O binaries under dynamic OS-level sandbox emulation.
    Captures register states, memory modifications, stdout/stderr, and API/syscall traces.

    Args:
        file_path: Absolute or workspace-relative path to the binary to emulate.
        start_address: Hexadecimal or decimal address to start emulation from (optional).
        end_address: Hexadecimal or decimal address to stop emulation at (optional).
        registers: Dictionary of initial register values to set before emulation (e.g. {"eax": 1}).
        stack_inputs: List of integer values to push onto the stack before starting.
        mock_files: Dictionary of virtual file paths and content to mock in the filesystem.
        timeout: Maximum execution timeout in seconds (default is 10s).

    Returns:
        ToolResult with the emulation execution details, final registers, stdout, and syscall logs.

    Raises:
        ValidationError: If input path or arguments are invalid.
        EmulationError: If Qiling library is missing or emulation execution fails.

    Example:
        >>> result = await emulate_binary("sample.elf", registers={"rdi": 10}, timeout=5)
        >>> print(result.status)
        'success'
    """
    validated_path = validate_file_path(file_path)

    # Validate numeric addresses
    begin_addr = None
    if start_address:
        try:
            begin_addr = (
                int(start_address, 16)
                if start_address.lower().startswith("0x")
                else int(start_address)
            )
        except ValueError:
            raise ValidationError(
                f"Invalid start_address: '{start_address}'. Must be integer or hex."
            )

    end_addr = None
    if end_address:
        try:
            end_addr = (
                int(end_address, 16) if end_address.lower().startswith("0x") else int(end_address)
            )
        except ValueError:
            raise ValidationError(f"Invalid end_address: '{end_address}'. Must be integer or hex.")

    # 1. Try importing Qiling
    try:
        from qiling import Qiling
        from qiling.const import QL_VERBOSE
    except ImportError:
        raise EmulationError(
            "Qiling is optional and is not installed in the Reversecore MCP runtime because its "
            "current dependency set requires an outdated Pillow version. See docs/EMULATION.md "
            "for the supported isolated harness workflow."
        )

    # 2. Detect OS and architecture
    ostype, archtype = _detect_binary_type(validated_path)
    logger.info("Detected binary as %s (%s)", ostype, archtype)
    if _UNKNOWN in (ostype, archtype):
        raise EmulationError(
            f"Unsupported or undetected binary format/architecture (os={ostype}, "
            f"arch={archtype}); refusing to guess which CPU to emulate."
        )

    # 3. Configure base rootfs and per-run isolated scratch rootfs
    workspace_cache = get_config().workspace / ".cache" / "qiling_rootfs"
    base_rootfs = workspace_cache / ostype / archtype
    base_rootfs.mkdir(parents=True, exist_ok=True)

    # Minimal OS directory structures in base rootfs
    if ostype == "linux":
        (base_rootfs / "lib").mkdir(exist_ok=True)
        (base_rootfs / "lib64").mkdir(exist_ok=True)
        (base_rootfs / "etc").mkdir(exist_ok=True)
    elif ostype == "windows":
        (base_rootfs / "Windows" / "System32").mkdir(parents=True, exist_ok=True)

    # Create an isolated per-run rootfs so mocks/temporary files do not leak across runs
    scratch_parent = get_config().workspace / ".cache" / "qiling_scratch"
    scratch_parent.mkdir(parents=True, exist_ok=True)
    run_rootfs = Path(tempfile.mkdtemp(prefix=f"qiling_{ostype}_{archtype}_", dir=scratch_parent))
    _prepare_run_rootfs(base_rootfs, run_rootfs)
    rootfs_path = run_rootfs

    # 4. Handle mock files setup
    if mock_files:
        resolved_rootfs = rootfs_path.resolve()
        for virt_path, content in mock_files.items():
            clean_path = virt_path.lstrip("/\\")
            host_path = (rootfs_path / clean_path).resolve()
            if not host_path.is_relative_to(resolved_rootfs):
                logger.warning("Rejected path traversal attempt in mock_file path: %s", virt_path)
                continue
            host_path.parent.mkdir(parents=True, exist_ok=True)
            host_path.write_text(content, encoding="utf-8")
            logger.debug("Mocked file at %s inside per-run rootfs", virt_path)

    # 5. Initialize execution logs capturing
    qiling_logger = logging.getLogger("qiling")
    log_stream = io.StringIO()
    log_handler = logging.StreamHandler(log_stream)
    log_handler.setLevel(logging.DEBUG)

    # Save original logger state
    original_handlers = qiling_logger.handlers[:]
    original_level = qiling_logger.level

    qiling_logger.handlers = [log_handler]
    qiling_logger.setLevel(logging.DEBUG)

    # 6. Initialize and configure Qiling engine
    stdout_stream = io.StringIO()
    stderr_stream = io.StringIO()

    try:
        # ql = Qiling([binary_path], rootfs, ostype, archtype)
        # We pass QL_VERBOSE.DEBUG to capture detailed syscall and register execution traces
        ql = Qiling(
            [str(validated_path)],
            rootfs=str(rootfs_path),
            ostype=ostype,
            archtype=archtype,
            verbose=QL_VERBOSE.DEBUG,
        )

        # Set initial register states
        if registers:
            for reg, val in registers.items():
                try:
                    ql.arch.regs.write(reg, val)
                except Exception:
                    try:
                        ql.arch.regs.write(reg.upper(), val)
                    except Exception as reg_err:
                        logger.warning("Could not set register %s: %s", reg, reg_err)

        # Set stack inputs
        if stack_inputs:
            for val in stack_inputs:
                try:
                    ql.arch.stack_push(val)
                except Exception as stack_err:
                    logger.warning("Could not push onto stack: %s", stack_err)

        # Run Qiling under redirected IO streams
        with redirect_stdout(stdout_stream), redirect_stderr(stderr_stream):
            # Qiling hands the timeout to Unicorn's emu_start, which counts microseconds
            ql.run(begin=begin_addr, end=end_addr, timeout=timeout * 1_000_000)

        # Read final register states
        final_regs = {}
        try:
            # Common registers to snapshot
            common_regs = (
                "eax",
                "ebx",
                "ecx",
                "edx",
                "esi",
                "edi",
                "esp",
                "ebp",
                "eip",
                "rax",
                "rbx",
                "rcx",
                "rdx",
                "rsi",
                "rdi",
                "rsp",
                "rbp",
                "rip",
                "r8",
                "r9",
                "r10",
                "r11",
                "r12",
                "r13",
                "r14",
                "r15",
            )
            for reg in common_regs:
                try:
                    val = ql.arch.regs.read(reg)
                    final_regs[reg] = hex(val)
                except Exception:  # nosec B110
                    pass  # skip registers not available on this architecture (some regs unsupported)
        except Exception as e:
            logger.debug("Failed to read final register states: %s", e)

        # Construct final output
        result_data = {
            "ostype": ostype,
            "archtype": archtype,
            "stdout": stdout_stream.getvalue(),
            "stderr": stderr_stream.getvalue(),
            "syscall_traces": log_stream.getvalue(),
            "final_registers": final_regs,
        }

        return success(result_data)

    except Exception as e:
        raise EmulationError(f"Emulation failed: {e}")

    finally:
        # Clean up per-run isolated rootfs
        if "run_rootfs" in locals() and run_rootfs.exists():
            shutil.rmtree(run_rootfs, ignore_errors=True)

        # Restore original logger state
        qiling_logger.handlers = original_handlers
        qiling_logger.setLevel(original_level)
