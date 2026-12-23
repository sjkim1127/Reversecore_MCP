"""Signature generation tools for creating YARA rules and binary signatures."""

import hashlib
import re
from datetime import datetime
from functools import lru_cache
from pathlib import Path

from reversecore_mcp.core.config import get_config
from reversecore_mcp.core.decorators import log_execution
from reversecore_mcp.core.error_handling import handle_tool_errors
from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.metrics import track_metrics

# Import shared R2 helper functions from core (avoids circular dependencies)
from reversecore_mcp.core.r2_helpers import (
    execute_r2_command as _execute_r2_command,
)
from reversecore_mcp.core.r2_helpers import (
    parse_json_output as _parse_json_output,
)
from reversecore_mcp.core.r2_helpers import r2_address
from reversecore_mcp.core.result import ToolError, ToolResult, failure, success
from reversecore_mcp.core.result_cache import cache_tool_result
from reversecore_mcp.core.security import validate_file_path
from reversecore_mcp.core.validators import validate_tool_parameters

# Load default timeout from configuration
DEFAULT_TIMEOUT = get_config().default_tool_timeout

logger = get_logger(__name__)

# OPTIMIZATION: Pre-compile regex patterns used in hot paths
# Note: _HEX_PATTERN is used for both addresses and byte sequences
_HEX_PATTERN = re.compile(r"^[0-9a-fA-F]+$")
_ALL_FF_PATTERN = re.compile(r"^(ff)+$", re.IGNORECASE)
_ALL_00_PATTERN = re.compile(r"^(00)+$")
_RULE_NAME_PATTERN = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*$")
_TAG_PATTERN = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
# Bytes, wildcards, nibbles, jumps and alternatives of a YARA hex string
_HEX_STRING_PATTERN = re.compile(r"^[0-9a-fA-F?~()|\[\]\-\s]+$")
_NUMERIC_ADDRESS = re.compile(r"0[xX][0-9a-fA-F]+|[0-9]+")
_NUMERIC_ZERO = re.compile(r"0[xX]0+|0+")
_MAPPING_SEPARATOR = "RCMCP_MAPPINGS"


class _UnresolvedAddressError(ValueError):
    """The requested address does not name file-backed bytes in the binary."""


async def _resolve_address(file_path: Path, address: str, timeout: int) -> tuple[int, int]:
    """Resolve a symbol or address and measure the bytes available there.

    radare2 keeps its previous offset when a seek fails and reads unmapped
    memory as 0xff, so both must be checked before bytes are extracted.

    Args:
        file_path: Validated path to the binary.
        address: Symbol or address, already checked by validate_address_format.
        timeout: radare2 base timeout in seconds.

    Returns:
        Tuple of (virtual address, number of file-backed bytes readable there).

    Raises:
        _UnresolvedAddressError: If the name is unknown or the address unmapped.
    """
    commands = [
        f"?v {address}",
        f"?e {_MAPPING_SEPARATOR}",
        "iSj",
        f"?e {_MAPPING_SEPARATOR}",
        "iSSj",
    ]
    # Function names such as fcn.* only exist after analysis
    levels = ["-n"] if _NUMERIC_ADDRESS.fullmatch(address) else ["-n", "aaa"]

    for level in levels:
        output, _ = await _execute_r2_command(
            file_path,
            commands,
            analysis_level=level,
            max_output_size=10_000_000,
            base_timeout=timeout,
        )
        try:
            value, sections, segments = output.split(_MAPPING_SEPARATOR)
            vaddr = int(value.strip().splitlines()[-1], 16)
            records = [*_parse_json_output(sections), *_parse_json_output(segments)]
        except (ValueError, TypeError, IndexError) as exc:
            raise _UnresolvedAddressError(
                f"Could not read the address map for '{address}' from radare2"
            ) from exc
        if vaddr or _NUMERIC_ZERO.fullmatch(address):
            break
    else:
        raise _UnresolvedAddressError(f"'{address}' is not a known symbol or address")

    if records:
        available = 0
        for record in records:
            start = record.get("vaddr")
            size = min(record.get("vsize") or 0, record.get("size") or 0)
            if start is not None and "r" in record.get("perm", "") and start <= vaddr:
                available = max(available, start + size - vaddr)
    else:
        # Raw files have no sections: the whole file is mapped at 0
        available = file_path.stat().st_size - vaddr

    if available <= 0:
        raise _UnresolvedAddressError(
            f"Address {address} ({hex(vaddr)}) is not mapped to readable file data"
        )
    return vaddr, available


def _escape_yara_string(value: str) -> str:
    """Escape a value for use inside a double-quoted YARA string."""
    escapes = {"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"}
    value = value.encode("utf-8", "replace").decode("utf-8")
    return "".join(
        escapes.get(c) or (f"\\x{ord(c):02x}" if ord(c) < 32 or ord(c) == 127 else c) for c in value
    )


def _escape_yara_meta(value: str) -> str:
    """Escape a meta value, keeping it on one line."""
    return _escape_yara_string(" ".join(value.splitlines()))


def _yara_compile_error(rule: str) -> str | None:
    """Return why a rule does not compile; None if it does or yara-python is absent."""
    try:
        import yara
    except ImportError:  # pragma: no cover
        logger.warning("yara-python is not installed; the rule was not compile-checked")
        return None
    try:
        yara.compile(source=rule)
    except yara.Error as exc:
        return str(exc)
    return None


def _is_filler(hex_bytes: str) -> bool:
    """Return True for bytes that are only padding (all 0x00 or all 0xFF)."""
    return bool(_ALL_00_PATTERN.match(hex_bytes) or _ALL_FF_PATTERN.match(hex_bytes))


def _validate_address_or_fail(address: str, param_name: str = "address") -> ToolError | None:
    """
    Validate address format and return failure ToolResult if invalid.

    Args:
        address: Address string to validate
        param_name: Parameter name for error messages

    Returns:
        None if validation passes, or ToolResult failure if invalid
    """
    from reversecore_mcp.core.exceptions import ValidationError
    from reversecore_mcp.core.validators import validate_address_format

    try:
        validate_address_format(address, param_name)
        return None  # Validation passed
    except ValidationError as e:
        return failure("VALIDATION_ERROR", str(e))


def _format_hex_bytes(hex_string: str) -> str:
    """
    Efficiently format hex string as space-separated byte pairs.

    Optimized to avoid intermediate list creation by using a generator.

    Args:
        hex_string: Hex string without spaces (e.g., "4883ec20")

    Returns:
        Space-separated hex bytes (e.g., "48 83 ec 20")
    """
    # Use generator expression to avoid creating intermediate list
    return " ".join(hex_string[i : i + 2] for i in range(0, len(hex_string), 2))


@lru_cache(maxsize=128)
def _sanitize_filename_for_rule(file_path: str) -> str:
    """
    Extract and sanitize filename for use in YARA rule names.

    Cached to avoid repeated Path operations and string replacements.

    Args:
        file_path: Path to the file

    Returns:
        Sanitized filename with special characters replaced
    """
    # Only characters YARA accepts in identifiers may survive
    return re.sub(r"[^A-Za-z0-9_]", "_", Path(file_path).stem)[:64]


@log_execution(tool_name="generate_signature")
@track_metrics("generate_signature")
@handle_tool_errors
async def generate_signature(
    file_path: str,
    address: str,
    length: int = 32,
    timeout: int = DEFAULT_TIMEOUT,
) -> ToolResult:
    """
    Generate a YARA signature from opcode bytes at a specific address.

    This tool extracts opcode bytes from a function or code section and formats
    them as a YARA rule, enabling automated malware detection. It attempts to
    mask variable values (addresses, offsets) to create more flexible signatures.

    **Use Cases:**
    - Generate detection signatures for malware samples
    - Create YARA rules for threat hunting
    - Automate IOC (Indicator of Compromise) generation
    - Build malware family signatures

    **Workflow:**
    1. Extract opcode bytes from specified address
    2. Apply basic masking for variable values (optional)
    3. Format as YARA rule template
    4. Return ready-to-use YARA rule

    Args:
        file_path: Path to the binary file (must be in workspace)
        address: Start address for signature extraction (e.g., 'main', '0x401000')
        length: Number of bytes to extract (default 32, recommended 16-64)
        timeout: Execution timeout in seconds (default 300)

    Returns:
        ToolResult with YARA rule string

    Example:
        generate_signature("/app/workspace/malware.exe", "0x401000", 48)
        # Returns a YARA rule with extracted byte pattern
    """
    # 1. Validate parameters
    validated_path = validate_file_path(file_path)

    if not isinstance(length, int) or length < 1 or length > 1024:
        return failure(
            "VALIDATION_ERROR",
            "Length must be between 1 and 1024 bytes",
            hint="Typical signature lengths are 16-64 bytes for good detection accuracy",
        )

    # 2. Security check for address
    validation_error = _validate_address_or_fail(address, "address")
    if validation_error:
        return validation_error

    # 3. Resolve the address first: radare2 silently ignores a failed seek
    try:
        vaddr, available = await _resolve_address(validated_path, address, timeout)
    except _UnresolvedAddressError as exc:
        return failure(
            "SIGNATURE_ERROR",
            str(exc),
            hint="Verify the address is valid and contains executable code",
        )
    if length > available:
        return failure(
            "SIGNATURE_ERROR",
            f"Only {available} bytes are mapped at {address}; {length} were requested",
            hint=f"Use length <= {available}",
        )

    # 4. Extract hex bytes; no analysis is needed for a numeric address
    output, bytes_read = await _execute_r2_command(
        validated_path,
        [f"s {hex(vaddr)}", f"p8 {length}"],
        analysis_level="-n",
        max_output_size=1_000_000,
        base_timeout=timeout,
    )

    hex_bytes = output.strip()
    # OPTIMIZATION: Use pre-compiled regex pattern (faster)
    if not hex_bytes or not _HEX_PATTERN.match(hex_bytes):
        return failure(
            "SIGNATURE_ERROR",
            f"Failed to extract valid hex bytes from address: {address}",
            hint="Verify the address is valid and contains executable code",
        )
    if _is_filler(hex_bytes):
        return failure(
            "SIGNATURE_ERROR",
            f"Extracted bytes are all 0xFF or 0x00 at {address}; they identify nothing",
            hint="Try a different address",
        )

    # 5. Format as YARA hex string (space-separated pairs)
    # Convert: "4883ec20" -> "48 83 ec 20"
    # OPTIMIZED: Use generator expression to avoid intermediate list
    formatted_bytes = _format_hex_bytes(hex_bytes)

    # 6. Generate YARA rule template
    # Extract filename for rule name using cached helper
    file_name = _sanitize_filename_for_rule(file_path)
    safe_addr = re.sub(r"[^a-zA-Z0-9_]", "_", address.replace("0x", "x"))
    rule_name = f"suspicious_{file_name}_{safe_addr}"[:128]

    yara_rule = f"""rule {rule_name} {{
    meta:
        description = "Auto-generated signature for {file_name}"
        address = "{address}"
        length = {length}
        author = "Reversecore_MCP"
        date = "auto-generated"

    strings:
        $code = {{ {formatted_bytes} }}

    condition:
        $code
}}"""

    if error := _yara_compile_error(yara_rule):
        return failure("YARA_COMPILE_ERROR", f"Generated rule does not compile: {error}")

    # 7. Return YARA rule
    return success(
        yara_rule,
        bytes_read=bytes_read,
        address=address,
        length=length,
        format="yara",
        hex_bytes=formatted_bytes,
        description=f"YARA signature generated from {length} bytes at {address}",
    )


@log_execution(tool_name="generate_yara_rule")
@track_metrics("generate_yara_rule")
@handle_tool_errors
@cache_tool_result(
    "generate_yara_rule",
    ttl=43200,
    cache_kwargs=["function_address", "rule_name", "byte_length"],
    cache_version=2,  # earlier results could hold the wrong function's bytes
)
async def generate_yara_rule(
    file_path: str,
    function_address: str,
    rule_name: str = "auto_generated_rule",
    byte_length: int = 64,
    timeout: int = 300,
) -> ToolResult:
    """
    Generate a YARA rule from function bytes.

    This tool extracts bytes from a function and generates a ready-to-use
    YARA rule for malware detection and threat hunting.

    Args:
        file_path: Path to the binary file (must be in workspace)
        function_address: Function address to extract bytes from (e.g., 'main', '0x401000')
        rule_name: Name for the YARA rule (default 'auto_generated_rule')
        byte_length: Number of bytes to extract (default 64, max 1024)
        timeout: Execution timeout in seconds (default 300)

    Returns:
        ToolResult with YARA rule string
    """
    # 1. Validate parameters
    validate_tool_parameters(
        "generate_yara_rule",
        {
            "function_address": function_address,
            "rule_name": rule_name,
            "byte_length": byte_length,
        },
    )
    validated_path = validate_file_path(file_path)

    # 2. Validate rule_name format
    if not _RULE_NAME_PATTERN.match(rule_name):
        return failure(
            "VALIDATION_ERROR",
            "rule_name must start with a letter and contain only alphanumeric characters and underscores",
        )

    # 3. Security check for function address (prevent shell injection)
    validation_error = _validate_address_or_fail(function_address, "function_address")
    if validation_error:
        return validation_error

    # 4. Resolve the address first: radare2 silently ignores a failed seek
    try:
        vaddr, available = await _resolve_address(validated_path, function_address, timeout)
    except _UnresolvedAddressError as exc:
        return failure(
            "YARA_GENERATION_ERROR",
            str(exc),
            hint="Verify the address is valid and contains executable code",
        )
    if byte_length > available:
        return failure(
            "YARA_GENERATION_ERROR",
            f"Only {available} bytes are mapped at {function_address}; "
            f"{byte_length} were requested",
            hint=f"Use byte_length <= {available}",
        )

    # Always use -n for p8 to avoid analysis hang
    output, bytes_read = await _execute_r2_command(
        validated_path,
        [f"s {hex(vaddr)}", f"p8 {byte_length}"],
        analysis_level="-n",
        max_output_size=1_000_000,
        base_timeout=timeout,
    )

    # 5. Validate output
    hex_bytes = output.strip()
    if not hex_bytes or not _HEX_PATTERN.match(hex_bytes):
        return failure(
            "YARA_GENERATION_ERROR",
            f"Failed to extract valid hex bytes from address: {function_address}",
            hint="Verify the address is valid and contains executable code",
        )

    # Check for invalid patterns (all 00 or all FF)
    if _is_filler(hex_bytes):
        # Smart Offset Search: Try to find a better address
        # 1. Try 'main' if we weren't already there
        # 2. Try entry point 'entry0'
        # 3. Find largest function

        logger.info(f"Invalid bytes at {function_address}, attempting smart offset search...")

        # Try to find a better function
        cmd = "aflj"
        out, _ = await _execute_r2_command(
            validated_path, [cmd], analysis_level="aaa", base_timeout=timeout
        )

        try:
            funcs = _parse_json_output(out)
            if funcs and isinstance(funcs, list):
                # Find the largest function as a fallback
                largest_func = max(funcs, key=lambda x: x.get("size", 0))
                suggested_addr = r2_address(largest_func)
                suggested_name = largest_func.get("name", "unknown")

                if suggested_addr is not None:
                    return failure(
                        "YARA_GENERATION_ERROR",
                        f"Address {function_address} contains invalid bytes "
                        "(all 0x00 or 0xFF). Try using a different address.",
                        hint=f"Suggested alternative: {suggested_name} at {hex(suggested_addr)}",
                    )
        except Exception as e:
            logger.debug("YARA address validation fallback: %s", e)

        return failure(
            "YARA_GENERATION_ERROR",
            f"Address {function_address} contains invalid bytes (all 0x00 or 0xFF)",
            hint="Try a different function or address that contains actual code",
        )

    # 5. Format as YARA hex string (space-separated pairs)
    formatted_bytes = _format_hex_bytes(hex_bytes)

    # 6. Generate YARA rule
    file_name = _sanitize_filename_for_rule(file_path)

    yara_rule = f"""rule {rule_name} {{
    meta:
        description = "Auto-generated YARA rule for {file_name}"
        function = "{function_address}"
        length = {byte_length}
        author = "Reversecore_MCP"
        date = "auto-generated"

    strings:
        $code = {{ {formatted_bytes} }}

    condition:
        $code
}}"""

    if error := _yara_compile_error(yara_rule):
        return failure("YARA_COMPILE_ERROR", f"Generated rule does not compile: {error}")

    # 7. Return YARA rule
    return success(
        yara_rule,
        bytes_read=bytes_read,
        function_address=function_address,
        rule_name=rule_name,
        length=byte_length,
        format="yara",
        hex_bytes=formatted_bytes,
        description=f"YARA rule '{rule_name}' generated from {byte_length} bytes at {function_address}",
    )


@log_execution(tool_name="generate_enhanced_yara_rule")
@track_metrics("generate_enhanced_yara_rule")
@handle_tool_errors
async def generate_enhanced_yara_rule(
    file_path: str,
    rule_name: str,
    strings: list[str],
    imports: list[str] | None = None,
    file_type: str = "PE",
    min_filesize: int | None = None,
    max_filesize: int | None = None,
    section_names: list[str] | None = None,
    entry_point_pattern: str | None = None,
    description: str = "",
    author: str = "Reversecore_MCP",
    min_string_matches: int | None = None,
    tags: list[str] | None = None,
) -> ToolResult:
    """
    Generate an enhanced YARA rule with structural conditions to reduce false positives.

    This function creates YARA rules that combine:
    - String patterns (required)
    - Structural conditions (PE characteristics, file size)
    - Import table checks (optional)
    - Section name checks (optional)
    - Entry point patterns (optional)

    **Why Enhanced Rules?**
    Simple string-only rules cause high false positive rates. By adding structural
    conditions, rules become more precise and suitable for production use.

    Args:
        file_path: Path to reference binary (for metadata extraction)
        rule_name: Name for the YARA rule
        strings: List of strings to include in the rule
        imports: List of imported functions to check (e.g., ["CryptEncrypt", "WriteFile"])
        file_type: Target file type - "PE" or "ELF" (default: "PE", case-insensitive)
        min_filesize: Minimum file size in bytes (optional)
        max_filesize: Maximum file size in bytes (optional)
        section_names: Required section names, each present anywhere in the
            section table (e.g., [".rsrc", ".text"]); PE and ELF only
        entry_point_pattern: YARA hex pattern at the entry point (optional);
            PE and ELF only
        description: Rule description for metadata
        author: Rule author for metadata
        min_string_matches: Minimum number of strings that must match (default: 2/3 of total)
        tags: List of tags to attach to the YARA rule (optional)

    Returns:
        ToolResult with enhanced YARA rule string. The rule is compiled before
        it is returned; input that cannot form a valid rule is an error.

    Example:
        generate_enhanced_yara_rule(
            "/app/workspace/wannacry.exe",
            "WannaCry_Ransomware",
            strings=["WANACRY!", "WNcry@2ol7", "bitcoin"],
            imports=["CryptEncrypt", "CreateServiceA"],
            min_filesize=3000000,
            max_filesize=4000000,
            section_names=[".rsrc"],
        )
    """
    # 1. Validate parameters
    validated_path = validate_file_path(file_path)

    # Calculate hash_value of the reference file
    try:
        hash_value = hashlib.sha256(validated_path.read_bytes()).hexdigest()
    except Exception:
        hash_value = "unknown"

    if not _RULE_NAME_PATTERN.match(rule_name):
        return failure(
            "VALIDATION_ERROR",
            "rule_name must start with a letter and contain only alphanumeric characters and underscores",
        )

    if not strings or len(strings) == 0:
        return failure(
            "VALIDATION_ERROR",
            "At least one string is required for YARA rule generation",
        )

    file_type = file_type.strip().upper()
    if any(not value for value in [*strings, *(imports or [])]):
        return failure("VALIDATION_ERROR", "strings and imports must not be empty")
    if tags and (not all(map(_TAG_PATTERN.match, tags)) or len(set(tags)) != len(tags)):
        return failure("VALIDATION_ERROR", "tags must be unique YARA identifiers")
    if entry_point_pattern and not _HEX_STRING_PATTERN.match(entry_point_pattern):
        return failure("VALIDATION_ERROR", "entry_point_pattern must be a YARA hex pattern")
    if min_string_matches is not None and min_string_matches < 1:
        return failure("VALIDATION_ERROR", "min_string_matches must be at least 1")
    if min_filesize and max_filesize and min_filesize >= max_filesize:
        return failure("VALIDATION_ERROR", "min_filesize must be smaller than max_filesize")
    if (section_names or entry_point_pattern) and file_type not in ("PE", "ELF"):
        return failure(
            "VALIDATION_ERROR",
            "section_names and entry_point_pattern need file_type 'PE' or 'ELF'",
        )
    module = file_type.lower()

    # 2. Build strings section (max 10 strings)
    string_definitions = []
    for i, s in enumerate(strings[:10]):
        escaped = _escape_yara_string(s)
        string_definitions.append(f'        $str{i} = "{escaped}" ascii wide nocase')

    # 3. Build imports section (optional)
    if imports:
        for i, imp in enumerate(imports[:10]):
            string_definitions.append(f'        $imp{i} = "{_escape_yara_string(imp)}" ascii')

    # 4. Calculate min_string_matches (default: 2/3 of total, minimum 1)
    total_strings = len(strings[:10])
    if min_string_matches is None:
        min_string_matches = max(1, (total_strings * 2) // 3)
    min_string_matches = min(min_string_matches, total_strings)

    # 5. Build condition section
    conditions = []

    # File type condition
    if file_type == "PE":
        conditions.append("uint16(0) == 0x5A4D")  # MZ header
        conditions.append("uint32(uint32(0x3C)) == 0x00004550")  # PE signature
    elif file_type == "ELF":
        conditions.append("uint32(0) == 0x464C457F")  # ELF magic

    # File size conditions
    if min_filesize:
        conditions.append(f"filesize > {min_filesize}")
    if max_filesize:
        conditions.append(f"filesize < {max_filesize}")

    # String match condition
    if total_strings > 1:
        conditions.append(f"{min_string_matches} of ($str*)")
    else:
        conditions.append("$str0")

    # Import conditions (if provided)
    if imports and len(imports) > 0:
        min_import_matches = max(1, len(imports[:10]) // 2)
        conditions.append(f"{min_import_matches} of ($imp*)")

    # Section name conditions (optional): each section must exist
    if section_names:
        for section in section_names[:5]:
            conditions.append(
                f'for any s in {module}.sections : ( s.name == "{_escape_yara_string(section)}" )'
            )

    # Entry point pattern (optional)
    if entry_point_pattern:
        conditions.append(f"$ep at {module}.entry_point")
        string_definitions.append(f"        $ep = {{ {entry_point_pattern} }}")

    # 6. Build condition string
    condition_str = " and\n        ".join(conditions)
    strings_section = "\n".join(string_definitions)

    imports_declaration = ""
    if section_names or entry_point_pattern:
        imports_declaration = f'import "{module}"\n\n'

    # Handle tags
    tags_str = ""
    if tags:
        tags_str = " : " + " ".join(tags)

    # 7. Generate complete rule
    yara_rule = f"""{imports_declaration}rule {rule_name}{tags_str} {{
    meta:
        description = "{_escape_yara_meta(description or f"Enhanced detection rule for {rule_name}")}"
        author = "{_escape_yara_meta(author)}"
        date = "{datetime.now().strftime("%Y-%m-%d")}"
        reference = "Generated by Reversecore MCP"
        false_positive_reduction = "Structural conditions applied"
        min_string_matches = {min_string_matches}
        hash = "{hash_value}"
        confidence = "verdict"

    strings:
{strings_section}

    condition:
        {condition_str}
}}"""

    if error := _yara_compile_error(yara_rule):
        return failure("YARA_COMPILE_ERROR", f"Generated rule does not compile: {error}")

    return success(
        yara_rule,
        rule_name=rule_name,
        string_count=len(strings[:10]),
        import_count=len(imports[:10]) if imports else 0,
        condition_count=len(conditions),
        min_string_matches=min_string_matches,
        format="yara",
        description=f"Enhanced YARA rule '{rule_name}' with {len(conditions)} structural conditions",
    )


# Note: SignatureToolsPlugin has been removed.
# The signature tools are now registered via AnalysisToolsPlugin in analysis/__init__.py.
