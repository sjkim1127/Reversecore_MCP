"""Harness and Dictionary Synthesizer for C/C++ target parsing and fuzzing."""

from __future__ import annotations

import re
from typing import Any

from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.result import ToolResult, failure, success
from reversecore_mcp.core.security import validate_file_path

logger = get_logger(__name__)

# Common file format magic bytes and chunk signatures
KNOWN_MAGIC_SIGNATURES: dict[str, list[bytes]] = {
    "image": [
        b"\x89PNG\r\n\x1a\n",  # PNG
        b"\xff\xd8\xff",  # JPEG
        b"GIF87a",  # GIF87
        b"GIF89a",  # GIF89
        b"RIFF",  # WEBP / WAV / AVI
        b"BM",  # BMP
        b"\x00\x00\x01\x00",  # ICO
    ],
    "archive": [
        b"PK\x03\x04",  # ZIP
        b"\x1f\x8b\x08",  # GZIP
        b"BZh",  # BZIP2
        b"7z\xbc\xaf\x27\x1c",  # 7Z
        b"Rar!\x1a\x07\x00",  # RAR
        b"\xfd7zXZ\x00",  # XZ
        b"ustar",  # TAR
    ],
    "document": [
        b"%PDF-",  # PDF
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",  # OLE2 / MS Office legacy
        b"{\\rtf",  # RTF
        b"SQLite format 3\x00",  # SQLite
    ],
    "executable": [
        b"MZ",  # PE
        b"\x7fELF",  # ELF
        b"\xca\xfe\xba\xbe",  # Mach-O Fat / Java Class
        b"\xcf\xfa\xed\xfe",  # Mach-O 64-bit
        b"\xce\xfa\xed\xfe",  # Mach-O 32-bit
    ],
    "media": [
        b"\x1a\x45\xdf\xa3",  # Matroska / WebM
        b"OggS",  # OGG
        b"fLaC",  # FLAC
        b"ID3",  # MP3 ID3
        b"\x00\x00\x00 ftyp",  # MP4
    ],
}

# Regex to detect C/C++ parser function signatures: int parse_xxx(const uint8_t *data, size_t size, ...)
_FUNC_SIGNATURE_PATTERN = re.compile(
    r"^\s*(?:extern\s+[\"']C[\"']\s+)?(?:static\s+|inline\s+)?([A-Za-z0-9_]+(?:\s*\*+)?)\s+([A-Za-z0-9_]+)\s*\(([^)]*)\)",
    re.MULTILINE,
)
_POINTER_PARAMETER_PATTERN = re.compile(
    r"^\s*(?P<base_type>[A-Za-z_][A-Za-z0-9_\s]*?)\s*\*\s*(?:[A-Za-z_][A-Za-z0-9_]*)?\s*$"
)
_BUFFER_POINTEE_TYPES = {
    "char",
    "signed char",
    "unsigned char",
    "uint8_t",
    "int8_t",
    "void",
}
_TYPE_QUALIFIERS = {"const", "volatile", "restrict", "__restrict", "__restrict__"}
_INTEGER_TYPES = {
    "short",
    "int",
    "long",
    "unsigned",
    "signed",
    "size_t",
    "ssize_t",
    "int16_t",
    "int32_t",
    "int64_t",
    "uint16_t",
    "uint32_t",
    "uint64_t",
}
_COMMENTS = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)
_ARRAY_PARAMETER = re.compile(r"\s*\b([A-Za-z_]\w*)\s*\[[^\]]*\]$")
_LENGTH_NAME = re.compile(r"len|size|sz|bytes", re.IGNORECASE)
_OPTION_NAME = re.compile(r"flag|mode|opt|type|level|version", re.IGNORECASE)
# What may follow a declaration's parameter list before ";" or "{"
_DECLARATION_TAIL = re.compile(
    r"(?:\s*(?:const|noexcept|override|final|__attribute__\s*\(\([^;{]*?\)\)))*\s*[;{]"
)
_NOT_A_RETURN_TYPE = {"return", "else", "case", "goto", "throw", "sizeof", "new", "delete"}


_CPP_NAME = re.compile(r"[A-Za-z_]\w*(?:::~?[A-Za-z_]\w*)*")
_HEADER_NAME = re.compile(r"[\w.+\- ]+")


def _parse_input_buffer_pointer(parameter: str) -> tuple[str, bool] | None:
    """Return the byte-buffer pointee type and constness for supported parameters."""
    match = _POINTER_PARAMETER_PATTERN.fullmatch(parameter)
    if not match:
        return None

    type_tokens = match.group("base_type").split()
    is_const = "const" in type_tokens
    pointee_type = " ".join(token for token in type_tokens if token not in _TYPE_QUALIFIERS)
    if pointee_type not in _BUFFER_POINTEE_TYPES:
        return None
    return pointee_type, is_const


def _closing_parenthesis(text: str, opening: int) -> int | None:
    """Index of the parenthesis that closes the one at ``opening``."""
    depth = 0
    for index in range(opening, len(text)):
        if text[index] == "(":
            depth += 1
        elif text[index] == ")":
            depth -= 1
            if depth == 0:
                return index
    return None


def find_function_parameters(source: str, function_name: str) -> str | None:
    """Return the parameter list a C/C++ source declares for ``function_name``.

    Args:
        source: Header or source file content.
        function_name: Plain or ``::`` qualified function name.

    Returns:
        The text between the parentheses of its declaration or definition, or ``None``
        when there is none (calls of the function do not count).
    """
    code = _COMMENTS.sub(" ", source)
    for name in dict.fromkeys((function_name, function_name.rsplit("::", 1)[-1])):
        for match in re.finditer(rf"(?<![\w.>]){re.escape(name)}\s*\(", code):
            preceding = code[max(0, match.start() - 200) : match.start()].rstrip()
            return_type = re.search(r"([A-Za-z_]\w*|[*&>])(?:\s*[*&]+)?$", preceding)
            if not return_type or return_type.group(1) in _NOT_A_RETURN_TYPE:
                continue
            closing = _closing_parenthesis(code, match.end() - 1)
            if closing is not None and _DECLARATION_TAIL.match(code, closing + 1):
                return " ".join(code[match.end() : closing].split())
    return None


def _split_parameters(parameters: str) -> list[str]:
    """Split a parameter list at its top-level commas."""
    parts: list[str] = []
    depth = 0
    current = ""
    for char in parameters:
        depth += {"(": 1, "<": 1, "[": 1, ")": -1, ">": -1, "]": -1}.get(char, 0)
        if char == "," and depth == 0:
            parts.append(current)
            current = ""
        else:
            current += char
    return [*parts, current]


def _harness_arguments(parameters: str) -> tuple[list[str], bool]:
    """Choose an argument for every parameter of the target.

    Returns:
        ``(arguments, uses_mutable_copy)``.
    """
    call_args: list[str] = []
    uses_mutable_buffer = False
    follows_buffer = False

    for raw in _split_parameters(parameters):
        parameter = raw.split("=", 1)[0].strip()  # drop a C++ default argument
        if not parameter or parameter == "void":
            continue
        parameter = _ARRAY_PARAMETER.sub(r" *\1", parameter)  # "T name[]" is a pointer
        after_buffer, follows_buffer = follows_buffer, False

        buffer_pointer = _parse_input_buffer_pointer(parameter)
        if buffer_pointer:
            follows_buffer = True
            pointee_type, is_const = buffer_pointer
            if is_const:
                if pointee_type == "void":
                    call_args.append("static_cast<const void *>(Data)")
                else:
                    call_args.append(f"reinterpret_cast<const {pointee_type} *>(Data)")
            else:
                uses_mutable_buffer = True
                if pointee_type == "void":
                    call_args.append("static_cast<void *>(mutable_data.data())")
                elif pointee_type == "uint8_t":
                    call_args.append("mutable_data.data()")
                else:
                    call_args.append(f"reinterpret_cast<{pointee_type} *>(mutable_data.data())")
            continue
        if "*" in parameter or "(" in parameter:
            call_args.append("NULL")
            continue

        words = [w for w in re.findall(r"[A-Za-z_]\w*", parameter) if w not in _TYPE_QUALIFIERS]
        if not words or not _INTEGER_TYPES.intersection(words):
            call_args.append("NULL")
            continue
        name = words[-1] if len(words) > 1 and words[-1] not in _INTEGER_TYPES else ""
        is_length = bool(_LENGTH_NAME.search(name)) or "size_t" in words
        # "const uint8_t *data, unsigned n": an integer right after a buffer is its length
        if after_buffer and not _OPTION_NAME.search(name):
            is_length = True
        call_args.append("Size" if is_length else "0")

    return call_args, uses_mutable_buffer


def extract_format_tokens_from_sample(sample_bytes: bytes, max_tokens: int = 50) -> list[str]:
    """Extract format tokens, ASCII headers, and magic tags from a sample input.

    Args:
        sample_bytes: Raw binary content of a valid sample file.
        max_tokens: Maximum number of distinct tokens to extract.

    Returns:
        List of formatted dictionary entries (e.g. '"PNG"' or '"\\x89PNG"').
    """
    tokens: set[str] = set()

    # 1. Check known magic headers
    for _category, magics in KNOWN_MAGIC_SIGNATURES.items():
        for m in magics:
            if sample_bytes.startswith(m) or m in sample_bytes[:128]:
                escaped = "".join(f"\\x{b:02x}" if b < 32 or b > 126 else chr(b) for b in m)
                tokens.add(f'"{escaped}"')

    # 2. Extract 4-byte chunk identifiers (e.g. IHDR, IDAT, IEND, moov, trak)
    chunk_pattern = re.compile(rb"[A-Za-z0-9_]{4}")
    for match in chunk_pattern.finditer(sample_bytes[:4096]):
        chunk = match.group(0).decode("ascii", errors="ignore")
        if chunk.isalnum():
            tokens.add(f'"{chunk}"')

    # 3. Extract printable ASCII strings (length between 3 and 16)
    ascii_pattern = re.compile(rb"[A-Za-z0-9_\-\.\:\/]{3,16}")
    for match in ascii_pattern.finditer(sample_bytes[:4096]):
        val = match.group(0).decode("ascii", errors="ignore")
        if val:
            tokens.add(f'"{val}"')

    return sorted(tokens)[:max_tokens]


def build_afl_dictionary(tokens: list[str]) -> str:
    """Construct an AFL/LibFuzzer dictionary string from token entries.

    Args:
        tokens: List of token strings.

    Returns:
        AFL-compatible .dict file content.
    """
    lines = [
        "# AFL++ / LibFuzzer dictionary auto-synthesized by Reversecore_MCP",
        "# Use with: -dict=<file.dict> or -dict=fuzz.dict",
    ]
    for i, tok in enumerate(tokens):
        cleaned = tok if tok.startswith('"') and tok.endswith('"') else f'"{tok}"'
        lines.append(f"token_{i} = {cleaned}")
    return "\n".join(lines) + "\n"


def parse_header_for_parser_functions(header_content: str) -> list[dict[str, Any]]:
    """Parse a C/C++ header to locate candidate parser/decoder entry points.

    Args:
        header_content: Content of a C/C++ header file.

    Returns:
        List of identified candidate parser function dictionaries.
    """
    candidates: list[dict[str, Any]] = []

    for match in _FUNC_SIGNATURE_PATTERN.finditer(header_content):
        return_type = match.group(1).strip()
        func_name = match.group(2).strip()
        params_str = match.group(3).strip()

        # Score function based on parser keywords in name and parameters
        score = 0
        name_lower = func_name.lower()
        if any(
            kw in name_lower
            for kw in [
                "parse",
                "decode",
                "read",
                "load",
                "unpack",
                "process",
                "open",
                "decompress",
            ]
        ):
            score += 40
        if any(
            kw in name_lower
            for kw in ["buffer", "data", "stream", "chunk", "packet", "msg", "file"]
        ):
            score += 20

        # Check parameter list for (data, size) or (buffer, len)
        params_lower = params_str.lower()
        has_buffer_param = any(
            t in params_lower for t in ["char *", "uint8_t *", "void *", "unsigned char *", "char*"]
        )
        has_size_param = any(
            t in params_lower
            for t in [
                "size_t",
                "int size",
                "int len",
                "unsigned int",
                "uint32_t",
                "size",
            ]
        )

        if has_buffer_param and has_size_param:
            score += 40
        elif has_buffer_param or has_size_param:
            score += 20

        if score >= 40:
            candidates.append(
                {
                    "function_name": func_name,
                    "return_type": return_type,
                    "parameters": params_str,
                    "confidence_score": min(score, 100),
                }
            )

    candidates.sort(key=lambda x: x["confidence_score"], reverse=True)
    return candidates


def generate_libfuzzer_harness(
    header_include: str,
    target_function: str,
    parameters: str,
    extra_cflags: list[str] | None = None,
) -> str:
    """Generate a clean, standalone LibFuzzer C++ harness.

    Args:
        header_include: Include directive or header path (e.g. '#include "parser.h"').
        target_function: Name of the C/C++ function to fuzz.
        parameters: Parameter signature string of target function.
        extra_cflags: Optional compiler flags to document in comments.

    Returns:
        Complete C/C++ LibFuzzer harness source code string.
    """
    include_stmt = (
        header_include if header_include.startswith("#") else f'#include "{header_include}"'
    )
    cflags_comment = (
        " ".join(extra_cflags) if extra_cflags else "-fsanitize=fuzzer,address,undefined -g -O1"
    )

    call_args, uses_mutable_buffer = _harness_arguments(parameters)

    args_str = ", ".join(call_args)
    vector_include = "#include <vector>" if uses_mutable_buffer else ""
    mutable_buffer_setup = (
        "    std::vector<uint8_t> mutable_data(Data, Data + Size);\n" if uses_mutable_buffer else ""
    )

    harness_code = f"""/*
 * Auto-Generated LibFuzzer Harness by Reversecore_MCP
 * Compile with: clang++ {cflags_comment} -o fuzzer_target harness.cc -L. -l<target_lib>
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
{vector_include}

#ifdef __cplusplus
extern "C" {{
#endif

{include_stmt}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {{
    if (Size < 4 || Size > 10 * 1024 * 1024) {{
        return 0; // Ignore empty or excessively large inputs
    }}

    // Target parser entry point invocation
{mutable_buffer_setup}    {target_function}({args_str});

    return 0;
}}

#ifdef __cplusplus
}}
#endif
"""
    return harness_code


async def synthesize_fuzz_harness_impl(
    header_or_binary_path: str,
    sample_file_path: str | None = None,
    target_function: str | None = None,
    timeout: int | None = None,
) -> ToolResult:
    """Synthesize LibFuzzer/AFL++ harness and dictionary for a C/C++ target.

    Args:
        header_or_binary_path: Path to target header (.h) or binary in workspace.
        sample_file_path: Optional path to a valid sample file to extract dictionary tokens.
        target_function: Optional explicit target function name.
        timeout: Maximum execution timeout in seconds.

    Returns:
        ToolResult containing harness source code, candidate functions, and dictionary content.
    """
    try:
        target_path = validate_file_path(header_or_binary_path)
    except Exception as e:
        return failure("INVALID_PATH", f"Validation error on target path: {e}")

    if not target_path.exists():
        return failure("FILE_NOT_FOUND", f"Target path does not exist: {header_or_binary_path}")

    # Step 1: Parse header or disassemble binary for candidate functions
    candidate_funcs: list[dict[str, Any]] = []
    header_content = ""

    if target_path.suffix.lower() in [".h", ".hpp", ".c", ".cpp", ".cc"]:
        try:
            header_content = target_path.read_text(errors="ignore")
            candidate_funcs = parse_header_for_parser_functions(header_content)
        except Exception as e:
            logger.warning(f"Failed to read header file: {e}")

    warnings: list[str] = []
    selected_func_name: str
    selected_params = "const uint8_t *data, size_t size"
    signature_source = "assumed_default"

    # Both names are written into the generated C++ source, so neither may carry code
    if target_function and not _CPP_NAME.fullmatch(target_function):
        return failure(
            "INVALID_PARAMETER",
            "target_function must be a C or C++ function name such as 'parse' or 'ns::parse'",
        )
    if target_path.suffix in [".h", ".hpp"] and not _HEADER_NAME.fullmatch(target_path.name):
        return failure(
            "INVALID_PARAMETER",
            "The header file name may only contain letters, digits, spaces and '._+-'",
        )

    if target_function:
        selected_func_name = target_function
        declared = find_function_parameters(header_content, target_function)
        if declared is not None:
            selected_params, signature_source = declared, "declaration"
        else:
            warnings.append(
                f"No declaration of '{target_function}' was found in '{target_path.name}'; "
                f"the harness assumes ({selected_params}). Verify the call before compiling."
            )
    elif candidate_funcs:
        top = candidate_funcs[0]
        selected_func_name = top["function_name"]
        selected_params = top["parameters"]
        signature_source = "declaration"
    else:
        selected_func_name = "target_parse_function"
        warnings.append(
            f"No parser function was found in '{target_path.name}'; "
            "'target_parse_function' is a placeholder that must be replaced."
        )

    arguments, _ = _harness_arguments(selected_params)
    if not any("Data" in arg or "mutable_data" in arg for arg in arguments):
        warnings.append(
            f"'{selected_func_name}' takes no byte buffer, so the harness never passes the fuzz "
            f"input to '{selected_func_name}'. Edit the harness before fuzzing."
        )

    # Step 2: Extract dictionary tokens from sample file if provided
    tokens: list[str] = []
    if sample_file_path:
        try:
            sample_path = validate_file_path(sample_file_path)
            if sample_path.exists():
                sample_bytes = sample_path.read_bytes()
                tokens = extract_format_tokens_from_sample(sample_bytes)
        except Exception as e:
            logger.debug(f"Sample parsing skipped: {e}")

    dict_content = build_afl_dictionary(tokens) if tokens else "# No dictionary tokens extracted\n"

    # Step 3: Generate C++ LibFuzzer Harness
    header_include = target_path.name if target_path.suffix in [".h", ".hpp"] else "target.h"
    harness_code = generate_libfuzzer_harness(
        header_include=header_include,
        target_function=selected_func_name,
        parameters=selected_params,
    )

    result_data = {
        "target_file": str(target_path),
        "selected_target_function": selected_func_name,
        "selected_parameters": selected_params,
        "signature_source": signature_source,
        "candidate_functions": candidate_funcs,
        "harness_source_code": harness_code,
        "dictionary_content": dict_content,
        "dictionary_token_count": len(tokens),
        "summary": f"Synthesized LibFuzzer harness for function '{selected_func_name}' with {len(tokens)} dictionary tokens.",
    }

    return success(result_data, warnings=warnings)
