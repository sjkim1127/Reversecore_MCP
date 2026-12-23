"""Feature Reconstruction and Equivalence Verification Tool.

Enables AI agents to decompile compiled binary functions, synthesize clean,
idiomatic modern implementations (C or Python), and compare a straight-line
integer Python reconstruction against the original binary with ESIL emulation
on caller-supplied test vectors.
"""

from __future__ import annotations

import ast
import operator
import re
from collections.abc import Callable
from typing import Any

from reversecore_mcp.core import json_utils as json
from reversecore_mcp.core.decorators import log_execution
from reversecore_mcp.core.error_handling import handle_tool_errors
from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.metrics import track_metrics
from reversecore_mcp.core.r2_helpers import execute_r2_command
from reversecore_mcp.core.result import ToolResult, failure, success
from reversecore_mcp.core.security import validate_file_path
from reversecore_mcp.core.validators import validate_address_format
from reversecore_mcp.tools.analysis.signature_tools import (
    _resolve_address,
    _UnresolvedAddressError,
)
from reversecore_mcp.tools.radare2.r2ghidra_tools import r2_decompile

logger = get_logger(__name__)

# Patterns for decompiler boilerplate and stack canary protection
_CANARY_PATTERNS = [
    re.compile(r"in_FS_OFFSET", re.IGNORECASE),
    re.compile(r"__stack_chk_fail", re.IGNORECASE),
    re.compile(r"__security_check_cookie", re.IGNORECASE),
    re.compile(r"__security_cookie", re.IGNORECASE),
    re.compile(r"long\s+in_FS_OFFSET", re.IGNORECASE),
]

_API_CALL_PATTERN = re.compile(
    r"\b(?:sym\.imp\.|imp\.|reloc\.)?([a-zA-Z_][a-zA-Z0-9_]*)\s*\(", re.IGNORECASE
)
# A local declaration such as "char *buf;" carries no behaviour
_DECLARATION_PATTERN = re.compile(
    r"^(?!(?:goto|return|else|case)\b)(?:[A-Za-z_]\w*(?:\s+|\s*\*+\s*))+"
    r"[A-Za-z_]\w*(?:\s*\[\w*\])?\s*;$"
)

# ESIL comparison (x86-64 only)
_STACK_POINTER = 0x178000
_RETURN_SENTINEL = 0x7FFFFFF0
_ARG_REGISTERS = {"sysv": ("rdi", "rsi", "rdx", "rcx"), "pe": ("rcx", "rdx", "r8", "r9")}
_COMPARED_BITS = 32
_INFO_MARKER = "RCMCP_INFO"
_VECTOR_MARKER = "RCMCP_VECTOR"


def _clean_decompiler_artifacts(pseudo_c: str) -> list[str]:
    """Strip stack canaries, raw segment registers, and decompiler noise."""
    cleaned_lines: list[str] = []

    for line in pseudo_c.splitlines():
        trimmed = line.strip()

        # Filter stack protector checks
        if any(p.search(trimmed) for p in _CANARY_PATTERNS):
            continue

        if "__stack_chk_fail" in trimmed:
            continue

        # Filter empty decompiler declarations
        if trimmed in ("undefined4 uVar1;", "long in_FS_OFFSET;"):
            continue

        cleaned_lines.append(line)

    return cleaned_lines


def _extract_called_apis(disasm_output: str, pseudo_c: str, self_name: str = "") -> list[str]:
    """Identify external library and system calls made by the function."""
    apis: set[str] = set()
    clean_self = re.sub(r"^(?:sym\.imp\.|sym\.|fcn\.)", "", self_name).lstrip("_")
    ignored = {"if", "while", "for", "switch", "return", "sizeof", "xref", clean_self.lower()}

    for line in disasm_output.splitlines():
        if "call" in line.lower() and "xref" not in line.lower():
            # Check for sym.imp or call target
            match = re.search(
                r"\bcall\s+(?:qword\s+)?(?:\[)?(?:sym\.imp\.|sym\.|sub\.)?([a-zA-Z0-9_]+)",
                line,
                re.IGNORECASE,
            )
            if match:
                target = match.group(1).lstrip("_")
                if (
                    not target.startswith("0x")
                    and not target.startswith("sub_")
                    and target.lower() not in ignored
                ):
                    apis.add(target)

    c_lines = pseudo_c.splitlines()
    header_idx = next(
        (
            idx
            for idx, line in enumerate(c_lines)
            if line.strip() and not line.strip().startswith(("//", "/*", "*"))
        ),
        None,
    )
    for idx, line in enumerate(c_lines):
        # Skip function signature header line when scanning for called APIs
        if idx == header_idx and "(" in line and not line.strip().endswith(";"):
            continue
        matches = _API_CALL_PATTERN.findall(line)
        for m in matches:
            clean_m = m.lstrip("_")
            if clean_m.lower() not in ignored:
                apis.add(clean_m)

    return sorted(apis)


def _synthesize_python_code(
    func_name: str,
    cleaned_c_lines: list[str],
    called_apis: list[str],
    untranslated: list[str] | None = None,
) -> str:
    """Synthesize clean, idiomatic Python code from cleaned pseudocode.

    Args:
        func_name: Name of the generated function.
        cleaned_c_lines: Decompiler output without boilerplate.
        called_apis: External calls made by the function.
        untranslated: If given, receives every statement that was not translated.
    """
    indent = "    "
    param_sig = "*args: Any, **kwargs: Any"
    body_start_idx = 0

    for idx, raw_line in enumerate(cleaned_c_lines):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("/*"):
            continue
        stripped = stripped.removesuffix("{").rstrip()
        if "(" in stripped and stripped.endswith(")"):
            m_params = re.search(r"\(([^)]*)\)", stripped)
            if m_params:
                raw_params = m_params.group(1).strip()
                if raw_params and raw_params != "void":
                    extracted_names: list[str] = []
                    for part in raw_params.split(","):
                        tokens = re.findall(r"[a-zA-Z_][a-zA-Z0-9_]*", part)
                        if tokens:
                            extracted_names.append(f"{tokens[-1]}: Any = 0")
                    if extracted_names:
                        param_sig = ", ".join(extracted_names) + ", *args: Any, **kwargs: Any"
            body_start_idx = idx + 1
        break

    py_lines: list[str] = [
        f"def {func_name}({param_sig}) -> Any:",
        f'{indent}"""Reconstructed implementation of {func_name}.',
        f"{indent}",
        f"{indent}Preserved APIs: {', '.join(called_apis) if called_apis else 'None (pure logic)'}",
        f'{indent}"""',
    ]

    has_body = False
    uint32_vars: set[str] = set()
    for line in cleaned_c_lines[body_start_idx:]:
        t = line.strip()
        if not t or t.startswith("//") or t.startswith("/*") or t == "{" or t == "}":
            continue
        # Track 32-bit unsigned variable declarations (e.g., uint32_t uVar1;)
        m_decl = re.match(
            r"^(?:uint32_t|int32_t|undefined4|uint)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*;$", t
        )
        if m_decl:
            uint32_vars.add(m_decl.group(1))
            continue
        if _DECLARATION_PATTERN.match(t):
            continue
        # Convert simple return statements
        if t.startswith("return "):
            val = t.replace("return ", "").rstrip(";")
            if any(v in val for v in uint32_vars):
                py_lines.append(f"{indent}return ({val}) & 0xFFFFFFFF")
            else:
                py_lines.append(f"{indent}return {val}")
            has_body = True
        elif "=" in t and ";" in t:
            expr = t.rstrip(";")
            # Strip C types (int, char, etc.)
            expr = re.sub(
                r"\b(?:int|char|long|unsigned|uint\d+_t|int\d+_t|void|float|double)\s+\*?", "", expr
            ).strip()
            lhs, rhs = expr.split("=", 1)
            lhs_s = lhs.strip()
            rhs_s = rhs.strip()
            if lhs_s in uint32_vars:
                py_lines.append(f"{indent}{lhs_s} = ({rhs_s}) & 0xFFFFFFFF")
            else:
                py_lines.append(f"{indent}{expr}")
            has_body = True
        elif any(api in t for api in called_apis):
            expr = t.rstrip(";")
            py_lines.append(f"{indent}# External invocation: {expr.strip()}")
            has_body = True
            if untranslated is not None:
                untranslated.append(t)
        elif untranslated is not None:
            untranslated.append(t)

    if not has_body:
        py_lines.append(f"{indent}pass")

    return "\n".join(py_lines)


def _synthesize_c_code(
    func_name: str,
    cleaned_c_lines: list[str],
    called_apis: list[str],
) -> str:
    """Synthesize clean, modern C99 code from cleaned pseudocode."""
    c_lines: list[str] = [
        "#include <stdint.h>",
        "#include <stdbool.h>",
        "#include <stddef.h>",
        "",
        f"// Reconstructed implementation of {func_name}",
        f"// Preserved APIs: {', '.join(called_apis) if called_apis else 'None'}",
    ]

    body_lines = [entry for entry in cleaned_c_lines if entry.strip()]
    if body_lines:
        c_lines.extend(body_lines)
    else:
        c_lines.append(f"int {func_name}(void) {{\n    return 0;\n}}")

    return "\n".join(c_lines)


_MAX_EVAL_BITS = 4096
_EVAL_BINARY_OPS: dict[type[ast.operator], Callable[[int, int], int]] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.BitAnd: operator.and_,
    ast.BitOr: operator.or_,
    ast.BitXor: operator.xor,
    ast.LShift: operator.lshift,
    ast.RShift: operator.rshift,
}
_EVAL_UNARY_OPS: dict[type[ast.unaryop], Callable[[int], int]] = {
    ast.USub: operator.neg,
    ast.UAdd: operator.pos,
    ast.Invert: operator.invert,
}


def _eval_int_expr(node: ast.expr, env: dict[str, int]) -> int:
    """Evaluate an integer-only expression; anything else raises ValueError."""
    if isinstance(node, ast.Constant) and type(node.value) is int:
        value = node.value
    elif isinstance(node, ast.Name) and node.id in env:
        value = env[node.id]
    elif isinstance(node, ast.UnaryOp) and type(node.op) in _EVAL_UNARY_OPS:
        value = _EVAL_UNARY_OPS[type(node.op)](_eval_int_expr(node.operand, env))
    elif isinstance(node, ast.BinOp) and type(node.op) in _EVAL_BINARY_OPS:
        left = _eval_int_expr(node.left, env)
        right = _eval_int_expr(node.right, env)
        if isinstance(node.op, ast.LShift) and right > _MAX_EVAL_BITS:
            raise ValueError("shift too large")
        value = _EVAL_BINARY_OPS[type(node.op)](left, right)
    else:
        raise ValueError(f"unsupported expression: {type(node).__name__}")
    if value.bit_length() > _MAX_EVAL_BITS:
        raise ValueError("integer too large")
    return value


def _build_pure_evaluator(source: str, func_name: str) -> Callable[..., int] | None:
    """Return an evaluator for a straight-line integer function, without executing code.

    The source is derived from decompiler output of an untrusted binary, so it is
    interpreted over a small AST subset (assignments, arithmetic, return) instead
    of being passed to ``exec``.

    Args:
        source: Synthesized Python source.
        func_name: Name of the function to evaluate.

    Returns:
        A callable taking integer arguments, or None if the source cannot be parsed.
    """
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    function = next(
        (n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == func_name), None
    )
    if function is None:
        return None
    params = [arg.arg for arg in function.args.args]

    def evaluate(*values: int) -> int:
        env = dict.fromkeys(params, 0)
        env.update(zip(params, values, strict=False))
        for statement in function.body:
            if isinstance(statement, ast.Return) and statement.value is not None:
                return _eval_int_expr(statement.value, env)
            if (
                isinstance(statement, ast.Assign)
                and len(statement.targets) == 1
                and isinstance(statement.targets[0], ast.Name)
            ):
                env[statement.targets[0].id] = _eval_int_expr(statement.value, env)
            elif isinstance(statement, ast.Pass) or (
                isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant)
            ):
                continue
            else:
                raise ValueError(f"unsupported statement: {type(statement).__name__}")
        raise ValueError("function returns no value")

    return evaluate


def _parse_vector(raw: Any) -> list[int] | None:
    """Parse "a,b,c,d" into integers; None if it cannot be passed in registers."""
    parts = [part.strip() for part in str(raw).split(",") if part.strip()]
    if len(parts) > 4:
        return None
    try:
        return [int(p, 16) if p.lstrip("-").lower().startswith("0x") else int(p) for p in parts]
    except ValueError:
        return None


async def _emulate_returns(
    path: Any,
    vaddr: int,
    vectors: list[list[int]],
    arg_registers: tuple[str, ...],
    timeout: int,
) -> list[int | None]:
    """Run the function under ESIL once per vector and read rax.

    A value is None unless execution reached the planted return address, so a
    trap, an unresolved import or a step limit is never read as a result.
    """
    commands = [
        "e io.cache=true",  # let the emulated code write without touching the file
        "e esil.maxsteps=200000",
        "e esil.timeout=10",
        "aei",
        "aeim",
    ]
    for index, args in enumerate(vectors):
        commands += [
            "ar0",
            f"s {hex(vaddr)}",
            "aeip",
            f"aer rsp={hex(_STACK_POINTER)}",
            f"aer rbp={hex(_STACK_POINTER)}",
            f"wv8 {hex(_RETURN_SENTINEL)} @ {hex(_STACK_POINTER)}",
            *(
                f"aer {register}={hex(value & 0xFFFFFFFFFFFFFFFF)}"
                for register, value in zip(arg_registers, args, strict=False)
            ),
            f"aesu {hex(_RETURN_SENTINEL)}",
            f"?e {_VECTOR_MARKER}{index}",
            "aer rip",
            "aer rax",
        ]
    output, _ = await execute_r2_command(path, commands, analysis_level="-n", base_timeout=timeout)

    returns: list[int | None] = []
    for index in range(len(vectors)):
        _, found, tail = output.partition(f"{_VECTOR_MARKER}{index}\n")
        registers = re.findall(r"^0x[0-9a-fA-F]+", tail, re.MULTILINE)[:2] if found else []
        returned = len(registers) == 2 and int(registers[0], 16) == _RETURN_SENTINEL
        returns.append(int(registers[1], 16) if returned else None)
    return returns


async def _compare_vectors(
    path: Any,
    vaddr: int,
    binary_info: dict[str, Any],
    test_inputs: list[str],
    evaluator: Callable[..., int] | None,
    not_comparable: str | None,
    timeout: int,
) -> list[dict[str, Any]]:
    """Build one ledger entry per test vector: PASSED, MISMATCH or NOT_EVALUATED."""
    parsed = [_parse_vector(raw) for raw in test_inputs]
    supported = binary_info.get("arch") == "x86" and binary_info.get("bits") == 64
    usable = [args for args in parsed if args is not None]
    returns: list[int | None] = []
    if supported and usable:
        abi = "pe" if str(binary_info.get("bintype", "")).startswith("pe") else "sysv"
        try:
            returns = await _emulate_returns(path, vaddr, usable, _ARG_REGISTERS[abi], timeout)
        except Exception as exc:
            logger.warning("ESIL emulation failed: %s", exc)

    results = iter(returns)
    ledger: list[dict[str, Any]] = []
    for raw, args in zip(test_inputs, parsed, strict=True):
        esil = next(results, None) if args is not None else None
        rebuilt: int | None = None
        if evaluator is not None and args is not None:
            try:
                value = evaluator(*args)
                if isinstance(value, int):
                    rebuilt = value & 0xFFFFFFFF
            except Exception as exc:
                logger.debug("Reconstructed code could not be evaluated: %s", exc)

        reason = None
        if args is None:
            reason = "not up to four integers"
        elif not supported:
            reason = "ESIL comparison supports x86-64 only"
        elif esil is None:
            reason = "emulation did not return from the function"
        elif rebuilt is None:
            reason = not_comparable or "the reconstructed code could not be evaluated"

        entry: dict[str, Any] = {
            "vector": str(raw),
            "args": [hex(a) for a in args or []],
            "esil_return": hex(esil & 0xFFFFFFFF) if esil is not None else "n/a",
            "reconstructed_return": hex(rebuilt) if rebuilt is not None else "n/a",
        }
        if reason:
            entry.update(status="NOT_EVALUATED", reason=reason)
        else:
            entry["status"] = "PASSED" if esil & 0xFFFFFFFF == rebuilt else "MISMATCH"  # type: ignore[operator]
        ledger.append(entry)
    return ledger


@log_execution(tool_name="reconstruct_feature_code")
@track_metrics("reconstruct_feature_code")
@handle_tool_errors
async def reconstruct_feature_code(
    file_path: str,
    address_or_symbol: str,
    target_language: str = "c",
    test_inputs: list[str] | None = None,
    timeout: int = 300,
) -> ToolResult:
    """Reconstruct a compiled binary function into clean modern code and check it.

    Decompiles the target function, strips compiler/decompiler noise (stack
    canaries, segment registers) and synthesizes C or Python code. A Python
    reconstruction of straight-line integer code is compared with ESIL emulation
    of the original function (x86-64 only) on the given test vectors.

    Args:
        file_path: Path to the target binary file.
        address_or_symbol: Function address (e.g. '0x401000') or symbol name ('main').
        target_language: Target output language ('c' or 'python', default: 'c').
        test_inputs: Optional test vectors, each "a,b,c,d" with up to four integers
            (decimal or 0x hex) passed as the first register arguments.
        timeout: Maximum execution timeout in seconds.

    Returns:
        ToolResult with reconstructed code, decompiled source and a ledger.
        ``equivalence_status`` is ``VERIFIED`` (every vector was evaluated on both
        sides and the low 32 bits of the results agree), ``MISMATCH`` (at least one
        differs) or ``UNVERIFIED``. C code is never executed, so it stays
        ``UNVERIFIED``. Unknown symbols and failed decompilation are errors.
    """
    validated = validate_file_path(file_path)
    validate_address_format(address_or_symbol)

    lang = target_language.lower().strip()
    if lang not in ("c", "python"):
        lang = "c"

    # radare2 keeps its old offset on a failed seek and would analyse the entry point
    try:
        vaddr, _ = await _resolve_address(validated, address_or_symbol, timeout)
    except _UnresolvedAddressError as exc:
        return failure("SYMBOL_NOT_FOUND", str(exc))

    # Step 1: Decompile function via r2ghidra / pdc
    decompile_res = await r2_decompile(
        str(validated), address_or_symbol, timeout=timeout, detail="full"
    )
    raw_pseudo_c = ""
    if decompile_res.status == "success" and isinstance(decompile_res.data, dict):
        raw_pseudo_c = str(
            decompile_res.data.get("full_pseudo_c")
            or decompile_res.data.get("pseudo_c")
            or decompile_res.data.get("preview")
            or ""
        )
    if not raw_pseudo_c.strip():
        detail = getattr(decompile_res, "message", None)
        return failure(
            "DECOMPILATION_ERROR",
            f"Could not decompile '{address_or_symbol}'" + (f": {detail}" if detail else ""),
        )

    # Step 2: Disassemble and analyze ground-truth assembly & control flow
    disasm_cmds = [
        f"s {hex(vaddr)}",
        "af",  # Analyze function
        "pdf",  # Disassemble function
        f"?e {_INFO_MARKER}",
        "iIj",
    ]
    output, _ = await execute_r2_command(
        validated,
        disasm_cmds,
        analysis_level="aa",
        max_output_size=5_000_000,
        base_timeout=timeout,
    )
    disasm_output, _, info_output = output.partition(_INFO_MARKER)
    try:
        binary_info = json.loads(info_output.strip())
    except json.JSONDecodeError:
        binary_info = {}

    # Step 3: Extract structural metrics
    lines = disasm_output.splitlines()
    total_instructions = len([ins for ins in lines if ins.strip()])
    branch_count = sum(
        1
        for ins in lines
        if any(
            j in ins.lower()
            for j in ("jmp", "je", "jne", "jz", "jnz", "jg", "jge", "jl", "jle", "ja", "jb")
        )
    )
    called_apis = _extract_called_apis(disasm_output, raw_pseudo_c, self_name=address_or_symbol)

    # Step 4: Synthesize clean code
    raw_name = (
        address_or_symbol
        if not address_or_symbol.startswith("0x")
        else f"sub_{address_or_symbol.replace('0x', '')}"
    )
    func_name = re.sub(r"^(?:sym\.imp\.|sym\.|fcn\.)", "", raw_name)
    func_name = re.sub(r"[^a-zA-Z0-9_]", "_", func_name) or "reconstructed_func"
    cleaned_c_lines = _clean_decompiler_artifacts(raw_pseudo_c)

    untranslated: list[str] = []
    if lang == "python":
        reconstructed = _synthesize_python_code(
            func_name, cleaned_c_lines, called_apis, untranslated
        )
    else:
        reconstructed = _synthesize_c_code(func_name, cleaned_c_lines, called_apis)

    # Step 5: Compare behaviour
    evaluator = None
    not_comparable = None
    if lang != "python":
        not_comparable = "C reconstructions are not executed; use target_language='python'"
    elif called_apis:
        not_comparable = "functions that call other code cannot be evaluated"
    else:
        # A partial translation is still compared: a difference it shows is real
        evaluator = _build_pure_evaluator(reconstructed, func_name)

    ledger: list[dict[str, Any]] = []
    if test_inputs:
        ledger = await _compare_vectors(
            validated,
            vaddr,
            binary_info,
            test_inputs,
            evaluator,
            not_comparable,
            timeout,
        )

    compared = [entry for entry in ledger if entry["status"] != "NOT_EVALUATED"]
    if any(entry["status"] == "MISMATCH" for entry in compared):
        equivalence_status = "MISMATCH"
    elif compared and len(compared) == len(ledger) and not untranslated:
        equivalence_status = "VERIFIED"
    else:
        equivalence_status = "UNVERIFIED"

    observations = [
        f"Analyzed function '{address_or_symbol}' with {total_instructions} instructions and {branch_count} branches.",
        f"Identified external API calls: {', '.join(called_apis) if called_apis else 'None'}.",
    ]
    inferences = [
        f"Translated the decompiler output into {lang.upper()} line by line; "
        "this is a hypothesis, not a proof.",
    ]
    if equivalence_status == "VERIFIED":
        inferences.append(
            f"The low {_COMPARED_BITS} bits of the results agree on {len(compared)} test "
            "vectors. This is testing, not a proof for all inputs."
        )

    residual_unknowns: list[str] = []
    if untranslated:
        residual_unknowns.append(
            f"{len(untranslated)} decompiler statements were not translated: {untranslated[:5]}"
        )
    if not test_inputs:
        residual_unknowns.append("No test_inputs were given, so behaviour was not compared.")
    elif len(compared) < len(ledger):
        reasons = sorted({entry["reason"] for entry in ledger if "reason" in entry})
        residual_unknowns.append(
            f"{len(ledger) - len(compared)} test vectors were not evaluated: {'; '.join(reasons)}."
        )
    if branch_count > 5 and equivalence_status != "VERIFIED":
        residual_unknowns.append(
            f"Function contains {branch_count} branches; full path constraint coverage requires symbolic execution."
        )

    # Only calls that exist as code (not as comments) count as preserved
    code_only = re.sub(r'"""[\s\S]*?"""', "", reconstructed)
    code_only = "\n".join(
        line for line in code_only.splitlines() if not line.lstrip().startswith(("#", "//"))
    )
    preserved_apis = [
        api for api in called_apis if re.search(rf"\b_*{re.escape(api)}\s*\(", code_only)
    ]

    emulation_details: dict[str, Any] | str = "skipped_no_test_inputs"
    if test_inputs:
        emulation_details = {
            "test_vectors_requested": len(test_inputs),
            "test_vectors_evaluated": len(compared),
            "emulation_successful": any(entry["esil_return"] != "n/a" for entry in ledger),
            "compared_bits": _COMPARED_BITS,
            "obligation_ledger": ledger,
        }

    verification_ledger = {
        "status": equivalence_status,
        "branch_parity": None,  # control flow of the two sides is not compared
        "api_calls_detected": called_apis,
        "api_calls_preserved": preserved_apis,
        "total_instructions": total_instructions,
        "branches_detected": branch_count,
        "emulation_verification": emulation_details,
    }

    return success(
        {
            "function": address_or_symbol,
            "target_language": lang,
            "equivalence_status": equivalence_status,
            "verification_ledger": verification_ledger,
            "reconstructed_code": reconstructed,
            "decompiled_source": raw_pseudo_c,
            "observations": observations,
            "inferences": inferences,
            "residual_unknowns": residual_unknowns,
        },
        message=f"Successfully reconstructed feature '{address_or_symbol}' in {lang.upper()} ({equivalence_status}).",
    )
