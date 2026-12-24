"""
Python AST Scanner.

This module parses Python source files into Abstract Syntax Trees (AST) and
performs precise structural checks against SAST rules to minimize false positives.
"""

from __future__ import annotations

import ast
from typing import Any

from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.sast.rule_manager import SASTRule

logger = get_logger(__name__)

_SUBPROCESS_CALLS = frozenset(
    {
        "subprocess.Popen",
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_output",
        "subprocess.check_call",
    }
)
_SAFE_YAML_LOADERS = frozenset({"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"})


def _resolve_name(expr: ast.expr) -> str | None:
    """Recursively resolve the full name of a function call attribute (e.g., os.system)."""
    if isinstance(expr, ast.Name):
        return expr.id
    elif isinstance(expr, ast.Attribute):
        val = _resolve_name(expr.value)
        if val:
            return f"{val}.{expr.attr}"
    return None


class SASTASTVisitor(ast.NodeVisitor):
    """AST visitor that checks nodes against security rules."""

    def __init__(self, rules: list[SASTRule], code_lines: list[str]) -> None:
        self.rules = rules
        self.code_lines = code_lines
        self.findings: list[dict[str, Any]] = []

    def visit_Call(self, node: ast.Call) -> None:
        """Inspect all function calls in the Python AST."""
        call_name = _strip_builtins(_resolve_name(node.func))
        # A dangerous function handed to another call, as in ``map(eval, items)``.
        referenced = {
            _strip_builtins(_resolve_name(argument))
            for argument in [*node.args, *(kw.value for kw in node.keywords)]
        }
        referenced -= _SUBPROCESS_CALLS | {"yaml.load", None}

        for rule in self.rules:
            if rule.match_type != "ast" or rule.language != "python":
                continue

            if call_name == rule.pattern:
                if self._is_risky_call(call_name, node):
                    self._report(rule, node)
            elif rule.pattern in referenced:
                self._report(rule, node)

        self.generic_visit(node)

    @staticmethod
    def _is_risky_call(call_name: str, node: ast.Call) -> bool:
        """Apply the argument-dependent checks for a call that matched a rule."""
        if call_name in _SUBPROCESS_CALLS:
            # Anything but a literal false value may enable the shell.
            return any(
                kw.arg == "shell"
                and not (isinstance(kw.value, ast.Constant) and not kw.value.value)
                for kw in node.keywords
            )

        if call_name == "yaml.load":
            # Flag unless a loader that cannot build arbitrary objects is passed.
            loader = next(
                (kw.value for kw in node.keywords if kw.arg == "Loader"),
                node.args[1] if len(node.args) > 1 else None,
            )
            if loader is None:
                return True
            loader_name = _resolve_name(loader) or ""
            return loader_name.removeprefix("yaml.") not in _SAFE_YAML_LOADERS

        # Regular name match (e.g. eval, exec, pickle.loads, os.system)
        return True

    def _report(self, rule: SASTRule, node: ast.Call) -> None:
        line_idx = node.lineno
        line_content = (
            self.code_lines[line_idx - 1].strip() if 0 < line_idx <= len(self.code_lines) else ""
        )
        self.findings.append(
            {
                "rule_id": rule.id,
                "severity": rule.severity,
                "category": rule.category,
                "pattern": rule.pattern,
                "message": rule.message,
                "line": line_idx,
                "code": line_content,
            }
        )


def _strip_builtins(name: str | None) -> str | None:
    """Treat ``builtins.eval`` the same as ``eval``."""
    if name is None:
        return None
    return name.removeprefix("__builtins__.").removeprefix("builtins.")


def match_ast_rules(code: str, rules: list[SASTRule]) -> list[dict[str, Any]] | None:
    """Evaluate Python ``ast`` rules on the syntax tree.

    Args:
        code: Python source code.
        rules: Rules to apply.

    Returns:
        The findings, or None when the code cannot be analyzed as Python, which
        is different from an analysis that found nothing.
    """
    try:
        tree = ast.parse(code.removeprefix("\ufeff"))
        visitor = SASTASTVisitor(rules, code.splitlines())
        visitor.visit(tree)
    except (SyntaxError, ValueError, RecursionError) as e:
        logger.warning(f"AST analysis failed ({type(e).__name__}: {e}). Falling back to regex.")
        return None
    return visitor.findings


class PythonASTScanner:
    """Scanner that parses Python code and executes AST-based checks."""

    def scan(self, code: str, rules: list[SASTRule]) -> list[dict[str, Any]]:
        """Scan Python code string for vulnerabilities.

        Args:
            code: Python source code.
            rules: Rules to apply. Custom ``regex`` rules are applied line by line.

        Returns:
            Findings ordered by line number. Empty when the code cannot be parsed,
            so that the caller falls back to ``RegexScanner``.
        """
        findings = match_ast_rules(code, rules)
        if findings is None:
            return []

        custom = [r for r in rules if r.language == "python" and r.match_type != "ast"]
        if custom:
            from reversecore_mcp.core.sast.regex_scanner import RegexScanner

            findings = findings + RegexScanner().scan(code, custom)
        return sorted(findings, key=lambda finding: finding["line"])
