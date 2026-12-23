"""
Regex Scanner.

This module provides line-by-line regular expression matching against SAST rules.
It includes precompiled regex caching and comment-aware line filtering. Rules of
type ``ast`` for Python are evaluated on the syntax tree whenever the code parses.
"""

from __future__ import annotations

import re
from typing import Any

from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.sast.comment_filter import code_views
from reversecore_mcp.core.sast.python_ast_scanner import match_ast_rules
from reversecore_mcp.core.sast.rule_manager import SASTRule

logger = get_logger(__name__)


class RegexScanner:
    """Line-by-line regex scanner for source code auditing."""

    def scan(self, code: str, rules: list[SASTRule]) -> list[dict[str, Any]]:
        """Scan code string against a list of SAST rules.

        Args:
            code: Source code to scan.
            rules: Rules to apply. Python ``ast`` rules are matched structurally
                when the code parses and as text only when it does not.

        Returns:
            Findings ordered by line number.
        """
        findings: list[dict[str, Any]] = []
        lines = code.splitlines()

        ast_rules = [r for r in rules if r.match_type == "ast" and r.language == "python"]
        if ast_rules:
            ast_findings = match_ast_rules(code, ast_rules)
            if ast_findings is not None:
                findings.extend(ast_findings)
                rules = [r for r in rules if r not in ast_rules]

        # Precompile patterns to ensure performance
        compiled_rules = []
        for rule in rules:
            # We also process AST rules as regex fallback if match_type is not regex
            pattern = rule.pattern
            # If match_type was AST, convert the pattern to a word boundary regex
            if rule.match_type == "ast":
                pattern = rf"\b{re.escape(rule.pattern)}\b"

            try:
                compiled_rules.append((rule, re.compile(pattern)))
            except Exception as e:
                logger.warning(
                    f"Failed to compile regex pattern '{pattern}' for rule {rule.id}: {e}"
                )

        views = {
            language: code_views(lines, language)
            for language in {rule.language for rule, _ in compiled_rules}
        }

        for line_idx, line in enumerate(lines, start=1):
            for rule, regex in compiled_rules:
                text = views[rule.language][line_idx - 1]
                if text is not None and regex.search(text):
                    findings.append(
                        {
                            "rule_id": rule.id,
                            "severity": rule.severity,
                            "category": rule.category,
                            "pattern": rule.pattern,
                            "message": rule.message,
                            "line": line_idx,
                            "code": line.strip(),
                        }
                    )

        findings.sort(key=lambda finding: finding["line"])
        return findings
