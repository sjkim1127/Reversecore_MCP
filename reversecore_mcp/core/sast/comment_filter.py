"""
Comment-aware line views for the regex scanner.

Reports which part of each source line is code, so that rules skip commented-out
text without also skipping statements that merely look like a comment (such as
``*out = value;`` in C).
"""

from __future__ import annotations

import re

_HASH_COMMENT_LANGUAGES = frozenset(
    {"python", "ruby", "shell", "bash", "perl", "yaml", "dockerfile", "makefile", "toml"}
)
_BACKTICK_LANGUAGES = frozenset({"go", "javascript", "js", "typescript", "ts"})
_CPP_LANGUAGES = frozenset({"c", "cpp", "c++", "h", "hpp"})

_CPP_RAW_STRING = re.compile(r'"([^()\\\s]{0,16})\(')
_RUST_RAW_STRING = re.compile(r'r(#*)"')


def code_views(lines: list[str], language: str) -> list[str | None]:
    """Return the text of each line that rules should be matched against.

    Args:
        lines: Source lines.
        language: Language of the rules being applied.

    Returns:
        One entry per line: None when the line holds only comments, the line from
        its first code character when a comment precedes the code, and the whole
        line otherwise.
    """
    if language in _HASH_COMMENT_LANGUAGES:
        return [None if line.lstrip().startswith("#") else line for line in lines]
    return _c_style_views(lines, language)


def _c_style_views(lines: list[str], language: str) -> list[str | None]:
    views: list[str | None] = []
    # Closing delimiter of the block comment or multi-line literal still open.
    closing: str | None = None
    opened_at = 0

    for index, line in enumerate(lines):
        first_code: int | None = None
        comment_first = False
        position = 0
        length = len(line)

        while position < length:
            if closing is not None:
                if closing == "*/":
                    if first_code is None:
                        comment_first = True
                elif first_code is None:
                    first_code = position
                end = line.find(closing, position)
                if end < 0:
                    break
                position = end + len(closing)
                closing = None
                continue

            if line.startswith("//", position):
                if first_code is None:
                    comment_first = True
                break
            if line.startswith("/*", position):
                if first_code is None:
                    comment_first = True
                closing, opened_at = "*/", index
                position += 2
                continue

            char = line[position]
            if first_code is None and not char.isspace():
                first_code = position

            if char == "\\":
                position += 2
                continue
            opener = _multiline_opener(line, position, language)
            if opener is not None:
                closing, width = opener
                opened_at = index
                position += width
                continue
            if char in "\"'":
                literal_end = _literal_end(line, position)
                if literal_end is not None:
                    position = literal_end
                    continue
                if line.endswith("\\"):
                    closing, opened_at = char, index
                    break
            position += 1

        if first_code is None:
            views.append(None)
        else:
            views.append(line[first_code:] if comment_first else line)

    if closing is not None:
        # Never closed: the opener was probably not a comment at all, so scan
        # everything from there rather than hide code.
        views[opened_at:] = lines[opened_at:]
    return views


def _multiline_opener(line: str, position: int, language: str) -> tuple[str, int] | None:
    """Return ``(closing delimiter, opener width)`` for a multi-line literal."""
    char = line[position]
    if char == "`" and language in _BACKTICK_LANGUAGES:
        return "`", 1
    if language == "java" and line.startswith('"""', position):
        return '"""', 3
    if language in _CPP_LANGUAGES and char == '"' and line[position - 1 : position] == "R":
        match = _CPP_RAW_STRING.match(line, position)
        if match:
            return f'){match.group(1)}"', len(match.group(0))
    if language == "rust" and char == "r":
        match = _RUST_RAW_STRING.match(line, position)
        if match:
            return f'"{match.group(1)}', len(match.group(0))
    return None


def _literal_end(line: str, start: int) -> int | None:
    """Return the index after a quoted literal that closes on this line."""
    quote = line[start]
    position = start + 1
    while position < len(line):
        if line[position] == "\\":
            position += 2
            continue
        if line[position] == quote:
            return position + 1
        position += 1
    return None
