"""
Report Converter Module for Reversecore_MCP

Provides functionality to convert Markdown reports into:
- Styled HTML (with print-friendly CSS)
- PDF (via xhtml2pdf)
- JSON (structured dictionary representation)
"""

import os
import re
from html import escape as escape_html
from pathlib import Path
from typing import Any

import markdown
import nh3
from xhtml2pdf import pisa

from reversecore_mcp.core import json_utils
from reversecore_mcp.core.config import get_config
from reversecore_mcp.core.logging_config import get_logger

logger = get_logger(__name__)

_REPORT_HTML_TAGS = frozenset(
    {
        "a",
        "blockquote",
        "br",
        "code",
        "del",
        "em",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "hr",
        "li",
        "ol",
        "p",
        "pre",
        "strong",
        "table",
        "tbody",
        "td",
        "th",
        "thead",
        "tr",
        "ul",
    }
)
_REPORT_HTML_ATTRIBUTES = {
    "a": {"href", "title"},
    "code": {"class"},
    "td": {"align"},
    "th": {"align"},
}
_REPORT_URL_SCHEMES = {"http", "https", "mailto"}

# CSS Stylesheet for HTML and PDF outputs
# Uses print-friendly, standard CSS supported by xhtml2pdf (CSS 2.1 subset)
REPORT_CSS = """
body {
    font-family: Helvetica, Arial, sans-serif;
    color: #333333;
    line-height: 1.5;
    margin: 0;
    padding: 20px;
    font-size: 12px;
}
@page {
    size: a4;
    margin: 2cm;
}
.container {
    max-width: 800px;
    margin: 0 auto;
}
h1, h2, h3, h4, h5, h6 {
    color: #1e293b;
    font-weight: bold;
    margin-top: 20px;
    margin-bottom: 10px;
}
h1 {
    font-size: 20px;
    border-bottom: 2px solid #3b82f6;
    padding-bottom: 5px;
    margin-top: 0;
}
h2 {
    font-size: 16px;
    border-bottom: 1px solid #e2e8f0;
    padding-bottom: 4px;
}
h3 {
    font-size: 13px;
}
p {
    margin-top: 0;
    margin-bottom: 10px;
}
table {
    width: 100%;
    border-collapse: collapse;
    margin-bottom: 15px;
    margin-top: 10px;
    font-size: 11px;
}
th, td {
    border: 1px solid #cbd5e1;
    padding: 6px 10px;
    text-align: left;
}
th {
    background-color: #f1f5f9;
    color: #1e293b;
    font-weight: bold;
}
code {
    font-family: monospace;
    background-color: #f1f5f9;
    padding: 2px 4px;
    font-size: 10px;
    color: #0f172a;
}
pre {
    background-color: #f1f5f9;
    padding: 10px;
    border: 1px solid #e2e8f0;
    margin-bottom: 15px;
}
pre code {
    background-color: transparent;
    padding: 0;
    font-size: 10px;
}
blockquote {
    border-left: 4px solid #3b82f6;
    background-color: #eff6ff;
    padding: 8px 15px;
    margin: 0 0 15px 0;
    color: #1e40af;
}
ul, ol {
    margin-top: 0;
    margin-bottom: 15px;
    padding-left: 20px;
}
li {
    margin-bottom: 4px;
}
"""


# Templates open with a comment that describes them, which is not part of the report
_LEADING_COMMENT = re.compile(r"\A\s*<!--.*?-->[ \t]*\n?", re.DOTALL)


def markdown_to_html(md_content: str, title: str = "Analysis Report") -> str:
    """
    Convert Markdown content into a styled HTML document.

    Args:
        md_content: Raw Markdown content
        title: Title of the HTML document

    Returns:
        Full HTML document string
    """
    # Keep Markdown formatting while treating raw HTML in report data as text.
    # The Markdown library otherwise preserves it, including complete tags such
    # as <h1> that would remain active even after a tag allowlist sanitizer.
    converter = markdown.Markdown(extensions=["extra", "sane_lists"])
    converter.preprocessors.deregister("html_block")
    converter.inlinePatterns.deregister("html")
    html_body = converter.convert(_LEADING_COMMENT.sub("", md_content))

    # Markdown-generated HTML is still untrusted (for example, links can use a
    # javascript: URL), so enforce a narrow output allowlist as a second guard.
    html_body = nh3.clean(
        html_body,
        tags=_REPORT_HTML_TAGS,
        attributes=_REPORT_HTML_ATTRIBUTES,
        url_schemes=_REPORT_URL_SCHEMES,
    )

    # Wrap in full HTML document template with CSS injected
    html_document = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>{escape_html(title, quote=True)}</title>
    <style>
        {REPORT_CSS}
    </style>
</head>
<body>
    <div class="container">
        {html_body}
    </div>
</body>
</html>"""
    return html_document


def _secure_pdf_link_callback(uri: str, rel: str) -> str:
    """Secure link callback for xhtml2pdf to prevent SSRF and arbitrary file reads.

    xhtml2pdf invokes link_callback for resources like <img src="..."> or <link href="...">.
    When a URI is blocked or invalid, returning os.devnull ensures xhtml2pdf treats it as an
    empty/unreadable local asset and does NOT fall back to network fetching (SSRF defense).

    This callback:
    1. Blocks all remote/network URL schemes (http, https, ftp, smb, data, etc.)
    2. Blocks absolute or traversal paths that resolve outside the workspace directory
    3. Only resolves local file paths strictly contained within the workspace
    """
    if not uri:
        return os.devnull

    clean_uri = uri.strip()
    lower_uri = clean_uri.lower()

    # Block external network schemes and protocol-relative URLs (SSRF defense)
    forbidden_schemes = (
        "http://",
        "https://",
        "ftp://",
        "ftps://",
        "smb://",
        "data:",
        "//",
    )
    if lower_uri.startswith(forbidden_schemes):
        logger.warning(f"Blocked remote URI in PDF generation: {clean_uri}")
        return os.devnull

    # Strip optional file:// prefix
    if lower_uri.startswith("file://"):
        clean_uri = clean_uri[7:]

    try:
        workspace = get_config().workspace.resolve()
        target = Path(clean_uri)
        if not target.is_absolute():
            target = workspace / target
        resolved_target = target.resolve()

        # Strict workspace boundary check
        resolved_target.relative_to(workspace)

        if resolved_target.is_file():
            return str(resolved_target)

        logger.warning(f"PDF asset not found or not a regular file: {resolved_target}")
        return os.devnull
    except Exception as e:
        logger.warning(f"Rejected invalid resource URI in PDF generation: {uri!r} ({e})")
        return os.devnull


def html_to_pdf(html_content: str, output_pdf_path: Path) -> bool:
    """Convert HTML content into a PDF file using xhtml2pdf.

    Args:
        html_content: HTML document string
        output_pdf_path: Target path to write PDF to

    Returns:
        True if conversion was successful, False otherwise
    """
    try:
        # Create output directories if they don't exist
        output_pdf_path.parent.mkdir(parents=True, exist_ok=True)

        with open(output_pdf_path, "wb") as pdf_file:
            pisa_status = pisa.CreatePDF(
                html_content,
                dest=pdf_file,
                link_callback=_secure_pdf_link_callback,
            )

        if pisa_status.err:
            logger.error(f"xhtml2pdf error: {pisa_status.err}")
            return False
        return True
    except Exception as e:
        logger.error(f"Failed to convert HTML to PDF: {e}")
        return False


_IOC_BULLET = re.compile(r"^-\s+(.+)$")
_CODE_LABELLED = re.compile(r"^`([^`]+)`:\s+(.+)$")  # - `type`: value
_CODE_VALUE = re.compile(r"^`(.+)`$")  # - `value`
# - Type: value. The space after the colon keeps "C:\..." and "http://..." whole.
_LABELLED = re.compile(r"^(?:\*\*)?([A-Za-z][\w /-]*?)(?::\*\*|\*\*:|:)\s+(.+)$")
_HASH_LABELLED = re.compile(r"^(MD5|SHA1|SHA256|SHA512|IMPHASH|SSDEEP):\s*(\S+)$", re.IGNORECASE)


def _clean_ioc_text(text: str) -> str:
    return text.strip().strip("`").strip("*")


def _parse_ioc_bullet(item: str, heading: str | None) -> tuple[str, str] | None:
    """Return (type, value) for one bullet, using the "### Type" heading it sits under."""
    labelled = _CODE_LABELLED.match(item)
    if labelled:
        return _clean_ioc_text(labelled[1]), _clean_ioc_text(labelled[2])

    wrapped = _CODE_VALUE.match(item)
    value = wrapped[1].strip() if wrapped else item.strip()
    if heading in (None, "hashes"):
        hashed = _HASH_LABELLED.match(value)
        if hashed:
            return hashed[1].upper(), hashed[2]

    if heading is None or not wrapped:
        labelled = _LABELLED.match(value)
        if labelled:
            return _clean_ioc_text(labelled[1]), _clean_ioc_text(labelled[2])

    if heading is None:
        return ("unknown", value) if wrapped else None
    return heading, value


def _parse_ioc_bullets(section_content: str) -> list[dict[str, str]]:
    """Read the bulleted IOCs of a report section, skipping fenced code blocks."""
    iocs = []
    heading = None
    in_code_block = False
    for line in section_content.splitlines():
        line = line.strip()
        if line.startswith("```"):
            in_code_block = not in_code_block
        elif in_code_block:
            continue
        elif line.startswith("###"):
            heading = line.lstrip("#").strip().lower()
        else:
            bullet = _IOC_BULLET.match(line)
            parsed = _parse_ioc_bullet(bullet[1], heading) if bullet else None
            if parsed:
                iocs.append({"type": parsed[0], "value": parsed[1]})
    return iocs


def markdown_to_json(md_content: str, report_id: str) -> dict[str, Any]:
    """
    Parse Markdown report content into a structured JSON/dict representation.

    Extracts key fields, header sections, and lists (like IOCs and findings).

    Args:
        md_content: Raw Markdown content
        report_id: The ID of the report

    Returns:
        Structured dictionary
    """
    data: dict[str, Any] = {
        "report_id": report_id,
        "title": "Malware Analysis Report",
        "metadata": {},
        "sections": {},
        "raw_markdown": md_content,
    }

    # Try to extract the main title
    title_match = re.search(r"^#\s+(.+)$", md_content, re.MULTILINE)
    if title_match:
        data["title"] = title_match.group(1).strip()

    # Extract metadata block (usually formatted as key-value lines or tables)
    # Common format: **Report ID:** MAR-20260625-123456
    metadata_matches = re.findall(r"\*\*([^*]+):\*\*\s*(.+)$", md_content, re.MULTILINE)
    for key, value in metadata_matches:
        cleaned_key = key.strip().lower().replace(" ", "_")
        cleaned_value = re.sub(r"<[^>]+>", "", value.strip())  # remove any html tags
        # Clean markdown bold/italic markers, but keep underscores that are part of the value
        cleaned_value = cleaned_value.replace("**", "")
        cleaned_value = re.sub(r"^_(.*)_$", r"\1", cleaned_value)
        data["metadata"][cleaned_key] = cleaned_value

    # Extract section-by-section based on Markdown headers (##)
    sections = re.split(r"^##\s+", md_content, flags=re.MULTILINE)
    # The first split part is the content before the first ## header
    if sections:
        header_intro = sections.pop(0)
        # Check if there is a TLP classification or severity badge in intro
        classification_match = re.search(r"TLP:\w+", header_intro)
        if classification_match:
            data["metadata"]["classification"] = classification_match.group(0)

    for section in sections:
        lines = section.split("\n")
        if not lines:
            continue
        section_title = lines[0].strip()
        # Lowercase, replace spaces, map att&ck to attack, remove ampersands, and filter out other special characters
        section_key = (
            section_title.lower().replace(" ", "_").replace("att&ck", "attack").replace("&", "")
        )
        section_key = re.sub(r"[^a-z0-9_]", "", section_key)
        section_content = "\n".join(lines[1:]).strip()

        # Parse common sections specifically
        if "ioc" in section_key or "indicator" in section_key:
            # Parse IOC items from bullet points or tables
            iocs = _parse_ioc_bullets(section_content)

            # If no bullet points match, try table rows
            if not iocs:
                # Expecting | Type | Value | description |
                rows = re.findall(
                    r"^\|\s*([^|\n]+)\s*\|\s*([^|\n]+)\s*\|",
                    section_content,
                    re.MULTILINE,
                )
                for r_type, r_val in rows:
                    r_type_clean = r_type.strip()
                    r_val_clean = r_val.strip()
                    if (
                        r_type_clean
                        and r_val_clean
                        and r_type_clean != "Type"
                        and not r_type_clean.startswith("-")
                    ):
                        iocs.append({"type": r_type_clean, "value": r_val_clean})

            data["sections"][section_key] = {
                "title": section_title,
                "content": section_content,
                "iocs": iocs,
            }
        elif "mitre" in section_key or "technique" in section_key:
            # Parse MITRE ATT&CK techniques
            techniques = []
            # Parse table rows | ID | Name | Tactic |
            rows = re.findall(
                r"^\|\s*([^|\n]+)\s*\|\s*([^|\n]+)\s*\|\s*([^|\n]+)\s*\|",
                section_content,
                re.MULTILINE,
            )
            for t_id, t_name, t_tactic in rows:
                t_id_clean = t_id.strip()
                if t_id_clean and t_id_clean != "ID" and not t_id_clean.startswith("-"):
                    techniques.append(
                        {
                            "id": t_id_clean,
                            "name": t_name.strip(),
                            "tactic": t_tactic.strip(),
                        }
                    )
            data["sections"][section_key] = {
                "title": section_title,
                "content": section_content,
                "techniques": techniques,
            }
        else:
            # General text section
            data["sections"][section_key] = {
                "title": section_title,
                "content": section_content,
            }

    return data


def _report_cache_dir() -> Path:
    """Directory that holds the converted copies of reports."""
    return get_config().workspace / "tmp" / "report_cache"


def report_copies(report_path: Path) -> list[Path]:
    """Return the files derived from a Markdown report that exist on disk.

    Args:
        report_path: Path of the Markdown report.

    Returns:
        The JSON file stored next to it and its cached conversions.
    """
    cache_dir = _report_cache_dir()
    candidates = [report_path.with_suffix(".json")]
    candidates += [cache_dir / f"{report_path.stem}.{ext}" for ext in ("html", "pdf", "json")]
    return [path for path in candidates if path.is_file() or path.is_symlink()]


def convert_report(report_path: Path, output_format: str) -> Path:
    """
    Convert a Markdown report to the specified format and save it in a cache/temp directory.

    Args:
        report_path: Path to the source Markdown report
        output_format: Target format ('html', 'pdf', 'json', or 'markdown')

    Returns:
        Path to the converted file
    """
    if not report_path.exists():
        raise FileNotFoundError(f"Source report not found: {report_path}")

    output_format = output_format.lower()

    # If format is markdown, just return the original path
    if output_format == "markdown" or output_format == "md":
        return report_path

    # Read Markdown content
    with open(report_path, encoding="utf-8") as f:
        md_content = f.read()

    report_id = report_path.stem

    cache_dir = _report_cache_dir()
    cache_dir.mkdir(parents=True, exist_ok=True)

    if output_format == "html":
        output_path = cache_dir / f"{report_id}.html"
        html_content = markdown_to_html(md_content, title=f"Report {report_id}")
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html_content)
        return output_path

    elif output_format == "pdf":
        output_path = cache_dir / f"{report_id}.pdf"
        html_content = markdown_to_html(md_content, title=f"Report {report_id}")
        success = html_to_pdf(html_content, output_path)
        if not success:
            raise RuntimeError(f"Failed to generate PDF for report: {report_id}")
        return output_path

    elif output_format == "json":
        output_path = cache_dir / f"{report_id}.json"
        json_data = markdown_to_json(md_content, report_id)
        output_path.write_text(json_utils.dumps(json_data, indent=2), encoding="utf-8")
        return output_path

    else:
        raise ValueError(f"Unsupported conversion format: {output_format}")
