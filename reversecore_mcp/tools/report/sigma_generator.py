import ipaddress
import json
import re
import uuid
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from reversecore_mcp.core.decorators import log_execution
from reversecore_mcp.core.error_handling import handle_tool_errors
from reversecore_mcp.core.metrics import track_metrics
from reversecore_mcp.core.result import ToolResult, failure, success

_HASH_LENGTHS = {32, 40, 64}
_IPV4_CANDIDATE = re.compile(r"\d+(?:\.\d+){3}\Z")
_IPV6_CANDIDATE = re.compile(r"[0-9A-Fa-f:.]+\Z")
_LOGSOURCE_KEYS = {"category", "product", "service", "definition"}
_LOGSOURCE_KEY_PATTERN = re.compile(r"[a-z][a-z0-9_]*\Z")
_SELECTOR_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_FIELD_PATTERN = re.compile(r"[A-Za-z0-9_@.-]+(?:\|[A-Za-z_][A-Za-z0-9_]*)?\Z")

# Field that records each kind of indicator, per log source category. Selections are only
# generated for pairs listed here: a field the log source lacks can never match.
_CATEGORY_FIELDS: dict[str, dict[str, str]] = {
    "process_creation": {"hash": "Hashes|contains", "string": "CommandLine|contains"},
    "network_connection": {"ip": "DestinationIp", "string": "DestinationHostname|contains"},
    "dns_query": {"string": "QueryName|contains"},
    "file_event": {"string": "TargetFilename|contains"},
    "image_load": {"hash": "Hashes|contains", "string": "ImageLoaded|contains"},
    "driver_load": {"hash": "Hashes|contains", "string": "ImageLoaded|contains"},
    "ps_script": {"api": "ScriptBlockText|contains", "string": "ScriptBlockText|contains"},
}
# Log source used for indicators the requested category has no field for
_HOME_CATEGORY = {"ip": "network_connection", "hash": "process_creation"}
# Log sources whose events carry a host name, never a full URL
_HOST_NAME_CATEGORIES = {"network_connection", "dns_query"}
_SELECTION_NAMES = {
    "ip": "selection_ips",
    "hash": "selection_hashes",
    "string": "selection_strings",
    "api": "selection_apis",
}


def _quote_yaml_scalar(value: str) -> str:
    """Quote a string using JSON escapes, which are valid YAML double-quoted scalars."""
    if not isinstance(value, str):
        raise ValueError("Sigma YAML scalar values must be strings.")

    quoted = json.dumps(value, ensure_ascii=False)

    # YAML treats these Unicode separators as line breaks; escape them so they
    # remain part of the scalar just like JSON's escaped ASCII control chars.
    def escape_yaml_non_printable(character: str) -> str:
        codepoint = ord(character)
        if (
            codepoint in {0x0085, 0x2028, 0x2029, 0xFFFE, 0xFFFF}
            or 0x007F <= codepoint <= 0x0084
            or 0x0086 <= codepoint <= 0x009F
            or 0xD800 <= codepoint <= 0xDFFF
        ):
            return f"\\u{codepoint:04x}"
        return character

    return "".join(escape_yaml_non_printable(character) for character in quoted)


def _validate_string_list(name: str, values: list[str] | None) -> list[str]:
    """Validate a public list of text indicators without changing their contents."""
    if values is None:
        return []
    if not isinstance(values, list):
        raise ValueError(f"{name} must be a list of non-empty strings.")
    if any(not isinstance(value, str) or not value.strip() for value in values):
        raise ValueError(f"{name} must contain only non-empty strings.")
    return values


def _validate_sigma_inputs(
    title: str,
    description: str,
    logsource: dict[str, str],
    detection: dict[str, Any],
    condition: str,
    level: str,
    author: str,
) -> None:
    """Validate the structure and types accepted by the Sigma YAML formatter."""
    if not isinstance(title, str) or not title.strip():
        raise ValueError("Title must be a non-empty string.")
    if not isinstance(description, str) or not isinstance(author, str):
        raise ValueError("Description and author must be strings.")
    if not isinstance(level, str) or level not in {"low", "medium", "high", "critical"}:
        raise ValueError("Level must be low, medium, high, or critical.")

    if not isinstance(logsource, dict) or not {"category", "product"}.issubset(logsource):
        raise ValueError("Logsource must include category and product string values.")
    if set(logsource) - _LOGSOURCE_KEYS:
        raise ValueError("Logsource contains an unsupported key.")
    for key, value in logsource.items():
        if (
            not isinstance(key, str)
            or not _LOGSOURCE_KEY_PATTERN.fullmatch(key)
            or not isinstance(value, str)
            or not value.strip()
        ):
            raise ValueError("Logsource keys and values must be valid non-empty strings.")

    if not isinstance(detection, dict) or not detection or "condition" in detection:
        raise ValueError(
            "Detection must contain at least one selection and cannot define condition."
        )
    for selector, fields in detection.items():
        if not isinstance(selector, str) or not _SELECTOR_PATTERN.fullmatch(selector):
            raise ValueError("Detection selection names must be identifiers.")
        if isinstance(fields, list):  # keyword selection, matched against the whole event
            if not fields or any(not isinstance(value, str) for value in fields):
                raise ValueError("Keyword selections must contain strings.")
            continue
        if not isinstance(fields, dict) or not fields:
            raise ValueError("Each detection selection must contain fields.")
        for field, values in fields.items():
            if not isinstance(field, str) or not _FIELD_PATTERN.fullmatch(field):
                raise ValueError("Detection field names must be valid Sigma field identifiers.")
            if isinstance(values, list):
                if not values or any(not isinstance(value, str) for value in values):
                    raise ValueError("Detection field lists must contain strings.")
            elif not isinstance(values, str):
                raise ValueError("Detection field values must be strings or lists of strings.")

    if not isinstance(condition, str) or not condition:
        raise ValueError("Condition must reference a detection selection.")
    condition_selectors = condition.split(" or ")
    if any(
        not _SELECTOR_PATTERN.fullmatch(selector) or selector not in detection
        for selector in condition_selectors
    ) or len(set(condition_selectors)) != len(condition_selectors):
        raise ValueError(
            "Condition must reference existing selection identifiers joined with 'or'."
        )


def _generate_sigma_yaml(
    title: str,
    description: str,
    logsource: dict[str, str],
    detection: dict[str, Any],
    condition: str,
    level: str = "medium",
    author: str = "Reversecore_MCP",
) -> str:
    """Helper to format Sigma rule to YAML string."""
    _validate_sigma_inputs(title, description, logsource, detection, condition, level, author)

    rule_id = str(uuid.uuid4())
    date_str = datetime.now().strftime("%Y/%m/%d")

    # JSON-quoted strings use escapes that YAML accepts and prevent user values
    # from changing the generated document structure.
    yaml_lines = [
        f"title: {_quote_yaml_scalar(title)}",
        f"id: {_quote_yaml_scalar(rule_id)}",
        "status: experimental",
        f"description: {_quote_yaml_scalar(description)}",
        f"author: {_quote_yaml_scalar(author)}",
        f"date: {date_str}",
        "logsource:",
    ]

    for k, v in logsource.items():
        yaml_lines.append(f"    {k}: {_quote_yaml_scalar(v)}")

    yaml_lines.append("detection:")

    for selector, fields in detection.items():
        yaml_lines.append(f"    {selector}:")
        if isinstance(fields, list):
            yaml_lines.extend(f"        - {_quote_yaml_scalar(item)}" for item in fields)
            continue
        for field, values in fields.items():
            if isinstance(values, list):
                yaml_lines.append(f"        {field}:")
                for item in values:
                    yaml_lines.append(f"            - {_quote_yaml_scalar(item)}")
            else:
                yaml_lines.append(f"        {field}: {_quote_yaml_scalar(values)}")

    yaml_lines.append(f"    condition: {condition}")
    yaml_lines.append(f"level: {level}")

    return "\n".join(yaml_lines)


def _is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _classify_iocs(iocs: list[str]) -> dict[str, list[str]]:
    """Split IOCs into IP addresses, hex digests and other strings.

    Raises:
        ValueError: If an entry looks like an IP address but is not a valid one.
    """
    kinds: dict[str, list[str]] = {"ip": [], "hash": [], "string": []}
    for ioc in iocs:
        if _is_ip_address(ioc):
            kinds["ip"].append(ioc)
        elif _IPV4_CANDIDATE.fullmatch(ioc) or (
            ioc.count(":") >= 2 and _IPV6_CANDIDATE.fullmatch(ioc)
        ):
            raise ValueError(
                "IOC entries that look like IP addresses must use valid IPv4 or IPv6 syntax."
            )
        elif len(ioc) in _HASH_LENGTHS and re.fullmatch(r"[0-9a-fA-F]+", ioc):
            kinds["hash"].append(ioc)
        else:
            kinds["string"].append(ioc)
    return kinds


def _reduce_urls_to_hosts(
    indicators: dict[str, list[str]], category: str, warnings: list[str]
) -> dict[str, list[str]]:
    """Replace URLs with their host for log sources that only record host names."""
    reduced = {**indicators, "ip": list(indicators["ip"]), "string": []}
    for value in indicators["string"]:
        try:
            host = urlsplit(value).hostname if "://" in value else None
        except ValueError:
            host = None
        if not host:
            reduced["string"].append(value)
            continue
        reduced["ip" if _is_ip_address(host) else "string"].append(host)
        warnings.append(
            f"{category} events do not record URL paths; matching host '{host}' of '{value}'."
        )
    return reduced


def _build_detections(
    category: str, indicators: dict[str, list[str]]
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Assign indicators to log sources that can observe them.

    Each kind of indicator gets its own selection, so that the condition can OR them.

    Returns:
        Detection selections keyed by log source category (requested category first),
        and warnings about indicators that moved elsewhere or were left out.
    """
    warnings: list[str] = []
    fields = _CATEGORY_FIELDS.get(category)

    if fields is None:
        warnings.append(
            f"Log source category '{category}' has no known field mapping; indicators are "
            "matched as keywords over the whole event."
        )
        keywords = {_SELECTION_NAMES[kind]: values for kind, values in indicators.items() if values}
        return {category: keywords}, warnings

    if category in _HOST_NAME_CATEGORIES:
        indicators = _reduce_urls_to_hosts(indicators, category, warnings)

    detections: dict[str, dict[str, Any]] = {category: {}}
    for kind, values in indicators.items():
        if not values:
            continue
        target = category if kind in fields else _HOME_CATEGORY.get(kind)
        if target is None:
            warnings.append(
                f"{category} events do not record API calls, so these were left out: "
                f"{', '.join(values)}. Use category='ps_script' to match them in PowerShell "
                "script blocks."
            )
            continue
        if target != category:
            warnings.append(
                f"{category} has no field for {kind} indicators; they are in a separate "
                f"{target} rule in sigma_yaml."
            )
        field = _CATEGORY_FIELDS[target][kind]
        detections.setdefault(target, {})[_SELECTION_NAMES[kind]] = {
            field: list(dict.fromkeys(values))
        }

    if category == "process_creation" and indicators.get("string"):
        warnings.append(
            "Domain, URL and file name indicators are matched against CommandLine only; use "
            "category='dns_query' or 'network_connection' to match them in network events."
        )

    return {name: detection for name, detection in detections.items() if detection}, warnings


@log_execution(tool_name="generate_sigma_rule")
@track_metrics("generate_sigma_rule")
@handle_tool_errors
async def generate_sigma_rule(
    title: str,
    iocs: list[str] | None = None,
    api_calls: list[str] | None = None,
    category: str = "process_creation",
    product: str = "windows",
    level: str = "medium",
    description: str = "Auto-generated Sigma rule based on binary analysis",
) -> ToolResult:
    """
    Generate Sigma rules (YAML) for SIEM integration from extracted IOCs or API calls.

    Every indicator type gets its own selection, joined with 'or', in a log source that
    records it: IP addresses go to network_connection and hashes to process_creation when
    the requested category has no field for them. sigma_yaml then holds several YAML
    documents separated by '---'.

    Args:
        title: Title of the Sigma rule
        iocs: List of IP addresses, URLs, or file hashes to detect
        api_calls: List of API functions to detect (e.g., VirtualAlloc, CreateRemoteThread).
            Only category 'ps_script' (script block text) records API names; for other
            known categories they are left out and reported in warnings.
        category: Logsource category (process_creation, network_connection, dns_query,
            file_event, image_load, driver_load, ps_script). Other categories get keyword
            matching.
        product: Logsource product (e.g., windows, linux)
        level: Severity level (low, medium, high, critical)
        description: Description of the rule

    Returns:
        ToolResult with the generated Sigma YAML, the log sources used and any warnings.
    """
    try:
        iocs = _validate_string_list("iocs", iocs)
        api_calls = _validate_string_list("api_calls", api_calls)
    except ValueError as e:
        return failure("VALIDATION_ERROR", str(e))

    if not iocs and not api_calls:
        return failure(
            "VALIDATION_ERROR",
            "At least one of 'iocs' or 'api_calls' must be provided to generate a detection rule.",
        )

    if level not in ["low", "medium", "high", "critical"]:
        return failure("VALIDATION_ERROR", "Level must be low, medium, high, or critical.")

    try:
        indicators = {**_classify_iocs(iocs), "api": api_calls}
        detections, warnings = _build_detections(category, indicators)
        if not detections:
            return failure("VALIDATION_ERROR", " ".join(warnings))

        rules: list[str] = []
        for rule_category, detection in detections.items():
            rules.append(
                _generate_sigma_yaml(
                    title=f"{title} ({rule_category})" if rules else title,
                    description=description,
                    logsource={"category": rule_category, "product": product},
                    detection=detection,
                    condition=" or ".join(detection),
                    level=level,
                )
            )
    except ValueError as e:
        return failure("VALIDATION_ERROR", str(e))
    except Exception as e:
        return failure("GENERATION_ERROR", f"Failed to format Sigma YAML: {e}")

    return success(
        {
            "rule_title": title,
            "sigma_yaml": "\n---\n".join(rules),
            "format": "sigma",
            "category": category,
            "rule_categories": list(detections),
            "warnings": warnings,
        }
    )
