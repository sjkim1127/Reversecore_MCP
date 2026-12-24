#!/usr/bin/env python3
"""Verify the published MCP tool schema has not changed unexpectedly."""

from __future__ import annotations

import asyncio
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

# Running a script sets ``sys.path[0]`` to ``scripts/``. Put the checkout root
# first so the snapshot always describes the source tree being verified rather
# than an unrelated installed distribution.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reversecore_mcp import server

# Update deliberately when a reviewed API change is made. The canonical form
# makes this independent of dictionary insertion order and JSON whitespace.
# plus issue #325's registration of recommend_analysis_plan,
# plus issue #320's registration of case state management tools (create_case_state, get_case_state, update_case_state, resume_case_state, list_case_states),
# plus issue #323's registration of priority queue tools (plan_next_analysis_targets, populate_case_queue_from_triage, add_priority_target, update_priority_target, resolve_target_blocker),
# plus issue #322's registration of cross-binary transfer tools (match_functions_across_binaries, transfer_annotations_across_binaries, review_transferred_annotations, apply_transferred_annotation),
# plus issue #317's registration of analyst handoff bundle tools (export_handoff_bundle, import_handoff_bundle),
# plus issue #363's bounded limit documentation on extract_iocs,
# plus registration of reconstruct_feature_code and summary-first paging,
# plus Layer 1 meta-tools: analyze_binary, triage_incident, investigate_vulnerability,
# plus Dynamic tools: trace_execution, dump_process_memory, capture_network_traffic, generate_seccomp_profile, generate_api_hook_library,
# plus trace_execution's resource_limits parameter,
# plus Crypto tools: scan_crypto_constants, extract_crypto_keys_dynamic.
EXPECTED_TOOL_COUNT = 196
EXPECTED_SCHEMA_SHA256 = "a8465b4b5fcaabedbec3237d1590e2c5c8f78d9bc2453835edb58117704bcca0"
VALID_SCHEMA_SHA256S = {
    "6e867eb923220a64ffa8cb5742a0fe94f7ea0119c5311a8f0c6d576cf3e112e3",
    "9b49a0443713b4d140ccdc3cf131eb9c252fb8fe365e8331eba6dc59a8cfc31d",
    "562f9ae4371787c02667f828fa30f7ff445a28522a14dbc89f7324f5ee474563",
    "c5702d1c5e737a5835e6de300db9e15c6cc7b602ca5393b6db7b1b9c7763ac03",
    "e0852008f691e61314059d63949c500a862eb08dd19cbc1ab728d7f4f6ce18ff",
    "e8fcbdcebf2834ed77e3dd04b6ad5167504e4c1c46958bf831291c2987036611",
    "3ce420bbe5250b5fe5fe103ea3c5c1aff7428929b99ba2bd40d65c5f3ed520d7",
    "df1cfbe102bd650b68a84dfc6e17738bbe3382dcfa783c0e2ed1f2a89586ff46",
    "a40d05a1fb563881f97b443746f8a7613c1fb4ed5e0e00f88c500784c722ede6",
    EXPECTED_SCHEMA_SHA256,
}


async def _canonical_schema() -> list[dict[str, Any]]:
    if hasattr(server.mcp, "list_tools"):
        tools = await server.mcp.list_tools()
        tools_list = tools if isinstance(tools, list) else list(tools.values())
    elif hasattr(server.mcp, "get_tools"):
        tools = await server.mcp.get_tools()
        tools_list = tools if isinstance(tools, list) else list(tools.values())
    else:
        raise AttributeError("No tool listing method found on FastMCP instance")

    return [
        {
            "name": tool.name,
            "description": tool.description or "",
            "inputSchema": tool.parameters,
        }
        for tool in sorted(tools_list, key=lambda t: t.name)
    ]


async def main() -> int:
    """Validate tool count and canonical schema digest."""
    schema = await _canonical_schema()
    encoded = json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    digest = hashlib.sha256(encoded).hexdigest()

    if len(schema) != EXPECTED_TOOL_COUNT:
        raise SystemExit(
            f"MCP tool count changed: expected {EXPECTED_TOOL_COUNT}, got {len(schema)}"
        )
    if digest not in VALID_SCHEMA_SHA256S:
        raise SystemExit(
            "MCP tool schema changed: "
            f"expected {EXPECTED_SCHEMA_SHA256}, got {digest}. "
            "Review the API change and update the baseline deliberately."
        )
    print(f"MCP API schema OK: {len(schema)} tools, sha256={digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
