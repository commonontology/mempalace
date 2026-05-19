"""Explicit MCP tool-to-capability registry."""

from __future__ import annotations

from collections import Counter
from typing import Iterable

READ = "read"
WRITE = "write"
MUTATION = "mutation"
DESTRUCTIVE = "destructive"
NETWORK_LOOKUP = "network_lookup"
EXTERNAL_LLM = "external_llm"

TOOL_CATEGORIES = {
    "mempalace_status": READ,
    "mempalace_list_wings": READ,
    "mempalace_list_rooms": READ,
    "mempalace_get_taxonomy": READ,
    "mempalace_get_aaak_spec": READ,
    "mempalace_kg_query": READ,
    "mempalace_kg_timeline": READ,
    "mempalace_kg_stats": READ,
    "mempalace_traverse": READ,
    "mempalace_find_tunnels": READ,
    "mempalace_graph_stats": READ,
    "mempalace_list_tunnels": READ,
    "mempalace_follow_tunnels": READ,
    "mempalace_search": READ,
    "mempalace_check_duplicate": READ,
    "mempalace_get_drawer": READ,
    "mempalace_list_drawers": READ,
    "mempalace_diary_read": READ,
    "mempalace_reconnect": READ,
    "mempalace_reload_profiles": READ,
    "mempalace_add_drawer": WRITE,
    "mempalace_update_drawer": WRITE,
    "mempalace_diary_write": WRITE,
    "mempalace_kg_add": MUTATION,
    "mempalace_kg_invalidate": MUTATION,
    "mempalace_create_tunnel": MUTATION,
    "mempalace_delete_tunnel": MUTATION,
    "mempalace_hook_settings": MUTATION,
    "mempalace_memories_filed_away": MUTATION,
    "mempalace_delete_drawer": DESTRUCTIVE,
    "mempalace_sync": DESTRUCTIVE,
}


class ToolCategoryError(ValueError):
    """Raised when the tool-category registry is incomplete or ambiguous."""


def category_for_tool(tool_name: str) -> str:
    try:
        return TOOL_CATEGORIES[tool_name]
    except KeyError as exc:
        raise ToolCategoryError(f"unknown or unmapped tool: {tool_name}") from exc


def validate_tool_category_coverage(tool_names: Iterable[str]) -> None:
    names = list(tool_names)
    counts = Counter(names)
    duplicates = sorted(name for name, count in counts.items() if count > 1)
    missing = sorted(set(names) - set(TOOL_CATEGORIES))
    extra = sorted(set(TOOL_CATEGORIES) - set(names))
    if duplicates or missing or extra:
        parts = []
        if duplicates:
            parts.append(f"duplicate tools: {', '.join(duplicates)}")
        if missing:
            parts.append(f"missing categories: {', '.join(missing)}")
        if extra:
            parts.append(f"categories for absent tools: {', '.join(extra)}")
        raise ToolCategoryError("; ".join(parts))
