# MCP Integration

MemPalace provides a profile-scoped toolset through the [Model Context Protocol (MCP)](https://modelcontextprotocol.io/). MCP clients can read private memory; write, mutation, network, external-LLM, and destructive capabilities are disabled by default until you grant them to a named local client profile.

## Setup

### Setup Helper

MemPalace includes a setup helper that prints the exact configuration commands for your environment:

```bash
mempalace mcp
```

The helper prints a privacy warning before the setup command. Read it before
connecting a new MCP host.

### Manual Connection

```bash
claude mcp add mempalace -- python -m mempalace.mcp_server
```

### With Custom Palace Path

```bash
claude mcp add mempalace -- python -m mempalace.mcp_server --palace /path/to/palace
```

Unknown clients start on `default_readonly`, so they can search and inspect
memory but cannot write, mutate KG/tunnels/settings, call network lookup paths,
or delete drawers. Ask it anything:

> *"What did we decide about auth last month?"*

Claude calls `mempalace_search` automatically, gets verbatim results, and answers you.

## Capability Profiles

Profiles live at `~/.mempalace/security/profiles.yaml`. The built-in profiles are:

| Profile | Purpose |
|---|---|
| `default_readonly` | Read-only, local-only fallback for unknown clients |
| `local_curator` | Read/write local curation; no mutation, network, or destructive authority |
| `network_research` | Local curation plus Wikipedia lookup audit logging |
| `external_enrichment` | Local curation plus external LLM audit logging |
| `maintenance_admin` | Local maintenance profile; destructive actions still require an expiring grant |

Grant and revoke from a trusted shell, not through MCP:

```bash
mempalace profile grant --client claude-code-local --profile local_curator --capability write --reason "trusted local curation"
mempalace profile revoke --client claude-code-local --capability write
mempalace profile list
```

Destructive grants require all three approval fields:

```bash
mempalace profile grant --client maintenance-local --profile maintenance_admin --capability destructive --expires 2026-05-27 --reason "one-week cleanup" --approved-by Stu
```

Denied MCP calls return `capability_denied` before the tool handler runs. External sends are audited at `~/.mempalace/audit/external_send.jsonl` with payload hashes and byte counts, not verbatim content.

## Compatible Tools

MemPalace works with any tool that supports MCP:

- **Claude Code** — native via plugin or manual MCP
- **OpenClaw** — via official skill, see [OpenClaw Skill](/guide/openclaw)
- **ChatGPT** — via MCP bridge
- **Cursor** — native MCP support
- **Gemini CLI** — see [Gemini CLI guide](/guide/gemini-cli)

## Memory Protocol

When the AI first calls `mempalace_status`, it receives the **Memory Protocol** — a behavior guide that teaches it to:

1. **On wake-up**: Call `mempalace_status` to load the palace overview
2. **Before responding** about any person, project, or past event: search first, never guess
3. **If unsure**: Say "let me check" and query the palace
4. **After each session**: Write diary entries to record what happened
5. **When facts change**: Invalidate old facts, add new ones

This protocol is what turns storage into memory — the AI knows to verify before speaking.

## Tool Overview

### Palace (read)

| Tool | What |
|------|------|
| `mempalace_status` | Palace overview + AAAK spec + memory protocol |
| `mempalace_list_wings` | Wings with counts |
| `mempalace_list_rooms` | Rooms within a wing |
| `mempalace_get_taxonomy` | Full wing → room → count tree |
| `mempalace_search` | Semantic search with wing/room filters |
| `mempalace_check_duplicate` | Check before filing |
| `mempalace_get_aaak_spec` | AAAK dialect reference |

### Drawers (read)

| Tool | What |
|------|------|
| `mempalace_get_drawer` | Fetch a single drawer by ID |
| `mempalace_list_drawers` | List drawers with pagination |

### Palace (write)

| Tool | What |
|------|------|
| `mempalace_add_drawer` | File verbatim content |
| `mempalace_update_drawer` | Update drawer content or metadata |
| `mempalace_delete_drawer` | Remove by ID |

### Knowledge Graph

| Tool | What |
|------|------|
| `mempalace_kg_query` | Entity relationships with time filtering |
| `mempalace_kg_add` | Add facts |
| `mempalace_kg_invalidate` | Mark facts as ended |
| `mempalace_kg_timeline` | Chronological entity story |
| `mempalace_kg_stats` | Graph overview |

### Navigation

| Tool | What |
|------|------|
| `mempalace_traverse` | Walk the graph from a room across wings |
| `mempalace_find_tunnels` | Find rooms bridging two wings |
| `mempalace_graph_stats` | Graph connectivity overview |

### Tunnels

| Tool | What |
|------|------|
| `mempalace_create_tunnel` | Create an explicit cross-wing tunnel |
| `mempalace_list_tunnels` | List all explicit tunnels |
| `mempalace_delete_tunnel` | Delete an explicit tunnel |
| `mempalace_follow_tunnels` | Follow tunnels out from a room |

### Agent Diary

| Tool | What |
|------|------|
| `mempalace_diary_write` | Write AAAK diary entry |
| `mempalace_diary_read` | Read recent diary entries |

### System

| Tool | What |
|------|------|
| `mempalace_hook_settings` | Get or set hook behavior |
| `mempalace_memories_filed_away` | Check whether the last checkpoint was saved |
| `mempalace_reconnect` | Force reconnect to the database |
| `mempalace_reload_profiles` | Validate and report the resolved capability profile |

For detailed schemas and parameters, see [MCP Tools Reference](/reference/mcp-tools).
