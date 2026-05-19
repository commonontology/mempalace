# MCP Integration — Claude Code

## Setup

MemPalace stores and returns private local memory. MCP clients that can read
MemPalace can see private drawers, diary entries, and KG facts. Write, mutation,
network, external-LLM, and destructive capabilities are disabled by default.
Enable them only for a named client profile you trust.

External LLM providers and public endpoints can receive snippets of your local
files or memory during enrichment. Local endpoints such as Ollama on localhost
are treated as local; public endpoints require explicit consent and audit logs.

Run the MCP server:

```bash
mempalace-mcp
```

Or add it to Claude Code:

```bash
claude mcp add mempalace -- mempalace-mcp
```

## Available Tools

The server exposes a profile-scoped MemPalace MCP toolset. Unknown clients use
`default_readonly`, so write, mutation, and destructive tools are denied before
their handlers run. Common read entry points include:

- **mempalace_status** — palace stats (wings, rooms, drawer counts)
- **mempalace_search** — semantic search across all memories
- **mempalace_list_wings** — list all projects in the palace

## Capability Profiles

Profiles live at `~/.mempalace/security/profiles.yaml`. To grant a capability
from a trusted shell:

```bash
mempalace profile grant --client claude-code-local --profile local_curator --capability write --reason "trusted local curation"
```

Destructive grants require an expiry, reason, and approver:

```bash
mempalace profile grant --client maintenance-local --profile maintenance_admin --capability destructive --expires 2026-05-27 --reason "one-week cleanup" --approved-by Stu
```

## Usage in Claude Code

Once configured, Claude Code can search your memories directly during conversations.
