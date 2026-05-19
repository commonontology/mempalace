---
title: WQ-212 MemPalace Hardening Phase 1 Implementation Notes
type: implementation-notes
status: feature-branch
date: 2026-05-20
wq: WQ-harness-212
branch: wq-212-mempalace-hardening-phase-1
base_ref: origin/develop
merge_status: blocked-pending-ttuc-and-stu-signoff
---

# WQ-212 MemPalace Hardening Phase 1

This branch implements the WQ-198 hardening substrate only. Merge to
`develop` is intentionally out of scope until cross-family TTUC review and
Stu sign-off satisfy WQ-harness-212 acceptance criterion (h).

## Implemented Substrate

1. `mempalace.security.profile_loader` loads schema-version-1 local capability
   profiles from `~/.mempalace/security/profiles.yaml`, with built-in
   fail-closed profiles and destructive-grant metadata enforcement.
2. `mempalace.security.tool_categories` maps each registered MCP tool to
   exactly one capability category.
3. MCP `tools/call` now checks policy after schema argument filtering/type
   coercion and before handler dispatch. Denials return structured
   `capability_denied` JSON-RPC errors.
4. External-send audit logging writes redacted JSONL entries to
   `~/.mempalace/audit/external_send.jsonl`; policy denials write metadata-only
   events to `~/.mempalace/audit/policy_denied.jsonl`.
5. `mempalace profile grant/revoke/list` performs atomic local profile updates.
6. MCP setup docs now warn that read access exposes private memory and that
   write/mutation/network/external/destructive capabilities are disabled by
   default.
7. The twelve lethal-trifecta cases from the design memo are covered in
   `tests/security/test_lethal_trifecta.py`.
8. WQ-190 positive controls are preserved by regression tests for local-first
   provider defaults, external consent decline, schema argument rejection, and
   WAL redaction/policy metadata.

## Profile Model

Built-ins:

- `default_readonly`: read-only and local-only fallback for unknown clients.
- `local_curator`: read/write local curation; no network, mutation, or delete.
- `network_research`: read/write plus Wikipedia lookup audit logging.
- `external_enrichment`: read/write plus external LLM audit logging.
- `maintenance_admin`: local maintenance profile; destructive actions require
  an active client grant with `expires_at`, `reason`, and `approved_by`.

Client identity remains local best-effort. Matching prefers
`MEMPALACE_CLIENT_ID`, then optional MCP host/workspace/command-hash match
metadata, and then falls back to `default_readonly`.

## Phase 2 Promotion Criteria

Before merge to `develop`:

- Cross-family TTUC review must inspect this implementation branch and return a
  pass or concrete amendments.
- Stu must explicitly sign off on the profile ergonomics and default-deny
  behaviour.
- Full MemPalace tests must pass in the selected merge environment.
- Any SECURITY.md or upstream-facing posture-doc update must be reviewed as a
  maintainer-facing documentation change, not silently bundled into Phase 1.
- Remote push must target only `commonontology/mempalace`; upstream
  `MemPalace/mempalace` remains untouched by this branch.
