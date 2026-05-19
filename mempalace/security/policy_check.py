"""Capability-policy checks for MCP calls and network sends."""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Optional

from .external_send_audit import audit_policy_denial
from .profile_loader import ProfileValidationError, load_profile_store
from .tool_categories import ToolCategoryError, category_for_tool


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    tool: str
    required_capability: str
    client_id: str
    profile: str
    reason: str = ""
    grant_id: Optional[str] = None

    def denied_payload(self) -> dict:
        return {
            "error": "capability_denied",
            "tool": self.tool,
            "required_capability": self.required_capability,
            "profile": self.profile,
            "client_id": self.client_id,
            "reason": self.reason,
            "next_step": "run mempalace profile grant from a trusted shell",
        }


def check_tool_call(
    tool_name: str,
    *,
    client_id: Optional[str] = None,
    profiles_path: Optional[os.PathLike[str] | str] = None,
    now: Optional[datetime] = None,
    audit_denials: bool = True,
) -> PolicyDecision:
    try:
        capability = category_for_tool(tool_name)
    except ToolCategoryError as exc:
        decision = PolicyDecision(
            allowed=False,
            tool=tool_name,
            required_capability="unknown",
            client_id=client_id or os.environ.get("MEMPALACE_CLIENT_ID") or "unknown",
            profile="unresolved",
            reason=str(exc),
        )
        if audit_denials:
            _audit_denial(decision)
        return decision

    try:
        store = load_profile_store(profiles_path)
        resolved = store.resolve(client_id=client_id, now=now)
    except ProfileValidationError as exc:
        decision = PolicyDecision(
            allowed=False,
            tool=tool_name,
            required_capability=capability,
            client_id=client_id or os.environ.get("MEMPALACE_CLIENT_ID") or "unknown",
            profile="unresolved",
            reason=f"profile validation failed: {exc}",
        )
        if audit_denials:
            _audit_denial(decision)
        return decision

    if resolved.allows(capability, now=now):
        return PolicyDecision(
            allowed=True,
            tool=tool_name,
            required_capability=capability,
            client_id=resolved.client_id,
            profile=resolved.profile_name,
            grant_id=resolved.grant_id_for(capability, now=now),
        )

    reason = (
        "client is not configured; default profile applies"
        if not resolved.known_client
        else f"profile does not grant {capability}"
    )
    if capability == "destructive":
        grant = resolved.grants.get("destructive")
        if grant is not None and grant.enabled and grant.is_expired(now):
            reason = "destructive grant expired"
    decision = PolicyDecision(
        allowed=False,
        tool=tool_name,
        required_capability=capability,
        client_id=resolved.client_id,
        profile=resolved.profile_name,
        reason=reason,
    )
    if audit_denials:
        _audit_denial(decision)
    return decision


def check_capability(
    capability: str,
    *,
    operation: str,
    client_id: Optional[str] = None,
    profiles_path: Optional[os.PathLike[str] | str] = None,
    now: Optional[datetime] = None,
    audit_denials: bool = True,
) -> PolicyDecision:
    try:
        store = load_profile_store(profiles_path)
        resolved = store.resolve(client_id=client_id, now=now)
    except ProfileValidationError as exc:
        decision = PolicyDecision(
            allowed=False,
            tool=operation,
            required_capability=capability,
            client_id=client_id or os.environ.get("MEMPALACE_CLIENT_ID") or "unknown",
            profile="unresolved",
            reason=f"profile validation failed: {exc}",
        )
        if audit_denials:
            _audit_denial(decision)
        return decision

    if resolved.allows(capability, now=now):
        return PolicyDecision(
            allowed=True,
            tool=operation,
            required_capability=capability,
            client_id=resolved.client_id,
            profile=resolved.profile_name,
            grant_id=resolved.grant_id_for(capability, now=now),
        )
    reason = (
        "client is not configured; default profile applies"
        if not resolved.known_client
        else f"profile does not grant {capability}"
    )
    decision = PolicyDecision(
        allowed=False,
        tool=operation,
        required_capability=capability,
        client_id=resolved.client_id,
        profile=resolved.profile_name,
        reason=reason,
    )
    if audit_denials:
        _audit_denial(decision)
    return decision


def allowed_tools(
    tool_names: Iterable[str],
    *,
    client_id: Optional[str] = None,
    profiles_path: Optional[os.PathLike[str] | str] = None,
    now: Optional[datetime] = None,
) -> list[str]:
    visible = []
    for tool_name in tool_names:
        if check_tool_call(
            tool_name,
            client_id=client_id,
            profiles_path=profiles_path,
            now=now,
            audit_denials=False,
        ).allowed:
            visible.append(tool_name)
    return visible


def mcp_error(decision: PolicyDecision, req_id):
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": -32001,
            "message": "capability_denied",
            "data": decision.denied_payload(),
        },
    }


def _audit_denial(decision: PolicyDecision) -> None:
    try:
        audit_policy_denial(
            client_id=decision.client_id,
            profile=decision.profile,
            tool=decision.tool,
            required_capability=decision.required_capability,
            reason=decision.reason,
        )
    except Exception:
        # Policy denial must never be converted into an allow just because the
        # audit path is unavailable.
        pass
