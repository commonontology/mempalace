"""Capability profile loading and validation.

Profiles are intentionally local-user configuration, not authentication.  The
loader fails closed on malformed files, unknown schema versions, unknown
capabilities, and destructive grants that lack human approval metadata.
"""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass
from datetime import date, datetime, time, timezone
from pathlib import Path
from typing import Any, Mapping, Optional

import yaml

SCHEMA_VERSION = 1
PROFILE_DIR = Path.home() / ".mempalace" / "security"
PROFILE_PATH = PROFILE_DIR / "profiles.yaml"

CAPABILITIES = (
    "read",
    "write",
    "mutation",
    "destructive",
    "network_lookup",
    "external_llm",
)


class ProfileValidationError(ValueError):
    """Raised when a profile file is present but unsafe to use."""


@dataclass(frozen=True)
class GrantState:
    """Normalised client grant state for one capability."""

    capability: str
    enabled: bool
    expires_at: Optional[datetime] = None
    raw_expires_at: Optional[str] = None
    reason: Optional[str] = None
    approved_by: Optional[str] = None

    def is_expired(self, now: Optional[datetime] = None) -> bool:
        if self.expires_at is None:
            return False
        now = now or datetime.now(timezone.utc)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        return self.expires_at <= now

    @property
    def grant_id(self) -> str:
        parts = [self.capability]
        if self.raw_expires_at:
            parts.append(f"expires:{self.raw_expires_at}")
        if self.approved_by:
            parts.append(f"approved_by:{self.approved_by}")
        return "|".join(parts)


@dataclass(frozen=True)
class ResolvedProfile:
    """Effective policy for the resolved MCP/CLI client."""

    client_id: str
    profile_name: str
    known_client: bool
    capabilities: Mapping[str, bool]
    grants: Mapping[str, GrantState]

    def allows(self, capability: str, now: Optional[datetime] = None) -> bool:
        if capability not in CAPABILITIES:
            return False
        grant = self.grants.get(capability)
        if grant is not None:
            if not grant.enabled:
                return False
            if grant.is_expired(now):
                return False
            return True
        return bool(self.capabilities.get(capability, False))

    def grant_id_for(self, capability: str, now: Optional[datetime] = None) -> Optional[str]:
        grant = self.grants.get(capability)
        if grant is None or not grant.enabled or grant.is_expired(now):
            return None
        return grant.grant_id


class ProfileStore:
    """Validated profile configuration plus client-resolution helpers."""

    def __init__(self, config: Mapping[str, Any], path: Optional[Path] = None):
        self.config = validate_profile_config(config)
        self.path = path or PROFILE_PATH

    @property
    def default_profile(self) -> str:
        return str(self.config["default_profile"])

    @property
    def clients(self) -> list[Mapping[str, Any]]:
        return list(self.config.get("clients") or [])

    @property
    def profiles(self) -> Mapping[str, Any]:
        return self.config["profiles"]

    def resolve(
        self,
        client_id: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        now: Optional[datetime] = None,
    ) -> ResolvedProfile:
        env = env or os.environ
        candidate_id = client_id or env.get("MEMPALACE_CLIENT_ID")
        client = self._find_client(candidate_id=candidate_id, env=env)
        known_client = client is not None
        profile_name = str((client or {}).get("profile") or self.default_profile)
        if profile_name not in self.profiles:
            raise ProfileValidationError(f"client references unknown profile: {profile_name}")

        raw_caps = self.profiles[profile_name].get("tools") or {}
        capabilities = {cap: bool(raw_caps.get(cap, False)) for cap in CAPABILITIES}
        grants = self._normalise_grants((client or {}).get("grants") or {})
        resolved_client_id = str((client or {}).get("client_id") or candidate_id or "unknown")

        # Expired grants do not mutate the stored file; policy simply ignores
        # them at decision time so old audit trails remain inspectable.
        for cap, grant in grants.items():
            if grant.enabled and not grant.is_expired(now):
                capabilities[cap] = True
            elif not grant.enabled:
                capabilities[cap] = False
            elif grant.is_expired(now):
                capabilities[cap] = False

        return ResolvedProfile(
            client_id=resolved_client_id,
            profile_name=profile_name,
            known_client=known_client,
            capabilities=capabilities,
            grants=grants,
        )

    def _find_client(
        self, candidate_id: Optional[str], env: Mapping[str, str]
    ) -> Optional[Mapping[str, Any]]:
        if candidate_id:
            for client in self.clients:
                if str(client.get("client_id", "")) == candidate_id:
                    return client

        match_env = {
            "mcp_host": env.get("MEMPALACE_MCP_HOST"),
            "workspace_root": env.get("MEMPALACE_WORKSPACE_ROOT"),
            "command_sha256": env.get("MEMPALACE_COMMAND_SHA256"),
        }
        for client in self.clients:
            match = client.get("match") or {}
            if not isinstance(match, Mapping):
                continue
            if not match:
                continue
            if all(match_env.get(key) == value for key, value in match.items()):
                return client
        return None

    def _normalise_grants(self, grants: Mapping[str, Any]) -> dict[str, GrantState]:
        normalised: dict[str, GrantState] = {}
        for capability, raw in grants.items():
            if capability not in CAPABILITIES:
                raise ProfileValidationError(f"unknown grant capability: {capability}")
            normalised[capability] = _parse_grant(capability, raw)
        return normalised


def built_in_profile_config() -> dict[str, Any]:
    """Return a fresh schema-version-1 built-in profile configuration."""

    def tools(
        read: bool = False,
        write: bool = False,
        mutation: bool = False,
        destructive: bool = False,
        network_lookup: bool = False,
        external_llm: bool = False,
    ) -> dict[str, bool]:
        return {
            "read": read,
            "write": write,
            "mutation": mutation,
            "destructive": destructive,
            "network_lookup": network_lookup,
            "external_llm": external_llm,
        }

    audit = {
        "write_ahead_log": True,
        "external_send_log": True,
        "include_payload_hash": True,
        "include_payload_excerpt": False,
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "default_profile": "default_readonly",
        "clients": [],
        "profiles": {
            "default_readonly": {"tools": tools(read=True), "audit": dict(audit)},
            "local_curator": {"tools": tools(read=True, write=True), "audit": dict(audit)},
            "network_research": {
                "tools": tools(read=True, write=True, network_lookup=True),
                "audit": dict(audit),
            },
            "external_enrichment": {
                "tools": tools(read=True, write=True, external_llm=True),
                "audit": dict(audit),
            },
            "maintenance_admin": {
                "tools": tools(read=True, write=True, mutation=True),
                "audit": dict(audit),
            },
        },
    }


def profile_template_yaml() -> str:
    return yaml.safe_dump(built_in_profile_config(), sort_keys=False)


def load_profile_store(path: Optional[os.PathLike[str] | str] = None) -> ProfileStore:
    profile_path = Path(path).expanduser() if path else PROFILE_PATH
    if not profile_path.exists():
        return ProfileStore(built_in_profile_config(), path=profile_path)
    try:
        raw = yaml.safe_load(profile_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ProfileValidationError(f"invalid YAML in profile file: {exc}") from exc
    except OSError as exc:
        raise ProfileValidationError(f"cannot read profile file: {exc}") from exc
    if raw is None:
        raw = {}
    if not isinstance(raw, Mapping):
        raise ProfileValidationError("profile file must contain a mapping")
    return ProfileStore(raw, path=profile_path)


def ensure_profiles_file(path: Optional[os.PathLike[str] | str] = None) -> Path:
    profile_path = Path(path).expanduser() if path else PROFILE_PATH
    if profile_path.exists():
        load_profile_store(profile_path)
        return profile_path
    write_profiles_atomic(built_in_profile_config(), profile_path)
    return profile_path


def write_profiles_atomic(config: Mapping[str, Any], path: Optional[os.PathLike[str] | str] = None):
    profile_path = Path(path).expanduser() if path else PROFILE_PATH
    validated = validate_profile_config(config)
    profile_path.parent.mkdir(parents=True, exist_ok=True)
    _chmod_best_effort(profile_path.parent, 0o700)
    fd = None
    tmp_name = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{profile_path.name}.", suffix=".tmp", dir=str(profile_path.parent)
        )
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            fd = None
            yaml.safe_dump(dict(validated), f, sort_keys=False)
        _chmod_best_effort(Path(tmp_name), 0o600)
        os.replace(tmp_name, profile_path)
        _chmod_best_effort(profile_path, 0o600)
    finally:
        if fd is not None:
            os.close(fd)
        if tmp_name and os.path.exists(tmp_name):
            os.unlink(tmp_name)


def validate_profile_config(config: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(config, Mapping):
        raise ProfileValidationError("profile config must be a mapping")
    schema_version = config.get("schema_version")
    if schema_version != SCHEMA_VERSION:
        raise ProfileValidationError(f"unsupported profile schema_version: {schema_version}")

    profiles = config.get("profiles")
    if not isinstance(profiles, Mapping) or not profiles:
        raise ProfileValidationError("profiles must be a non-empty mapping")

    default_profile = config.get("default_profile")
    if not isinstance(default_profile, str) or default_profile not in profiles:
        raise ProfileValidationError("default_profile must name a configured profile")

    validated_profiles: dict[str, Any] = {}
    for name, raw_profile in profiles.items():
        if not isinstance(name, str) or not name:
            raise ProfileValidationError("profile names must be non-empty strings")
        if not isinstance(raw_profile, Mapping):
            raise ProfileValidationError(f"profile {name} must be a mapping")
        raw_tools = raw_profile.get("tools") or {}
        if not isinstance(raw_tools, Mapping):
            raise ProfileValidationError(f"profile {name} tools must be a mapping")
        unknown = set(raw_tools) - set(CAPABILITIES)
        if unknown:
            raise ProfileValidationError(
                f"profile {name} has unknown capabilities: {', '.join(sorted(unknown))}"
            )
        tools = {cap: bool(raw_tools.get(cap, False)) for cap in CAPABILITIES}
        if tools["destructive"]:
            raise ProfileValidationError(
                "destructive capability must be granted per client with expiry, reason, and approved_by"
            )
        validated_profiles[name] = {
            **dict(raw_profile),
            "tools": tools,
        }

    clients = config.get("clients") or []
    if not isinstance(clients, list):
        raise ProfileValidationError("clients must be a list")
    validated_clients = []
    seen_clients: set[str] = set()
    for client in clients:
        if not isinstance(client, Mapping):
            raise ProfileValidationError("client entries must be mappings")
        client_id = client.get("client_id")
        if not isinstance(client_id, str) or not client_id:
            raise ProfileValidationError("client_id must be a non-empty string")
        if client_id in seen_clients:
            raise ProfileValidationError(f"duplicate client_id: {client_id}")
        seen_clients.add(client_id)
        profile = client.get("profile") or default_profile
        if profile not in profiles:
            raise ProfileValidationError(
                f"client {client_id} references unknown profile: {profile}"
            )
        grants = client.get("grants") or {}
        if not isinstance(grants, Mapping):
            raise ProfileValidationError(f"client {client_id} grants must be a mapping")
        for capability, raw_grant in grants.items():
            if capability not in CAPABILITIES:
                raise ProfileValidationError(
                    f"client {client_id} has unknown grant capability: {capability}"
                )
            _parse_grant(capability, raw_grant)
        validated_clients.append({**dict(client), "profile": profile})

    return {
        **dict(config),
        "schema_version": SCHEMA_VERSION,
        "default_profile": default_profile,
        "profiles": validated_profiles,
        "clients": validated_clients,
    }


def _parse_grant(capability: str, raw: Any) -> GrantState:
    if isinstance(raw, bool):
        enabled = raw
        expires_at = None
        raw_expires_at = None
        reason = None
        approved_by = None
    elif isinstance(raw, Mapping):
        enabled = bool(raw.get("enabled", False))
        raw_expires_at = raw.get("expires_at")
        reason = _non_empty_str(raw.get("reason"))
        approved_by = _non_empty_str(raw.get("approved_by"))
        expires_at = _parse_expiry(raw_expires_at) if raw_expires_at else None
    else:
        raise ProfileValidationError(f"grant for {capability} must be a boolean or mapping")

    if capability == "destructive" and enabled:
        if expires_at is None or not reason or not approved_by:
            raise ProfileValidationError(
                "destructive grants require expires_at, reason, and approved_by"
            )
    return GrantState(
        capability=capability,
        enabled=enabled,
        expires_at=expires_at,
        raw_expires_at=str(raw_expires_at) if raw_expires_at else None,
        reason=reason,
        approved_by=approved_by,
    )


def _parse_expiry(raw: Any) -> datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise ProfileValidationError("expires_at must be a non-empty ISO date or datetime")
    value = raw.strip()
    try:
        if "T" not in value:
            parsed_date = date.fromisoformat(value)
            return datetime.combine(parsed_date, time.max, tzinfo=timezone.utc)
        normalised = value.replace("Z", "+00:00")
        parsed = datetime.fromisoformat(normalised)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except ValueError as exc:
        raise ProfileValidationError(f"invalid expires_at value: {raw}") from exc


def _non_empty_str(value: Any) -> Optional[str]:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _chmod_best_effort(path: Path, mode: int) -> None:
    try:
        path.chmod(mode)
    except (OSError, NotImplementedError):
        pass
