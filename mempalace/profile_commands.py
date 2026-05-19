"""CLI handlers for local MemPalace capability profiles."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .security.profile_loader import (
    CAPABILITIES,
    built_in_profile_config,
    ensure_profiles_file,
    load_profile_store,
    write_profiles_atomic,
)

WARNING_CAPABILITIES = {"network_lookup", "external_llm", "mutation", "destructive"}


def add_profile_subcommands(subparsers) -> None:
    parser = subparsers.add_parser("profile", help="Manage local MemPalace capability profiles")
    action = parser.add_subparsers(dest="profile_action")

    grant = action.add_parser("grant", help="Grant a capability to a named client")
    grant.add_argument("--client", required=True, help="Client id, e.g. claude-code-local")
    grant.add_argument("--capability", required=True, choices=CAPABILITIES)
    grant.add_argument(
        "--profile",
        default=None,
        help="Base profile for a new client (default: existing profile or default_readonly)",
    )
    grant.add_argument("--expires", default=None, help="ISO date/datetime expiry")
    grant.add_argument("--reason", default=None, help="Human-readable approval reason")
    grant.add_argument("--approved-by", default=None, help="Approver name for destructive grants")

    revoke = action.add_parser("revoke", help="Revoke a capability from a named client")
    revoke.add_argument("--client", required=True)
    revoke.add_argument("--capability", required=True, choices=CAPABILITIES)

    list_cmd = action.add_parser("list", help="List profiles and client grants")
    list_cmd.add_argument("--client", default=None, help="Optional client id filter")


def cmd_profile(args) -> None:
    action = getattr(args, "profile_action", None)
    if action == "grant":
        grant_profile(args)
    elif action == "revoke":
        revoke_profile(args)
    elif action == "list":
        list_profiles(args)
    else:
        print("Run `mempalace profile --help` for grant/revoke/list.")


def grant_profile(args) -> None:
    capability = args.capability
    if capability == "destructive" and (
        not getattr(args, "expires", None)
        or not getattr(args, "reason", None)
        or not getattr(args, "approved_by", None)
    ):
        raise SystemExit("destructive grants require --expires, --reason, and --approved-by")

    path = ensure_profiles_file()
    config = _mutable_config(path)
    client = _ensure_client(config, args.client, args.profile)
    client.setdefault("grants", {})[capability] = {
        "enabled": True,
        "expires_at": getattr(args, "expires", None),
        "reason": getattr(args, "reason", None),
        "approved_by": getattr(args, "approved_by", None),
        "granted_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    write_profiles_atomic(config, path)
    if capability in WARNING_CAPABILITIES:
        print(install_warning_text().strip())
    print(f"Granted {capability} to {args.client}.")


def revoke_profile(args) -> None:
    path = ensure_profiles_file()
    config = _mutable_config(path)
    client = _ensure_client(config, args.client, None)
    client.setdefault("grants", {})[args.capability] = {
        "enabled": False,
        "revoked_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    write_profiles_atomic(config, path)
    print(f"Revoked {args.capability} from {args.client}.")


def list_profiles(args) -> None:
    store = load_profile_store(ensure_profiles_file())
    print(f"Profile file: {store.path}")
    print(f"Default profile: {store.default_profile}")
    print("Profiles:")
    for name, profile in store.profiles.items():
        enabled = [cap for cap, allowed in (profile.get("tools") or {}).items() if allowed]
        print(f"  {name}: {', '.join(enabled) if enabled else 'no capabilities'}")
    print("Clients:")
    matched = False
    for client in store.clients:
        if getattr(args, "client", None) and client.get("client_id") != args.client:
            continue
        matched = True
        grant_names = []
        for cap, grant in (client.get("grants") or {}).items():
            if isinstance(grant, dict):
                state = "enabled" if grant.get("enabled") else "disabled"
                grant_names.append(f"{cap}:{state}")
            else:
                grant_names.append(f"{cap}:{bool(grant)}")
        print(
            f"  {client.get('client_id')}: profile={client.get('profile')} "
            f"grants={', '.join(grant_names) if grant_names else 'none'}"
        )
    if not matched:
        print("  none")


def _mutable_config(path) -> dict[str, Any]:
    store = load_profile_store(path)
    return {
        **built_in_profile_config(),
        **dict(store.config),
        "profiles": dict(store.config["profiles"]),
        "clients": [dict(client) for client in store.config.get("clients") or []],
    }


def _ensure_client(config: dict[str, Any], client_id: str, profile: str | None) -> dict[str, Any]:
    for client in config.setdefault("clients", []):
        if client.get("client_id") == client_id:
            if profile:
                if profile not in config["profiles"]:
                    raise SystemExit(f"unknown profile: {profile}")
                client["profile"] = profile
            return client
    resolved_profile = profile or config["default_profile"]
    if resolved_profile not in config["profiles"]:
        raise SystemExit(f"unknown profile: {resolved_profile}")
    client = {"client_id": client_id, "profile": resolved_profile, "grants": {}}
    config["clients"].append(client)
    return client


def install_warning_text() -> str:
    return (
        "MemPalace stores and returns private local memory. MCP clients that can read\n"
        "MemPalace can see private drawers, diary entries, and KG facts. Write, mutation,\n"
        "network, external-LLM, and destructive capabilities are disabled by default.\n"
        "Enable them only for a named client profile you trust.\n\n"
        "External LLM providers and public endpoints can receive snippets of your local\n"
        "files or memory during enrichment. Local endpoints such as Ollama on localhost\n"
        "are treated as local; public endpoints require explicit consent and audit logs.\n"
    )
