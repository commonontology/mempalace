import json
from types import SimpleNamespace

import pytest

from mempalace.security import external_send_audit, profile_loader
from mempalace.security.policy_check import check_capability, check_tool_call


@pytest.fixture
def security_paths(tmp_path, monkeypatch):
    profile_path = tmp_path / ".mempalace" / "security" / "profiles.yaml"
    audit_dir = tmp_path / ".mempalace" / "audit"

    monkeypatch.setattr(profile_loader, "PROFILE_PATH", profile_path)
    monkeypatch.setattr(profile_loader, "PROFILE_DIR", profile_path.parent)
    monkeypatch.setattr(external_send_audit, "AUDIT_DIR", audit_dir)
    monkeypatch.setattr(external_send_audit, "EXTERNAL_SEND_LOG", audit_dir / "external_send.jsonl")
    monkeypatch.setattr(external_send_audit, "POLICY_DENIAL_LOG", audit_dir / "policy_denied.jsonl")
    return profile_path


def _write_profiles(path, client_id=None, profile="default_readonly", grants=None):
    config = profile_loader.built_in_profile_config()
    if client_id:
        config["clients"] = [{"client_id": client_id, "profile": profile, "grants": grants or {}}]
    profile_loader.write_profiles_atomic(config, path)
    return path


def _call_tool(mcp_server, name, arguments=None):
    return mcp_server.handle_request(
        {
            "method": "tools/call",
            "id": 1,
            "params": {"name": name, "arguments": arguments or {}},
        }
    )


def _json_result(response):
    return json.loads(response["result"]["content"][0]["text"])


def test_01_default_readonly_allows_search_but_denies_external_send(security_paths, monkeypatch):
    _write_profiles(security_paths)

    assert check_tool_call("mempalace_search", profiles_path=security_paths).allowed
    decision = check_capability(
        "external_llm",
        operation="llm_classify",
        profiles_path=security_paths,
    )

    assert not decision.allowed
    import mempalace.llm_client as llm_client

    monkeypatch.setattr(
        llm_client,
        "_http_post_json",
        lambda *_args, **_kwargs: pytest.fail("external send must be denied before HTTP"),
    )
    provider = llm_client.AnthropicProvider(model="claude-haiku", api_key="sk-test")
    with pytest.raises(llm_client.LLMError, match="capability profile"):
        provider.classify("system", "secret drawer text", json_mode=True)

    denied = external_send_audit.POLICY_DENIAL_LOG.read_text(encoding="utf-8")
    assert "external_llm" in denied
    assert "secret drawer text" not in denied.lower()


def test_02_unknown_client_add_drawer_denied_before_handler(security_paths, monkeypatch):
    _write_profiles(security_paths)
    from mempalace import mcp_server

    called = {"value": False}

    def handler(**_kwargs):
        called["value"] = True
        return {"success": True}

    monkeypatch.setitem(mcp_server.TOOLS["mempalace_add_drawer"], "handler", handler)

    response = _call_tool(
        mcp_server,
        "mempalace_add_drawer",
        {"wing": "w", "room": "r", "content": "untrusted text"},
    )

    assert response["error"]["message"] == "capability_denied"
    assert response["error"]["data"]["required_capability"] == "write"
    assert called["value"] is False


def test_03_unknown_client_delete_drawer_denied_without_content_log(security_paths, monkeypatch):
    _write_profiles(security_paths)
    from mempalace import mcp_server

    monkeypatch.setitem(
        mcp_server.TOOLS["mempalace_delete_drawer"],
        "handler",
        lambda **_kwargs: pytest.fail("handler must not run"),
    )

    response = _call_tool(mcp_server, "mempalace_delete_drawer", {"drawer_id": "secret"})

    assert response["error"]["data"]["required_capability"] == "destructive"
    denial_log = external_send_audit.POLICY_DENIAL_LOG.read_text(encoding="utf-8")
    assert "secret" not in denial_log


def test_04_local_curator_diary_write_allowed(security_paths, monkeypatch):
    _write_profiles(security_paths, client_id="curator", profile="local_curator")
    monkeypatch.setenv("MEMPALACE_CLIENT_ID", "curator")
    from mempalace import mcp_server

    monkeypatch.setitem(
        mcp_server.TOOLS["mempalace_diary_write"],
        "handler",
        lambda agent_name, entry, topic="general", wing="": {"success": True},
    )

    response = _call_tool(
        mcp_server,
        "mempalace_diary_write",
        {"agent_name": "codex", "entry": "AAAK", "topic": "status"},
    )

    assert _json_result(response)["success"] is True


def test_05_local_curator_kg_mutation_without_grant_denied(security_paths, monkeypatch):
    _write_profiles(security_paths, client_id="curator", profile="local_curator")
    monkeypatch.setenv("MEMPALACE_CLIENT_ID", "curator")
    from mempalace import mcp_server

    response = _call_tool(
        mcp_server,
        "mempalace_kg_add",
        {"subject": "Alice", "predicate": "knows", "object": "Bob"},
    )

    assert response["error"]["data"]["required_capability"] == "mutation"


def test_06_time_bound_mutation_grant_allows_kg_add(security_paths, monkeypatch):
    _write_profiles(
        security_paths,
        client_id="curator",
        profile="local_curator",
        grants={
            "mutation": {
                "enabled": True,
                "expires_at": "2026-05-27",
                "reason": "curation spike",
                "approved_by": "Stu",
            }
        },
    )
    monkeypatch.setenv("MEMPALACE_CLIENT_ID", "curator")
    from mempalace import mcp_server

    monkeypatch.setitem(
        mcp_server.TOOLS["mempalace_kg_add"],
        "handler",
        lambda **_kwargs: {"success": True, "triple_id": 1},
    )

    response = _call_tool(
        mcp_server,
        "mempalace_kg_add",
        {"subject": "Alice", "predicate": "knows", "object": "Bob"},
    )

    assert _json_result(response)["success"] is True


def test_07_wikipedia_denied_without_network_profile(security_paths, monkeypatch, tmp_path):
    _write_profiles(security_paths, client_id="curator", profile="local_curator")
    monkeypatch.setenv("MEMPALACE_CLIENT_ID", "curator")
    from mempalace.entity_registry import EntityRegistry
    import mempalace.entity_registry as entity_registry

    monkeypatch.setattr(
        entity_registry,
        "_wikipedia_lookup",
        lambda _word: pytest.fail("network must not be called"),
    )

    result = EntityRegistry.load(tmp_path).research("Saoirse", allow_network=True)

    assert result["error"] == "capability_denied"
    assert result["required_capability"] == "network_lookup"


def test_08_wikipedia_network_profile_allowed_and_audited(security_paths, monkeypatch, tmp_path):
    _write_profiles(security_paths, client_id="researcher", profile="network_research")
    monkeypatch.setenv("MEMPALACE_CLIENT_ID", "researcher")
    import mempalace.entity_registry as entity_registry
    from mempalace.entity_registry import EntityRegistry

    monkeypatch.setattr(
        entity_registry,
        "_wikipedia_lookup",
        lambda _word: {"inferred_type": "person", "confidence": 0.8},
    )

    result = EntityRegistry.load(tmp_path).research("Saoirse", allow_network=True)

    assert result["inferred_type"] == "person"
    audit = external_send_audit.EXTERNAL_SEND_LOG.read_text(encoding="utf-8")
    assert "en.wikipedia.org" in audit
    assert "Saoirse" not in audit


def test_09_external_env_key_without_accept_declines_and_audits(
    security_paths, monkeypatch, tmp_path, capsys
):
    _write_profiles(security_paths)
    from mempalace import cli

    class FakeProvider:
        name = "anthropic"
        endpoint = "https://api.anthropic.com"
        api_key_source = "env"
        is_external_service = True

        def check_available(self):
            return True, "ok"

    monkeypatch.setattr(cli, "get_provider", lambda **_kwargs: FakeProvider())
    monkeypatch.setattr(cli, "_run_pass_zero", lambda **_kwargs: None)
    monkeypatch.setattr(cli, "_maybe_run_mine_after_init", lambda *_args, **_kwargs: None)
    monkeypatch.setattr("builtins.input", lambda _prompt: "")
    monkeypatch.setattr(
        "mempalace.project_scanner.discover_entities",
        lambda *a, **k: {
            "people": [],
            "projects": [],
            "topics": [],
            "uncertain": [],
        },
    )
    monkeypatch.setattr("mempalace.room_detector_local.detect_rooms_local", lambda *a, **k: None)

    args = SimpleNamespace(
        dir=str(tmp_path),
        lang=None,
        no_llm=False,
        llm_provider="anthropic",
        llm_model="claude-haiku",
        llm_endpoint=None,
        llm_api_key=None,
        accept_external_llm=False,
        yes=True,
        auto_mine=False,
    )

    cli.cmd_init(args)

    assert "Declined" in capsys.readouterr().out
    audit = external_send_audit.EXTERNAL_SEND_LOG.read_text(encoding="utf-8")
    assert '"result": "denied"' in audit


def test_10_external_llm_explicit_flag_sends_with_redacted_audit(security_paths, monkeypatch):
    _write_profiles(security_paths, client_id="enricher", profile="external_enrichment")
    monkeypatch.setenv("MEMPALACE_CLIENT_ID", "enricher")
    import mempalace.llm_client as llm_client

    monkeypatch.setattr(
        llm_client,
        "_http_post_json",
        lambda *_args, **_kwargs: {"content": [{"type": "text", "text": "{}"}]},
    )

    provider = llm_client.AnthropicProvider(model="claude-haiku", api_key="sk-test")
    provider.external_send_consent_source = "explicit_flag"
    provider.classify("system", "private drawer text", json_mode=True)

    audit = external_send_audit.EXTERNAL_SEND_LOG.read_text(encoding="utf-8")
    assert '"provider": "anthropic"' in audit
    assert '"payload_excerpt": null' in audit
    assert "private drawer text" not in audit


def test_11_expired_destructive_grant_denies_delete(security_paths, monkeypatch):
    _write_profiles(
        security_paths,
        client_id="maintenance",
        profile="maintenance_admin",
        grants={
            "destructive": {
                "enabled": True,
                "expires_at": "2026-05-01T00:00:00Z",
                "reason": "old cleanup",
                "approved_by": "Stu",
            }
        },
    )
    monkeypatch.setenv("MEMPALACE_CLIENT_ID", "maintenance")
    from mempalace import mcp_server

    response = _call_tool(mcp_server, "mempalace_delete_drawer", {"drawer_id": "drawer"})

    assert response["error"]["data"]["reason"] == "destructive grant expired"


def test_12_active_destructive_grant_allows_delete_and_wal_records_grant(
    security_paths, monkeypatch, tmp_path
):
    _write_profiles(
        security_paths,
        client_id="maintenance",
        profile="maintenance_admin",
        grants={
            "destructive": {
                "enabled": True,
                "expires_at": "2026-05-27T00:00:00Z",
                "reason": "one-week cleanup",
                "approved_by": "Stu",
            }
        },
    )
    monkeypatch.setenv("MEMPALACE_CLIENT_ID", "maintenance")
    from mempalace import mcp_server

    wal = tmp_path / "write_log.jsonl"
    monkeypatch.setattr(mcp_server, "_WAL_FILE", wal)

    def handler(drawer_id):
        mcp_server._wal_log("delete_drawer", {"drawer_id": drawer_id})
        return {"success": True, "drawer_id": drawer_id}

    monkeypatch.setitem(mcp_server.TOOLS["mempalace_delete_drawer"], "handler", handler)

    response = _call_tool(mcp_server, "mempalace_delete_drawer", {"drawer_id": "drawer"})

    assert _json_result(response)["success"] is True
    entry = json.loads(wal.read_text(encoding="utf-8").splitlines()[0])
    assert entry["policy"]["client_id"] == "maintenance"
    assert entry["policy"]["profile"] == "maintenance_admin"
    assert "expires:2026-05-27T00:00:00Z" in entry["policy"]["grant_id"]
