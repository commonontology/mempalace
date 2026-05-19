import json
from types import SimpleNamespace

import pytest

from mempalace.security import external_send_audit, profile_loader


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


def test_wq190_local_first_default_provider_stays_local():
    from mempalace.llm_client import get_provider

    provider = get_provider("ollama", "gemma4:e4b")

    assert provider.endpoint == "http://localhost:11434"
    assert provider.is_external_service is False


def test_wq190_external_env_key_decline_still_falls_back(
    security_paths, monkeypatch, tmp_path, capsys
):
    profile_loader.write_profiles_atomic(profile_loader.built_in_profile_config(), security_paths)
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
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")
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

    cli.cmd_init(
        SimpleNamespace(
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
    )

    assert "Declined" in capsys.readouterr().out
    audit = external_send_audit.EXTERNAL_SEND_LOG.read_text(encoding="utf-8")
    assert '"result": "denied"' in audit


def test_wq190_mcp_argument_whitelist_still_rejects_unknown_params(security_paths):
    profile_loader.write_profiles_atomic(profile_loader.built_in_profile_config(), security_paths)
    from mempalace.mcp_server import handle_request

    response = handle_request(
        {
            "method": "tools/call",
            "id": 1,
            "params": {
                "name": "mempalace_add_drawer",
                "arguments": {"wing": "w", "room": "r", "content": "x", "secret_extra": "y"},
            },
        }
    )

    assert response["error"]["code"] == -32602
    assert "secret_extra" in response["error"]["message"]


def test_wq190_wal_redacts_content_like_fields(tmp_path, monkeypatch):
    from mempalace import mcp_server

    wal = tmp_path / "write_log.jsonl"
    monkeypatch.setattr(mcp_server, "_WAL_FILE", wal)

    mcp_server._wal_log(
        "add_drawer",
        {
            "drawer_id": "drawer_1",
            "content": "private payload",
            "content_preview": "private preview",
            "query": "private query",
        },
    )

    entry = json.loads(wal.read_text(encoding="utf-8"))
    assert "private payload" not in json.dumps(entry)
    assert "private preview" not in json.dumps(entry)
    assert "private query" not in json.dumps(entry)
    assert entry["params"]["content"].startswith("[REDACTED")
