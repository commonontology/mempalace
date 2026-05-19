from datetime import datetime, timezone

import pytest
import yaml

from mempalace.security.profile_loader import (
    ProfileValidationError,
    built_in_profile_config,
    load_profile_store,
    write_profiles_atomic,
)


def test_missing_profile_file_uses_fail_closed_default(tmp_path):
    store = load_profile_store(tmp_path / "missing.yaml")
    resolved = store.resolve()

    assert resolved.profile_name == "default_readonly"
    assert resolved.allows("read")
    assert not resolved.allows("write")
    assert not resolved.allows("network_lookup")
    assert not resolved.allows("external_llm")
    assert not resolved.allows("destructive")


def test_unknown_schema_version_rejects(tmp_path):
    path = tmp_path / "profiles.yaml"
    path.write_text("schema_version: 999\nprofiles: {}\n", encoding="utf-8")

    with pytest.raises(ProfileValidationError, match="unsupported profile schema_version"):
        load_profile_store(path)


def test_unknown_capability_rejects(tmp_path):
    config = built_in_profile_config()
    config["profiles"]["default_readonly"]["tools"]["teleport"] = True

    with pytest.raises(ProfileValidationError, match="unknown capabilities"):
        write_profiles_atomic(config, tmp_path / "profiles.yaml")


def test_unknown_client_uses_default_profile_without_escalation(tmp_path):
    config = built_in_profile_config()
    path = tmp_path / "profiles.yaml"
    write_profiles_atomic(config, path)

    resolved = load_profile_store(path).resolve(client_id="unknown-client")

    assert resolved.profile_name == "default_readonly"
    assert not resolved.known_client
    assert resolved.allows("read")
    assert not resolved.allows("write")


def test_destructive_grant_requires_expiry_reason_and_approval(tmp_path):
    config = built_in_profile_config()
    config["clients"] = [
        {
            "client_id": "maintenance",
            "profile": "maintenance_admin",
            "grants": {"destructive": {"enabled": True, "reason": "cleanup"}},
        }
    ]

    with pytest.raises(ProfileValidationError, match="destructive grants require"):
        write_profiles_atomic(config, tmp_path / "profiles.yaml")


def test_active_destructive_grant_allows_and_expired_grant_denies(tmp_path):
    config = built_in_profile_config()
    config["clients"] = [
        {
            "client_id": "maintenance",
            "profile": "maintenance_admin",
            "grants": {
                "destructive": {
                    "enabled": True,
                    "expires_at": "2026-05-21T00:00:00Z",
                    "reason": "one-day cleanup",
                    "approved_by": "Stu",
                }
            },
        }
    ]
    path = tmp_path / "profiles.yaml"
    write_profiles_atomic(config, path)
    store = load_profile_store(path)

    before_expiry = datetime(2026, 5, 20, tzinfo=timezone.utc)
    after_expiry = datetime(2026, 5, 22, tzinfo=timezone.utc)

    assert store.resolve(client_id="maintenance", now=before_expiry).allows(
        "destructive", now=before_expiry
    )
    assert not store.resolve(client_id="maintenance", now=after_expiry).allows(
        "destructive", now=after_expiry
    )


def test_written_template_contains_all_builtin_profiles(tmp_path):
    config = built_in_profile_config()
    path = tmp_path / "profiles.yaml"
    write_profiles_atomic(config, path)

    parsed = yaml.safe_load(path.read_text(encoding="utf-8"))

    assert set(parsed["profiles"]) == {
        "default_readonly",
        "local_curator",
        "network_research",
        "external_enrichment",
        "maintenance_admin",
    }
