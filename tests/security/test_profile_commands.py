from types import SimpleNamespace

import pytest

from mempalace import profile_commands
from mempalace.security import profile_loader


@pytest.fixture
def profile_path(tmp_path, monkeypatch):
    path = tmp_path / ".mempalace" / "security" / "profiles.yaml"
    monkeypatch.setattr(profile_loader, "PROFILE_PATH", path)
    monkeypatch.setattr(profile_loader, "PROFILE_DIR", path.parent)
    return path


def test_profile_grant_revoke_list_round_trip(profile_path, capsys):
    grant_args = SimpleNamespace(
        client="claude-code-local",
        capability="mutation",
        profile="local_curator",
        expires="2026-05-27",
        reason="curation spike",
        approved_by="Stu",
    )

    profile_commands.grant_profile(grant_args)
    store = profile_loader.load_profile_store(profile_path)
    resolved = store.resolve(client_id="claude-code-local")

    assert resolved.profile_name == "local_curator"
    assert resolved.allows("mutation")

    profile_commands.list_profiles(SimpleNamespace(client="claude-code-local"))
    assert "claude-code-local" in capsys.readouterr().out

    revoke_args = SimpleNamespace(client="claude-code-local", capability="mutation")
    profile_commands.revoke_profile(revoke_args)
    resolved = profile_loader.load_profile_store(profile_path).resolve(
        client_id="claude-code-local"
    )

    assert not resolved.allows("mutation")


def test_destructive_grant_requires_human_metadata(profile_path):
    args = SimpleNamespace(
        client="maintenance",
        capability="destructive",
        profile="maintenance_admin",
        expires=None,
        reason=None,
        approved_by=None,
    )

    with pytest.raises(SystemExit, match="destructive grants require"):
        profile_commands.grant_profile(args)
