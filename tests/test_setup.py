"""Setup: non-interactive, idempotent project setup that reuses the installer."""

from __future__ import annotations

import json
import os

import pytest

from kaiken.errors import HarnessError
from kaiken.service import Harness
from kaiken.setup import SetupResult, detect_hosts, setup_project


@pytest.fixture
def project(tmp_path):
    return tmp_path


def test_clean_project_with_auto_detected_marker(project):
    (project / ".cursor").mkdir()  # cursor marker
    result = setup_project(project, host="auto")

    assert isinstance(result, SetupResult)
    assert result.created_case is True
    assert result.hosts == ["cursor"]
    assert len(result.next_steps) == 3
    # Case created and the universal skill + cursor MCP config written.
    assert Harness(project).is_initialized()
    assert (project / ".agents" / "skills" / "kaiken" / "SKILL.md").is_file()
    assert (project / ".cursor" / "mcp.json").is_file()


def test_explicit_host(project):
    result = setup_project(project, host="claude")
    assert result.created_case is True
    assert result.hosts == ["claude"]
    assert (project / ".claude" / "skills" / "kaiken" / "SKILL.md").is_file()
    assert (project / ".mcp.json").is_file()


def test_no_host_detected_still_succeeds_with_hint(project):
    result = setup_project(project, host="auto")
    assert result.created_case is True
    assert result.hosts == []
    assert any("kaiken install" in line for line in result.actions)
    assert Harness(project).is_initialized()


def test_unknown_host_is_refused(project):
    with pytest.raises(HarnessError, match="unknown host"):
        setup_project(project, host="nope")


def test_existing_case_is_preserved_and_idempotent(project):
    first = setup_project(project, host="claude")
    case_id = Harness(project).status()["case_id"]

    second = setup_project(project, host="claude")
    assert second.created_case is False
    assert any("Kept existing case" in line for line in second.actions)
    # The active case is unchanged.
    assert Harness(project).status()["case_id"] == case_id
    assert first.created_case is True


def test_invalid_existing_host_config_is_refused_not_rewritten(project):
    bad = project / ".mcp.json"
    original = "{ this is not valid json"
    bad.write_text(original, encoding="utf-8")

    with pytest.raises(HarnessError):
        setup_project(project, host="claude")

    # The installer refused; the broken file is left exactly as it was.
    assert bad.read_text(encoding="utf-8") == original


def test_dry_run_writes_nothing(project):
    (project / ".claude").mkdir()  # a host marker is present
    result = setup_project(project, host="auto", dry_run=True)

    assert result.dry_run is True
    assert result.created_case is False
    assert result.hosts == ["claude"]
    assert any("Would create" in line for line in result.actions)
    # Nothing was written: no case state and no installed config/skill.
    assert not (project / ".kaiken").exists()
    assert not (project / ".mcp.json").exists()
    assert not (project / ".agents").exists()
    assert not (project / ".claude" / "skills").exists()


def test_detect_hosts_maps_markers(project):
    (project / ".claude").mkdir()
    (project / ".gemini").mkdir()
    github = project / ".github"
    github.mkdir()
    (github / "copilot-instructions.md").write_text("# copilot", encoding="utf-8")

    found = set(detect_hosts(project))
    assert found == {"claude", "gemini", "copilot"}


def test_all_installs_every_host(project):
    result = setup_project(project, host="all")
    from kaiken.install import HOSTS

    assert result.hosts == list(HOSTS)
    assert (project / ".claude" / "skills" / "kaiken" / "SKILL.md").is_file()
    assert (project / ".agents" / "skills" / "kaiken" / "SKILL.md").is_file()


def test_track_and_mode_respected(project):
    setup_project(project, host="auto", track="bounty", mode="pro")
    case = Harness(project).case()
    assert case["track"] == "bounty"
    assert case["mode"] == "pro"


def test_next_steps_are_json_serialisable(project):
    result = setup_project(project, host="claude")
    payload = json.loads(json.dumps({"actions": result.actions, "next_steps": result.next_steps}))
    assert payload["actions"]
    assert payload["next_steps"]
    assert all(isinstance(step, str) and step for step in payload["next_steps"])
    assert any("install claude" in step for step in payload["next_steps"])
    assert any("doctor" in step for step in payload["next_steps"])


def test_setup_keeps_configured_codex_table_unchanged(project):
    # P0-5: a configured Codex table with a custom key is never rewritten.
    codex = project / ".codex"
    codex.mkdir()
    config = codex / "config.toml"
    original = '[mcp_servers.kaiken]\ncommand = "codex"\nenv = { KAIKEN_TOKEN = "keep-me" }\n'
    config.write_text(original, encoding="utf-8")
    before = config.read_bytes()

    result = setup_project(project, host="codex")

    assert config.read_bytes() == before  # byte-for-byte unchanged, custom env kept
    assert any("Kept existing codex config" in line for line in result.actions)


def test_setup_keeps_customized_universal_skill(project):
    # P0-5: a user-edited SKILL.md that differs from the shipped text survives.
    skill = project / ".agents" / "skills" / "kaiken" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    custom = "# Customized kaiken skill\n\nEdited by the user; differs from shipped.\n"
    skill.write_text(custom, encoding="utf-8")

    setup_project(project, host="agents")

    assert skill.read_text(encoding="utf-8") == custom


def test_setup_skips_configured_host_but_connects_others(project):
    # P0-5: codex is already connected and is kept; cursor is not, so it is wired up.
    codex = project / ".codex"
    codex.mkdir()
    (codex / "config.toml").write_text(
        '[mcp_servers.kaiken]\ncommand = "codex"\n', encoding="utf-8"
    )
    before = (codex / "config.toml").read_bytes()
    (project / ".cursor").mkdir()  # present but not configured

    result = setup_project(project, host="auto")

    assert set(result.hosts) == {"codex", "cursor"}
    assert any("Kept existing codex config" in line for line in result.actions)
    assert (codex / "config.toml").read_bytes() == before  # configured host untouched
    assert (project / ".cursor" / "mcp.json").is_file()  # unconfigured host connected


def test_setup_preflights_malformed_host_config_before_writing(project):
    # P1-6: a malformed selected config aborts setup before anything is created.
    cursor = project / ".cursor"
    cursor.mkdir()
    bad = cursor / "mcp.json"
    malformed = "{bad"
    bad.write_text(malformed, encoding="utf-8")

    with pytest.raises(HarnessError):
        setup_project(project, host="cursor")

    assert not (project / ".kaiken").exists()  # no case created
    assert bad.read_text(encoding="utf-8") == malformed  # malformed file untouched


def test_setup_refuses_symlinked_kaiken_state(project):
    # The store refuses a symlinked .kaiken before any write.
    sibling = project / "sibling"
    sibling.mkdir()
    (sibling / "keep.txt").write_text("keep", encoding="utf-8")
    try:
        os.symlink(sibling, project / ".kaiken", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not supported on this platform")

    with pytest.raises(HarnessError):
        setup_project(project)

    assert (sibling / "keep.txt").read_text(encoding="utf-8") == "keep"
    assert [p.name for p in sibling.iterdir()] == ["keep.txt"]  # target untouched
