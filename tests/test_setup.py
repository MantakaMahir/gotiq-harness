"""Setup: non-interactive, idempotent project setup that reuses the installer."""

from __future__ import annotations

import json

import pytest

from gotiq.errors import HarnessError
from gotiq.service import Harness
from gotiq.setup import SetupResult, detect_hosts, setup_project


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
    assert (project / ".agents" / "skills" / "gotiq" / "SKILL.md").is_file()
    assert (project / ".cursor" / "mcp.json").is_file()


def test_explicit_host(project):
    result = setup_project(project, host="claude")
    assert result.created_case is True
    assert result.hosts == ["claude"]
    assert (project / ".claude" / "skills" / "gotiq" / "SKILL.md").is_file()
    assert (project / ".mcp.json").is_file()


def test_no_host_detected_still_succeeds_with_hint(project):
    result = setup_project(project, host="auto")
    assert result.created_case is True
    assert result.hosts == []
    assert any("gotiq install" in line for line in result.actions)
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
    assert not (project / ".gotiq").exists()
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
    from gotiq.install import HOSTS

    assert result.hosts == list(HOSTS)
    assert (project / ".claude" / "skills" / "gotiq" / "SKILL.md").is_file()
    assert (project / ".agents" / "skills" / "gotiq" / "SKILL.md").is_file()


def test_track_and_mode_respected(project):
    setup_project(project, host="auto", track="bounty", mode="pro")
    case = Harness(project).case()
    assert case["track"] == "bounty"
    assert case["mode"] == "pro"


def test_next_steps_are_json_serialisable(project):
    result = setup_project(project, host="claude")
    # A thin guard that the result can be surfaced as JSON by the CLI.
    json.dumps({"actions": result.actions, "next_steps": result.next_steps})
