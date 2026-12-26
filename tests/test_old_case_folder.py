"""Cases from before the rename to Kaiken live in .gotiq/. They stay private and are never hidden."""

import json

import pytest

from kaiken import doctor, proof
from kaiken.cli import main
from kaiken.errors import HarnessError
from kaiken.filesafety import walk_project_files
from kaiken.install import host_configured, install
from kaiken.service import Harness


def _old_project(root):
    (root / ".gotiq").mkdir()
    (root / ".gotiq" / "config.json").write_text("{}", encoding="utf-8")


def test_cases_from_before_the_rename_are_neither_hidden_nor_readable(tmp_path):
    old = tmp_path / ".gotiq"
    old.mkdir()
    (old / "config.json").write_text("{}", encoding="utf-8")
    with pytest.raises(HarnessError, match=r"Rename that folder to \.kaiken"):
        Harness(tmp_path).init()
    assert not (tmp_path / ".kaiken").exists()
    assert walk_project_files(tmp_path, tmp_path) == []


@pytest.mark.parametrize(
    "command",
    [
        ["status"],
        ["next"],
        ["check"],
        ["case"],
        ["cases"],
        ["runs"],
        ["surface"],
        ["proof", "list"],
        ["known", "list"],
        ["canary", "list"],
        ["canary", "check"],
        ["scan", "--target", "http://127.0.0.1:9", "--authorized-by", "x", "--model", "m"],
    ],
    ids=lambda command: "-".join(command[:2]),
)
def test_every_case_command_names_the_old_folder(tmp_path, capsys, command):
    _old_project(tmp_path)
    assert main([*command, "--path", str(tmp_path)]) == 1
    assert "Rename that folder to .kaiken" in capsys.readouterr().err
    assert not (tmp_path / ".kaiken").exists()


def test_doctor_still_reports_next_to_an_old_folder(tmp_path):
    _old_project(tmp_path)
    case = next(item for item in doctor.run_checks(tmp_path) if item.id == "case")
    assert case.status == doctor.FAIL
    assert "Rename that folder to .kaiken" in case.detail


def test_old_proof_scripts_still_get_their_marker(tmp_path):
    """A silent script in a retest would read as a fix."""
    seen = {}

    class Sandbox:
        def run_python(self, script, *, timeout, env):
            seen.update(env)

    harness = Harness(tmp_path)
    case_id = harness.init()["id"]
    proof._run_mode(
        harness, Sandbox(), "", "m-1", mode="control", variant="v2", timeout=5, case_id=case_id
    )
    for name, value in {
        "MARKER": "m-1",
        "MODE": "control",
        "CONTROL": "1",
        "VARIANT": "v2",
    }.items():
        assert seen["KAIKEN_" + name] == seen["GOTIQ_" + name] == value


def test_an_old_marker_token_is_kept(tmp_path):
    harness = Harness(tmp_path)
    harness.init()
    harness.store.update_config(marker_token="gotiq-0123456789ab")
    assert harness.store.marker_token() == "gotiq-0123456789ab"


def test_install_names_what_the_old_version_left(tmp_path):
    Harness(tmp_path).init()
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"gotiq": {"command": "gotiq"}}}), encoding="utf-8"
    )
    old_skill = tmp_path / ".claude" / "skills" / "gotiq"
    old_skill.mkdir(parents=True)
    note = next(line for line in install(tmp_path, ["claude"]) if "was called Gotiq" in line)
    assert "the `gotiq` server in .mcp.json" in note
    assert ".claude/skills/gotiq" in note
    assert old_skill.is_dir()


def test_a_folder_named_kaiken_does_not_count_as_connected(tmp_path):
    config = tmp_path / "opencode.jsonc"
    config.write_text(
        '{"mcp": {"gotiq": {"command": ["/src/kaiken/bin/python"]}}}', encoding="utf-8"
    )
    assert not host_configured(tmp_path, "opencode")
