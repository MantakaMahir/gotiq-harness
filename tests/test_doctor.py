"""Doctor: read-only, offline health checks and their rendering."""

from __future__ import annotations

import json

import pytest

from kaiken import doctor
from kaiken.doctor import (
    FAIL,
    PASS,
    WARN,
    CheckResult,
    exit_code,
    next_command,
    render_text,
    run_checks,
    to_json,
)
from kaiken.errors import HarnessError
from kaiken.service import Harness

ALL_PROVIDER_VARS = (*doctor.PROVIDER_ENV_VARS, doctor.MODEL_ENV_VAR)


@pytest.fixture
def project(tmp_path):
    """A clean project directory with no Kaiken state and no keys."""
    return tmp_path


@pytest.fixture
def no_keys(monkeypatch):
    for name in ALL_PROVIDER_VARS:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def offline(monkeypatch):
    """No Docker, no Playwright, so checks never touch the real environment."""
    monkeypatch.setattr(doctor, "docker_available", lambda: (False, "docker command not found"))
    monkeypatch.setattr(doctor, "image_exists", lambda image: False)
    monkeypatch.setattr(doctor, "find_spec", lambda name: None)


def _by_id(results):
    return {r.id: r for r in results}


def test_fresh_repo_has_no_fail_and_does_not_write(project, no_keys, offline):
    before = set(p.name for p in project.iterdir())
    results = run_checks(project)
    ids = _by_id(results)

    assert ids["python_version"].status == PASS
    assert ids["case"].status == WARN  # no case yet
    assert ids["provider"].status == WARN
    assert ids["docker"].status == WARN
    assert ids["browser"].status == WARN
    assert ids["host_setup"].status == WARN  # no host config connects kaiken
    assert ids["git_hygiene"].status == PASS  # not a git repo

    # No "fail" in a fresh repo, so --json works in CI without keys.
    assert exit_code(results) == 0
    assert all(r.status in (PASS, WARN) for r in results)
    # Read-only: nothing created on disk.
    assert set(p.name for p in project.iterdir()) == before
    assert not (project / ".kaiken").exists()


def test_initialized_case_passes(project, no_keys, offline):
    Harness(project).init(name="demo", track="engineer", mode="guided")
    results = run_checks(project)
    case = _by_id(results)["case"]
    assert case.status == PASS
    assert "stage" in case.detail


def test_corrupt_state_is_a_fail(project, no_keys, offline):
    Harness(project).init(name="demo")
    # Corrupt the active case file.
    case_file = next((project / ".kaiken" / "cases").glob("*.json"))
    case_file.write_text("{not valid json", encoding="utf-8")
    results = run_checks(project)
    case = _by_id(results)["case"]
    assert case.status == FAIL
    assert exit_code(results) == 1


def test_provider_passes_when_a_key_is_set_without_leaking_value(
    project, no_keys, offline, monkeypatch
):
    secret = "sk-super-secret-value-123"
    monkeypatch.setenv("ANTHROPIC_API_KEY", secret)
    results = run_checks(project)
    provider = _by_id(results)["provider"]
    assert provider.status == PASS
    assert "ANTHROPIC_API_KEY" in provider.detail
    # The value is never shown, in any check or the rendered output.
    assert secret not in render_text(results)
    assert secret not in json.dumps(to_json(results))
    for result in results:
        assert secret not in result.detail
        assert secret not in result.fix


def test_provider_model_var_counts(project, no_keys, offline, monkeypatch):
    monkeypatch.setenv("KAIKEN_MODEL", "some-model")
    provider = _by_id(run_checks(project))["provider"]
    assert provider.status == PASS
    assert "KAIKEN_MODEL" in provider.detail


def test_docker_pass_warn_paths(project, no_keys, monkeypatch):
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.delenv("DOCKER_CONTEXT", raising=False)
    # Clean Docker config dir (no config.json) so no context selects a remote daemon.
    monkeypatch.setenv("DOCKER_CONFIG", str(project))
    monkeypatch.setattr(doctor, "find_spec", lambda name: None)
    # Available with image present -> pass.
    monkeypatch.setattr(doctor, "docker_available", lambda: (True, "Docker 25.0"))
    monkeypatch.setattr(doctor, "image_exists", lambda image: True)
    assert _by_id(run_checks(project))["docker"].status == PASS
    # Available but image missing -> warn, not fail.
    monkeypatch.setattr(doctor, "image_exists", lambda image: False)
    assert _by_id(run_checks(project))["docker"].status == WARN
    # Docker missing -> warn.
    monkeypatch.setattr(doctor, "docker_available", lambda: (False, "not found"))
    assert _by_id(run_checks(project))["docker"].status == WARN


def test_browser_detected_via_find_spec(project, no_keys, monkeypatch):
    monkeypatch.setattr(doctor, "docker_available", lambda: (False, "no docker"))
    monkeypatch.setattr(doctor, "image_exists", lambda image: False)
    monkeypatch.setattr(doctor, "find_spec", lambda name: object())
    assert _by_id(run_checks(project))["browser"].status == PASS
    monkeypatch.setattr(doctor, "find_spec", lambda name: None)
    assert _by_id(run_checks(project))["browser"].status == WARN


def test_install_hints_pin_to_running_version(offline):
    from kaiken import __version__
    from kaiken.install import GITHUB_INSTALL_COMMAND

    # The browser and mcp-extra fix hints reuse the pinned GitHub command, so
    # they install the version the user already runs.
    browser = doctor._check_browser()
    mcp_extra = doctor._check_mcp_extra()
    for result in (browser, mcp_extra):
        assert result.status == WARN
        assert GITHUB_INSTALL_COMMAND in result.fix
        assert f"@v{__version__}" in result.fix


def test_git_hygiene_warns_without_gitignore_entry(project, no_keys, offline):
    (project / ".git").mkdir()
    warn = _by_id(run_checks(project))["git_hygiene"]
    assert warn.status == WARN
    assert ".kaiken/" in warn.fix
    # Add the exact line and it passes.
    (project / ".gitignore").write_text(".kaiken/\n", encoding="utf-8")
    assert _by_id(run_checks(project))["git_hygiene"].status == PASS


def test_git_hygiene_effective_rule_is_last_decisive_line(project, no_keys, offline):
    (project / ".git").mkdir()
    gitignore = project / ".gitignore"

    # A later negation re-includes .kaiken, so doctor must WARN.
    gitignore.write_text(".kaiken/\n!.kaiken/\n", encoding="utf-8")
    result = _by_id(run_checks(project))["git_hygiene"]
    assert result.status == WARN
    assert ".kaiken/" in result.fix

    # The cover is the last decisive line, so it passes.
    gitignore.write_text("!.kaiken/\n.kaiken/\n", encoding="utf-8")
    assert _by_id(run_checks(project))["git_hygiene"].status == PASS

    # A wildcard negation (!.kaiken/*) also re-includes .kaiken, so it must WARN too.
    gitignore.write_text(".kaiken/\n!.kaiken/*\n", encoding="utf-8")
    assert _by_id(run_checks(project))["git_hygiene"].status == WARN


def test_host_setup_reports_installed_hosts(project, no_keys, offline):
    from kaiken.install import install_host

    install_host(project, "claude")
    host = _by_id(run_checks(project))["host_setup"]
    assert host.status == PASS
    assert "Claude Code" in host.detail


def test_exit_code_helper():
    warn_only = [CheckResult("a", PASS, ""), CheckResult("b", WARN, "", "fix")]
    assert exit_code(warn_only) == 0
    with_fail = [*warn_only, CheckResult("c", FAIL, "boom", "do thing")]
    assert exit_code(with_fail) == 1


def test_json_shape_and_next_command():
    results = [
        CheckResult("python_version", PASS, "Python 3.12.0"),
        CheckResult("case", WARN, "no case", "Run `kaiken setup`."),
    ]
    payload = to_json(results)
    assert set(payload) == {"ok", "exit_code", "next", "checks"}
    assert payload["ok"] is True
    assert payload["exit_code"] == 0
    assert len(payload["checks"]) == 2
    assert set(payload["checks"][0]) == {"id", "status", "detail", "fix"}
    # A warning case steers the next command to setup.
    assert next_command(results) == "kaiken setup"
    # Rendered text ends with that next command.
    assert render_text(results).splitlines()[-1] == "Next: kaiken setup"


def test_next_command_prefers_failures():
    results = [
        CheckResult("python_version", FAIL, "too old", "Install Python 3.11+."),
        CheckResult("case", WARN, "no case", "Run `kaiken setup`."),
    ]
    assert next_command(results) == "Install Python 3.11+."


def test_host_setup_warns_without_config(project, no_keys, offline):
    # A fresh project connects no host, so this is a warning, not a pass.
    host = _by_id(run_checks(project))["host_setup"]
    assert host.status == WARN


def test_host_setup_passes_with_cursor_config(project, no_keys, offline):
    cursor = project / ".cursor"
    cursor.mkdir()
    (cursor / "mcp.json").write_text(
        '{"mcpServers": {"kaiken": {"command": "kaiken", "args": ["mcp", "."]}}}',
        encoding="utf-8",
    )
    host = _by_id(run_checks(project))["host_setup"]
    assert host.status == PASS
    assert "Cursor" in host.detail


def test_host_setup_warns_with_shared_agents_skill_only(project, no_keys, offline):
    # A shared .agents skill cannot distinguish or connect a host, so still WARN.
    skill = project / ".agents" / "skills" / "kaiken"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("# kaiken skill", encoding="utf-8")
    host = _by_id(run_checks(project))["host_setup"]
    assert host.status == WARN


def test_doctor_does_not_leak_corrupt_state_values(project, no_keys, offline):
    # config.json points at a case that does not exist; the marker must not leak.
    state = project / ".kaiken"
    state.mkdir()
    (state / "config.json").write_text('{"active_case": "LEAK_MARKER_XYZ"}', encoding="utf-8")
    results = run_checks(project)
    case = _by_id(results)["case"]
    assert case.status == FAIL
    assert "LEAK_MARKER_XYZ" not in render_text(results)
    assert "LEAK_MARKER_XYZ" not in json.dumps(to_json(results))


def test_doctor_does_not_leak_docker_error(project, no_keys, monkeypatch):
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.delenv("DOCKER_CONTEXT", raising=False)
    monkeypatch.setenv("DOCKER_CONFIG", str(project))  # clean dir: reach the probe path
    monkeypatch.setattr(doctor, "find_spec", lambda name: None)

    def raise_docker():
        raise HarnessError("SECRET_DOCKER_STDERR")

    monkeypatch.setattr(doctor, "docker_available", raise_docker)
    results = run_checks(project)
    assert _by_id(results)["docker"].status == WARN
    assert "SECRET_DOCKER_STDERR" not in render_text(results)
    assert "SECRET_DOCKER_STDERR" not in json.dumps(to_json(results))


def test_docker_probe_skipped_when_docker_host_set(monkeypatch):
    monkeypatch.setenv("DOCKER_HOST", "tcp://example:2375")

    def boom(*args, **kwargs):
        raise AssertionError("docker must not be probed when DOCKER_HOST is set")

    monkeypatch.setattr(doctor, "docker_available", boom)
    monkeypatch.setattr(doctor, "image_exists", boom)
    assert doctor._check_docker().status == WARN


def test_docker_probe_skipped_when_non_default_context(tmp_path, monkeypatch):
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.delenv("DOCKER_CONTEXT", raising=False)
    monkeypatch.setenv("DOCKER_CONFIG", str(tmp_path))
    (tmp_path / "config.json").write_text('{"currentContext": "remote-ctx"}', encoding="utf-8")

    def boom(*args, **kwargs):
        raise AssertionError("docker must not be probed when a non-default context is selected")

    monkeypatch.setattr(doctor, "docker_available", boom)
    monkeypatch.setattr(doctor, "image_exists", boom)
    assert doctor._check_docker().status == WARN


def test_docker_default_context_allows_probe(tmp_path, monkeypatch):
    # currentContext == "default" is local, so the probe must still run.
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.delenv("DOCKER_CONTEXT", raising=False)
    monkeypatch.setenv("DOCKER_CONFIG", str(tmp_path))
    (tmp_path / "config.json").write_text('{"currentContext": "default"}', encoding="utf-8")
    monkeypatch.setattr(doctor, "docker_available", lambda: (True, "Docker 25.0"))
    monkeypatch.setattr(doctor, "image_exists", lambda image: True)
    assert doctor._check_docker().status == PASS


def test_doctor_does_not_follow_kaiken_symlink(project, no_keys, offline):
    # A linked .kaiken must be refused, and the linked case content must not leak.
    secret = "SECRET_CASE_CONTENTS_123"
    sibling = project / "real_state"
    cases = sibling / "cases"
    cases.mkdir(parents=True)
    (sibling / "config.json").write_text('{"active_case": "case-1"}', encoding="utf-8")
    (cases / "case-1.json").write_text(
        '{"id": "case-1", "title": "' + secret + '"}', encoding="utf-8"
    )
    link = project / ".kaiken"
    try:
        link.symlink_to(sibling, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available on this platform")
    results = run_checks(project)
    assert _by_id(results)["case"].status != PASS
    assert secret not in render_text(results)
    assert secret not in json.dumps(to_json(results))
