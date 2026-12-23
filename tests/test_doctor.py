"""Doctor: read-only, offline health checks and their rendering."""

from __future__ import annotations

import json

import pytest

from gotiq import doctor
from gotiq.doctor import (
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
from gotiq.service import Harness

ALL_PROVIDER_VARS = (*doctor.PROVIDER_ENV_VARS, doctor.MODEL_ENV_VAR)


@pytest.fixture
def project(tmp_path):
    """A clean project directory with no Gotiq state and no keys."""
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
    assert ids["host_setup"].status == PASS
    assert ids["git_hygiene"].status == PASS  # not a git repo

    # No "fail" in a fresh repo, so --json works in CI without keys.
    assert exit_code(results) == 0
    assert all(r.status in (PASS, WARN) for r in results)
    # Read-only: nothing created on disk.
    assert set(p.name for p in project.iterdir()) == before
    assert not (project / ".gotiq").exists()


def test_initialized_case_passes(project, no_keys, offline):
    Harness(project).init(name="demo", track="engineer", mode="guided")
    results = run_checks(project)
    case = _by_id(results)["case"]
    assert case.status == PASS
    assert "stage" in case.detail


def test_corrupt_state_is_a_fail(project, no_keys, offline):
    Harness(project).init(name="demo")
    # Corrupt the active case file.
    case_file = next((project / ".gotiq" / "cases").glob("*.json"))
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
    monkeypatch.setenv("GOTIQ_MODEL", "some-model")
    provider = _by_id(run_checks(project))["provider"]
    assert provider.status == PASS
    assert "GOTIQ_MODEL" in provider.detail


def test_docker_pass_warn_paths(project, no_keys, monkeypatch):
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


def test_git_hygiene_warns_without_gitignore_entry(project, no_keys, offline):
    (project / ".git").mkdir()
    warn = _by_id(run_checks(project))["git_hygiene"]
    assert warn.status == WARN
    assert ".gotiq/" in warn.fix
    # Add the exact line and it passes.
    (project / ".gitignore").write_text(".gotiq/\n", encoding="utf-8")
    assert _by_id(run_checks(project))["git_hygiene"].status == PASS


def test_host_setup_reports_installed_hosts(project, no_keys, offline):
    from gotiq.install import install_host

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
        CheckResult("case", WARN, "no case", "Run `gotiq setup`."),
    ]
    payload = to_json(results)
    assert set(payload) == {"ok", "exit_code", "next", "checks"}
    assert payload["ok"] is True
    assert payload["exit_code"] == 0
    assert len(payload["checks"]) == 2
    assert set(payload["checks"][0]) == {"id", "status", "detail", "fix"}
    # A warning case steers the next command to setup.
    assert next_command(results) == "gotiq setup"
    # Rendered text ends with that next command.
    assert render_text(results).splitlines()[-1] == "Next: gotiq setup"


def test_next_command_prefers_failures():
    results = [
        CheckResult("python_version", FAIL, "too old", "Install Python 3.11+."),
        CheckResult("case", WARN, "no case", "Run `gotiq setup`."),
    ]
    assert next_command(results) == "Install Python 3.11+."
