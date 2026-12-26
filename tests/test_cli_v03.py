"""CLI wiring for v0.3: doctor, setup, run --resume, scan pacing, footer and runs."""

from __future__ import annotations

import json
import types

import pytest

from kaiken.cli import (
    EXIT_OK,
    EXIT_UNFINISHED,
    EXIT_USAGE,
    _cmd_mcp,
    _print_run_footer,
    _resolve_run_provider,
    build_parser,
    main,
)
from kaiken.errors import HarnessError
from kaiken.loop import SANDBOX_EGRESS_NOTE
from kaiken.providers import ModelTurn, Provider
from kaiken.scan import build_scan_plan
from kaiken.service import Harness

# ---- doctor -----------------------------------------------------------------


def test_doctor_fresh_repo_returns_zero_and_prints_report(tmp_path, capsys, monkeypatch):
    # Stay offline: never probe the real Docker daemon from a test.
    monkeypatch.setattr("kaiken.doctor.docker_available", lambda: (False, "offline"))
    assert main(["doctor", "--path", str(tmp_path)]) == EXIT_OK
    assert "Kaiken doctor" in capsys.readouterr().out


def test_doctor_json_is_parseable_and_has_checks(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("kaiken.doctor.docker_available", lambda: (False, "offline"))
    assert main(["doctor", "--path", str(tmp_path), "--json"]) == EXIT_OK
    data = json.loads(capsys.readouterr().out)
    assert "checks" in data


# ---- setup ------------------------------------------------------------------


def test_setup_creates_state_and_is_idempotent(tmp_path, capsys):
    project = tmp_path / "proj"
    project.mkdir()
    assert main(["setup", "--path", str(project)]) == EXIT_OK
    assert (project / ".kaiken").is_dir()
    out = capsys.readouterr().out
    assert "Next steps:" in out
    # A second run keeps the case and still succeeds.
    assert main(["setup", "--path", str(project)]) == EXIT_OK
    assert any("Kept existing" in line for line in capsys.readouterr().out.splitlines())


def test_setup_dry_run_writes_nothing(tmp_path):
    project = tmp_path / "clean"
    project.mkdir()
    assert main(["setup", "--path", str(project), "--dry-run"]) == EXIT_OK
    assert not (project / ".kaiken").exists()


# ---- run --resume / --min-interval-ms parsing -------------------------------


def test_run_parser_accepts_resume_and_interval():
    ns = build_parser().parse_args(["run", "--resume", "last", "--min-interval-ms", "100"])
    assert ns.resume == "last"
    assert ns.min_interval_ms == 100
    ns2 = build_parser().parse_args(["run", "--resume", "run-20260101-000000-aaaa"])
    assert ns2.resume == "run-20260101-000000-aaaa"


@pytest.mark.parametrize(
    "bad", ["--min-interval-ms=-1", "--min-interval-ms=10001", "--min-interval-ms=abc"]
)
def test_run_parser_rejects_bad_interval(bad):
    with pytest.raises(SystemExit) as exc:
        build_parser().parse_args(["run", bad])
    assert exc.value.code == EXIT_USAGE


# ---- mcp path guard ---------------------------------------------------------


def test_mcp_refuses_missing_project_folder_before_starting_server(tmp_path):
    # _require_project_dir runs before the MCP server is imported or started, so a
    # mistyped --path raises about the folder instead of launching a server on an
    # empty directory and silently ignoring the real case.
    args = build_parser().parse_args(["mcp", str(tmp_path / "does-not-exist")])
    with pytest.raises(HarnessError, match="does not exist"):
        _cmd_mcp(args)


def test_mcp_refuses_file_as_project_folder_before_starting_server(tmp_path):
    a_file = tmp_path / "config.txt"
    a_file.write_text("x", encoding="utf-8")
    args = build_parser().parse_args(["mcp", str(a_file)])
    with pytest.raises(HarnessError, match="is not a folder"):
        _cmd_mcp(args)


# ---- scan --min-interval-ms -------------------------------------------------


@pytest.mark.parametrize(
    "bad", ["--min-interval-ms=-1", "--min-interval-ms=10001", "--min-interval-ms=abc"]
)
def test_scan_parser_rejects_bad_interval(bad):
    with pytest.raises(SystemExit) as exc:
        build_parser().parse_args(
            ["scan", "--target", "http://127.0.0.1:9", "--authorized-by", "x", bad]
        )
    assert exc.value.code == EXIT_USAGE


def test_build_scan_plan_sets_min_interval_ms():
    plan = build_scan_plan(targets=["http://127.0.0.1:9"], authorized_by="x", min_interval_ms=250)
    assert plan.min_interval_ms == 250


def test_build_scan_plan_rejects_out_of_range_interval():
    with pytest.raises(HarnessError, match="min_interval_ms"):
        build_scan_plan(targets=["http://127.0.0.1:9"], authorized_by="x", min_interval_ms=20000)


# ---- runs duration column ---------------------------------------------------


def test_runs_shows_duration_when_present(tmp_path, capsys):
    store = Harness(tmp_path).store
    store.save_run_summary(
        "run-20260102-000000-aaaa",
        {
            "id": "run-20260102-000000-aaaa",
            "status": "final",
            "stage": "report",
            "model": "scripted",
            "turns": 5,
            "task": "with duration",
            "started_at": "2026-01-02T00:00:00+00:00",
            "duration_seconds": 42,
        },
    )
    store.save_run_summary(
        "run-20260101-000000-bbbb",
        {
            "id": "run-20260101-000000-bbbb",
            "status": "final",
            "stage": "map",
            "model": "scripted",
            "turns": 2,
            "task": "no duration",
            "started_at": "2026-01-01T00:00:00+00:00",
        },
    )
    assert main(["runs", "--path", str(tmp_path)]) == EXIT_OK
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    # Newest (with duration) sorts first and shows the duration token.
    assert "run-20260102-000000-aaaa" in lines[0]
    assert "dur=42s" in lines[0]
    # The old-style summary still prints cleanly, with no duration token.
    old = next(line for line in lines if "run-20260101-000000-bbbb" in line)
    assert "dur=" not in old


# ---- footer time-budget message --------------------------------------------


def test_footer_prints_time_budget_not_turn_limit(capsys):
    result = types.SimpleNamespace(
        transcript_path="",
        incomplete=True,
        status="budget",
        stop_reason="time_budget",
        turns=3,
        stage="recon",
        skipped_calls=0,
    )
    _print_run_footer("scan", result)
    err = capsys.readouterr().err
    assert "time budget" in err
    assert "turn limit" not in err


# ---- run --resume execution -------------------------------------------------


class _OneTurnProvider(Provider):
    """A provider that ends the run in one turn, so a run gets recorded."""

    def __init__(self) -> None:
        super().__init__("scripted-test")

    def first_turn(self, *, system, user, tools):
        self.last_user = user
        return ModelTurn(text="done.")

    def next_turn(self, *, results, tools):
        return ModelTurn(text="done.")


def _run_dirs(project):
    return sorted(p for p in (project / ".kaiken" / "runs").iterdir() if p.is_dir())


def test_run_resume_starts_new_run_and_preserves_old(tmp_path, capsys, monkeypatch):
    project = tmp_path / "proj"
    project.mkdir()
    Harness(project).init()
    monkeypatch.setattr(
        "kaiken.cli.resolve_provider", lambda provider=None, model=None: _OneTurnProvider()
    )

    assert (
        main(["run", "--path", str(project), "--no-sandbox", "--no-agents", "first task"])
        == EXIT_OK
    )
    first_runs = _run_dirs(project)
    assert len(first_runs) == 1
    run1 = first_runs[0]
    run1_id = run1.name
    before = {
        p.relative_to(run1).as_posix(): p.read_bytes() for p in run1.rglob("*") if p.is_file()
    }
    config_before = (project / ".kaiken" / "config.json").read_bytes()
    capsys.readouterr()

    assert (
        main(["run", "--path", str(project), "--resume", "last", "--no-sandbox", "--no-agents"])
        == EXIT_OK
    )
    captured = capsys.readouterr()
    assert "resumed case" in captured.err

    runs = _run_dirs(project)
    assert len(runs) == 2
    run2 = next(r for r in runs if r.name != run1_id)

    summary = json.loads((run2 / "run.json").read_text(encoding="utf-8"))
    assert summary["resumed_from"] == run1_id

    events = [
        json.loads(line)
        for line in (run2 / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    resumed = [e for e in events if e.get("event") == "run_resumed"]
    assert resumed and resumed[0]["prior_run_id"] == run1_id

    # The old run folder is untouched and the active case did not switch.
    after = {p.relative_to(run1).as_posix(): p.read_bytes() for p in run1.rglob("*") if p.is_file()}
    assert after == before
    assert (project / ".kaiken" / "config.json").read_bytes() == config_before


def test_scan_prints_startup_summary(tmp_path, capsys, monkeypatch, http_server):
    project = tmp_path / "proj"
    project.mkdir()
    monkeypatch.setattr(
        "kaiken.cli.resolve_provider", lambda provider=None, model=None: _OneTurnProvider()
    )
    code = main(
        [
            "scan",
            "--path",
            str(project),
            "--target",
            http_server.url,
            "--authorized-by",
            "Mantaka",
            "--no-sandbox",
            "--no-agents",
            "--deny",
            f"{http_server.url}/private",
            "--max-requests",
            "5",
            "--min-interval-ms",
            "50",
            "--fail-on",
            "none",
        ]
    )
    assert code == EXIT_UNFINISHED
    err = capsys.readouterr().err
    assert "[Kaiken scan] allow:" in err
    assert "[Kaiken scan] deny:" in err
    assert "mode=" in err
    assert "budget: max_turns=" in err
    assert "max_requests=5" in err
    assert "max_minutes=" in err
    assert "sandbox=off" in err
    assert "min_interval_ms=50" in err
    assert "allow_active=" in err
    assert "allow_write=" in err


# ---- run/scan help explain what the sandbox can reach ------------------------


def _subcommand_help(capsys, name):
    with pytest.raises(SystemExit):
        build_parser().parse_args([name, "--help"])
    return " ".join(capsys.readouterr().out.split())  # collapse argparse wrapping


def test_run_and_scan_help_explain_sandbox_egress(capsys):
    for name in ("run", "scan"):
        text = _subcommand_help(capsys, name)
        assert SANDBOX_EGRESS_NOTE in text
        assert "--open-egress let sandbox commands reach hosts outside recorded scope" in text


# ---- resume provider/model fallback: CLI > env > prior run (D2) -------------


def _run_args(**over):
    base = {"provider": None, "model": None}
    base.update(over)
    return types.SimpleNamespace(**base)


def test_resolve_run_provider_prefers_cli_then_env_then_prior(monkeypatch):
    monkeypatch.delenv("KAIKEN_MODEL", raising=False)
    monkeypatch.delenv("KAIKEN_PROVIDER", raising=False)
    # Providers need a key at construction (Anthropic reads its own env var).
    monkeypatch.setenv("KAIKEN_API_KEY", "test-key")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    # No CLI flag and no env: the prior run's model is used.
    prov = _resolve_run_provider(_run_args(), "gpt-6-luna", "openai")
    assert prov.model == "gpt-6-luna"
    assert prov.alias == "openai"
    # The env model beats the prior model (no recorded provider, so it is inferred).
    monkeypatch.setenv("KAIKEN_MODEL", "claude-from-env")
    prov = _resolve_run_provider(_run_args(), "gpt-6-luna", "")
    assert prov.model == "claude-from-env"
    assert prov.alias == "anthropic"
    # A CLI flag beats both env and the prior run.
    prov = _resolve_run_provider(_run_args(model="claude-from-cli"), "gpt-6-luna", "openai")
    assert prov.model == "claude-from-cli"


def test_resolve_run_provider_uses_prior_provider_label(monkeypatch):
    monkeypatch.delenv("KAIKEN_MODEL", raising=False)
    monkeypatch.delenv("KAIKEN_PROVIDER", raising=False)
    monkeypatch.setenv("KAIKEN_API_KEY", "test-key")
    # A model whose provider cannot be inferred resolves via the recorded alias.
    prov = _resolve_run_provider(_run_args(), "mystery-7b", "openai-compatible")
    assert prov.alias == "openai-compatible"


def test_resolve_run_provider_errors_when_no_model_anywhere(monkeypatch):
    monkeypatch.delenv("KAIKEN_MODEL", raising=False)
    monkeypatch.delenv("KAIKEN_PROVIDER", raising=False)
    with pytest.raises(HarnessError, match="model"):
        _resolve_run_provider(_run_args(), "", "")


def test_resume_missing_run_reports_run_not_provider(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("KAIKEN_MODEL", raising=False)
    monkeypatch.delenv("KAIKEN_PROVIDER", raising=False)
    project = tmp_path / "proj"
    project.mkdir()
    Harness(project).init()
    code = main(
        ["run", "--path", str(project), "--resume", "run-20200101-000000-zzzz", "--no-sandbox"]
    )
    assert code != EXIT_OK
    err = capsys.readouterr().err
    assert "no run" in err  # the run is resolved before any provider
    assert "set --model" not in err


# ---- resume enforces the case time budget before any provider call (D2) -----


def _seed_resumable_run(project):
    assert main(["run", "--path", str(project), "--no-sandbox", "--no-agents", "seed"]) == EXIT_OK


def test_resume_refuses_invalid_budget_before_provider(tmp_path, capsys, monkeypatch):
    project = tmp_path / "proj"
    project.mkdir()
    h = Harness(project)
    h.init()
    resolved = []
    monkeypatch.setattr(
        "kaiken.cli.resolve_provider",
        lambda provider=None, model=None: resolved.append(1) or _OneTurnProvider(),
    )
    _seed_resumable_run(project)
    h.set_field("scope.budget", json.dumps({"max_minutes": -5}))  # configured but invalid
    resolved.clear()
    capsys.readouterr()
    code = main(["run", "--path", str(project), "--resume", "last", "--no-sandbox", "--no-agents"])
    assert code != EXIT_OK
    assert "positive number" in capsys.readouterr().err
    assert not resolved  # failed closed before resolving a provider


def test_resume_refuses_spent_budget_before_provider(tmp_path, capsys, monkeypatch):
    project = tmp_path / "proj"
    project.mkdir()
    Harness(project).init()
    resolved = []
    monkeypatch.setattr(
        "kaiken.cli.resolve_provider",
        lambda provider=None, model=None: resolved.append(1) or _OneTurnProvider(),
    )
    _seed_resumable_run(project)
    resolved.clear()
    monkeypatch.setattr("kaiken.cli.remaining_minutes", lambda case: -1.0)
    capsys.readouterr()
    code = main(["run", "--path", str(project), "--resume", "last", "--no-sandbox", "--no-agents"])
    assert code != EXIT_OK
    assert "spent" in capsys.readouterr().err
    assert not resolved


def test_resume_keeps_sub_minute_budget(tmp_path, capsys, monkeypatch):
    project = tmp_path / "proj"
    project.mkdir()
    Harness(project).init()
    monkeypatch.setattr(
        "kaiken.cli.resolve_provider", lambda provider=None, model=None: _OneTurnProvider()
    )
    _seed_resumable_run(project)
    # Under a minute remaining must pass through as a float, not truncate to 0
    # (which run_loop would reject as "must be a positive number").
    monkeypatch.setattr("kaiken.cli.remaining_minutes", lambda case: 0.5)
    capsys.readouterr()
    code = main(["run", "--path", str(project), "--resume", "last", "--no-sandbox", "--no-agents"])
    assert code == EXIT_OK


def test_resume_preserves_case_usage_approvals_and_audit(tmp_path, monkeypatch):
    project = tmp_path / "proj"
    project.mkdir()
    h = Harness(project)
    h.init()
    monkeypatch.setattr(
        "kaiken.cli.resolve_provider", lambda provider=None, model=None: _OneTurnProvider()
    )
    _seed_resumable_run(project)
    before = h.case()
    assert (
        main(["run", "--path", str(project), "--resume", "last", "--no-sandbox", "--no-agents"])
        == EXIT_OK
    )
    after = h.case()
    assert after["id"] == before["id"]  # same case, not switched or recreated
    assert after["usage"]["http_requests"] == before["usage"]["http_requests"]
    assert len(after.get("audit", [])) >= len(before.get("audit", []))  # audit not wiped
    assert after.get("approvals") == before.get("approvals")
