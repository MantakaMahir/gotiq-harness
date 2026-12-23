"""CLI wiring for v0.3: doctor, setup, run --resume, scan pacing, footer and runs."""

from __future__ import annotations

import json
import types

import pytest

from gotiq.cli import EXIT_OK, _print_run_footer, build_parser, main
from gotiq.errors import HarnessError
from gotiq.providers import ModelTurn, Provider
from gotiq.scan import build_scan_plan
from gotiq.service import Harness

# ---- doctor -----------------------------------------------------------------


def test_doctor_fresh_repo_returns_zero_and_prints_report(tmp_path, capsys, monkeypatch):
    # Stay offline: never probe the real Docker daemon from a test.
    monkeypatch.setattr("gotiq.doctor.docker_available", lambda: (False, "offline"))
    assert main(["doctor", "--path", str(tmp_path)]) == EXIT_OK
    assert "Gotiq doctor" in capsys.readouterr().out


def test_doctor_json_is_parseable_and_has_checks(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("gotiq.doctor.docker_available", lambda: (False, "offline"))
    assert main(["doctor", "--path", str(tmp_path), "--json"]) == EXIT_OK
    data = json.loads(capsys.readouterr().out)
    assert "checks" in data


# ---- setup ------------------------------------------------------------------


def test_setup_creates_state_and_is_idempotent(tmp_path, capsys):
    project = tmp_path / "proj"
    project.mkdir()
    assert main(["setup", "--path", str(project)]) == EXIT_OK
    assert (project / ".gotiq").is_dir()
    out = capsys.readouterr().out
    assert "Next steps:" in out
    # A second run keeps the case and still succeeds.
    assert main(["setup", "--path", str(project)]) == EXIT_OK
    assert any("Kept existing" in line for line in capsys.readouterr().out.splitlines())


def test_setup_dry_run_writes_nothing(tmp_path):
    project = tmp_path / "clean"
    project.mkdir()
    assert main(["setup", "--path", str(project), "--dry-run"]) == EXIT_OK
    assert not (project / ".gotiq").exists()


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
    assert exc.value.code == 2


# ---- scan --min-interval-ms -------------------------------------------------


@pytest.mark.parametrize(
    "bad", ["--min-interval-ms=-1", "--min-interval-ms=10001", "--min-interval-ms=abc"]
)
def test_scan_parser_rejects_bad_interval(bad):
    with pytest.raises(SystemExit) as exc:
        build_parser().parse_args(
            ["scan", "--target", "http://127.0.0.1:9", "--authorized-by", "x", bad]
        )
    assert exc.value.code == 2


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
    return sorted(p for p in (project / ".gotiq" / "runs").iterdir() if p.is_dir())


def test_run_resume_starts_new_run_and_preserves_old(tmp_path, capsys, monkeypatch):
    project = tmp_path / "proj"
    project.mkdir()
    Harness(project).init()
    monkeypatch.setattr(
        "gotiq.cli.resolve_provider", lambda provider=None, model=None: _OneTurnProvider()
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
    config_before = (project / ".gotiq" / "config.json").read_bytes()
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
    assert (project / ".gotiq" / "config.json").read_bytes() == config_before


def test_scan_prints_startup_summary(tmp_path, capsys, monkeypatch):
    project = tmp_path / "proj"
    project.mkdir()
    monkeypatch.setattr(
        "gotiq.cli.resolve_provider", lambda provider=None, model=None: _OneTurnProvider()
    )
    code = main(
        [
            "scan",
            "--path",
            str(project),
            "--target",
            "http://127.0.0.1:9",
            "--authorized-by",
            "Mantaka",
            "--no-sandbox",
            "--no-agents",
            "--deny",
            "http://127.0.0.1:9/private",
            "--max-requests",
            "5",
            "--min-interval-ms",
            "50",
            "--fail-on",
            "none",
        ]
    )
    assert code == EXIT_OK
    err = capsys.readouterr().err
    assert "[Gotiq scan] allow:" in err
    assert "[Gotiq scan] deny:" in err
    assert "mode=" in err
    assert "budget: max_turns=" in err
    assert "max_requests=5" in err
    assert "max_minutes=" in err
    assert "sandbox=off" in err
    assert "min_interval_ms=50" in err
    assert "allow_active=" in err
    assert "allow_write=" in err
