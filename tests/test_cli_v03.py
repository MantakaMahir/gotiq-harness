"""CLI wiring for v0.3: doctor, setup, run --resume, scan pacing, footer and runs."""

from __future__ import annotations

import json
import types

import pytest

from gotiq.cli import EXIT_OK, _print_run_footer, build_parser, main
from gotiq.errors import HarnessError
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
