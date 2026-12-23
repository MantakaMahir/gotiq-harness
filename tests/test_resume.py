"""Resuming a recorded run: id resolution, the resume brief, budget and guards."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from gotiq.errors import HarnessError
from gotiq.resume import (
    BRIEF_HARD_CAP,
    build_resume_brief,
    ensure_resumable,
    remaining_minutes,
    resolve_run_id,
    run_case_id,
)
from gotiq.service import Harness


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="seconds")


def _write_run(
    harness: Harness,
    run_id: str,
    *,
    case_id: str,
    started_at: str,
    task: str = "Find the IDOR on /account",
    status: str = "final",
    stage: str = "map",
    case_status: str = "open",
    stop_reason: str = "stop",
    final_text: str = "Mapped the API and recorded one open lead.",
    turns: int = 3,
    tool_calls: int = 4,
    usage: Any = None,
    tool_results: list[tuple[str, bool, str]] | None = None,
    write_events: bool = True,
) -> None:
    """Create .gotiq/runs/<run_id>/ with a run.json and (optionally) events.jsonl."""
    store = harness.store
    summary: dict[str, Any] = {
        "id": run_id,
        "case_id": case_id,
        "task": task,
        "model": "scripted-test",
        "status": status,
        "stage": stage,
        "case_status": case_status,
        "started_at": started_at,
        "finished_at": started_at,
        "turns": turns,
        "tool_calls": tool_calls,
        "skipped_calls": 0,
        "stop_reason": stop_reason,
        "final_text": final_text,
        "usage": usage if usage is not None else [{"input_tokens": 100, "output_tokens": 50}],
    }
    store.save_run_summary(run_id, summary)
    if not write_events:
        return
    store.append_run_event(
        run_id,
        {
            "ts": started_at,
            "event": "run_started",
            "run_id": run_id,
            "case_id": case_id,
            "task": task,
        },
    )
    store.append_run_event(
        run_id,
        {
            "ts": started_at,
            "event": "model_turn",
            "turn": 1,
            "text": final_text,
            "stop_reason": stop_reason,
        },
    )
    for name, is_error, output in tool_results or [
        ("gotiq_status", False, "Stage 2/8: Map the system")
    ]:
        store.append_run_event(
            run_id,
            {
                "ts": started_at,
                "event": "tool_result",
                "turn": 1,
                "name": name,
                "is_error": is_error,
                "output": output,
            },
        )
    store.append_run_event(
        run_id,
        {"ts": started_at, "event": "run_finished", "status": status, "stage": stage},
    )


def _ready_case(tmp_path) -> tuple[Harness, str]:
    """An initialized project whose active case has a time budget and a start time."""
    h = Harness(tmp_path)
    h.init(name="Shop", track="engineer", mode="guided")
    h.set_field("scope.authorization", "Self-owned test range")
    h.set_field("scope.budget", '{"max_requests": 40, "max_minutes": 30}')
    # usage is harness-managed, so write the run start time straight to the case file.
    case = h.store.load_case()
    case.setdefault("usage", {})["started_at"] = _iso(datetime.now(UTC) - timedelta(minutes=5))
    h.store.save_case(case)
    case_id = str(case["id"])
    return h, case_id


# ---- run resolution ---------------------------------------------------------


def test_resolve_exact_id(tmp_path):
    h, case_id = _ready_case(tmp_path)
    _write_run(h, "run-20261222-aaaa", case_id=case_id, started_at=_iso(datetime.now(UTC)))
    assert resolve_run_id(h.store, "run-20261222-aaaa") == "run-20261222-aaaa"


def test_resolve_last_picks_newest(tmp_path):
    h, case_id = _ready_case(tmp_path)
    _write_run(h, "run-20261220-old0", case_id=case_id, started_at="2026-12-20T10:00:00+00:00")
    _write_run(h, "run-20261222-new0", case_id=case_id, started_at="2026-12-22T10:00:00+00:00")
    assert resolve_run_id(h.store, "last") == "run-20261222-new0"


def test_resolve_missing_run_errors(tmp_path):
    h, _ = _ready_case(tmp_path)
    with pytest.raises(HarnessError, match="no run"):
        resolve_run_id(h.store, "run-20261222-zzzz")


def test_resolve_last_with_no_runs_errors(tmp_path):
    h, _ = _ready_case(tmp_path)
    with pytest.raises(HarnessError, match="no recorded runs"):
        resolve_run_id(h.store, "last")


def test_run_case_id_returns_recorded_id(tmp_path):
    h, case_id = _ready_case(tmp_path)
    _write_run(h, "run-20261222-bbbb", case_id=case_id, started_at=_iso(datetime.now(UTC)))
    assert run_case_id(h.store, "run-20261222-bbbb") == case_id


# ---- the resume brief -------------------------------------------------------


def test_brief_includes_state_and_is_bounded(tmp_path):
    h, case_id = _ready_case(tmp_path)
    tool_results = [(f"tool_{i}", i % 2 == 0, f"output line {i} " + "x" * 80) for i in range(14)]
    _write_run(
        h,
        "run-20261222-cccc",
        case_id=case_id,
        started_at=_iso(datetime.now(UTC)),
        task="Find the IDOR on /account",
        final_text="Found an owner-check gap on GET /account.",
        tool_results=tool_results,
    )
    brief = build_resume_brief(h, "run-20261222-cccc")

    assert "Find the IDOR on /account" in brief  # original task
    assert "Found an owner-check gap" in brief  # last assistant message
    assert case_id in brief  # live case id surfaced
    assert "gotiq_status and gotiq_case first" in brief  # fixed instruction block
    assert "Minutes remaining" in brief  # budget surfaced
    assert "tool_13" in brief and "tool_0:" not in brief  # only the last 10 tool calls
    assert len(brief) <= BRIEF_HARD_CAP


def test_brief_truncates_when_over_the_cap(tmp_path):
    h, case_id = _ready_case(tmp_path)
    huge_usage = [{"call": i, "blob": "y" * 400} for i in range(60)]
    _write_run(
        h,
        "run-20261222-dddd",
        case_id=case_id,
        started_at=_iso(datetime.now(UTC)),
        usage=huge_usage,
    )
    brief = build_resume_brief(h, "run-20261222-dddd")
    assert len(brief) <= BRIEF_HARD_CAP
    assert brief.endswith("context budget]")


def test_brief_survives_missing_events_file(tmp_path):
    h, case_id = _ready_case(tmp_path)
    _write_run(
        h,
        "run-20261222-eeee",
        case_id=case_id,
        started_at=_iso(datetime.now(UTC)),
        write_events=False,
    )
    brief = build_resume_brief(h, "run-20261222-eeee")
    assert "events.jsonl missing or unreadable" in brief
    assert "Mapped the API" in brief  # falls back to run.json final_text


def test_brief_survives_corrupt_events_file(tmp_path):
    h, case_id = _ready_case(tmp_path)
    run_id = "run-20261222-ffff"
    _write_run(h, run_id, case_id=case_id, started_at=_iso(datetime.now(UTC)), write_events=False)
    events_path = h.store.run_path(run_id) / "events.jsonl"
    events_path.write_text(
        '{not valid json\n\n{"event": "tool_result", "name": "ok", "output": "fine"}\n',
        encoding="utf-8",
    )
    brief = build_resume_brief(h, run_id)  # must not raise
    assert "ok:" in brief and "fine" in brief


# ---- resume guards ----------------------------------------------------------


def test_ensure_resumable_passes_for_live_case(tmp_path):
    h, case_id = _ready_case(tmp_path)
    _write_run(h, "run-20261222-gggg", case_id=case_id, started_at=_iso(datetime.now(UTC)))
    assert ensure_resumable(h, "run-20261222-gggg") == case_id


def test_ensure_resumable_refuses_other_project_run(tmp_path):
    h, _ = _ready_case(tmp_path)
    _write_run(h, "run-20261222-hhhh", case_id="case-not-here", started_at=_iso(datetime.now(UTC)))
    with pytest.raises(HarnessError, match="not in this project"):
        ensure_resumable(h, "run-20261222-hhhh")


def test_ensure_resumable_refuses_closed_case(tmp_path):
    h, case_id = _ready_case(tmp_path)
    _write_run(h, "run-20261222-iiii", case_id=case_id, started_at=_iso(datetime.now(UTC)))
    h.close("Nothing left to test")
    with pytest.raises(HarnessError, match="closed"):
        ensure_resumable(h, "run-20261222-iiii")


def test_ensure_resumable_refuses_missing_run(tmp_path):
    h, _ = _ready_case(tmp_path)
    with pytest.raises(HarnessError, match="no run"):
        ensure_resumable(h, "run-20261222-nope")


# ---- remaining_minutes ------------------------------------------------------


def test_remaining_minutes_computes_value():
    started = _iso(datetime.now(UTC) - timedelta(minutes=10))
    case = {"scope": {"budget": {"max_minutes": 30}}, "usage": {"started_at": started}}
    left = remaining_minutes(case)
    assert left is not None
    assert 18.0 < left < 21.0


def test_remaining_minutes_none_without_budget():
    case = {
        "scope": {"budget": {"max_requests": 10}},
        "usage": {"started_at": _iso(datetime.now(UTC))},
    }
    assert remaining_minutes(case) is None


def test_remaining_minutes_none_without_start_time():
    case = {"scope": {"budget": {"max_minutes": 30}}, "usage": {"http_requests": 0}}
    assert remaining_minutes(case) is None


def test_remaining_minutes_can_be_spent():
    started = _iso(datetime.now(UTC) - timedelta(minutes=90))
    case = {"scope": {"budget": {"max_minutes": 30}}, "usage": {"started_at": started}}
    left = remaining_minutes(case)
    assert left is not None
    assert left <= 0
