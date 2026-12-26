"""Resuming a recorded run: id resolution, the resume brief, budget and guards."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from kaiken.errors import HarnessError
from kaiken.resume import (
    BRIEF_HARD_CAP,
    build_resume_brief,
    ensure_resumable,
    remaining_minutes,
    resolve_run_id,
    run_case_id,
)
from kaiken.service import Harness


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="seconds")


def _write_run(
    harness: Harness,
    run_id: str,
    *,
    case_id: str,
    started_at: str,
    provider: str = "",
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
    """Create .kaiken/runs/<run_id>/ with a run.json and (optionally) events.jsonl."""
    store = harness.store
    summary: dict[str, Any] = {
        "id": run_id,
        "case_id": case_id,
        "task": task,
        "model": "scripted-test",
        "provider": provider,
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
        ("kaiken_status", False, "Stage 2/8: Map the system")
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


def test_resolve_last_prefers_newest_even_if_unreadable(tmp_path):
    h, case_id = _ready_case(tmp_path)
    # Older run with a complete, readable summary.
    _write_run(h, "run-20261220-aaaa", case_id=case_id, started_at="2026-12-20T10:00:00+00:00")
    # Newer run: the folder exists but its summary is corrupt (interrupted recording).
    newer = "run-20261222-zzzz"
    run_dir = h.store.run_path(newer)
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "run.json").write_text("{not valid json", encoding="utf-8")

    resolved = resolve_run_id(h.store, "last")
    assert resolved == newer  # newest wins, never the older readable run
    with pytest.raises(HarnessError):
        run_case_id(h.store, resolved)  # the unreadable summary is reported downstream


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
    assert "kaiken_status and kaiken_case first" in brief  # fixed instruction block
    assert "Minutes remaining" in brief  # budget surfaced
    assert "tool_13" in brief and "tool_0:" not in brief  # only the last 10 tool calls
    assert len(brief) <= BRIEF_HARD_CAP


def test_brief_renders_model_and_provider_independently(tmp_path):
    h, case_id = _ready_case(tmp_path)
    _write_run(
        h,
        "run-20261222-prov",
        case_id=case_id,
        started_at=_iso(datetime.now(UTC)),
        provider="openai",
    )
    brief = build_resume_brief(h, "run-20261222-prov")
    assert "- Model: scripted-test" in brief
    assert "- Provider: openai" in brief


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
    assert "truncated to stay within the context budget" in brief  # verbose body trimmed
    # The mandatory tail survives truncation and still closes the brief.
    assert brief.rstrip().endswith("Scope and approvals belong to the user.")


def test_brief_keeps_budget_and_closing_when_body_is_huge(tmp_path):
    h, case_id = _ready_case(tmp_path)
    blob = "z" * 60_000
    _write_run(
        h,
        "run-20261222-huge",
        case_id=case_id,
        started_at=_iso(datetime.now(UTC)),
        task=blob,
        final_text=blob,
        usage=[{"blob": blob}],
    )
    brief = build_resume_brief(h, "run-20261222-huge")
    assert len(brief) <= BRIEF_HARD_CAP
    assert "Minutes remaining" in brief  # live budget line is kept
    assert "kaiken_status and kaiken_case first" in brief  # closing instructions are kept
    assert brief.rstrip().endswith("Scope and approvals belong to the user.")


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


def test_ensure_resumable_targets_runs_case_without_switching_active(tmp_path):
    # Resuming a run that belongs to a non-active case must not switch the active
    # case; the run's own case is pinned separately by the caller.
    h, case_a = _ready_case(tmp_path)
    case_b = str(h.new_case(title="Second", track="engineer", mode="guided")["id"])
    _write_run(h, "run-20261222-bbbb", case_id=case_b, started_at=_iso(datetime.now(UTC)))
    h.use_case(case_a)
    assert h.case()["id"] == case_a

    assert ensure_resumable(h, "run-20261222-bbbb") == case_b  # targets the run's case
    assert h.case()["id"] == case_a  # the active case is unchanged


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


def test_remaining_minutes_sub_minute_is_kept_as_float():
    # A budget with under a minute left must survive as a positive float, never
    # truncate to zero (which run_loop would reject as "must be positive").
    now = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
    started = (now - timedelta(seconds=90)).isoformat()  # 1.5 min elapsed of 2
    case = {"scope": {"budget": {"max_minutes": 2}}, "usage": {"started_at": started}}
    left = remaining_minutes(case, now=now)
    assert left is not None
    assert 0 < left < 1


def test_remaining_minutes_raises_without_start_time():
    # A configured budget with no start fails closed, so resume cannot bypass it.
    case = {"scope": {"budget": {"max_minutes": 30}}, "usage": {"http_requests": 0}}
    with pytest.raises(HarnessError, match="start time"):
        remaining_minutes(case)


def test_remaining_minutes_can_be_spent():
    started = _iso(datetime.now(UTC) - timedelta(minutes=90))
    case = {"scope": {"budget": {"max_minutes": 30}}, "usage": {"started_at": started}}
    left = remaining_minutes(case)
    assert left is not None
    assert left <= 0


def test_remaining_minutes_rejects_malformed_start():
    now = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
    case = {"scope": {"budget": {"max_minutes": 30}}, "usage": {"started_at": "not-a-timestamp"}}
    with pytest.raises(HarnessError, match="start time"):
        remaining_minutes(case, now=now)


def test_remaining_minutes_rejects_future_start():
    now = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
    started = (now + timedelta(minutes=10)).isoformat()
    case = {"scope": {"budget": {"max_minutes": 30}}, "usage": {"started_at": started}}
    with pytest.raises(HarnessError, match="future"):
        remaining_minutes(case, now=now)


def test_remaining_minutes_rejects_non_finite_or_negative_limit():
    now = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
    started = (now - timedelta(minutes=5)).isoformat()
    for bad in (float("inf"), float("nan"), -30, 0):
        case = {"scope": {"budget": {"max_minutes": bad}}, "usage": {"started_at": started}}
        with pytest.raises(HarnessError, match="not a positive number"):
            remaining_minutes(case, now=now)
