"""Wall-clock budget stop, compaction draining and run-summary metric fields."""

from __future__ import annotations

import json
from itertools import count

from kaiken.loop import run_loop
from kaiken.providers import ModelTurn, Provider, ToolCall, ToolResult
from kaiken.service import Harness


class LoopingProvider(Provider):
    """Always asks for one tool call, so only a budget or turn cap ends the run."""

    def __init__(self, compaction_on_first: bool = False) -> None:
        super().__init__("scripted-budget")
        self._ids = count(1)
        self._compaction_on_first = compaction_on_first

    def _turn(self) -> ModelTurn:
        return ModelTurn(
            tool_calls=[ToolCall(id=f"c{next(self._ids)}", name="kaiken_status", arguments={})]
        )

    def first_turn(self, *, system, user, tools) -> ModelTurn:
        if self._compaction_on_first:
            self.compaction_events.append(
                {"turns_before": 20, "turns_after": 8, "chars_before": 9000, "chars_after": 3000}
            )
        return self._turn()

    def next_turn(self, *, results: list[ToolResult], tools) -> ModelTurn:
        return self._turn()


class Clock:
    def __init__(self, start: float = 1000.0, step: float = 25.0) -> None:
        self.t = start
        self.step = step

    def __call__(self) -> float:
        value = self.t
        self.t += self.step
        return value


def _read_summary(tmp_path, run_id):
    return json.loads(
        (tmp_path / ".kaiken" / "runs" / run_id / "run.json").read_text(encoding="utf-8")
    )


def test_run_loop_stops_at_time_budget(tmp_path, monkeypatch):
    monkeypatch.setattr("kaiken.loop.time.monotonic", Clock(start=1000.0, step=25.0))
    h = Harness(tmp_path)
    h.init()
    result = run_loop(
        h, LoopingProvider(), "Work until the clock runs out", max_minutes=1, max_turns=50
    )

    assert result.incomplete is True
    assert result.stop_reason == "time_budget"
    assert "[stopped at the 1-minute budget]" in result.final_text
    # The case is left open, not closed.
    assert h.case().get("status") != "closed"

    summary = _read_summary(tmp_path, result.run_id)
    assert summary["status"] == "budget"
    assert summary["stop_reason"] == "time_budget"
    assert summary["budget"] == {"max_turns": 50, "max_minutes": 1, "stopped": True}
    assert "duration_seconds" in summary
    assert summary["findings_proven"] == 0
    assert "requests_used" in summary
    assert summary["provider"] == "LoopingProvider"


def test_run_loop_records_compaction_totals(tmp_path):
    h = Harness(tmp_path)
    h.init()
    result = run_loop(h, LoopingProvider(compaction_on_first=True), "x", max_turns=1)

    summary = _read_summary(tmp_path, result.run_id)
    assert summary["compaction"]["count"] == 1
    assert summary["compaction"]["turns_dropped"] == 12
    events = (
        (tmp_path / ".kaiken" / "runs" / result.run_id / "events.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    )
    kinds = [json.loads(line).get("event") for line in events]
    assert "context_compacted" in kinds


def test_run_summary_has_metric_fields_on_a_clean_run(tmp_path):
    h = Harness(tmp_path)
    h.init()
    provider = LoopingProvider()
    result = run_loop(h, provider, "x", max_turns=2)
    summary = _read_summary(tmp_path, result.run_id)
    for field in ("duration_seconds", "findings_proven", "requests_used", "provider"):
        assert field in summary


def test_run_loop_rejects_bad_minutes_and_interval(tmp_path):
    import pytest

    from kaiken.errors import HarnessError

    h = Harness(tmp_path)
    h.init()
    with pytest.raises(HarnessError):
        run_loop(h, LoopingProvider(), "x", max_minutes=0)
    with pytest.raises(HarnessError):
        run_loop(h, LoopingProvider(), "x", min_interval_ms=-5)
