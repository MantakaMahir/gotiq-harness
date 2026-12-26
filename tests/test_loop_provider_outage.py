"""Loop-level wait-and-retry for a transient provider outage.

providers.py retries each request and ResilientProvider falls back across models.
On top of that, run_loop waits out a short outage with bounded backoff so an
unattended run survives it, and gives up cleanly (summary saved, resumable) after
the cap or once a budget would be broken.
"""

from __future__ import annotations

import json

from kaiken.errors import ProviderError
from kaiken.loop import PROVIDER_RETRY_ATTEMPTS, run_loop
from kaiken.providers import ModelTurn, Provider, ToolResult
from kaiken.service import Harness


class FlakyProvider(Provider):
    """Raises ProviderError on the first ``fail_times`` calls, then answers plainly."""

    def __init__(self, fail_times: int) -> None:
        super().__init__("flaky")
        self.fail_times = fail_times
        self.attempts = 0

    def first_turn(self, *, system, user, tools) -> ModelTurn:
        self.attempts += 1
        if self.attempts <= self.fail_times:
            raise ProviderError("temporary upstream 503")
        return ModelTurn(text="done", tool_calls=[])

    def next_turn(self, *, results: list[ToolResult], tools) -> ModelTurn:
        return ModelTurn(text="done", tool_calls=[])


class FakeClock:
    """A monotonic clock that only advances when the loop sleeps."""

    def __init__(self, start: float = 1000.0) -> None:
        self.t = start

    def monotonic(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.t += seconds


def _read_events(tmp_path, run_id):
    path = tmp_path / ".kaiken" / "runs" / run_id / "events.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def _read_summary(tmp_path, run_id):
    return json.loads(
        (tmp_path / ".kaiken" / "runs" / run_id / "run.json").read_text(encoding="utf-8")
    )


def test_provider_outage_retries_then_recovers(tmp_path, monkeypatch):
    sleeps: list[float] = []
    monkeypatch.setattr("kaiken.loop.time.sleep", lambda s: sleeps.append(s))
    provider = FlakyProvider(fail_times=2)
    h = Harness(tmp_path)
    h.init()

    result = run_loop(h, provider, "survive a short outage", max_turns=5)

    # The run completed instead of dying on the transient error.
    assert result.incomplete is False
    assert _read_summary(tmp_path, result.run_id)["status"] == "final"
    assert provider.attempts == 3  # two failures, then success
    events = _read_events(tmp_path, result.run_id)
    retries = [e for e in events if e["event"] == "provider_retry"]
    assert [e["attempt"] for e in retries] == [1, 2]
    assert len(sleeps) == 2
    # Backoff grows and is capped.
    assert sleeps[0] < sleeps[1]
    assert not any(e["event"] == "provider_unavailable" for e in events)


def test_provider_outage_gives_up_cleanly_after_cap(tmp_path, monkeypatch):
    sleeps: list[float] = []
    monkeypatch.setattr("kaiken.loop.time.sleep", lambda s: sleeps.append(s))
    provider = FlakyProvider(fail_times=10_000)  # never recovers
    h = Harness(tmp_path)
    h.init()

    # No exception escapes: the run gives up gracefully.
    result = run_loop(h, provider, "outage that never ends", max_turns=5)

    assert result.stop_reason == "provider_unavailable"
    assert result.incomplete is True  # resumable
    assert "provider" in result.final_text.lower()
    # Bounded: exactly the cap of waits, no more.
    assert len(sleeps) == PROVIDER_RETRY_ATTEMPTS
    assert provider.attempts == PROVIDER_RETRY_ATTEMPTS + 1
    # The case is left open so the run can be resumed.
    assert h.case().get("status") != "closed"
    # The summary is saved with the give-up status and a logged event.
    summary = _read_summary(tmp_path, result.run_id)
    assert summary["status"] == "provider_unavailable"
    events = _read_events(tmp_path, result.run_id)
    assert any(e["event"] == "provider_unavailable" for e in events)
    assert events[-1]["event"] == "run_finished"


def test_provider_retry_respects_time_budget(tmp_path, monkeypatch):
    clock = FakeClock(start=1000.0)
    monkeypatch.setattr("kaiken.loop.time.monotonic", clock.monotonic)
    monkeypatch.setattr("kaiken.loop.time.sleep", clock.sleep)
    provider = FlakyProvider(fail_times=10_000)
    h = Harness(tmp_path)
    h.init()

    # 30-second budget: backoff (10s, then 20s) reaches the deadline before the
    # retry cap, so the loop gives up early without ever sleeping past the budget.
    deadline = 1000.0 + 0.5 * 60
    result = run_loop(h, provider, "outage under a tight budget", max_minutes=0.5, max_turns=5)

    assert result.stop_reason == "provider_unavailable"
    assert result.incomplete is True
    assert clock.t <= deadline  # never waited past the time budget
    # Fewer waits than the cap, because the budget cut the retries short.
    assert provider.attempts - 1 < PROVIDER_RETRY_ATTEMPTS
