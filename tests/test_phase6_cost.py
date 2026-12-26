"""Money cap, prices, fallback models and helper model (C-28)."""

from __future__ import annotations

import json

import pytest

import kaiken.providers as providers
from kaiken.costs import CostTracker, PriceBook, load_model_settings
from kaiken.errors import HarnessError, ProviderError
from kaiken.loop import run_loop
from kaiken.providers import (
    CostLimitReached,
    ModelTurn,
    Provider,
    ResilientProvider,
    RestTracker,
)
from kaiken.service import Harness


def _write_prices(root, models: dict) -> None:
    path = root / ".kaiken" / "prices.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"models": models}), encoding="utf-8")


def _ready_case(tmp_path) -> Harness:
    h = Harness(tmp_path)
    h.init(name="Shop")
    h.set_field("scope.authorization", "Self-owned range")
    h.set_field("scope.allow", json.dumps(["http://127.0.0.1:3000"]))
    h.set_field("scope.budget", json.dumps({"max_requests": 10}))
    h.set_field("scope.rules", json.dumps(["read-only only"]))
    return h


def test_price_book_and_cost_tracker(tmp_path):
    _write_prices(
        tmp_path,
        {"big": {"input_per_million": 10.0, "output_per_million": 20.0}},
    )
    _ready_case(tmp_path)
    book = PriceBook.load(str(tmp_path))
    assert book.price("big") is not None
    assert book.price("unknown-model") is None
    tracker = CostTracker(book, cap_usd=1.0)
    assert tracker.can_call("root", "big")[0] is True
    tracker.record("big", {"prompt_tokens": 10_000, "completion_tokens": 5_000})
    # 10k * $10/M + 5k * $20/M = 0.1 + 0.1 = 0.2
    assert tracker.spent_usd == pytest.approx(0.2)
    # helpers stop at 90 percent: 0.2 is below 0.9, add more to cross 0.9
    tracker.record("big", {"prompt_tokens": 35_000, "completion_tokens": 0})  # +0.35 -> 0.55
    assert tracker.can_call("helper", "big")[0] is True
    tracker.record("big", {"prompt_tokens": 40_000, "completion_tokens": 0})  # +0.40 -> 0.95
    allowed, reason = tracker.can_call("helper", "big")
    assert allowed is False and "90%" in reason
    # root may still call until the cap
    assert tracker.can_call("root", "big")[0] is True
    tracker.record("big", {"prompt_tokens": 5_000, "completion_tokens": 0})  # +0.05 -> 1.0
    assert tracker.can_call("root", "big")[0] is False
    summary = tracker.summary()
    assert summary["cap_usd"] == 1.0
    assert summary["spent_usd"] == pytest.approx(1.0)


def test_unknown_model_has_no_price_and_never_silently_exceeds(tmp_path):
    _ready_case(tmp_path)
    tracker = CostTracker(PriceBook.load(str(tmp_path)), cap_usd=1.0)
    allowed, reason = tracker.can_call("root", "mystery")
    assert allowed is False
    assert "no price" in reason and "mystery" in reason
    # Without a cap, unknown cost is recorded honestly.
    free = CostTracker(PriceBook.load(str(tmp_path)), cap_usd=None)
    free.record("mystery", {"prompt_tokens": 100, "completion_tokens": 50})
    summary = free.summary()
    assert summary["unknown_models"] == ["mystery"]
    assert summary["cost_known"] is False
    assert "unknown" in summary["note"].lower()


class ScriptedProvider(Provider):
    def __init__(self, model="big", *, cost=True, fail_times=0):
        super().__init__(model)
        self.turns = []
        self.cost = cost
        self.fail_times = fail_times
        self.calls = 0

    def first_turn(self, *, system, user, tools):
        self.calls += 1
        if self.fail_times > 0:
            self.fail_times -= 1
            raise ProviderError("model is down", retryable=True)
        if self.cost:
            self._check_cost()
            self._track_usage({"prompt_tokens": 100_000, "completion_tokens": 0})
        return ModelTurn(text="done")

    def next_turn(self, *, results, tools):
        return self.first_turn(system="", user="", tools=tools)

    def with_model(self, model):
        clone = ScriptedProvider(model, cost=self.cost)
        clone.alias = self.alias
        clone.cost_tracker = self.cost_tracker
        clone.cost_role = self.cost_role
        return clone

    def fork(self):
        clone = self.with_model(self.model)
        clone.cost_role = "helper"
        return clone


def test_loop_cap_stops_before_next_call_and_summary_is_honest(tmp_path):
    _write_prices(
        tmp_path,
        {"big": {"input_per_million": 10.0, "output_per_million": 0.0}},
    )
    h = _ready_case(tmp_path)
    provider = ScriptedProvider("big")
    result = run_loop(h, provider, "x", max_turns=10, max_cost=0.5)
    # Each call costs 100k * $10/M = $1.00, already over $0.5 after the first.
    assert result.stop_reason == "cost_budget"
    assert result.turns == 1
    summary = json.loads(
        (tmp_path / ".kaiken" / "runs" / result.run_id / "run.json").read_text(encoding="utf-8")
    )
    assert summary["status"] == "budget"
    assert summary["stop_reason"] == "cost_budget"
    assert summary["cost"]["cap_usd"] == 0.5
    assert summary["cost"]["spent_usd"] == pytest.approx(1.0)
    assert "cost budget" in result.final_text.lower()


def test_loop_refuses_cap_with_unknown_price_before_calls(tmp_path):
    h = _ready_case(tmp_path)
    provider = ScriptedProvider("mystery")
    with pytest.raises(HarnessError, match="no price"):
        run_loop(h, provider, "x", max_turns=2, max_cost=1.0)
    assert provider.calls == 0


def test_loop_refuses_cap_with_unknown_fallback_price_before_calls(tmp_path):
    _write_prices(
        tmp_path,
        {"big": {"input_per_million": 10.0, "output_per_million": 0.0}},
    )
    path = tmp_path / ".kaiken" / "models.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"fallbacks": ["mystery"]}), encoding="utf-8")
    h = _ready_case(tmp_path)
    provider = ScriptedProvider("big")
    with pytest.raises(HarnessError, match="no price"):
        run_loop(h, provider, "x", max_turns=2, max_cost=1.0)
    assert provider.calls == 0


def test_loop_without_cap_reports_unknown_cost(tmp_path):
    h = _ready_case(tmp_path)
    result = run_loop(h, ScriptedProvider("mystery"), "x", max_turns=2)
    summary = json.loads(
        (tmp_path / ".kaiken" / "runs" / result.run_id / "run.json").read_text(encoding="utf-8")
    )
    assert summary["cost"]["cost_known"] is False
    assert summary["cost"]["unknown_models"] == ["mystery"]


def test_helper_fork_stops_at_ninety_percent(tmp_path):
    _write_prices(
        tmp_path,
        {"big": {"input_per_million": 10.0, "output_per_million": 0.0}},
    )
    _ready_case(tmp_path)
    provider = ScriptedProvider("big")
    provider.cost_tracker = CostTracker(PriceBook.load(str(tmp_path)), cap_usd=1.0)
    provider.cost_tracker.record("big", {"prompt_tokens": 95_000, "completion_tokens": 0})
    helper = provider.fork()
    assert helper.cost_role == "helper"
    with pytest.raises(CostLimitReached, match="90%"):
        helper.first_turn(system="", user="", tools=[])
    # Root is still allowed below the full cap.
    assert provider.cost_tracker.can_call("root", "big")[0] is True


def test_failing_model_is_rested_and_next_model_used():
    clock = [0.0]
    rest = RestTracker(rest_seconds=300.0, clock=lambda: clock[0])
    bad = ScriptedProvider("bad", fail_times=5)
    good = ScriptedProvider("good")
    created = []

    def factory(model):
        created.append(model)
        if model == "bad":
            return bad
        return good

    routed = ResilientProvider(bad, fallback_models=["good"], rest=rest, factory=factory)
    turn = routed.first_turn(system="s", user="u", tools=[])
    assert turn.text == "done"
    assert routed.model == "good"
    assert rest.is_rested("bad")
    # While rested, the bad model is skipped.
    clock[0] = 10.0
    routed.next_turn(results=[], tools=[])
    assert bad.calls == 1
    assert good.calls == 2
    # After the rest time it is tried again.
    clock[0] = 301.0
    bad.fail_times = 0
    routed.next_turn(results=[], tools=[])
    assert routed.model == "bad" and bad.calls == 2


def test_model_settings_per_role_from_project_file(tmp_path):
    path = tmp_path / ".kaiken" / "models.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "root_model": "big",
                "helper_model": "small",
                "fallbacks": ["backup"],
                "rest_minutes": 3,
            }
        ),
        encoding="utf-8",
    )
    settings = load_model_settings(tmp_path)
    assert settings.helper_model == "small"
    assert settings.fallbacks == ["backup"]
    assert settings.rest_minutes == 3.0


def test_openai_provider_counts_usage_per_call(tmp_path, monkeypatch):
    _write_prices(
        tmp_path,
        {"gpt-price": {"input_per_million": 1.0, "output_per_million": 2.0}},
    )

    def reply(*_args, **_kwargs):
        return {
            "choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1_000_000, "completion_tokens": 500_000},
        }

    monkeypatch.setattr(providers, "_post_json", reply)
    tracker = CostTracker(PriceBook.load(str(tmp_path)), cap_usd=2.0)
    p = providers.OpenAIProvider("gpt-price", api_key="k")
    p.cost_tracker = tracker
    p.first_turn(system="s", user="u", tools=[])
    assert tracker.spent_usd == pytest.approx(2.0)
    with pytest.raises(CostLimitReached):
        p.next_turn(results=[], tools=[])
