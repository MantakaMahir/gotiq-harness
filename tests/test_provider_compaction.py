"""Provider-level compaction: both providers compact history before a request
and expose the stats to the loop. No network: _post_json is monkeypatched."""

from __future__ import annotations

import kaiken.providers as providers
from kaiken.providers import AnthropicProvider, OpenAIProvider


def _anthropic_reply(*_args, **_kwargs):
    return {
        "content": [{"type": "text", "text": "ok"}],
        "stop_reason": "end_turn",
        "usage": {},
    }


def _openai_reply(*_args, **_kwargs):
    return {
        "choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
        "usage": {},
    }


def _anthropic_history(groups: int) -> list[dict]:
    messages: list[dict] = [{"role": "user", "content": "first user " + "x" * 300}]
    for i in range(groups):
        messages.append(
            {
                "role": "assistant",
                "content": [{"type": "tool_use", "id": f"t{i}", "name": "a", "input": {}}],
            }
        )
        messages.append(
            {
                "role": "user",
                "content": [{"type": "tool_result", "tool_use_id": f"t{i}", "content": "r" * 300}],
            }
        )
    return messages


def _openai_history(groups: int) -> list[dict]:
    messages: list[dict] = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "first user " + "x" * 300},
    ]
    for i in range(groups):
        messages.append(
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": f"c{i}",
                        "type": "function",
                        "function": {"name": "a", "arguments": "{}"},
                    }
                ],
            }
        )
        messages.append({"role": "tool", "tool_call_id": f"c{i}", "content": "r" * 300})
    return messages


def test_anthropic_complete_compacts_over_limit_and_emits_stats(monkeypatch):
    monkeypatch.setattr(providers, "_post_json", _anthropic_reply)
    p = AnthropicProvider("claude-test", api_key="k")
    p.max_context_chars = 800
    p.keep_recent_turns = 2
    p.messages = _anthropic_history(8)
    before = len(p.messages)
    p._complete([])
    events = p.take_compaction_events()
    assert len(events) == 1
    stats = events[0]
    assert stats["turns_before"] >= stats["turns_after"]
    assert stats["chars_after"] <= stats["chars_before"]
    # The first user message survived and carries the compaction note once.
    first = p.messages[0]
    assert first["role"] == "user"
    assert "compacted" in first["content"]
    # Compaction dropped messages (plus the one assistant reply _complete appends).
    assert len(p.messages) < before + 1
    # Draining clears the queue.
    assert p.take_compaction_events() == []


def test_openai_complete_compacts_over_limit_and_emits_stats(monkeypatch):
    monkeypatch.setattr(providers, "_post_json", _openai_reply)
    p = OpenAIProvider("gpt-test", api_key="k")
    p.max_context_chars = 800
    p.keep_recent_turns = 2
    p.messages = _openai_history(8)
    p._complete([])
    events = p.take_compaction_events()
    assert len(events) == 1
    # System preamble and first user message both survive.
    assert p.messages[0]["role"] == "system"
    assert p.messages[1]["role"] == "user"
    assert "compacted" in p.messages[1]["content"]


def test_no_compaction_under_the_limit(monkeypatch):
    monkeypatch.setattr(providers, "_post_json", _anthropic_reply)
    p = AnthropicProvider("claude-test", api_key="k")
    # Default large limit: a short history is left alone.
    p.messages = _anthropic_history(1)
    p._complete([])
    assert p.take_compaction_events() == []
