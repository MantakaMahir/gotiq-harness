"""Tests for the pure context-compaction module."""

from __future__ import annotations

from typing import Any

import pytest

from kaiken.context import (
    COMPACTION_MARKER,
    DEFAULT_KEEP_RECENT_TURNS,
    DEFAULT_MAX_CONTEXT_CHARS,
    CompactionResult,
    approx_chars,
    compact_anthropic_messages,
    compact_openai_messages,
    load_compaction_settings,
)

FILLER = "x" * 400


def _openai_history(num_turns: int, filler: str = FILLER) -> list[dict[str, Any]]:
    """Build an OpenAI history: system + first user + num_turns tool-call turns."""

    messages: list[dict[str, Any]] = [
        {"role": "system", "content": "preamble " + filler},
        {"role": "user", "content": "first user question " + filler},
    ]
    for i in range(num_turns):
        call_id = f"call_{i}"
        messages.append(
            {
                "role": "assistant",
                "content": f"turn {i} {filler}",
                "tool_calls": [
                    {
                        "id": call_id,
                        "type": "function",
                        "function": {"name": "kaiken_status", "arguments": "{}"},
                    }
                ],
            }
        )
        messages.append(
            {"role": "tool", "tool_call_id": call_id, "content": f"result {i} {filler}"}
        )
    return messages


def _anthropic_history(num_turns: int, filler: str = FILLER) -> list[dict[str, Any]]:
    """Build an Anthropic history: first user + num_turns assistant/tool-result turns."""

    messages: list[dict[str, Any]] = [{"role": "user", "content": "first user question " + filler}]
    for i in range(num_turns):
        use_id = f"toolu_{i}"
        messages.append(
            {
                "role": "assistant",
                "content": [
                    {"type": "text", "text": f"turn {i} {filler}"},
                    {"type": "tool_use", "id": use_id, "name": "kaiken_status", "input": {}},
                ],
            }
        )
        messages.append(
            {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": use_id,
                        "content": f"result {i} {filler}",
                    }
                ],
            }
        )
    return messages


def _marker_count(content: Any) -> int:
    """Count the compaction note across string or Anthropic block-list content."""

    if isinstance(content, str):
        return content.count(COMPACTION_MARKER)
    if isinstance(content, list):
        return sum(
            str(b.get("text", "")).count(COMPACTION_MARKER)
            for b in content
            if isinstance(b, dict) and b.get("type") == "text"
        )
    return 0


# --- under / over threshold --------------------------------------------------


def test_under_threshold_returns_unchanged_and_none() -> None:
    messages = _openai_history(2)
    out, result = compact_openai_messages(
        messages, max_chars=DEFAULT_MAX_CONTEXT_CHARS, keep_recent_turns=6
    )
    assert result is None
    assert out is messages


def test_over_threshold_triggers_compaction() -> None:
    messages = _openai_history(20)
    before = approx_chars(messages)
    out, result = compact_openai_messages(messages, max_chars=1500, keep_recent_turns=6)
    assert isinstance(result, CompactionResult)
    assert result.chars_before == before
    assert result.chars_after <= before
    assert len(out) < len(messages)
    # input list is not mutated
    assert len(messages) == 2 + 20 * 2


def test_first_user_message_always_retained() -> None:
    messages = _openai_history(20)
    out, _ = compact_openai_messages(messages, max_chars=1500, keep_recent_turns=4)
    assert out[0]["role"] == "system"
    assert out[1]["role"] == "user"
    assert out[1]["content"].startswith("first user question")


# --- compaction note ---------------------------------------------------------


def test_compaction_note_added_once() -> None:
    messages = _openai_history(20)
    out, _ = compact_openai_messages(messages, max_chars=1500, keep_recent_turns=4)
    assert out[1]["content"].count(COMPACTION_MARKER) == 1


def test_compaction_note_idempotent_on_second_pass() -> None:
    messages = _openai_history(20)
    out1, _ = compact_openai_messages(messages, max_chars=1500, keep_recent_turns=4)
    # Feed the already-compacted (and still over-limit) history back in.
    big = _openai_history(20)
    out1_big = [out1[0], out1[1], *big[2:]]
    out2, _ = compact_openai_messages(out1_big, max_chars=1500, keep_recent_turns=4)
    assert out2[1]["content"].count(COMPACTION_MARKER) == 1


def test_block_content_first_message_gets_single_note() -> None:
    messages = _anthropic_history(20)
    # First user message uses Anthropic block-list content, not a plain string.
    messages[0] = {"role": "user", "content": [{"type": "text", "text": messages[0]["content"]}]}
    out, result = compact_anthropic_messages(messages, max_chars=1800, keep_recent_turns=4)
    assert result is not None
    assert isinstance(out[0]["content"], list)
    assert _marker_count(out[0]["content"]) == 1


def test_block_content_note_idempotent_on_second_pass() -> None:
    messages = _anthropic_history(20)
    messages[0] = {"role": "user", "content": [{"type": "text", "text": messages[0]["content"]}]}
    out1, _ = compact_anthropic_messages(messages, max_chars=1800, keep_recent_turns=4)
    # Feed a still-oversized history that reuses the already-noted first message.
    big = _anthropic_history(20)
    out1_big = [out1[0], *big[1:]]
    out2, _ = compact_anthropic_messages(out1_big, max_chars=1800, keep_recent_turns=4)
    assert _marker_count(out2[0]["content"]) == 1


# --- group selection ---------------------------------------------------------


def test_newest_group_retained_even_if_oversized() -> None:
    # Single huge newest turn, far above the budget.
    huge = "y" * 5000
    messages = _openai_history(1, filler=huge)
    out, result = compact_openai_messages(messages, max_chars=1000, keep_recent_turns=6)
    assert result is not None
    # preamble (system + user) plus the one newest group (assistant + tool)
    assert any(m.get("role") == "assistant" for m in out)
    assert any(m.get("role") == "tool" for m in out)
    assert result.chars_after > 1000  # kept despite exceeding the budget


def test_multiple_oldest_groups_dropped_in_order() -> None:
    messages = _openai_history(20)
    out, _ = compact_openai_messages(messages, max_chars=2000, keep_recent_turns=10)
    kept_turn_labels = [m["content"].split()[1] for m in out if m.get("role") == "assistant"]
    # The kept assistant turns must be a contiguous newest suffix (ascending).
    kept_ints = [int(x) for x in kept_turn_labels]
    assert kept_ints == sorted(kept_ints)
    assert kept_ints[-1] == 19  # newest is always present
    assert kept_ints[0] > 0  # at least the oldest few turns were dropped


def test_keep_recent_turns_caps_kept_groups() -> None:
    messages = _openai_history(30)
    # Over the budget, and keep_recent_turns caps how many groups survive.
    out, result = compact_openai_messages(messages, max_chars=5000, keep_recent_turns=3)
    assert result is not None
    assistant_turns = [m for m in out if m.get("role") == "assistant"]
    assert len(assistant_turns) <= 3


def test_trailing_user_prompt_does_not_consume_keep_slot() -> None:
    # History ends with a plain user prompt (a new instruction, not a tool result).
    messages = _openai_history(20)
    messages.append({"role": "user", "content": "new instruction " + FILLER})
    out, result = compact_openai_messages(messages, max_chars=9000, keep_recent_turns=3)
    assert result is not None
    # The trailing prompt is kept, at the end.
    assert out[-1]["role"] == "user"
    assert out[-1]["content"].startswith("new instruction")
    # Three real assistant turns survive: the trailing prompt did not steal a slot,
    # and the newest assistant/tool group (turn 19) is retained, not displaced.
    kept = [int(m["content"].split()[1]) for m in out if m.get("role") == "assistant"]
    assert kept == [17, 18, 19]
    # Its tool result stays paired with it.
    assert any(m.get("role") == "tool" for m in out)


def test_stats_count_turn_groups_not_messages() -> None:
    messages = _openai_history(20)  # 20 assistant turns across 42 messages
    out, result = compact_openai_messages(messages, max_chars=8000, keep_recent_turns=4)
    assert result is not None
    # turns_before counts assistant turn groups, not raw messages.
    assert result.turns_before == 20
    assert result.turns_before != len(messages)
    kept_assistants = sum(1 for m in out if m.get("role") == "assistant")
    assert result.turns_after == kept_assistants
    assert result.turns_after <= 4


# --- pairing is never orphaned ----------------------------------------------


def test_openai_tool_pairing_never_orphaned() -> None:
    messages = _openai_history(20)
    out, _ = compact_openai_messages(messages, max_chars=1800, keep_recent_turns=6)
    assistant_call_ids = set()
    for m in out:
        for call in m.get("tool_calls", []) or []:
            assistant_call_ids.add(call["id"])
    tool_result_ids = {m["tool_call_id"] for m in out if m.get("role") == "tool"}
    # Every assistant tool-call id has its tool message, and vice versa.
    assert assistant_call_ids == tool_result_ids


def test_anthropic_tool_pairing_never_orphaned() -> None:
    messages = _anthropic_history(20)
    out, result = compact_anthropic_messages(messages, max_chars=1800, keep_recent_turns=6)
    assert result is not None
    use_ids = set()
    for m in out:
        if m.get("role") == "assistant" and isinstance(m.get("content"), list):
            for item in m["content"]:
                if item.get("type") == "tool_use":
                    use_ids.add(item["id"])
    result_ids = set()
    for m in out:
        if m.get("role") == "user" and isinstance(m.get("content"), list):
            for item in m["content"]:
                if item.get("type") == "tool_result":
                    result_ids.add(item["tool_use_id"])
    assert use_ids == result_ids
    # First user (plain string content) carries the note exactly once.
    assert out[0]["role"] == "user"
    assert isinstance(out[0]["content"], str)
    assert out[0]["content"].count(COMPACTION_MARKER) == 1


# --- settings resolution -----------------------------------------------------


def test_load_settings_defaults() -> None:
    assert load_compaction_settings() == (
        DEFAULT_MAX_CONTEXT_CHARS,
        DEFAULT_KEEP_RECENT_TURNS,
    )


def test_env_override_valid(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KAIKEN_MAX_CONTEXT_CHARS", "50000")
    monkeypatch.setenv("KAIKEN_KEEP_RECENT_TURNS", "3")
    assert load_compaction_settings() == (50000, 3)


def test_explicit_argument_overrides_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KAIKEN_MAX_CONTEXT_CHARS", "50000")
    # Explicit non-None argument wins over the env var.
    assert load_compaction_settings(max_chars=12000)[0] == 12000


@pytest.mark.parametrize("bad", ["not-an-int", "999", "0", "-5"])
def test_env_max_chars_invalid_raises(monkeypatch: pytest.MonkeyPatch, bad: str) -> None:
    monkeypatch.setenv("KAIKEN_MAX_CONTEXT_CHARS", bad)
    with pytest.raises(ValueError, match="KAIKEN_MAX_CONTEXT_CHARS"):
        load_compaction_settings()


@pytest.mark.parametrize("bad", ["not-an-int", "0", "-1"])
def test_env_keep_recent_invalid_raises(monkeypatch: pytest.MonkeyPatch, bad: str) -> None:
    monkeypatch.setenv("KAIKEN_KEEP_RECENT_TURNS", bad)
    with pytest.raises(ValueError, match="KAIKEN_KEEP_RECENT_TURNS"):
        load_compaction_settings()


def test_explicit_invalid_argument_raises() -> None:
    with pytest.raises(ValueError, match="KAIKEN_MAX_CONTEXT_CHARS"):
        load_compaction_settings(max_chars=10)
    with pytest.raises(ValueError, match="KAIKEN_KEEP_RECENT_TURNS"):
        load_compaction_settings(keep_recent=0)


@pytest.mark.parametrize("blank", ["", "   "])
def test_env_blank_max_chars_raises(monkeypatch: pytest.MonkeyPatch, blank: str) -> None:
    # A present-but-blank env override must fail fast, not silently use the default.
    monkeypatch.setenv("KAIKEN_MAX_CONTEXT_CHARS", blank)
    with pytest.raises(ValueError, match="KAIKEN_MAX_CONTEXT_CHARS"):
        load_compaction_settings()


def test_env_unset_with_none_args_returns_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    # Unset env plus None args returns the defaults (loop.py relies on this).
    monkeypatch.delenv("KAIKEN_MAX_CONTEXT_CHARS", raising=False)
    monkeypatch.delenv("KAIKEN_KEEP_RECENT_TURNS", raising=False)
    assert load_compaction_settings(None, None) == (
        DEFAULT_MAX_CONTEXT_CHARS,
        DEFAULT_KEEP_RECENT_TURNS,
    )


# --- approx_chars sanity -----------------------------------------------------


def test_approx_chars_monotonic() -> None:
    small = _openai_history(2)
    big = _openai_history(10)
    assert approx_chars(big) > approx_chars(small)
    assert approx_chars([]) < approx_chars(small)


# --- defensive / short input -------------------------------------------------


def test_empty_and_preamble_only_inputs_do_not_raise() -> None:
    assert compact_openai_messages([], max_chars=10, keep_recent_turns=6) == ([], None)
    preamble_only = [
        {"role": "system", "content": "s" * 5000},
        {"role": "user", "content": "u" * 5000},
    ]
    out, result = compact_openai_messages(preamble_only, max_chars=1000, keep_recent_turns=6)
    # Over the limit but nothing droppable: returned unchanged.
    assert out is preamble_only
    assert result is None
