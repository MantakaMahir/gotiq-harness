"""Hand-over note built from the case when history is compacted (C-27)."""

from __future__ import annotations

import json
from typing import Any

import kaiken.providers as providers
from kaiken.context import (
    build_handover_note,
    compact_openai_messages,
    merge_summary,
)
from kaiken.providers import OpenAIProvider
from kaiken.service import Harness


def _case(tmp_path) -> dict[str, Any]:
    h = Harness(tmp_path)
    h.init(name="Shop")
    h.set_field("scope.authorization", "Self-owned test range")
    h.set_field("scope.allow", json.dumps(["http://127.0.0.1:3000"]))
    h.set_field("scope.budget", json.dumps({"max_requests": 10}))
    h.set_field("scope.rules", json.dumps(["read-only only"]))
    return h.case()


def test_handover_note_has_exact_sections(tmp_path):
    case = _case(tmp_path)
    case["stage"] = "prove"
    case["usage"]["http_requests"] = 4
    case["hypotheses"] = [
        {
            "id": "H-1",
            "title": "IDOR on orders",
            "status": "proven",
            "risk": "read_only",
            "proof": "User 2 reads user 1's order.",
            "evidence_ids": ["E-1", "E-2"],
        },
        {
            "id": "H-2",
            "title": "Missing auth on admin",
            "status": "open",
            "risk": "read_only",
            "target": "GET /api/admin",
        },
    ]
    case["evidence"] = [{"id": "E-1"}, {"id": "E-2"}]
    note = build_handover_note(case)
    assert "built from the case file by code" in note
    assert "Target:" in note and "http://127.0.0.1:3000" in note
    assert "Progress: stage prove" in note
    assert "Proven hypotheses:" in note
    assert "H-1" in note and "User 2 reads user 1's order." in note
    assert "evidence: E-1, E-2" in note
    assert "Unproven hypotheses:" in note
    assert "H-2 [open]" in note and "GET /api/admin" in note
    assert "Key evidence ids: E-1, E-2" in note
    assert "Requests: 4 used of 10, 6 left" in note


def test_handover_note_redacts_secrets(tmp_path):
    case = _case(tmp_path)
    case["report"] = {"summary": "token sk-1234567890abcdefghijklmnop leaked"}
    note = build_handover_note(case)
    assert "sk-1234567890abcdefghijklmnop" not in note
    assert "[masked" in note or "[redacted" in note


def test_merge_summary_appends_only_model_additions_and_masks():
    note = "hand-over note body"
    merged = merge_summary(note, "Something the case does not hold, key sk-1234567890abcdefghijkl")
    assert merged.startswith(note)
    assert "not checked against the case file" in merged
    assert "Something the case does not hold" in merged
    assert "sk-1234567890abcdefghijkl" not in merged
    assert merge_summary(note, "   ") == note


def test_compaction_attaches_handover_note():
    messages = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "first " + "x" * 400},
    ]
    for i in range(6):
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
        messages.append({"role": "tool", "tool_call_id": f"c{i}", "content": "r" * 400})
    compacted, result = compact_openai_messages(
        messages, max_chars=1500, keep_recent_turns=2, handover_note="HANDOVER: stage prove"
    )
    assert result is not None
    assert "HANDOVER: stage prove" in compacted[1]["content"]
    assert "older context was compacted" in compacted[1]["content"]
    # Default behavior unchanged when no note is passed.
    plain, _ = compact_openai_messages(messages, max_chars=1500, keep_recent_turns=2)
    assert "HANDOVER" not in plain[1]["content"]


def test_provider_compaction_uses_case_note_and_summarizer(monkeypatch):
    def reply(*_args, **_kwargs):
        return {
            "choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
            "usage": {},
        }

    monkeypatch.setattr(providers, "_post_json", reply)
    p = OpenAIProvider("gpt-test", api_key="k")
    p.max_context_chars = 800
    p.keep_recent_turns = 1
    p.compaction_note = lambda: "CASE NOTE: stage prove, requests left 6"
    p.summarizer = lambda note: "MODEL EXTRA: tried /api/admin; key sk-1234567890abcdefghijkl"
    p.messages = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "first " + "x" * 300},
    ]
    for i in range(8):
        p.messages.append(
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
        p.messages.append({"role": "tool", "tool_call_id": f"c{i}", "content": "r" * 300})
    p._complete([])
    events = p.take_compaction_events()
    assert events
    first_user = p.messages[1]["content"]
    assert "CASE NOTE: stage prove, requests left 6" in first_user
    assert "MODEL EXTRA: tried /api/admin" in first_user
    assert "sk-1234567890abcdefghijkl" not in first_user
