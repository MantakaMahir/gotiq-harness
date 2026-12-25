"""Context-window compaction for Gotiq's own loop.

Long agent runs grow a provider message history that eventually overflows the
model's context window. These are pure functions that fit that history under a
character budget: they keep the preamble (system prompt and first user message),
shorten old tool results first so every turn can stay, and only drop the oldest
whole turn-groups when shortening is not enough. A single note on the first user
message says earlier tool results were shortened. The case file, not the chat
history, is the source of truth; after each trim the provider adds a fresh case
brief.

Standard library only. No network, no file writes, no mutation of the input: a
new message list is always returned and the input is left untouched.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

DEFAULT_MAX_CONTEXT_CHARS = 160_000
DEFAULT_KEEP_RECENT_TURNS = 6

MAX_CONTEXT_CHARS_ENV = "GOTIQ_MAX_CONTEXT_CHARS"
KEEP_RECENT_TURNS_ENV = "GOTIQ_KEEP_RECENT_TURNS"

MIN_MAX_CONTEXT_CHARS = 1000
MIN_KEEP_RECENT_TURNS = 1

COMPACTION_MARKER = (
    "[gotiq: older context was compacted; old tool results were shortened to fit the "
    "context window. The case file is the source of truth; call gotiq_status and "
    "gotiq_case to refresh state.]"
)
SHORT_TOOL_RESULT_CHARS = 300
SHORTENED_TOOL_NOTE = (
    "\n[old tool result shortened to fit the context window; full output is in the run transcript]"
)


@dataclass
class CompactionResult:
    """What one compaction pass changed, for logging and tests."""

    turns_before: int
    turns_after: int
    chars_before: int
    chars_after: int


def approx_chars(messages: list[dict[str, Any]]) -> int:
    """Estimate the size of a provider message list.

    The estimate is the length of the JSON serialization of the list. It is an
    approximation of token pressure, not an exact token count, but it is stable
    and cheap and tracks real payload size closely enough to budget against.
    """

    return len(json.dumps(messages, ensure_ascii=False, default=str))


def load_compaction_settings(
    max_chars: int | None = None,
    keep_recent: int | None = None,
) -> tuple[int, int]:
    """Resolve the two compaction settings from arguments or the environment.

    A ``None`` argument falls back to the matching env var, then to the default
    constant. A non-``None`` argument is used as given. Either way the value is
    validated: ``GOTIQ_MAX_CONTEXT_CHARS`` must be an integer >= 1000 and
    ``GOTIQ_KEEP_RECENT_TURNS`` an integer >= 1. An invalid value raises a
    ``ValueError`` naming the setting and its rule.
    """

    resolved_max = _resolve_int(
        MAX_CONTEXT_CHARS_ENV, max_chars, DEFAULT_MAX_CONTEXT_CHARS, MIN_MAX_CONTEXT_CHARS
    )
    resolved_keep = _resolve_int(
        KEEP_RECENT_TURNS_ENV, keep_recent, DEFAULT_KEEP_RECENT_TURNS, MIN_KEEP_RECENT_TURNS
    )
    return resolved_max, resolved_keep


def compact_openai_messages(
    messages: list[dict[str, Any]],
    *,
    max_chars: int,
    keep_recent_turns: int,
) -> tuple[list[dict[str, Any]], CompactionResult | None]:
    """Compact an OpenAI Chat Completions message history.

    The preamble is the leading ``system`` message plus the first ``user``
    message. A turn-group is one ``assistant`` message plus the ``tool``
    messages that immediately follow it (its tool results). A text-only
    assistant message is its own group. Groups are never split, so a tool call
    and its result are never orphaned.
    """

    return _compact(
        messages,
        max_chars=max_chars,
        keep_recent_turns=keep_recent_turns,
        is_continuation=_is_openai_tool_result,
    )


def compact_anthropic_messages(
    messages: list[dict[str, Any]],
    *,
    max_chars: int,
    keep_recent_turns: int,
) -> tuple[list[dict[str, Any]], CompactionResult | None]:
    """Compact an Anthropic Messages message history.

    There is no separate system message in the list; the preamble is just the
    first ``user`` message. A turn-group is one ``assistant`` message plus the
    tool-result ``user`` message that immediately follows it. A text-only
    assistant message is its own group. Groups are never split, so a
    ``tool_use`` and its ``tool_result`` are never orphaned.
    """

    return _compact(
        messages,
        max_chars=max_chars,
        keep_recent_turns=keep_recent_turns,
        is_continuation=_is_anthropic_tool_result,
    )


# --- internals ---------------------------------------------------------------


def _compact(
    messages: list[dict[str, Any]],
    *,
    max_chars: int,
    keep_recent_turns: int,
    is_continuation: Callable[[dict[str, Any]], bool],
) -> tuple[list[dict[str, Any]], CompactionResult | None]:
    chars_before = approx_chars(messages)
    if chars_before <= max_chars:
        return messages, None

    first_user_idx = _first_user_index(messages)
    if first_user_idx is None:
        # No user anchor to attach the note to and nothing clearly droppable.
        return messages, None

    preamble = messages[: first_user_idx + 1]
    tail = messages[first_user_idx + 1 :]

    groups = _group_tail(tail, is_continuation)
    if not groups:
        # Only a preamble, nothing to drop.
        return messages, None

    # A trailing plain user prompt is a new instruction, not an assistant turn:
    # keep it with the recent tail, but don't let it consume a keep-recent slot
    # or push out the newest real assistant/tool group.
    trailing: list[list[dict[str, Any]]] = []
    while len(groups) > 1 and _is_plain_user(groups[-1][0], is_continuation):
        trailing.insert(0, groups.pop())
    tail_fixed = _flatten(trailing)

    preamble_noted = _with_compaction_note(preamble)

    # First shorten old tool results and keep every turn. Groups older than the
    # newest keep_recent_turns are shortened first; if that still does not fit,
    # shorten every tool result before dropping any turns at all.
    recent_start = max(0, len(groups) - keep_recent_turns)
    old_shortened = [
        _shorten_group(group, is_continuation) if index < recent_start else group
        for index, group in enumerate(groups)
    ]
    trial_all = preamble_noted + _flatten(old_shortened) + tail_fixed
    if approx_chars(trial_all) <= max_chars:
        return trial_all, CompactionResult(
            turns_before=_count_turns(messages),
            turns_after=_count_turns(trial_all),
            chars_before=chars_before,
            chars_after=approx_chars(trial_all),
        )
    fully_shortened = [_shorten_group(group, is_continuation) for group in groups]
    trial_short = preamble_noted + _flatten(fully_shortened) + tail_fixed
    if approx_chars(trial_short) <= max_chars:
        return trial_short, CompactionResult(
            turns_before=_count_turns(messages),
            turns_after=_count_turns(trial_short),
            chars_before=chars_before,
            chars_after=approx_chars(trial_short),
        )

    # Consider only the newest keep_recent_turns groups as candidates to keep,
    # then keep as many of the newest as fit, dropping oldest first. The newest
    # group is always kept, even if it alone exceeds the budget.
    candidates = groups[-keep_recent_turns:]
    selected: list[list[dict[str, Any]]] = []
    for group in reversed(candidates):
        if not selected:
            selected.insert(0, group)
            continue
        trial = preamble_noted + _flatten([group, *selected]) + tail_fixed
        if approx_chars(trial) <= max_chars:
            selected.insert(0, group)
        else:
            break

    result = preamble_noted + _flatten(selected) + tail_fixed
    outcome = CompactionResult(
        turns_before=_count_turns(messages),
        turns_after=_count_turns(result),
        chars_before=chars_before,
        chars_after=approx_chars(result),
    )
    return result, outcome


def _short_text(value: str) -> str:
    if len(value) <= SHORT_TOOL_RESULT_CHARS:
        return value
    return value[:SHORT_TOOL_RESULT_CHARS].rstrip() + SHORTENED_TOOL_NOTE


def _shorten_group(
    group: list[dict[str, Any]], is_continuation: Callable[[dict[str, Any]], bool]
) -> list[dict[str, Any]]:
    """Copy one turn-group with its tool-result contents shortened."""
    out: list[dict[str, Any]] = []
    for msg in group:
        if isinstance(msg, dict) and is_continuation(msg):
            out.append(_shorten_tool_message(msg))
        else:
            out.append(msg)
    return out


def _shorten_tool_message(msg: dict[str, Any]) -> dict[str, Any]:
    copy = dict(msg)
    content = msg.get("content")
    if isinstance(content, str):
        copy["content"] = _short_text(content)
        return copy
    if isinstance(content, list):
        blocks: list[Any] = []
        for block in content:
            if (
                isinstance(block, dict)
                and block.get("type") == "tool_result"
                and isinstance(block.get("content"), str)
            ):
                new_block = dict(block)
                new_block["content"] = _short_text(block["content"])
                blocks.append(new_block)
            else:
                blocks.append(block)
        copy["content"] = blocks
    return copy


def _first_user_index(messages: list[dict[str, Any]]) -> int | None:
    for i, msg in enumerate(messages):
        if isinstance(msg, dict) and msg.get("role") == "user":
            return i
    return None


def _group_tail(
    tail: list[dict[str, Any]],
    is_continuation: Callable[[dict[str, Any]], bool],
) -> list[list[dict[str, Any]]]:
    groups: list[list[dict[str, Any]]] = []
    for msg in tail:
        if groups and is_continuation(msg):
            groups[-1].append(msg)
        else:
            groups.append([msg])
    return groups


def _is_openai_tool_result(msg: dict[str, Any]) -> bool:
    return isinstance(msg, dict) and msg.get("role") == "tool"


def _is_anthropic_tool_result(msg: dict[str, Any]) -> bool:
    if not isinstance(msg, dict) or msg.get("role") != "user":
        return False
    content = msg.get("content")
    if not isinstance(content, list):
        return False
    return any(isinstance(item, dict) and item.get("type") == "tool_result" for item in content)


def _with_compaction_note(preamble: list[dict[str, Any]]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    noted = False
    for msg in preamble:
        if not noted and isinstance(msg, dict) and msg.get("role") == "user":
            noted = True
            content = msg.get("content")
            if not _content_has_marker(content):
                new_msg = dict(msg)
                if isinstance(content, list):
                    # Anthropic block content: prepend the note as a text block.
                    new_msg["content"] = [{"type": "text", "text": COMPACTION_MARKER}, *content]
                    result.append(new_msg)
                    continue
                if isinstance(content, str):
                    new_msg["content"] = (
                        (content + "\n\n" + COMPACTION_MARKER) if content else COMPACTION_MARKER
                    )
                    result.append(new_msg)
                    continue
        result.append(msg)
    return result


def _content_has_marker(content: Any) -> bool:
    """Whether the compaction note is already present in a message's content."""
    if isinstance(content, str):
        return COMPACTION_MARKER in content
    if isinstance(content, list):
        return any(
            isinstance(block, dict)
            and block.get("type") == "text"
            and COMPACTION_MARKER in str(block.get("text", ""))
            for block in content
        )
    return False


def _flatten(groups: list[list[dict[str, Any]]]) -> list[dict[str, Any]]:
    return [msg for group in groups for msg in group]


def _is_plain_user(msg: dict[str, Any], is_continuation: Callable[[dict[str, Any]], bool]) -> bool:
    """A user message that is a new prompt, not a tool-result continuation."""
    return isinstance(msg, dict) and msg.get("role") == "user" and not is_continuation(msg)


def _count_turns(messages: list[dict[str, Any]]) -> int:
    """Count assistant turn groups: one assistant message plus its tool results."""
    return sum(1 for m in messages if isinstance(m, dict) and m.get("role") == "assistant")


def _resolve_int(env_name: str, arg: int | None, default: int, minimum: int) -> int:
    if arg is not None:
        return _check_int(env_name, arg, minimum)
    raw = os.getenv(env_name)
    if raw is None:
        # Unset: fall back to the default. A present-but-blank value is invalid
        # and falls through to _check_int, which raises.
        return default
    return _check_int(env_name, raw, minimum)


def _check_int(env_name: str, value: object, minimum: int) -> int:
    rule = f"{env_name} must be an integer >= {minimum}"
    if isinstance(value, bool):
        raise ValueError(f"{rule}; got {value!r}")
    if isinstance(value, int):
        parsed = value
    else:
        try:
            parsed = int(str(value).strip())
        except (TypeError, ValueError):
            raise ValueError(f"{rule}; got {value!r}") from None
    if parsed < minimum:
        raise ValueError(f"{rule}; got {parsed}")
    return parsed
