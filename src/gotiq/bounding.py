# Adapted from Strix (Apache-2.0) and changed. See THIRD_PARTY_NOTICES.md.
"""Bound oversized tool output before it enters the model's history.

A long tool result is replaced by its head and tail plus an exact count of what
was dropped. The caller may spill the full text to disk first and pass the path,
so the agent can read the rest with its file tools.
"""

from __future__ import annotations

from dataclasses import dataclass

DEFAULT_MAX_LINES = 240
DEFAULT_MAX_BYTES = 24_000
_NOTICE_RESERVE_BYTES = 360


@dataclass(frozen=True)
class Bounded:
    text: str
    truncated: bool
    omitted_lines: int = 0
    omitted_bytes: int = 0


def _byte_len(text: str) -> int:
    return len(text.encode("utf-8"))


def _take_prefix_bytes(text: str, max_bytes: int) -> str:
    budget = 0
    out: list[str] = []
    for char in text:
        size = _byte_len(char)
        if budget + size > max_bytes:
            break
        out.append(char)
        budget += size
    return "".join(out)


def _take_suffix_bytes(text: str, max_bytes: int) -> str:
    budget = 0
    out: list[str] = []
    for char in reversed(text):
        size = _byte_len(char)
        if budget + size > max_bytes:
            break
        out.append(char)
        budget += size
    out.reverse()
    return "".join(out)


def bound_output(
    text: str,
    *,
    max_lines: int = DEFAULT_MAX_LINES,
    max_bytes: int = DEFAULT_MAX_BYTES,
    saved_to: str | None = None,
) -> Bounded:
    """Return ``text`` unchanged when small, else a head and tail preview."""
    if max_lines < 4 or max_bytes < 600:
        raise ValueError("max_lines must be at least 4 and max_bytes at least 600")
    lines = text.split("\n")
    total_bytes = _byte_len(text)
    if len(lines) <= max_lines and total_bytes <= max_bytes:
        return Bounded(text=text, truncated=False)

    byte_budget = max(2, max_bytes - _NOTICE_RESERVE_BYTES)
    head_lines = max(1, max_lines // 2)
    tail_lines = max_lines - head_lines
    head = "\n".join(lines[:head_lines])
    tail = "\n".join(lines[len(lines) - tail_lines :]) if tail_lines > 0 else ""

    half = max(1, byte_budget // 2)
    if _byte_len(head) > half:
        head = _take_prefix_bytes(head, half)
    if tail and _byte_len(tail) > half:
        tail = _take_suffix_bytes(tail, half)

    kept_lines = len(head.split("\n")) + (len(tail.split("\n")) if tail else 0)
    omitted_lines = max(0, len(lines) - kept_lines)
    omitted_bytes = max(0, total_bytes - _byte_len(head) - _byte_len(tail))
    notice = (
        f"[output truncated: {omitted_lines} of {len(lines)} lines ({omitted_bytes} bytes) omitted"
    )
    if saved_to:
        notice += f"; full output saved to {saved_to}"
    notice += "]"
    joined = f"{head}\n\n{notice}\n\n{tail}" if tail else f"{head}\n\n{notice}"
    return Bounded(
        text=joined, truncated=True, omitted_lines=omitted_lines, omitted_bytes=omitted_bytes
    )
