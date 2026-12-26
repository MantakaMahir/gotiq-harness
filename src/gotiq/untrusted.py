"""Wrap target-controlled text so it cannot pose as harness instructions.

The markers carry a random id made after the text exists, so the target cannot
predict them. Any marker-shaped text already inside the payload is broken before
wrapping, so a page cannot close the wrapper early.
"""

from __future__ import annotations

import re
import secrets

UNTRUSTED_START = "[[begin untrusted"

_FAKE_MARKER = re.compile(r"\[\[\s*(?:begin|end)\s+untrusted\b[^\r\n]{0,160}?\]\]", re.IGNORECASE)
_FAKE_PREFIX = re.compile(r"\[\[\s*(?:begin|end)\s+untrusted\b", re.IGNORECASE)


def break_fake_markers(text: str) -> str:
    """Neutralise marker-shaped text inside target data."""
    if not isinstance(text, str) or not text:
        return text if isinstance(text, str) else ""
    cleaned = _FAKE_MARKER.sub("[marker removed]", text)
    return _FAKE_PREFIX.sub("[[marker removed", cleaned)


def wrap_untrusted(text: str, label: str = "target text") -> str:
    """Return target text inside random-id markers, safe for a model prompt."""
    cleaned = break_fake_markers(text)
    nonce = secrets.token_hex(8)
    return (
        f"{UNTRUSTED_START} {label} id={nonce}]]\n{cleaned}\n[[end untrusted {label} id={nonce}]]"
    )


def quote_untrusted(text: str, label: str = "old output") -> str:
    """Wrap old target text and quote every line so none starts at column 0."""
    cleaned = break_fake_markers(text)
    nonce = secrets.token_hex(8)
    lines = cleaned.splitlines() or [""]
    quoted = "\n".join("> " + line for line in lines)
    return f"{UNTRUSTED_START} {label} id={nonce}]]\n{quoted}\n[[end untrusted {label} id={nonce}]]"
