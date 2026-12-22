"""High-confidence secret patterns shared by file tools and report gates."""

from __future__ import annotations

import re

SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "private_key": re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    "slack_token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    "stripe_live_key": re.compile(r"\bsk_live_[0-9A-Za-z]{10,}\b"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
}


def find_secret_patterns(text: str) -> list[str]:
    """Return the names of secret-like patterns found in text."""
    if not isinstance(text, str) or not text:
        return []
    return [name for name, pattern in SECRET_PATTERNS.items() if pattern.search(text)]
