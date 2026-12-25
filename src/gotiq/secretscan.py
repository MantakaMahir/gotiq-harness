"""High-confidence secret patterns shared by file tools and report gates."""

from __future__ import annotations

import re

SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "private_key": re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"),
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "aws_secret_key": re.compile(
        r"(?i)\baws_secret_access_key\b\s*[=:]\s*['\"]?[A-Za-z0-9/+=]{40}"
    ),
    "anthropic_key": re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
    "openrouter_key": re.compile(r"\bsk-or-[A-Za-z0-9_-]{20,}\b"),
    "openai_key": re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
    "github_token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    "gitlab_token": re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    "google_api_key": re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    "slack_token": re.compile(
        r"\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|xapp-[0-9]+-[A-Za-z0-9-]{10,})\b"
    ),
    "stripe_live_key": re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{10,}\b"),
    "npm_token": re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b"),
    "huggingface_token": re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    "sendgrid_key": re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}\b"),
    "database_url": re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:[^\s/@]+@[^\s/]+", re.IGNORECASE),
    "bearer_token": re.compile(r"(?i)\bAuthorization\s*:\s*Bearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    "password_assignment": re.compile(r"(?i)\bpassword\s*=\s*[^\s&'\"]{6,}"),
    "cookie_session": re.compile(r"(?i)\b(?:set-)?cookie\s*:\s*[^=\r\n;]+=[^\s;]{6,}"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
}


def find_secret_patterns(text: str) -> list[str]:
    """Return the names of secret-like patterns found in text."""
    if not isinstance(text, str) or not text:
        return []
    return [name for name, pattern in SECRET_PATTERNS.items() if pattern.search(text)]


def mask_secret_matches(text: str) -> tuple[str, list[str]]:
    """Replace secret-like matches with a named redaction marker.

    Wider patterns stay usable in source files because one match masks only
    itself, not the whole file.
    """
    if not isinstance(text, str) or not text:
        return (text if isinstance(text, str) else "", [])
    names: list[str] = []
    masked = text
    for name, pattern in SECRET_PATTERNS.items():
        if pattern.search(masked):
            names.append(name)
            masked = pattern.sub(f"[redacted:{name}]", masked)
    return masked, names
