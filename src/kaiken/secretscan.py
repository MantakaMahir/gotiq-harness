"""High-confidence secret patterns shared by file tools and report gates."""

from __future__ import annotations

import re

_PRIVATE_KEY_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PRIVATE_KEY_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_KEY_ESCAPED_SEP_RE = re.compile(r"(?:\\+r\\+n|\\+n|\\+r)")
_KEY_LINE_RE = re.compile(r"^[A-Za-z0-9+/=]+$")
_KEY_HEADER_RE = re.compile(r"^[A-Za-z0-9-]+:\s*.+$")

SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "private_key": _PRIVATE_KEY_BEGIN_RE,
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
    # Scheme length is bounded so a hostile run of scheme characters with no "://" cannot
    # drive quadratic backtracking (ReDoS); 32 chars cover every real scheme (postgresql,
    # mongodb+srv, ...). The rest is unchanged, so what this masks is exactly the same.
    "database_url": re.compile(
        r"\b[a-z][a-z0-9+.-]{0,31}://[^\s:/@]+:[^\s/@]+@[^\s/]+", re.IGNORECASE
    ),
    "bearer_token": re.compile(r"(?i)\bAuthorization\s*:\s*Bearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    "password_assignment": re.compile(r"(?i)\bpassword\s*=\s*[^\s&'\"]{6,}"),
    "cookie_session": re.compile(r"(?i)\b(?:set-)?cookie\s*:\s*[^=\r\n;]+=[^\s;]{6,}"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
}


def _separator_at(text: str, index: int) -> int:
    """Length of a PEM line separator (raw or JSON-escaped) at index, or 0."""
    if text.startswith("\r\n", index):
        return 2
    if text.startswith(("\n", "\r"), index):
        return 1
    if index < len(text) and text[index] == "\\":
        match = _KEY_ESCAPED_SEP_RE.match(text, index)
        if match is not None:
            return match.end() - index
    return 0


def _key_line(text: str, start: int) -> tuple[int, str]:
    """End index and stripped text of one key line starting at start."""
    n = len(text)
    i = start
    while i < n and text[i] in " \t":
        i += 1
    end = i
    while end < n:
        if text[end] in "\"'<":
            break
        if text[end] == "\\":
            break
        if _separator_at(text, end):
            break
        end += 1
    return end, text[i:end].strip()


def _consume_cut_off_key(text: str, start: int) -> int:
    """End index of a PEM body that has no END line, without eating later prose."""
    n = len(text)
    pos = start
    # Skip whitespace directly after the BEGIN line.
    while pos < n and text[pos] in " \t":
        pos += 1
    if pos >= n:
        return pos
    # A key body is normally a line separator followed by base64 or PEM header lines.
    if not _separator_at(text, pos):
        end, line = _key_line(text, pos)
        if _KEY_LINE_RE.fullmatch(line) or _KEY_HEADER_RE.fullmatch(line):
            pos = end
        return pos
    while pos < n:
        sep_len = _separator_at(text, pos)
        if not sep_len:
            return pos
        line_end, line = _key_line(text, pos + sep_len)
        if not line:
            # Encrypted PEM headers are followed by a blank line and then the body.
            # Cross it only when the next line still looks like key material.
            next_sep = _separator_at(text, line_end)
            if not next_sep:
                return pos
            _, peek = _key_line(text, line_end + next_sep)
            if _KEY_LINE_RE.fullmatch(peek) or _KEY_HEADER_RE.fullmatch(peek):
                pos = line_end
                continue
            return pos
        end_match = _PRIVATE_KEY_END_RE.match(text, pos + sep_len)
        if end_match is not None:
            return end_match.end()
        if not (_KEY_LINE_RE.fullmatch(line) or _KEY_HEADER_RE.fullmatch(line)):
            return pos
        pos = line_end
    return pos


def _mask_private_key_blocks(text: str) -> str:
    """Replace each PEM private key block, escaped or cut off, with one marker."""
    out: list[str] = []
    pos = 0
    while True:
        match = _PRIVATE_KEY_BEGIN_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        out.append(text[pos : match.start()])
        start = match.end()
        end_match = _PRIVATE_KEY_END_RE.search(text, start)
        if end_match is not None and end_match.start() - start <= 1_000_000:
            pos = end_match.end()
        else:
            pos = _consume_cut_off_key(text, start)
            if pos == start:
                # A lone BEGIN marker still leaks no key material, but mask it fully.
                pos = start
        out.append("[redacted:private_key]")
    return "".join(out)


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
        if name == "private_key":
            if pattern.search(masked):
                names.append(name)
                masked = _mask_private_key_blocks(masked)
            continue
        if pattern.search(masked):
            names.append(name)
            masked = pattern.sub(f"[redacted:{name}]", masked)
    return masked, names
