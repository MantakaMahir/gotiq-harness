"""Shared redaction for secret headers, body echoes and saved tool arguments.

One list of secret header names is used by the HTTP log, the traffic
comparison tool, the callback listener and the run transcript. Values from
configured headers are scrubbed in every form a target might echo: raw, after
the auth scheme, URL-encoded, JSON-escaped or base64-encoded.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import re
import urllib.parse
from typing import Any

from gotiq.secretscan import mask_secret_matches

SECRET_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "private-token",
        "x-session-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-goog-api-key",
        "x-amz-security-token",
        "x-amz-credential",
        "x-amz-signature",
    }
)

SENSITIVE_FIELD_WORDS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "credential",
    "authorization",
    "cookie",
    "session",
    "admin",
    "role",
    "email",
    "username",
    "user_name",
    "login",
    "ssn",
    "credit_card",
    "card_number",
    "phone",
    "address",
    "birth",
    "private_key",
    "user",
)

SENSITIVE_TEXT_RE = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key|authorization|cookie|session|"
    r"admin|role|email|username|ssn|credit[_-]?card|phone)\b"
)

MASKED_BY = "Gotiq"
_MASKED_VALUE_RE = re.compile(r"^.{0,2}\[masked \d+ chars\]$")
_ALREADY_MASKED_RE = re.compile(r"\[(?:redacted|masked)(?::[A-Za-z0-9_]+)?(?: \d+ chars)?\]")
_FORM_KEY_RE = re.compile(r"^[A-Za-z0-9_.%+~\[\]-]+$")
_SAFE_HEADER_NAMES = frozenset({"user-agent", "x-user-agent"})


def secret_digest(value: str, key: str | bytes) -> str:
    """Short keyed digest of a secret, safe to store next to its mask."""
    raw_key = key.encode("utf-8") if isinstance(key, str) else bytes(key)
    raw_value = value.encode("utf-8", errors="replace")
    return hmac.new(raw_key, raw_value, hashlib.sha256).hexdigest()[:16]


def redact_headers(
    headers: dict[str, Any] | None,
    extra_names: frozenset[str] = frozenset(),
    hash_key: str | bytes | None = None,
) -> dict[str, Any]:
    """Copy headers for logging, masking credential values.

    Keeps the name and a short hint of the value's shape so the record stays
    useful as evidence. When a project key is given, a short keyed digest of
    the real value is stored next to the mask so two secrets of equal length
    can still be compared without storing either value.
    """
    if not isinstance(headers, dict):
        return {}
    secret = SECRET_HEADER_NAMES | {str(n).lower() for n in extra_names}
    masked: dict[str, Any] = {}
    for name, value in headers.items():
        if str(name).lower() in secret and value:
            text = value if isinstance(value, str) else str(value)
            scheme = text.split(" ", 1)[0] if " " in text else ""
            prefix = (
                f"{scheme} " if scheme and scheme.lower() in ("bearer", "basic", "digest") else ""
            )
            suffix = f" h={secret_digest(text, hash_key)}" if hash_key else ""
            masked[name] = f"{prefix}[redacted {len(text)} chars]{suffix}"
        else:
            masked[name] = value
    return masked


def _variants(value: str) -> set[str]:
    variants: set[str] = set()
    bases = {value}
    if " " in value:
        bases.add(value.split(" ", 1)[1])
    for base in bases:
        if len(base) < 4:
            continue
        variants.add(base)
        encoded = urllib.parse.quote(base, safe="")
        variants.add(encoded)
        variants.add(urllib.parse.quote_plus(base))
        variants.add(json.dumps(base)[1:-1])
        raw = base.encode("utf-8")
        variants.add(base64.b64encode(raw).decode("ascii"))
        variants.add(base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="))
    if len(value) >= 4:
        variants.add(value)
        variants.add(urllib.parse.quote(value, safe=""))
        variants.add(urllib.parse.quote_plus(value))
        raw = value.encode("utf-8")
        variants.add(base64.b64encode(raw).decode("ascii"))
        variants.add(base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="))
    return {item for item in variants if len(item) >= 4}


def scrub_secret_values(text: str, secrets: list[str] | tuple[str, ...]) -> str:
    """Replace every exact occurrence of a secret value with [redacted]."""
    if not text or not secrets:
        return text
    variants: set[str] = set()
    for secret in secrets:
        if secret:
            variants |= _variants(secret)
    for variant in sorted(variants, key=len, reverse=True):
        if variant in text:
            text = text.replace(variant, "[redacted]")
    return text


def redact_tool_arguments(
    arguments: dict[str, Any],
    extra_names: frozenset[str] = frozenset(),
    secret_values: list[str] | tuple[str, ...] = (),
) -> dict[str, Any]:
    """Mask secret headers and echoed secret values in saved tool arguments."""
    if not isinstance(arguments, dict):
        return {}
    copied = copy.deepcopy(arguments)

    def walk(value: Any, key: str = "") -> Any:
        if isinstance(value, dict):
            if key.lower() == "headers":
                return redact_headers(value, extra_names)
            return {str(k): walk(v, str(k)) for k, v in value.items()}
        if isinstance(value, list):
            return [walk(item, key) for item in value]
        if isinstance(value, str):
            return scrub_secret_values(value, list(secret_values))
        return value

    return walk(copied)


def is_sensitive_field_name(name: str) -> bool:
    """True when a field name looks like it holds a secret or personal data."""
    if not isinstance(name, str) or not name:
        return False
    low = name.lower()
    if any(word in low for word in SENSITIVE_FIELD_WORDS):
        return True
    normalized = low.replace("-", "_").replace(" ", "_")
    return normalized != low and any(word in normalized for word in SENSITIVE_FIELD_WORDS)


def _value_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    try:
        return json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(value)


def mask_field_value(value: Any) -> str:
    """Mask a sensitive value while keeping its length and first two characters.

    Short values do not show a prefix, so the full value never appears in the
    mask. Values that already look masked are returned unchanged.
    """
    text = _value_text(value)
    if not text or _MASKED_VALUE_RE.match(text):
        return text
    prefix = text[:2] if len(text) > 2 else ""
    return f"{prefix}[masked {len(text)} chars]"


def _mask_sensitive_data(value: Any, *, inside_sensitive: bool = False) -> Any:
    if isinstance(value, dict):
        masked: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            sensitive = is_sensitive_field_name(key_text)
            if sensitive and not isinstance(item, (dict, list)):
                masked[key_text] = item if item is None else mask_field_value(item)
            else:
                masked[key_text] = _mask_sensitive_data(
                    item, inside_sensitive=inside_sensitive or sensitive
                )
        return masked
    if isinstance(value, list):
        return [_mask_sensitive_data(item, inside_sensitive=inside_sensitive) for item in value]
    if inside_sensitive:
        return value if value is None else mask_field_value(value)
    return value


def _mask_sensitive_form(text: str) -> str | None:
    if "=" not in text or "\n" in text or "\r" in text:
        return None
    parts = text.split("&")
    if not parts or any(not part for part in parts):
        return None
    pairs: list[tuple[str, str]] = []
    for part in parts:
        key, sep, raw_value = part.partition("=")
        if not sep or not _FORM_KEY_RE.match(key):
            return None
        pairs.append((key, raw_value))
    changed = False
    output: list[str] = []
    for key, raw_value in pairs:
        if is_sensitive_field_name(urllib.parse.unquote_plus(key)):
            decoded = urllib.parse.unquote_plus(raw_value)
            output.append(f"{key}={mask_field_value(decoded)}")
            changed = True
        else:
            output.append(f"{key}={raw_value}")
    return "&".join(output) if changed else None


def _mask_sensitive_url(url: str) -> str:
    if "?" not in url:
        return url
    base, sep, rest = url.partition("?")
    fragment = ""
    if "#" in rest:
        rest, marker, tail = rest.partition("#")
        fragment = marker + tail
    query = _mask_sensitive_form(rest)
    if query is None:
        query = rest
    return f"{base}{sep}{query}{fragment}"


def _is_sensitive_header_name(name: str) -> bool:
    low = name.strip().lower()
    if low in _SAFE_HEADER_NAMES:
        return False
    return low in SECRET_HEADER_NAMES or is_sensitive_field_name(name)


def _mask_header_value(value: Any) -> Any:
    if isinstance(value, str):
        if not value or _ALREADY_MASKED_RE.search(value):
            return value
        return mask_field_value(value)
    if value is None or value == "":
        return value
    return mask_field_value(value)


def _mask_headers(headers: Any) -> dict[str, Any]:
    if not isinstance(headers, dict):
        return {}
    masked: dict[str, Any] = {}
    for name, value in headers.items():
        name_text = str(name)
        if _is_sensitive_header_name(name_text):
            masked[name_text] = _mask_header_value(value)
        else:
            masked[name_text] = value
    return masked


def mask_sensitive_text(text: str) -> str:
    """Mask sensitive fields in JSON or form text and known secret patterns."""
    if not isinstance(text, str) or not text:
        return text if isinstance(text, str) else ""
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            data = None
        if isinstance(data, (dict, list)):
            masked_data = _mask_sensitive_data(data)
            dumped = json.dumps(masked_data, ensure_ascii=False)
            return mask_secret_matches(dumped)[0]
    form_text = text.strip()
    form = _mask_sensitive_form(form_text)
    if form is not None:
        start = text.find(form_text)
        if start >= 0:
            prefix = text[:start]
            suffix = text[start + len(form_text) :]
            return prefix + mask_secret_matches(form)[0] + suffix
        return mask_secret_matches(form)[0]
    return mask_secret_matches(text)[0]


def mask_exchange_snapshot(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Return a masked copy of a recorded exchange snapshot.

    Masks sensitive headers, JSON and form bodies and known secret patterns,
    and marks the copy with ``"masked_by": "Gotiq"``. The input is not changed.
    """
    if not isinstance(snapshot, dict):
        return {"masked_by": MASKED_BY}
    masked = copy.deepcopy(snapshot)
    for side in ("request", "response"):
        part = masked.get(side)
        if not isinstance(part, dict):
            continue
        if isinstance(part.get("url"), str):
            part["url"] = _mask_sensitive_url(part["url"])
        if "headers" in part:
            part["headers"] = _mask_headers(part.get("headers"))
        body = part.get("body")
        if isinstance(body, str):
            part["body"] = mask_sensitive_text(body)
        elif isinstance(body, (dict, list)):
            part["body"] = _mask_sensitive_data(body)
    error = masked.get("error")
    if isinstance(error, str):
        masked["error"] = mask_sensitive_text(error)
    masked["masked_by"] = MASKED_BY
    return masked
