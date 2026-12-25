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
import urllib.parse
from typing import Any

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
