"""Optional client-name header that marks requests as part of this test.

Configured under ``scope.marker`` and off by default. When enabled, every HTTP
request (direct HTTP tools, browser context and sandbox container environment)
carries the configured header with a random per-project token generated in
``.kaiken/config.json``. The token is not a fixed install id and no secret is
ever placed in the header.
"""

from __future__ import annotations

import re
from typing import Any

from kaiken.errors import HarnessError
from kaiken.redact import SECRET_HEADER_NAMES

DEFAULT_MARKER_HEADER = "X-Kaiken-Client"
MARKER_TOKEN_RE = re.compile(r"^kaiken-[0-9a-f]{12}\Z")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,63}\Z")
# Headers that change routing, identity, credentials or framing must never be a marker.
_FORBIDDEN_HEADERS = frozenset(
    {
        "HOST",
        "TRANSFER-ENCODING",
        "CONNECTION",
        "KEEP-ALIVE",
        "UPGRADE",
        "TE",
        "TRAILER",
        "EXPECT",
        "RANGE",
        "MAX-FORWARDS",
        "CACHE-CONTROL",
        "PRAGMA",
        "VIA",
        "ORIGIN",
        "REFERER",
        "FORWARDED",
        "FORWARDED-FOR",
        "X-FORWARDED",
        "X-REAL-IP",
        "CLIENT-IP",
        "X-CLIENT-IP",
        "TRUE-CLIENT-IP",
        "FASTLY-CLIENT-IP",
        "X-CLUSTER-CLIENT-IP",
        "X-ORIGINATING-IP",
        "X-REMOTE-IP",
        "X-REMOTE-ADDR",
        "REMOTE-USER",
        "X-REMOTE-USER",
        "X-USER",
        "X-USER-ID",
        "X-HOST",
        "X-URL-SCHEME",
        "FRONT-END-HTTPS",
        "X-REQUESTED-WITH",
        "X-MIDDLEWARE-SUBREQUEST",
        "X-HTTP-PATH-OVERRIDE",
        "X-HTTP-METHOD-OVERRIDE",
        "X-METHOD-OVERRIDE",
        "X-HTTP-METHOD",
        "X_HTTP_METHOD_OVERRIDE",
        "X_METHOD_OVERRIDE",
        "X_HTTP_METHOD",
    }
)
_FORBIDDEN_PREFIXES = (
    "PROXY-",
    "SEC-",
    "CONTENT-",
    "ACCEPT",
    "ACCESS-CONTROL-",
    "IF-",
    "CF-",
    "X-AMZ-",
    "X-FORWARDED-",
    "X-ORIGINAL-",
    "X-REWRITE-",
)


def _validate_header_name(header: Any) -> str:
    if not isinstance(header, str) or not _HEADER_NAME_RE.fullmatch(header.strip()):
        raise HarnessError(
            "scope.marker.header must be a header name using letters, digits or hyphens "
            f"(for example {DEFAULT_MARKER_HEADER})."
        )
    cleaned = header.strip()
    upper = cleaned.upper()
    if (
        upper in _FORBIDDEN_HEADERS
        or upper.startswith(_FORBIDDEN_PREFIXES)
        or cleaned.lower() in SECRET_HEADER_NAMES
    ):
        raise HarnessError(
            f"scope.marker.header cannot be {cleaned!r}: that header changes routing, "
            "identity, credentials or framing. Use a custom name such as X-Kaiken-Client."
        )
    return cleaned


def validate_marker(value: Any) -> None:
    """Validate an optional scope.marker value."""
    if value is None or isinstance(value, bool):
        return
    if not isinstance(value, dict):
        raise HarnessError(
            "scope.marker must be true, false or a JSON object such as "
            '{"enabled": true, "header": "X-Kaiken-Client"}.'
        )
    unknown = set(value) - {"enabled", "header"}
    if unknown:
        raise HarnessError(
            "unknown scope.marker field(s): " + ", ".join(sorted(str(x) for x in unknown))
        )
    if "enabled" in value and not isinstance(value.get("enabled"), bool):
        raise HarnessError("scope.marker.enabled must be true or false.")
    if "header" in value:
        _validate_header_name(value.get("header"))


def marker_settings(case: dict[str, Any]) -> tuple[bool, str]:
    """Return (enabled, header name) for the case. Default is off."""
    scope = case.get("scope")
    raw = scope.get("marker") if isinstance(scope, dict) else None
    if raw is None or raw is False:
        return False, DEFAULT_MARKER_HEADER
    if raw is True:
        return True, DEFAULT_MARKER_HEADER
    if isinstance(raw, dict):
        enabled = raw.get("enabled", True)
        if not isinstance(enabled, bool) or not enabled:
            return False, DEFAULT_MARKER_HEADER
        header = raw.get("header", DEFAULT_MARKER_HEADER)
        try:
            return True, _validate_header_name(header)
        except HarnessError:
            return False, DEFAULT_MARKER_HEADER
    return False, DEFAULT_MARKER_HEADER


def marker_headers(case: dict[str, Any], store: Any) -> dict[str, str]:
    """The marker header for this request, or {} when the option is off."""
    enabled, header = marker_settings(case)
    if not enabled:
        return {}
    return {header: store.marker_token()}


def apply_marker(case: dict[str, Any], store: Any, *header_maps: dict[str, str]) -> None:
    """Set the marker on request headers. It replaces the same name in any letter case."""
    for name, value in marker_headers(case, store).items():
        for headers in header_maps:
            for existing in [key for key in headers if key.lower() == name.lower()]:
                del headers[existing]
            headers[name] = value


def marker_sandbox_env(case: dict[str, Any], store: Any) -> dict[str, str]:
    """Environment variables given to the sandbox container so shell tools can mark requests."""
    enabled, header = marker_settings(case)
    if not enabled:
        return {}
    return {
        "KAIKEN_CLIENT_HEADER": header,
        "KAIKEN_CLIENT_VALUE": store.marker_token(),
    }
