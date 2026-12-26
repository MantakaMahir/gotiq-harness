"""Optional client-name header that marks requests as part of this test.

Configured under ``scope.marker`` and off by default. When enabled, every HTTP
request (direct HTTP tools, browser context and sandbox container environment)
carries the configured header with a random per-project token generated in
``.gotiq/config.json``. The token is not a fixed install id and no secret is
ever placed in the header.
"""

from __future__ import annotations

import re
from typing import Any

from gotiq.errors import HarnessError

DEFAULT_MARKER_HEADER = "X-Gotiq-Client"
MARKER_TOKEN_RE = re.compile(r"^gotiq-[0-9a-f]{12}\Z")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,63}\Z")
# Headers that change routing, credentials or framing must never be used as a marker.
_FORBIDDEN_HEADERS = frozenset(
    {
        "HOST",
        "AUTHORIZATION",
        "COOKIE",
        "SET-COOKIE",
        "CONTENT-LENGTH",
        "CONTENT-TYPE",
        "TRANSFER-ENCODING",
        "CONNECTION",
        "KEEP-ALIVE",
        "UPGRADE",
        "TE",
        "TRAILER",
        "EXPECT",
        "X-ORIGINAL-URL",
        "X-REWRITE-URL",
        "X-ORIGINAL-URI",
        "X-FORWARDED-URI",
        "X-FORWARDED-PATH",
        "X-FORWARDED-PREFIX",
        "X-FORWARDED-HOST",
        "X-HTTP-PATH-OVERRIDE",
        "X-HTTP-METHOD-OVERRIDE",
        "X-METHOD-OVERRIDE",
        "X-HTTP-METHOD",
        "X_HTTP_METHOD_OVERRIDE",
        "X_METHOD_OVERRIDE",
        "X_HTTP_METHOD",
    }
)


def _validate_header_name(header: Any) -> str:
    if not isinstance(header, str) or not _HEADER_NAME_RE.fullmatch(header.strip()):
        raise HarnessError(
            "scope.marker.header must be a header name using letters, digits or hyphens "
            f"(for example {DEFAULT_MARKER_HEADER})."
        )
    cleaned = header.strip()
    upper = cleaned.upper()
    if upper in _FORBIDDEN_HEADERS or upper.startswith("PROXY-"):
        raise HarnessError(
            f"scope.marker.header cannot be {cleaned!r}: that header changes routing, "
            "credentials or framing. Use a custom name such as X-Gotiq-Client."
        )
    return cleaned


def validate_marker(value: Any) -> None:
    """Validate an optional scope.marker value."""
    if value is None or isinstance(value, bool):
        return
    if not isinstance(value, dict):
        raise HarnessError(
            "scope.marker must be true, false or a JSON object such as "
            '{"enabled": true, "header": "X-Gotiq-Client"}.'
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


def marker_sandbox_env(case: dict[str, Any], store: Any) -> dict[str, str]:
    """Environment variables given to the sandbox container so shell tools can mark requests."""
    enabled, header = marker_settings(case)
    if not enabled:
        return {}
    return {
        "GOTIQ_CLIENT_HEADER": header,
        "GOTIQ_CLIENT_VALUE": store.marker_token(),
    }
