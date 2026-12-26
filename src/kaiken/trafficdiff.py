"""Compare two recorded HTTP exchanges, for authorization and evidence review.

Pure helpers over the traffic log entries written by the HTTP tools. Credential
values are compared for equality and never returned.
"""

from __future__ import annotations

import json
from typing import Any

from kaiken.errors import HarnessError
from kaiken.redact import SECRET_HEADER_NAMES

CREDENTIAL_HEADERS = tuple(sorted(SECRET_HEADER_NAMES))
VOLATILE_HEADERS = frozenset(
    {
        "user-agent",
        "host",
        "content-length",
        "accept-encoding",
        "connection",
        "date",
    }
)
PREVIEW_CHARS = 120
MAX_CHANGED_FIELDS = 20


def _headers(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    return {
        str(name).lower(): str(value).strip() for name, value in raw.items() if name is not None
    }


def _request(entry: dict[str, Any]) -> dict[str, Any]:
    raw = entry.get("request")
    return raw if isinstance(raw, dict) else {}


def _response(entry: dict[str, Any]) -> dict[str, Any]:
    raw = entry.get("response")
    return raw if isinstance(raw, dict) else {}


def _body(value: Any) -> str:
    if value is None:
        return ""
    return value if isinstance(value, str) else str(value)


def credentials_class(baseline_headers: Any, comparison_headers: Any) -> str:
    """Whether the two requests carry the same, different or no credentials."""
    first = _headers(baseline_headers)
    second = _headers(comparison_headers)
    seen = False
    same = True
    for name in CREDENTIAL_HEADERS:
        a = first.get(name, "")
        b = second.get(name, "")
        if a or b:
            seen = True
        if a != b:
            same = False
    if not seen:
        return "not_observed"
    return "same" if same else "different"


def body_equal(a_body: Any, b_body: Any) -> bool:
    """Compare two bodies, ignoring JSON whitespace and key order."""
    if a_body is None and b_body is None:
        return True
    a = _body(a_body)
    b = _body(b_body)
    try:
        a_json = json.loads(a)
        b_json = json.loads(b)
    except (ValueError, TypeError, RecursionError):
        return a == b
    return a_json == b_json


def request_matches(baseline: dict[str, Any], comparison: dict[str, Any]) -> bool:
    """True when two recorded requests differ only by credentials or volatile headers."""
    first = _request(baseline)
    second = _request(comparison)
    if str(first.get("method", "")).upper() != str(second.get("method", "")).upper():
        return False
    if str(first.get("url", "")) != str(second.get("url", "")):
        return False
    if not body_equal(first.get("body"), second.get("body")):
        return False
    a = _headers(first.get("headers"))
    b = _headers(second.get("headers"))
    ignored = VOLATILE_HEADERS | set(CREDENTIAL_HEADERS)
    names = (set(a) | set(b)) - ignored
    return all(a.get(name, "") == b.get(name, "") for name in names)


def _preview(value: Any) -> str:
    if value is _MISSING:
        return "<missing>"
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        text = value
    elif isinstance(value, dict):
        text = "{...}"
    elif isinstance(value, list):
        text = "[...]"
    else:
        text = str(value)
    if len(text) > PREVIEW_CHARS:
        return text[:PREVIEW_CHARS]
    return text


class _Missing:
    pass


_MISSING = _Missing()


def _walk_changed(
    a: Any,
    b: Any,
    path: str,
    out: list[dict[str, str]],
    limit: int,
) -> None:
    if len(out) >= limit:
        return
    if isinstance(a, dict) and isinstance(b, dict):
        for key in a.keys() | b.keys():
            child = f"{path}.{key}" if path else str(key)
            _walk_changed(a.get(key, _MISSING), b.get(key, _MISSING), child, out, limit)
            if len(out) >= limit:
                return
        return
    if isinstance(a, list) and isinstance(b, list):
        for index in range(max(len(a), len(b))):
            left = a[index] if index < len(a) else _MISSING
            right = b[index] if index < len(b) else _MISSING
            _walk_changed(left, right, f"{path}.{index}", out, limit)
            if len(out) >= limit:
                return
        return
    if a == b and type(a) is type(b):
        return
    out.append(
        {
            "field": path or "$",
            "baseline": _preview(a),
            "comparison": _preview(b),
        }
    )


def changed_json_fields(
    a_body: Any, b_body: Any, limit: int = MAX_CHANGED_FIELDS
) -> list[dict[str, str]]:
    """Changed JSON leaf paths, capped at limit. Empty when either body is not JSON."""
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        limit = MAX_CHANGED_FIELDS
    try:
        a_json = json.loads(_body(a_body))
        b_json = json.loads(_body(b_body))
    except (ValueError, TypeError, RecursionError):
        return []
    out: list[dict[str, str]] = []
    _walk_changed(a_json, b_json, "", out, limit)
    return out


def _location(response: dict[str, Any]) -> str:
    return _headers(response.get("headers")).get("location", "")


def diff_exchanges(baseline: dict[str, Any], comparison: dict[str, Any]) -> dict[str, Any]:
    """Summarize how two recorded exchanges differ, without returning credentials."""
    if not isinstance(baseline, dict) or not isinstance(baseline.get("request"), dict):
        raise HarnessError("baseline must be a recorded HTTP exchange")
    if not isinstance(comparison, dict) or not isinstance(comparison.get("request"), dict):
        raise HarnessError("comparison must be a recorded HTTP exchange")

    first_req = _request(baseline)
    second_req = _request(comparison)
    first_resp = _response(baseline)
    second_resp = _response(comparison)

    first_status = first_resp.get("status")
    second_status = second_resp.get("status")
    first_status = first_status if isinstance(first_status, int) else None
    second_status = second_status if isinstance(second_status, int) else None

    first_body = first_resp.get("body")
    second_body = second_resp.get("body")
    same_body = body_equal(first_body, second_body)
    first_digest = first_resp.get("body_digest")
    second_digest = second_resp.get("body_digest")
    digests_differ = (
        isinstance(first_digest, str)
        and isinstance(second_digest, str)
        and bool(first_digest)
        and bool(second_digest)
        and first_digest != second_digest
    )
    body_equal_result = same_body and not digests_differ
    location_changed = _location(first_resp) != _location(second_resp)
    response_changed = first_status != second_status or location_changed or not body_equal_result

    matches = request_matches(baseline, comparison)
    credentials = credentials_class(first_req.get("headers"), second_req.get("headers"))

    if not matches:
        lead = "the two requests differ; compare only same-method, same-URL, same-body requests"
    elif credentials == "different" and response_changed:
        lead = "different credentials changed the response for the same request"
    elif credentials == "different":
        lead = "credentials differ but the response is the same"
    elif response_changed:
        lead = "same request and credentials gave a different response (check for time/state/volatile data)"
    else:
        lead = ""

    return {
        "baseline_id": str(baseline.get("id", "")),
        "comparison_id": str(comparison.get("id", "")),
        "method": str(second_req.get("method", "")).upper(),
        "url": str(second_req.get("url", "")),
        "status_codes": {"baseline": first_status, "comparison": second_status},
        "request_matches": matches,
        "credentials": credentials,
        "body_equal": body_equal_result,
        "masked_bodies_equal": same_body,
        "body_digests_differ": digests_differ,
        "changed_json_fields": changed_json_fields(first_body, second_body),
        "content_length": {
            "baseline": len(_body(first_body)),
            "comparison": len(_body(second_body)),
        },
        "response_changed": response_changed,
        "lead": lead,
    }
