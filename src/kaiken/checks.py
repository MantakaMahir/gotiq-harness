"""Passive checks over recorded HTTP traffic.

These checks read answers that are already in the case traffic log. They send
nothing, spend no budget and never mark an endpoint tested or a hypothesis
proven. Every result is a lead, not proof.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlsplit

from kaiken.redact import mask_sensitive_text, mask_sensitive_url
from kaiken.secretscan import SECRET_PATTERNS, find_secret_patterns, mask_secret_matches

MAX_LEADS = 500
MAX_DEFAULT_LEADS = 40
MAX_DETAIL_CHARS = 240
MAX_BODY_SCAN = 100_000
MAX_OUTPUT_CHARS = 6_000
RISKY_METHODS = frozenset({"TRACE", "CONNECT", "PUT", "PATCH", "DELETE"})
API_LIKE_PATH = re.compile(
    r"^/(?:[\w.-]+/){0,4}(?:api|rest|graphql|gql|rpc|trpc|ajax|v\d{1,2}|wp-json|admin|private|internal)(?:/|$)",
    re.I,
)
SOURCE_MAP = re.compile(r"sourceMappingURL\s*=\s*([^\s'\"<>]{1,300})", re.I)
SECRET_MARKER = re.compile(r"\[redacted:([a-z0-9_]+)\]")
COOKIE_FLAG_NAMES = ("secure", "httponly", "samesite")


def source_map_scan(text: str) -> tuple[str, bool]:
    """Return the source map reference in text and whether any .js.map is mentioned."""
    if not isinstance(text, str) or not text:
        return "", False
    match = SOURCE_MAP.search(text)
    reference = match.group(1).strip() if match else ""
    return reference, ".js.map" in text


def secret_pattern_names(text: str) -> list[str]:
    """Secret pattern names in text, including markers left by earlier masking."""
    if not isinstance(text, str) or not text:
        return []
    names = find_secret_patterns(text)
    for match in SECRET_MARKER.finditer(text):
        name = match.group(1)
        if name in SECRET_PATTERNS and name not in names:
            names.append(name)
    return names


def _request(entry: dict[str, Any]) -> dict[str, Any]:
    raw = entry.get("request")
    return raw if isinstance(raw, dict) else {}


def _response(entry: dict[str, Any]) -> dict[str, Any]:
    raw = entry.get("response")
    return raw if isinstance(raw, dict) else {}


def _header_pairs(part: dict[str, Any]) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    raw_list = part.get("headers_list")
    if isinstance(raw_list, list):
        for item in raw_list:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                pairs.append((str(item[0]).lower(), str(item[1])))
            elif isinstance(item, dict) and "name" in item:
                pairs.append((str(item.get("name")).lower(), str(item.get("value", ""))))
    headers = part.get("headers")
    if isinstance(headers, dict):
        for name, value in headers.items():
            if isinstance(value, list):
                for item in value:
                    pairs.append((str(name).lower(), str(item)))
            else:
                pairs.append((str(name).lower(), str(value)))
    return pairs


def _header_values(part: dict[str, Any], name: str) -> list[str]:
    wanted = name.lower()
    return [value for key, value in _header_pairs(part) if key == wanted]


def _header(part: dict[str, Any], name: str) -> str:
    values = _header_values(part, name)
    return values[-1] if values else ""


def _has_header(part: dict[str, Any], name: str) -> bool:
    return bool(_header_values(part, name))


def _media_type(part: dict[str, Any]) -> str:
    value = str(part.get("content_type") or _header(part, "content-type") or "")
    return value.split(";", 1)[0].strip().lower()


def _clean_detail(detail: str) -> str:
    masked = mask_secret_matches(detail)[0]
    return masked[:MAX_DETAIL_CHARS]


def _lead(
    check: str,
    entry: dict[str, Any],
    detail: str,
) -> dict[str, str]:
    req = _request(entry)
    method = str(req.get("method") or "GET").upper()
    url = mask_sensitive_url(str(req.get("url") or ""), None)
    return {
        "check": check,
        "request_id": str(entry.get("id") or "?"),
        "method": method,
        "url": url,
        "detail": _clean_detail(detail),
    }


def _check_cors(entry: dict[str, Any]) -> list[dict[str, str]]:
    req, resp = _request(entry), _response(entry)
    origins = [value.strip() for value in _header_values(req, "origin") if value.strip()]
    allow_origin = _header(resp, "access-control-allow-origin").strip()
    allow_credentials = _header(resp, "access-control-allow-credentials").strip().lower()
    credentials = allow_credentials == "true"
    if not allow_origin:
        return []
    if origins and allow_origin == origins[0] and credentials:
        return [
            _lead(
                "cors",
                entry,
                f"Access-Control-Allow-Origin reflects the request Origin with credentials={credentials}",
            )
        ]
    if allow_origin == "*" and credentials:
        return [
            _lead(
                "cors",
                entry,
                "Access-Control-Allow-Origin is * together with Access-Control-Allow-Credentials=true",
            )
        ]
    if allow_origin.lower() == "null" and credentials:
        return [_lead("cors", entry, "Access-Control-Allow-Origin is null with credentials=true")]
    return []


def _cookie_flag_items(resp: dict[str, Any]) -> list[tuple[str, list[str]]]:
    """(cookie name, missing flags) for each cookie the response sets."""
    found: list[tuple[str, list[str]]] = []
    raw_flags = resp.get("cookie_flags")
    if isinstance(raw_flags, list) and raw_flags:
        for item in raw_flags:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "cookie")[:60]
            missing: list[str] = []
            if not item.get("secure"):
                missing.append("Secure")
            if not item.get("httponly"):
                missing.append("HttpOnly")
            same_site = str(item.get("samesite") or "").strip().lower()
            if same_site not in ("strict", "lax"):
                missing.append("SameSite")
            if missing:
                found.append((name, missing))
        return found
    for value in _header_values(resp, "set-cookie"):
        stripped = value.strip()
        if not stripped or stripped.startswith(("[redacted", "[masked")):
            continue
        pieces = [piece.strip() for piece in stripped.split(";")]
        first = pieces[0] if pieces else ""
        name = first.split("=", 1)[0].strip()[:60] or "cookie"
        attrs: dict[str, str] = {}
        for piece in pieces[1:]:
            key, sep, attr_value = piece.partition("=")
            key = key.strip().lower()
            if key:
                attrs[key] = attr_value.strip().lower() if sep else ""
        missing = []
        if "secure" not in attrs:
            missing.append("Secure")
        if "httponly" not in attrs:
            missing.append("HttpOnly")
        if attrs.get("samesite", "") not in ("strict", "lax"):
            missing.append("SameSite")
        if missing:
            found.append((name, missing))
    return found


def _check_cookie_flags(entry: dict[str, Any]) -> list[dict[str, str]]:
    items = _cookie_flag_items(_response(entry))
    if not items:
        return []
    leads = []
    for name, missing in items:
        leads.append(
            _lead(
                "cookie_flags",
                entry,
                f"cookie {name!r} is missing {', '.join(missing)} (value not shown)",
            )
        )
    return leads


def _check_source_maps(entry: dict[str, Any]) -> list[dict[str, str]]:
    req, resp = _request(entry), _response(entry)
    leads: list[dict[str, str]] = []
    url = str(req.get("url") or "")
    try:
        path = urlsplit(url).path or ""
    except ValueError:
        path = ""
    status = resp.get("status")
    if path.lower().endswith(".map") and isinstance(status, int) and 200 <= status < 300:
        leads.append(_lead("source_maps", entry, f"source map file answered {status}"))
    source_map_header = _header(resp, "sourcemap").strip()
    stored_ref = str(resp.get("source_map_ref") or "").strip()
    body = str(resp.get("body") or "")[:MAX_BODY_SCAN]
    body_ref, body_mentions_map = source_map_scan(body)
    reference = source_map_header or stored_ref or body_ref
    if reference:
        safe_ref = mask_sensitive_text(reference, None)
        leads.append(_lead("source_maps", entry, f"response points at source map {safe_ref!r}"))
    elif not leads and (bool(resp.get("source_map_mentioned")) or body_mentions_map):
        leads.append(_lead("source_maps", entry, "response body references a .js.map source map"))
    return leads


def _check_secrets(entry: dict[str, Any]) -> list[dict[str, str]]:
    resp = _response(entry)
    body = str(resp.get("body") or "")[:MAX_BODY_SCAN]
    names = secret_pattern_names(body)
    stored_names = resp.get("secret_patterns")
    if isinstance(stored_names, list):
        for item in stored_names:
            name = str(item)
            if name in SECRET_PATTERNS and name not in names:
                names.append(name)
    excerpt = ""
    if names:
        masked_body = mask_secret_matches(body)[0]
        position = masked_body.find("[redacted:")
        if position >= 0:
            start = max(0, position - 20)
            excerpt = masked_body[start : start + 120]
    header_hits: list[str] = []
    for key, value in _header_pairs(resp):
        if key in ("content-length", "date", "server", "content-type"):
            continue
        found = secret_pattern_names(value)
        for name in found:
            label = f"header {key}:{name}"
            if label not in header_hits and len(header_hits) < 10:
                header_hits.append(label)
    if not names and not header_hits:
        return []
    parts = []
    if names:
        parts.append("body patterns: " + ", ".join(names))
    if header_hits:
        parts.append("header patterns: " + ", ".join(header_hits))
    detail = "secret-like data in response (" + "; ".join(parts) + "); values removed"
    if excerpt:
        detail += f" near {excerpt!r}"
    return [_lead("secrets", entry, detail)]


def _check_open_routes(entry: dict[str, Any]) -> list[dict[str, str]]:
    req, resp = _request(entry), _response(entry)
    status = resp.get("status")
    if not isinstance(status, int) or not 200 <= status < 300:
        return []
    if _has_header(req, "cookie") or _has_header(req, "authorization"):
        return []
    identity = str(req.get("identity") or "")
    if identity not in ("", "none"):
        # Recorded headers alone cannot prove the answer was anonymous.
        return []
    url = str(req.get("url") or "")
    try:
        path = urlsplit(url).path or "/"
    except ValueError:
        path = "/"
    media = _media_type(resp)
    looks_sensitive = (
        media == "application/json" or "json" in media or bool(API_LIKE_PATH.match(path))
    )
    if not looks_sensitive or path == "/":
        return []
    method = str(req.get("method") or "GET").upper()
    return [
        _lead(
            "open_routes",
            entry,
            f"{method} {path} answered {status} without a Cookie or Authorization header "
            f"(identity={identity or 'unknown'}); check whether it needs a login",
        )
    ]


def _check_security_headers(entry: dict[str, Any]) -> list[dict[str, str]]:
    req, resp = _request(entry), _response(entry)
    status = resp.get("status")
    if not isinstance(status, int) or not 200 <= status < 300:
        return []
    media = _media_type(resp)
    if "html" not in media:
        return []
    missing: list[str] = []
    if not _has_header(resp, "content-security-policy"):
        missing.append("Content-Security-Policy")
    if not _has_header(resp, "x-content-type-options"):
        missing.append("X-Content-Type-Options")
    csp = " ".join(_header_values(resp, "content-security-policy")).lower()
    if not _has_header(resp, "x-frame-options") and "frame-ancestors" not in csp:
        missing.append("X-Frame-Options")
    if not _has_header(resp, "referrer-policy"):
        missing.append("Referrer-Policy")
    url = str(req.get("url") or "")
    if url.lower().startswith("https://") and not _has_header(resp, "strict-transport-security"):
        missing.append("Strict-Transport-Security")
    if not missing:
        return []
    return [_lead("security_headers", entry, "HTML answer is missing " + ", ".join(missing))]


def _check_allowed_methods(entry: dict[str, Any]) -> list[dict[str, str]]:
    req, resp = _request(entry), _response(entry)
    leads: list[dict[str, str]] = []
    advertise: list[str] = []
    for value in _header_values(resp, "allow"):
        for piece in value.split(","):
            method = piece.strip().upper()
            if method and method not in advertise:
                advertise.append(method)
    risky = sorted(method for method in advertise if method in RISKY_METHODS)
    if risky:
        leads.append(_lead("allowed_methods", entry, "Allow header lists " + ", ".join(risky)))
    method = str(req.get("method") or "GET").upper()
    status = resp.get("status")
    if method in ("TRACE", "CONNECT") and isinstance(status, int) and 200 <= status < 300:
        detail = f"server answered {method} with {status}"
        if not any(lead["detail"] == detail for lead in leads):
            leads.append(_lead("allowed_methods", entry, detail))
    return leads


CHECKS = (
    ("cors", _check_cors),
    ("cookie_flags", _check_cookie_flags),
    ("source_maps", _check_source_maps),
    ("secrets", _check_secrets),
    ("open_routes", _check_open_routes),
    ("security_headers", _check_security_headers),
    ("allowed_methods", _check_allowed_methods),
)


def run_checks(
    entries: Iterable[dict[str, Any]],
    *,
    limit: int | None = MAX_DEFAULT_LEADS,
) -> list[dict[str, str]]:
    """Run every passive check over recorded traffic. Pure: no I/O, no network."""
    if limit is not None and (
        isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_LEADS
    ):
        raise ValueError(f"limit must be an integer between 1 and {MAX_LEADS}")
    cap = MAX_LEADS if limit is None else limit
    leads: list[dict[str, str]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        for _name, check in CHECKS:
            for lead in check(entry):
                if len(leads) >= cap:
                    return leads
                leads.append(lead)
    return leads


def format_checks(
    entries: Iterable[dict[str, Any]],
    *,
    limit: int = MAX_DEFAULT_LEADS,
) -> str:
    """Bounded text report. Every line is labelled Lead, not proof."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("limit must be an integer between 1 and 100")
    items = [entry for entry in entries if isinstance(entry, dict)]
    all_leads = run_checks(items, limit=None)
    shown = all_leads[:limit]
    header = (
        f"Passive traffic checks over {len(items)} recorded exchange(s). Passive only: "
        "no new requests were sent, no budget was spent and nothing is marked tested or "
        "proven. Every line is a Lead, not proof."
    )
    if not items:
        return header + "\nNo recorded HTTP traffic to check."
    if not all_leads:
        return (
            header + "\nNo passive leads found in the recorded answers. A clean check is not proof "
            "that the target is safe."
        )
    lines = [header, f"Leads, not proof: {len(all_leads)} (showing up to {limit})."]
    used = len(header) + len(lines[-1])
    hidden = len(all_leads) - len(shown)
    omitted_by_size = 0
    for lead in shown:
        line = (
            f"[Lead, not proof] {lead['request_id']} {lead['method']} {lead['url']} "
            f"{lead['check']}: {lead['detail']}"
        )
        if used + len(line) + 1 > MAX_OUTPUT_CHARS - 120:
            omitted_by_size += 1
            continue
        lines.append(line)
        used += len(line) + 1
    hidden += omitted_by_size
    if hidden:
        lines.append(f"... and {hidden} more lead(s) not shown.")
    return "\n".join(lines)
