"""Structured coverage report for a case: API surface, route matrix, leads, evidence and limits.

Pure over the case dict, except for the optional traffic list passed by callers.
Used by `coverage.json` artifacts, `gotiq export --format coverage`, the CLI
`gotiq surface` command, `gotiq next` and the MCP `gotiq_coverage` tool.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from gotiq import __version__
from gotiq.fingerprint import finding_fingerprint, match_known, proof_hash
from gotiq.gates import report_recorded
from gotiq.store import now_iso
from gotiq.surface import (
    WRITE_METHODS,
    ledger,
    match_endpoints,
    normalize_path,
    summarize,
)

# Fixed bug classes that route facts map to. Ids are stable and ordered.
CLASS_IDS: tuple[str, ...] = (
    "idor",
    "ssrf",
    "file-path",
    "csrf",
    "graphql",
    "xss",
    "sqli",
    "ssti",
    "auth-bypass",
)

CLASS_LABELS: dict[str, str] = {
    "idor": "IDOR / BOLA",
    "ssrf": "SSRF",
    "file-path": "File upload / path traversal",
    "csrf": "CSRF / state change",
    "graphql": "GraphQL",
    "xss": "XSS",
    "sqli": "SQL injection",
    "ssti": "Template injection",
    "auth-bypass": "Auth bypass",
}

_CLASS_ORDER = {cid: index for index, cid in enumerate(CLASS_IDS)}

_URL_TOKENS = {
    "url",
    "uri",
    "link",
    "href",
    "callback",
    "redirect",
    "next",
    "dest",
    "destination",
    "target",
    "webhook",
    "proxy",
    "domain",
    "host",
    "feed",
    "source",
    "src",
    "endpoint",
    "return",
    "continue",
    "image",
    "avatar",
    "path",
}
_FILE_TOKENS = {
    "file",
    "files",
    "filename",
    "filepath",
    "upload",
    "attachment",
    "attachments",
    "document",
    "documents",
    "doc",
    "photo",
    "image",
    "avatar",
    "media",
    "archive",
    "csv",
    "pdf",
    "template",
    "import",
}
_ID_TOKENS = {"id", "uuid", "guid", "uid", "pk", "key"}
_FILE_PATH_SEGMENTS = {"upload", "uploads", "files", "file", "attachments", "import"}
_GRAPHQL_SEGMENTS = {"graphql", "gql", "graphiql"}

_XSS_PATTERN = re.compile(
    r"(?i)(<\s*script|<\s*img|<\s*svg|onerror\s*=|onload\s*=|javascript:|<\s*iframe|<\s*body)"
)
_SQLI_PATTERN = re.compile(
    r"(?i)('|--|/\*|\bunion\b|\bselect\b|\bsleep\s*\(|\bwaitfor\b|\bpg_sleep\b|"
    r"\bor\s+1\s*=\s*1|\band\s+1\s*=\s*2|;drop\b)"
)
_SSTI_PATTERN = re.compile(r"(\{\{|\}\}|\$\{|<%|%>|#\{|%\{|\*\{)")
_GRAPHQL_PATTERN = re.compile(r"(?i)(^\s*(query|mutation|subscription)\b|\{\s*[A-Za-z_]\w*\s*[({])")
_GRAPHQL_PATH = re.compile(r"(?i)(^|/)(graphql|gql|graphiql)(/|$)")
_UUID_SEGMENT = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEX_ID_SEGMENT = re.compile(r"^[0-9a-f]{8,64}$", re.I)
_URLISH_VALUE = re.compile(
    r"(?i)^(https?://|//|localhost|127\.0\.0\.1|169\.254\.|\[::1\]|[\w.-]+\.[a-z]{2,}(:\d+)?(/|$))"
)
_MULTIPART_NAME = re.compile(r'name="([^"]+)"')
_MULTIPART_FILE = re.compile(r'filename="([^"]*)"')


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _tokens(name: str) -> set[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return {part for part in re.split(r"[^a-zA-Z0-9]+", spaced.lower()) if part}


def _is_url_param(name: str) -> bool:
    tokens = _tokens(name)
    return bool(tokens & _URL_TOKENS) or name.lower().endswith(("_url", "url", "_uri", "uri"))


def _is_file_param(name: str) -> bool:
    tokens = _tokens(name)
    return bool(tokens & _FILE_TOKENS)


def _is_id_param(name: str) -> bool:
    tokens = _tokens(name)
    return bool(tokens & _ID_TOKENS) or name.lower().endswith(("_id", "id"))


def _is_id_segment(segment: str) -> bool:
    return bool(
        segment.isdigit()
        or _UUID_SEGMENT.match(segment)
        or (_HEX_ID_SEGMENT.match(segment) and any(ch.isdigit() for ch in segment))
    )


def _path_placeholders(path: str) -> list[str]:
    return [m.group(1) for m in re.finditer(r"\{([^{}/]+)\}", path)]


def _normalize_route_path(raw_path: str) -> str:
    path = normalize_path(raw_path or "/") or "/"
    return path


def classify_bug_class(raw: Any) -> str:
    """Map a free-text bug class to one of the fixed class ids, or ''."""
    text_value = _text(raw).lower()
    if not text_value:
        return ""
    compact = re.sub(r"[^a-z0-9]+", " ", text_value).strip()
    if not compact:
        return ""
    checks: tuple[tuple[str, tuple[str, ...]], ...] = (
        (
            "auth-bypass",
            (
                "auth bypass",
                "authentication bypass",
                "broken authentication",
                "auth-bypass",
                "bypass auth",
            ),
        ),
        (
            "idor",
            (
                "idor",
                "bola",
                "insecure direct object",
                "broken access control",
                "access control",
                "object level",
            ),
        ),
        ("ssrf", ("ssrf", "server side request forgery", "server-side request forgery")),
        (
            "file-path",
            (
                "path traversal",
                "directory traversal",
                "file upload",
                "file-upload",
                "lfi",
                "local file inclusion",
            ),
        ),
        ("csrf", ("csrf", "state change", "state-change", "state changing", "mass assignment")),
        ("graphql", ("graphql", "gql")),
        ("sqli", ("sqli", "sql injection", "sql-injection", "nosql injection", "nosql")),
        ("ssti", ("ssti", "template injection", "template-injection", "server side template")),
        ("xss", ("xss", "cross site scripting", "cross-site scripting", "html injection")),
    )
    for cid, needles in checks:
        if any(needle in compact for needle in needles):
            return cid
    return ""


def _extract_request(
    method: str, url: str, body: Any = "", content_type: str = ""
) -> dict[str, Any]:
    """Return path, parameter names and values from one request."""
    method_text = _text(method).upper()
    url_text = _text(url)
    try:
        parts = urlsplit(url_text) if "://" in url_text else urlsplit("http://x" + url_text)
    except ValueError:
        parts = None
    path = parts.path if parts is not None else "/"
    if not path.startswith("/"):
        path = "/" + path
    params: dict[str, str] = {}
    if parts is not None and parts.query:
        for name, value in parse_qsl(parts.query, keep_blank_values=True):
            params[name] = value
    body_text = body if isinstance(body, str) else ""
    media = (content_type or "").split(";", 1)[0].strip().lower()
    files: list[str] = []
    if body_text:
        stripped = body_text.lstrip()
        parsed_body: Any = None
        if media == "application/json" or stripped.startswith("{") or stripped.startswith("["):
            try:
                parsed_body = json.loads(body_text)
            except (ValueError, RecursionError):
                parsed_body = None
        if isinstance(parsed_body, dict):
            for key, value in parsed_body.items():
                if isinstance(value, (str, int, float, bool)) or value is None:
                    params[str(key)] = "" if value is None else str(value)
                else:
                    params[str(key)] = json.dumps(value, ensure_ascii=False)
        elif media == "application/x-www-form-urlencoded" or (
            "=" in body_text and "&" in body_text and not stripped.startswith(("{", "["))
        ):
            for name, value in parse_qsl(body_text, keep_blank_values=True):
                params[name] = value
        elif media.startswith("multipart/form-data") or "filename=" in body_text:
            for name in _MULTIPART_NAME.findall(body_text):
                params[name] = params.get(name, "")
            files = [item for item in _MULTIPART_FILE.findall(body_text)]
        elif media == "application/graphql" or _GRAPHQL_PATTERN.search(body_text):
            params["query"] = body_text
    return {
        "method": method_text,
        "path": _normalize_route_path(path),
        "params": params,
        "files": files,
        "content_type": media,
        "raw_body": body_text,
        "raw_url": url_text,
    }


def _looks_reflected(values: list[str], response_body: str) -> bool:
    if not response_body:
        return False
    for value in values:
        text_value = value.strip()
        if len(text_value) < 3:
            continue
        if text_value.lower() in ("true", "false", "null", "undefined", "none"):
            continue
        if text_value in response_body:
            return True
    return False


def probe_signals(
    method: str,
    url: str,
    body: Any = "",
    content_type: str = "",
    response_body: str = "",
    identity: str = "operator",
) -> dict[str, Any]:
    """Work out which bug classes one recorded request actually probes."""
    info = _extract_request(method, url, body, content_type)
    params: dict[str, str] = info["params"]
    names = list(params)
    values = [value for value in params.values() if value]
    all_text = "\n".join([info["raw_url"], info["raw_body"], *values])
    signals: set[str] = set()
    if any(_XSS_PATTERN.search(value) for value in values) or _XSS_PATTERN.search(info["raw_url"]):
        signals.add("xss")
    reflected = _looks_reflected(values, response_body)
    if reflected:
        signals.add("xss")
    if any(_SQLI_PATTERN.search(value) for value in values) or _SQLI_PATTERN.search(
        info["raw_url"]
    ):
        signals.add("sqli")
    if any(_SSTI_PATTERN.search(value) for value in values) or _SSTI_PATTERN.search(
        info["raw_url"]
    ):
        signals.add("ssti")
    if any(
        _is_url_param(name) and value and _URLISH_VALUE.search(value)
        for name, value in params.items()
    ) or re.search(r"(?i)(https?://|127\.0\.0\.1|169\.254\.|localhost)", all_text):
        signals.add("ssrf")
    path_lower = info["path"].lower()
    if (
        any(_is_file_param(name) and value for name, value in params.items())
        or info["files"]
        or info["content_type"].startswith("multipart/form-data")
        or any(part in _FILE_PATH_SEGMENTS for part in path_lower.strip("/").split("/"))
        or re.search(r"(?i)(\.\./|\.\.%2f|%2e%2e|/etc/passwd|\.\.\\)", all_text)
        or any(_is_file_param(name) for name in names)
    ):
        signals.add("file-path")
    if (
        _GRAPHQL_PATTERN.search(info["raw_body"])
        or _GRAPHQL_PATH.search(info["path"])
        or info["method"].startswith(("QUERY ", "MUTATION ", "SUBSCRIPTION "))
        or (isinstance(body, str) and '"query"' in body)
    ):
        signals.add("graphql")
    segments = [unquote(segment) for segment in info["path"].split("/") if segment]
    if any(_is_id_segment(segment) for segment in segments) or any(
        _is_id_param(name) and value for name, value in params.items()
    ):
        signals.add("idor")
    if info["method"] in WRITE_METHODS or info["method"] in ("POST", "PUT", "PATCH", "DELETE"):
        signals.add("csrf")
    if _text(identity).lower() in ("none", "custom"):
        signals.add("auth-bypass")
    ordered = sorted(signals, key=lambda cid: _CLASS_ORDER.get(cid, 99))
    return {
        "params": sorted(set(names)),
        "signals": ordered,
        "reflected": reflected,
        "graphql": "graphql" in signals,
        "content_type": info["content_type"],
    }


def route_facts(endpoint: dict[str, Any]) -> dict[str, Any]:
    """Route facts from the endpoint record and its recorded tests."""
    method = _text(endpoint.get("method")).upper()
    path = _text(endpoint.get("path")) or "/"
    raw_params = endpoint.get("params")
    param_names: set[str] = set()
    if isinstance(raw_params, list):
        param_names.update(
            str(item) for item in raw_params if isinstance(item, str) and item.strip()
        )
    tests = [item for item in _as_list(endpoint.get("tests")) if isinstance(item, dict)]
    reflected = False
    auth_seen = False
    content_types: list[str] = []
    test_signals: set[str] = set()
    for test in tests:
        for name in _as_list(test.get("params")):
            if isinstance(name, str) and name.strip():
                param_names.add(name)
        if test.get("reflected") is True:
            reflected = True
        status = test.get("status")
        if isinstance(status, int) and not isinstance(status, bool) and status in (401, 403):
            auth_seen = True
        if isinstance(test.get("content_type"), str) and test["content_type"]:
            content_types.append(test["content_type"].split(";", 1)[0].strip().lower())
        for signal in _as_list(test.get("signals")):
            if isinstance(signal, str):
                test_signals.add(signal)
        url_text = _text(test.get("url"))
        if url_text:
            info = _extract_request(
                _text(test.get("method")) or method,
                url_text,
                test.get("body", ""),
                _text(test.get("content_type")),
            )
            param_names.update(info["params"])
            if info["files"]:
                param_names.add("file")
            if info["content_type"].startswith("multipart/form-data"):
                content_types.append("multipart/form-data")
    placeholders = _path_placeholders(path)
    segments = [unquote(segment) for segment in path.split("/") if segment]
    has_id = (
        bool(placeholders)
        or any(_is_id_segment(segment) for segment in segments)
        or any(_is_id_param(name) for name in param_names)
    )
    takes_url = any(_is_url_param(name) for name in param_names)
    takes_file = (
        any(_is_file_param(name) for name in param_names)
        or any(segment.lower() in _FILE_PATH_SEGMENTS for segment in segments)
        or any(item.startswith("multipart/form-data") for item in content_types)
        or "file-path" in test_signals
    )
    changes_state = method in WRITE_METHODS or method.startswith(
        ("MUTATION ", "POST", "PUT", "PATCH", "DELETE")
    )
    graphql = (
        bool(_text(endpoint.get("graphql_type")))
        or method.startswith(("QUERY ", "MUTATION ", "SUBSCRIPTION "))
        or bool(_GRAPHQL_PATH.search(path))
    )
    auth_required = endpoint.get("auth_required") is True or auth_seen
    has_params = bool(param_names) or bool(placeholders)
    return {
        "has_id": has_id,
        "takes_url": takes_url,
        "takes_file": takes_file,
        "changes_state": changes_state,
        "graphql": graphql,
        "reflects_input": reflected,
        "auth_required": auth_required,
        "has_params": has_params,
        "params": sorted(param_names),
    }


def applicable_classes(facts: dict[str, Any]) -> list[str]:
    """Fixed table from route facts to the bug classes that apply."""
    classes: set[str] = set()
    if facts.get("has_id"):
        classes.add("idor")
    if facts.get("takes_url"):
        classes.add("ssrf")
    if facts.get("takes_file"):
        classes.add("file-path")
    if facts.get("changes_state"):
        classes.add("csrf")
    if facts.get("graphql"):
        classes.add("graphql")
    if facts.get("has_params") or facts.get("reflects_input"):
        classes.update(("xss", "sqli", "ssti"))
    if facts.get("auth_required"):
        classes.add("auth-bypass")
    return sorted(classes, key=lambda cid: _CLASS_ORDER.get(cid, 99))


def _scope_users(case: dict[str, Any]) -> list[str]:
    scope = _as_dict(case.get("scope"))
    for key in ("identities", "users", "accounts"):
        raw = scope.get(key)
        if not isinstance(raw, list):
            continue
        names: list[str] = []
        for item in raw:
            if isinstance(item, str) and item.strip():
                name = item.strip()
            elif isinstance(item, dict):
                name = ""
                for field_name in ("name", "user", "username", "id", "label"):
                    value = item.get(field_name)
                    if isinstance(value, str) and value.strip():
                        name = value.strip()
                        break
            else:
                name = ""
            if name and name not in names:
                names.append(name)
        if names:
            return names
    return ["operator", "none"]


def _ordered_users(users: set[str], known: list[str]) -> list[str]:
    ordered = [user for user in known if user in users]
    ordered += sorted(user for user in users if user not in ordered)
    return ordered


def _route_key(method: str, path: str) -> tuple[str, str]:
    method_text = _text(method).upper() or "GET"
    return method_text, _normalize_route_path(path)


def _target_route(target: Any) -> tuple[str, str]:
    text_value = _text(target)
    if not text_value:
        return "", ""
    method = ""
    rest = text_value
    words = text_value.split(None, 1)
    if words and words[0].upper() in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
        method = words[0].upper()
        rest = words[1].strip() if len(words) > 1 else ""
    match = re.match(r"^(\S+)\s+(?:on|at)\s+(\S+)$", rest, re.IGNORECASE)
    route_part = match.group(1) if match else rest
    if "://" in route_part:
        try:
            parts = urlsplit(route_part)
            route_part = parts.path or "/"
        except ValueError:
            route_part = route_part.split("://", 1)[-1]
            route_part = "/" + route_part.split("/", 1)[-1] if "/" in route_part else "/"
    path = route_part.split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("/"):
        path = "/" + path
    return method, _normalize_route_path(path)


def _route_matches(route_path: str, wanted_path: str) -> bool:
    if route_path == wanted_path:
        return True
    route_segments = route_path.split("/")
    wanted_segments = wanted_path.split("/")
    if len(route_segments) != len(wanted_segments):
        return False
    for pattern, segment in zip(route_segments, wanted_segments, strict=True):
        if pattern.startswith("{") and pattern.endswith("}"):
            continue
        if segment.startswith("{") and segment.endswith("}"):
            continue
        if pattern != segment:
            return False
    return True


def _probe_from_entry(entry: dict[str, Any], request_id: str, source: str) -> dict[str, Any] | None:
    request = _as_dict(entry.get("request"))
    response = _as_dict(entry.get("response"))
    method = _text(request.get("method")).upper()
    url = _text(request.get("url"))
    if not method or not url:
        return None
    status = response.get("status")
    failed = bool(entry.get("error")) and not response
    headers = _as_dict(request.get("headers"))
    raw_content_type = (
        headers.get("Content-Type") or headers.get("content-type") or response.get("content_type")
    )
    content_type = raw_content_type if isinstance(raw_content_type, str) else ""
    body = request.get("body")
    raw_response_body = response.get("body")
    response_body = raw_response_body if isinstance(raw_response_body, str) else ""
    identity = _text(request.get("identity")) or "operator"
    signals = probe_signals(
        method, url, body if isinstance(body, str) else "", content_type, response_body, identity
    )
    return {
        "request_id": request_id,
        "source": source,
        "method": method,
        "url": url,
        "path": url,
        "status": status if isinstance(status, int) and not isinstance(status, bool) else None,
        "failed": failed,
        "identity": identity,
        "params": signals["params"],
        "signals": signals["signals"],
        "reflected": signals["reflected"],
        "graphql": signals["graphql"],
        "content_type": signals["content_type"],
        "classes": [],
    }


def _evidence_probes(case: dict[str, Any]) -> list[dict[str, Any]]:
    probes: list[dict[str, Any]] = []
    for item in _as_list(case.get("evidence")):
        if not isinstance(item, dict):
            continue
        request_id = _text(item.get("request_id")) or _text(item.get("id"))
        if item.get("decided_by_code") is True or _text(item.get("kind")) in (
            "checker",
            "checker_run",
            "check",
        ):
            exchange = _as_dict(item.get("exchange"))
            probe = _probe_from_entry(exchange, request_id, "checker") if exchange else None
            classes: list[str] = []
            bug_class = classify_bug_class(item.get("bug_class"))
            if bug_class:
                classes.append(bug_class)
            if isinstance(item.get("classes"), list):
                for raw in item["classes"]:
                    mapped = classify_bug_class(raw)
                    if mapped and mapped not in classes:
                        classes.append(mapped)
            explicit = item.get("harness_tested") is not False
            if probe is None:
                # Checker runs can still name a route and class without a stored exchange.
                method = _text(item.get("method")).upper()
                url = _text(item.get("url"))
                if method and url:
                    probe = _probe_from_entry(
                        {"request": {"method": method, "url": url, "body": item.get("body", "")}},
                        request_id,
                        "checker",
                    )
            if probe is not None:
                probe["classes"] = classes
                if explicit:
                    probe["checker_ok"] = True
                probes.append(probe)
            continue
        recorded_exchange = item.get("exchange")
        if not isinstance(recorded_exchange, dict) or item.get("recorded") is not True:
            continue
        probe = _probe_from_entry(recorded_exchange, request_id, "evidence")
        if probe is None:
            continue
        account = _text(item.get("account"))
        if account:
            probe["identity"] = account
        probes.append(probe)
    for run in _as_list(case.get("checker_runs")):
        if not isinstance(run, dict):
            continue
        method = _text(run.get("method") or "GET").upper()
        url = _text(run.get("url"))
        path = _text(run.get("path"))
        if not url and path:
            url = path
        if not url:
            continue
        bug_class = classify_bug_class(run.get("bug_class"))
        if not bug_class:
            continue
        status = run.get("status")
        request_ids = run.get("request_ids")
        request_id = (
            _text(run.get("request_id"))
            or (str(request_ids[0]) if isinstance(request_ids, list) and request_ids else "")
            or _text(run.get("id"))
        )
        signals = probe_signals(
            method, url, run.get("body", ""), "", "", _text(run.get("identity")) or "operator"
        )
        probes.append(
            {
                "request_id": request_id,
                "source": "checker",
                "method": method,
                "url": url,
                "status": status
                if isinstance(status, int) and not isinstance(status, bool)
                else 200,
                "failed": False,
                "identity": _text(run.get("identity")) or "operator",
                "params": signals["params"],
                "signals": sorted(
                    {*signals["signals"], bug_class}, key=lambda cid: _CLASS_ORDER.get(cid, 99)
                ),
                "reflected": signals["reflected"],
                "graphql": signals["graphql"],
                "content_type": signals["content_type"],
                "classes": [bug_class],
                "checker_ok": True,
            }
        )
    return probes


def _probe_valid(probe: dict[str, Any]) -> bool:
    if probe.get("failed"):
        return False
    status = probe.get("status")
    if not isinstance(status, int) or isinstance(status, bool):
        return False
    return 200 <= status < 300


def _probe_counts_class(probe: dict[str, Any], bug_class: str, facts: dict[str, Any]) -> bool:
    if not _probe_valid(probe):
        return False
    signals = {str(item) for item in _as_list(probe.get("signals"))}
    classes = {str(item) for item in _as_list(probe.get("classes"))}
    if bug_class in signals or bug_class in classes:
        return True
    method = _text(probe.get("method")).upper()
    if bug_class == "csrf" and (method in WRITE_METHODS or method.startswith("MUTATION ")):
        return True
    if bug_class == "xss" and probe.get("reflected") is True:
        return True
    # A valid request to a GraphQL route or with a GraphQL body tests it.
    if bug_class == "graphql" and (probe.get("graphql") is True or facts.get("graphql")):
        return True
    return bool(
        bug_class == "auth-bypass"
        and facts.get("auth_required")
        and _text(probe.get("identity")).lower() in ("none", "custom")
    )


def _user_label(probe: dict[str, Any]) -> str:
    identity = _text(probe.get("identity")) or "operator"
    return identity


def route_coverage(case: dict[str, Any]) -> dict[str, Any]:
    """Coverage by route, applicable bug class and user from recorded harness tests."""
    users = _scope_users(case)
    endpoints = ledger(case)
    route_map: dict[tuple[str, str], dict[str, Any]] = {}

    def ensure_route(
        method: str, path: str, endpoint: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        key = _route_key(method, path)
        existing = route_map.get(key)
        if existing is not None:
            if endpoint is not None and existing.get("endpoint") is None:
                existing["endpoint"] = endpoint
            return existing
        item: dict[str, Any] = {
            "method": key[0],
            "path": key[1],
            "route": f"{key[0]} {key[1]}",
            "endpoint": endpoint,
            "probes": [],
            "references": [],
        }
        route_map[key] = item
        return item

    for endpoint in endpoints:
        if not isinstance(endpoint, dict):
            continue
        method = _text(endpoint.get("method")) or "GET"
        path = _text(endpoint.get("path")) or "/"
        item = ensure_route(method, path, endpoint)
        for test in _as_list(endpoint.get("tests")):
            if not isinstance(test, dict):
                continue
            test_method = _text(test.get("method")).upper() or method.upper()
            test_url = _text(test.get("url"))
            test_path = ""
            if test_url:
                try:
                    test_path = urlsplit(test_url).path or "/"
                except ValueError:
                    test_path = "/"
            probe = {
                "request_id": _text(test.get("request_id")) or _text(test.get("source")),
                "source": "ledger",
                "method": test_method,
                "url": test_url,
                "status": test.get("status"),
                "failed": bool(test.get("failed")),
                "identity": _text(test.get("identity")) or "operator",
                "params": [
                    str(name) for name in _as_list(test.get("params")) if isinstance(name, str)
                ],
                "signals": [
                    str(name) for name in _as_list(test.get("signals")) if isinstance(name, str)
                ],
                "reflected": test.get("reflected") is True,
                "graphql": test.get("graphql") is True,
                "content_type": _text(test.get("content_type")),
                "classes": [
                    str(name) for name in _as_list(test.get("classes")) if isinstance(name, str)
                ],
                "account": _text(test.get("account")),
                "target_path": test_path,
            }
            item["probes"].append(probe)
        reference = _text(endpoint.get("test_reference"))
        if reference:
            item["references"].append(reference)

    for probe in _evidence_probes(case):
        method = _text(probe.get("method")).upper()
        url = _text(probe.get("url"))
        try:
            path = urlsplit(url).path or "/"
        except ValueError:
            path = "/"
        matches = match_endpoints(endpoints, method, url)
        if matches:
            endpoint = matches[0]
            route_key = _route_key(
                _text(endpoint.get("method")) or method, _text(endpoint.get("path")) or path
            )
            item = route_map.get(route_key) or ensure_route(method, path, endpoint)
        else:
            item = ensure_route(method, path)
        probe.setdefault("target_path", path)
        item["probes"].append(probe)

    # Attach agent claims by hypothesis to the route they name.
    route_claims: dict[tuple[str, str], dict[str, set[str]]] = {}
    for hyp in _as_list(case.get("hypotheses")):
        if not isinstance(hyp, dict):
            continue
        cid = classify_bug_class(hyp.get("bug_class"))
        if not cid:
            continue
        target_method, target_path = _target_route(hyp.get("target"))
        hid = _text(hyp.get("id")) or "H-?"
        for item in route_map.values():
            if target_method and item["method"] != target_method:
                continue
            if not _route_matches(item["path"], target_path):
                continue
            claims = route_claims.setdefault((item["method"], item["path"]), {})
            claims.setdefault(cid, set()).add(hid)

    routes: list[dict[str, Any]] = []
    pairs: list[dict[str, Any]] = []
    by_user: dict[str, int] = {user: 0 for user in users}
    for item in route_map.values():
        endpoint = item.get("endpoint") or {"method": item["method"], "path": item["path"]}
        # Route facts see both the endpoint record and the extra recorded probes.
        probe_summary_tests = []
        for probe in item["probes"]:
            probe_summary_tests.append(
                {
                    "method": probe.get("method"),
                    "url": probe.get("url"),
                    "params": probe.get("params"),
                    "signals": probe.get("signals"),
                    "reflected": probe.get("reflected"),
                    "status": probe.get("status"),
                    "content_type": probe.get("content_type"),
                    "body": "",
                }
            )
        facts_endpoint = {
            **endpoint,
            "tests": [*_as_list(endpoint.get("tests")), *probe_summary_tests],
        }
        facts = route_facts(facts_endpoint)
        classes = applicable_classes(facts)
        route_entry = {
            "route": item["route"],
            "method": item["method"],
            "path": item["path"],
            "endpoint_id": _text((endpoint or {}).get("id")),
            "facts": facts,
            "classes": classes,
            "agent_says": {"references": list(item["references"])},
        }
        route_pairs: list[dict[str, Any]] = []
        for cid in classes:
            request_ids: list[str] = []
            pair_users: set[str] = set()
            for probe in item["probes"]:
                if not _probe_counts_class(probe, cid, facts):
                    continue
                rid = _text(probe.get("request_id"))
                if rid and rid not in request_ids:
                    request_ids.append(rid)
                pair_users.add(_user_label(probe))
                if probe.get("account"):
                    pair_users.add(_text(probe.get("account")))
            claim_ids = sorted(route_claims.get((item["method"], item["path"]), {}).get(cid, set()))
            pair = {
                "route": item["route"],
                "method": item["method"],
                "path": item["path"],
                "endpoint_id": route_entry["endpoint_id"],
                "bug_class": cid,
                "label": CLASS_LABELS[cid],
                "facts": facts,
                "harness": {
                    "tested": bool(request_ids),
                    "request_ids": request_ids,
                    "users": _ordered_users(pair_users, users),
                },
                "agent_says": {
                    "claimed": bool(claim_ids),
                    "hypothesis_ids": claim_ids,
                    "users": [],
                },
            }
            route_pairs.append(pair)
            pairs.append(pair)
            if request_ids:
                for user in pair_users:
                    by_user[user] = by_user.get(user, 0) + 1
        route_entry["pairs"] = route_pairs
        routes.append(route_entry)

    tested = sum(1 for pair in pairs if pair["harness"]["tested"])
    untested = len(pairs) - tested
    least: list[dict[str, Any]] = []
    for pair in pairs:
        if pair["harness"]["tested"]:
            continue
        missing_users = [user for user in users if user not in pair["harness"]["users"]]
        hint = f"Try a {pair['label']} check on {pair['route']} with a recorded probe"
        if missing_users:
            hint += f" as {', '.join(missing_users[:3])}"
        least.append(
            {
                "route": pair["route"],
                "method": pair["method"],
                "path": pair["path"],
                "bug_class": pair["bug_class"],
                "label": pair["label"],
                "hint": hint,
            }
        )
    next_hint = ""
    if pairs:
        if least:
            shown = "; ".join(f"{item['route']} [{item['label']}]" for item in least[:3])
            next_hint = (
                f"Coverage next: {tested} of {len(pairs)} route and class pair(s) have a recorded "
                f"test. Least tested: {shown}."
            )
        else:
            next_hint = (
                f"Coverage next: every applicable route and class pair ({len(pairs)}) has a "
                "recorded test."
            )
    return {
        "classes": dict(CLASS_LABELS),
        "users": users,
        "routes": routes,
        "pairs": pairs,
        "pairs_total": len(pairs),
        "tested": tested,
        "untested": untested,
        "least_tested": least,
        "by_user": by_user,
        "next_hint": next_hint,
    }


def coverage_report(case: dict[str, Any]) -> dict[str, Any]:
    """Summarize what was tested, skipped, proven and left open."""
    surface = summarize(case)
    if surface.get("dropped"):
        surface["dropped_note"] = f"{surface['dropped']} not recorded (endpoint cap)"
    if surface.get("not_reached"):
        surface["not_reached_note"] = f"{surface['not_reached']} not reached (request budget spent)"
    raw_hyps = _as_list(case.get("hypotheses"))
    hypotheses: list[dict[str, Any]] = []
    counts = {"open": 0, "proven": 0, "not_reproduced": 0, "inconclusive": 0, "dropped": 0}
    findings_summary = {"total": 0, "new": 0, "known": 0}
    for hyp in raw_hyps:
        if not isinstance(hyp, dict):
            continue
        status = str(hyp.get("status") or "open")
        if status not in counts:
            counts[status] = 0
        counts[status] += 1
        is_known = False
        if status == "proven":
            info = finding_fingerprint(case, hyp)
            proof_digest = proof_hash(hyp.get("proof"))
            is_known = match_known(case, info["fingerprint"], proof_digest) is not None
            findings_summary["total"] += 1
            findings_summary["known" if is_known else "new"] += 1
        hypotheses.append(
            {
                "id": hyp.get("id", ""),
                "title": hyp.get("title", ""),
                "bug_class": hyp.get("bug_class", ""),
                "status": status,
                "severity": hyp.get("severity", ""),
                "known": is_known,
                "expected": is_known,
                "evidence_ids": _as_list(hyp.get("evidence_ids")),
                "has_proof": bool(str(hyp.get("proof") or "").strip()),
            }
        )
    raw_evidence = _as_list(case.get("evidence"))
    evidence = [item for item in raw_evidence if isinstance(item, dict)]
    report = _as_dict(case.get("report"))
    usage = _as_dict(case.get("usage"))
    scope = _as_dict(case.get("scope"))
    configured_identities = [
        {"name": str(item.get("name")), "role": str(item.get("role") or "")}
        for item in _as_list(scope.get("identities"))
        if isinstance(item, dict) and item.get("name")
    ]
    used_identities = sorted(
        {
            str(endpoint.get("identity"))
            for endpoint in _as_list(surface.get("endpoints"))
            if isinstance(endpoint, dict) and endpoint.get("identity")
        }
    )
    report_coverage = [item for item in _as_list(report.get("coverage")) if item is not None]
    closed = str(case.get("status", "")) == "closed"
    recorded = report_recorded(case)
    open_hypotheses = counts.get("open", 0) + counts.get("unconfirmed", 0)
    complete = closed or (
        surface["untested"] == 0 and open_hypotheses == 0 and recorded and not closed
    )
    return {
        "version": __version__,
        "generated_at": now_iso(),
        "case_id": str(case.get("id", "")),
        "title": str(case.get("title", "")),
        "status": str(case.get("status", "")),
        "stage": str(case.get("stage", "")),
        "complete": bool(complete),
        "report_recorded": recorded,
        "closed": closed,
        "surface": surface,
        "identities": {
            "configured": configured_identities,
            "used": used_identities,
        },
        "route_coverage": route_coverage(case),
        "hypotheses": {"counts": counts, "entries": hypotheses},
        "findings": findings_summary,
        "evidence": {
            "total": len(evidence),
            "redacted": sum(1 for item in evidence if item.get("redacted") is True),
        },
        "report_coverage": report_coverage,
        "usage": {
            "http_requests": usage.get("http_requests", 0),
            "turns": usage.get("turns", 0),
        },
    }


def export_coverage(case: dict[str, Any]) -> str:
    """Render the coverage report as formatted JSON."""
    return json.dumps(coverage_report(case), indent=2, ensure_ascii=False) + "\n"
