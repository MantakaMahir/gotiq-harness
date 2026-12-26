"""Structured coverage report for a case: API surface, route matrix, leads, evidence and limits.

Pure over the case dict, except for the optional traffic list passed by callers.
Used by `coverage.json` artifacts, `kaiken export --format coverage`, the CLI
`kaiken surface` command, `kaiken next` and the MCP `kaiken_coverage` tool.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from kaiken import __version__
from kaiken.fingerprint import finding_fingerprint, match_known, proof_hash
from kaiken.gates import report_recorded
from kaiken.redact import SECRET_HEADER_NAMES
from kaiken.store import now_iso
from kaiken.surface import (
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

# Attack signals. Each one matches input a normal visitor does not send, so an ordinary
# word, name, id or link in a request never counts as a test.
_XSS_PATTERN = re.compile(
    r"(?i)<\s*(?:script|svg|iframe|object|embed|math)\b|"
    r"\bon(?:error|load|click|focus|blur|toggle|begin|mouse\w+|pointer\w+|animation\w+)\s*=|"
    r"javascript:[^\s]*[(`=]"
)
# Any tag, or a quote that closes an attribute, is a probe in a URL. Request bodies may
# hold ordinary rich text, so they need the active markup above.
_MARKUP_PATTERN = re.compile(r"(?i)<[a-z!/][^<>@]*>|[\"']\s*/?>")
MAX_SIGNAL_CHARS = 50_000
_SQL_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_SQLI_PATTERN = re.compile(
    r"(?i)\b(?:or|and)\b[\s(]+(?:\d+|'[^']*'?|\"[^\"]*\"?)\s*(?:=|<>|!=|<|>|\blike\b)|"
    r"\bunion\b[\s(]+(?:(?:all|distinct)\b[\s(]*)?select\b|\bselect\s*(?:\*|@@)|"
    r"\b(?:pg_)?sleep\s*\(\s*[\d.]+\s*\)|\bbenchmark\s*\(|\bwaitfor\s+delay\b|"
    r"['\")\d]\s*(?:order|group)\s+by\s+\d|['\"]\s*\|\||"
    r";\s*(?:drop\s+table|select\s.{0,80}\bfrom\b|insert\s+into|delete\s+from|"
    r"update\s+\w+\s+set|exec\s+\w|declare\s+@)|"
    r"['\")][ \t]*#$|['\")\d][ \t]*(?:--[ \t-]*|/\*.*)$"
)
_OPEN_QUOTE = re.compile(r"^\S*'$|^(?:\S*\D)?\"$")
_NOSQL_PATTERN = re.compile(r"(?:^|[\[{\"'])\$(?:ne|gte?|lte?|regex|where|nin|in|exists|or)\b")
_SSTI_PATTERN = re.compile(
    r"(?i)(?:\{\{|\$\{|#\{|%\{|\*\{|<%=?|\{%)"
    r"[^{}%]*(?:\d'?\s*[*+/-]\s*'?\d|[()\[\]]|\b(?:config|self|constructor|__\w+__)\b)|"
    r"\$\{\{<%"
)
_TRAVERSAL_PATTERN = re.compile(
    r"(?i)(?<!\.)\.\.(?:;?/|\\)|\.{4,}[/\\]+|/etc/(?:passwd|hosts|shadow)\b|/proc/self\b|"
    r"\b(?:win|boot)\.ini\b|\b(?:php|file)://|/web-inf/|\x00"
)
_UNSAFE_UPLOAD_NAME = re.compile(
    r"(?i)\.\.|[/\\\x00;]|\.(?:php\d?|phtml|phar|jspx?|aspx?|ashx|cgi|shtml|htaccess)(?:\.|$)"
)
_ACTIVE_CONTENT = re.compile(r"(?i)<\?php|<%@\s*page|<jsp:|<\s*script|<!entity")
_GRAPHQL_PROBE = re.compile(r"__schema\b|__type\s*\(")
_CALLBACK_HOST = re.compile(
    r"(?i)(?:^|\.)(?:oast\.\w+|interact\.sh|oastify\.com|burpcollaborator\.net|dnslog\.cn|"
    r"webhook\.site|requestbin\.\w+|canarytokens\.com)$"
)
_CALLBACK_PATH = re.compile(r"/oob/[A-Za-z0-9_-]{16}(?![A-Za-z0-9_-])")
_LOCAL_HOST = re.compile(
    r"(?i)(?:^|\.)(?:localhost|internal|nip\.io|sslip\.io)$|^0x[0-9a-f]+$|^\d+$"
)
_LOCAL_SCHEMES = {"file", "gopher", "dict", "ldap", "ftp", "tftp", "jar"}
_SIGN_IN_SEGMENTS = {
    "login",
    "log-in",
    "signin",
    "sign-in",
    "signup",
    "sign-up",
    "register",
    "token",
    "session",
    "sessions",
    "auth",
}
_GRAPHQL_PATTERN = re.compile(r"(?i)(^\s*(query|mutation|subscription)\b|\{\s*[A-Za-z_]\w*\s*[({])")
_GRAPHQL_PATH = re.compile(r"(?i)(^|/)(graphql|gql|graphiql)(/|$)")
_UUID_SEGMENT = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEX_ID_SEGMENT = re.compile(r"^[0-9a-f]{8,64}$", re.I)
_MULTIPART_PART = re.compile(
    r'name="([^"\r\n]*)"(?:[^\r\n]*?filename="([^"\r\n]*)")?[^\r\n]*'
    r"(?:\r?\n[^\r\n]+)*\r?\n\r?\n(.*?)(?=\r?\n--|\Z)",
    re.DOTALL,
)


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


def _json_leaves(value: Any) -> list[str]:
    """Every key and text value in a JSON body, so nesting never looks like a payload."""
    found: list[str] = []
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            found.extend(str(key) for key in item)
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, str) and item:
            found.append(item)
    return found


def _decoded(value: str) -> str:
    """The value after repeated percent encoding is undone."""
    for _ in range(3):
        plain = unquote(value)
        if plain == value:
            break
        value = plain
    return value


def _site(url: str) -> tuple[str, int]:
    """Host and port of a URL. All names of this machine count as one host."""
    parts = urlsplit(url)
    host = (parts.hostname or "").rstrip(".").lower()
    port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    return ("localhost" if host in ("127.0.0.1", "::1") else host), port


def _points_inside(value: str, request_url: str) -> bool:
    """True when a value sends the server to an internal address or a callback listener."""
    text = value.strip()
    if _CALLBACK_PATH.search(text):
        return True
    if text.startswith("//"):
        text = "http:" + text
    elif "://" not in text:
        # A bare address or localhost is a target only when it is the whole value.
        if not re.match(r"^(?:localhost|\[[0-9a-fA-F:.]+\]|\d+(?:\.\d+){3})(?:[:/]\S*)?$", text):
            return False
        text = "http://" + text
    try:
        scheme = urlsplit(text).scheme.lower()
        host = (urlsplit(text).hostname or "").rstrip(".")
        same = _site(text) == _site(request_url)
    except ValueError:
        return False
    if scheme in _LOCAL_SCHEMES:
        return True
    if scheme not in ("http", "https") or not host or same:
        return False
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        return bool(_LOCAL_HOST.search(host) or _CALLBACK_HOST.search(host))


def _foreign_origin(headers: dict[str, Any], request_url: str) -> bool:
    """True when the request says it was started by another site."""
    lowered = {str(name).lower(): _text(value) for name, value in headers.items()}
    if lowered.get("sec-fetch-site", "").lower() == "cross-site":
        return True
    try:
        return any(
            value.lower() == "null" or _site(value) != _site(request_url)
            for value in (lowered.get("origin", ""), lowered.get("referer", ""))
            if value
        )
    except ValueError:
        return True


def object_key(method: str, url: str, body: str) -> str:
    """Same key only for the same method, address, parameters and body."""
    try:
        parts = urlsplit(url)
        query = sorted(parse_qsl(parts.query, keep_blank_values=True))
        where = [parts.netloc.lower(), parts.path or "/", query]
    except ValueError:
        where = [url]
    raw = json.dumps([method, where, body], ensure_ascii=True)
    return hashlib.sha256(raw.encode("ascii")).hexdigest()[:16]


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
    file_contents: list[str] = []
    leaves: list[str] = []
    if body_text:
        stripped = body_text.lstrip()
        parsed_body: Any = None
        if media == "application/json" or stripped.startswith("{") or stripped.startswith("["):
            try:
                parsed_body = json.loads(body_text)
            except (ValueError, RecursionError):
                parsed_body = None
        if isinstance(parsed_body, (dict, list)):
            leaves = _json_leaves(parsed_body)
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
            for match in _MULTIPART_PART.finditer(body_text):
                name, filename, content = match.groups()
                params[name] = "" if filename is not None else content
                if filename is not None:
                    files.append(filename)
                    file_contents.append(content)
        elif media == "application/graphql" or _GRAPHQL_PATTERN.search(body_text):
            params["query"] = body_text
    return {
        "method": method_text,
        "path": _normalize_route_path(path),
        "raw_path": parts.path if parts is not None else "",
        "params": params,
        "query": [
            item
            for pair in (
                parse_qsl(parts.query, keep_blank_values=True) if parts is not None else []
            )
            for item in pair
        ],
        "body_values": leaves
        or [value for value in params.values() if value and body_text]
        or ([body_text] if media.startswith("text/") or not media else []),
        "files": files,
        "file_contents": file_contents,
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
    *,
    headers: dict[str, Any] | None = None,
    credentialed: bool | None = None,
) -> dict[str, Any]:
    """Work out which bug classes one recorded request actually attacks.

    ``signals`` holds only classes with a real payload or attack condition. Route shape, an
    id in the path, an echoed word or a normal write is not one. Access control needs two
    users on the same object, so it is decided over all requests in route_coverage().
    """
    sent = headers if isinstance(headers, dict) else {}
    if not content_type:
        content_type = next(
            (_text(value) for name, value in sent.items() if str(name).lower() == "content-type"),
            "",
        )
    info = _extract_request(method, url, body, content_type)
    params: dict[str, str] = info["params"]
    path_text = _decoded(info["raw_path"])
    url_values = [_decoded(value) for value in [*info["query"], path_text]]
    body_values = [_decoded(value) for value in info["body_values"]]
    values = [value[:MAX_SIGNAL_CHARS] for value in (*url_values, *body_values)]
    signals: set[str] = set()
    if any(_XSS_PATTERN.search(value) for value in values) or any(
        _MARKUP_PATTERN.search(value) for value in url_values
    ):
        signals.add("xss")
    if any(
        _SQLI_PATTERN.search(_SQL_COMMENT.sub(" ", value))
        or _NOSQL_PATTERN.search(value)
        or (_OPEN_QUOTE.search(value) and value.count(value[-1]) % 2 == 1)
        for value in values
    ):
        signals.add("sqli")
    if any(_SSTI_PATTERN.search(value) for value in values):
        signals.add("ssti")
    if any(_points_inside(value, info["raw_url"]) for value in values):
        signals.add("ssrf")
    if (
        any(_TRAVERSAL_PATTERN.search(value) for value in values)
        or any(_UNSAFE_UPLOAD_NAME.search(name) for name in info["files"])
        or any(_ACTIVE_CONTENT.search(content) for content in info["file_contents"])
    ):
        signals.add("file-path")
    graphql = bool(
        _GRAPHQL_PATTERN.search(info["raw_body"])
        or _GRAPHQL_PATH.search(info["path"])
        or info["method"].startswith(("QUERY ", "MUTATION ", "SUBSCRIPTION "))
        or (isinstance(body, str) and '"query"' in body)
    )
    batched = info["raw_body"].lstrip().startswith("[") and info["raw_body"].count('"query"') > 1
    if graphql and (batched or any(_GRAPHQL_PROBE.search(value) for value in values)):
        signals.add("graphql")
    if info["method"] in WRITE_METHODS and _foreign_origin(sent, info["raw_url"]):
        signals.add("csrf")
    if credentialed is None:
        credentialed = any(str(name).lower() in SECRET_HEADER_NAMES for name in sent)
    who = _text(identity).lower()
    signs_in = path_text.rstrip("/").rsplit("/", 1)[-1].lower() in _SIGN_IN_SEGMENTS
    if (who == "none" or (who == "custom" and not credentialed)) and not signs_in:
        signals.add("auth-bypass")
    names = {*params, *(["file"] if info["files"] else [])}
    return {
        "params": sorted(names),
        "signals": sorted(signals, key=lambda cid: _CLASS_ORDER.get(cid, 99)),
        "reflected": _looks_reflected([value for value in params.values() if value], response_body),
        "graphql": graphql,
        "content_type": info["content_type"],
        "object": object_key(info["method"], info["raw_url"], info["raw_body"]),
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


def _configured_users(case: dict[str, Any]) -> list[str]:
    """Named users from the scope, or an empty list."""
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
    return []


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


def _probe_from_entry(
    entry: dict[str, Any], request_id: str, source: str, identity: str = "operator"
) -> dict[str, Any] | None:
    request = _as_dict(entry.get("request"))
    response = _as_dict(entry.get("response"))
    method = _text(request.get("method")).upper()
    url = _text(request.get("url"))
    if not method or not url:
        return None
    status = response.get("status")
    body = request.get("body")
    raw_response_body = response.get("body")
    signals = probe_signals(
        method,
        url,
        body if isinstance(body, str) else "",
        "",
        raw_response_body if isinstance(raw_response_body, str) else "",
        identity,
        headers=_as_dict(request.get("headers")),
    )
    return {
        "request_id": request_id,
        "source": source,
        "method": method,
        "url": url,
        "status": status if isinstance(status, int) and not isinstance(status, bool) else None,
        "failed": bool(entry.get("error")) and not response,
        "identity": identity,
        "classes": [],
        **signals,
    }


# What a harness checker tests. The others fit several classes, so a linked finding decides.
_CHECKER_CLASSES = {
    "sqli": "sqli",
    "ssti": "ssti",
    "path_traversal": "file-path",
    "path_bypass": "auth-bypass",
}


def _sent_as(item: dict[str, Any], users: list[str]) -> str:
    """The user a request was sent as. The traffic log decides, not the agent's label."""
    logged = _text(item.get("request_identity"))
    if logged:
        return logged
    if item.get("request_via"):
        return "unnamed"  # shell and browser requests have no recorded user
    # Evidence from before the log facts were kept: only a configured user name counts.
    account = _text(item.get("account"))
    return account if account in users else "operator"


def _answered(item: dict[str, Any], *, control: bool = False) -> bool:
    exchange = _as_dict(item.get("exchange"))
    status = _as_dict(exchange.get("response")).get("status")
    if not isinstance(status, int) or isinstance(status, bool):
        # The browser log has no status. A request it could not send is marked as an error.
        return item.get("request_via") == "browser" and not exchange.get("error")
    return status != 429 and not (control and status >= 500)


def _compared(attack: dict[str, Any], controls: list[dict[str, Any]]) -> bool:
    """True when a recorded attack has a recorded control that was a different request."""
    if _text(attack.get("kind")) == "engine_proof":
        return bool(controls)  # the harness ran both and compared them already

    def sent(item: dict[str, Any]) -> tuple[Any, str]:
        request = _as_dict(_as_dict(item.get("exchange")).get("request"))
        return request, _text(item.get("request_identity")) or _text(item.get("account"))

    return _answered(attack) and any(
        _answered(control, control=True) and sent(control) != sent(attack) for control in controls
    )


def _evidence_probes(case: dict[str, Any], users: list[str]) -> list[dict[str, Any]]:
    """Recorded requests cited as evidence, with the classes the harness itself decided."""
    proofs = {
        _text(proof.get("id")): proof
        for proof in _as_list(case.get("engine_proofs"))
        if isinstance(proof, dict)
    }
    evidence = [
        item
        for item in _as_list(case.get("evidence"))
        if isinstance(item, dict)
        and item.get("recorded") is True
        and isinstance(item.get("exchange"), dict)
        # An imported HAR file is not traffic the harness sent.
        and item.get("request_via") != "har"
    ]
    linked: dict[str, set[str]] = {}
    tested: dict[str, set[str]] = {}
    for hyp in _as_list(case.get("hypotheses")):
        if not isinstance(hyp, dict):
            continue
        cid = classify_bug_class(hyp.get("bug_class"))
        if not cid:
            continue
        cited = {_text(value) for value in _as_list(hyp.get("evidence_ids"))}
        items = [
            item
            for item in evidence
            if _text(item.get("id")) in cited
            or (_text(hyp.get("id")) and item.get("hypothesis_id") == hyp.get("id"))
        ]
        for item in items:
            linked.setdefault(_text(item.get("id")), set()).add(cid)
        controls = [item for item in items if item.get("role") == "control"]
        for item in items:
            if (
                item.get("role") == "attack"
                and item.get("decided_by_code") is not True
                and _compared(item, controls)
            ):
                tested.setdefault(_text(item.get("id")), set()).add(cid)
    probes: list[dict[str, Any]] = []
    for item in evidence:
        evidence_id = _text(item.get("id"))
        probe = _probe_from_entry(
            item["exchange"],
            _text(item.get("request_id")) or evidence_id,
            "evidence",
            _sent_as(item, users),
        )
        if probe is None:
            continue
        classes = set(tested.get(evidence_id, set()))
        proof = proofs.get(_text(item.get("engine_proof_id")))
        if item.get("decided_by_code") is True and proof is not None:
            probe["source"] = "checker"
            # The checker sends variants of one route, so the result belongs to its target.
            method, _, target = _text(proof.get("target")).partition(" ")
            if target and method.isalpha():
                probe["route"] = (method.upper(), target)
            if proof.get("verdict") in ("confirmed", "not_confirmed"):
                checker = _text(proof.get("checker"))
                if checker in _CHECKER_CLASSES:
                    classes = {_CHECKER_CLASSES[checker]}
                elif evidence_id in linked:
                    classes = linked[evidence_id]
                elif checker == "canary":
                    # Planted data came back to a reader. That is an access control result.
                    classes = {"idor"}
                elif checker in ("timing", "callback"):
                    classes = set(probe["signals"]) - {"auth-bypass", "csrf"}
        probe["classes"] = sorted(classes)
        probes.append(probe)
    return probes


def _probe_valid(probe: dict[str, Any]) -> bool:
    if probe.get("failed"):
        return False
    status = probe.get("status")
    if not isinstance(status, int) or isinstance(status, bool):
        return False
    return 200 <= status < 300


def _probe_counts_class(probe: dict[str, Any], bug_class: str) -> bool:
    if bug_class in _as_list(probe.get("classes")):
        return True
    # Access control is a comparison between users. See _access_comparisons().
    return (
        bug_class != "idor" and bug_class in _as_list(probe.get("signals")) and _probe_valid(probe)
    )


def _access_comparisons(probes: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Requests that show who can reach one object: same request, different users.

    One of them must have worked. The others count when the app answered, also with a
    refusal, because a refusal is the result of a real access test.
    """
    groups: dict[str, list[dict[str, Any]]] = {}
    seen: set[str] = set()
    for probe in probes:
        status = probe.get("status")
        answered = isinstance(status, int) and status < 500 and status != 429
        request_id = _text(probe.get("request_id"))
        # Evidence repeats a request the ledger already holds.
        if request_id in seen or probe.get("identity") == "unnamed":
            continue
        if probe.get("object") and answered and not probe.get("failed"):
            seen.add(request_id)
            groups.setdefault(str(probe["object"]), []).append(probe)
    found: dict[str, list[dict[str, Any]]] = {"idor": [], "auth-bypass": []}
    for group in groups.values():
        guests = [
            probe
            for probe in group
            if probe.get("identity") == "none" or "auth-bypass" in _as_list(probe.get("signals"))
        ]
        members = [probe for probe in group if probe not in guests]
        if not any(_probe_valid(probe) for probe in members):
            continue
        if len({_text(probe.get("identity")) for probe in members}) > 1:
            found["idor"] += members
        found["auth-bypass"] += guests
    return found


def route_coverage(case: dict[str, Any]) -> dict[str, Any]:
    """Coverage by route, applicable bug class and user from recorded harness tests."""
    configured = _configured_users(case)
    users = configured or ["operator", "none"]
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
            probe = {
                "request_id": _text(test.get("request_id")) or _text(test.get("source")),
                "source": "ledger",
                "method": test_method,
                "url": _text(test.get("url")),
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
                "object": _text(test.get("object")),
                "classes": [],
            }
            item["probes"].append(probe)
        reference = _text(endpoint.get("test_reference"))
        if reference:
            item["references"].append(reference)

    for probe in _evidence_probes(case, configured):
        method, url = probe.get("route") or (probe["method"], probe["url"])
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
        compared = _access_comparisons(item["probes"])
        # A class the harness really tested is always listed, also when the route facts
        # alone would not suggest it.
        attacked = {
            cid
            for probe in item["probes"]
            for cid in CLASS_IDS
            if cid != "auth-bypass" and _probe_counts_class(probe, cid)
        } | {cid for probe in item["probes"] for cid in _as_list(probe.get("classes"))}
        classes = sorted(
            {*applicable_classes(facts), *attacked}, key=lambda cid: _CLASS_ORDER.get(cid, 99)
        )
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
                if not _probe_counts_class(probe, cid) and probe not in compared.get(cid, []):
                    continue
                rid = _text(probe.get("request_id"))
                if rid and rid not in request_ids:
                    request_ids.append(rid)
                pair_users.add(_text(probe.get("identity")) or "operator")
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
                    # Named users that have not run this test yet.
                    "missing_users": [
                        user for user in configured if request_ids and user not in pair_users
                    ],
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
            gaps = [pair for pair in pairs if pair["harness"]["missing_users"]]
            if gaps:
                first = gaps[0]
                next_hint += (
                    f" {len(gaps)} pair(s) are not tested as every named user, for example "
                    f"{first['route']} [{first['label']}] as "
                    f"{', '.join(first['harness']['missing_users'][:3])}."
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
