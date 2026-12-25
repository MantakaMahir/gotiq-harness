# Adapted from ARTEX and changed. This file is licensed under the AGPL-3.0, not
# under Apache-2.0. See THIRD_PARTY_NOTICES.md.
"""Deterministic request probing and response comparison helpers.

Pure helpers over plain requests and injected send callbacks. The runner never
touches the network itself: callers supply a sender that enforces scope, budget,
approvals and logging. Response comparison removes reflected input and unstable
noise so a verdict is based on a real difference.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import quote, quote_plus, unquote, urlsplit, urlunsplit

from gotiq.errors import HarnessError

PLACES = ("query", "form", "json", "path", "cookie", "header")
FRAMING_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "te",
        "trailer",
        "upgrade",
        "expect",
    }
)
MAX_SQLI_REQUESTS = 16
MAX_BATCH_PROBES = 25
DEFAULT_BATCH_VALUES = ["'", '"', "{{7*7}}", "<i>x</i>", "../../etc/passwd", "${7*7}", "1"]
MAX_VALUE_CHARS = 200
MAX_PAGE_BYTES = 400_000
MAX_PAGE_TOKENS = 60_000
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$")
_NUMBER_RE = re.compile(r"^-?\d{1,18}$")
_SENSITIVE_NAMES = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "session",
)
_SENSITIVE_HEADERS = frozenset({"authorization", "cookie", "x-api-key", "proxy-authorization"})
_BLOCK_PHRASES = (
    "access denied",
    "request blocked",
    "captcha",
    "cloudflare",
    "web application firewall",
    "not acceptable",
)


@dataclass
class RequestSpec:
    method: str = "GET"
    url: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body: str | None = None


@dataclass
class ProbeAnswer:
    status: int
    headers: dict[str, str]
    body: str
    request_id: str = ""
    error: str = ""
    elapsed_ms: int = 0


@dataclass
class Page:
    status: int
    location: str
    words: frozenset[str]
    order: tuple[str, ...]
    unusable: bool = False


# ---- request mutation ------------------------------------------------------


def header_value(headers: dict[str, str] | Any, name: str) -> str:
    """Case-insensitive header lookup."""
    if not isinstance(headers, dict):
        return ""
    wanted = name.lower()
    for key, value in headers.items():
        if str(key).lower() == wanted:
            return value if isinstance(value, str) else str(value)
    return ""


def _with_header(headers: dict[str, str], name: str, value: str) -> dict[str, str]:
    out: dict[str, str] = {}
    replaced = False
    wanted = name.lower()
    for key, current in headers.items():
        if str(key).lower() == wanted:
            if not replaced:
                out[str(key)] = value
                replaced = True
            continue
        out[str(key)] = current
    if not replaced:
        out[name] = value
    return out


def _body_text(spec: RequestSpec) -> str:
    return spec.body if isinstance(spec.body, str) else ""


def _pair_value(raw: str, name: str) -> str | None:
    for pair in raw.split("&") if raw else []:
        key, sep, value = pair.partition("=")
        if unquote(key.replace("+", " ")) == name:
            return unquote(value.replace("+", " ")) if sep else ""
    return None


def _set_pair(raw: str, name: str, value: str) -> str:
    encoded = quote(value, safe="")
    if not raw:
        return f"{quote(name, safe='')}={encoded}"
    pairs = raw.split("&")
    for index, pair in enumerate(pairs):
        key, sep, existing = pair.partition("=")
        if unquote(key.replace("+", " ")) == name:
            if sep and unquote(existing.replace("+", " ")) == value and existing == encoded:
                return raw
            pairs[index] = f"{key}={encoded}"
            return "&".join(pairs)
    pairs.append(f"{quote(name, safe='')}={encoded}")
    return "&".join(pairs)


def _url_parts(spec: RequestSpec) -> tuple[Any, str]:
    try:
        parts = urlsplit(spec.url)
    except ValueError as exc:
        raise HarnessError(f"the URL cannot be parsed: {exc}") from None
    return parts, parts.query


def _is_json_body(spec: RequestSpec) -> bool:
    text = _body_text(spec).strip()
    return text.startswith(("{", "["))


def _form_allowed(spec: RequestSpec) -> bool:
    if _is_json_body(spec):
        try:
            json.loads(_body_text(spec))
            return False
        except ValueError:
            pass
    content_type = header_value(spec.headers, "content-type").lower()
    return content_type == "" or "application/x-www-form-urlencoded" in content_type


def _json_root(spec: RequestSpec) -> Any:
    text = _body_text(spec)
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        raise HarnessError("the request body is not JSON") from None


def _json_path(root: Any, name: str) -> list[str]:
    if isinstance(root, dict) and name in root:
        return [name]
    return name.split(".")


def _json_get(root: Any, name: str) -> str:
    path = _json_path(root, name)
    node = root
    for key in path:
        if isinstance(node, dict):
            if key not in node:
                raise HarnessError(f"the JSON body has no field {name!r}")
            node = node[key]
        elif isinstance(node, list):
            if not key.isdigit() or int(key) >= len(node):
                raise HarnessError(f"the JSON body has no field {name!r}")
            node = node[int(key)]
        else:
            raise HarnessError(f"the JSON body has no field {name!r}")
    if isinstance(node, (dict, list)):
        raise HarnessError(
            f"the JSON field {name!r} holds an object or a list: name a field inside it"
        )
    if node is None:
        return ""
    if isinstance(node, bool):
        return "true" if node else "false"
    if isinstance(node, str):
        return node
    return json.dumps(node)


def _json_set(root: Any, name: str, value: str) -> None:
    path = _json_path(root, name)
    node = root
    for index, key in enumerate(path):
        last = index == len(path) - 1
        if isinstance(node, dict):
            if last:
                node[key] = value
                return
            if key not in node:
                raise HarnessError(f"the JSON body has no field {name!r}")
            node = node[key]
        elif isinstance(node, list):
            if not key.isdigit() or int(key) >= len(node):
                raise HarnessError(f"the JSON body has no field {name!r}")
            if last:
                node[int(key)] = value
                return
            node = node[int(key)]
        else:
            raise HarnessError(f"the JSON body has no field {name!r}")


def _cookie_pairs(raw: str) -> list[str]:
    return [part.strip() for part in raw.split(";") if part.strip()]


def _cookie_find(raw: str, name: str) -> str:
    for part in _cookie_pairs(raw):
        key, _, value = part.partition("=")
        if key.strip() == name:
            return value.strip()
    return ""


def _cookie_encode(value: str) -> str:
    out: list[str] = []
    for char in value:
        code = ord(char)
        if code <= 32 or char in ";," or code == 0x7F:
            out.append(f"%{code:02X}")
        else:
            out.append(char)
    return "".join(out)


def _cookie_set(raw: str, name: str, value: str) -> str:
    encoded = _cookie_encode(value)
    parts = _cookie_pairs(raw)
    for index, part in enumerate(parts):
        key, _, _ = part.partition("=")
        if key.strip() == name:
            parts[index] = f"{key.strip()}={encoded}"
            return "; ".join(parts)
    parts.append(f"{name}={encoded}")
    return "; ".join(parts)


def _valid_place(place: str) -> None:
    if place not in PLACES:
        raise HarnessError(f"in has to be one of: {', '.join(PLACES)}")


def _header_probe_name(param: str) -> str:
    name = param.strip() if isinstance(param, str) else ""
    if not name or not _HEADER_NAME_RE.fullmatch(name):
        raise HarnessError(f"invalid header name {param!r}")
    if name.lower() in FRAMING_HEADERS:
        raise HarnessError(f"the header {name} frames or routes the request: it cannot be probed")
    return name


def _check_header_value(value: str) -> None:
    if any(char in value for char in ("\r", "\n", "\x00")):
        raise HarnessError("a header value cannot hold CR, LF or NUL")


def find_value(spec: RequestSpec, param: str, place: str = "") -> tuple[str, str]:
    """Locate a parameter and return (place, old value)."""
    if not isinstance(param, str) or not param:
        raise HarnessError("param is required")
    if place:
        _valid_place(place)
        places = [place]
    else:
        places = ["query", "form", "json"]
    for candidate in places:
        if candidate == "query":
            _, query = _url_parts(spec)
            value = _pair_value(query, param)
            if value is not None:
                return "query", value
            if place:
                raise HarnessError(f"the request has no parameter {param!r} in its query")
        elif candidate == "form":
            if not _form_allowed(spec):
                if place:
                    raise HarnessError("the request body is not a URL-encoded form")
                continue
            value = _pair_value(_body_text(spec), param)
            if value is not None:
                return "form", value
            if place:
                raise HarnessError(f"the request has no parameter {param!r} in its form body")
        elif candidate == "json":
            root = _json_root(spec) if place else _try_json(spec)
            if root is None:
                if place:
                    # _json_root raises for invalid JSON; this is JSON null or not JSON.
                    raise HarnessError("the JSON body has no field " + repr(param))
                continue
            if place:
                return "json", _json_get(root, param)
            try:
                value = _json_get(root, param)
            except HarnessError:
                continue
            return "json", value
        elif candidate == "path":
            _, path = _path_segment_value(spec, param, strict=True)
            return "path", path
        elif candidate == "cookie":
            raw = header_value(spec.headers, "cookie")
            return "cookie", _cookie_find(raw, param)
        elif candidate == "header":
            name = _header_probe_name(param)
            return "header", header_value(spec.headers, name)
    raise HarnessError(
        f"the request has no parameter {param!r} in its query, form or JSON body: "
        "give the name as it is in the request, or set in"
    )


def _try_json(spec: RequestSpec) -> Any:
    if not _is_json_body(spec):
        return None
    try:
        root = json.loads(_body_text(spec))
    except (ValueError, RecursionError):
        return None
    return root if isinstance(root, (dict, list)) else None


def _path_segment_value(spec: RequestSpec, param: str, *, strict: bool) -> tuple[list[str], str]:
    parts = urlsplit(spec.url)
    segments = parts.path.split("/")
    for index in range(len(segments) - 1, 0, -1):
        if unquote(segments[index]) == param:
            return segments, unquote(segments[index])
    if strict:
        raise HarnessError(
            f"the path has no segment {param!r}: for in=path, param is the segment as it is now"
        )
    return segments, ""


def with_value(spec: RequestSpec, place: str, param: str, value: str) -> RequestSpec:
    """Return a copy of spec with param set to value in the given place."""
    _valid_place(place)
    if not isinstance(value, str):
        raise HarnessError("probe value must be a string")
    out = RequestSpec(
        method=spec.method,
        url=spec.url,
        headers=dict(spec.headers),
        body=spec.body,
    )
    if place == "query":
        parts, query = _url_parts(spec)
        out.url = urlunsplit(
            (parts.scheme, parts.netloc, parts.path, _set_pair(query, param, value), parts.fragment)
        )
        return out
    if place == "form":
        if not _form_allowed(spec):
            raise HarnessError("the request body is not a URL-encoded form")
        out.body = _set_pair(_body_text(spec), param, value)
        if not any(str(key).lower() == "content-type" for key in out.headers):
            out.headers["Content-Type"] = "application/x-www-form-urlencoded"
        return out
    if place == "json":
        root = _json_root(spec)
        if not isinstance(root, (dict, list)):
            raise HarnessError("the JSON body must be an object or a list")
        _json_set(root, param, value)
        out.body = json.dumps(root, ensure_ascii=False, separators=(",", ":"))
        return out
    if place == "path":
        parts = urlsplit(spec.url)
        segments = parts.path.split("/")
        matched = False
        for index in range(len(segments) - 1, 0, -1):
            if unquote(segments[index]) == param:
                segments[index] = quote(value, safe="")
                matched = True
                break
        if not matched:
            raise HarnessError(
                f"the path has no segment {param!r}: for in=path, param is the segment as it is now"
            )
        out.url = urlunsplit(
            (parts.scheme, parts.netloc, "/".join(segments), parts.query, parts.fragment)
        )
        return out
    if place == "cookie":
        raw = header_value(spec.headers, "cookie")
        out.headers = _with_header(out.headers, "Cookie", _cookie_set(raw, param, value))
        return out
    name = _header_probe_name(param)
    _check_header_value(value)
    existing = ""
    for key in spec.headers:
        if str(key).lower() == name.lower():
            existing = str(key)
            break
    out.headers = _with_header(out.headers, existing or name, value)
    return out


# ---- response comparison ---------------------------------------------------


def restore_reflection(text: str, sent: str, original: str) -> str:
    """Put the original value back where the response echoes the sent value."""
    if not text or not sent or sent == original:
        return text
    forms: dict[str, str] = {}

    def add(form: str, replacement: str) -> None:
        if form:
            forms.setdefault(form, replacement)

    add(sent, original)
    add(html.escape(sent, quote=True), html.escape(original, quote=True))
    add(html.escape(sent, quote=False), html.escape(original, quote=False))
    add(quote(sent, safe=""), quote(original, safe=""))
    add(quote(sent), quote(original))
    add(quote_plus(sent), quote_plus(original))
    add(json.dumps(sent)[1:-1], json.dumps(original)[1:-1])
    if not forms:
        return text
    pattern = re.compile("|".join(re.escape(key) for key in sorted(forms, key=len, reverse=True)))
    return pattern.sub(lambda match: forms[match.group(0)], text)


def _json_path_key(path: str) -> str:
    return path or "/"


def _json_tokens(value: Any) -> tuple[list[str], bool]:
    tokens: list[str] = []
    used = 0
    unusable = False

    def visit(node: Any, key: str) -> None:
        nonlocal used, unusable
        if unusable:
            return
        place = _json_path_key(key)
        if isinstance(node, dict):
            token = f"{place}={{}}"
            if not _add_token(tokens, token, used, MAX_PAGE_BYTES - used):
                unusable = True
                return
            used += len(token) + 1
            if len(tokens) > MAX_PAGE_TOKENS:
                unusable = True
                return
            for child_key, child in node.items():
                escaped = str(child_key).replace("~", "~0").replace("/", "~1")
                visit(child, f"{key}/{escaped}" if key else escaped)
        elif isinstance(node, list):
            token = f"{place}=[{len(node)}]"
            if not _add_token(tokens, token, used, MAX_PAGE_BYTES - used):
                unusable = True
                return
            used += len(token) + 1
            if len(tokens) > MAX_PAGE_TOKENS:
                unusable = True
                return
            for child in node:
                visit(child, f"{key}/#")
        else:
            if node is None:
                text = "null"
            elif isinstance(node, bool):
                text = "true" if node else "false"
            elif isinstance(node, str):
                text = node
            elif isinstance(node, (int, float)):
                text = json.dumps(node)
            else:
                text = str(node)
            token = f"{place}={text}"
            if len(token) > MAX_PAGE_BYTES - used:
                unusable = True
                return
            tokens.append(token)
            used += len(token) + 1
            if len(tokens) > MAX_PAGE_TOKENS:
                unusable = True

    visit(value, "")
    return sorted(set(tokens)), unusable


def _add_token(tokens: list[str], token: str, used: int, limit: int) -> bool:
    if len(token) > limit:
        return False
    tokens.append(token)
    return True


class _TextCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.hidden = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in ("script", "style"):
            self.hidden += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in ("script", "style") and self.hidden:
            self.hidden -= 1

    def handle_data(self, data: str) -> None:
        if not self.hidden and data:
            self.parts.append(data)


def page_from_response(
    status: int,
    headers: dict[str, str] | Any,
    body: str,
    sent: str = "",
    original: str = "",
) -> Page:
    """Read a response into comparable tokens, ignoring reflected input."""
    location = restore_reflection(header_value(headers, "location"), sent, original)
    text = body if isinstance(body, str) else ""
    restored = restore_reflection(text, sent, original)
    stripped = restored.strip()
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(restored)
        except (ValueError, RecursionError):
            parsed = None
            parse_ok = False
        else:
            parse_ok = True
        if parse_ok:
            tokens, unusable = _json_tokens(parsed)
            return Page(status, location, frozenset(tokens), tuple(tokens), unusable)
    collector = _TextCollector()
    try:
        collector.feed(restored)
        collector.close()
    except Exception:
        pass
    words = " ".join(collector.parts).split()
    order: list[str] = []
    seen: set[str] = set()
    unusable = False
    for word in words:
        if word not in seen:
            seen.add(word)
            order.append(word)
            if len(order) > MAX_PAGE_TOKENS:
                unusable = True
                break
    return Page(status, location, frozenset(order), tuple(order), unusable)


@dataclass
class Baseline:
    first: Page
    second: Page
    common: frozenset[str] = field(init=False)
    seen: frozenset[str] = field(init=False)
    volatile: int = field(init=False)
    unusable: bool = field(init=False)
    stable: bool = field(init=False)

    def __post_init__(self) -> None:
        self.unusable = self.first.unusable or self.second.unusable
        self.common = self.first.words & self.second.words
        self.seen = self.first.words | self.second.words
        self.volatile = max(len(self.first.words), len(self.second.words)) - len(self.common)
        self.stable = (
            not self.unusable
            and self.first.status == self.second.status
            and self.first.location == self.second.location
            and self.volatile <= len(self.common) // 4
        )

    def same(self, page: Page) -> bool:
        if self.unusable or page.unusable:
            return False
        if page.status != self.first.status or page.location != self.first.location:
            return False
        missing = len(self.common - page.words)
        added = len(page.words - self.seen)
        slack = len(self.common) // 50
        return missing <= slack and added <= self.volatile + slack

    def alike(self, first: Page, second: Page) -> bool:
        if self.unusable or first.unusable or second.unusable:
            return False
        if first.status != second.status or first.location != second.location:
            return False
        only_a = len(first.words - second.words)
        only_b = len(second.words - first.words)
        return only_a <= self.volatile and only_b <= self.volatile

    def new_text(self, page: Page, limit: int = 160) -> str:
        if self.unusable or page.unusable:
            return ""
        words = [word for word in page.order if word not in self.seen]
        return " ".join(words)[:limit]


def is_blocked(baseline: Page, other: Page, body: str = "") -> bool:
    """True when the probe answer looks like a filter or block page."""
    if baseline.status in (403, 406):
        return False
    if other.status in (403, 406):
        return True
    lowered = (body if isinstance(body, str) else "")[:4000].lower()
    return any(phrase in lowered for phrase in _BLOCK_PHRASES)


# ---- database errors and redaction -----------------------------------------

DB_ERROR_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "sqlite",
        re.compile(
            r"SQLITE_ERROR|near \"[^\"]{0,40}\": syntax error|unrecognized token:\s*\S{0,40}"
            r"|no such table:\s*[A-Za-z0-9_.]{1,60}",
            re.IGNORECASE,
        ),
    ),
    (
        "mysql",
        re.compile(
            r"You have an error in your SQL syntax|Warning:\s*mysql_|mysqli_[a-z_]+\(|SQLSTATE\[42000\]",
            re.IGNORECASE,
        ),
    ),
    (
        "postgresql",
        re.compile(
            r"syntax error at or near|PG::SyntaxError|unterminated quoted string at or near"
            r"|psql:[^\n]{0,40}ERROR",
            re.IGNORECASE,
        ),
    ),
    (
        "mssql",
        re.compile(
            r"Unclosed quotation mark after the character string|Incorrect syntax near"
            r"|System\.Data\.SqlClient\.SqlException",
            re.IGNORECASE,
        ),
    ),
    (
        "oracle",
        re.compile(
            r"ORA-00933|ORA-01756|ORA-00907|quoted string not properly terminated",
            re.IGNORECASE,
        ),
    ),
    (
        "sql",
        re.compile(
            r"\bSQL syntax\b[^\n]{0,80}(?:error|MySQL|PostgreSQL|SQLite|ORA-|SQLSTATE)",
            re.IGNORECASE,
        ),
    ),
]


def sql_error(text: str) -> str:
    """Short label and matched text for a database syntax error, else ''."""
    if not isinstance(text, str) or not text:
        return ""
    for label, pattern in DB_ERROR_PATTERNS:
        match = pattern.search(text)
        if match:
            snippet = " ".join(match.group(0).split())
            return f"{label}: {snippet[:120]}"
    return ""


def is_sensitive_value(place: str, name: str, value: str) -> bool:
    """Whether a probe value on this parameter must be redacted in output."""
    if place == "cookie":
        return True
    if place == "header" and name.lower() in _SENSITIVE_HEADERS:
        return True
    lowered = name.lower() if isinstance(name, str) else ""
    return any(word in lowered for word in _SENSITIVE_NAMES)


def redact_value(value: str, original: str, sensitive: bool) -> str:
    """Show a probe value, hiding sensitive originals."""
    if not isinstance(value, str):
        value = str(value)
    if not sensitive:
        return value[:MAX_VALUE_CHARS]
    if original and value.startswith(original):
        return ("<redacted>" + value[len(original) :])[:MAX_VALUE_CHARS]
    return "<redacted>"


# ---- SQL injection check ---------------------------------------------------


def sqli_families(value: str) -> list[dict[str, Any]]:
    """Ways to break a value and the values that repair it."""
    families: list[dict[str, Any]] = [
        {
            "name": "single_quote",
            "breaks": value + "'",
            "repairs": [
                {"value": value + "''", "preserving": False},
                {"value": value + "'||'", "preserving": True},
                {"value": value + "' '", "preserving": True},
                {"value": value + "'+'", "preserving": True},
            ],
        }
    ]
    if _NUMBER_RE.fullmatch(value):
        families.append(
            {
                "name": "arithmetic",
                "breaks": value + "-",
                "repairs": [{"value": value + "-0", "preserving": True}],
            }
        )
    families.append(
        {
            "name": "double_quote",
            "breaks": value + '"',
            "repairs": [{"value": value + '""', "preserving": False}],
        }
    )
    return families


class _CapReached(Exception):
    pass


class _SqliCheck:
    def __init__(
        self,
        send: Callable[[str, RequestSpec, str], ProbeAnswer],
        spec: RequestSpec,
        param: str,
        place: str,
        original: str,
        sensitive: bool,
        out: dict[str, Any],
    ) -> None:
        self.send = send
        self.spec = spec
        self.param = param
        self.place = place
        self.original = original
        self.sensitive = sensitive
        self.out = out
        self.first: ProbeAnswer | None = None
        self.baseline: Baseline | None = None
        self.second = False
        self.lost = False
        self.cap_hit = False

    def show(self, value: str) -> str:
        return redact_value(value, self.original, self.sensitive)

    def send_step(
        self, step: str, value: str, mutated: RequestSpec | None = None
    ) -> tuple[ProbeAnswer | None, dict[str, Any]]:
        if self.out["requests_sent"] >= MAX_SQLI_REQUESTS:
            self.cap_hit = True
            return None, {}
        if mutated is None:
            mutated = (
                with_value(self.spec, self.place, self.param, value)
                if step != "baseline"
                else self.spec
            )
        answer = self.send(step, mutated, value)
        self.out["requests_sent"] += 1
        record = {
            "step": step,
            "value": self.show(value),
            "status": answer.status,
            "request_id": answer.request_id,
            "elapsed_ms": answer.elapsed_ms,
            "sql_error": sql_error(answer.body),
            "error": answer.error,
        }
        self.out["steps"].append(record)
        if answer.error:
            self.lost = True
        return answer, record

    def same(self, answer: ProbeAnswer, sent: str) -> bool:
        page = page_from_response(answer.status, answer.headers, answer.body, sent, self.original)
        if page.unusable:
            self.lost = True
            return False
        assert self.baseline is not None
        if self.baseline.same(page):
            return True
        if not self.second:
            self.second = True
            again, _ = self.send_step("baseline", self.original, self.spec)
            if self.cap_hit or again is None:
                return False
            if self.lost:
                return False
            again_page = page_from_response(again.status, again.headers, again.body)
            if again_page.unusable:
                self.lost = True
                return False
            assert self.first is not None
            first_page = page_from_response(self.first.status, self.first.headers, self.first.body)
            self.baseline = Baseline(first_page, again_page)
        return self.baseline.same(page)

    def inconclusive(self, reason: str) -> tuple[str, str, str]:
        return "inconclusive", "", reason

    def decide(self) -> tuple[str, str, str]:
        first, first_step = self.send_step("baseline", self.original, self.spec)
        if self.cap_hit or first is None:
            return self.inconclusive("probe cap reached before a verdict")
        if self.lost:
            return self.inconclusive("the request itself got no complete answer")
        if first_step["sql_error"]:
            return self.inconclusive("the normal request already shows a database error")
        if first.status >= 500:
            return self.inconclusive(f"the normal request already fails with status {first.status}")
        first_page = page_from_response(first.status, first.headers, first.body)
        if first_page.unusable:
            return self.inconclusive("the response structure is too large to compare")
        self.first = first
        self.baseline = Baseline(first_page, first_page)

        filtered = False
        lead = ""
        for family in sqli_families(self.original):
            breaks = family["breaks"]
            broken, broken_step = self.send_step(
                f"{family['name']}_unbalanced",
                breaks,
                with_value(self.spec, self.place, self.param, breaks),
            )
            if self.cap_hit or broken is None:
                return self.inconclusive("probe cap reached before a verdict")
            if self.lost:
                return self.inconclusive("an answer was lost")
            broken_page = page_from_response(
                broken.status, broken.headers, broken.body, breaks, self.original
            )
            if broken_page.unusable:
                return self.inconclusive("the response structure is too large to compare")
            if is_blocked(first_page, broken_page, broken.body):
                filtered = True
                continue
            broken_error = broken_step["sql_error"]
            same = broken_error == "" and self.same(broken, breaks)
            if self.cap_hit:
                return self.inconclusive("probe cap reached before a verdict")
            if self.lost:
                return self.inconclusive("an answer was lost")
            if same:
                continue
            if broken_error and not lead:
                lead = (
                    f"a quote shows a database error ({broken_error}) but no balanced value "
                    "repaired it: look at the error for the context of the value"
                )

            def repaired(
                repair: dict[str, Any],
                family_name: str = family["name"],
                broken_error: str = broken_error,
            ) -> str:
                value = repair["value"]
                answer, step = self.send_step(
                    f"{family_name}_balanced",
                    value,
                    with_value(self.spec, self.place, self.param, value),
                )
                if self.cap_hit or answer is None:
                    return ""
                if self.lost or step["sql_error"]:
                    return ""
                page = page_from_response(
                    answer.status, answer.headers, answer.body, value, self.original
                )
                if is_blocked(first_page, page, answer.body):
                    return ""
                if broken_error and answer.status < 500 and answer.status == first.status:
                    return "error_based"
                assert self.baseline is not None
                if repair.get("preserving") and self.baseline.stable and self.same(answer, value):
                    return "evaluated_expression"
                return ""

            for repair in family["repairs"]:
                how = repaired(repair)
                if self.cap_hit:
                    return self.inconclusive("probe cap reached before a verdict")
                if self.lost:
                    return self.inconclusive("an answer was lost")
                if not how:
                    continue
                again, again_step = self.send_step(
                    f"{family['name']}_unbalanced",
                    breaks,
                    with_value(self.spec, self.place, self.param, breaks),
                )
                if self.cap_hit or again is None:
                    return self.inconclusive("probe cap reached before a verdict")
                if self.lost:
                    return self.inconclusive("an answer was lost")
                again_page = page_from_response(
                    again.status, again.headers, again.body, breaks, self.original
                )
                repeated = again_step["sql_error"] == broken_error
                if (
                    repeated
                    and not broken_error
                    and (is_blocked(first_page, again_page, again.body) or self.same(again, breaks))
                ):
                    repeated = False
                if self.cap_hit:
                    return self.inconclusive("probe cap reached before a verdict")
                if self.lost:
                    return self.inconclusive("an answer was lost")
                if not repeated:
                    return self.inconclusive("the difference did not repeat")
                if repaired(repair) != how:
                    if self.cap_hit:
                        return self.inconclusive("probe cap reached before a verdict")
                    if self.lost:
                        return self.inconclusive("an answer was lost")
                    return self.inconclusive("the difference did not repeat")
                if how == "error_based":
                    return (
                        "confirmed",
                        how,
                        (
                            f"the unbalanced value causes a database error ({broken_error}), "
                            f"the balanced value {self.show(repair['value'])} does not, twice"
                        ),
                    )
                return (
                    "likely",
                    how,
                    (
                        f"the target answers {self.show(repair['value'])} like the original value "
                        f"and fails on {self.show(breaks)}, twice: it evaluates the value"
                    ),
                )

        if self.cap_hit:
            return self.inconclusive("probe cap reached before a verdict")
        if lead:
            return self.inconclusive(lead)
        if filtered:
            return "filtered", "", "a filter answered the unbalanced value"
        assert self.baseline is not None
        if self.second and not self.baseline.stable:
            return self.inconclusive("the page changes by itself too much to compare")
        return (
            "not_detected",
            "",
            (
                "no unbalanced value broke the request in a way that a balanced one repairs; "
                "blind injection is not ruled out"
            ),
        )


def run_sqli_check(
    send: Callable[[str, RequestSpec, str], ProbeAnswer],
    spec: RequestSpec,
    param: str,
    place: str = "",
) -> dict[str, Any]:
    """Run a bounded baseline/repair check for one parameter.

    send(step, mutated_spec, probe_value) must perform the request and return a
    ProbeAnswer. It is expected to raise HarnessError for scope, budget or
    approval refusals.
    """
    place, original = find_value(spec, param, place)
    sensitive = is_sensitive_value(place, param, original)
    out: dict[str, Any] = {
        "verdict": "",
        "technique": "",
        "reason": "",
        "param": param,
        "in": place,
        "requests_sent": 0,
        "stopped": "",
        "original": redact_value(original, original, sensitive),
        "steps": [],
    }
    check = _SqliCheck(send, spec, param, place, original, sensitive, out)
    verdict, technique, reason = check.decide()
    out["verdict"] = verdict
    out["technique"] = technique
    out["reason"] = reason
    if check.cap_hit:
        out["stopped"] = "request_cap"
    return out


# ---- batch probe -----------------------------------------------------------


def _probe_items(probes: list[Any] | None) -> list[dict[str, str]]:
    if probes is not None and not isinstance(probes, (list, tuple)):
        raise HarnessError("probes must be a list of strings or {value, label} objects")
    raw: list[Any] = list(probes) if probes else list(DEFAULT_BATCH_VALUES)
    if len(raw) > MAX_BATCH_PROBES:
        raise HarnessError(f"too many probes: limit {MAX_BATCH_PROBES}")
    items: list[dict[str, str]] = []
    for probe in raw:
        if isinstance(probe, dict):
            value = probe.get("value")
            label = probe.get("label")
        else:
            value = probe
            label = None
        if not isinstance(value, str):
            raise HarnessError("each probe needs a string value")
        items.append(
            {
                "value": value,
                "label": str(label) if isinstance(label, str) and label else value[:120],
            }
        )
    return items


def run_batch_probe(
    send: Callable[[str, RequestSpec, str], ProbeAnswer],
    spec: RequestSpec,
    param: str,
    place: str = "",
    probes: list[Any] | None = None,
) -> dict[str, Any]:
    """Send several values for one parameter and group the answers.

    The result is leads for follow-up, never a verdict about security.
    """
    items = _probe_items(probes)
    place, original = find_value(spec, param, place)
    sensitive = is_sensitive_value(place, param, original)
    out: dict[str, Any] = {
        "verdict": "ok",
        "reason": "",
        "param": param,
        "in": place,
        "original": redact_value(original, original, sensitive),
        "requests_sent": 0,
        "stopped": "",
        "unchanged": [],
        "clusters": [],
        "errors": [],
        "steps": [],
    }

    def send_one(step: str, mutated: RequestSpec, value: str) -> ProbeAnswer:
        answer = send(step, mutated, value)
        out["requests_sent"] += 1
        return answer

    first = send_one("baseline", spec, original)
    if first.error:
        out["verdict"] = "inconclusive"
        out["reason"] = "the request itself got no complete answer"
        return out
    second = send_one("baseline", spec, original)
    if second.error:
        out["verdict"] = "inconclusive"
        out["reason"] = "the request itself got no complete answer"
        return out
    first_page = page_from_response(first.status, first.headers, first.body)
    second_page = page_from_response(second.status, second.headers, second.body)
    if first_page.unusable or second_page.unusable:
        out["verdict"] = "inconclusive"
        out["reason"] = "the response structure is too large to compare"
        return out
    base = Baseline(first_page, second_page)
    if not base.stable:
        out["verdict"] = "inconclusive"
        out["reason"] = "the page changes by itself too much to compare"
        out["unchanged"] = []
        return out

    consecutive_errors = 0
    for item in items:
        if out["stopped"]:
            break
        value = item["value"]
        label = item["label"]
        shown = redact_value(value, original, sensitive)
        answer = send_one(
            f"probe:{label}",
            with_value(spec, place, param, value),
            value,
        )
        row = {
            "label": label,
            "value": shown,
            "status": answer.status,
            "request_id": answer.request_id,
            "elapsed_ms": answer.elapsed_ms,
            "sql_error": sql_error(answer.body),
            "blocked": False,
            "changed": False,
        }
        if answer.error:
            consecutive_errors += 1
            out["errors"].append(label)
            out["steps"].append(row)
            if consecutive_errors >= 2:
                out["stopped"] = "rate_limit_or_transport"
            continue
        consecutive_errors = 0
        page = page_from_response(answer.status, answer.headers, answer.body, value, original)
        if page.unusable:
            out["errors"].append(label)
            out["steps"].append(row)
            continue
        blocked = is_blocked(first_page, page, answer.body)
        error = row["sql_error"]
        same = not blocked and error == "" and base.same(page)
        row["blocked"] = blocked
        row["changed"] = not same
        out["steps"].append(row)
        if same:
            out["unchanged"].append(label)
            if answer.status == 429:
                out["stopped"] = "rate_limit_or_transport"
            continue

        cluster = None
        for existing in out["clusters"]:
            if existing["blocked"] != blocked:
                continue
            if bool(existing["sql_error"]) != bool(error):
                continue
            if blocked:
                if existing["status"] == answer.status:
                    cluster = existing
                    break
                continue
            if error:
                if existing["sql_error"] == error and existing["status"] == answer.status:
                    cluster = existing
                    break
                continue
            if existing["status"] == answer.status and existing["location"] == page.location:
                rep_page = existing.get("_page")
                if rep_page is not None and base.alike(rep_page, page):
                    cluster = existing
                    break
        if cluster is None:
            cluster = {
                "status": answer.status,
                "location": page.location,
                "sql_error": error,
                "blocked": blocked,
                "new_text": base.new_text(page, 160),
                "probes": [],
                "sample_request_id": answer.request_id,
                "_page": page,
            }
            out["clusters"].append(cluster)
        cluster["probes"].append(label)
        if answer.status == 429:
            out["stopped"] = "rate_limit_or_transport"

    for cluster in out["clusters"]:
        cluster.pop("_page", None)
    return out
