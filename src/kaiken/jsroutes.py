"""Find routes, API paths and API hosts in a page's JavaScript.

Pure text analysis: no network and no JavaScript engine. It reads string and
template literals in minified bundles and keeps the ones that look like a route.
Results are hints. The text comes from the target, so it is untrusted.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from html.parser import HTMLParser
from itertools import islice
from urllib.parse import urljoin, urlsplit

from kaiken.redact import is_identity_header, is_login_secret_name, mask_field_value
from kaiken.secretscan import SECRET_PATTERNS, find_secret_patterns

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
MAX_ITEMS = 2_000  # per script, so a hostile bundle cannot fill memory

# A quoted path or absolute URL. ${...} parts of a template literal may contain spaces.
_LITERAL = re.compile(
    r"""(["'`])((?:(?:https?|wss?):/)?/(?:\$\{[^{}"'`]{1,80}\}|[^"'`\\\s<>$]|\$(?!\{)){0,300})\1"""
)
_API_PATH = re.compile(
    r"^/(?:[\w.-]+/){0,3}(?:api|rest|graphql|gql|rpc|trpc|ajax|v\d{1,2}|wp-json)(?:/|$)", re.I
)
_ASSET = re.compile(
    r"\.(?:m?js|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|mp[34]|webm|txt|webmanifest)$",
    re.I,
)
_PATH_CHARS = re.compile(r"^/[\w\-./{}\[\]:@~%+*,()!]*$")
_CLIENT_CALL = re.compile(r"\.\s*(get|post|put|patch|delete|head|options)\s*\(\s*$", re.I)
_OTHER_CALL = re.compile(
    r"(?:\b(?:axios|request|ajax|ky|got|useSWR|useFetch|apiFetch|sendBeacon)|\$fetch)\s*\(\s*$"
)
_API_KEY = re.compile(r"\b(?:url|uri|endpoint|base_?url|api_?url|api_?base)[\"']?\s*[:=]\s*$", re.I)
_PAGE_KEY = re.compile(
    r"(?:\b(?:href|to|path|pathname|route)[\"']?\s*[:=]\s*"
    r"|\b(?:push|replace|redirect|navigate|prefetch)\s*\(\s*)$"
)
_METHOD_KEY = re.compile(r"\b(?:method|type)[\"']?\s*:\s*(?:[\"'`](\w{3,7})[\"'`])?")
_XHR_OPEN = re.compile(r"\.\s*open\s*\(\s*([\"'])(\w{3,7})\1\s*,\s*$", re.I)
_RECEIVER_CALL = re.compile(
    r"([A-Za-z_$][\w$]{0,40})\s*\.\s*(?:get|post|put|patch|delete|head|options)\s*\(\s*$",
    re.I,
)
_BASE_KEY = re.compile(r"\bbaseURL[\"']?\s*[:=]\s*$", re.I)
_VAR_ASSIGN = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]{0,40})\s*=\s*")
_BASE_PROP = re.compile(
    r"""\bbaseURL["']?\s*[:=]\s*(?:(["'])([^"'\n\r]{1,200})\1|`([^`$\n\r]{1,200})`)""", re.I
)
_CREATE_INSTANCE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]{0,40})\s*=\s*"
    r"(?:[A-Za-z_$][\w$]*\s*\.\s*)?create\s*\(\s*\{([^{}]{0,1200})\}\s*\)"
)
_CONFIG_BASE = re.compile(
    r"""\bbaseURL["']?\s*:\s*(?:(["'])([^"'\n\r]{1,200})\1|`([^`$\n\r]{1,200})`)""", re.I
)
_LEADING_TEMPLATE = re.compile(r"`\$\{\s*([A-Za-z_$][\w$]{0,60})\s*\}([^`]{0,300})`")
_ARROW_DEF = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]{0,40})\s*=\s*(?:async\s+)?"
    r"(?:\(([^()]{0,120})\)|([A-Za-z_$][\w$]{0,40}))\s*=>"
)
_FUNCTION_DEF = re.compile(r"\bfunction\s+([A-Za-z_$][\w$]{0,40})\s*\(([^()]{0,120})\)\s*\{")
_ACTION_SEGMENTS = {"logout", "login", "signin", "delete", "remove", "transfer"}
_DOCUMENTED = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE)\s+(/[\w\-./{}:]{1,200})")
_MANIFEST_PAGE = re.compile(r"[\"'](/[\w\-./\[\]]{0,150})[\"']\s*:\s*\[\s*[\"'][^\"']*static/")
_SCRIPT_REF = re.compile(r"[\"'`]([\w\-./\[\]()%~@]{1,200}\.m?js)[\"'`]")
_CHUNK_MAP = re.compile(
    r"static/chunks/[\"']\s*\+[^;]{0,3000}?\+\s*[\"']([.-])[\"']\s*\+\s*\{([^{}]{1,60000})\}"
    r"\s*\[\w+\]\s*\+\s*[\"']\.js"
)
_CHUNK_ENTRY = re.compile(r"[\"']?(\w{1,12})[\"']?\s*:\s*[\"']([0-9a-f]{6,40})[\"']")
_SOURCE_MAP = re.compile(r"//[#@]\s*sourceMappingURL=(\S{1,300})")
# Names in library code that are never this app's API.
_NOISE_HOSTS = re.compile(
    r"(?:^|\.)(?:w3\.org|reactjs\.org|react\.dev|nextjs\.org|vuejs\.org|angular\.(?:io|dev)"
    r"|schema\.org|mozilla\.org|fb\.me|example\.(?:com|org|net))$"
)
_SHARED_CODE = re.compile(r"framework|polyfill|webpack|vendor|runtime|react|main-", re.I)


@dataclass(frozen=True)
class Route:
    method: str  # "" when the code does not show it
    path: str
    kind: str  # "fetch", "client", "api", "page", "base-unknown" or "observed"
    base_unknown: bool = False


# A header object in a script that sends the page's own client key, such as {apikey:"..."}.
_KEY_HEADER = re.compile(
    r"[{,\s\"'](apikey|api-key|x-api-key|x-client-key)[\"']?\s*:", re.IGNORECASE
)

# Other headers a script sets itself: {"X-User": id}, h["X-User"] = id, xhr.setRequestHeader(...).
_X_HEADER = re.compile(
    r"[{,]\s{0,40}[\"'](x-[a-z0-9][a-z0-9-]{0,60})[\"']\s{0,5}:"
    r"|\[\s{0,5}[\"'](x-[a-z0-9][a-z0-9-]{0,60})[\"']\s{0,5}\]\s{0,5}=(?!=)"
    r"|\b(?:set|append|header)\(\s{0,40}[\"'](x-[a-z0-9][a-z0-9-]{0,60})[\"']\s{0,5},"
    r"|\bsetRequestHeader\(\s{0,40}[\"']([a-z][a-z0-9-]{0,60})[\"']",
    re.IGNORECASE,
)
_HEADER_OBJECT = re.compile(r"\bheaders[\"']?\s{0,5}[:=]\s{0,5}\{([^{}]{1,1000})")
_OBJECT_KEY = re.compile(r"(?:^|,)\s{0,40}[\"']?([A-Za-z][\w-]{0,60})[\"']?\s{0,5}:")
# Ordinary browser headers, anti-forgery tokens and framework or tracing headers.
_USUAL_HEADER = re.compile(
    r"accept|accept-.+|content-.+|if-.+|sec-.+|access-control-.+|next-.+|x-next.*|x-middleware-.+"
    r"|x-requested-with|.*(?:csrf|xsrf).*|x-sentry-.+|x-datadog-.+|x-b3-.+|cache-control"
    r"|user-agent|from|cookie|set-cookie|authorization|last-event-id|x-deployment-id|pragma"
    r"|range|origin|referer|expires",
    re.IGNORECASE,
)

# A literal given to a name that says it is a key, such as SERVICE_ROLE_KEY = "...".
_NAMED_VALUE = re.compile(
    r"(?<![\w$-])([A-Za-z_$][\w$-]{0,60})[\"']?\s{0,5}"
    r"(?::\s{0,3}string\s{0,3}=|[:=]|\|\||\?\?)\s{0,5}([\"'`])([^\"'`\s]{12,4000})\2"
)
_KEY_NAME = re.compile(
    r"(?:service|role|secret|private|api|access|signing|encryption|master|admin|anon"
    r"|publishable|client|auth|license|webhook)key$"
)
_NOT_A_KEY_NAME = re.compile(
    r"(?:header|name|url|uri|path|route|type|label|placeholder|text|message|error|title|field|id)$"
)
# Known token formats. Two patterns match ordinary code such as `password = event.target.value`,
# and the shared database URL pattern is slow on hostile bundles, so it is bounded here.
_KEY_FORMATS = {
    name: pattern
    for name, pattern in SECRET_PATTERNS.items()
    if name not in ("password_assignment", "cookie_session", "database_url")
} | {
    "database_url": re.compile(
        r"(?<![\w+.-])[a-z][a-z0-9+.-]{0,30}://[^\s:/@\"'`$]{1,200}:[^\s/@\"'`$]{1,500}@",
        re.IGNORECASE,
    )
}
_LIBRARY_FILE = re.compile(
    r"(?:^|/)node_modules/|^webpack://[^/]*/(?:webpack/|external )|^external |\(webpack\)"
)
MAX_MAP_FILES = 2_000
MAX_KEY_HINTS = 20


@dataclass
class ScriptHints:
    routes: list[Route] = field(default_factory=list)
    hosts: dict[str, set[str]] = field(default_factory=dict)  # origin -> paths
    api_hosts: set[str] = field(default_factory=set)
    scripts: list[str] = field(default_factory=list)
    source_map: str = ""
    key_headers: set[str] = field(default_factory=set)  # names only, never values
    custom_headers: set[str] = field(default_factory=set)  # names only, never values

    def add_observed(self, observed: Iterable[object], page_origin: str = "") -> list[Route]:
        """Merge browser-observed page-load requests into routes. Returns the new list."""
        self.routes = merge_observed(self.routes, observed, page_origin=page_origin)
        return self.routes


class _Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.scripts: list[str] = []
        self.inline: list[str] = []
        self.links: list[str] = []
        self.forms: list[tuple[str, str]] = []
        self.base = ""
        self.text_length = 0
        self._in_script = False
        self._hidden = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name: value or "" for name, value in attrs}
        if tag in ("script", "style", "title", "noscript") and not self._hidden:
            self._hidden = tag
        if tag == "script":
            self._in_script = True
            self.scripts.append(values.get("src", ""))
        elif tag == "link" and (
            "modulepreload" in values.get("rel", "") or values.get("as") == "script"
        ):
            self.scripts.append(values.get("href", ""))
        elif tag == "base" and not self.base:
            self.base = values.get("href", "")
        elif tag == "a":
            self.links.append(values.get("href", ""))
        elif tag == "form":
            self.forms.append((values.get("method", "").upper() or "GET", values.get("action", "")))

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False
        if tag == self._hidden:
            self._hidden = ""

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self.inline.append(data)
        elif not self._hidden:
            self.text_length += len(data.strip())


def join_url(base: str, reference: str) -> str:
    """Resolve a reference to an http(s) URL, or "" when it is not one."""
    try:
        joined = urljoin(base, reference.strip())
        parts = urlsplit(joined)
        _ = parts.port
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return ""
    return joined.split("#", 1)[0]


def origin_of(url: str) -> str:
    """scheme://host[:port], without a default port or user info. "" when unusable."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return ""
    scheme = {"ws": "http", "wss": "https"}.get(parts.scheme.lower(), parts.scheme.lower())
    host = (parts.hostname or "").lower()
    if scheme not in ("http", "https") or not re.fullmatch(r"[a-z0-9_][a-z0-9.:_-]{0,252}", host):
        return ""
    host = f"[{host}]" if ":" in host else host
    default = 443 if scheme == "https" else 80
    return f"{scheme}://{host}" + (f":{port}" if port and port != default else "")


def clean_path(raw: str) -> str:
    """A route path without its query, or "" when it is not one or could hold a secret."""
    path = re.split(r"[?#]", raw, maxsplit=1)[0]
    if len(path) > 200 or not _PATH_CHARS.match(path) or path.startswith("//"):
        return ""
    if _ASSET.search(path) or path.startswith("/_next/") or not re.search(r"[A-Za-z]", path):
        return ""
    return "" if find_secret_patterns(path) else path


def _placeholder(expression: str) -> str:
    """Name a path parameter after the last useful identifier in the expression."""
    skip = {"encodeURIComponent", "encodeURI", "String", "toString", "current", "value"}
    names = [n for n in re.findall(r"[A-Za-z_]\w{1,30}", expression) if n not in skip]
    return "{" + (names[-1] if names else "param") + "}"


_MAX_CONST = 200


def _string_at(text: str, pos: int) -> tuple[str, int] | None:
    """Read one quoted or template string starting at pos, bounded in size."""
    n = len(text)
    if pos >= n or text[pos] not in "\"'`":
        return None
    quote = text[pos]
    limit = min(n, pos + 1 + 320)
    out: list[str] = []
    i = pos + 1
    while i < limit:
        ch = text[i]
        if ch == "\\":
            if i + 1 < limit:
                out.append(text[i + 1])
            i += 2
            continue
        if ch == quote:
            return "".join(out), i + 1
        if quote != "`" and ch in "\n\r":
            return None
        out.append(ch)
        i += 1
    return None


def _skip_blanks(text: str, pos: int) -> int:
    n = len(text)
    while pos < n and text[pos] in " \t\r\n":
        pos += 1
    return pos


def _resolve_constants_in_template(raw: str, constants: dict[str, str]) -> str:
    def replace(match: re.Match[str]) -> str:
        name = match.group(1).strip()
        value = constants.get(name)
        if value is None or any(ch in value for ch in "\"'`\\\n\r"):
            return match.group(0)
        return value

    if "${" not in raw:
        return raw
    return re.sub(r"\$\{\s*([A-Za-z_$][\w$]{0,60})\s*\}", replace, raw)


def _atom_value(
    text: str, pos: int, constants: dict[str, str], *, allow_dynamic: bool = False
) -> tuple[str, int] | None:
    pos = _skip_blanks(text, pos)
    if pos >= len(text):
        return None
    quote = text[pos]
    if quote in "\"'`":
        parsed = _string_at(text, pos)
        if parsed is None:
            return None
        raw, end = parsed
        if quote == "`":
            raw = _resolve_constants_in_template(raw, constants)
            if not allow_dynamic and "${" in raw:
                return None
        elif "${" in raw and not allow_dynamic:
            return None
        return raw, end
    match = re.match(r"[A-Za-z_$][\w$]{0,60}", text[pos:])
    if match and match.group(0) in constants:
        value = constants[match.group(0)]
        return value, pos + match.end()
    return None


def _eval_concat(text: str, pos: int, constants: dict[str, str]) -> tuple[str, int] | None:
    parsed = _atom_value(text, pos, constants)
    if parsed is None:
        return None
    value, end = parsed
    for _ in range(4):
        cursor = _skip_blanks(text, end)
        if cursor >= len(text) or text[cursor] != "+":
            break
        nxt = _atom_value(text, cursor + 1, constants)
        if nxt is None:
            return None
        value += nxt[0]
        end = nxt[1]
        if len(value) > _MAX_CONST:
            return None
    after = _skip_blanks(text, end)
    if after < len(text) and text[after] not in ";,\n\r)}":
        return None
    return value, end


def _collect_constants(text: str) -> dict[str, str]:
    assignments: list[tuple[str, int]] = []
    for match in _VAR_ASSIGN.finditer(text):
        if len(assignments) >= 500:
            break
        assignments.append((match.group(1), match.end()))
    values: dict[str, str] = {}
    conflicts: set[str] = set()
    for _ in range(3):
        changed = False
        for name, pos in assignments:
            if name in conflicts:
                continue
            parsed = _eval_concat(text, pos, values)
            if parsed is None:
                continue
            value, _end = parsed
            if not value or len(value) > _MAX_CONST:
                continue
            if any(ch in value for ch in "\"'`\\\n\r"):
                continue
            previous = values.get(name)
            if previous is None:
                values[name] = value
                changed = True
            elif previous != value:
                conflicts.add(name)
                values.pop(name, None)
                changed = True
        if not changed:
            break
    for name in conflicts:
        values.pop(name, None)
    return values


def _base_path(raw: str, page_origin: str) -> str | None:
    """Same-origin base path, "" for the root, None for foreign or unusable values."""
    raw = raw.strip()
    if not raw or len(raw) > 200 or any(ch.isspace() for ch in raw):
        return None
    if raw.startswith("/") and not raw.startswith("//"):
        path = raw.split("?", 1)[0].split("#", 1)[0].rstrip("/")
        if not path:
            return ""
        clean = clean_path(path)
        return clean if clean else None
    if raw.startswith(("http://", "https://")):
        if origin_of(raw) != page_origin:
            return None
        path = urlsplit(raw).path.rstrip("/")
        if not path:
            return ""
        clean = clean_path(path)
        return clean if clean else None
    return None


_UNKNOWN_BASE = object()
_BASE_ANY = re.compile(r"""\bbaseURL["']?\s*[:=]\s*""", re.I)
_CONFIG_ANY_BASE = re.compile(r"""\bbaseURL["']?\s*:\s*""", re.I)
_CLIENT_CALL_END = re.compile(
    r"\)\s*\.\s*(?:get|post|put|patch|delete|head|options)\s*\(\s*$", re.I
)


def _base_expression(text: str, page_origin: str, constants: dict[str, str]) -> str | object | None:
    """Resolve a baseURL value: same-origin path string, None for foreign/unusable, or unknown."""
    stripped = text.lstrip()
    if not stripped:
        return _UNKNOWN_BASE
    quote = stripped[0]
    if quote in "\"'`":
        parsed = _string_at(stripped, 0)
        if parsed is None:
            return _UNKNOWN_BASE
        value = parsed[0]
        if quote == "`":
            value = _resolve_constants_in_template(value, constants)
            if "${" in value:
                return _UNKNOWN_BASE
        result = _base_path(value, page_origin)
        return result if result is not None else None
    match = re.match(r"([A-Za-z_$][\w$]{0,40})\b", stripped)
    if match and match.group(1) in constants:
        result = _base_path(constants[match.group(1)], page_origin)
        return result if result is not None else None
    return _UNKNOWN_BASE


def _collect_bases(
    text: str, page_origin: str, constants: dict[str, str] | None = None
) -> tuple[str | object, dict[str, str | object | None]]:
    constants = constants or {}
    creates = list(_CREATE_INSTANCE.finditer(text))[:200]
    config_spans = [(match.start(2), match.end(2)) for match in creates]
    candidates: list[str] = []
    dynamic_global = False
    for match in _BASE_ANY.finditer(text):
        if any(start <= match.start() < end for start, end in config_spans):
            continue
        resolved = _base_expression(text[match.end() : match.end() + 220], page_origin, constants)
        if resolved is _UNKNOWN_BASE:
            dynamic_global = True
        elif isinstance(resolved, str) and resolved not in candidates:
            candidates.append(resolved)
    global_base: str | object = (
        _UNKNOWN_BASE if dynamic_global else (candidates[0] if len(candidates) == 1 else "")
    )
    instances: dict[str, str | object | None] = {}
    for match in creates:
        name, config = match.group(1), match.group(2)
        base_match = _CONFIG_ANY_BASE.search(config)
        if base_match is None:
            continue
        instances[name] = _base_expression(
            config[base_match.end() : base_match.end() + 220], page_origin, constants
        )
    return global_base, instances


def _join_base(base: str | None, path: str) -> str:
    if not base or not path.startswith("/"):
        return path
    if path == base or path.startswith(base + "/"):
        return path
    return clean_path(base.rstrip("/") + path)


def _client_base(
    before: str, bases: tuple[str | object, dict[str, str | object | None]]
) -> tuple[str, bool]:
    """Return (same-origin base path, unknown). Unknown means do not treat as this site's path."""
    global_base, instances = bases
    if _CLIENT_CALL_END.search(before):
        return "", True
    receiver = _RECEIVER_CALL.search(before)
    if receiver and receiver.group(1) in instances:
        value = instances[receiver.group(1)]
        if value is _UNKNOWN_BASE:
            return "", True
        return (value if isinstance(value, str) else ""), False
    if global_base is _UNKNOWN_BASE:
        return "", True
    return (global_base if isinstance(global_base, str) else ""), False


def _tail_with_end(js: str, end: int, constants: dict[str, str]) -> tuple[str, int]:
    path = ""
    concat = re.compile(r"\s*\.concat\(([^()]{0,150}(?:\([^()]{0,80}\)[^()]{0,80})?)\)").match(
        js, end
    )
    if concat:
        parts = re.findall(r"[\"'`]([^\"'`]*)[\"'`]|([^,\"'`]+)", concat.group(1))
        for literal, code in parts:
            if literal:
                path += literal
            elif code:
                stripped = code.strip()
                path += constants.get(stripped, _placeholder(code))
        return path, concat.end()
    piece = re.compile(
        r"\s*\+\s*(?:[\"'`]([^\"'`\s]{0,100})[\"'`]|((?:[\w$.]|\([\w$.]{0,60}\)){1,80}))"
    )
    for _ in range(8):
        match = piece.match(js, end)
        if match is None:
            break
        if match.group(1) is not None:
            path += match.group(1)
        else:
            code = match.group(2)
            path += constants.get(code.strip(), _placeholder(code))
        end = match.end()
    return path, end


def _tail(js: str, end: int) -> str:
    """Continue a path that is built with + or .concat() after its first literal."""
    return _tail_with_end(js, end, {})[0]


def _method_near(js: str, start: int, end: int, default: str) -> str:
    """The method option of the same call, default when absent, "" when it is dynamic."""
    after = re.split(r";|\bfetch\(", js[end : end + 200], maxsplit=1)[0]
    before = js[max(0, start - 120) : start].rpartition("{")[2]
    if "}" in before:
        before = ""  # That object belongs to an earlier call.
    for text in (after, before):
        match = _METHOD_KEY.search(text)
        if match:
            method = (match.group(1) or "").upper()
            return method if method in METHODS else ""
    return default


def _classify(
    js: str, start: int, end: int, path: str, before: str | None = None
) -> tuple[str, str] | None:
    """(kind, method) for a literal, or None when it is not clearly a route."""
    if before is None:
        before = js[max(0, start - 60) : start]
    if (
        re.search(r"\bfetch\(\s*$", before)
        or re.search(r"\bEventSource\(\s*$", before)
        or re.search(r"\bnew\s+Request\s*\(\s*$", before)
    ):
        return "fetch", _method_near(js, start, end, "GET")
    xhr = _XHR_OPEN.search(before)
    if xhr:
        method = xhr.group(2).upper()
        return "fetch", method if method in METHODS else ""
    call = _CLIENT_CALL.search(before)
    if call:
        return "client", call.group(1).upper()
    if _OTHER_CALL.search(before) or _API_KEY.search(before):
        return "client", _method_near(js, start, end, "")
    if _API_PATH.match(path):
        return "api", ""
    if _PAGE_KEY.search(before):
        return "page", ""
    return None


def _first_arg(js: str, open_pos: int) -> str | None:
    n = len(js)
    i = open_pos + 1
    start = i
    limit = min(n, start + 220)
    depth = 0
    quote = ""
    while i < limit:
        ch = js[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in "\"'`":
            quote = ch
            i += 1
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return js[start:i].strip()
            depth -= 1
        elif ch == "," and depth == 0:
            return js[start:i].strip()
        i += 1
    return None


def _split_plus(expression: str) -> list[str] | None:
    parts: list[str] = []
    start = 0
    depth = 0
    quote = ""
    i = 0
    n = len(expression)
    while i < n:
        ch = expression[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "+" and depth == 0:
            parts.append(expression[start:i].strip())
            start = i + 1
        i += 1
    parts.append(expression[start:].strip())
    if len(parts) > 5 or any(not part for part in parts):
        return None
    return parts


def _wrapper_shape(
    arg: str, params: set[str], constants: dict[str, str]
) -> tuple[str, str, str] | None:
    arg = arg.strip()
    if not arg:
        return None
    if arg.startswith("`") and arg.endswith("`") and len(arg) >= 2:
        inner = arg[1:-1]
        marker = "\x00"
        param_name = ""
        pieces: list[str] = []
        pos = 0
        for match in re.finditer(r"\$\{\s*([^{}]{1,80})\s*\}", inner):
            pieces.append(inner[pos : match.start()])
            code = match.group(1).strip()
            if code in params:
                if param_name:
                    return None
                param_name = code
                pieces.append(marker)
            elif code in constants:
                value = constants[code]
                if "${" in value or "`" in value:
                    return None
                pieces.append(value)
            else:
                return None
            pos = match.end()
        pieces.append(inner[pos:])
        template_text = "".join(pieces)
        if not param_name or "${" in template_text or template_text.count(marker) != 1:
            return None
        tpl_prefix, tpl_suffix = template_text.split(marker, 1)
        return param_name, tpl_prefix, tpl_suffix
    parts = _split_plus(arg)
    if parts is None:
        return None
    prefix: list[str] = []
    suffix: list[str] = []
    param_name = ""
    for part in parts:
        if part and part[0] in "\"'`" and part[-1] == part[0]:
            parsed = _string_at(part, 0)
            if parsed is None or parsed[1] != len(part):
                return None
            value = parsed[0]
            if part[0] == "`":
                value = _resolve_constants_in_template(value, constants)
                if "${" in value:
                    return None
        elif re.fullmatch(r"[A-Za-z_$][\w$]{0,60}", part):
            if part in params:
                if param_name:
                    return None
                param_name = part
                value = ""
            elif part in constants:
                value = constants[part]
            else:
                return None
        else:
            return None
        if part in params and param_name and not value:
            continue
        if param_name:
            suffix.append(value)
        else:
            prefix.append(value)
    if not param_name:
        return None
    return param_name, "".join(prefix), "".join(suffix)


def _collect_wrappers(text: str, constants: dict[str, str]) -> dict[str, tuple[str, str, str, str]]:
    wrappers: dict[str, tuple[str, str, str, str]] = {}
    reserved = {"if", "for", "while", "switch", "catch", "function", "fetch", "return"}
    definitions: list[tuple[str, str, int]] = []
    for match in _ARROW_DEF.finditer(text):
        if len(definitions) >= 200:
            break
        name = match.group(1)
        params_str = match.group(2) if match.group(2) is not None else (match.group(3) or "")
        definitions.append((name, params_str, match.end()))
    for match in _FUNCTION_DEF.finditer(text):
        if len(definitions) >= 400:
            break
        definitions.append((match.group(1), match.group(2), match.end()))
    for name, params_str, body_start in definitions:
        if not name or name in reserved or name in wrappers or name == "fetch":
            continue
        params: set[str] = set()
        for piece in params_str.split(","):
            found = re.match(r"\s*([A-Za-z_$][\w$]{0,40})", piece)
            if found:
                params.add(found.group(1))
        if not params:
            continue
        snippet = text[body_start : body_start + 400]
        fetch = re.search(r"\bfetch\s*\(", snippet)
        if fetch is None:
            continue
        arg = _first_arg(snippet, fetch.end() - 1)
        if arg is None:
            continue
        shape = _wrapper_shape(arg, params, constants)
        if shape is None:
            continue
        method = "GET"
        method_match = _METHOD_KEY.search(snippet[fetch.end() - 1 : fetch.end() + 220])
        if method_match and method_match.group(1):
            candidate = method_match.group(1).upper()
            method = candidate if candidate in METHODS else "GET"
        wrappers[name] = (shape[0], shape[1], shape[2], method)
    return wrappers


def _call_arg_value(text: str, pos: int, constants: dict[str, str]) -> tuple[str, int] | None:
    pos = _skip_blanks(text, pos)
    if pos >= len(text):
        return None
    quote = text[pos]
    if quote in "\"'`":
        parsed = _string_at(text, pos)
        if parsed is None:
            return None
        raw, end = parsed
        if quote == "`":
            raw = _resolve_constants_in_template(raw, constants)
        return raw, end
    match = re.match(r"[A-Za-z_$][\w$]{0,60}", text[pos:])
    if match and match.group(0) in constants:
        return constants[match.group(0)], pos + match.end()
    return None


def _join_strings(left: str, right: str) -> str:
    if left.endswith("/") and right.startswith("/"):
        return left.rstrip("/") + right
    return left + right


def _left_plus_context(text: str, start: int) -> tuple[str, str] | None:
    """For a literal after '+', return (left_expression, text before the expression)."""
    window_start = max(0, start - 200)
    before = text[window_start:start]
    plus = re.search(r"\+\s*$", before)
    if plus is None:
        return None
    left = before[: plus.start()].rstrip()
    tail_slice = left[-140:]
    operand = re.search(
        r"(?:[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*|[\w$]+\([^()]{0,60}\))\s*$", tail_slice
    )
    if operand is None:
        return "", text[max(0, start - 160) : start]
    expr = operand.group(0).strip()
    operand_start = (len(left) - len(tail_slice)) + operand.start()
    context_end = window_start + operand_start
    return expr, text[max(0, context_end - 150) : context_end]


def _route_key(method: str, path: str) -> tuple[str, str]:
    return ((method or "GET").upper(), path.rstrip("/") or "/")


def merge_observed(
    routes: Iterable[Route],
    observed: Iterable[object],
    page_origin: str = "",
) -> list[Route]:
    """Merge browser-observed page-load requests with discovered routes.

    Deduplicates by method/path and URL. Same-origin and scope filtering stay
    with the caller.
    """
    merged = list(routes)
    seen: set[tuple[str, str]] = {
        _route_key(route.method, route.path) for route in merged if route.path
    }

    def from_item(item: object) -> tuple[str, str]:
        method = "GET"
        raw = ""
        if isinstance(item, str):
            raw = item
        elif isinstance(item, dict):
            method = str(item.get("method") or "GET")
            value = item.get("url") or item.get("path") or ""
            raw = value if isinstance(value, str) else ""
        elif isinstance(item, (tuple, list)) and len(item) >= 2:
            method = str(item[0] or "GET")
            raw = str(item[1] or "")
        if not raw:
            return "", ""
        candidate = raw.strip()
        if page_origin and not candidate.startswith(("/", "http://", "https://")):
            candidate = join_url(page_origin + "/", candidate) or candidate
        if candidate.startswith(("http://", "https://")):
            try:
                parts = urlsplit(candidate)
            except ValueError:
                return "", ""
            path = parts.path or "/"
        elif candidate.startswith("/"):
            path = candidate.split("?", 1)[0].split("#", 1)[0]
        else:
            return "", ""
        clean = clean_path(path)
        if not clean:
            return "", ""
        upper = method.strip().upper()
        return (upper if upper in METHODS else upper[:20], clean)

    for item in observed:
        method, path = from_item(item)
        if not method or not path:
            continue
        key = _route_key(method, path)
        if key in seen:
            continue
        seen.add(key)
        merged.append(Route(method, path, "observed"))
        if len(merged) >= MAX_ITEMS:
            break
    return merged


def extract(js: str, script_url: str, page_origin: str) -> ScriptHints:
    """Read one script. page_origin decides which absolute URLs are the site's own."""
    hints = ScriptHints()
    hints.key_headers = {match.group(1).lower() for match in _KEY_HEADER.finditer(js)}
    # Escapes used by JSON inside HTML and by the Next.js build manifest.
    text = js.replace("\\u002F", "/").replace("\\/", "/").replace('\\"', '"')
    seen: set[Route] = set()
    constants = _collect_constants(text)
    bases = _collect_bases(text, page_origin, constants)
    wrappers = _collect_wrappers(text, constants)
    hints.custom_headers = _custom_headers(text)

    def add(route: Route) -> None:
        if route.path not in ("", "/") and route not in seen and len(seen) < MAX_ITEMS:
            seen.add(route)
            hints.routes.append(route)

    def add_route(
        raw: str,
        *,
        start: int,
        end: int,
        before: str | None = None,
        kind: str | None = None,
        method: str | None = None,
        force_base_unknown: bool = False,
        is_base_def: bool = False,
    ) -> None:
        placeholdered = re.sub(r"\$\{([^{}]*)\}", lambda m: _placeholder(m.group(1)), raw)
        origin = page_origin
        path = placeholdered
        if not placeholdered.startswith("/") or placeholdered.startswith("//"):
            absolute = (
                placeholdered if not placeholdered.startswith("//") else "https:" + placeholdered
            )
            origin = origin_of(absolute)
            if not origin:
                return
            path = "/" + absolute.split("://", 1)[1].partition("/")[2]
        clean = clean_path(path)
        if before is None:
            before = text[max(0, start - 60) : start]
        found = _classify(text, start, end, clean, before=before)
        if kind is not None:
            found = (kind, method if method is not None else (found[1] if found else ""))
        if origin != page_origin:
            host = urlsplit(origin).hostname or ""
            # Library code is full of placeholders such as "https://a".
            real = "." in host or ":" in host or host == "localhost"
            if not real or _NOISE_HOSTS.search(host) or len(hints.hosts) >= 200:
                return
            paths = hints.hosts.setdefault(origin, set())
            if clean and clean != "/" and len(paths) < 200:
                paths.add(clean)
            called = found is not None and found[0] != "page"
            if called or re.match(r"(?:api|graphql|gateway|backend)[.-]", host):
                hints.api_hosts.add(origin)
            return
        if not clean or is_base_def or not found:
            return
        route_kind, route_method = found
        if force_base_unknown:
            add(Route(route_method, clean, "base-unknown", True))
            return
        if route_kind == "client":
            base, base_unknown = _client_base(before, bases)
            if base_unknown:
                add(Route(route_method, clean, "base-unknown", True))
                return
            clean = _join_base(base, clean)
            if not clean:
                return
        add(Route(route_method, clean, route_kind))

    skip_until = -1
    for match in _LITERAL.finditer(text):
        start, end = match.span()
        if start < skip_until:
            continue
        if match.group(2) == "/" and text[end : end + 1] not in ("+", " ", "."):
            continue
        quote = match.group(1)
        body = match.group(2)
        if quote == "`":
            body = _resolve_constants_in_template(body, constants)
        tail, tail_end = _tail_with_end(text, end, constants)
        base_def = bool(_BASE_KEY.search(text[max(0, start - 40) : start]))
        plus_context = _left_plus_context(text, start)
        if plus_context is not None:
            left_expr, context_before = plus_context
            joined = constants.get(left_expr)
            if joined is not None:
                raw = _join_strings(joined, body) + tail
                add_route(
                    raw,
                    start=start,
                    end=end,
                    before=context_before,
                    is_base_def=base_def,
                )
            else:
                raw = body + tail
                add_route(
                    raw,
                    start=start,
                    end=end,
                    before=context_before,
                    force_base_unknown=True,
                    is_base_def=base_def,
                )
            skip_until = tail_end
            continue
        raw = body + tail
        add_route(raw, start=start, end=end, is_base_def=base_def)
        skip_until = tail_end

    for match in _LEADING_TEMPLATE.finditer(text):
        start, end = match.span()
        ident, suffix = match.group(1), match.group(2)
        tail, tail_end = _tail_with_end(text, end, constants)
        before = text[max(0, start - 60) : start]
        if ident in constants:
            raw = _join_strings(constants[ident], suffix) + tail
            add_route(raw, start=start, end=end, before=before)
        elif suffix + tail:
            add_route(
                suffix + tail,
                start=start,
                end=end,
                before=before,
                force_base_unknown=True,
            )

    for match in re.finditer(r"\bfetch\s*\(\s*([A-Za-z_$][\w$]{0,60})\s*[,)]", text):
        name = match.group(1)
        if name in constants:
            method = _method_near(text, match.start(1), match.end(1), "GET")
            add_route(
                constants[name],
                start=match.start(1),
                end=match.end(1),
                before=text[max(0, match.start() - 60) : match.start()],
                kind="fetch",
                method=method,
            )

    for match in re.finditer(r"\bnew\s+Request\s*\(\s*([A-Za-z_$][\w$]{0,60})\s*[,)]", text):
        name = match.group(1)
        if name in constants:
            method = _method_near(text, match.start(1), match.end(1), "GET")
            add_route(
                constants[name],
                start=match.start(1),
                end=match.end(1),
                before=text[max(0, match.start() - 60) : match.start()],
                kind="fetch",
                method=method,
            )

    for match in re.finditer(
        r"(?:\.\s*(get|post|put|patch|delete|head|options)\s*\(\s*|"
        r"\b(?:axios|request|ky|got)\s*\(\s*)([A-Za-z_$][\w$]{0,60})\s*[,)]",
        text,
        re.I,
    ):
        name = match.group(2)
        if name not in constants:
            continue
        method = (
            match.group(1).upper()
            if match.group(1)
            else _method_near(text, match.start(2), match.end(2), "")
        )
        before = text[max(0, match.start() - 60) : match.start()]
        add_route(
            constants[name],
            start=match.start(2),
            end=match.end(2),
            before=before,
            kind="client",
            method=method,
        )

    for match in re.finditer(
        r"\.\s*open\s*\(\s*([\"'])(\w{3,7})\1\s*,\s*([A-Za-z_$][\w$]{0,60})\s*\)",
        text,
        re.I,
    ):
        name = match.group(3)
        if name not in constants:
            continue
        method = match.group(2).upper()
        add_route(
            constants[name],
            start=match.start(3),
            end=match.end(3),
            before=text[max(0, match.start() - 60) : match.start()],
            kind="fetch",
            method=method if method in METHODS else "",
        )

    for name, (_param, prefix, suffix, method) in wrappers.items():
        pattern = re.compile(rf"(?<![\w$.]){re.escape(name)}\s*\(\s*")
        for match in pattern.finditer(text):
            parsed = _call_arg_value(text, match.end(), constants)
            if parsed is None:
                continue
            value, arg_end = parsed
            after = _skip_blanks(text, arg_end)
            if after < len(text) and text[after] not in ",)":
                continue
            raw = _join_strings(prefix, _join_strings(value, suffix))
            add_route(
                raw,
                start=match.start(),
                end=arg_end,
                before=text[max(0, match.start() - 60) : match.start()],
                kind="fetch",
                method=method,
            )

    for match in _DOCUMENTED.finditer(text):
        add(Route(match.group(1), clean_path(match.group(2).rstrip(".,")), "api"))
    for match in _MANIFEST_PAGE.finditer(text):
        add(Route("", clean_path(match.group(1)), "page"))

    hints.scripts = _script_references(text, script_url)
    maps = _SOURCE_MAP.findall(js[-2_000:])
    if maps and not maps[-1].startswith("data:"):
        hints.source_map = join_url(script_url, maps[-1])
    return hints


def _custom_headers(text: str) -> set[str]:
    """Names of request headers a script sets itself. Values are never kept."""
    if "headers" not in text and "setRequestHeader" not in text:
        return set()
    names = {name for match in _X_HEADER.finditer(text) for name in match.groups() if name}
    for match in _HEADER_OBJECT.finditer(text):
        names |= {
            name
            for name in _OBJECT_KEY.findall(match.group(1))
            if "-" in name or is_identity_header(name)
        }
        if len(names) >= MAX_ITEMS:
            break
    return {
        name
        for name in names
        if not _USUAL_HEADER.fullmatch(name) and not _KEY_HEADER.fullmatch(f"{{{name}:")
    }


@dataclass(frozen=True)
class KeyHint:
    """A key-like string in original code. The value is masked."""

    file: str
    line: int
    name: str
    value: str


@dataclass
class SourceMap:
    files: list[str] = field(default_factory=list)  # the app's own files
    library_files: int = 0
    keys: list[KeyHint] = field(default_factory=list)
    hints: ScriptHints = field(default_factory=ScriptHints)


def _string_lists(text: str, key: str) -> list[list[str]]:
    """Every JSON list of strings under a key. A cut-off map gives what was read."""
    decoder = json.JSONDecoder()
    lists: list[list[str]] = []
    total = 0
    for match in re.finditer(rf'"{key}"\s*:\s*\[', text):
        values: list[str] = []
        position = match.end()
        while total < MAX_MAP_FILES:
            position = _skip_blanks(text, position)
            if text[position : position + 1] == "]":
                break
            try:
                value, position = decoder.raw_decode(text, position)
            except (ValueError, RecursionError):
                break
            values.append(value if isinstance(value, str) else "")
            total += 1
            position = _skip_blanks(text, position)
            if text[position : position + 1] != ",":
                break
            position += 1
        lists.append(values)
    return lists


def _key_hints(name: str, code: str) -> list[KeyHint]:
    """Key-like strings in one file, by known token format or by the name they are given."""
    found: dict[tuple[int, str], str] = {}
    for kind, pattern in _KEY_FORMATS.items():
        for match in islice(pattern.finditer(code), MAX_KEY_HINTS):
            found.setdefault((code.count("\n", 0, match.start()), kind), match.group(0))
    kept = 0
    for match in _NAMED_VALUE.finditer(code):
        if kept >= MAX_KEY_HINTS:
            break
        label, value = match.group(1), match.group(3)
        joined = re.sub(r"[^a-z]", "", label.lower())
        if _NOT_A_KEY_NAME.search(joined) or not (
            is_login_secret_name(label) or _KEY_NAME.search(joined)
        ):
            continue
        mixed = value != value.lower() and value != value.upper() and re.search(r"[-_.+/=]", value)
        if value.startswith("/") or "://" in value or "${" in value:
            continue
        if not mixed and not any(char.isdigit() for char in value):
            continue
        kept += 1
        found.setdefault((code.count("\n", 0, match.start()), label), value)
    return [
        KeyHint(name, line + 1, label, mask_field_value(value))
        for (line, label), value in sorted(found.items())
    ]


def read_source_map(text: str, map_url: str, page_origin: str) -> SourceMap | None:
    """Read a source map: original file names, routes and masked key hints. None when it is not one."""
    sources = _string_lists(text, "sources")
    if not sources:
        return None
    contents = _string_lists(text, "sourcesContent")
    result = SourceMap()
    seen: set[Route] = set()
    for index, names in enumerate(sources):
        codes = contents[index] if index < len(contents) else []
        for position, raw_name in enumerate(names):
            name = "".join(char for char in raw_name.split("?", 1)[0] if char.isprintable())[:200]
            if not name or _LIBRARY_FILE.search(name):
                result.library_files += 1
                continue
            result.files.append(name)
            code = codes[position] if position < len(codes) else ""
            if not code:
                continue
            if len(result.keys) < MAX_KEY_HINTS:
                result.keys += _key_hints(name, code)
            # Imports in original code are not URLs on the site, so its script names are dropped.
            hints = extract(code, map_url, page_origin)
            result.hints.key_headers |= hints.key_headers
            result.hints.custom_headers |= hints.custom_headers
            result.hints.api_hosts |= hints.api_hosts
            for host in hints.api_hosts & hints.hosts.keys():
                result.hints.hosts.setdefault(host, set()).update(hints.hosts[host])
            for route in hints.routes:
                if route not in seen and len(seen) < MAX_ITEMS:
                    seen.add(route)
                    result.hints.routes.append(route)
    result.keys = result.keys[:MAX_KEY_HINTS]
    return result


def _script_references(text: str, script_url: str) -> list[str]:
    """Chunk URLs named in a script: Next.js manifests, webpack maps, Vite and import()."""
    prefix, marker, _ = script_url.partition("/_next/")
    next_root = prefix + marker if marker else urljoin(script_url, "/_next/")
    found: dict[str, None] = {}
    for reference in _SCRIPT_REF.findall(text):
        if reference.startswith("static/"):
            found[join_url(next_root, reference)] = None
        elif reference.startswith(("./", "../", "/")):
            found[join_url(script_url, reference)] = None
        elif reference.startswith("assets/"):
            found[join_url(script_url, "/" + reference)] = None
        if len(found) >= MAX_ITEMS:
            break
    for separator, table in _CHUNK_MAP.findall(text):
        for name, digest in _CHUNK_ENTRY.findall(table)[:MAX_ITEMS]:
            found[join_url(next_root, f"static/chunks/{name}{separator}{digest}.js")] = None
    found.pop("", None)
    return list(found)


def read_page(html: str, page_url: str) -> ScriptHints:
    """Read a page: its scripts, inline code, links and forms."""
    page = _Page()
    page.feed(html)
    page.close()
    base = join_url(page_url, page.base) or page_url
    origin = origin_of(page_url)
    hints = extract("\n".join(page.inline), page_url, origin)
    scripts = [join_url(base, src) for src in page.scripts if src]
    hints.scripts = [url for url in dict.fromkeys([*scripts, *hints.scripts]) if url]
    known = set(hints.routes)
    forms = [(method, action, "api") for method, action in page.forms]
    for method, reference, kind in [*forms, *(("", href, "page") for href in page.links)]:
        url = join_url(base, reference) if reference else ""
        if not url or origin_of(url) != origin:
            continue
        route = Route(method, clean_path(urlsplit(url).path), kind)
        if route.path not in ("", "/") and route not in known and len(known) < MAX_ITEMS:
            known.add(route)
            hints.routes.append(route)
    return hints


def shape(path: str) -> str:
    """The path with unnamed parameters, so /x/{id} and /x/{param} compare equal."""
    return re.sub(r"\{[^{}]*\}|\[[^\[\]]*\]", "{}", path).rstrip("/")


def merge(paths: list[str]) -> list[str]:
    """One path per shape, sorted. A named parameter wins over {param}."""
    best: dict[str, str] = {}
    for path in sorted(paths):
        kept = best.get(shape(path))
        if kept is None or kept.count("{param}") > path.count("{param}"):
            best[shape(path)] = path
    return sorted(best.values())


def is_app_shell(html: str) -> bool:
    """A page with scripts and almost no text of its own."""
    page = _Page()
    page.feed(html[:200_000])
    return any(page.scripts) and page.text_length < 200


def reading_order(urls: list[str]) -> list[str]:
    """App code first. Framework bundles rarely name an app's routes."""

    def rank(url: str) -> int:
        name = urlsplit(url).path
        if "_buildManifest" in name or "webpack" in name:
            return 0  # These name the other chunks.
        if "/app/" in name or "/pages/" in name:
            return 1
        return 3 if _SHARED_CODE.search(name.rpartition("/")[2]) else 2

    return sorted(dict.fromkeys(urls), key=rank)
