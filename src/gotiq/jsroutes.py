"""Find routes, API paths and API hosts in a page's JavaScript.

Pure text analysis: no network and no JavaScript engine. It reads string and
template literals in minified bundles and keeps the ones that look like a route.
Results are hints. The text comes from the target, so it is untrusted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from gotiq.secretscan import find_secret_patterns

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
    kind: str  # "fetch", "client", "api" or "page"


@dataclass
class ScriptHints:
    routes: list[Route] = field(default_factory=list)
    hosts: dict[str, set[str]] = field(default_factory=dict)  # origin -> paths
    api_hosts: set[str] = field(default_factory=set)
    scripts: list[str] = field(default_factory=list)
    source_map: str = ""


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


def _tail(js: str, end: int) -> str:
    """Continue a path that is built with + or .concat() after its first literal."""
    path = ""
    concat = re.compile(r"\s*\.concat\(([^()]{0,150}(?:\([^()]{0,80}\)[^()]{0,80})?)\)").match(
        js, end
    )
    if concat:
        parts = re.findall(r"[\"'`]([^\"'`]*)[\"'`]|([^,\"'`]+)", concat.group(1))
        return "".join(text if text else _placeholder(code) for text, code in parts if text or code)
    piece = re.compile(
        r"\s*\+\s*(?:[\"'`]([^\"'`\s]{0,100})[\"'`]|((?:[\w$.]|\([\w$.]{0,60}\)){1,80}))"
    )
    for _ in range(8):
        match = piece.match(js, end)
        if match is None:
            break
        path += match.group(1) if match.group(1) is not None else _placeholder(match.group(2))
        end = match.end()
    return path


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


def _classify(js: str, start: int, end: int, path: str) -> tuple[str, str] | None:
    """(kind, method) for a literal, or None when it is not clearly a route."""
    before = js[max(0, start - 60) : start]
    if re.search(r"\bfetch\(\s*$", before) or re.search(r"\bEventSource\(\s*$", before):
        return "fetch", _method_near(js, start, end, "GET")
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


def extract(js: str, script_url: str, page_origin: str) -> ScriptHints:
    """Read one script. page_origin decides which absolute URLs are the site's own."""
    hints = ScriptHints()
    # Escapes used by JSON inside HTML and by the Next.js build manifest.
    text = js.replace("\\u002F", "/").replace("\\/", "/").replace('\\"', '"')
    seen: set[Route] = set()

    def add(route: Route) -> None:
        if route.path not in ("", "/") and route not in seen and len(seen) < MAX_ITEMS:
            seen.add(route)
            hints.routes.append(route)

    for match in _LITERAL.finditer(text):
        start, end = match.span()
        if match.group(2) == "/" and text[end : end + 1] not in ("+", " ", "."):
            continue
        if text[max(0, start - 3) : start].rstrip().endswith("+"):
            continue  # The middle of a joined path, already handled with its start.
        raw = match.group(2) + _tail(text, end)
        raw = re.sub(r"\$\{([^{}]*)\}", lambda m: _placeholder(m.group(1)), raw)
        origin = page_origin
        path = raw
        if not raw.startswith("/") or raw.startswith("//"):
            absolute = raw if not raw.startswith("//") else "https:" + raw
            origin = origin_of(absolute)
            if not origin:
                continue
            path = "/" + absolute.split("://", 1)[1].partition("/")[2]
        clean = clean_path(path)
        found = _classify(text, start, end, clean)
        if origin != page_origin:
            host = urlsplit(origin).hostname or ""
            # Library code is full of placeholders such as "https://a".
            real = "." in host or ":" in host or host == "localhost"
            if not real or _NOISE_HOSTS.search(host) or len(hints.hosts) >= 200:
                continue
            paths = hints.hosts.setdefault(origin, set())
            if clean and clean != "/" and len(paths) < 200:
                paths.add(clean)
            called = found is not None and found[0] != "page"
            if called or re.match(r"(?:api|graphql|gateway|backend)[.-]", host):
                hints.api_hosts.add(origin)
        elif clean and found:
            add(Route(found[1], clean, found[0]))

    for match in _DOCUMENTED.finditer(text):
        add(Route(match.group(1), clean_path(match.group(2).rstrip(".,")), "api"))
    for match in _MANIFEST_PAGE.finditer(text):
        add(Route("", clean_path(match.group(1)), "page"))

    hints.scripts = _script_references(text, script_url)
    maps = _SOURCE_MAP.findall(js[-2_000:])
    if maps and not maps[-1].startswith("data:"):
        hints.source_map = join_url(script_url, maps[-1])
    return hints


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
