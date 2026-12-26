"""Small same-site crawler for server-rendered sites.

Standard library only. The caller injects a fetch callable that returns an
HttpOutcome-like object (url, status, headers, body). Scope, budget, approval,
pacing and logging stay in the caller. This module never opens a socket.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Callable, Sequence
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qs, unquote_plus, urljoin, urlsplit, urlunsplit

DEFAULT_EXTRA_PATHS: tuple[str, ...] = (
    "/admin",
    "/login",
    "/search",
    "/uploads",
    "/profile",
    "/api",
)
MAX_CRAWL_PAGES = 100
MAX_CRAWL_DEPTH = 5
MAX_HTML_CHARS = 500_000
MAX_LINKS_PER_PAGE = 200
MAX_FORMS_PER_PAGE = 50
MAX_FIELDS_PER_FORM = 100
MAX_QUERY_NAMES = 500

_METHODS = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")
_LOGOUT_PATH = re.compile(
    r"(?:^|/)(?:logout|log-out|log_out|logoff|log-off|signout|sign-out|sign_out)(?:/|$)",
    re.I,
)
_LOGOUT_QUERY = re.compile(r"(?:^|&)(?:action|op|do)=(?:logout|signout|sign-out)", re.I)
_BINARY_EXT = re.compile(
    r"\.(?:png|jpe?g|gif|svg|ico|webp|avif|bmp|css|m?js|map|pdf|zip|gz|tgz|tar|rar|7z|"
    r"mp[34]|wav|ogg|webm|mov|avi|woff2?|ttf|eot|otf|docx?|xlsx?|pptx?|exe|dll|bin)$",
    re.I,
)
_NUMERIC_SEGMENT = re.compile(r"^\d{1,12}$")
_UUID_SEGMENT = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_SEGMENT = re.compile(r"^[0-9a-fA-F]{16,40}$")
_TEMPLATE = re.compile(r"\{[^/{}]+\}")
_SENSITIVE_QUERY = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "apikey",
        "key",
        "secret",
        "password",
        "passwd",
        "pwd",
        "auth",
        "authorization",
        "session",
        "sessionid",
        "sid",
        "jwt",
        "sig",
        "signature",
        "code",
        "csrf",
        "csrf_token",
        "nonce",
    }
)
_STATE_SEGMENTS = frozenset(
    {
        "createdb",
        "reset",
        "reseed",
        "seed",
        "delete",
        "remove",
        "drop",
        "wipe",
        "clear",
        "purge",
        "flush",
        "reindex",
        "logout",
        "signout",
        "logoff",
        "shutdown",
        "restart",
        "stop",
        "kill",
        "terminate",
        "migrate",
        "install",
        "uninstall",
        "setup",
        "cancel",
        "refund",
        "revoke",
        "rotate",
        "pay",
        "transfer",
        "send",
        "subscribe",
        "unsubscribe",
        "publish",
        "approve",
        "reject",
        "deactivate",
        "disable",
        "enable",
        "activate",
        "ban",
        "unban",
        "run",
        "trigger",
        "execute",
        "invite",
        "register",
        "update",
        "edit",
        "upload",
        "import",
        "archive",
        "restore",
        "clone",
        "copy",
        "move",
        "rename",
        "write",
        "set",
        "add",
        "create",
        "save",
        "submit",
        "confirm",
        "redeem",
        "withdraw",
        "deposit",
        "charge",
        "checkout",
        "deploy",
        "provision",
        "suspend",
        "pause",
        "resume",
        "lock",
        "unlock",
        "block",
        "unblock",
        "assign",
        "grant",
        "promote",
        "demote",
        "sync",
        "merge",
        "link",
        "unlink",
        "attach",
        "detach",
        "verify",
    }
)


def _origin_parts(url: str) -> tuple[str, str, int] | None:
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        return None
    return scheme, host, port or (443 if scheme == "https" else 80)


def _origin_string(parts: tuple[str, str, int]) -> str:
    scheme, host, port = parts
    shown = f"[{host}]" if ":" in host else host
    default = 443 if scheme == "https" else 80
    return f"{scheme}://{shown}" + (f":{port}" if port != default else "")


def _normalize_url(url: str, origin: tuple[str, str, int]) -> str:
    parts = urlsplit(url)
    path = parts.path or "/"
    return f"{_origin_string(origin)}{path}" + (f"?{parts.query}" if parts.query else "")


def _resolve(base: str, reference: str) -> tuple[str, tuple[str, str, int]] | None:
    try:
        joined = urljoin(base, reference.strip())
        origin = _origin_parts(joined)
    except ValueError:
        return None
    if origin is None:
        return None
    return _normalize_url(joined, origin), origin


def _mask_url(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    if not parts.query:
        return url
    masked: list[str] = []
    for piece in parts.query.split("&"):
        key, sep, _value = piece.partition("=")
        if sep and unquote_plus(key).strip().lower() in _SENSITIVE_QUERY:
            masked.append(f"{key}=[redacted]")
        else:
            masked.append(piece)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "&".join(masked), ""))


def _is_logout(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    if _LOGOUT_PATH.search(parts.path or ""):
        return True
    return bool(_LOGOUT_QUERY.search(parts.query or ""))


def _has_binary_ext(url: str) -> bool:
    try:
        path = urlsplit(url).path
    except ValueError:
        return True
    return bool(_BINARY_EXT.search(path))


def _split_words(segment: str) -> list[str]:
    cleaned = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", segment)
    cleaned = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", cleaned)
    return [word.lower() for word in re.split(r"[^A-Za-z0-9]+", cleaned) if word]


def _state_reason(path: str) -> str:
    for segment in path.split("/"):
        decoded = unquote_plus(segment)
        if decoded.startswith("{") and decoded.endswith("}"):
            continue
        for word in _split_words(decoded):
            if word in _STATE_SEGMENTS:
                return f"state-changing path segment '{segment}'; needs approval before testing"
        if decoded.lower() in _STATE_SEGMENTS:
            return f"state-changing path segment '{segment}'; needs approval before testing"
    return ""


def _template_path(path: str) -> str:
    path = "/" + path.lstrip("/")
    path = re.sub(r"/{2,}", "/", path)
    path = path.rstrip("/") or "/"
    parts: list[str] = []
    for segment in path.split("/"):
        if (
            _NUMERIC_SEGMENT.match(segment)
            or _UUID_SEGMENT.match(segment)
            or _HEX_SEGMENT.match(segment)
        ):
            parts.append("{id}")
        else:
            parts.append(segment)
    return "/".join(parts) or "/"


def _is_template(path: str) -> bool:
    return bool(_TEMPLATE.search(path))


def _field(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _header(headers: Any, name: str) -> str:
    if not isinstance(headers, dict):
        return ""
    wanted = name.lower()
    for key, value in headers.items():
        if str(key).lower() == wanted:
            return str(value)
    return ""


def _body_text(body: Any) -> str:
    if isinstance(body, bytes):
        return body.decode("utf-8", errors="replace")
    return body if isinstance(body, str) else ""


def _is_html(content_type: str, body: str) -> bool:
    media = (content_type or "").split(";", 1)[0].strip().lower()
    if media:
        return media in ("text/html", "application/xhtml+xml")
    head = body[:500].lower()
    return any(
        marker in head
        for marker in ("<!doctype html", "<html", "<head", "<body", "<title", "<form", "<a ")
    )


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title_parts: list[str] = []
        self.links_raw: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self.base_href = ""
        self._in_title = False
        self._form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values: dict[str, str] = {}
        for name, value in attrs:
            if name.lower() not in values:
                values[name.lower()] = value or ""
        if tag == "base" and not self.base_href:
            self.base_href = values.get("href", "")
        elif tag == "title":
            self._in_title = True
        elif tag == "a":
            href = values.get("href")
            if href is not None:
                self.links_raw.append(href)
        elif tag == "form":
            if self._form is None:
                self._form = {
                    "action": values.get("action", ""),
                    "method": values.get("method", "").upper() or "GET",
                    "fields": [],
                }
        elif self._form is not None and tag in ("input", "select", "textarea", "button"):
            field_name = values.get("name", "").strip()
            if not field_name:
                return
            if len(self._form["fields"]) >= MAX_FIELDS_PER_FORM:
                return
            if tag == "input":
                kind = values.get("type", "").strip().lower()[:30] or "text"
            elif tag == "button":
                kind = values.get("type", "").strip().lower()[:30] or "submit"
            else:
                kind = tag
            self._form["fields"].append({"name": field_name[:100], "type": kind})

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False
        elif tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None

    def handle_data(self, data: str) -> None:
        if self._in_title and sum(len(part) for part in self.title_parts) < 400:
            self.title_parts.append(data)

    def finish(self) -> tuple[str, list[dict[str, Any]]]:
        if self._form is not None:
            self.forms.append(self._form)
            self._form = None
        title = " ".join("".join(self.title_parts).split())[:200]
        return title, self.forms[:MAX_FORMS_PER_PAGE]


def _query_names(url: str) -> list[str]:
    try:
        query = urlsplit(url).query
    except ValueError:
        return []
    if not query:
        return []
    names: list[str] = []
    for key in parse_qs(query, keep_blank_values=True):
        cleaned = str(key).strip()[:100]
        if cleaned and cleaned not in names:
            names.append(cleaned)
    return names


def crawl(
    start_url: str,
    fetch: Callable[[str], Any],
    *,
    max_pages: int = 20,
    max_depth: int = 2,
    extra_paths: Sequence[str] = DEFAULT_EXTRA_PATHS,
) -> dict[str, Any]:
    """Crawl same-origin HTML pages with an injected fetch callable.

    Returns a JSON-safe dict with pages, query parameters and endpoint candidates.
    Response bodies and form field values are never included.
    """
    if (
        not isinstance(max_pages, int)
        or isinstance(max_pages, bool)
        or not 1 <= max_pages <= MAX_CRAWL_PAGES
    ):
        raise ValueError(f"max_pages must be an integer between 1 and {MAX_CRAWL_PAGES}")
    if (
        not isinstance(max_depth, int)
        or isinstance(max_depth, bool)
        or not 0 <= max_depth <= MAX_CRAWL_DEPTH
    ):
        raise ValueError(f"max_depth must be an integer between 0 and {MAX_CRAWL_DEPTH}")
    if not callable(fetch):
        raise ValueError("fetch must be callable")
    start_parts = _origin_parts(start_url) if isinstance(start_url, str) else None
    if start_parts is None:
        raise ValueError("start_url must be an http or https URL")
    origin = _origin_string(start_parts)
    start = _normalize_url(start_url, start_parts)
    if not isinstance(extra_paths, Sequence) or isinstance(extra_paths, (str, bytes)):
        raise ValueError("extra_paths must be a list or tuple of paths")

    extras: list[str] = []
    for raw in extra_paths:
        if not isinstance(raw, str) or not raw.strip():
            continue
        word = raw.strip()
        resolved = _resolve(origin + "/", word if word.startswith("/") else "/" + word)
        if resolved is None:
            continue
        url, parts = resolved
        if parts != start_parts or url in extras:
            continue
        extras.append(url)

    pages: list[dict[str, Any]] = []
    query_params: set[tuple[str, str, str]] = set()
    endpoints: dict[tuple[str, str], dict[str, Any]] = {}
    notes: list[str] = []
    visited: set[str] = {start}
    queue: deque[tuple[str, int]] = deque([(start, 0)])
    fetched = 0
    extras_added = False

    def note(message: str) -> None:
        if len(notes) < 50 and message not in notes:
            notes.append(message)

    def add_param(path: str, name: str, source: str) -> None:
        if len(query_params) >= MAX_QUERY_NAMES:
            return
        cleaned = name.strip()[:100]
        if cleaned:
            query_params.add((path or "/", cleaned, source))

    for key in _query_names(start):
        add_param(urlsplit(start).path or "/", key, "start")

    def add_endpoint(method: str, path: str) -> None:
        clean_method = (method or "GET").strip().upper()[:20] or "GET"
        template_path = _template_path(path or "/")
        if clean_method in ("GET", "HEAD", "OPTIONS"):
            reason = _state_reason(template_path)
            needs = bool(reason)
        else:
            needs = True
            reason = f"write method {clean_method}; needs approval before testing"
        key = (clean_method, template_path)
        candidate = {
            "method": clean_method,
            "path": template_path,
            "url": origin + template_path,
            "template": _is_template(template_path),
            "needs_approval": needs,
            "action_class": "needs_approval" if needs else "read",
            "note": reason,
        }
        existing = endpoints.get(key)
        if existing is None:
            endpoints[key] = candidate
        elif needs and not existing["needs_approval"]:
            existing.update(needs_approval=True, action_class="needs_approval", note=reason)

    while queue and fetched < max_pages:
        url, depth = queue.popleft()
        if _has_binary_ext(url):
            note(f"skipped binary link: {_mask_url(url)}")
            continue
        fetched += 1
        outcome = fetch(url)
        status = _field(outcome, "status")
        headers = _field(outcome, "headers") or {}
        body = _body_text(_field(outcome, "body", ""))
        if not isinstance(status, int) or isinstance(status, bool):
            note(f"skipped failed fetch: {_mask_url(url)}")
            continue
        if 300 <= status < 400:
            note(f"skipped redirect: {_mask_url(url)}")
            continue
        content_type = _header(headers, "content-type")
        if not _is_html(content_type, body):
            note(f"skipped non-HTML: {_mask_url(url)}")
            continue
        if len(body) > MAX_HTML_CHARS:
            note("page body was truncated for parsing")
            body = body[:MAX_HTML_CHARS]

        final_url = _field(outcome, "url", "")
        page_url = url
        if isinstance(final_url, str) and final_url.strip():
            final = _resolve(final_url, final_url)
            if final is not None and final[1] == start_parts:
                page_url = final[0]
                visited.add(page_url)

        parser = _PageParser()
        try:
            parser.feed(body)
            parser.close()
        except Exception:
            note(f"skipped malformed HTML: {_mask_url(page_url)}")
            continue
        title, forms = parser.finish()
        add_endpoint("GET", urlsplit(page_url).path or "/")

        try:
            base_url = urljoin(page_url, parser.base_href) if parser.base_href else page_url
            if _origin_parts(base_url) is None:
                base_url = page_url
        except ValueError:
            base_url = page_url

        display_links: list[str] = []
        internal_links: list[tuple[str, tuple[str, str, int]]] = []
        seen_links: set[str] = set()
        for raw_href in parser.links_raw[: MAX_LINKS_PER_PAGE * 2]:
            if not isinstance(raw_href, str):
                continue
            resolved = _resolve(base_url, raw_href)
            if resolved is None:
                continue
            link_url, link_parts = resolved
            if link_parts != start_parts:
                continue
            if link_url in seen_links:
                continue
            seen_links.add(link_url)
            if len(display_links) >= MAX_LINKS_PER_PAGE:
                break
            display_links.append(_mask_url(link_url))
            internal_links.append((link_url, link_parts))

        for link_url, _parts in internal_links:
            link_path = urlsplit(link_url).path or "/"
            add_endpoint("GET", link_path)
            for key in _query_names(link_url):
                add_param(link_path, key, "link")
            if (
                depth >= max_depth
                or _is_logout(link_url)
                or _state_reason(link_path)
                or _has_binary_ext(link_url)
            ):
                continue
            if link_url not in visited:
                visited.add(link_url)
                queue.append((link_url, depth + 1))

        page_forms: list[dict[str, Any]] = []
        for form in forms[:MAX_FORMS_PER_PAGE]:
            method = str(form.get("method") or "GET").strip().upper()[:20] or "GET"
            action_raw = str(form.get("action") or "").strip() or page_url
            resolved = _resolve(base_url, action_raw)
            same_origin = resolved is not None and resolved[1] == start_parts
            action_display = (
                _mask_url(resolved[0]) if resolved is not None else _mask_url(action_raw)
            )
            fields = [
                {"name": str(item["name"]), "type": str(item["type"])}
                for item in form.get("fields", [])[:MAX_FIELDS_PER_FORM]
            ]
            page_forms.append({"action": action_display, "method": method, "fields": fields})
            if not same_origin or resolved is None:
                continue
            action_url, _action_parts = resolved
            action_path = urlsplit(action_url).path or "/"
            for key in _query_names(action_url):
                add_param(action_path, key, "form")
            add_endpoint(method, action_path)
            if method == "GET":
                for field in fields:
                    add_param(action_path, field["name"], "form")

        pages.append(
            {
                "url": _mask_url(page_url),
                "status": status,
                "title": title,
                "forms": page_forms,
                "links": display_links,
            }
        )

        if not extras_added:
            extras_added = True
            if max_depth >= 1:
                for extra in extras:
                    if (
                        extra in visited
                        or _is_logout(extra)
                        or _state_reason(urlsplit(extra).path or "/")
                        or _has_binary_ext(extra)
                    ):
                        continue
                    add_endpoint("GET", urlsplit(extra).path or "/")
                    visited.add(extra)
                    queue.append((extra, 1))

    if queue and fetched >= max_pages:
        note(f"stopped at max_pages ({max_pages})")
    return {
        "start": _mask_url(start),
        "origin": origin,
        "pages": pages,
        "query_parameters": [
            {"path": path, "name": name, "source": source}
            for path, name, source in sorted(query_params)
        ],
        "endpoints": sorted(endpoints.values(), key=lambda item: (item["path"], item["method"])),
        "notes": notes,
    }
