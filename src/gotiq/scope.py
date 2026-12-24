"""URL scope matching shared by the HTTP tools, the browser and sandbox egress.

Scope matching works on a parsed, normalized URL. Raw string prefixes are not
trusted because '/api/../admin' and '/api/%2e%2e/admin' would both slip past
a naive startswith check.
"""

from __future__ import annotations

import posixpath
import re
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import SplitResult, unquote, urlsplit

from gotiq.gates import is_approved
from gotiq.service import Harness

READ_ONLY_METHODS = {"GET", "HEAD", "OPTIONS"}
MAX_URL_LENGTH = 8_192

_RAW_AMBIGUOUS_ESCAPE = re.compile(r"%(?:2e|2f|5c|25)", re.IGNORECASE)
_AMBIGUOUS_PATH_ESCAPE = re.compile(r"%(?:2e|2f|5c)", re.IGNORECASE)


@dataclass(frozen=True)
class ScopeTarget:
    scheme: str
    host: str
    port: int
    prefix: str
    origin: str


@dataclass(frozen=True)
class ParsedURL:
    parsed: SplitResult
    scheme: str
    host: str
    port: int


def parse_http_url(raw: str) -> ParsedURL | None:
    """Parse a strict HTTP(S) URL. Returns None when the URL is ambiguous."""
    if not isinstance(raw, str) or not raw:
        return None
    if len(raw) > MAX_URL_LENGTH:
        return None
    if "\\" in raw or any(ch.isspace() for ch in raw):
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return None
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    if not parsed.netloc or parsed.username is not None or parsed.password is not None:
        return None
    if parsed.fragment or "%" in parsed.netloc:
        return None
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return None
    try:
        host.encode("ascii")
    except UnicodeEncodeError:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    if not 1 <= port <= 65535:
        return None
    return ParsedURL(parsed=parsed, scheme=scheme, host=host, port=port)


def normalize_path(raw_path: str) -> str | None:
    """Normalize a URL path for scope checks. Returns None when it is ambiguous."""
    raw = raw_path or "/"
    if "\\" in raw:
        return None
    if _RAW_AMBIGUOUS_ESCAPE.search(raw):
        return None
    decoded = unquote(raw)
    if "\\" in decoded or _AMBIGUOUS_PATH_ESCAPE.search(decoded):
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in decoded):
        return None
    for segment in decoded.split("/"):
        if segment in (".", "..") or segment.startswith((".;", "..;")):
            return None
    normalized = posixpath.normpath(decoded)
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    return normalized


def parse_targets(items: Any) -> list[ScopeTarget]:
    targets: list[ScopeTarget] = []
    if not isinstance(items, list):
        return targets
    for item in items:
        if not isinstance(item, str):
            continue
        parsed = parse_http_url(item.strip())
        if parsed is None:
            continue
        prefix = normalize_path(parsed.parsed.path)
        if prefix is None:
            continue
        if prefix != "/":
            prefix = prefix.rstrip("/")
        origin = f"{parsed.parsed.scheme.lower()}://{parsed.parsed.netloc}"
        targets.append(
            ScopeTarget(
                scheme=parsed.scheme,
                host=parsed.host,
                port=parsed.port,
                prefix=prefix,
                origin=origin,
            )
        )
    return targets


@dataclass(frozen=True)
class DenyRule:
    target: ScopeTarget | None = None
    host_pattern: str = ""
    prefix: str = "/"


def path_matches(path: str, prefix: str) -> bool:
    return prefix == "/" or path == prefix or path.startswith(prefix + "/")


def parse_deny_rules(items: Any) -> list[DenyRule]:
    rules: list[DenyRule] = []
    if not isinstance(items, list):
        return rules
    for item in items:
        if not isinstance(item, str):
            continue
        text = item.strip()
        if not text:
            continue
        full = parse_targets([text])
        if full:
            rules.append(DenyRule(target=full[0]))
            continue
        if text.startswith("/"):
            prefix = normalize_path(text)
            if prefix is not None:
                rules.append(DenyRule(prefix=prefix.rstrip("/") or "/"))
            continue
        if "://" in text or "\\" in text or any(ch.isspace() for ch in text):
            continue
        host_part, _, path_part = text.partition("/")
        host_part = host_part.strip().lower().rstrip(".")
        if not host_part or ":" in host_part:
            continue
        if host_part.startswith("*."):
            if not re.fullmatch(r"[a-z0-9.-]+", host_part[2:]):
                continue
        elif not re.fullmatch(r"[a-z0-9.-]+", host_part) or (
            "." not in host_part and host_part != "localhost"
        ):
            continue
        prefix = normalize_path("/" + path_part if path_part else "/")
        if prefix is None:
            continue
        rules.append(DenyRule(host_pattern=host_part, prefix=prefix.rstrip("/") or "/"))
    return rules


def scope_targets(case: dict[str, Any]) -> list[ScopeTarget]:
    return parse_targets(case.get("scope", {}).get("allow", []))


def deny_rules(case: dict[str, Any]) -> list[DenyRule]:
    return parse_deny_rules(case.get("scope", {}).get("deny", []))


def matches(parsed: ParsedURL, path: str, target: ScopeTarget) -> bool:
    if parsed.scheme != target.scheme or parsed.host != target.host or parsed.port != target.port:
        return False
    return path_matches(path, target.prefix)


def deny_matches(parsed: ParsedURL, path: str, rules: list[DenyRule]) -> bool:
    for rule in rules:
        if rule.target is not None:
            if matches(parsed, path, rule.target):
                return True
            continue
        host = rule.host_pattern
        if host:
            if host.startswith("*."):
                base = host[2:]
                host_ok = parsed.host == base or parsed.host.endswith("." + base)
            else:
                host_ok = parsed.host == host
            if not host_ok:
                continue
        if path_matches(path, rule.prefix):
            return True
    return False


def describe_deny(rule: DenyRule) -> str:
    if rule.target is not None:
        return f"{rule.target.origin}{rule.target.prefix}"
    if rule.host_pattern:
        return f"{rule.host_pattern}{rule.prefix}"
    return rule.prefix


def in_scope(url: str, targets: list[ScopeTarget], denied: list[DenyRule] | None = None) -> bool:
    parsed = parse_http_url(url)
    if parsed is None:
        return False
    path = normalize_path(parsed.parsed.path)
    if path is None:
        return False
    if deny_matches(parsed, path, denied or []):
        return False
    return any(matches(parsed, path, target) for target in targets)


def url_in_scope(harness: Harness, url: str) -> bool:
    """True when a URL passes the case's current allow and deny rules."""
    case = harness.case()
    targets = scope_targets(case)
    if not targets:
        return False
    return in_scope(url, targets, deny_rules(case))


def scope_endpoints(case: dict[str, Any]) -> list[tuple[str, int]]:
    """Hosts and ports a raw connection may reach. A target whose own prefix is
    denied has nothing left to test, so its host and port are not reachable."""
    if case.get("status") == "closed":
        return []
    denied = deny_rules(case)
    found: list[tuple[str, int]] = []
    for target in scope_targets(case):
        parsed = parse_http_url(target.origin)
        if parsed is None or deny_matches(parsed, target.prefix, denied):
            continue
        if (target.host, target.port) not in found:
            found.append((target.host, target.port))
    return found


class ScopePolicy:
    """Answers network scope questions for the sandbox and the browser.

    The live case is re-read at most once a second, so narrowing the scope,
    adding a deny rule or closing the case takes effect during a run.
    """

    REFRESH_SECONDS = 1.0

    def __init__(self, harness: Harness) -> None:
        self._harness = harness
        self._case: dict[str, Any] = {}
        self._loaded_at = float("-inf")

    def _current(self) -> dict[str, Any]:
        if time.monotonic() - self._loaded_at >= self.REFRESH_SECONDS:
            self._case = self._harness.case()
            self._loaded_at = time.monotonic()
        return self._case

    def endpoints(self) -> list[tuple[str, int]]:
        return scope_endpoints(self._current())

    def allows_endpoint(self, host: str, port: int) -> bool:
        return (host.lower().rstrip("."), port) in self.endpoints()

    def allows_url(self, url: str) -> bool:
        case = self._current()
        if case.get("status") == "closed":
            return False
        return in_scope(url, scope_targets(case), deny_rules(case))

    def allows_method(self, method: str) -> bool:
        return method.upper() in READ_ONLY_METHODS or is_approved(self._current(), "http-write")
