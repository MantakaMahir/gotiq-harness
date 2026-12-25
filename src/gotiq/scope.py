"""URL scope matching shared by the HTTP tools, the browser and sandbox egress.

Scope matching works on a parsed, normalized URL. Raw string prefixes are not
trusted because '/api/../admin' and '/api/%2e%2e/admin' would both slip past
a naive startswith check.
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import SplitResult, unquote, urlsplit

from gotiq.errors import HarnessError
from gotiq.gates import is_approved, scope_authorization, scope_rules
from gotiq.service import Harness

READ_ONLY_METHODS = {"GET", "HEAD", "OPTIONS"}
MAX_URL_LENGTH = 8_192
PATH_OVERRIDE_HEADERS = frozenset(
    {
        "x-original-url",
        "x-rewrite-url",
        "x-original-uri",
        "x-forwarded-uri",
        "x-forwarded-path",
        "x-forwarded-prefix",
        "x-http-path-override",
    }
)
METHOD_OVERRIDE_HEADERS = frozenset(
    {
        "x-http-method-override",
        "x-method-override",
        "x-http-method",
        "x_http_method_override",
        "x_method_override",
        "x_http_method",
    }
)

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
    decoded = re.sub(r"/{2,}", "/", decoded)
    for segment in decoded.split("/"):
        if segment in (".", "..") or segment.startswith((".;", "..;")):
            return None
    normalized = posixpath.normpath(decoded)
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    return re.sub(r"/{2,}", "/", normalized)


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
    port: int | None = None


def path_matches(path: str, prefix: str) -> bool:
    return prefix == "/" or path == prefix or path.startswith(prefix + "/")


_HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
_HOST_RE = re.compile(rf"{_HOST_LABEL}(?:\.{_HOST_LABEL})*")


def _parse_deny_path(raw: str) -> str:
    text = raw
    if "?" in text or "#" in text:
        raise ValueError("a deny path cannot contain a query or fragment")
    if text.endswith("/*"):
        text = text[:-2] or "/"
    if "*" in text:
        raise ValueError("a deny rule cannot use wildcards in the path")
    if not text.startswith("/"):
        text = "/" + text
    prefix = normalize_path(text)
    if prefix is None:
        raise ValueError("a deny path cannot contain dot segments or ambiguous escapes")
    return prefix.rstrip("/") or "/"


def _parse_port(raw: str) -> int:
    if not raw.isdigit():
        raise ValueError("port must be a number")
    port = int(raw)
    if not 1 <= port <= 65535:
        raise ValueError("port is out of range")
    return port


def _parse_deny_text(text: str) -> DenyRule:
    parsed_url = parse_http_url(text)
    if parsed_url is not None:
        if parsed_url.parsed.query:
            raise ValueError("a deny URL cannot contain a query or fragment")
        prefix = _parse_deny_path(parsed_url.parsed.path or "/")
        origin = f"{parsed_url.parsed.scheme.lower()}://{parsed_url.parsed.netloc}"
        return DenyRule(
            target=ScopeTarget(
                scheme=parsed_url.scheme,
                host=parsed_url.host,
                port=parsed_url.port,
                prefix=prefix,
                origin=origin,
            )
        )
    if "://" in text:
        raise ValueError("not a valid http or https URL")
    if text.startswith("/"):
        return DenyRule(prefix=_parse_deny_path(text))
    if "://" in text or "\\" in text or any(ch.isspace() for ch in text):
        raise ValueError("not a host, path or URL")
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            raise ValueError("unclosed IPv6 address")
        host = text[1:end].lower()
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            raise ValueError("invalid IPv6 address") from None
        rest = text[end + 1 :]
        if not rest:
            port, path_text = None, "/"
        elif rest.startswith(":"):
            port_text, sep, tail = rest[1:].partition("/")
            port = _parse_port(port_text)
            path_text = "/" + tail if sep else "/"
        elif rest.startswith("/"):
            port, path_text = None, rest
        else:
            raise ValueError("unexpected text after IPv6 address")
        return DenyRule(host_pattern=host, port=port, prefix=_parse_deny_path(path_text))
    host_part, sep, path_part = text.partition("/")
    path_text = "/" + path_part if sep else "/"
    if "@" in host_part:
        raise ValueError("host cannot contain user info")
    if host_part.count(":") > 1:
        raise ValueError("wrap IPv6 addresses in square brackets")
    if ":" in host_part:
        host, _, port_text = host_part.rpartition(":")
        port = _parse_port(port_text)
    else:
        host, port = host_part, None
    host = host.strip().lower().rstrip(".")
    if not host:
        raise ValueError("missing host")
    if host.startswith("*."):
        if not _HOST_RE.fullmatch(host[2:]):
            raise ValueError("invalid wildcard host")
    elif not _HOST_RE.fullmatch(host):
        raise ValueError("invalid host")
    return DenyRule(host_pattern=host, port=port, prefix=_parse_deny_path(path_text))


def parse_deny_rules(items: Any) -> list[DenyRule]:
    """Parse deny rules. Free text with spaces is a note only; a malformed
    host, path or URL raises instead of being silently dropped."""
    rules: list[DenyRule] = []
    if not isinstance(items, list):
        return rules
    for item in items:
        if not isinstance(item, str):
            raise HarnessError(
                f"cannot understand scope.deny entry {item!r}: entries must be text. Use a URL, "
                "path, host, host:port or host/path, or a free-text note with spaces."
            )
        text = item.strip()
        if not text:
            continue
        try:
            rules.append(_parse_deny_text(text))
        except ValueError as exc:
            if any(ch.isspace() for ch in text):
                continue  # free text note, not a rule
            raise HarnessError(
                f"cannot understand scope.deny entry {text!r}: {exc}. Use a URL, path, "
                "host, host:port or host/path, or write a free-text note with spaces."
            ) from None
    return rules


def describe_deny_entries(items: Any) -> list[str]:
    """Each deny entry labelled as enforced or note only, for operator output."""
    lines: list[str] = []
    if not isinstance(items, list):
        return lines
    for item in items:
        if not isinstance(item, str):
            continue
        text = item.strip()
        if not text:
            continue
        try:
            parsed = parse_deny_rules([text])
            status = "enforced" if parsed else "note only"
        except HarnessError:
            status = "note only"
        lines.append(f"{text} ({status})")
    return lines


def scope_targets(case: dict[str, Any]) -> list[ScopeTarget]:
    return parse_targets(case.get("scope", {}).get("allow", []))


def deny_rules(case: dict[str, Any]) -> list[DenyRule]:
    return parse_deny_rules(case.get("scope", {}).get("deny", []))


def matches(parsed: ParsedURL, path: str, target: ScopeTarget) -> bool:
    if parsed.scheme != target.scheme or parsed.host != target.host or parsed.port != target.port:
        return False
    return path_matches(path, target.prefix)


def _deny_case(path: str) -> str:
    parts = [segment.split(";", 1)[0] for segment in path.split("/")]
    return "/".join(parts).lower()


def deny_path_matches(path: str, prefix: str) -> bool:
    """Deny rules ignore letter case and matrix path parameters."""
    cleaned = _deny_case(path)
    wanted = _deny_case(prefix)
    return wanted == "/" or cleaned == wanted or cleaned.startswith(wanted + "/")


def deny_matches(parsed: ParsedURL, path: str, rules: list[DenyRule]) -> bool:
    for rule in rules:
        if rule.target is not None:
            target = rule.target
            if (
                parsed.scheme == target.scheme
                and parsed.host == target.host
                and parsed.port == target.port
                and deny_path_matches(path, target.prefix)
            ):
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
        if rule.port is not None and parsed.port != rule.port:
            continue
        if deny_path_matches(path, rule.prefix):
            return True
    return False


def has_path_rules(case: dict[str, Any]) -> bool:
    """True when an allow target or deny rule limits specific paths."""
    if any(target.prefix != "/" for target in scope_targets(case)):
        return True
    return any(rule.prefix != "/" for rule in deny_rules(case))


def describe_deny(rule: DenyRule) -> str:
    if rule.target is not None:
        return f"{rule.target.origin}{rule.target.prefix}"
    port = f":{rule.port}" if rule.port is not None else ""
    if rule.host_pattern:
        return f"{rule.host_pattern}{port}{rule.prefix}"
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


def time_budget_error(case: dict[str, Any]) -> str:
    """A message when the case time budget is spent, or "" when it is usable."""
    scope = case.get("scope")
    budget = scope.get("budget") if isinstance(scope, dict) else None
    minutes = budget.get("max_minutes") if isinstance(budget, dict) else None
    if not isinstance(minutes, (int, float)) or isinstance(minutes, bool) or minutes <= 0:
        return ""
    usage = case.get("usage")
    started = usage.get("started_at") if isinstance(usage, dict) else None
    if not isinstance(started, str):
        return ""
    try:
        start_time = datetime.fromisoformat(started)
    except ValueError:
        return ""
    if start_time.tzinfo is None:
        start_time = start_time.replace(tzinfo=UTC)
    elapsed = (datetime.now(UTC) - start_time).total_seconds() / 60
    if elapsed >= float(minutes):
        return f"refused: time budget reached ({int(minutes)} minutes)"
    return ""


def case_traffic_ready(case: dict[str, Any]) -> bool:
    """Shared checks every network path needs: open case, authorization, rules and time."""
    if case.get("status") == "closed":
        return False
    if not scope_authorization(case).ok or not scope_rules(case).ok:
        return False
    return not time_budget_error(case)


class ScopePolicy:
    """Answers network scope questions for the browser.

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
        case = self._current()
        if not case_traffic_ready(case):
            return []
        return scope_endpoints(case)

    def allows_endpoint(self, host: str, port: int) -> bool:
        case = self._current()
        if not case_traffic_ready(case):
            return False
        return (host.lower().rstrip("."), port) in scope_endpoints(case)

    def allows_url(self, url: str) -> bool:
        case = self._current()
        if not case_traffic_ready(case):
            return False
        return in_scope(url, scope_targets(case), deny_rules(case))

    def allows_method(self, method: str) -> bool:
        case = self._current()
        if not case_traffic_ready(case):
            return False
        return method.upper() in READ_ONLY_METHODS or is_approved(case, "http-write")

    def path_override_blocked(self, headers: Any) -> bool:
        if not isinstance(headers, dict):
            return False
        return has_path_rules(self._current()) and any(
            str(name).lower() in PATH_OVERRIDE_HEADERS for name in headers
        )


class ShellNetworkPolicy:
    """Scope policy for sandbox shell and Python traffic.

    Shell traffic is not checked for HTTP method or approval, so it stays off
    until a person records the `shell-network` approval. Every connection uses
    one request from the case budget.
    """

    REFRESH_SECONDS = 1.0

    def __init__(self, harness: Harness) -> None:
        self._harness = harness
        self._case: dict[str, Any] = {}
        self._loaded_at = float("-inf")

    def refresh(self) -> None:
        """Reload the case on the next check, so a new approval applies at once."""
        self._loaded_at = float("-inf")

    def _current(self) -> dict[str, Any]:
        if time.monotonic() - self._loaded_at >= self.REFRESH_SECONDS:
            self._case = self._harness.case()
            self._loaded_at = time.monotonic()
        return self._case

    def _allowed(self, case: dict[str, Any]) -> bool:
        return case_traffic_ready(case) and is_approved(case, "shell-network")

    def approved(self) -> bool:
        return self._allowed(self._current())

    def endpoints(self) -> list[tuple[str, int]]:
        case = self._current()
        if not self._allowed(case):
            return []
        return scope_endpoints(case)

    def allows_endpoint(self, host: str, port: int) -> bool:
        case = self._current()
        if not self._allowed(case):
            return False
        return (host.lower().rstrip("."), port) in scope_endpoints(case)

    def allows_url(self, url: str) -> bool:
        case = self._current()
        if not self._allowed(case):
            return False
        return in_scope(url, scope_targets(case), deny_rules(case))

    def allows_method(self, method: str) -> bool:
        return self._allowed(self._current())

    def consume(self) -> bool:
        """Reserve one request from the budget for a new shell connection."""
        with self._harness.store.edit_lock():
            case = self._harness.case()
            if not self._allowed(case):
                return False
            scope = case.get("scope")
            budget = scope.get("budget") if isinstance(scope, dict) else None
            limit = budget.get("max_requests") if isinstance(budget, dict) else None
            if not isinstance(limit, (int, float)) or isinstance(limit, bool) or limit <= 0:
                return False
            if time_budget_error(case):
                return False
            usage = case.get("usage")
            if not isinstance(usage, dict):
                usage = {}
                case["usage"] = usage
            used = int(usage.get("http_requests", 0) or 0)
            if used >= int(limit):
                return False
            usage["http_requests"] = used + 1
            self._harness.store.save_case(case)
            self._loaded_at = float("-inf")
            return True
