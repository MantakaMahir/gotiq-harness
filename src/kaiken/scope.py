"""URL scope matching shared by the HTTP tools, the browser and sandbox egress.

Scope matching works on a parsed, normalized URL. Raw string prefixes are not
trusted because '/api/../admin' and '/api/%2e%2e/admin' would both slip past
a naive startswith check.
"""

from __future__ import annotations

import ipaddress
import os
import posixpath
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import SplitResult, unquote, urlsplit

from kaiken.errors import HarnessError
from kaiken.gates import is_approved, scope_authorization, scope_rules
from kaiken.service import Harness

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


@dataclass(frozen=True)
class UrlAccess:
    """Why a URL is or is not allowed, with the true reason for refusals."""

    allowed: bool
    reason: str = ""
    traversal: bool = False
    path: str = ""
    detail: str = ""


def parse_http_url(raw: str) -> ParsedURL | None:
    """Parse a strict HTTP(S) URL. Returns None when the URL is ambiguous.

    A fragment is dropped before any check. Fragments never go on the wire.
    """
    if not isinstance(raw, str) or not raw:
        return None
    if len(raw) > MAX_URL_LENGTH:
        return None
    cleaned = raw.split("#", 1)[0]
    if not cleaned:
        return None
    if "\\" in cleaned or any(ch.isspace() for ch in cleaned):
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        return None
    try:
        parsed = urlsplit(cleaned)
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


def path_kind(raw_path: str) -> tuple[str, str]:
    """Classify a raw URL path.

    Returns ("ok", normalized), ("traversal", raw_path) for dot-segment and
    encoded-delimiter test forms, or ("invalid", reason) for paths that are
    never valid scope material (backslashes, control characters).
    """
    raw = raw_path or "/"
    if "\\" in raw:
        return ("invalid", "backslash")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return ("invalid", "control")
    decoded = unquote(raw)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in decoded):
        return ("invalid", "control")
    traversal = False
    for candidate in (raw, decoded):
        for segment in candidate.split("/"):
            if segment in (".", "..") or segment.startswith((".;", "..;")):
                traversal = True
    if _RAW_AMBIGUOUS_ESCAPE.search(raw):
        traversal = True
    if _AMBIGUOUS_PATH_ESCAPE.search(decoded) or "\\" in decoded:
        traversal = True
    if traversal:
        return ("traversal", raw)
    normalized = normalize_path(raw)
    if normalized is None:
        return ("invalid", "ambiguous")
    return ("ok", normalized)


def _allow_url_path(path: str) -> str | None:
    """Return the allow URL path prefix, reading a trailing /* as the path before it."""
    text = path or "/"
    if text.endswith("/*"):
        text = text[:-2] or "/"
    if "*" in text:
        return None
    prefix = normalize_path(text)
    if prefix is None:
        return None
    return prefix.rstrip("/") or "/"


def parse_targets(items: Any) -> list[ScopeTarget]:
    targets: list[ScopeTarget] = []
    if not isinstance(items, list):
        return targets
    for item in items:
        if not isinstance(item, str):
            continue
        value = item.strip()
        if "?" in value or "#" in value:
            continue
        parsed = parse_http_url(value)
        if parsed is None:
            continue
        if parsed.parsed.query or parsed.parsed.fragment:
            continue
        prefix = _allow_url_path(parsed.parsed.path)
        if prefix is None:
            continue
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


_ALLOW_HINT = (
    "Write a full http(s) URL such as http://host:port or https://host/path. "
    "A trailing /* keeps only the path before it: http://host:port/api/* stays inside /api."
)


def allow_entry_problem(text: Any, *, root: str | os.PathLike[str] | None = None) -> str:
    """Return why a scope.allow entry cannot match a request, or '' when it is usable.

    Local repository paths that exist are allowed for source-only work, but they
    are never guessed into an HTTP target.
    """
    if not isinstance(text, str):
        return f"scope.allow entries must be text. {_ALLOW_HINT}"
    value = text.strip()
    if not value:
        return f"scope.allow entries cannot be empty. {_ALLOW_HINT}"
    parsed = parse_http_url(value)
    if parsed is not None:
        if "?" in value or "#" in value or parsed.parsed.query or parsed.parsed.fragment:
            base = f"{parsed.parsed.scheme}://{parsed.parsed.netloc}{parsed.parsed.path or ''}"
            return (
                f"scope.allow entry {value!r} has a query string or fragment, which scope "
                "matching ignores. Write the base URL instead, for example "
                f"{base!r} or {base.rstrip('/') + '/*'!r}. {_ALLOW_HINT}"
            )
        if _allow_url_path(parsed.parsed.path) is None:
            return (
                f"scope.allow entry {value!r} has an invalid path. Use a trailing /* only, "
                "without dot segments or encoded slashes. "
                f"{_ALLOW_HINT}"
            )
        return ""
    try:
        from pathlib import Path

        if not any(ch in value for ch in "*?"):
            candidate = Path(value).expanduser()
            if not candidate.is_absolute() and root is not None:
                candidate = Path(root) / candidate
            if candidate.exists():
                return ""
    except OSError:
        pass
    if "://" in value:
        hint = url_parse_hint(value)
        return f"scope.allow entry {value!r} cannot match a request: {hint} {_ALLOW_HINT}"
    example = "http://host:port/api/*" if value.startswith("/") else "http://host:port"
    return (
        f"scope.allow entry {value!r} cannot match an HTTP request because it has no scheme "
        f"and host. Write {example!r} instead. {_ALLOW_HINT}"
    )


def validate_allow_entries(items: Any, *, root: str | os.PathLike[str] | None = None) -> None:
    """Refuse scope.allow entries that cannot match a request or a local target path."""
    if not isinstance(items, list):
        raise HarnessError(f"scope.allow must be a list. {_ALLOW_HINT}")
    for item in items:
        problem = allow_entry_problem(item, root=root)
        if problem:
            raise HarnessError(problem)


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
    if "#" in text:
        raise ValueError("a deny URL cannot contain a query or fragment")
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


def _deny_rule_has_path(rule: DenyRule) -> bool:
    if rule.prefix != "/":
        return True
    return rule.target is not None and rule.target.prefix != "/"


def has_path_rules(case: dict[str, Any]) -> bool:
    """True when an allow target or deny rule limits specific paths."""
    if any(target.prefix != "/" for target in scope_targets(case)):
        return True
    return any(_deny_rule_has_path(rule) for rule in deny_rules(case))


def has_wide_grant(case: dict[str, Any], scopes: tuple[str, ...]) -> bool:
    """True when a person recorded a scope-wide approval such as active-tests."""
    approvals = case.get("approvals")
    for approval in approvals if isinstance(approvals, list) else []:
        if not isinstance(approval, dict):
            continue
        if str(approval.get("decision", "")).lower() != "approved":
            continue
        if str(approval.get("scope", "")) in scopes:
            return True
    return False


def describe_deny(rule: DenyRule) -> str:
    if rule.target is not None:
        return f"{rule.target.origin}{rule.target.prefix}"
    port = f":{rule.port}" if rule.port is not None else ""
    if rule.host_pattern:
        return f"{rule.host_pattern}{port}{rule.prefix}"
    return rule.prefix


def _same_origin(parsed: ParsedURL, target: ScopeTarget) -> bool:
    return (
        parsed.scheme == target.scheme and parsed.host == target.host and parsed.port == target.port
    )


def _deny_rule_applies_to_origin(rule: DenyRule, parsed: ParsedURL) -> bool:
    if rule.target is not None:
        return _same_origin(parsed, rule.target)
    host = rule.host_pattern
    if host:
        if host.startswith("*."):
            base = host[2:]
            if parsed.host != base and not parsed.host.endswith("." + base):
                return False
        elif parsed.host != host:
            return False
    return rule.port is None or parsed.port == rule.port


def _traversal_allowed(
    parsed: ParsedURL, targets: list[ScopeTarget], denied: list[DenyRule]
) -> UrlAccess:
    """Decide a dot-segment or encoded-delimiter path on a whole-origin target."""
    raw_path = parsed.parsed.path or "/"
    for rule in denied:
        if _deny_rule_applies_to_origin(rule, parsed) and _deny_rule_has_path(rule):
            return UrlAccess(False, "path_deny_traversal", traversal=True, path=raw_path)
    if deny_matches(parsed, "/", denied):
        return UrlAccess(False, "denied", traversal=True, path=raw_path)
    same_origin = [target for target in targets if _same_origin(parsed, target)]
    if any(target.prefix == "/" for target in same_origin):
        return UrlAccess(True, traversal=True, path=raw_path)
    if same_origin:
        return UrlAccess(False, "path_scoped_traversal", traversal=True, path=raw_path)
    return UrlAccess(False, "outside_scope", traversal=True, path=raw_path)


def url_access(
    url: str,
    targets: list[ScopeTarget],
    denied: list[DenyRule] | None = None,
    *,
    allow_traversal: bool = True,
) -> UrlAccess:
    """Return whether a URL is allowed and the true reason when it is refused."""
    rules = denied or []
    parsed = parse_http_url(url)
    if parsed is None:
        return UrlAccess(False, "bad_url")
    kind, value = path_kind(parsed.parsed.path)
    if kind == "ok":
        if deny_matches(parsed, value, rules):
            return UrlAccess(False, "denied", path=value)
        if any(matches(parsed, value, target) for target in targets):
            return UrlAccess(True, path=value)
        if any(_same_origin(parsed, target) for target in targets):
            return UrlAccess(False, "outside_path_scope", path=value)
        return UrlAccess(False, "outside_scope", path=value)
    if kind == "traversal":
        if not allow_traversal:
            return UrlAccess(False, "traversal_not_allowed", True, parsed.parsed.path)
        return _traversal_allowed(parsed, targets, rules)
    return UrlAccess(False, "invalid_path", path=value, detail=value)


def url_parse_hint(raw: str) -> str:
    """A plain reason a strict HTTP URL could not be parsed, for refusal text."""
    if not isinstance(raw, str) or not raw:
        return "url is required"
    cleaned = raw.split("#", 1)[0]
    if not cleaned:
        return "url is required"
    if len(cleaned) > MAX_URL_LENGTH:
        return f"URL is longer than {MAX_URL_LENGTH} characters and is outside recorded scope."
    if any(ch.isspace() for ch in cleaned):
        return (
            "URL contains a space or whitespace character. Encode it (for example %20) "
            "before sending."
        )
    if "\\" in cleaned:
        return "URL contains a backslash. Use forward slashes."
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        return "URL contains a control character."
    scheme = cleaned.split(":", 1)[0].lower() if ":" in cleaned else ""
    if scheme in ("ws", "wss"):
        return (
            "WebSocket URLs (ws:// or wss://) are not sent by the HTTP tools. "
            "Use the websocket tool for WebSocket connections."
        )
    if scheme and scheme not in ("http", "https"):
        return f"unsupported URL scheme {scheme!r}. Use http:// or https://."
    try:
        parsed = urlsplit(cleaned)
        _ = parsed.port
    except ValueError as exc:
        return f"URL could not be parsed: {exc}."
    if parsed.username is not None or parsed.password is not None:
        return "URL contains user info (user:pass@). Put credentials in headers or --header-env."
    if not parsed.netloc:
        return "URL is missing a scheme and host. Use http://host/path."
    if "%" in parsed.netloc:
        return "URL host contains a percent sign."
    if not (parsed.hostname or "").strip():
        return "URL is missing a host name."
    try:
        (parsed.hostname or "").encode("ascii")
    except UnicodeEncodeError:
        return "URL host name must be ASCII (punycode for international names)."
    return "URL is not a valid http or https URL."


def in_scope(
    url: str,
    targets: list[ScopeTarget],
    denied: list[DenyRule] | None = None,
    *,
    allow_traversal: bool = False,
) -> bool:
    return url_access(url, targets, denied, allow_traversal=allow_traversal).allowed


def url_in_scope(harness: Harness, url: str) -> bool:
    """True when a URL passes the case's current allow and deny rules."""
    case = harness.case()
    targets = scope_targets(case)
    if not targets:
        return False
    access = url_access(url, targets, deny_rules(case), allow_traversal=True)
    if not access.allowed:
        return False
    if access.traversal:
        return has_wide_grant(case, ("active-tests", "write-tests"))
    return True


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
        self.last_refusal = ""

    def _current(self) -> dict[str, Any]:
        if time.monotonic() - self._loaded_at >= self.REFRESH_SECONDS:
            self._case = self._harness.case()
            self._loaded_at = time.monotonic()
        return self._case

    def roe_check(
        self,
        *,
        method: str = "",
        url: str = "",
        command: str = "",
        action: str = "",
        consume_rate: bool = True,
        check_rate_limit: bool = True,
    ) -> bool:
        """Rules of engagement check against the live case. Sets last_refusal on refusal."""
        from kaiken.roe import roe_denial

        case = self._current()
        denial = roe_denial(
            case,
            tool="browser",
            action=action,
            command=command,
            method=method,
            url=url,
            root=self._harness.store.root,
            check_rate_limit=check_rate_limit,
            consume_rate=consume_rate,
        )
        if denial:
            self.last_refusal = denial
            return False
        return True

    def marker_header(self) -> dict[str, str]:
        """Optional client-name header for browser requests, or {} when off."""
        from kaiken.marker import marker_headers

        return marker_headers(self._current(), self._harness.store)

    def endpoints(self) -> list[tuple[str, int]]:
        case = self._current()
        if not case_traffic_ready(case):
            return []
        return scope_endpoints(case)

    def allows_endpoint(self, host: str, port: int) -> bool:
        case = self._current()
        self.last_refusal = ""
        if not case_traffic_ready(case):
            return False
        if not self.roe_check(url=f"{host}:{port}", method="GET"):
            return False
        return (host.lower().rstrip("."), port) in scope_endpoints(case)

    def allows_url(self, url: str) -> bool:
        case = self._current()
        self.last_refusal = ""
        if not case_traffic_ready(case):
            return False
        if not self.roe_check(url=url, method="GET"):
            return False
        access = url_access(url, scope_targets(case), deny_rules(case), allow_traversal=True)
        if not access.allowed:
            return False
        if access.traversal:
            return has_wide_grant(case, ("active-tests", "write-tests"))
        return True

    def allows_method(self, method: str) -> bool:
        case = self._current()
        self.last_refusal = ""
        if not case_traffic_ready(case):
            return False
        if not self.roe_check(method=method.upper(), check_rate_limit=False, consume_rate=False):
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
        self.last_refusal = ""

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

    def _roe_allows(
        self,
        case: dict[str, Any],
        *,
        method: str = "",
        url: str = "",
        check_rate_limit: bool = False,
        consume_rate: bool = False,
    ) -> bool:
        from kaiken.roe import roe_denial

        denial = roe_denial(
            case,
            tool="shell",
            method=method,
            url=url,
            root=self._harness.store.root,
            check_rate_limit=check_rate_limit,
            consume_rate=consume_rate,
        )
        if denial:
            self.last_refusal = denial
            return False
        return True

    def approved(self) -> bool:
        case = self._current()
        self.last_refusal = ""
        if not self._allowed(case):
            return False
        return self._roe_allows(case)

    def marker_header(self) -> dict[str, str]:
        """Optional client-name header for browser requests, or {} when off."""
        from kaiken.marker import marker_headers

        return marker_headers(self._current(), self._harness.store)

    def marker_env(self) -> dict[str, str]:
        """Optional client-name environment for the sandbox container, or {} when off."""
        from kaiken.marker import marker_sandbox_env

        return marker_sandbox_env(self._current(), self._harness.store)

    def endpoints(self) -> list[tuple[str, int]]:
        case = self._current()
        if not self._allowed(case):
            return []
        return scope_endpoints(case)

    def allows_endpoint(self, host: str, port: int) -> bool:
        case = self._current()
        self.last_refusal = ""
        if not self._allowed(case):
            return False
        if not self._roe_allows(case, url=f"{host}:{port}"):
            return False
        return (host.lower().rstrip("."), port) in scope_endpoints(case)

    def allows_url(self, url: str) -> bool:
        case = self._current()
        self.last_refusal = ""
        if not self._allowed(case):
            return False
        if not self._roe_allows(case, url=url):
            return False
        return in_scope(url, scope_targets(case), deny_rules(case))

    def allows_method(self, method: str) -> bool:
        case = self._current()
        self.last_refusal = ""
        if not self._allowed(case):
            return False
        return self._roe_allows(case, method=method)

    def consume(self) -> bool:
        """Reserve one request from the budget for a new shell connection."""
        with self._harness.store.edit_lock():
            case = self._harness.case()
            self.last_refusal = ""
            if not self._allowed(case):
                return False
            if not self._roe_allows(case, check_rate_limit=True, consume_rate=True):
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
