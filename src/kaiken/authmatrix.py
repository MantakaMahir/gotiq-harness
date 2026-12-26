"""One recorded request as every named user: a compact lead table, never proof.

The whole plan is checked against scope, approvals, caps and budget before any
request. Logout routes are never sent. State-changing routes need an active or
write grant and stop after the first accepted request. Every sent request goes
through the normal HTTP engine and is logged with its identity.
"""

from __future__ import annotations

import itertools
import json
import re
import urllib.parse
from typing import Any

from kaiken import auth
from kaiken.errors import HarnessError
from kaiken.gates import is_approved, scope_authorization, scope_rules
from kaiken.redact import SECRET_HEADER_NAMES, is_identity_header, mask_sensitive_url
from kaiken.scope import (
    METHOD_OVERRIDE_HEADERS,
    READ_ONLY_METHODS,
    deny_rules,
    has_wide_grant,
    scope_targets,
    url_access,
)
from kaiken.store import now_iso
from kaiken.trafficdiff import body_equal

MAX_MATRIX_ROUTES = 10
MAX_MATRIX_USERS = 8
MAX_MATRIX_REQUESTS = 60
MAX_MARKER_CHARS = 200
LOGOUT_PATH_RE = re.compile(
    r"(?:^|/)(?:logout|log-out|log_out|signout|sign-out|sign_out|session|sessions)(?:/|$)",
    re.IGNORECASE,
)
_LOGOUT_STEMS = ("logout", "logoff", "signout", "signoff", "endsession")
_SESSION_END_WORDS = frozenset(
    {"end", "destroy", "close", "kill", "revoke", "terminate", "invalidate", "clear", "delete"}
)
_LOGOUT_SETTING_WORDS = frozenset(
    {
        "url",
        "uri",
        "link",
        "path",
        "redirect",
        "timeout",
        "minutes",
        "seconds",
        "after",
        "auto",
        "enabled",
    }
)
# Fields that carry text or an address. The word logout in them is only data.
_CONTENT_FIELD_WORDS = frozenset(
    {
        "q",
        "query",
        "search",
        "keyword",
        "term",
        "filter",
        "text",
        "comment",
        "message",
        "title",
        "name",
        "description",
        "note",
        "notes",
        "subject",
        "content",
        "tag",
        "label",
        "url",
        "uri",
        "link",
        "next",
        "redirect",
        "return",
        "continue",
        "callback",
        "from",
        "ref",
        "referer",
        "referrer",
    }
)
# These win over the words above, as in operationName or action_name.
_ACTION_FIELD_WORDS = frozenset({"action", "operation", "command", "event", "method", "button"})
MAX_COMMAND_WORDS = 5
MAX_BODY_FIELDS = 500
_REDACTED_RE = re.compile(r"\[(?:redacted|masked)[^\]]*\]")
_DROPPED_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "upgrade",
        "te",
        "trailer",
        "expect",
    }
)


def _normalize_request_ids(raw: Any) -> list[str]:
    if isinstance(raw, str):
        text = raw.strip()
        if text.startswith("["):
            try:
                parsed = json.loads(text)
            except ValueError:
                parsed = None
            if isinstance(parsed, list):
                raw = parsed
        if isinstance(raw, str):
            raw = [part for part in re.split(r"[\s,]+", raw) if part]
    if not isinstance(raw, list):
        raise HarnessError(
            "request_ids must be a list of recorded request ids such as ['REQ-1', 'REQ-2']."
        )
    ids = [str(item).strip() for item in raw if isinstance(item, str) and item.strip()]
    if len(ids) != len(raw):
        raise HarnessError("request_ids must contain only recorded request id strings.")
    if not ids:
        raise HarnessError("request_ids needs at least one recorded request id.")
    if len(ids) > MAX_MATRIX_ROUTES:
        raise HarnessError(
            f"access matrix accepts at most {MAX_MATRIX_ROUTES} routes per call; got {len(ids)}."
        )
    unique: list[str] = []
    for item in ids:
        if item not in unique:
            unique.append(item)
    return unique


def _normalize_users(raw: Any, owner: str, case: dict[str, Any]) -> list[str]:
    names = auth.identity_names(case)
    if raw is None or raw == "":
        others = [name for name in names if name != owner]
        if len(others) > MAX_MATRIX_USERS:
            raise HarnessError(
                f"refused: this case has {len(others)} other named users and the access matrix "
                f"compares at most {MAX_MATRIX_USERS}. Pass users=[...] with the ones to compare. "
                "No requests were sent."
            )
        return others
    if isinstance(raw, str):
        text = raw.strip()
        if text.startswith("["):
            try:
                parsed = json.loads(text)
            except ValueError:
                parsed = None
            if isinstance(parsed, list):
                raw = parsed
        if isinstance(raw, str):
            raw = [part.strip() for part in re.split(r"[\s,]+", text) if part.strip()]
    if not isinstance(raw, list):
        raise HarnessError("users must be a list of named user names.")
    wanted = [item for item in raw if isinstance(item, str) and item.strip()]
    if len(wanted) != len(raw):
        raise HarnessError("users must contain only named user names.")
    if len(wanted) > MAX_MATRIX_USERS:
        raise HarnessError(
            f"access matrix compares at most {MAX_MATRIX_USERS} other named users; got {len(wanted)}."
        )
    result: list[str] = []
    for name in wanted:
        clean = name.strip()
        if clean == owner:
            raise HarnessError(
                f"users must not include the owner {owner!r}; the owner is repeated first."
            )
        if clean not in names:
            raise HarnessError(
                f"unknown named user {clean!r} in users. Configured: {', '.join(names) or 'none'}."
            )
        if clean not in result:
            result.append(clean)
    return result


def _words(text: str) -> list[str]:
    """Lower-case words of a path, name or value, after URL decoding and camelCase splits."""
    decoded = urllib.parse.unquote_plus(urllib.parse.unquote_plus(text))
    split = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", decoded)
    return re.findall(r"[a-z]+", split.lower())


def _names_logout(text: str) -> bool:
    """True when a short name says log out: logout, wp-logout, LogOff, sign_out, endSession."""
    words = _words(text)
    if not words or len(words) > MAX_COMMAND_WORDS:
        return False
    for word in words:
        if word.startswith("logoutput"):
            continue
        if word.startswith(_LOGOUT_STEMS) or word.endswith(_LOGOUT_STEMS):
            return True
    for first, second in itertools.pairwise(words):
        if first in ("log", "sign") and second in ("out", "off"):
            return True
        if {first, second} & {"session", "sessions"} and {first, second} & _SESSION_END_WORDS:
            return True
    return False


def _is_logout_field(name: str, value: str) -> bool:
    """True when one query or body field asks for a logout, by its name or by its value."""
    words = set(_words(name))
    # A setting such as logout_url or a search text such as q=logout is not a logout.
    if _names_logout(name) and not words & _LOGOUT_SETTING_WORDS:
        return True
    is_content = words & _CONTENT_FIELD_WORDS and not words & _ACTION_FIELD_WORDS
    return not is_content and _names_logout(value)


def _body_fields(body: str) -> list[tuple[str, str]]:
    """Name and value pairs of a form, multipart, JSON, XML or GraphQL body."""
    text = body.strip()
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        data = None
    pairs: list[tuple[str, str]] = []
    if data is not None:
        stack: list[tuple[str, Any]] = [("", data)]
        while stack and len(pairs) < MAX_BODY_FIELDS:
            name, value = stack.pop()
            if isinstance(value, dict):
                stack.extend((str(key), item) for key, item in value.items())
            elif isinstance(value, list):
                stack.extend((name, item) for item in value)
            elif isinstance(value, str) and re.search(r"\bmutation\b", value):
                pairs.extend(("mutation", item) for item in re.findall(r"[A-Za-z_]\w*", value))
            else:
                pairs.append((name, value if isinstance(value, str) else ""))
            if isinstance(value, (dict, list)) and name:
                pairs.append((name, ""))
        return pairs
    if text.startswith("<"):
        return [
            (match.group(1), match.group(2))
            for match in re.finditer(r"<(?:[\w.-]+:)?([A-Za-z_][\w.-]*)[^<>]*>([^<]*)", text)
        ]
    pairs = re.findall(r'\bname="([^"\r\n]*)"[^\r\n]*(?:\r?\n[^\r\n]+)*\r?\n\r?\n([^\r\n]*)', text)
    if pairs:
        return pairs
    if "=" in text:
        return urllib.parse.parse_qsl(text, keep_blank_values=True)
    return [("", text)]


def _is_logout_route(case: dict[str, Any], route: dict[str, Any]) -> bool:
    """True when a recorded request would end a session. Looks at path, query, body and headers."""
    parts = urllib.parse.urlsplit(route["url"])
    path = urllib.parse.unquote(parts.path) or "/"
    if LOGOUT_PATH_RE.search(path) or any(_names_logout(part) for part in path.split("/")):
        return True
    fields = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    if route["body"]:
        fields += _body_fields(route["body"])
    fields += [
        (name, value) for name, value in route["headers"].items() if "action" in name.lower()
    ]
    if any(_is_logout_field(name, value) for name, value in fields):
        return True
    for ident in auth.case_identities(case):
        logout_url = auth.resolve_identity_url(case, ident, "logout_url")
        if not logout_url:
            continue
        logout = urllib.parse.urlsplit(logout_url)
        base = (urllib.parse.unquote(logout.path) or "/").rstrip("/")
        if (path.rstrip("/") != base) and not (base and path.startswith(base + "/")):
            continue
        # With a query, only its own action is the logout, not every page of that script.
        wanted = urllib.parse.parse_qsl(logout.query, keep_blank_values=True)
        named = [pair for pair in wanted if _is_logout_field(*pair)]
        if all(pair in fields for pair in named or wanted):
            return True
    return False


def _header(outcome: Any, name: str) -> str:
    headers = getattr(outcome, "headers", None)
    if not isinstance(headers, dict):
        return ""
    wanted = name.lower()
    for key, value in headers.items():
        if str(key).lower() == wanted:
            return str(value)
    return ""


def _login_page(case: dict[str, Any], outcome: Any) -> bool:
    """True when an answer sends the caller to log in, by redirect or by showing the form."""
    return any(
        auth.is_login_page(case, ident, outcome, url=outcome.url)
        for ident in auth.case_identities(case)
    )


def _refused(case: dict[str, Any], outcome: Any) -> bool:
    return outcome.status in (401, 403, 440) or _login_page(case, outcome)


def _same_answer(first: Any, second: Any) -> bool:
    if first is None or second is None:
        return False
    if getattr(first, "status", None) != getattr(second, "status", None):
        return False
    if _header(first, "location") != _header(second, "location"):
        return False
    return bool(body_equal(getattr(first, "body", ""), getattr(second, "body", "")))


def _classify(
    case: dict[str, Any],
    *,
    owner_outcome: Any,
    anon_outcome: Any,
    other_outcome: Any,
    marker: str,
) -> str:
    if _refused(case, other_outcome):
        return "refused"
    if _same_answer(other_outcome, anon_outcome):
        return "public"
    body = other_outcome.raw_body or other_outcome.body
    if (marker and isinstance(body, str) and marker in body) or _same_answer(
        other_outcome, owner_outcome
    ):
        return "got_owner_data"
    return "unclear"


def _owner_header(case: dict[str, Any], owner: str, name: str, value: str) -> bool:
    """True when a recorded header says the caller is the owner, by its name or its value."""
    if is_identity_header(name):
        return True
    ident = auth.find_identity(case, owner) or {}
    known = {owner.lower()}
    for item in ident.get("fields", []):
        if isinstance(item, dict) and isinstance(item.get("value"), str):
            known.add(item["value"].strip().lower())
    return len(value.strip()) > 2 and value.strip().lower() in known


def _prepare_route(
    case: dict[str, Any],
    request_id: str,
    entry: dict[str, Any],
    secret_header_names: frozenset[str],
) -> dict[str, Any]:
    raw_request = entry.get("request")
    request: dict[str, Any] = raw_request if isinstance(raw_request, dict) else {}
    method = str(request.get("method") or "GET").upper()
    url = str(request.get("url") or "").strip()
    if not url:
        raise HarnessError(f"refused: recorded request {request_id} has no URL to repeat.")
    if _REDACTED_RE.search(url):
        raise HarnessError(
            f"refused: URL of recorded request {request_id} is masked in the traffic log, "
            "so the matrix cannot repeat it safely. No requests were sent."
        )
    if request.get("body_base64"):
        raise HarnessError(
            f"refused: recorded request {request_id} has a binary body that was not stored, "
            "so the matrix cannot repeat it. No requests were sent."
        )
    raw_body = request.get("body")
    body: str | None = raw_body if isinstance(raw_body, str) and raw_body else None
    if body and _REDACTED_RE.search(body):
        raise HarnessError(
            f"refused: body of recorded request {request_id} is masked in the traffic log, "
            "so the matrix cannot repeat it safely. No requests were sent."
        )
    raw_headers = request.get("headers")
    headers_source: dict[str, Any] = raw_headers if isinstance(raw_headers, dict) else {}
    secret_names = SECRET_HEADER_NAMES | {str(name).lower() for name in secret_header_names}
    headers: dict[str, str] = {}
    for raw_name, raw_value in headers_source.items():
        name = str(raw_name)
        lower = name.lower()
        if lower in secret_names or lower in _DROPPED_HEADERS or lower.startswith("proxy-"):
            continue
        if not isinstance(raw_value, str):
            continue
        if _REDACTED_RE.search(raw_value):
            raise HarnessError(
                f"refused: header {name!r} in recorded request {request_id} is masked in the "
                "traffic log, so the matrix cannot repeat it. No requests were sent."
            )
        headers[name] = raw_value
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query, keep_blank_values=True)
    override = any(name.lower() in METHOD_OVERRIDE_HEADERS for name in headers) or (
        "_method" in {key.lower() for key in query}
    )
    owner = str(request.get("identity") or "")
    owner_only = sorted(
        name for name, value in headers.items() if _owner_header(case, owner, name, value)
    )
    response = entry.get("response")
    write_like = method not in READ_ONLY_METHODS or body is not None or override
    return {
        "request_id": request_id,
        "method": method,
        "url": url,
        "headers": headers,
        "owner_only": owner_only,
        "recorded_status": response.get("status") if isinstance(response, dict) else None,
        "body": body,
        "write": write_like,
    }


class _Sender:
    """Sends the planned requests, counts every one and renews expired sessions.

    Each user is logged in at most once per run. A renewal is sent only when the
    request cap and the budget still cover it and the rest of the plan.
    """

    def __init__(
        self,
        harness: Any,
        owner: str,
        *,
        default_headers: dict[str, str] | None,
        secret_header_names: frozenset[str],
        pacer: Any,
        proxy: str,
        tls_cert: str,
    ) -> None:
        self.harness = harness
        self.owner = owner
        self.net = {"pacer": pacer, "proxy": proxy, "tls_cert": tls_cert}
        self.default_headers = {
            name: value
            for name, value in (default_headers or {}).items()
            if not is_identity_header(name)
        }
        self.secret_header_names = secret_header_names
        self.sent = 0
        self.left = 0
        self.logged_in: set[str] = set()
        self.failed: dict[str, str] = {}
        self.unsure: set[str] = set()
        self.notes: list[str] = []

    def login(self, user: str, *, seen: str = "") -> bool:
        """Log one user in, at most once per run."""
        self.logged_in.add(user)
        result = auth.auto_login(self.harness, user, seen=seen, **self.net)
        self.sent += len(result.request_ids)
        if not result.ok:
            self.failed[user] = f"login failed for {user!r} at step {result.step}: {result.detail}"
        return result.ok

    def _renew(self, user: str, seen: str, reason: str) -> bool:
        """Renew an expired session once. False when that is not possible."""
        from kaiken.tools import _budget_limit

        case = self.harness.case()
        usage = case.get("usage")
        used = int(usage.get("http_requests", 0) or 0) if isinstance(usage, dict) else 0
        needed = self.left + auth.RENEWAL_COST
        if self.sent + needed > MAX_MATRIX_REQUESTS or used + needed > _budget_limit(case):
            self.notes.append(
                f"{reason}, but the request cap or budget left does not cover a new login. "
                f"Call http_login(user={user!r}) and run the matrix again."
            )
            return False
        if not self.login(user, seen=seen):
            self.notes.append(f"{reason}, and {self.failed[user]}. No more tries in this run.")
            return False
        self.notes.append(f"{reason}. Logged in again once and sent that request again.")
        return True

    def _exchange(self, route: dict[str, Any], identity: str) -> Any:
        from kaiken.tools import _http_exchange

        headers = route["headers"]
        if identity != self.owner:
            headers = {k: v for k, v in headers.items() if k not in route["owner_only"]}
        outcome = _http_exchange(
            self.harness,
            method=route["method"],
            url=route["url"],
            headers=headers,
            body=route["body"],
            identity=identity,
            default_headers=self.default_headers,
            secret_header_names=self.secret_header_names,
            _session_retry=True,
            **self.net,
        )
        self.sent += 1
        return outcome

    def _expired(self, route: dict[str, Any], user: str, outcome: Any, anon: Any) -> str:
        """Return clear, maybe or an empty string for one named user's answer."""
        case = self.harness.case()
        ident = auth.find_identity(case, user) or {}
        if auth.session_died(case, ident, outcome, method=route["method"], url=route["url"]):
            return "clear"
        if route["write"] and _login_page(case, outcome):
            return "clear"
        status = outcome.status or 0
        if user == self.owner:
            worked = isinstance(route["recorded_status"], int) and (
                200 <= route["recorded_status"] < 300
            )
            return "clear" if worked and (status == 403 or 300 <= status < 400) else ""
        # A dead session can get the same page as a visitor, and so can a real denial.
        return "maybe" if anon is not None and _same_answer(outcome, anon) else ""

    def send(
        self, route: dict[str, Any], identity: str, *, owner_answer: Any = None, anon: Any = None
    ) -> Any:
        """Send one planned request. An expired named session is renewed once per run."""
        self.left -= 1
        self.unsure.discard(identity)
        if identity == "none":
            return self._exchange(route, identity)
        if identity in self.failed:
            raise HarnessError(self.failed[identity])
        if not auth.session_ready(self.harness, self.harness.case(), identity) and (
            identity in self.logged_in
            or not self._renew(identity, "", f"{identity} had no saved session left")
        ):
            raise HarnessError(self.failed.get(identity, f"no live session for {identity!r}"))
        stamp = auth.session_stamp(self.harness, self.harness.case(), identity)
        outcome = self._exchange(route, identity)
        if identity in self.logged_in:
            return outcome  # this login is fresh, so the answer is a real one
        sign = self._expired(route, identity, outcome, anon)
        if sign == "maybe" and owner_answer is not None and _same_answer(anon, owner_answer):
            return outcome  # everybody gets this answer, so a new login tells nothing
        if not sign:
            return outcome
        reason = (
            f"The session for {identity} looked expired "
            f"({outcome.request_id} got HTTP {outcome.status})"
        )
        if self._renew(identity, stamp, reason):
            return self._exchange(route, identity)
        if sign == "clear":
            self.unsure.add(identity)
        return outcome


def _save_leads(harness: Any, owner: str, rows: list[dict[str, Any]]) -> list[str]:
    new_leads: list[dict[str, Any]] = []
    for row in rows:
        if row.get("verdict") is None:
            continue
        if row["kind"] == "write":
            user = row.get("accepted_by", "")
            if not user or user == owner:
                continue
        else:
            user = row.get("user", "")
            if row.get("verdict") != "got_owner_data":
                continue
        new_leads.append(
            {
                "kind": "access-matrix",
                "status": "lead",
                "created_at": now_iso(),
                "owner": owner,
                "user": user,
                "method": row["method"],
                "url": mask_sensitive_url(row["url"]),
                "request_ids": list(row.get("request_ids", [])),
                "verdict": row.get("verdict", "write_accepted"),
                "note": "Lead, not proof. Confirm the data is private before recording a finding.",
            }
        )
    if not new_leads:
        return []
    saved_ids: list[str] = []
    with harness.store.edit_lock():
        case = harness.case()
        if case.get("status") == "closed":
            return []
        leads = case.get("leads")
        if not isinstance(leads, list):
            leads = []
            case["leads"] = leads
        highest = 0
        pattern = re.compile(r"^LEAD-(\d+)$")
        for item in leads:
            if isinstance(item, dict):
                match = pattern.match(str(item.get("id", "")))
                if match:
                    highest = max(highest, int(match.group(1)))
        for lead in new_leads:
            highest += 1
            lead_id = f"LEAD-{highest}"
            lead["id"] = lead_id
            leads.append(lead)
            harness.store.append_audit(case, "lead", f"{lead_id} access matrix")
            saved_ids.append(lead_id)
        harness.store.save_case(case)
    return saved_ids


def run_access_matrix(
    harness: Any,
    *,
    request_ids: Any,
    owner: str = "",
    users: Any = None,
    marker: str = "",
    pacer: Any = None,
    default_headers: dict[str, str] | None = None,
    secret_header_names: frozenset[str] = frozenset(),
    proxy: str = "",
    tls_cert: str = "",
) -> str:
    """Repeat recorded owner requests as owner, no login and each other named user."""
    ids = _normalize_request_ids(request_ids)
    case = harness.case()
    identities = auth.case_identities(case)
    names = auth.identity_names(case)
    if not identities:
        raise HarnessError(
            "refused: no named users in scope.identities. Configure named users and log them in "
            "first. No requests were sent."
        )
    if not isinstance(marker, str):
        raise HarnessError("marker must be text.")
    marker_text = marker.strip()
    if marker_text and (
        len(marker_text) > MAX_MARKER_CHARS
        or any(ch.isspace() or ord(ch) < 0x20 for ch in marker_text)
    ):
        raise HarnessError(
            f"marker must be one printable token up to {MAX_MARKER_CHARS} characters."
        )
    from kaiken.tools import _budget_limit, _find_http_entry

    entries: list[tuple[str, dict[str, Any]]] = []
    for request_id in ids:
        entry = _find_http_entry(harness, request_id)
        entries.append((request_id, entry))

    def recorded_identity(entry: dict[str, Any]) -> str:
        raw = entry.get("request")
        request: dict[str, Any] = raw if isinstance(raw, dict) else {}
        return str(request.get("identity") or "")

    first_identity = recorded_identity(entries[0][1]) if entries else ""
    owner_name = owner.strip() if isinstance(owner, str) and owner.strip() else first_identity
    if owner_name not in names:
        raise HarnessError(
            f"refused: owner {owner_name!r} must be a named user from scope.identities. "
            f"Configured: {', '.join(names)}. No requests were sent."
        )
    for request_id, entry in entries:
        found = recorded_identity(entry)
        if found != owner_name:
            raise HarnessError(
                f"refused: recorded request {request_id} belongs to {found or 'no named user'!r}, "
                f"not owner {owner_name!r}. Pass request ids recorded as {owner_name!r} with "
                "identity in scope.identities. No requests were sent."
            )
    other_users = _normalize_users(users, owner_name, case)
    if not other_users:
        return (
            f"Access matrix: owner {owner_name} has no other named users to compare. "
            "Add another user to scope.identities. No requests were sent."
        )

    routes: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    for request_id, entry in entries:
        route = _prepare_route(case, request_id, entry, secret_header_names)
        if _is_logout_route(case, route):
            skipped.append(route)
            continue
        routes.append(route)
    planned = len(routes) * (2 + len(other_users))
    if not routes:
        lines = [
            "Access matrix: no routes were sent because every recorded request was a logout route.",
            *[
                f"Skipped: {route['request_id']} {route['method']} "
                f"{urllib.parse.urlsplit(route['url']).path} (logout route never sent)"
                for route in skipped
            ],
        ]
        return "\n".join(lines)

    # Whole-plan preflight: scope, approvals, sessions and budget, before any send.
    if case.get("status") == "closed":
        raise HarnessError("This case is closed. Start a new case with `kaiken new`.")
    for check in (scope_authorization(case), scope_rules(case)):
        if not check.ok:
            raise HarnessError(check.message)
    targets = scope_targets(case)
    denied = deny_rules(case)
    if not targets:
        raise HarnessError(
            "No valid HTTP targets in scope. Add an http(s) URL to scope.allow first."
        )
    for route in routes:
        access = url_access(route["url"], targets, denied, allow_traversal=True)
        if not access.allowed:
            raise HarnessError(
                f"refused: {route['url']} is outside recorded scope or denied by a deny rule. "
                "No requests were sent."
            )
    participants = [owner_name, *other_users]
    for name in participants:
        ident = auth.find_identity(case, name) or {}
        login_url = auth.resolve_identity_url(
            case, ident, "login_url"
        ) or auth.resolve_identity_url(case, ident, "login_page")
        if not login_url:
            raise HarnessError(
                f"refused: named user {name!r} has no login_url. No requests were sent."
            )
        access = url_access(login_url, targets, denied, allow_traversal=True)
        if not access.allowed:
            raise HarnessError(
                f"refused: login page for {name!r} ({login_url}) is outside recorded scope or "
                "denied. No requests were sent."
            )
    write_routes = [route for route in routes if route["write"]]
    if write_routes and (
        not is_approved(case, "http-write")
        or not has_wide_grant(case, ("active-tests", "write-tests"))
    ):
        raise HarnessError(
            "refused: access matrix includes state-changing request(s). They need a "
            "recorded active-tests or write-tests grant and http-write approval. "
            "No requests were sent."
        )
    missing = [name for name in participants if not auth.session_ready(harness, case, name)]
    if missing and not is_approved(case, "http-write"):
        raise HarnessError(
            f"refused: login for {missing[0]!r} needs a recorded http-write approval before "
            "the access matrix can send. No requests were sent."
        )
    limit = _budget_limit(case)
    usage = case.get("usage")
    used = int(usage.get("http_requests", 0) or 0) if isinstance(usage, dict) else 0
    required = planned + 2 * len(missing)
    if required > MAX_MATRIX_REQUESTS:
        raise HarnessError(
            f"refused: access matrix plan needs {required} requests ({planned} for the routes, "
            f"{2 * len(missing)} to log in {len(missing)} user(s)), above the request cap of "
            f"{MAX_MATRIX_REQUESTS}. Fewer routes or users are needed. No requests were sent."
        )
    if used + required > limit:
        raise HarnessError(
            f"refused: access matrix needs {required} requests but only {max(0, limit - used)} "
            f"left in the request budget ({limit}). No requests were sent."
        )

    # Log in anyone without a saved session only after the whole plan passed preflight.
    sender = _Sender(
        harness,
        owner_name,
        default_headers=default_headers,
        secret_header_names=secret_header_names,
        pacer=pacer,
        proxy=proxy,
        tls_cert=tls_cert,
    )
    for name in missing:
        if not sender.login(name):
            raise HarnessError(
                f"refused: {sender.failed[name]}. "
                "The matrix stopped before any route request was sent."
            )

    rows: list[dict[str, Any]] = []
    table_lines: list[str] = []
    saved_lead_rows: list[dict[str, Any]] = []
    for index, route in enumerate(routes):
        sender.left = (len(routes) - index) * (2 + len(other_users))
        path = urllib.parse.urlsplit(route["url"]).path or "/"
        label = f"{route['method']} {path} [{route['request_id']}]"
        if route["write"]:
            sent: list[tuple[str, Any]] = []
            first: Any = None
            visitor: Any = None
            accepted_by = ""
            stopped_reason = ""
            identities_order = [owner_name, "none", *other_users]
            for identity in identities_order:
                try:
                    outcome = sender.send(route, identity, owner_answer=first, anon=visitor)
                except HarnessError as exc:
                    stopped_reason = f"stopped: {exc}"
                    break
                sent.append((identity, outcome))
                if identity == owner_name:
                    first = outcome
                elif identity == "none":
                    visitor = outcome
                accepted = (
                    outcome.status is not None
                    and 200 <= outcome.status < 400
                    and not _login_page(case, outcome)
                )
                if accepted:
                    accepted_by = identity
                    stopped_reason = (
                        "stopped after the first accepted write"
                        if identity == owner_name
                        else f"stopped after the first accepted write by {identity}"
                    )
                    break
                if outcome.status is None or (outcome.status and outcome.status >= 500):
                    stopped_reason = (
                        f"stopped after uncertain write answer (HTTP "
                        f"{outcome.status if outcome.status is not None else 'error'})"
                    )
                    break
            parts = [
                f"{identity}={outcome.status if outcome.status is not None else 'ERR'}"
                f"({outcome.request_id})"
                for identity, outcome in sent
            ]
            row = {
                "kind": "write",
                "method": route["method"],
                "url": route["url"],
                "owner": owner_name,
                "accepted_by": accepted_by,
                "verdict": "write_accepted" if accepted_by else None,
                "request_ids": [outcome.request_id for _, outcome in sent if outcome.request_id],
            }
            rows.append(row)
            if accepted_by and accepted_by != owner_name:
                saved_lead_rows.append(row)
            line = f"{label} write: " + ", ".join(parts)
            if stopped_reason:
                line += f"; {stopped_reason}"
            table_lines.append(line)
            continue
        try:
            owner_outcome = sender.send(route, owner_name)
        except HarnessError as exc:
            table_lines.append(f"{label}: error: {exc}")
            continue
        owner_status = owner_outcome.status if owner_outcome.status is not None else "ERR"
        if owner_outcome.status is None or _refused(case, owner_outcome):
            table_lines.append(
                f"{label}: owner repeat {owner_status} ({owner_outcome.request_id}); "
                "owner answer is not valid today, comparisons skipped"
            )
            rows.append(
                {
                    "kind": "read",
                    "method": route["method"],
                    "url": route["url"],
                    "owner": owner_name,
                    "user": "",
                    "verdict": None,
                    "request_ids": [owner_outcome.request_id],
                }
            )
            continue
        try:
            anon_outcome = sender.send(route, "none")
        except HarnessError as exc:
            table_lines.append(f"{label}: error after owner repeat: {exc}")
            continue
        anon_verdict = "refused" if _refused(case, anon_outcome) else "answered"
        columns = [f"owner={owner_status}({owner_outcome.request_id})"]
        columns.append(
            f"none={anon_verdict}({anon_outcome.request_id},"
            f"{anon_outcome.status if anon_outcome.status is not None else 'ERR'})"
        )
        for user_name in other_users:
            try:
                other_outcome = sender.send(
                    route, user_name, owner_answer=owner_outcome, anon=anon_outcome
                )
            except HarnessError as exc:
                columns.append(f"{user_name}=error({exc})")
                continue
            verdict = _classify(
                case,
                owner_outcome=owner_outcome,
                anon_outcome=anon_outcome,
                other_outcome=other_outcome,
                marker=marker_text,
            )
            if user_name in sender.unsure and verdict in ("refused", "public"):
                verdict = "unclear"  # an expired session is not a denial
            row = {
                "kind": "read",
                "method": route["method"],
                "url": route["url"],
                "owner": owner_name,
                "user": user_name,
                "verdict": verdict,
                "request_ids": [
                    owner_outcome.request_id,
                    anon_outcome.request_id,
                    other_outcome.request_id,
                ],
            }
            rows.append(row)
            if verdict == "got_owner_data":
                saved_lead_rows.append(row)
            columns.append(
                f"{user_name}={verdict}({other_outcome.request_id},"
                f"{other_outcome.status if other_outcome.status is not None else 'ERR'})"
            )
        if anon_verdict == "answered" and not any(
            column.startswith(f"{name}=") for name in other_users for column in columns
        ):
            columns.append("no other users")
        table_lines.append(f"{label}: " + "  ".join(columns))

    lead_ids = _save_leads(harness, owner_name, saved_lead_rows)
    lead_by_user: dict[tuple[str, str], list[str]] = {}
    for row, lead_id in zip(
        [r for r in saved_lead_rows if r.get("verdict") == "got_owner_data"],
        lead_ids,
        strict=False,
    ):
        lead_by_user.setdefault((row["url"], row.get("user", "")), []).append(lead_id)
    if lead_by_user:
        annotated: list[str] = []
        for line in table_lines:
            for (url, user), ids in lead_by_user.items():
                if (
                    url in line or urllib.parse.urlsplit(url).path in line
                ) and f"{user}=got_owner_data" in line:
                    line += f"  leads={','.join(ids)}"
            annotated.append(line)
        table_lines = annotated
    elif lead_ids and any(r.get("kind") == "write" for r in saved_lead_rows):
        for index, line in enumerate(table_lines):
            if " write:" in line and "accepted" in line:
                table_lines[index] = line + f"  leads={','.join(lead_ids)}"
                break
    lines = [
        (
            f"Access matrix: owner={owner_name}, compare={','.join(other_users)}, "
            f"routes={len(routes)}. Leads only, not proof: the agent must still show the data is "
            "private before recording a finding."
        ),
        (
            "Categories: refused (401/403 or login redirect), public (same as no login), "
            "got_owner_data (other user got the owner's data), unclear."
        ),
        *table_lines,
    ]
    owner_only = sorted({name for route in routes for name in route["owner_only"]})
    if owner_only:
        lines.append(f"Sent only as {owner_name}: {', '.join(owner_only)} (they name the owner).")
    lines.extend(f"Note: {note}" for note in sender.notes)
    for route in skipped:
        path = urllib.parse.urlsplit(route["url"]).path or "/"
        lines.append(
            f"Skipped: {route['request_id']} {route['method']} {path} (logout route never sent)"
        )
    lines.append(
        f"Saved {len(lead_ids)} lead(s) in the case. Each lead is a lead, not proof."
        if lead_ids
        else "Saved 0 leads. Public, refused and unclear rows are not leads."
    )
    return "\n".join(lines)
