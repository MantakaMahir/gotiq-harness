"""Quality gates: the rules that make a case trustworthy.

Each gate is a pure function of the case. The playbook names the gates for each
stage; this module decides whether they pass.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import posixpath
import re
import shlex
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from kaiken.errors import HarnessError
from kaiken.playbook import index_of, stage_by_id, stage_ids
from kaiken.secretscan import find_secret_patterns
from kaiken.surface import auto_skip_reason, label, ledger, template_matches, untested
from kaiken.trafficdiff import body_equal

SEVERITIES = ("critical", "high", "medium", "low", "info")
RISKS = ("read_only", "active", "write")
HYPOTHESIS_STATUSES = (
    "open",
    "proven",
    "unconfirmed",
    "not_reproduced",
    "inconclusive",
    "dropped",
)
TERMINAL_HYPOTHESIS_STATUSES = ("proven", "not_reproduced", "inconclusive", "dropped")
RETEST_OUTCOMES = (
    "reproduced",
    "partially_reproduced",
    "partly_reproduced",
    "not_reproduced",
    "not_run",
    "inconclusive",
    "unclear",
)
_TARGET_GUIDANCE = (
    'Write one route per target as "METHOD /path" or "METHOD /path on http://host:port", '
    'for example "GET /api/orders/1 on http://127.0.0.1:8080". '
    "For another route, add a separate hypothesis; for a source file use its path, "
    "for example src/app.py."
)
MAX_LISTED_ENDPOINTS = 12
WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_RECORD_CHANGE_METHODS = frozenset({"PUT", "PATCH", "DELETE"})
_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_DATA_CHANGE_VERB = (
    r"(?:change(?:s|d|ing)?|modif(?:y|ies|ied|ying)|updat(?:e|es|ed|ing)|"
    r"overwrit(?:e|es|ing)|overwrote|overwritten|alter(?:s|ed|ing)?|tamper(?:s|ed|ing)?|"
    r"delet(?:e|es|ed|ing)|edit(?:s|ed|ing)?|reset(?:s|ting)?|replace(?:s|d|ing)?|"
    r"writ(?:e|es|ing)|wrote|written|grant(?:s|ed|ing)?|set(?:s|ting)?|"
    r"assign(?:s|ed|ing)?|promot(?:e|es|ed|ing)|demot(?:e|es|ed|ing)|"
    r"elevat(?:e|es|ed|ing))"
)
_DATA_CHANGE_OBJECT = (
    r"(?:data|record(?:s)?|account(?:s)?|profile(?:s)?|password(?:s)?|email(?:s)?|"
    r"name(?:s)?|role(?:s)?|field(?:s)?|value(?:s)?|entry|entries|order(?:s)?|"
    r"user(?:s)?|setting(?:s)?|document(?:s)?|item(?:s)?|row(?:s)?|object(?:s)?|"
    r"another|other|victim)"
)
_DATA_CHANGE_CLAIM_RE = re.compile(
    rf"\b{_DATA_CHANGE_VERB}\b[^.;\n]{{0,80}}\b{_DATA_CHANGE_OBJECT}\b", re.IGNORECASE
)
_CHANGING_CLAIM_RE = re.compile(
    rf"\bchanging\b[^.;\n]{{0,80}}\b{_DATA_CHANGE_OBJECT}\b", re.IGNORECASE
)
_DATA_CHANGE_ADMIN_RE = re.compile(
    r"\b(?:promot|demot|elevat)\w*\b[^.;\n]{0,60}\b(?:to|as)\s+(?:an?\s+)?"
    r"(?:admin|administrator|owner|root)\b",
    re.IGNORECASE,
)
_DATA_CHANGE_REVERSE_RE = re.compile(
    rf"\b{_DATA_CHANGE_OBJECT}\b[^.;\n]{{0,60}}\b(?:changed|modified|updated|deleted|"
    r"overwritten|altered|tampered|edited|reset|replaced|written)\b",
    re.IGNORECASE,
)
# Wording that sounds like a data change but describes the tester's own request, an
# access decision or a denial. The older patterns ignore it only on plain reads.
_EDIT_VERB = (
    r"(?:chang(?:e|es|ed|ing)|modif(?:y|ies|ied|ying)|alter(?:s|ed|ing)?|"
    r"tamper(?:s|ed|ing)?(?:\s+with)?|edit(?:s|ed|ing)?|replac(?:e|es|ed|ing)|"
    r"updat(?:e|es|ed|ing)|overwrit(?:e|es|ing)|set(?:s|ting)?)"
)
_REQUEST_PART = (
    r"(?:ids?|\w+_ids?|identifiers?|headers?|cookies?|parameters?|params?|"
    r"query(?:\s+string)?|urls?|paths?|tokens?|X-[\w-]+)"
)
_NOT_A_REQUEST_PART = (
    r"(?:through|via|using|with|by|to|in|on|and|or|for|from|as|passwords?|roles?|"
    r"permissions?|privileges?|balances?|emails?|profiles?|data|\w+'s)"
)
_READ_WORDING_RE = re.compile(
    rf"\b{_EDIT_VERB}\s+(?:(?!{_NOT_A_REQUEST_PART}\s)[\w-]+\s+){{0,4}}?{_REQUEST_PART}\b"
    rf"|\b{_REQUEST_PART}\s+(?:value\s+)?(?:is|are|was|were)\s+"
    r"(?:changed|modified|altered|tampered\s+with|edited|replaced|updated|set)\b"
    r"|\bgrant(?:s|ed|ing)?\s+(?:(?:any|full|direct|public|anonymous|unauthenticated|"
    r"unauthorized)\s+)?access\b(?!\s+(?:roles?|rights?|levels?|permissions?))"
    r"|\baccess\s+(?:is|was)\s+granted\b"
    r"|\b(?:password\s+)?reset\s+(?:tokens?|links?|codes?)\b"
    r"|\bsets?\s+of\b"
    r"|(?:\b(?:without|not|never)|n't)\s+(?:chang|modif|alter|updat|delet|edit|overwrit)\w*"
    r"|\bno\s+(?:[\w-]+\s+){1,2}(?:is|are|was|were)\s+"
    r"(?:changed|modified|altered|updated|deleted|edited|overwritten|written)\b",
    re.IGNORECASE,
)


@dataclass
class CheckResult:
    id: str
    ok: bool
    message: str
    level: str = "blocker"  # "blocker" or "warn"


@dataclass
class GateResult:
    stage: str
    checks: list[CheckResult] = field(default_factory=list)

    @property
    def blockers(self) -> list[CheckResult]:
        return [c for c in self.checks if not c.ok and c.level == "blocker"]

    @property
    def warnings(self) -> list[CheckResult]:
        return [c for c in self.checks if not c.ok and c.level == "warn"]

    @property
    def passed(self) -> bool:
        return not self.blockers

    def check(self, gate_id: str) -> CheckResult | None:
        for item in self.checks:
            if item.id == gate_id:
                return item
        return None


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _has_text(value: Any) -> bool:
    return bool(_text(value))


def _nonempty_list(value: Any) -> bool:
    return isinstance(value, list) and len(value) > 0


def _nonempty_text_list(value: Any) -> bool:
    return (
        isinstance(value, list)
        and len(value) > 0
        and all(isinstance(item, str) and bool(item.strip()) for item in value)
    )


def _severity_rank(value: str) -> int:
    return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}.get(value.lower(), 0)


def _effective_severity(case: dict[str, Any], hyp: dict[str, Any]) -> str:
    own = _text(hyp.get("severity")).lower()
    report = _dict(case.get("report"))
    if str(hyp.get("id", "")) == _text(report.get("hypothesis_id")):
        stated = _text(report.get("severity")).lower()
        if stated in SEVERITIES and _severity_rank(stated) > _severity_rank(own):
            return stated
    return own if own in SEVERITIES else "info"


def _after_report_stage(item: dict[str, Any]) -> bool:
    stage = _text(item.get("stage"))
    if not stage:
        return False
    try:
        return index_of(stage) > index_of("report")
    except HarnessError:
        return False


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _hypotheses(case: dict[str, Any]) -> list[dict[str, Any]]:
    return [h for h in _list(case.get("hypotheses")) if isinstance(h, dict)]


def proof_evidence_ids(hyp: dict[str, Any]) -> list[str]:
    """Evidence ids that back the current proof.

    A duplicate upgrade keeps the replaced proof's evidence cited (carried_evidence_ids)
    so the trail stays whole. That evidence backs the old proof, never the new one.
    """
    carried = {str(eid) for eid in _list(hyp.get("carried_evidence_ids"))}
    return [str(eid) for eid in _list(hyp.get("evidence_ids")) if str(eid) not in carried]


def _evidence_by_id(case: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(e.get("id")): e
        for e in _list(case.get("evidence"))
        if isinstance(e, dict) and e.get("id")
    }


def hypothesis_fingerprint(hyp: dict[str, Any]) -> str:
    """Hash the fields a human approves. Any edit voids the approval."""
    fields = ("id", "title", "bug_class", "target", "why", "impact", "test_plan", "risk")
    payload = {key: hyp.get(key) for key in fields}
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def is_approved(case: dict[str, Any], scope: str) -> bool:
    """True when an approval matches the current hypothesis or risk grant.

    A per-hypothesis approval is tied to a fingerprint of the approved fields.
    A scan-wide grant (active-tests or write-tests) was recorded by the person
    who authorised the scan and allows that risk class for any hypothesis.
    """
    hyps = {str(h.get("id")): h for h in _hypotheses(case)}
    hyp = hyps.get(scope)
    risk = str(hyp.get("risk", "")) if hyp is not None else ""
    for approval in _list(case.get("approvals")):
        if not isinstance(approval, dict):
            continue
        if str(approval.get("decision", "")).lower() != "approved":
            continue
        approved_scope = str(approval.get("scope", ""))
        if approved_scope == scope:
            if scope in ("fix", "http-write", "shell-network"):
                return True
            if hyp is not None and approval.get("hypothesis_fingerprint") == (
                hypothesis_fingerprint(hyp)
            ):
                return True
        if hyp is not None:
            if risk == "active" and approved_scope in ("active-tests", "write-tests"):
                return True
            if risk == "write" and approved_scope == "write-tests":
                return True
    return False


_approved = is_approved
_APPROVE_ROOT: ContextVar[str | None] = ContextVar("kaiken_approve_root", default=None)


def _command_root() -> str:
    return str(_APPROVE_ROOT.get() or "")


def _quote_cli_path(root: str) -> str:
    if os.name == "nt":
        return f'"{root}"'
    return shlex.quote(root)


def _approve_command(scope: str) -> str:
    from kaiken.setup import kaiken_command

    root = _command_root()
    path_arg = f" --path {_quote_cli_path(root)}" if root else ""
    return f'`{kaiken_command()} approve {scope}{path_arg} --by "YOUR NAME" --reason "WHY"`'


# ---- scope ---------------------------------------------------------------


def scope_authorization(case: dict[str, Any]) -> CheckResult:
    scope = _dict(case.get("scope"))
    ok = _has_text(scope.get("authorization"))
    return CheckResult(
        "scope.authorization",
        ok,
        "Authorisation is recorded."
        if ok
        else "Record who authorised the work, or state that this is your own lab or test range.",
    )


def scope_allow(case: dict[str, Any]) -> CheckResult:
    allow = _dict(case.get("scope")).get("allow")
    ok = isinstance(allow, list) and any(_has_text(item) for item in allow)
    if ok:
        from kaiken.errors import HarnessError
        from kaiken.scope import validate_allow_entries

        try:
            validate_allow_entries(allow, root=_command_root() or None)
        except HarnessError as exc:
            return CheckResult("scope.allow", False, str(exc))
    return CheckResult(
        "scope.allow",
        ok,
        "In-scope targets are listed."
        if ok
        else "List at least one full http(s) URL in scope.allow, such as http://host:port. "
        "A trailing /* keeps the path before it.",
    )


def _positive_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0


def scope_budget(case: dict[str, Any]) -> CheckResult:
    budget = _dict(_dict(case.get("scope")).get("budget"))
    positive = any(
        _positive_number(budget.get(key)) for key in ("max_requests", "max_minutes", "max_usd")
    )
    return CheckResult(
        "scope.budget",
        positive,
        "A budget is set."
        if positive
        else "Set scope.budget with a positive max_requests, max_minutes or max_usd.",
    )


def scope_rules(case: dict[str, Any]) -> CheckResult:
    rules = _dict(case.get("scope")).get("rules")
    ok = isinstance(rules, list) and bool(rules) and all(_has_text(rule) for rule in rules)
    return CheckResult(
        "scope.rules",
        ok,
        "Rules of engagement are written."
        if ok
        else "Write at least one rule of engagement in scope.rules, such as read-only payloads only.",
    )


# ---- map -----------------------------------------------------------------


def map_assets(case: dict[str, Any]) -> CheckResult:
    ok = _nonempty_text_list(_dict(case.get("map")).get("assets"))
    return CheckResult(
        "map.assets",
        ok,
        "Assets are listed." if ok else "List non-empty assets in map.assets.",
    )


def map_entrypoints(case: dict[str, Any]) -> CheckResult:
    ok = _nonempty_text_list(_dict(case.get("map")).get("entrypoints"))
    return CheckResult(
        "map.entrypoints",
        ok,
        "Entry points are listed." if ok else "List non-empty entry points in map.entrypoints.",
    )


def map_trust_boundaries(case: dict[str, Any]) -> CheckResult:
    ok = _nonempty_text_list(_dict(case.get("map")).get("trust_boundaries"))
    return CheckResult(
        "map.trust_boundaries",
        ok,
        "Trust boundaries are marked."
        if ok
        else "Mark at least one non-empty trust boundary in map.trust_boundaries.",
    )


def _has_recorded_request(case: dict[str, Any]) -> bool:
    for endpoint in ledger(case):
        if _text(endpoint.get("status_class")).lower() == "failed":
            continue
        if _list(endpoint.get("request_ids")) or endpoint.get("status") in ("tested", "reached"):
            return True
    if any(
        isinstance(item, dict) and item.get("recorded") is True
        for item in _list(case.get("evidence"))
    ):
        return True
    for entry in _traffic_entries(case):
        if not _dict(entry.get("request")) or entry.get("error"):
            continue
        if isinstance(entry.get("response"), dict):
            return True
    return False


def map_recorded_request(case: dict[str, Any]) -> CheckResult:
    if not (map_assets(case).ok and map_entrypoints(case).ok and map_trust_boundaries(case).ok):
        return CheckResult(
            "map.recorded_request", True, "Complete the map fields before mapping requests."
        )
    if _has_recorded_request(case):
        return CheckResult("map.recorded_request", True, "A request to the target is recorded.")
    return CheckResult(
        "map.recorded_request",
        False,
        "No request to the target is recorded yet. Read the app first: fetch API docs, "
        "crawl pages and read in-scope scripts, then map what they show. If the target is "
        "source-only, continue.",
        level="warn",
    )


# ---- pick ----------------------------------------------------------------


def pick_hypotheses(case: dict[str, Any]) -> CheckResult:
    ok = len(_hypotheses(case)) > 0
    return CheckResult(
        "pick.hypotheses",
        ok,
        f"{len(_hypotheses(case))} hypothesis item(s) recorded."
        if ok
        else "Add at least one hypothesis.",
    )


def pick_complete(case: dict[str, Any]) -> CheckResult:
    hyps = _hypotheses(case)
    if not hyps:
        return CheckResult("pick.complete", False, "Add a hypothesis first.")
    required = ("title", "bug_class", "target", "why", "impact", "test_plan", "risk")
    problems: list[str] = []
    for i, hyp in enumerate(hyps, 1):
        label = str(hyp.get("id") or f"hypothesis {i}")
        missing = [key for key in required if not _has_text(hyp.get(key))]
        if missing:
            problems.append(f"{label} missing {', '.join(missing)}")
        risk = _text(hyp.get("risk"))
        if risk and risk not in RISKS:
            problems.append(f"{label} risk must be one of {', '.join(RISKS)}")
        severity = _text(hyp.get("severity")).lower()
        if severity and severity not in SEVERITIES:
            problems.append(f"{label} severity must be one of {', '.join(SEVERITIES)}")
        status = _text(hyp.get("status")) or "open"
        if status not in HYPOTHESIS_STATUSES:
            problems.append(f"{label} status must be one of {', '.join(HYPOTHESIS_STATUSES)}")
    if problems:
        return CheckResult("pick.complete", False, "; ".join(problems))
    return CheckResult("pick.complete", True, "All hypotheses are complete.")


def pick_recorded_request(case: dict[str, Any]) -> CheckResult:
    if not (pick_hypotheses(case).ok and pick_complete(case).ok and pick_approval(case).ok):
        return CheckResult(
            "pick.recorded_request", True, "Complete the pick fields before picking requests."
        )
    if _has_recorded_request(case):
        return CheckResult("pick.recorded_request", True, "A request to the target is recorded.")
    return CheckResult(
        "pick.recorded_request",
        False,
        "No request to the target is recorded yet. Read API docs, crawl pages and read "
        "in-scope scripts before picking leads; if the target is source-only, continue.",
        level="warn",
    )


def pick_approval(case: dict[str, Any]) -> CheckResult:
    missing: list[str] = []
    for hyp in _hypotheses(case):
        # A lead that was dropped was never run, so it needs no approval.
        if _text(hyp.get("risk")) in ("active", "write") and _text(hyp.get("status")) != "dropped":
            hid = str(hyp.get("id", "?"))
            if not _approved(case, hid):
                missing.append(hid)
    if missing:
        commands = "; ".join(_approve_command(hid) for hid in missing)
        return CheckResult(
            "pick.approval",
            False,
            f"Active or write tests need recorded approval for: {', '.join(missing)}. "
            f"A person must run {commands} in their own terminal. For a scope-wide grant, "
            "use active-tests or write-tests as the scope. It asks for typed confirmation.",
        )
    return CheckResult(
        "pick.approval", True, "Active and write tests are approved or none are planned."
    )


# ---- prove ---------------------------------------------------------------


def prove_proven(case: dict[str, Any]) -> CheckResult:
    hyps = _hypotheses(case)
    proven = [h for h in hyps if _text(h.get("status")) == "proven"]
    if proven:
        return CheckResult("prove.proven", True, f"{len(proven)} hypothesis proven.")
    unconfirmed = [str(h.get("id", "?")) for h in hyps if _text(h.get("status")) == "unconfirmed"]
    if unconfirmed:
        return CheckResult(
            "prove.proven",
            False,
            f"No hypothesis is proven. {', '.join(unconfirmed)} is unconfirmed: add clean "
            "recorded proof and prove it again, or resolve it as inconclusive or dropped.",
        )
    if hyps and all(_text(h.get("status")) in TERMINAL_HYPOTHESIS_STATUSES for h in hyps):
        return CheckResult(
            "prove.proven",
            False,
            "No hypothesis is proven. Record the honest result and run `kaiken close --reason ...`.",
        )
    return CheckResult(
        "prove.proven",
        False,
        "No hypothesis is proven yet. Prove one, or close the case if every lead is ruled out.",
    )


def _normalized_request_path(raw: Any) -> str:
    text = raw if isinstance(raw, str) else ""
    with contextlib.suppress(Exception):
        text = unquote(text)
    text = re.sub(r"/{2,}", "/", text or "/")
    if not text.startswith("/"):
        text = "/" + text
    return text.rstrip("/") or "/"


_METHOD_TOKENS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}


def _target_parts(target: Any) -> tuple[str, str, str, int | None, str]:
    """Parse a finding target into (method, scheme, host, port, path)."""
    text = _text(target)
    method = ""
    words = text.split(None, 1)
    if words and words[0].upper() in _METHOD_TOKENS:
        method = words[0].upper()
        rest = words[1].strip() if len(words) > 1 else ""
    else:
        rest = text
    match = re.match(r"^(\S+)\s+(?:on|at)\s+(\S+)$", rest, re.IGNORECASE)
    if match:
        route_part, base = match.group(1), match.group(2)
    else:
        route_part, base = rest, ""
    if base:
        try:
            parsed_base = urlsplit(base)
            port = parsed_base.port
        except ValueError:
            return method, "", "", None, ""
        if parsed_base.scheme not in ("http", "https") or not parsed_base.hostname:
            return method, "", "", None, ""
        if parsed_base.path not in ("", "/"):
            return method, "", "", None, ""
        if not route_part.startswith("/") or "://" in route_part:
            return method, "", "", None, ""
        path = route_part.split("?", 1)[0].split("#", 1)[0]
        return method, parsed_base.scheme.lower(), parsed_base.hostname.lower(), port, path
    if "://" in route_part:
        if any(ch.isspace() for ch in route_part):
            return method, "", "", None, ""
        try:
            parsed = urlsplit(route_part)
            port = parsed.port
        except ValueError:
            return method, "", "", None, ""
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return method, "", "", None, ""
        return (
            method,
            parsed.scheme.lower(),
            parsed.hostname.lower(),
            port,
            parsed.path or "/",
        )
    if route_part.startswith("/"):
        if any(ch.isspace() for ch in route_part):
            return method, "", "", None, ""
        path = route_part.split("?", 1)[0].split("#", 1)[0]
        return method, "", "", None, path
    return method, "", "", None, ""


def target_problem(target: Any) -> str:
    """Return guidance when a finding target is malformed or names several routes."""
    text = _text(target)
    if not text:
        return "target is required. " + _TARGET_GUIDANCE
    words = text.split(None, 1)
    has_method = bool(words and words[0].upper() in _METHOD_TOKENS)
    if has_method:
        parts = _target_parts(text)
        _, scheme, host, _, path = parts
        if not path or (not scheme and not host and not path.startswith("/")):
            return _TARGET_GUIDANCE
        if scheme and not host:
            return _TARGET_GUIDANCE
        if (
            "://" in text
            and any(ch.isspace() for ch in (words[1].strip() if len(words) > 1 else ""))
            and not re.match(r"^\S+\s+(?:on|at)\s+\S+$", words[1].strip(), re.IGNORECASE)
        ):
            return _TARGET_GUIDANCE
        if ",/" in text or ";/" in text or "|/" in text:
            return _TARGET_GUIDANCE
        return ""
    if "://" in text:
        if any(ch.isspace() for ch in text):
            return _TARGET_GUIDANCE
        _, scheme, host, _, path = _target_parts(text)
        if not scheme or not host or not path:
            return _TARGET_GUIDANCE
        return ""
    if text.startswith("/"):
        if any(ch.isspace() for ch in text) or ",/" in text or ";/" in text or "|/" in text:
            return _TARGET_GUIDANCE
        return ""
    if any(ch.isspace() for ch in text):
        return _TARGET_GUIDANCE
    if ",/" in text or ";/" in text or "|/" in text:
        return _TARGET_GUIDANCE
    return ""


def _request_fits_target(target: Any, request: dict[str, Any]) -> bool:
    """True when a recorded request fits the address named by the finding target."""
    text = _text(target)
    url = _text(request.get("url"))
    if not text or not url:
        return False
    try:
        parsed_request = urlsplit(url)
    except ValueError:
        return False
    method, scheme, host, port, path = _target_parts(text)
    if method:
        request_method = _text(request.get("method")).upper()
        if request_method and request_method != method:
            return False
    if scheme and host:
        if host != (parsed_request.hostname or "").lower():
            return False
        request_scheme = (parsed_request.scheme or "").lower()
        if request_scheme and request_scheme != scheme:
            return False
        if port is not None:
            request_port = parsed_request.port or (443 if request_scheme == "https" else 80)
            if port != request_port:
                return False
    if path:
        raw_path = path
    else:
        # Tolerant fallback for older cases and multi-route texts already in the case.
        words = text.split(None, 1)
        rest = words[1].strip() if len(words) == 2 and words[0].upper() in _METHOD_TOKENS else text
        stripped = re.search(r"^(.*?)\s+(?:on|at)\s+\S+$", rest, re.IGNORECASE)
        if stripped:
            rest = stripped.group(1).strip()
        if "://" in rest:
            try:
                candidate = urlsplit(rest)
                candidate_port = candidate.port
            except ValueError:
                return False
            if (
                candidate.hostname
                and candidate.hostname.lower() != (parsed_request.hostname or "").lower()
            ):
                return False
            if candidate_port is not None:
                request_scheme = (parsed_request.scheme or "").lower()
                request_port = parsed_request.port or (443 if request_scheme == "https" else 80)
                if candidate_port != request_port:
                    return False
            raw_path = candidate.path or "/"
        else:
            match = re.search(r"(/[^\s?#]*)", rest)
            if not match:
                return False
            raw_path = match.group(1)
    wanted = [part for part in _normalized_request_path(raw_path).split("/") if part]
    actual = [part for part in _normalized_request_path(parsed_request.path).split("/") if part]
    if not wanted:
        return not actual
    if len(actual) < len(wanted):
        return False
    for want, got in zip(wanted, actual, strict=False):
        if want.startswith("{") and want.endswith("}"):
            if not got:
                return False
            continue
        if want != got:
            return False
    return True


def control_path_below(target: Any) -> str:
    """A control for a page that is itself the leak: a made-up path below the target."""
    method, _, _, _, path = _target_parts(target)
    if method not in ("", "GET", "HEAD") or not path.strip("/") or "{" in path:
        return ""
    return f"{method or 'GET'} {path.rstrip('/')}/.kaiken-control-check"


def _control_hint(target: Any) -> str:
    below = control_path_below(target)
    return f". When the page itself is the leak, send {below} as the control" if below else ""


def _fit_path(raw_path: str) -> str:
    """Resolve dot segments and one or two encoding layers of a request or target path."""
    decoded = raw_path or "/"
    for _ in range(2):
        decoded = unquote(decoded)
    segments = posixpath.normpath(decoded.replace("\\", "/")).split("/")
    return "/" + "/".join(part for part in segments if part and part != ".")


def _url_origin(url: str) -> str:
    """scheme://host:port with the default port written out, or "" for anything else."""
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return ""
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return ""
    return f"{scheme}://{parsed.hostname.lower()}:{port or (443 if scheme == 'https' else 80)}"


def target_mismatch(
    target: Any, method: str, url: str, *, default_origin: str = "", param: str | None = None
) -> str:
    """Why a test request is outside an approved hypothesis target, or "" when it fits.

    One approval covers one route: the same origin, method and path. ``/`` is only ``/``, a
    ``{name}`` segment stands for one path segment, and child paths are other routes. A target
    without a host means default_origin, the origin a path-only request goes to. Pass param (the
    tested query parameter, or "") to also hold the request to the query the target names.
    """
    text = _text(target)
    wanted_method, scheme, host, port, path = _target_parts(text)
    if not path:
        return "the target names no single web route"
    if wanted_method and wanted_method != method.upper():
        return f"the target names {wanted_method}, not {method.upper()}"
    wanted_origin = f"{scheme}://{host}:{port or (443 if scheme == 'https' else 80)}"
    if not host:
        wanted_origin = _url_origin(default_origin)
    if _url_origin(url) != wanted_origin:
        return f"the target is on {wanted_origin or 'no known origin'}"
    parts = urlsplit(url)
    wanted, actual = _fit_path(path), _fit_path(parts.path)
    if wanted != actual:
        if not template_matches(wanted, actual):
            return f"the target path is {wanted}, not {actual}"
        for hole, filled in zip(wanted.split("/"), actual.split("/"), strict=True):
            plain = re.fullmatch(r"[A-Za-z][\w.-]*", filled)
            if hole != filled and plain and auto_skip_reason(f"/{filled}"):
                return f"{actual} is a state-changing path, not a value for {hole}"
    query = re.search(r"\?([^\s#]*)", text)
    if param is None or query is None:
        return ""
    named = parse_qsl(query.group(1), keep_blank_values=True)
    if param and named and param not in {name for name, _ in named}:
        listed = ", ".join(repr(name) for name, _ in named)
        return f"the target names the parameter {listed}, not {param!r}"
    sent = parse_qsl(parts.query, keep_blank_values=True)
    for name, value in named:
        if value and name != param and value[0] not in "{<" and (name, value) not in sent:
            return f"the target names {name}={value} in the query"
    return ""


def _headers_equal(first: Any, second: Any) -> bool:
    """Compare request headers, including the keyed digest stored for redacted ones."""
    if not isinstance(first, dict):
        first = {}
    if not isinstance(second, dict):
        second = {}
    left = {str(name).lower(): str(value) for name, value in first.items()}
    right = {str(name).lower(): str(value) for name, value in second.items()}
    return left == right


def _requests_differ(first: Any, second: Any) -> bool:
    if not isinstance(first, dict) or not isinstance(second, dict):
        return False
    if _text(first.get("method")).upper() != _text(second.get("method")).upper():
        return True
    if _text(first.get("url")) != _text(second.get("url")):
        return True
    if not body_equal(first.get("body"), second.get("body")):
        return True
    return not _headers_equal(first.get("headers"), second.get("headers"))


def _got_answer(exchange: Any) -> bool:
    if not isinstance(exchange, dict):
        return False
    response = exchange.get("response")
    if not isinstance(response, dict):
        return False
    status = response.get("status")
    return isinstance(status, int) and not isinstance(status, bool)


def _location(exchange: dict[str, Any]) -> str:
    response = exchange.get("response")
    headers = response.get("headers") if isinstance(response, dict) else {}
    if not isinstance(headers, dict):
        return ""
    for name, value in headers.items():
        if str(name).lower() == "location":
            return str(value).strip()
    return ""


def _answers_differ(first: Any, second: Any) -> bool:
    if not isinstance(first, dict) or not isinstance(second, dict):
        return False
    first_response = first.get("response")
    second_response = second.get("response")
    if not isinstance(first_response, dict) or not isinstance(second_response, dict):
        return False
    if first_response.get("status") != second_response.get("status"):
        return True
    if not body_equal(first_response.get("body"), second_response.get("body")):
        return True
    return _location(first) != _location(second)


def _request_number(item: dict[str, Any]) -> int | None:
    match = re.fullmatch(r"REQ-(\d+)", _text(item.get("request_id")).upper())
    return int(match.group(1)) if match else None


def _request_parts(item: dict[str, Any]) -> tuple[str, str]:
    exchange = item.get("exchange")
    request = exchange.get("request") if isinstance(exchange, dict) else None
    if not isinstance(request, dict):
        return "", ""
    return _text(request.get("method")).upper(), _text(request.get("url"))


def _evidence_account(item: dict[str, Any]) -> str:
    return " ".join(_text(item.get("account")).split())


def _record_url_key(url: str) -> tuple[tuple[str, str, tuple[str, ...]], str] | None:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    path = unquote(parsed.path or "/")
    path = re.sub(r"/{2,}", "/", path).rstrip("/") or "/"
    parts = tuple(part for part in path.split("/") if part)
    netloc = parsed.netloc.lower()
    if not netloc:
        return None
    return (parsed.scheme.lower(), netloc, parts), parsed.query


def _same_record_url(attack_url: str, read_url: str) -> bool:
    first = _record_url_key(attack_url)
    second = _record_url_key(read_url)
    if first is None or second is None:
        return False
    first_key, first_query = first
    second_key, second_query = second
    if first_key[0] != second_key[0] or first_key[1] != second_key[1]:
        return False
    first_parts, second_parts = first_key[2], second_key[2]
    if not first_parts or not second_parts:
        return bool(first_parts or second_parts) and first_query == second_query
    if first_parts == second_parts:
        return first_query == second_query
    shorter, longer = (
        (first_parts, second_parts)
        if len(first_parts) < len(second_parts)
        else (second_parts, first_parts)
    )
    if longer[: len(shorter)] != shorter:
        return False
    return first_query == second_query or not first_query or not second_query


def _exchange_timestamp(exchange: Any) -> float | None:
    if not isinstance(exchange, dict):
        return None
    raw = _text(exchange.get("ts"))
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _record_orders(items: list[dict[str, Any]]) -> tuple[list[float], bool]:
    """Order each recorded item. Returns (orders, numeric_request_ids)."""
    numbers = [_request_number(item) for item in items]
    if items and all(number is not None for number in numbers):
        return [float(number or 0) for number in numbers], True
    times = [_exchange_timestamp(item.get("exchange")) for item in items]
    if items and all(value is not None for value in times):
        return [float(value or 0) for value in times], False
    return [float(index) for index in range(len(items))], False


def _only_reads(hyp: dict[str, Any], recorded: list[dict[str, Any]]) -> bool:
    """True when a declared read-only finding rests on plain reads and no action URL."""
    if _text(hyp.get("risk")) != "read_only":
        return False
    target = _text(hyp.get("target"))
    if target and target.split(None, 1)[0].upper() not in _READ_METHODS:
        return False
    sent = [_request_parts(item) for item in recorded if item.get("recorded") is True]
    for method, url in sent:
        if method not in _READ_METHODS:
            return False
        parts = urlsplit(url)
        if auto_skip_reason(parts.path or "/"):
            return False
        for word in (part for pair in parse_qsl(parts.query) for part in pair):
            if re.fullmatch(r"[A-Za-z][\w.-]*", word) and auto_skip_reason(f"/{word}"):
                return False
    return bool(sent)


def _is_changed_data_finding(hyp: dict[str, Any], recorded: list[dict[str, Any]]) -> bool:
    methods = {_request_parts(item)[0] for item in recorded if item.get("recorded") is True}
    target = _text(hyp.get("target"))
    target_method = target.split(None, 1)[0].upper() if target else ""
    if methods & _RECORD_CHANGE_METHODS or target_method in _RECORD_CHANGE_METHODS:
        return True
    text_parts = [
        _text(hyp.get(key))
        for key in ("title", "bug_class", "target", "why", "impact", "test_plan", "proof")
    ]
    steps = hyp.get("steps")
    if isinstance(steps, list):
        text_parts += [str(step) for step in steps]
    text = "\n".join(text_parts)
    stored = _READ_WORDING_RE.sub(" ", re.sub(r"[`\"{}]", " ", text))
    if _only_reads(hyp, recorded):
        text = stored
    return bool(
        _CHANGING_CLAIM_RE.search(stored)
        or _DATA_CHANGE_CLAIM_RE.search(text)
        or _DATA_CHANGE_ADMIN_RE.search(text)
        or _DATA_CHANGE_REVERSE_RE.search(text)
    )


def _traffic_entries(
    case: dict[str, Any], root: str | os.PathLike[str] | None = None
) -> list[dict[str, Any]]:
    root_text = str(root) if root else _command_root()
    if not root_text:
        return []
    path = os.path.join(root_text, ".kaiken", "evidence", "http.jsonl")
    if not os.path.isfile(path):
        return []
    entries: list[dict[str, Any]] = []
    case_id = case.get("id")
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                raw = line.strip()
                if not raw:
                    continue
                try:
                    entry = json.loads(raw)
                except (ValueError, TypeError):
                    continue
                if not isinstance(entry, dict):
                    continue
                entry_case = entry.get("case")
                if entry_case and case_id and entry_case != case_id:
                    continue
                entries.append(entry)
    except OSError:
        return []
    return entries


def _changed_data_problem(
    hid: str,
    attack: dict[str, Any],
    control: dict[str, Any] | None,
    recorded: list[dict[str, Any]],
    traffic: list[dict[str, Any]],
) -> str:
    attack_id = _text(attack.get("request_id")).upper()
    _, attack_url = _request_parts(attack)
    if not attack_id or not attack_url:
        return f"{hid} changes data and needs a recorded attack request with its account name."
    if not _got_answer(attack.get("exchange")):
        return f"{hid} changes data but the attack request {attack_id} has no recorded answer."
    if not _evidence_account(attack):
        return (
            f"{hid} changes data, so attack evidence {attack.get('id', '?')} ({attack_id}) must "
            "name the test account that sent it (add account, for example alice)."
        )
    if control is not None and not _evidence_account(control):
        control_id = _text(control.get("request_id")).upper() or "?"
        return (
            f"{hid} changes data, so control evidence {control.get('id', '?')} ({control_id}) must "
            "name the test account that sent it (add account, for example none or bob)."
        )

    recorded_items = [item for item in recorded if item.get("recorded") is True]
    orders, numeric_ids = _record_orders(recorded_items)
    order_by_id: dict[int, float] = {}
    for index, item in enumerate(recorded_items):
        order_by_id[id(item)] = orders[index]
    attack_order = order_by_id.get(id(attack))
    if attack_order is None:
        return (
            f"{hid} changes data but the attack request {attack_id} cannot be ordered in the case."
        )
    before: tuple[float, dict[str, Any]] | None = None
    after: tuple[float, dict[str, Any]] | None = None
    for index, item in enumerate(recorded_items):
        if id(item) == id(attack):
            continue
        item_id = _text(item.get("request_id")).upper()
        if not item_id or item_id == attack_id:
            continue
        method, url = _request_parts(item)
        if method not in ("GET", "HEAD") or not _same_record_url(attack_url, url):
            continue
        exchange = item.get("exchange")
        if not _got_answer(exchange):
            continue
        response = exchange.get("response") if isinstance(exchange, dict) else None
        status = response.get("status") if isinstance(response, dict) else None
        if not isinstance(status, int) or isinstance(status, bool) or not 200 <= status < 300:
            continue
        order = orders[index]
        if order < attack_order and (before is None or order > before[0]):
            before = (order, item)
        if order > attack_order and (after is None or order < after[0]):
            after = (order, item)
    if before is None:
        return (
            f"{hid} changes data and needs a recorded 2xx read of the affected record before "
            f"the attack request {attack_id}, cited as evidence with its account. "
            "Without clean before and after reads the finding stays unconfirmed and cannot be "
            "high or critical."
        )
    if after is None:
        return (
            f"{hid} changes data and needs a recorded 2xx read of the affected record after "
            f"the attack request {attack_id}, cited as evidence with its account. "
            "Without clean before and after reads the finding stays unconfirmed and cannot be "
            "high or critical."
        )
    before_item, after_item = before[1], after[1]
    before_id = _text(before_item.get("request_id")).upper()
    after_id = _text(after_item.get("request_id")).upper()
    if not _evidence_account(before_item):
        return (
            f"{hid} changes data, so the before read {before_id} "
            f"(evidence {before_item.get('id', '?')}) must name the test account that sent it "
            "(add account)."
        )
    if not _evidence_account(after_item):
        return (
            f"{hid} changes data, so the after read {after_id} "
            f"(evidence {after_item.get('id', '?')}) must name the test account that sent it "
            "(add account)."
        )
    before_exchange = before_item.get("exchange")
    after_exchange = after_item.get("exchange")
    before_response = before_exchange.get("response") if isinstance(before_exchange, dict) else None
    after_response = after_exchange.get("response") if isinstance(after_exchange, dict) else None
    if not isinstance(before_response, dict) or not isinstance(after_response, dict):
        return f"{hid} changes data but the before and after reads have no recorded answers."
    before_status = before_response.get("status")
    after_status = after_response.get("status")
    if before_status == after_status and body_equal(
        before_response.get("body"), after_response.get("body")
    ):
        return (
            f"{hid} claims changed data, but the recorded reads of the affected record before "
            f"({before_id}) and after ({after_id}) got the same answer; the record did not "
            "change. The finding stays unconfirmed and cannot be high or critical."
        )
    before_order = before[0]
    after_order = after[0]

    def succeeded_write(item: dict[str, Any]) -> bool:
        exchange = item.get("exchange")
        if not isinstance(exchange, dict):
            return False
        response = exchange.get("response")
        if not isinstance(response, dict):
            return False
        status = response.get("status")
        return isinstance(status, int) and not isinstance(status, bool) and 200 <= status < 300

    for index, item in enumerate(recorded_items):
        if id(item) in (id(attack), id(before_item), id(after_item)):
            continue
        method, url = _request_parts(item)
        item_id = _text(item.get("request_id")).upper()
        if method not in WRITE_METHODS or not _same_record_url(attack_url, url):
            continue
        if not succeeded_write(item):
            continue
        order = orders[index]
        if order <= before_order or order >= after_order:
            continue
        account = _evidence_account(item) or "an unnamed account"
        return (
            f"{hid} proof is not clean: request {item_id or '?'} sent by {account} also "
            "changed that record between the before and after reads. Repeat on a record no "
            "other account changes between the reads; the finding stays unconfirmed."
        )
    if numeric_ids:
        for entry in traffic:
            request = entry.get("request")
            if not isinstance(request, dict) or entry.get("error"):
                continue
            response = entry.get("response")
            if not isinstance(response, dict):
                continue
            status = response.get("status")
            if not isinstance(status, int) or isinstance(status, bool) or not 200 <= status < 300:
                continue
            entry_id = _text(entry.get("id")).upper()
            match = re.fullmatch(r"REQ-(\d+)", entry_id)
            if not match or entry_id == attack_id:
                continue
            order_number = float(int(match.group(1)))
            if order_number <= before_order or order_number >= after_order:
                continue
            method = _text(request.get("method")).upper()
            url = _text(request.get("url"))
            if method not in WRITE_METHODS or not _same_record_url(attack_url, url):
                continue
            return (
                f"{hid} proof is not clean: recorded request {entry_id} sent by another test "
                "account changed that record between the before and after reads. Repeat with "
                "reads that isolate one account's write; the finding stays unconfirmed."
            )
    return ""


def changed_data_proof_problem(
    case: dict[str, Any],
    hyp: dict[str, Any],
    *,
    root: str | os.PathLike[str] | None = None,
    traffic: list[dict[str, Any]] | None = None,
) -> str:
    """Return the reason a changed-data proof is not clean, or '' when it is clean."""
    hid = str(hyp.get("id", "?"))
    by_id = _evidence_by_id(case)
    recorded: list[dict[str, Any]] = []
    for eid in proof_evidence_ids(hyp):
        item = by_id.get(eid)
        if isinstance(item, dict):
            recorded.append(item)
    if not _is_changed_data_finding(hyp, recorded):
        return ""
    attacks = [
        item
        for item in recorded
        if item.get("recorded") is True and _text(item.get("role")) == "attack"
    ]
    controls = [
        item
        for item in recorded
        if item.get("recorded") is True and _text(item.get("role")) == "control"
    ]
    if not attacks:
        return (
            f"{hid} changes data and needs the recorded write request as attack evidence with "
            "its test account name. Without clean before and after reads the finding stays "
            "unconfirmed and cannot be high or critical."
        )
    traffic_entries = traffic if traffic is not None else _traffic_entries(case, root)
    control_choices: list[dict[str, Any] | None] = list(controls) or [None]
    first_problem = ""
    for attack in attacks:
        for control in control_choices:
            problem = _changed_data_problem(hid, attack, control, recorded, traffic_entries)
            if not problem:
                return ""
            if not first_problem:
                first_problem = problem
    if first_problem and _only_reads(hyp, recorded):
        first_problem += (
            " Only reads were recorded: if nothing was changed, correct the wording that says "
            "stored data was changed, then prove it again."
        )
    return first_problem


def _proof_pair_problem(
    hid: str,
    target: Any,
    attacks: list[dict[str, Any]],
    controls: list[dict[str, Any]],
    *,
    allow_same_answer: bool = False,
) -> str:
    reasons: list[str] = []
    for attack in attacks:
        for control in controls:
            attack_id = _text(attack.get("request_id")).upper()
            control_id = _text(control.get("request_id")).upper()
            if not attack_id or not control_id or attack_id == control_id:
                reasons.append(
                    f"{hid} needs the attack and the control recorded from different requests"
                )
                continue
            attack_exchange = attack.get("exchange")
            control_exchange = control.get("exchange")
            if not _got_answer(attack_exchange) or not _got_answer(control_exchange):
                reasons.append(
                    f"{hid} attack request {attack_id} or control request {control_id} "
                    "has no recorded answer"
                )
                continue
            attack_request = (
                attack_exchange.get("request") if isinstance(attack_exchange, dict) else None
            )
            control_request = (
                control_exchange.get("request") if isinstance(control_exchange, dict) else None
            )
            if not isinstance(attack_request, dict) or not isinstance(control_request, dict):
                reasons.append(
                    f"{hid} attack request {attack_id} or control request {control_id} "
                    "has no recorded request"
                )
                continue
            if not _request_fits_target(target, attack_request) or not _request_fits_target(
                target, control_request
            ):
                reasons.append(
                    f"{hid} attack request {attack_id} or control request {control_id} "
                    f"does not fit the finding target {target!r}. Use the same method and "
                    "path for both" + _control_hint(target)
                )
                continue
            if not _requests_differ(attack_request, control_request):
                reasons.append(
                    f"{hid} attack request {attack_id} and control request {control_id} "
                    "are the same request; they must be different requests" + _control_hint(target)
                )
                continue
            if not _answers_differ(attack_exchange, control_exchange) and not allow_same_answer:
                reasons.append(
                    f"{hid} attack request {attack_id} and control request {control_id} "
                    "got the same answer; the answers must differ. For an access bug where "
                    "both users get the same data, give the owner's request role normal and "
                    "use a request without login as the control."
                )
                continue
            return ""
    return reasons[0] if reasons else ""


def _engine_request_route(request: Any) -> tuple[str, str, str, int, str] | None:
    if not isinstance(request, dict):
        return None
    method = _text(request.get("method")).upper()
    url = _text(request.get("url"))
    if not method or not url:
        return None
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return None
    scheme = parsed.scheme.lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    return (method, scheme, parsed.hostname.lower(), port, path)


def _engine_proof_pair_problem(
    hid: str,
    target: Any,
    attacks: list[dict[str, Any]],
    controls: list[dict[str, Any]],
    traffic_entries: list[dict[str, Any]],
) -> str:
    reasons: list[str] = []
    traffic_by_id = {
        str(entry.get("id", "")).upper(): entry for entry in traffic_entries if entry.get("id")
    }
    for attack in attacks:
        for control in controls:
            if attack.get("kind") != "engine_proof" or control.get("kind") != "engine_proof":
                reasons.append(
                    f"{hid} mixes engine proof evidence with evidence that was not recorded by "
                    "a harness proof run"
                )
                continue
            attack_meta = attack.get("engine_proof")
            control_meta = control.get("engine_proof")
            if not isinstance(attack_meta, dict) or not isinstance(control_meta, dict):
                reasons.append(f"{hid} engine proof evidence is missing its run details")
                continue
            if (
                _text(attack_meta.get("outcome")) != "confirmed"
                or _text(control_meta.get("outcome")) != "confirmed"
            ):
                reasons.append(f"{hid} engine proof evidence is not a confirmed run")
                continue
            script_id = _text(attack_meta.get("script_id"))
            script_hash = _text(attack_meta.get("script_sha256"))
            marker_hash = _text(attack_meta.get("marker_sha256"))
            if (
                not script_id
                or not script_hash
                or not marker_hash
                or script_id != _text(control_meta.get("script_id"))
                or script_hash != _text(control_meta.get("script_sha256"))
                or marker_hash != _text(control_meta.get("marker_sha256"))
            ):
                reasons.append(f"{hid} engine proof attack and control do not share one script run")
                continue
            if (
                attack_meta.get("marker_seen") is not True
                or control_meta.get("marker_seen") is not False
                or _text(attack_meta.get("role")) != "attack"
                or _text(control_meta.get("role")) != "control"
            ):
                reasons.append(f"{hid} engine proof marker results are inconsistent")
                continue
            attack_id = _text(attack.get("request_id")).upper()
            control_id = _text(control.get("request_id")).upper()
            if (
                not attack_id
                or not control_id
                or attack_id == control_id
                or _text(attack_meta.get("request_id")).upper() != attack_id
                or _text(control_meta.get("request_id")).upper() != control_id
            ):
                reasons.append(
                    f"{hid} engine proof needs two different recorded attack and control requests"
                )
                continue
            attack_exchange = attack.get("exchange")
            control_exchange = control.get("exchange")
            if not _got_answer(attack_exchange) or not _got_answer(control_exchange):
                reasons.append(
                    f"{hid} engine proof attack request {attack_id} or control request {control_id} "
                    "has no recorded answer"
                )
                continue
            attack_request = (
                attack_exchange.get("request") if isinstance(attack_exchange, dict) else None
            )
            control_request = (
                control_exchange.get("request") if isinstance(control_exchange, dict) else None
            )
            if not isinstance(attack_request, dict) or not isinstance(control_request, dict):
                reasons.append(f"{hid} engine proof has no recorded request")
                continue
            if not _request_fits_target(target, attack_request) or not _request_fits_target(
                target, control_request
            ):
                reasons.append(
                    f"{hid} engine proof attack request {attack_id} or control request "
                    f"{control_id} does not fit the finding target {target!r}"
                )
                continue
            if not _requests_differ(attack_request, control_request):
                reasons.append(
                    f"{hid} engine proof attack request {attack_id} and control request "
                    f"{control_id} are the same request; they must be different requests"
                )
                continue
            attack_route = _engine_request_route(attack_request)
            control_route = _engine_request_route(control_request)
            if attack_route is None or attack_route != control_route:
                reasons.append(
                    f"{hid} engine proof attack and control did not reach the same route"
                )
                continue
            if traffic_entries:
                problems_for_run = ""
                for request_id, request in (
                    (attack_id, attack_request),
                    (control_id, control_request),
                ):
                    entry = traffic_by_id.get(request_id)
                    if entry is None:
                        problems_for_run = (
                            f"{hid} engine proof request {request_id} is missing from the "
                            "traffic log"
                        )
                        break
                    raw = entry.get("request")
                    logged = raw if isinstance(raw, dict) else {}
                    if _text(logged.get("method")).upper() != _text(
                        request.get("method")
                    ).upper() or _text(logged.get("url")) != _text(request.get("url")):
                        problems_for_run = (
                            f"{hid} engine proof request {request_id} does not match the "
                            "traffic log"
                        )
                        break
                if problems_for_run:
                    reasons.append(problems_for_run)
                    continue
            return ""
    return reasons[0] if reasons else ""


def _engine_verdict(item: dict[str, Any]) -> str:
    return _text(item.get("engine_verdict")).lower()


def _engine_confirmed_evidence(case: dict[str, Any], item: dict[str, Any]) -> bool:
    """True when item is code-decided confirmed evidence backed by a stored engine proof."""
    if item.get("decided_by_code") is not True or _engine_verdict(item) != "confirmed":
        return False
    proof_id = _text(item.get("engine_proof_id"))
    evidence_id = _text(item.get("id"))
    for proof in _list(case.get("engine_proofs")):
        if not isinstance(proof, dict):
            continue
        if _text(proof.get("id")) != proof_id or _text(proof.get("verdict")) != "confirmed":
            continue
        if evidence_id in {_text(eid) for eid in _list(proof.get("evidence_ids"))}:
            return True
    return False


def _engine_pair_confirmed(case: dict[str, Any], recorded: list[dict[str, Any]]) -> bool:
    """True when one confirmed engine proof covers both an attack and a control request here."""
    cited = {_text(item.get("id")): item for item in recorded if isinstance(item, dict)}
    for proof in _list(case.get("engine_proofs")):
        if not isinstance(proof, dict) or _text(proof.get("verdict")) != "confirmed":
            continue
        items = [
            cited.get(_text(eid)) for eid in _list(proof.get("evidence_ids")) if _text(eid) in cited
        ]
        attacks = [
            item
            for item in items
            if isinstance(item, dict)
            and item.get("recorded") is True
            and _text(item.get("role")) == "attack"
            and _engine_confirmed_evidence(case, item)
        ]
        controls = [
            item
            for item in items
            if isinstance(item, dict)
            and item.get("recorded") is True
            and _text(item.get("role")) == "control"
            and _engine_confirmed_evidence(case, item)
        ]
        if attacks and controls:
            return True
    return False


def prove_evidence(case: dict[str, Any]) -> CheckResult:
    by_id = _evidence_by_id(case)
    problems: list[str] = []
    for hyp in _hypotheses(case):
        if _text(hyp.get("status")) != "proven":
            continue
        hid = str(hyp.get("id", "?"))
        if not _has_text(hyp.get("proof")):
            problems.append(f"{hid} has no proof sentence")
        ids = hyp.get("evidence_ids")
        if not isinstance(ids, list) or not ids:
            problems.append(f"{hid} has no evidence_ids")
            continue
        owned = True
        for eid in ids:
            item = by_id.get(str(eid))
            if item is None:
                problems.append(f"{hid} points to missing evidence {eid}")
                owned = False
                continue
            owner = _text(item.get("hypothesis_id"))
            if owner and owner != hid:
                problems.append(f"{hid} cites {eid}, which is linked to {owner}")
                owned = False
            if not _has_text(item.get("summary")):
                problems.append(f"evidence {eid} on {hid} has no summary")
        recorded = [by_id.get(eid, {}) for eid in proof_evidence_ids(hyp)]
        changed_problem = changed_data_proof_problem(case, hyp) if owned else ""
        if changed_problem:
            problems.append(changed_problem)
        engine_items = [item for item in recorded if item.get("decided_by_code") is True]
        engine_confirmed = [item for item in engine_items if _engine_confirmed_evidence(case, item)]
        if engine_items and not engine_confirmed:
            verdicts = ", ".join(
                f"{_text(item.get('id'))} ({_engine_verdict(item) or 'not confirmed'})"
                for item in engine_items
            )
            problems.append(
                f"{hid} cites engine evidence {verdicts}; only a confirmed engine result "
                "can prove a finding"
            )
        if _effective_severity(case, hyp) in ("high", "critical") and owned:
            attacks = [
                item
                for item in recorded
                if item.get("recorded") is True
                and _text(item.get("role")) == "attack"
                and not (
                    item.get("decided_by_code") is True and _engine_verdict(item) != "confirmed"
                )
            ]
            controls = [
                item
                for item in recorded
                if item.get("recorded") is True
                and _text(item.get("role")) == "control"
                and not (
                    item.get("decided_by_code") is True and _engine_verdict(item) != "confirmed"
                )
            ]
            if not (attacks and controls):
                imported = [
                    _text(item.get("request_id")) for item in recorded if item.get("imported")
                ]
                problems.append(
                    f"{hid} is high or critical and needs a recorded attack request and a "
                    "recorded control request (evidence with request_id and role attack/control)"
                    + _control_hint(hyp.get("target"))
                    + (
                        f". {', '.join(imported)} came from an imported file; send it again with "
                        "http_replay and cite the new request"
                        if imported
                        else ""
                    )
                )
            else:
                engine_used = any(
                    item.get("kind") == "engine_proof"
                    and isinstance(item.get("engine_proof"), dict)
                    for item in (*attacks, *controls)
                )
                allow_same_answer = bool(
                    changed_problem == "" and _is_changed_data_finding(hyp, recorded)
                ) or _engine_pair_confirmed(case, recorded)
                if engine_used:
                    problem = _engine_proof_pair_problem(
                        hid,
                        hyp.get("target"),
                        attacks,
                        controls,
                        _traffic_entries(case),
                    )
                else:
                    problem = _proof_pair_problem(
                        hid,
                        hyp.get("target"),
                        attacks,
                        controls,
                        allow_same_answer=allow_same_answer,
                    )
                if problem:
                    problems.append(problem)
    if problems:
        return CheckResult("prove.evidence", False, "; ".join(problems))
    return CheckResult(
        "prove.evidence", True, "Every proven hypothesis has a proof and linked evidence."
    )


def prove_evidence_summary(case: dict[str, Any]) -> CheckResult:
    by_id = _evidence_by_id(case)
    missing: set[str] = set()
    for hyp in _hypotheses(case):
        if _text(hyp.get("status")) != "proven":
            continue
        for eid in _list(hyp.get("evidence_ids")):
            item = by_id.get(str(eid))
            if item is not None and not _has_text(item.get("summary")):
                missing.add(str(eid))
    if missing:
        return CheckResult(
            "prove.evidence_summary",
            False,
            f"Evidence needs a short summary: {', '.join(sorted(missing))}",
        )
    return CheckResult("prove.evidence_summary", True, "Linked evidence has summaries.")


def prove_approval(case: dict[str, Any]) -> CheckResult:
    missing: list[str] = []
    for hyp in _hypotheses(case):
        if _text(hyp.get("status")) == "proven" and _text(hyp.get("risk")) in ("active", "write"):
            hid = str(hyp.get("id", "?"))
            if not _approved(case, hid):
                missing.append(hid)
    if missing:
        return CheckResult(
            "prove.approval",
            False,
            f"Proven active or write tests need recorded approval: {', '.join(missing)}",
        )
    return CheckResult(
        "prove.approval", True, "Proven active and write tests are approved or none exist."
    )


def hyp_has_engine_proof(case: dict[str, Any], hyp: dict[str, Any]) -> bool:
    """True when a linked recorded evidence item says code decided the conclusion."""
    by_id = _evidence_by_id(case)
    for eid in proof_evidence_ids(hyp):
        item = by_id.get(eid)
        if (
            isinstance(item, dict)
            and item.get("decided_by_code") is True
            and item.get("recorded") is True
        ):
            return True
    return False


def needs_verification(case: dict[str, Any], hyp: dict[str, Any]) -> bool:
    """True when a proven high or critical finding still needs a passing second check."""
    if _text(hyp.get("status")) != "proven":
        return False
    if _effective_severity(case, hyp) not in ("high", "critical"):
        return False
    if hyp_has_engine_proof(case, hyp):
        return False
    record = hyp.get("verify")
    record = record if isinstance(record, dict) else {}
    return _text(record.get("outcome")) != "reproduced" or _verify_is_stale(hyp, record)


def _verify_is_stale(hyp: dict[str, Any], record: dict[str, Any]) -> bool:
    """True when the finding now points at another target or entirely different evidence."""
    if "target" not in record:
        return False
    checked = {str(eid) for eid in _list(record.get("evidence_ids"))}
    current = {str(eid) for eid in _list(hyp.get("evidence_ids"))}
    return _text(record.get("target")) != _text(hyp.get("target")) or not (checked & current)


def second_check_problem(
    case: dict[str, Any], hyp: dict[str, Any], fresh: list[dict[str, Any]]
) -> tuple[list[str], str]:
    """Decide from traffic whether a second check really repeated the finding.

    ``fresh`` holds pseudo evidence for requests sent during the check. Returns
    the attack and control request ids, or a reason why the check does not count.
    """
    hid = str(hyp.get("id", "?"))
    answered = [item for item in fresh if _got_answer(item.get("exchange"))]
    if not answered:
        return [], f"{hid}: the check sent no request of its own that got an answer"
    by_id = _evidence_by_id(case)
    recorded = [by_id.get(str(eid), {}) for eid in _list(hyp.get("evidence_ids"))]
    reason = ""
    for attack in answered:
        for control in answered:
            if attack is control:
                continue
            reason = _proof_pair_problem(hid, hyp.get("target"), [attack], [control])
            if not reason:
                return [_text(attack.get("request_id")), _text(control.get("request_id"))], ""
    sent = [_request_parts(item) for item in recorded if item.get("recorded") is True]
    writes = any(method and method not in _READ_METHODS for method, _ in sent)
    if writes or _is_changed_data_finding(hyp, recorded):
        # The checker is read-only, so it cannot repeat the write. Reading the same
        # record again is the most it can do, and the report says so.
        for item in reversed(answered):
            url = _request_parts(item)[1]
            if any(_same_record_url(known, url) for _, known in sent if known):
                return [_text(item.get("request_id"))], ""
        return [], f"{hid}: the check did not read the record that the finding changed"
    return [], reason or f"{hid}: the check sent only one request; it needs attack and control"


def _verify_problems(case: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    for hyp in _hypotheses(case):
        if not needs_verification(case, hyp):
            continue
        severity = _effective_severity(case, hyp)
        hid = str(hyp.get("id", "?"))
        record = hyp.get("verify")
        record = record if isinstance(record, dict) else {}
        current = _text(record.get("outcome")) or "not run"
        if current == "reproduced":
            current = "out of date, the finding changed"
        elif _has_text(record.get("reason")):
            current += f", {_text(record.get('reason'))}"
        problems.append(
            f"{hid} is rated {severity} and needs a fresh blind second check that reproduces it "
            f"(current: {current}). In a coding agent call kaiken_verify for {hid}; on the command "
            f"line run `kaiken verify {hid} --model MODEL`. If the check stays unclear but a "
            "recorded request shows the bug, keep the finding and rate it medium or lower. Mark "
            "it unconfirmed only when you doubt the bug itself"
        )
    return problems


def prove_verify(case: dict[str, Any]) -> CheckResult:
    problems = _verify_problems(case)
    if problems:
        return CheckResult("prove.verify", False, "; ".join(problems))
    return CheckResult(
        "prove.verify",
        True,
        "High and critical findings passed a fresh blind second check or were decided by code.",
    )


def prove_open_leads(case: dict[str, Any]) -> CheckResult:
    open_ids = [
        str(h.get("id", "?")) for h in _hypotheses(case) if _text(h.get("status")) in ("open", "")
    ]
    if open_ids:
        return CheckResult(
            "prove.open_leads",
            False,
            f"Open hypotheses remain: {', '.join(open_ids)}. Mark them proven, not_reproduced, inconclusive or dropped.",
            level="warn",
        )
    unconfirmed_ids = [
        str(h.get("id", "?")) for h in _hypotheses(case) if _text(h.get("status")) == "unconfirmed"
    ]
    if unconfirmed_ids:
        return CheckResult(
            "prove.open_leads",
            False,
            f"Unconfirmed hypotheses remain: {', '.join(unconfirmed_ids)}. Add clean recorded "
            "evidence and prove again, or resolve them as inconclusive or dropped.",
            level="warn",
        )
    return CheckResult("prove.open_leads", True, "No hypotheses are left open.")


# ---- report --------------------------------------------------------------


def report_severity(case: dict[str, Any]) -> CheckResult:
    """High and critical ratings need a stated reason. A warning, never a blocker."""
    report = _dict(case.get("report"))
    reported = _text(report.get("hypothesis_id"))
    problems: list[str] = []
    for hyp in _hypotheses(case):
        if _text(hyp.get("status")) != "proven":
            continue
        hid = str(hyp.get("id") or "")
        own = _text(hyp.get("severity")).lower()
        final = _effective_severity(case, hyp)
        if hid == reported and _text(report.get("severity")):
            stated = _text(report.get("severity")).lower()
            if own and stated and stated != own:
                problems.append(f"{hid} is rated {own} but the report says {stated}")
        reason = _text(report.get("severity_reason")) if hid == reported else ""
        if final in ("critical", "high") and not (_has_text(hyp.get("severity_reason")) or reason):
            problems.append(
                f"{hid} is rated {final} without a reason. Prove it again with severity_reason: "
                "what was proven, and why it is not one level lower"
            )
    if problems:
        return CheckResult("report.severity", False, "; ".join(problems) + ".", level="warn")
    return CheckResult("report.severity", True, "High and critical ratings have a reason.")


def _triage_problems(case: dict[str, Any]) -> list[str]:
    report = _dict(case.get("report"))
    reported_id = _text(report.get("hypothesis_id"))
    problems: list[str] = []
    for hyp in _hypotheses(case):
        if _text(hyp.get("status")) != "proven":
            continue
        hid = str(hyp.get("id") or "?")
        is_reported = bool(reported_id) and hid == reported_id
        missing: list[str] = []
        steps = report.get("steps") if is_reported else hyp.get("steps")
        if not (isinstance(steps, list) and steps and all(_has_text(step) for step in steps)):
            missing.append("steps")
        fix = _text(report.get("fix")) if is_reported else _text(hyp.get("fix"))
        if not fix:
            missing.append("fix")
        verification = (
            _text(report.get("verification")) if is_reported else _text(hyp.get("verification"))
        )
        if not verification:
            missing.append("verification")
        if missing:
            problems.append(f"{hid} is missing {', '.join(missing)}")
    return problems


def _finding_metadata_problems(case: dict[str, Any]) -> list[str]:
    """Validate optional cwe, cvss, file and line fields without weakening old checks."""
    from kaiken.report import normalize_finding_field

    problems: list[str] = []
    objects: list[tuple[str, dict[str, Any]]] = [("report", _dict(case.get("report")))]
    for hyp in _hypotheses(case):
        objects.append((f"{hyp.get('id', 'hypothesis')}", hyp))
    for owner, item in objects:
        for key in ("cvss_score", "cvss_rating"):
            if key in item:
                problems.append(
                    f"{owner}.{key} is computed by Kaiken from cvss; remove it and set cvss instead"
                )
        normalized: dict[str, Any] = {}
        for key in ("cwe", "cvss", "file", "line"):
            if key not in item:
                continue
            try:
                normalized[key] = normalize_finding_field(key, item[key])
            except HarnessError as exc:
                problems.append(f"{owner}.{key}: {exc}")
        if "line" in normalized and not _has_text(normalized.get("file") or item.get("file")):
            problems.append(f"{owner}.line needs {owner}.file")
        if "file" in normalized and _command_root():
            from kaiken.report import validate_location

            try:
                validate_location(_command_root(), normalized["file"], normalized.get("line"))
            except HarnessError as exc:
                problems.append(f"{owner}.file: {exc}")
    return problems


def report_fields(case: dict[str, Any]) -> CheckResult:
    report = _dict(case.get("report"))
    metadata = _finding_metadata_problems(case)
    if metadata:
        return CheckResult("report.fields", False, "; ".join(metadata) + ".")
    problems: list[str] = []
    missing: dict[str, Any] = {}
    if not _has_text(report.get("title")):
        problems.append("title")
        missing["title"] = "..."
    severity = _text(report.get("severity"))
    if severity not in SEVERITIES:
        problems.append(f"severity (one of {', '.join(SEVERITIES)})")
        missing["severity"] = "..."
    for key in ("summary", "impact", "fix", "verification"):
        if not _has_text(report.get(key)):
            problems.append(key)
            missing[key] = "..."
    steps = report.get("steps")
    if not (isinstance(steps, list) and steps and all(_has_text(step) for step in steps)):
        problems.append("steps (a non-empty list)")
        missing["steps"] = ["..."]
    if problems:
        message = "Report is missing: " + ", ".join(problems)
        if len(problems) > 1:
            message += ". Set them all in one call: field report, value " + json.dumps(
                missing, separators=(",", ":")
            )
        return CheckResult("report.fields", False, message)
    texts = [
        str(report.get(key) or "") for key in ("title", "summary", "impact", "fix", "verification")
    ]
    if isinstance(steps, list):
        texts += [str(step) for step in steps]
    root_cause = report.get("root_cause")
    if root_cause:
        texts.append(str(root_cause))
    found = sorted({name for text in texts for name in find_secret_patterns(text)})
    if found:
        return CheckResult(
            "report.fields",
            False,
            "Report text looks like it contains a secret ("
            + ", ".join(found)
            + "). Remove it first.",
        )
    leaks = _secrets_in_findings(case)
    if leaks:
        return CheckResult(
            "report.fields",
            False,
            "; ".join(leaks)
            + ". Prove it again with clean text and evidence, or resolve it as dropped.",
        )
    triage = _triage_problems(case)
    if triage:
        return CheckResult(
            "report.fields",
            False,
            "Every proven finding needs steps, fix and verification: " + "; ".join(triage) + ".",
        )
    return CheckResult("report.fields", True, "Report fields are complete.")


def _secrets_in_findings(case: dict[str, Any]) -> list[str]:
    """Every proven lead is written to the report files, not only the reported one."""
    shown = ("title", "target", "why", "impact", "proof", "fix", "verification", "severity_reason")
    evidence = _evidence_by_id(case)
    problems: list[str] = []
    for hyp in _hypotheses(case):
        if _text(hyp.get("status")) != "proven":
            continue
        texts = [str(hyp.get(key) or "") for key in shown]
        texts += [str(step) for step in _list(hyp.get("steps"))]
        for eid in _list(hyp.get("evidence_ids")):
            item = evidence.get(str(eid), {})
            if item.get("redacted") is True:  # Other evidence is withheld from the files.
                texts += [
                    str(item.get("summary") or ""),
                    str(item.get("reference") or ""),
                    str(item.get("file") or ""),
                    str(item.get("quote") or ""),
                ]
        found = sorted({name for text in texts for name in find_secret_patterns(text)})
        if found:
            problems.append(f"{hyp.get('id')} looks like it contains a secret ({', '.join(found)})")
    return problems


def report_verify(case: dict[str, Any]) -> CheckResult:
    problems = _verify_problems(case)
    if problems:
        return CheckResult("report.verify", False, "; ".join(problems))
    return CheckResult(
        "report.verify",
        True,
        "High and critical findings passed a fresh blind second check or were decided by code.",
    )


def report_hypothesis(case: dict[str, Any]) -> CheckResult:
    report = _dict(case.get("report"))
    hid = _text(report.get("hypothesis_id"))
    if not hid:
        return CheckResult(
            "report.hypothesis", False, "Set report.hypothesis_id to the proven hypothesis id."
        )
    for hyp in _hypotheses(case):
        if str(hyp.get("id")) == hid:
            if _text(hyp.get("status")) != "proven":
                return CheckResult("report.hypothesis", False, f"{hid} is not marked proven.")
            return CheckResult(
                "report.hypothesis", True, f"Report points to proven hypothesis {hid}."
            )
    return CheckResult("report.hypothesis", False, f"report.hypothesis_id {hid!r} does not exist.")


def report_evidence(case: dict[str, Any]) -> CheckResult:
    report = _dict(case.get("report"))
    by_id = _evidence_by_id(case)
    ids = report.get("evidence_ids")
    if not isinstance(ids, list) or not ids:
        return CheckResult(
            "report.evidence",
            False,
            "Set report.evidence_ids to the evidence that proves the finding.",
        )
    problems: list[str] = []
    report_ids = [str(eid) for eid in ids]
    for eid in report_ids:
        item = by_id.get(eid)
        if item is None:
            problems.append(f"{eid} does not exist")
        else:
            if item.get("redacted") is not True:
                problems.append(f"{eid} is not marked redacted")
            found = find_secret_patterns(
                "\n".join(
                    str(item.get(key) or "") for key in ("summary", "reference", "file", "quote")
                )
            )
            if found:
                problems.append(f"{eid} still looks like it contains a secret ({', '.join(found)})")
    hid = _text(report.get("hypothesis_id"))
    hyp = next((h for h in _hypotheses(case) if str(h.get("id")) == hid), None)
    if hyp is not None:
        hyp_ids = [str(eid) for eid in _list(hyp.get("evidence_ids"))]
        extra = [eid for eid in report_ids if eid not in hyp_ids]
        # Evidence recorded after the report stage (for example a retest) is not
        # required in the original report and must not lock the case.
        missing = [
            eid
            for eid in proof_evidence_ids(hyp)
            if eid not in report_ids and not _after_report_stage(by_id.get(eid, {}))
        ]
        if extra:
            problems.append(f"{', '.join(extra)} not linked to {hid}")
        if missing:
            problems.append(f"{', '.join(missing)} on {hid} missing from the report")
    if problems:
        return CheckResult(
            "report.evidence",
            False,
            "Report evidence problem: "
            + "; ".join(problems)
            + ". Link redacted evidence to the reported hypothesis and cite it.",
        )
    return CheckResult("report.evidence", True, "Report evidence is linked and marked redacted.")


def report_private(case: dict[str, Any]) -> CheckResult:
    report = _dict(case.get("report"))
    ok = report.get("private") is True
    return CheckResult(
        "report.private",
        ok,
        "Report is private."
        if ok
        else "Keep report.private true until the owner approves disclosure.",
    )


def _budget_mostly_left(case: dict[str, Any]) -> tuple[bool, str]:
    scope = _dict(case.get("scope"))
    budget = _dict(scope.get("budget"))
    usage = _dict(case.get("usage"))
    max_requests = budget.get("max_requests")
    used = usage.get("http_requests")
    if (
        isinstance(max_requests, (int, float))
        and not isinstance(max_requests, bool)
        and max_requests > 0
    ):
        used_number = used if isinstance(used, (int, float)) and not isinstance(used, bool) else 0
        return (
            used_number * 2 < max_requests,
            f"{int(used_number)} of {int(max_requests)} request(s) used",
        )
    max_minutes = budget.get("max_minutes")
    started = usage.get("started_at")
    if (
        isinstance(max_minutes, (int, float))
        and not isinstance(max_minutes, bool)
        and max_minutes > 0
        and isinstance(started, str)
        and started.strip()
    ):
        try:
            start = datetime.fromisoformat(started.replace("Z", "+00:00"))
        except ValueError:
            return False, ""
        now = datetime.now(start.tzinfo)
        elapsed = (now - start).total_seconds()
        return elapsed < float(max_minutes) * 30.0, (
            f"{int(max(0.0, elapsed // 60))} of {int(max_minutes)} minute(s) used"
        )
    return False, ""


def _leftover_ideas(case: dict[str, Any]) -> list[str]:
    # Items with the same outcome and the same next idea share one line.
    groups: dict[tuple[str, str], list[str]] = {}
    count = 0
    for endpoint in ledger(case):
        status = _text(endpoint.get("status"))
        if status not in ("skipped", "not_reached"):
            continue
        reason = _text(endpoint.get("skip_reason")) or "no reason recorded"
        if reason.startswith("state-changing"):
            idea = (
                "next idea: if a person approves this active or write test, probe it manually "
                "with a recorded request; otherwise keep the skip reason in report.coverage"
            )
        else:
            idea = (
                "next idea: retry with a narrower read-only request, or keep the reason "
                "in report.coverage"
            )
        groups.setdefault((f"skipped ({reason})", idea), []).append(label(endpoint))
        count += 1
        if count >= 8:
            break
    seen: set[tuple[str, str, int]] = set()
    for entry in _traffic_entries(case):
        response = _dict(entry.get("response"))
        response_status = response.get("status")
        if (
            not isinstance(response_status, int)
            or isinstance(response_status, bool)
            or not 400 <= response_status < 500
        ):
            continue
        request = _dict(entry.get("request"))
        method = _text(request.get("method")).upper() or "GET"
        raw_url = _text(request.get("url"))
        path = urlsplit(raw_url).path or "/"
        if "/.kaiken-control-" in path:
            continue  # A control is meant to be refused.
        key = (method, path, response_status)
        if key in seen:
            continue
        seen.add(key)
        if response_status in (401, 403):
            idea = (
                "next idea: retry once with a documented read-only test account or header "
                "from the API docs"
            )
        elif response_status == 405:
            idea = "next idea: try the method the API docs list for this path"
        elif response_status == 429:
            idea = "next idea: retry later at a slower rate within the budget"
        else:
            idea = (
                "next idea: check the required parameter or header in the API docs and retry once"
            )
        groups.setdefault((f"refused (HTTP {response_status})", idea), []).append(
            f"{method} {path}"
        )
        count += 1
        if count >= 16:
            break
    return [f"{', '.join(items)} {what} - {idea}" for (what, idea), items in groups.items()]


def report_unused_budget(case: dict[str, Any]) -> CheckResult:
    mostly_left, used_text = _budget_mostly_left(case)
    if not mostly_left:
        return CheckResult(
            "report.unused_budget", True, "Most of the budget is used or no budget is set."
        )
    ideas = _leftover_ideas(case)
    tail = " Otherwise close with an honest early stop (kaiken close) and say what was not checked."
    if not ideas:
        return CheckResult(
            "report.unused_budget",
            False,
            f"Most of the budget is left ({used_text}). No skipped endpoints or refused requests "
            "are recorded; use the remaining budget for safe read-only checks, or close early "
            "with an honest note." + tail,
            level="warn",
        )
    return CheckResult(
        "report.unused_budget",
        False,
        f"Most of the budget is left ({used_text}). What was refused or skipped: "
        + " | ".join(ideas)
        + "."
        + tail,
        level="warn",
    )


def report_surface(case: dict[str, Any]) -> CheckResult:
    remaining = untested(case)
    surface = _dict(case.get("surface"))
    raw_dropped = surface.get("dropped")
    dropped = (
        raw_dropped if isinstance(raw_dropped, int) and not isinstance(raw_dropped, bool) else 0
    )
    if not remaining:
        total = len(ledger(case))
        not_reached = [ep for ep in ledger(case) if ep.get("status") == "not_reached"]
        if dropped or not_reached:
            notes = [
                f"{len(not_reached)} endpoint(s) not reached: "
                + "; ".join(
                    sorted(
                        {str(ep.get("skip_reason") or "no reason recorded") for ep in not_reached}
                    )
                )
                if not_reached
                else "",
                f"{dropped} not recorded (the endpoint cap dropped them)" if dropped else "",
            ]
            detail = "; ".join(item for item in notes if item)
            return CheckResult(
                "report.surface",
                False,
                f"All {total} recorded endpoints are tested, skipped or not reached, with "
                f"limits: {detail}.",
                level="warn",
            )
        return CheckResult(
            "report.surface",
            True,
            f"All {total} discovered read-only endpoint(s) are tested or skipped."
            if total
            else "No API endpoints were discovered from API docs.",
        )
    listed = ", ".join(label(ep) for ep in remaining[:MAX_LISTED_ENDPOINTS])
    extra = len(remaining) - MAX_LISTED_ENDPOINTS
    more = f", ... and {extra} more" if extra > 0 else ""
    reached = [ep for ep in remaining if ep.get("status") == "reached"]
    reached_note = (
        f" ({len(reached)} answered but were not tested: refused, missing, rate-limited, "
        "failed or fallback answers)"
        if reached
        else ""
    )
    dropped_note = (
        f" Also {dropped} not recorded (the endpoint cap dropped them)." if dropped else ""
    )
    return CheckResult(
        "report.surface",
        False,
        f"{len(remaining)} read-only endpoint(s) from the API docs are untested{reached_note}: "
        f"{listed}{more}. Probe them with surface_sweep (one compact logged batch) or one "
        "read-only http_request each (kaiken_surface shows the list; use a benign concrete "
        "segment in place of {...}), or skip one with a reason via kaiken_surface_skip."
        + dropped_note,
    )


def _recorded_check_ok(check: CheckResult) -> bool:
    return check.ok or check.level == "warn"


def report_recorded(case: dict[str, Any]) -> bool:
    """True when every gate through the report stage passes.

    That includes scope, map, pick and prove, not only the report fields, so a
    final report and the autonomous scan stop rule need the whole case to hold.
    """
    skipped = {
        str(item.get("stage")) for item in _list(case.get("skipped")) if isinstance(item, dict)
    }
    try:
        through_report = stage_ids()[: index_of("report") + 1]
    except HarnessError:
        through_report = ["report"]
    for stage_id in through_report:
        if stage_id in skipped:
            continue
        for gate in stage_by_id(stage_id).get("gates", []):
            checker = CHECKERS.get(gate["id"])
            if checker is None:
                return False
            if not _recorded_check_ok(checker(case)):
                return False
    return True


# ---- fix -----------------------------------------------------------------


def fix_proposal(case: dict[str, Any]) -> CheckResult:
    fix = _dict(case.get("fix"))
    missing = [key for key in ("proposal", "owner") if not _has_text(fix.get(key))]
    if missing:
        return CheckResult(
            "fix.proposal", False, "Set fix.proposal and fix.owner: missing " + ", ".join(missing)
        )
    return CheckResult("fix.proposal", True, "Fix proposal and owner are recorded.")


def fix_approval(case: dict[str, Any]) -> CheckResult:
    fix = _dict(case.get("fix"))
    applied = fix.get("applied", False)
    if not isinstance(applied, bool):
        return CheckResult("fix.approval", False, "fix.applied must be true or false.")
    if applied is True and not _approved(case, "fix"):
        return CheckResult(
            "fix.approval",
            False,
            "A fix is marked applied without a recorded approval. A person must run "
            f"{_approve_command('fix')} in their own terminal. It asks for typed confirmation.",
        )
    return CheckResult(
        "fix.approval", True, "Check fix.applied is true only with recorded approval."
    )


# ---- retest --------------------------------------------------------------


def _retest_bool(retest: dict[str, Any], key: str) -> bool | None:
    value = retest.get(key)
    return value if isinstance(value, bool) else None


def _retest_outcome(retest: dict[str, Any]) -> str:
    return _text(retest.get("outcome")).lower().replace(" ", "_")


def _canonical_retest_outcome(value: Any) -> str:
    text = _text(value).lower().replace(" ", "_")
    return "partly_reproduced" if text == "partially_reproduced" else text


def _retest_run(retest: dict[str, Any]) -> dict[str, Any] | None:
    raw = retest.get("run")
    return raw if isinstance(raw, dict) and raw else None


def _retest_is_fresh_evidence(item: dict[str, Any]) -> bool:
    stage = _text(item.get("stage"))
    if not stage:
        return False
    try:
        return index_of(stage) >= index_of("retest")
    except HarnessError:
        return False


def _retest_run_problem(run: dict[str, Any], by_id: dict[str, dict[str, Any]]) -> str:
    if not _text(run.get("id")):
        return "run record has no id"
    outcome = _canonical_retest_outcome(run.get("outcome"))
    if outcome not in ("reproduced", "partly_reproduced", "not_reproduced", "unclear"):
        return f"run record outcome {run.get('outcome')!r} is not valid"
    ids = run.get("evidence_ids")
    if not isinstance(ids, list) or not ids:
        return "run record has no fresh engine proof evidence"
    for eid in ids:
        item = by_id.get(str(eid))
        if item is None:
            return f"run evidence {eid} is missing from the case"
        if not _text(item.get("kind")).startswith("engine_proof"):
            return f"run evidence {eid} is not engine proof evidence"
        if not _retest_is_fresh_evidence(item):
            return f"run evidence {eid} is not fresh retest stage evidence"
        meta = item.get("engine_proof")
        if not isinstance(meta, dict):
            return f"run evidence {eid} is missing its engine proof details"
        if _canonical_retest_outcome(meta.get("outcome")) != outcome:
            return f"run evidence {eid} outcome contradicts the run record"
        meta_run = _text(meta.get("run_id"))
        if meta_run and meta_run != _text(run.get("id")):
            return f"run evidence {eid} belongs to a different retest run"
    return ""


def _retest_finding_problem(case: dict[str, Any], run: dict[str, Any]) -> str:
    """A retest closes only the finding it was run for."""
    reported = _text(_dict(case.get("report")).get("hypothesis_id"))
    if not reported:
        return ""
    tested = _text(run.get("hypothesis_id"))
    if tested == reported:
        return ""
    return (
        f"the retest run tested {tested or 'no named finding'}, but the report is about "
        f"{reported}. Run the retest again with hypothesis_id {reported}"
    )


def retest_verified_fix(case: dict[str, Any]) -> bool:
    """True when a harness run, not a typed answer, shows the reported finding is fixed."""
    run = _retest_run(_dict(case.get("retest")))
    return (
        run is not None
        and _canonical_retest_outcome(run.get("outcome")) == "not_reproduced"
        and run.get("property_passed") is True
        and not _retest_run_problem(run, _evidence_by_id(case))
        and not _retest_finding_problem(case, run)
    )


def _retest_run_claims_problem(run: dict[str, Any], retest: dict[str, Any]) -> str:
    outcome = _canonical_retest_outcome(run.get("outcome"))
    claimed_outcome = _canonical_retest_outcome(retest.get("outcome"))
    if claimed_outcome and claimed_outcome != outcome:
        return (
            f"Retest outcome {claimed_outcome} contradicts the harness retest run ({outcome}). "
            "Run retest again or use the run result."
        )
    for key in ("poc_passed", "property_passed"):
        if key not in retest or retest.get(key) is None:
            continue
        claimed = retest.get(key)
        from_run = run.get(key)
        if isinstance(claimed, bool) and isinstance(from_run, bool) and claimed != from_run:
            return (
                f"retest.{key} {str(claimed).lower()} contradicts the harness retest run "
                f"({str(from_run).lower()})."
            )
        if isinstance(claimed, bool) and not isinstance(from_run, bool):
            return f"retest.{key} contradicts the harness retest run, which has no answer."
    ids = retest.get("evidence_ids")
    run_ids = {str(eid) for eid in _list(run.get("evidence_ids"))}
    if isinstance(ids, list) and ids and {str(eid) for eid in ids} != run_ids:
        return (
            "retest.evidence_ids must match the evidence recorded by the harness retest run: "
            + ", ".join(sorted(run_ids))
        )
    return ""


def _run_outcome_consistency_problem(outcome: str, poc: bool | None, prop: bool | None) -> str:
    if outcome == "unclear":
        return (
            "The harness retest run is unclear. A crash, missing traffic or failed normal "
            "request is not proof of a fix; fix the run and retest again."
        )
    if poc is None or prop is None:
        return "The harness retest run record is missing poc_passed or property_passed."
    if outcome == "not_reproduced" and not (poc is False and prop is True):
        return (
            "not_reproduced counts only when the old proof of concept fails (poc_passed false) "
            "and the security property passes (property_passed true). A broken payload is not "
            "proof of a fix."
        )
    if outcome == "partly_reproduced" and not (poc is False and prop is False):
        return (
            "partly_reproduced means the old proof of concept failed but the security property "
            "still fails."
        )
    if outcome == "reproduced" and poc is not True:
        return "reproduced requires poc_passed true."
    return ""


def retest_fields(case: dict[str, Any]) -> CheckResult:
    retest = _dict(case.get("retest"))
    by_id = _evidence_by_id(case)
    run = _retest_run(retest)
    if run is not None:
        run_problem = _retest_run_problem(run, by_id) or _retest_finding_problem(case, run)
        if run_problem:
            return CheckResult("retest.fields", False, "Retest run is invalid: " + run_problem)
        outcome = _canonical_retest_outcome(run.get("outcome"))
        if outcome == "unclear":
            return CheckResult(
                "retest.fields",
                False,
                "Retest run outcome is unclear. A crash, missing traffic or failed normal "
                "request is not a result; run retest again.",
            )
        claims = _retest_run_claims_problem(run, retest)
        if claims:
            return CheckResult("retest.fields", False, claims)
        problems = []
        if not _has_text(retest.get("security_property")):
            problems.append("security_property")
        if not _has_text(retest.get("revision")):
            problems.append("revision")
        if not isinstance(run.get("poc_passed"), bool):
            problems.append("run poc_passed (true or false)")
        if not isinstance(run.get("property_passed"), bool):
            problems.append("run property_passed (true or false)")
        if problems:
            return CheckResult("retest.fields", False, "Retest is missing: " + ", ".join(problems))
        return CheckResult(
            "retest.fields",
            True,
            "Retest fields are complete and match the harness retest run.",
        )
    outcome = _retest_outcome(retest)
    if outcome == "not_run":
        problems = []
        if not _has_text(retest.get("reason")):
            problems.append("reason (why the retest was not run)")
        for key in ("poc_passed", "property_passed"):
            if key in retest and retest.get(key) is not None:
                problems.append(f"{key} must be left out for not_run (no true or false answers)")
        ids = retest.get("evidence_ids")
        if ids is not None and not isinstance(ids, list):
            problems.append("evidence_ids must be a list when present")
        elif isinstance(ids, list):
            for eid in ids:
                if str(eid) not in by_id:
                    problems.append(f"missing evidence {eid}")
        if problems:
            return CheckResult(
                "retest.fields", False, "Retest is marked not run but: " + ", ".join(problems)
            )
        return CheckResult("retest.fields", True, "Retest is marked not run with a reason.")
    problems = []
    if not _has_text(retest.get("security_property")):
        problems.append("security_property")
    if not _has_text(retest.get("revision")):
        problems.append("revision")
    valid_outcomes = ", ".join(RETEST_OUTCOMES)
    if outcome not in RETEST_OUTCOMES:
        problems.append(f"outcome (one of {valid_outcomes})")
    if _retest_bool(retest, "poc_passed") is None:
        problems.append("poc_passed (true or false)")
    if _retest_bool(retest, "property_passed") is None:
        problems.append("property_passed (true or false)")
    ids = retest.get("evidence_ids")
    if not isinstance(ids, list) or not ids:
        problems.append("evidence_ids")
    else:
        fresh = False
        for eid in ids:
            item = by_id.get(str(eid))
            if item is None:
                problems.append(f"missing evidence {eid}")
                continue
            stage = _text(item.get("stage"))
            is_fresh = False
            if stage:
                try:
                    is_fresh = index_of(stage) >= index_of("retest")
                except HarnessError:
                    is_fresh = False
            if is_fresh:
                fresh = True
        report = _dict(case.get("report"))
        report_ids = {str(eid) for eid in _list(report.get("evidence_ids"))}
        if report_ids and all(str(eid) in report_ids for eid in ids):
            problems.append(
                "evidence_ids needs fresh evidence recorded for the retest, not only the original report evidence"
            )
        elif not fresh and all(str(eid) in by_id for eid in ids):
            problems.append(
                "evidence_ids needs fresh evidence recorded for the retest in the retest stage, "
                "not a note recorded before the fix"
            )
    if problems:
        return CheckResult("retest.fields", False, "Retest is missing: " + ", ".join(problems))
    return CheckResult("retest.fields", True, "Retest fields are complete.")


def retest_consistency(case: dict[str, Any]) -> CheckResult:
    retest = _dict(case.get("retest"))
    by_id = _evidence_by_id(case)
    run = _retest_run(retest)
    if run is not None:
        run_problem = _retest_run_problem(run, by_id) or _retest_finding_problem(case, run)
        if run_problem:
            return CheckResult("retest.consistency", False, "Retest run is invalid: " + run_problem)
        claims = _retest_run_claims_problem(run, retest)
        if claims:
            return CheckResult("retest.consistency", False, claims)
        outcome = _canonical_retest_outcome(run.get("outcome"))
        problem = _run_outcome_consistency_problem(
            outcome, _retest_bool(run, "poc_passed"), _retest_bool(run, "property_passed")
        )
        if problem:
            return CheckResult("retest.consistency", False, problem)
        return CheckResult(
            "retest.consistency",
            True,
            f"Outcome {outcome} matches the harness retest run results.",
        )
    outcome = _retest_outcome(retest)
    poc = _retest_bool(retest, "poc_passed")
    prop = _retest_bool(retest, "property_passed")
    if outcome == "not_run":
        if poc is not None or prop is not None:
            return CheckResult(
                "retest.consistency",
                False,
                "not_run needs no poc_passed or property_passed answers; remove them.",
            )
        return CheckResult(
            "retest.consistency", True, "Retest marked not run; no test results claimed."
        )
    if outcome == "unclear":
        return CheckResult(
            "retest.consistency",
            False,
            "unclear is not a retest result. Investigate the crash or missing evidence and run retest again.",
        )
    if not outcome or poc is None or prop is None:
        return CheckResult(
            "retest.consistency", False, "Fill the retest outcome and both boolean results first."
        )
    if outcome == "not_reproduced" and not (poc is False and prop is True):
        return CheckResult(
            "retest.consistency",
            False,
            "not_reproduced counts only when the old proof of concept fails (poc_passed false) and the security "
            "property passes (property_passed true). A broken payload is not proof of a fix.",
        )
    if outcome in ("partially_reproduced", "partly_reproduced") and not (
        poc is False and prop is False
    ):
        return CheckResult(
            "retest.consistency",
            False,
            "partially_reproduced means the old proof of concept failed but the security property still fails.",
        )
    if outcome == "reproduced" and poc is not True:
        return CheckResult("retest.consistency", False, "reproduced requires poc_passed true.")
    return CheckResult(
        "retest.consistency", True, f"Outcome {outcome} matches the recorded results."
    )


def retest_weak_property(case: dict[str, Any]) -> CheckResult:
    retest = _dict(case.get("retest"))
    run = _retest_run(retest)
    if run is not None:
        run_problem = _retest_run_problem(run, _evidence_by_id(case)) or _retest_finding_problem(
            case, run
        )
        if run_problem:
            return CheckResult(
                "retest.weak_property", False, "Retest run is invalid: " + run_problem
            )
        outcome = _canonical_retest_outcome(run.get("outcome"))
        if outcome == "unclear":
            return CheckResult(
                "retest.weak_property",
                False,
                "The harness retest run is unclear; no security property result can be claimed.",
            )
        poc = _retest_bool(run, "poc_passed")
        prop = _retest_bool(run, "property_passed")
    else:
        if _retest_outcome(retest) == "not_run":
            return CheckResult(
                "retest.weak_property", True, "Retest was not run; no result claimed."
            )
        poc = _retest_bool(retest, "poc_passed")
        prop = _retest_bool(retest, "property_passed")
    if poc is True and prop is True:
        return CheckResult(
            "retest.weak_property",
            False,
            "The old proof of concept still works while property_passed is true. Recheck the property definition.",
            level="warn",
        )
    return CheckResult(
        "retest.weak_property", True, "The property check does not contradict the PoC result."
    )


# ---- retro ---------------------------------------------------------------


def retro_learned(case: dict[str, Any]) -> CheckResult:
    ok = _has_text(_dict(case.get("retro")).get("learned"))
    return CheckResult(
        "retro.learned",
        ok,
        "Learning note recorded." if ok else "Write what you learned in retro.learned.",
    )


def retro_pattern(case: dict[str, Any]) -> CheckResult:
    ok = _has_text(_dict(case.get("retro")).get("pattern"))
    return CheckResult(
        "retro.pattern",
        ok,
        "Reusable pattern recorded." if ok else "Add a reusable pattern in retro.pattern.",
        level="warn",
    )


CHECKERS: dict[str, Callable[[dict[str, Any]], CheckResult]] = {
    "scope.authorization": scope_authorization,
    "scope.allow": scope_allow,
    "scope.budget": scope_budget,
    "scope.rules": scope_rules,
    "map.assets": map_assets,
    "map.entrypoints": map_entrypoints,
    "map.trust_boundaries": map_trust_boundaries,
    "map.recorded_request": map_recorded_request,
    "pick.hypotheses": pick_hypotheses,
    "pick.complete": pick_complete,
    "pick.approval": pick_approval,
    "pick.recorded_request": pick_recorded_request,
    "prove.proven": prove_proven,
    "prove.evidence": prove_evidence,
    "prove.evidence_summary": prove_evidence_summary,
    "prove.approval": prove_approval,
    "prove.verify": prove_verify,
    "prove.open_leads": prove_open_leads,
    "report.fields": report_fields,
    "report.hypothesis": report_hypothesis,
    "report.verify": report_verify,
    "report.evidence": report_evidence,
    "report.private": report_private,
    "report.surface": report_surface,
    "report.severity": report_severity,
    "report.unused_budget": report_unused_budget,
    "fix.proposal": fix_proposal,
    "fix.approval": fix_approval,
    "retest.fields": retest_fields,
    "retest.consistency": retest_consistency,
    "retest.weak_property": retest_weak_property,
    "retro.learned": retro_learned,
    "retro.pattern": retro_pattern,
}


def evaluate_stage(
    case: dict[str, Any], *, root: str | os.PathLike[str] | None = None
) -> GateResult:
    token = _APPROVE_ROOT.set(str(root) if root else None)
    try:
        stage = stage_by_id(str(case.get("stage", "scope")))
        result = GateResult(stage=stage["id"])
        for gate in stage.get("gates", []):
            gate_id = gate["id"]
            checker = CHECKERS.get(gate_id)
            if checker is None:
                raise HarnessError(f"playbook names gate {gate_id!r} but no checker exists")
            result.checks.append(checker(case))
        return result
    finally:
        _APPROVE_ROOT.reset(token)
