"""Autonomous scan setup for `gotiq scan`.

A scan is a normal Gotiq case with its scope, budget and rules filled from the
command line before the own loop starts. The agent still has to pass the gates
and prove findings with evidence.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from gotiq.errors import HarnessError
from gotiq.playbook import validate_approach
from gotiq.service import Harness

SCAN_MODES: dict[str, tuple[int, int, int]] = {
    # mode: (max_turns, max_requests, max_minutes)
    "quick": (40, 100, 15),
    "standard": (120, 300, 60),
    "deep": (300, 800, 240),
}
MAX_TARGETS = 50
_HOST_RE = re.compile(
    r"^(?:(?:localhost)|(?:\d{1,3}\.){3}\d{1,3}|[a-z0-9-]+(?:\.[a-z0-9-]+)+)(?::\d{1,5})?$",
    re.IGNORECASE,
)
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$")
# Headers an operator must never pin this way: hop-by-hop headers and framing
# headers the HTTP client controls.
_FORBIDDEN_HEADER_NAMES = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
    }
)


def resolve_header_env(
    pairs: list[str] | None, environ: dict[str, str] | None = None
) -> tuple[dict[str, str], frozenset[str]]:
    """Parse repeatable HEADER=ENV_VAR pairs into default headers and secret names.

    Values come from the environment at scan start and never appear in an error, so
    a malformed pair, a bad header name, a forbidden header, a duplicate, or a
    missing or empty env var is reported by name only.
    """
    env = environ if environ is not None else dict(os.environ)
    headers: dict[str, str] = {}
    secret_names: set[str] = set()
    seen: set[str] = set()
    for raw in pairs or []:
        text = (raw or "").strip()
        name, sep, env_var = text.partition("=")
        name = name.strip()
        env_var = env_var.strip()
        if not sep or not name or not env_var:
            raise HarnessError(f"--header-env must be HEADER=ENV_VAR, got {raw!r}")
        if not _HEADER_NAME_RE.fullmatch(name):
            raise HarnessError(f"invalid header name in --header-env: {name!r}")
        lower = name.lower()
        if lower in _FORBIDDEN_HEADER_NAMES:
            raise HarnessError(f"header {name!r} cannot be set with --header-env")
        if lower in seen:
            raise HarnessError(f"duplicate header in --header-env: {name!r}")
        if env_var not in env:
            raise HarnessError(f"environment variable {env_var} for header {name} is not set")
        value = env[env_var]
        if not value:
            raise HarnessError(f"environment variable {env_var} for header {name} is empty")
        headers[name] = value
        secret_names.add(lower)
        seen.add(lower)
    return headers, frozenset(secret_names)


@dataclass
class ScanPlan:
    targets: list[str]
    allow: list[str]
    deny: list[str]
    rules: list[str]
    title: str
    authorized_by: str
    authorization: str
    allow_active: bool
    allow_write: bool
    scan_mode: str
    approach: str
    max_turns: int
    max_requests: int
    max_minutes: int
    instruction: str
    workspace_write: bool = False
    sandbox_enabled: bool = True
    min_interval_ms: int = 0
    extra_task: str = ""
    auth_header_names: list[str] = field(default_factory=list)
    allow_shell_network: bool = False


def _is_url(value: str) -> bool:
    return value.startswith(("http://", "https://"))


def _normalize_target(raw: str) -> str:
    text = raw.strip()
    if not text:
        return ""
    if _is_url(text):
        parsed = urlsplit(text)
        if not parsed.hostname:
            raise HarnessError(f"invalid target URL: {raw!r}")
        return text
    if "://" in text:
        raise HarnessError(f"unsupported target scheme: {raw!r}. Use http(s) URL or a local path.")
    if _HOST_RE.fullmatch(text):
        lower = text.lower()
        local = (
            lower.startswith("localhost") or lower.startswith("127.") or lower.startswith("0.0.0.0")
        )
        if local:
            scheme = "http"
        elif ":" in text:
            port = lower.rsplit(":", 1)[1]
            scheme = "http" if port in {"80", "3000", "5000", "8000", "8080", "8888"} else "https"
        else:
            scheme = "https"
        return f"{scheme}://{text}"
    if not Path(text).expanduser().exists():
        raise HarnessError(
            f"invalid target {raw!r}: not an http(s) URL, a host or host:port, or an "
            "existing local path. Use a URL such as http://127.0.0.1:3000 or host:port, "
            "or check the spelling."
        )
    return text


def load_targets(targets: list[str] | None, target_lists: list[str] | None) -> list[str]:
    raw: list[str] = list(targets or [])
    for list_path in target_lists or []:
        path = Path(list_path)
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise HarnessError(f"could not read target list {list_path}: {exc}") from None
        for line in lines:
            item = line.strip()
            if item and not item.startswith("#"):
                raw.append(item)
    normalized: list[str] = []
    for item in raw:
        value = _normalize_target(item)
        if value and value not in normalized:
            normalized.append(value)
    if not normalized:
        raise HarnessError("at least one --target or --target-list entry is required")
    if len(normalized) > MAX_TARGETS:
        raise HarnessError(f"too many targets (limit {MAX_TARGETS})")
    return normalized


def _scope_entry_for_target(target: str) -> str:
    if not _is_url(target):
        return target
    parsed = urlsplit(target)
    path = parsed.path or "/"
    prefix = "" if path in ("", "/") else path.rstrip("/")
    return urlunsplit((parsed.scheme, parsed.netloc, prefix, "", ""))


def _default_rules(allow_active: bool, allow_write: bool) -> list[str]:
    rules = [
        "Stay inside the recorded scope, budget and rules of engagement.",
        "Do not delete or corrupt target data or cause a denial of service.",
    ]
    if allow_write:
        rules.append(
            "Write-class HTTP requests and active tests are approved for this scan. "
            "Avoid destructive changes."
        )
    elif allow_active:
        rules.append(
            "Active tests are approved for this scan. Do not make write requests or change data."
        )
    else:
        rules.append("Use read-only tests only. Stop if a test needs active or write approval.")
    return rules


def build_scan_plan(
    *,
    targets: list[str] | None = None,
    target_lists: list[str] | None = None,
    extra_allow: list[str] | None = None,
    deny: list[str] | None = None,
    rules: list[str] | None = None,
    name: str = "",
    authorized_by: str = "",
    authorization: str = "",
    allow_active: bool = False,
    allow_write: bool = False,
    allow_shell_network: bool = False,
    scan_mode: str = "standard",
    approach: str = "hybrid",
    max_turns: int | None = None,
    max_requests: int | None = None,
    max_minutes: int | None = None,
    instruction: str = "",
    workspace_write: bool = False,
    sandbox_enabled: bool = True,
    min_interval_ms: int = 0,
    extra_task: str = "",
    auth_header_names: list[str] | None = None,
) -> ScanPlan:
    mode = (scan_mode or "standard").strip().lower()
    if mode not in SCAN_MODES:
        raise HarnessError(f"scan mode must be one of: {', '.join(SCAN_MODES)}")
    chosen_approach = validate_approach(approach)
    by = (authorized_by or "").strip()
    if not by:
        raise HarnessError(
            "--authorized-by is required: name the person who authorised this scan and its scope"
        )
    if not isinstance(workspace_write, bool) or not isinstance(sandbox_enabled, bool):
        raise HarnessError("workspace_write and sandbox_enabled must be true or false")
    normalized = load_targets(targets, target_lists)
    allow: list[str] = []
    for target in normalized:
        entry = _scope_entry_for_target(target)
        if entry and entry not in allow:
            allow.append(entry)
    for item in extra_allow or []:
        text = str(item).strip()
        if text and _is_url(text):
            text = _scope_entry_for_target(text)
        if text and text not in allow:
            allow.append(text)
    deny_list: list[str] = []
    for item in deny or []:
        text = str(item).strip()
        if text and text not in deny_list:
            deny_list.append(text)
    from gotiq.scope import parse_deny_rules

    parse_deny_rules(deny_list)
    rule_list = _default_rules(allow_active, allow_write)
    for item in rules or []:
        text = str(item).strip()
        if text and text not in rule_list:
            rule_list.append(text)
    turn_cap = max_turns if max_turns is not None else SCAN_MODES[mode][0]
    req_cap = max_requests if max_requests is not None else SCAN_MODES[mode][1]
    min_cap = max_minutes if max_minutes is not None else SCAN_MODES[mode][2]
    if not 1 <= int(turn_cap) <= 1000:
        raise HarnessError("max_turns must be between 1 and 1000")
    if not 1 <= int(req_cap) <= 10_000:
        raise HarnessError("max_requests must be between 1 and 10000")
    if not 1 <= int(min_cap) <= 1440:
        raise HarnessError("max_minutes must be between 1 and 1440")
    if not 0 <= int(min_interval_ms) <= 10000:
        raise HarnessError("min_interval_ms must be between 0 and 10000")
    title = (name or f"Scan: {normalized[0]}").strip()[:100]
    auth_text = (
        authorization.strip()
        if authorization and authorization.strip()
        else f"Authorised by {by} for an automated security scan"
    )
    return ScanPlan(
        targets=normalized,
        allow=allow,
        deny=deny_list,
        rules=rule_list,
        title=title,
        authorized_by=by,
        authorization=auth_text,
        allow_active=bool(allow_active),
        allow_write=bool(allow_write),
        allow_shell_network=bool(allow_shell_network),
        scan_mode=mode,
        approach=chosen_approach,
        max_turns=int(turn_cap),
        max_requests=int(req_cap),
        max_minutes=int(min_cap),
        instruction=instruction.strip(),
        workspace_write=workspace_write,
        sandbox_enabled=sandbox_enabled,
        min_interval_ms=int(min_interval_ms),
        extra_task=extra_task.strip(),
        auth_header_names=[str(n) for n in (auth_header_names or [])],
    )


APPROACH_TASK_LINES: dict[str, str] = {
    "hybrid": (
        "Approach: hybrid. Use compact tools such as js_routes and surface_sweep to map cheaply, then apply expert reasoning and "
        "chaining to the interesting results. Keep both streams in the case."
    ),
    "tool": (
        "Approach: tool-first. Let the deterministic tools drive: js_routes, surface_sweep, "
        "http_diff, http_replay, http_history and the OOB listener in compact "
        "batches. Replay only the request IDs whose compact result suggests sensitive data or "
        "unusual behavior, and keep reasoning concise. Proof, coverage and gates still apply."
    ),
    "chain": (
        "Approach: prompt-chaining. Reason from evidence like a senior tester: load "
        "exploit-chaining and the bug-class packs that fit, build explicit multi-step chains "
        "from small observations (js_routes shows which calls the front end makes), and test "
        "one link at a time with request IDs. Use the tools "
        "to confirm each link. Keep each broken boundary as its own finding. Proof, coverage "
        "and gates still apply."
    ),
}


def plan_task(plan: ScanPlan) -> str:
    lines = [
        f"Autonomous security scan ({plan.scan_mode}).",
        "Targets: " + ", ".join(plan.targets),
        {
            "quick": "Quick scan: focus on the highest-signal entry points and obvious exploit paths.",
            "standard": (
                "Standard scan: map the main attack surface, test the strongest leads and prove "
                "what you can."
            ),
            "deep": (
                "Deep scan: map broadly, test many leads, chain findings where useful and record "
                "coverage limits."
            ),
        }[plan.scan_mode],
        APPROACH_TASK_LINES[plan.approach],
    ]
    if plan.approach == "chain":
        lines.append(
            "In chain mode, start with load_skill for exploit-chaining and expert-methodology, "
            "then load the matching bug-class pack before probing. State the chain links and "
            "test each unproven link with the smallest request."
        )
    elif plan.approach == "tool":
        lines.append(
            "In tool-first mode, start with load_skill for api-surface-testing and "
            "scan-strategies when they fit. Prefer one compact tool batch over a long series of "
            "single requests and replays."
        )
    if plan.instruction:
        lines.append(f"Instruction from the operator: {plan.instruction}")
    if plan.extra_task:
        lines.append(plan.extra_task)
    if plan.auth_header_names:
        lines.append(
            "The operator attached authentication header(s) to your in-scope requests "
            "automatically: " + ", ".join(plan.auth_header_names) + ". The values are secret: "
            "you never see them and must not try to print, log, guess or exfiltrate them. They "
            "are sent only on in-scope requests, so use them to test authenticated surface."
        )
    lines.append(
        "Before you pick leads, call load_skill for the packs that fit the target and the bug "
        "classes you plan to probe. Start a broad target with expert-methodology, use "
        "recon-and-attack-surface when mapping a web or API target, api-surface-testing after "
        "reading API docs, and the matching vulnerability pack when you plan a probe. The first "
        "message lists every pack. Load only a few relevant packs, not all of them, to save "
        "tokens."
    )
    lines.append(
        "If a target returns a near-empty HTML shell (a single-page app), do not stop "
        "there. Fetch the same-origin script and asset URLs it references with "
        "http_request and read them for routes and backend endpoints. Use the "
        "scope-checked browser (snapshot and evaluate) to render client-side routes. "
        "Try likely read-only public routes such as login, register and password reset "
        "as GET requests before you resolve a lead or close. Disabling the sandbox does "
        "not disable this: http_request and the browser stay available. Stay read-only "
        "and in scope."
    )
    lines.append(
        "If a response links API docs (an OpenAPI or Swagger spec, or a docs field or "
        "URL), fetch and read them with http_request for the real endpoints, parameters "
        "and headers before you close. Do not close a target as empty without reading "
        "any docs it advertises."
    )
    lines.append(
        "After you fetch API docs, call gotiq_surface for the ledger and then surface_sweep. "
        "surface_sweep probes the untested read-only endpoints in one call with a benign literal "
        "in place of templated {param} values, logs each request and returns one compact line "
        "per endpoint with status, size, record count and sensitive field names (never values). "
        "Fetch /robots.txt and /sitemap.xml early when they are in scope too; their paths are "
        "tracked the same way. Use http_replay on a returned request id to read a suspect body, "
        "or http_request for a manual probe. Never probe a GET path that clearly changes state, "
        "such as a database reset; the obvious ones are already skipped for you. Use "
        "gotiq_surface_skip with an honest reason only when an endpoint cannot be tested safely. "
        "The report gate blocks until every endpoint is tested or skipped."
    )
    lines.append(
        "After you probe the surface, review every tested endpoint that returned HTTP 2xx. If "
        "it exposes user account data (usernames, emails, user ids, roles or admin flags) or "
        "other private records without authentication, add and prove its own hypothesis for that "
        "endpoint. A sweep line that lists sensitive field names is a hint: replay the request "
        "id to confirm and redact, then record the finding. A tested endpoint that returned "
        "sensitive data with no hypothesis is an unrecorded finding, not coverage."
    )
    lines.append(
        "Use compact deterministic tools instead of eyeballing pages. http_diff compares two "
        "recorded requests sent with different sessions, identities or roles and reports status "
        "changes, body changes and changed JSON fields. Each tool's result is a lead until you "
        "record a hypothesis, the evidence and a written proof that names the observed effect and "
        "the request IDs."
    )
    lines.append(
        "Enumerate the read-only endpoints and leads you discover, and add one hypothesis "
        "per distinct plausible issue (up to three per playbook) with its own severity. Test "
        "all of them: prove every finding that holds up with evidence, and resolve the weak "
        "ones honestly. Do not stop after the first finding. The report covers the strongest "
        "finding in full, and every other proven hypothesis is included automatically with "
        "its own severity, proof and evidence, so prove them all before you write the report."
    )
    lines.append(
        "Keep one distinct issue per hypothesis. Do not bundle separate endpoints or bug "
        "classes (for example unauthenticated user or object exposure and cross-user order or "
        "object access) into a single lead. Every issue you claim as proven needs its own "
        "hypothesis, its own proof sentence, and its own redacted evidence from the request or "
        "requests that show it. If you probe several endpoints and find more than one issue, "
        "record evidence for each distinct issue, up to three proven hypotheses, and resolve or "
        "note the rest honestly. Different endpoints that expose different data sets are "
        "separate findings, even when they share a root cause such as missing authorization; a "
        "credential dump, a user directory and an inventory listing each need their own "
        "hypothesis and proof. Do not leave an issue you observed unevidenced or folded into "
        "another lead."
    )
    lines.append(
        "For access-control leads, probe the identity itself, not just its absence. When an "
        "endpoint trusts a caller-controlled identity, id, role or header (for example a "
        "documented X-User identity or an X-Admin or role flag), send read-only requests with "
        "at least two distinct plausible values: the documented valid or benign value, another "
        "user's identity, and the privileged or truthy value the docs advertise when there is "
        "one. A 401 or 403 from an absent or invalid credential does not rule out the lead: it "
        "does not show whether a client-supplied header is trusted or whether another user's id "
        "is readable. Supplying documented header or parameter values with GET is still "
        "read-only and allowed when authorisation covers access-control testing. Never send "
        "write verbs or change state, and stay in scope. Resolve an access-control lead as weak "
        "only after these read-only variations genuinely fail."
    )
    lines.append(
        "A URL, fetch, proxy, webhook, callback or link parameter is a read-only SSRF lead. "
        "Point one such parameter at a single in-scope or loopback target URL with GET through "
        "the handler and check whether it fetches internal paths or returns data it should not. "
        "Never send traffic to an out-of-scope host, never use write verbs, and note the lead if "
        "you skip it. For blind SSRF, XSS, XXE or command-injection leads, use oob_start, then "
        "oob_new_url, put that unique callback URL in the parameter or payload, and call "
        "oob_poll. A callback that carries your issued token is strong evidence; no callback "
        "does not prove the input is safe. The target must be able to reach the advertised URL."
    )
    lines.append(
        "When you prove a lead, include concise steps to reproduce, a fix and a verification "
        "with it, so every reported finding is triage-ready, not only the primary one."
    )
    lines.append(
        "Record what you covered in report.coverage: the endpoints and bug classes you tested, "
        "the areas you skipped, and why. Be explicit that no finding in an area is not a clean "
        "bill of health."
    )
    lines.append(
        "Work through the Gotiq stages: map the system, pick leads, prove them with real "
        "evidence, then write and record the report. Resolve leads that do not hold up "
        "honestly and record coverage limits. Do not stop before the report is recorded "
        "unless you are blocked by a user-only decision."
    )
    lines.append(
        "Once the report is recorded or the case is closed, stop and give the final summary. "
        "Fix and retest are optional stages: do not enter them on this scan unless the "
        "operator instruction above explicitly asks for a fix or a retest."
    )
    return "\n".join(lines)


def create_scan_case(harness: Harness, plan: ScanPlan) -> tuple[Harness, dict]:
    """Create a fresh bounty/pro case and prefill the user-owned scope and approvals."""
    if harness.is_initialized():
        case = harness.new_case(title=plan.title, track="bounty", mode="pro")
    else:
        case = harness.init(name=plan.title, track="bounty", mode="pro")
    scoped = harness.for_case(str(case["id"]))
    scoped.set_field("scope.authorization", plan.authorization)
    scoped.set_field("scope.allow", json.dumps(plan.allow, ensure_ascii=False))
    if plan.deny:
        scoped.set_field("scope.deny", json.dumps(plan.deny, ensure_ascii=False))
    scoped.set_field(
        "scope.budget",
        json.dumps(
            {"max_requests": plan.max_requests, "max_minutes": plan.max_minutes},
            ensure_ascii=False,
        ),
    )
    scoped.set_field("scope.rules", json.dumps(plan.rules, ensure_ascii=False))
    if plan.allow_shell_network:
        scoped.approve(
            "shell-network",
            "Scan launched with --allow-shell-network by the authorising person",
            approved_by=plan.authorized_by,
            method="scan-flag",
        )
    if plan.allow_write:
        scoped.approve(
            "write-tests",
            "Scan launched with --allow-write by the authorising person",
            approved_by=plan.authorized_by,
            method="scan-flag",
        )
        scoped.approve(
            "http-write",
            "Scan launched with --allow-write by the authorising person",
            approved_by=plan.authorized_by,
            method="scan-flag",
        )
    elif plan.allow_active:
        scoped.approve(
            "active-tests",
            "Scan launched with --allow-active by the authorising person",
            approved_by=plan.authorized_by,
            method="scan-flag",
        )
    # Start the time-budget clock now so a budgeted scan is resumable even if it
    # is interrupted before its first HTTP request (which is what otherwise sets it).
    scoped.start_time_budget_clock()
    return scoped, scoped.case()


def severity_level(severity: str) -> int:
    return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}.get(
        (severity or "").lower(), 0
    )


def has_findings(case: dict, fail_on: str = "info") -> bool:
    from gotiq.report import findings

    threshold = severity_level(fail_on)
    for item in findings(case):
        if severity_level(str(item.get("severity", "info"))) >= threshold:
            return True
    return False
