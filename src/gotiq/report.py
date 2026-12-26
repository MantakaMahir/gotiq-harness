"""Render a case as a Markdown report a developer can act on.

Every export format uses the same finding data, the same draft flag and the same
secret masking. Findings are ordered worst first and the report is rated by its
worst finding.
"""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from gotiq import __version__
from gotiq.errors import HarnessError
from gotiq.gates import SEVERITIES, hypothesis_fingerprint, report_recorded
from gotiq.redact import MASKED_BY, mask_exchange_snapshot
from gotiq.secretscan import mask_secret_matches
from gotiq.store import duration_seconds, now_iso
from gotiq.surface import ledger, summarize

SCHEMA_VERSION = "1.0"
_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_CSV_FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")
AGENT_STATEMENT_LABEL = "agent statement, not verified by Gotiq"
RECORDED_AGENT_LABEL = "recorded by Gotiq, conclusion by the agent"
RECORDED_CODE_LABEL = "recorded by Gotiq, conclusion by code"


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _report_gate_passed(case: dict[str, Any]) -> bool:
    return report_recorded(case)


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _evidence(case: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(item.get("id")): item
        for item in case.get("evidence", [])
        if isinstance(item, dict) and item.get("id")
    }


def _bullets(items: Any, empty: str = "Not recorded.") -> str:
    if not isinstance(items, list) or not items:
        return empty
    out: list[str] = []
    for item in items:
        if isinstance(item, dict):
            out.append("- " + "; ".join(f"{k}: {v}" for k, v in item.items()))
        else:
            out.append("- " + str(item))
    return "\n".join(out)


def _count(value: Any) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "not recorded"
    return str(int(value))


def _mask(text: str) -> str:
    return mask_secret_matches(text)[0]


def _severity_of(value: Any) -> str:
    text = value.strip().lower() if isinstance(value, str) else ""
    return text if text in SEVERITIES else ""


def _worst_severity(items: list[dict[str, Any]], fallback: str = "") -> str:
    severities = [str(item.get("severity", "")) for item in items if item.get("severity")]
    severities = [s for s in severities if s in SEVERITIES]
    if not severities:
        return fallback if fallback in SEVERITIES else "not set"
    return max(severities, key=lambda s: _SEVERITY_ORDER.get(s, 0))


def _surface_lines(case: dict[str, Any]) -> list[str]:
    """Compact API coverage section. Empty when no API docs were found."""
    summary = summarize(case)
    if not summary["total"] and not summary.get("dropped"):
        return []
    lines = [
        "## API surface coverage",
        "",
        (
            "Read-only endpoints found in the target's API docs. Tested means a valid 2xx "
            "answer (JSON when the spec expects JSON), not that the endpoint is safe."
        ),
        "",
        f"- Tested: {summary['tested']}",
    ]
    if summary.get("reached", 0):
        lines.append(f"- Reached, not tested: {summary['reached']}")
    if summary.get("not_reached", 0):
        lines.append(f"- Not reached, budget spent: {summary['not_reached']}")
    lines += [
        f"- Skipped: {summary['skipped']}",
        f"- Untested: {summary['untested']}",
    ]
    if summary.get("auto_skipped", 0):
        lines.append(f"- Skipped automatically (state-changing): {summary['auto_skipped']}")
    dropped = summary.get("dropped", 0)
    if dropped:
        lines.append(f"- {dropped} not recorded (the endpoint cap dropped them)")
    for ep in ledger(case):
        if ep.get("status") in ("skipped", "not_reached"):
            lines.append(
                f"- {ep.get('status', 'skipped').replace('_', ' ').capitalize()} "
                f"`{ep.get('method')} {ep.get('path')}`: "
                f"{_text(ep.get('skip_reason')) or 'no reason recorded'}"
            )
        elif ep.get("status") == "reached":
            lines.append(
                f"- Reached `{ep.get('method')} {ep.get('path')}` "
                f"({ep.get('status_class') or 'unknown'}, not tested)"
            )
    return [*lines, ""]


def _closed_without_finding(case: dict[str, Any]) -> bool:
    if str(case.get("status", "")) != "closed":
        return False
    hyps = case.get("hypotheses")
    hyps = hyps if isinstance(hyps, list) else []
    return not any(isinstance(h, dict) and h.get("status") == "proven" for h in hyps)


def _render_closed_report(case: dict[str, Any]) -> str:
    """Honest outcome report for a closed case that proved no finding.

    The proof template would read "Not recorded" in every section, which is
    useless. This records what the run established: how it closed, each
    hypothesis and its resolution, coverage limits, scope and effort spent.
    """
    report = _as_dict(case.get("report"))
    target = _as_dict(case.get("target"))
    scope = _as_dict(case.get("scope"))
    usage = _as_dict(case.get("usage"))
    title = _text(report.get("title")) or _text(case.get("title")) or "Untitled security case"

    lines: list[str] = [
        f"# {title}",
        "",
        (
            "> **Closed with no finding proven.** This is an honest outcome report, "
            "not a vulnerability report and not a clean bill of health. Absence of a "
            "proven finding is not proof that the target is safe."
        ),
        "",
        f"- **Case:** {case.get('id', '')}",
        f"- **Status:** {case.get('status', '')} ({case.get('stage', '')})",
        f"- **Track:** {case.get('track', '')}",
        f"- **Target:** {target.get('name', '')} {target.get('kind', '')}".rstrip(),
        f"- **Gotiq version:** {__version__}",
    ]
    if target.get("url"):
        lines.append(f"- **URL:** {target['url']}")
    if case.get("updated_at"):
        lines.append(f"- **Date:** {case['updated_at']}")
    lines.append(f"- **Schema version:** {SCHEMA_VERSION}")
    lines.append("")

    lines += ["## Why it closed", "", _text(case.get("close_reason")) or "Not recorded.", ""]

    lines += ["## Hypotheses and resolutions"]
    raw_hyps = case.get("hypotheses")
    hyps: list[Any] = raw_hyps if isinstance(raw_hyps, list) else []
    recorded = False
    for hyp in hyps:
        if not isinstance(hyp, dict):
            continue
        recorded = True
        bug = _text(hyp.get("bug_class"))
        suffix = f" ({bug})" if bug else ""
        lines.append(
            f"- **{hyp.get('id', '?')}** [{hyp.get('status', 'open')}] "
            f"{_text(hyp.get('title'))}{suffix}".rstrip()
        )
        detail = _text(hyp.get("proof")) or _text(hyp.get("note"))
        if detail:
            lines.append(f"  - {detail}")
    if not recorded:
        lines.append("None recorded.")
    lines.append("")

    lines += [
        "## Coverage",
        "",
        (
            "Only the hypotheses above were examined. See the close reason for what "
            "was not checked. This run did not look beyond what is listed here."
        ),
        "",
    ]

    lines += _surface_lines(case)

    lines += ["## Effort and scope", ""]
    lines.append(f"- HTTP requests: {_count(usage.get('http_requests'))}")
    lines.append(f"- Model turns: {_count(usage.get('turns'))}")
    seconds = duration_seconds(_text(usage.get("started_at")), _text(case.get("closed_at")))
    lines.append(f"- Time: {f'{seconds} seconds' if seconds is not None else 'not recorded'}")
    allow = scope.get("allow") if isinstance(scope.get("allow"), list) else []
    lines.append(f"- In scope: {', '.join(str(x) for x in allow) if allow else 'not recorded'}")
    deny = scope.get("deny") if isinstance(scope.get("deny"), list) else []
    if deny:
        lines.append(f"- Out of scope: {', '.join(str(x) for x in deny)}")
    lines.append(f"- Authorisation: {_text(scope.get('authorization')) or 'not recorded'}")
    lines.append("")

    lines += _approval_lines(case)

    lines += [
        "---",
        "",
        "Generated by Gotiq. Keep this report private until disclosure is approved.",
        "",
    ]
    return _mask("\n".join(lines))


APPROVAL_METHODS = {
    "terminal": "confirmed at a terminal",
    "scan-flag": "given by a scan command flag",
    "lab": "recorded by the agent in lab mode, NOT verified by a person",
    "api": "recorded through the Python API",
}


def _approval_lines(case: dict[str, Any]) -> list[str]:
    """List approvals and how each one was given, so a reader can judge them."""
    raw = case.get("approvals")
    approvals = [a for a in raw if isinstance(a, dict)] if isinstance(raw, list) else []
    if not approvals:
        return []
    raw_hyps = case.get("hypotheses")
    hyps = raw_hyps if isinstance(raw_hyps, list) else []
    current = {str(h.get("id")): hypothesis_fingerprint(h) for h in hyps if isinstance(h, dict)}
    lines = ["## Approvals", ""]
    for item in approvals:
        wanted = _text(item.get("scope"))
        how = APPROVAL_METHODS.get(_text(item.get("method")), "method not recorded")
        stale = wanted in current and item.get("hypothesis_fingerprint") != current[wanted]
        lines.append(
            f"- **{wanted}** by {_text(item.get('approved_by')) or 'unknown'} on "
            f"{_text(item.get('created_at')) or 'unknown date'} ({how})"
            + (". No longer valid: the hypothesis changed afterwards" if stale else "")
        )
    return [*lines, ""]


def _recorded_statement(item: dict[str, Any]) -> str:
    if item.get("decided_by_code") is True:
        return RECORDED_CODE_LABEL
    return RECORDED_AGENT_LABEL


def _evidence_rendered(item: dict[str, Any]) -> dict[str, Any]:
    redacted = item.get("redacted") is True
    recorded = item.get("recorded") is True
    raw_exchange = item.get("exchange")
    exchange: dict[str, Any] | None = None
    snapshot_masked = False
    if recorded and isinstance(raw_exchange, dict):
        exchange = mask_exchange_snapshot(raw_exchange)
        snapshot_masked = exchange.get("masked_by") == MASKED_BY
    return {
        "id": str(item.get("id", "")),
        "kind": str(item.get("kind") or item.get("type") or "evidence"),
        "summary": _text(item.get("summary")) if redacted else "",
        "reference": _text(item.get("reference")) if redacted else "",
        "redacted": redacted,
        "recorded": recorded,
        "request_id": _text(item.get("request_id")) if recorded else "",
        "role": _text(item.get("role")) if recorded else "",
        "account": _text(item.get("account")) if recorded else "",
        "statement": _recorded_statement(item) if recorded else AGENT_STATEMENT_LABEL,
        "snapshot_masked": snapshot_masked,
        "masked_by": MASKED_BY if snapshot_masked else "",
        "masked_label": f"masked by {MASKED_BY}" if snapshot_masked else "",
        "exchange": exchange,
    }


def _pick_field(
    report: dict[str, Any],
    hyp: dict[str, Any],
    is_reported: bool,
    key: str,
) -> Any:
    if is_reported:
        value = report.get(key)
        if isinstance(value, list):
            if value:
                return value
        elif _text(value):
            return value
    return hyp.get(key)


def _retest_display(value: Any) -> str:
    text = _text(value)
    return "not run" if text.lower().replace(" ", "_") == "not_run" else text


def findings(case: dict[str, Any]) -> list[dict[str, Any]]:
    """Structured proven findings, worst first, with consistent effective fields."""
    report = _as_dict(case.get("report"))
    reported_id = _text(report.get("hypothesis_id"))
    reported_severity = _severity_of(report.get("severity"))
    retest = _as_dict(case.get("retest"))
    retest_outcome = _text(retest.get("outcome")).lower().replace(" ", "_")
    fixed = retest_outcome == "not_reproduced" and retest.get("property_passed") is True
    by_evidence = _evidence(case)
    raw_hyps = case.get("hypotheses")
    hyps: list[Any] = raw_hyps if isinstance(raw_hyps, list) else []
    items: list[dict[str, Any]] = []
    for index, hyp in enumerate(hyps):
        if not isinstance(hyp, dict) or str(hyp.get("status", "")) != "proven":
            continue
        hid = str(hyp.get("id", ""))
        is_reported = bool(reported_id) and hid == reported_id
        own = _severity_of(hyp.get("severity"))
        if is_reported and reported_severity:
            candidates = [s for s in (own, reported_severity) if s]
            severity = max(candidates, key=lambda s: _SEVERITY_ORDER.get(s, 0))
        else:
            severity = own or "info"
        raw_ids = hyp.get("evidence_ids")
        ids: list[Any] = raw_ids if isinstance(raw_ids, list) else []
        evidence_items: list[dict[str, Any]] = []
        for eid in ids:
            item = by_evidence.get(str(eid)) or {"id": str(eid)}
            evidence_items.append(_evidence_rendered(item))

        raw_steps = _pick_field(report, hyp, is_reported, "steps")
        steps = [str(s) for s in raw_steps] if isinstance(raw_steps, list) else []
        reason = _text(_pick_field(report, hyp, is_reported, "severity_reason"))
        items.append(
            {
                "id": hid,
                "title": _text(hyp.get("title")),
                "severity": severity,
                "severity_reason": reason,
                "status": "fixed" if (is_reported and fixed) else "proven",
                "retest_outcome": _retest_display(retest_outcome) if is_reported else "",
                "reported": is_reported,
                "bug_class": _text(hyp.get("bug_class")),
                "target": _text(hyp.get("target")),
                "why": _text(hyp.get("why")),
                "impact": _text(_pick_field(report, hyp, is_reported, "impact")),
                "proof": _text(hyp.get("proof")),
                "steps": steps,
                "fix": _text(_pick_field(report, hyp, is_reported, "fix")),
                "verification": _text(_pick_field(report, hyp, is_reported, "verification")),
                "evidence_ids": [str(x) for x in ids],
                "evidence": evidence_items,
                "recorded": any(item["recorded"] for item in evidence_items),
                "evidence_statements": [item["statement"] for item in evidence_items],
                "_order": index,
            }
        )
    items.sort(key=lambda item: (-_SEVERITY_ORDER.get(item["severity"], 0), item["_order"]))
    for item in items:
        item.pop("_order", None)
    return items


def _render_exchange_lines(exchange: Any) -> list[str]:
    if not isinstance(exchange, dict):
        return []
    exchange = mask_exchange_snapshot(exchange)
    lines: list[str] = []
    request = exchange.get("request")
    if isinstance(request, dict):
        method = _text(request.get("method")) or "?"
        url = _text(request.get("url"))
        lines.append(f"    - Recorded request: {method} {url}")
        headers = request.get("headers")
        if isinstance(headers, dict) and headers:
            lines.append(f"      - Request headers: {json.dumps(headers, ensure_ascii=False)}")
        body = _text(request.get("body"))
        if body:
            lines.append(f"      - Request body: {body[:1000]}")
    response = exchange.get("response")
    if isinstance(response, dict):
        lines.append(f"    - Recorded response: {response.get('status', 'no status')}")
        headers = response.get("headers")
        if isinstance(headers, dict) and headers:
            lines.append(f"      - Response headers: {json.dumps(headers, ensure_ascii=False)}")
        body = _text(response.get("body"))
        if body:
            lines.append(f"      - Response body: {body[:1500]}")
    if _text(exchange.get("error")):
        lines.append(f"    - Recorded error: {_text(exchange.get('error'))}")
    return lines


def _render_evidence_block(item: dict[str, Any], indent: str = "") -> list[str]:
    eid = item["id"]
    kind = item["kind"]
    if not item["redacted"]:
        return [
            f"{indent}- **{eid}** ({kind}, NOT MARKED REDACTED): summary withheld until redacted."
        ]
    label = "redacted, marked by the agent"
    head = f"{indent}- **{eid}** ({kind}, {label}): {item['summary'] or 'no summary'}"
    lines = [head]
    if item.get("recorded"):
        request_id = item.get("request_id") or "recorded"
        role = item.get("role") or "normal"
        lines.append(f"{indent}  - Recorded by Gotiq: {request_id}, role {role}")
        if item.get("account"):
            lines.append(f"{indent}  - Test account: {item['account']}")
        lines.append(f"{indent}  - {item.get('statement') or RECORDED_AGENT_LABEL}")
        exchange = item.get("exchange")
        snapshot_masked = (
            item.get("snapshot_masked") is True
            or item.get("masked_by") == MASKED_BY
            or (isinstance(exchange, dict) and exchange.get("masked_by") == MASKED_BY)
        )
        if snapshot_masked:
            lines.append(f"{indent}  - Snapshot masked by {MASKED_BY}")
    else:
        lines.append(f"{indent}  - {AGENT_STATEMENT_LABEL}")
    if item.get("reference"):
        lines.append(f"{indent}  - Reference: {item['reference']}")
    lines += _render_exchange_lines(item.get("exchange"))
    return lines


def _finding_section_lines(item: dict[str, Any]) -> list[str]:
    lines = [f"### {item['id']}: {item['title']} ({item['severity']})", ""]
    lines.append(f"- **Status:** {item.get('status', 'proven')}")
    reason = item.get("severity_reason")
    if reason:
        lines.append(f"- **Severity reason:** {reason}")
    elif item["severity"] in ("critical", "high"):
        lines.append("- **Severity reason:** not recorded (high and critical need a reason)")
    if item.get("retest_outcome"):
        lines.append(f"- **Retest outcome:** {_retest_display(item['retest_outcome'])}")
    if item["bug_class"]:
        lines.append(f"- **Bug class:** {item['bug_class']}")
    if item["target"]:
        lines.append(f"- **Target:** {item['target']}")
    if item["impact"]:
        lines.append(f"- **Impact:** {item['impact']}")
    if item["proof"]:
        lines.append(f"- **Proof:** {item['proof']}")
    if item["steps"]:
        lines.append("- **Steps to reproduce:**")
        lines += [f"  {i}. {step}" for i, step in enumerate(item["steps"], 1)]
    if item["fix"]:
        lines.append(f"- **Fix:** {item['fix']}")
    if item["verification"]:
        lines.append(f"- **Verification:** {item['verification']}")
    if item["evidence"]:
        lines.append("- **Evidence:**")
        for ev in item["evidence"]:
            lines += _render_evidence_block(ev, indent="  ")
    lines.append("")
    return lines


def render_report(case: dict[str, Any]) -> str:
    if _closed_without_finding(case):
        return _render_closed_report(case)
    report = _as_dict(case.get("report"))
    target = _as_dict(case.get("target"))
    scope = _as_dict(case.get("scope"))
    fix = _as_dict(case.get("fix"))
    retest = _as_dict(case.get("retest"))
    evidence = _evidence(case)

    title = _text(report.get("title")) or _text(case.get("title")) or "Untitled security case"
    draft = not _report_gate_passed(case)
    items = findings(case)
    worst = _worst_severity(items, _severity_of(report.get("severity")))
    state = "draft" if draft else ("complete" if str(case.get("status")) == "open" else "closed")
    lines: list[str] = [f"# {title}", ""]
    if draft:
        lines += [
            (
                "> **DRAFT: gates not passed.** This is working material, not a proven finding. "
                "Do not share or publish it."
            ),
            "",
        ]
    lines.append(f"- **Case:** {case.get('id', '')}")
    lines.append(f"- **Status:** {case.get('status', '')} ({case.get('stage', '')})")
    lines.append(f"- **State:** {state}")
    lines.append(f"- **Track:** {case.get('track', '')}")
    lines.append(f"- **Severity:** {worst}")
    lines.append(f"- **Target:** {target.get('name', '')} {target.get('kind', '')}".rstrip())
    if target.get("url"):
        lines.append(f"- **URL:** {target['url']}")
    if target.get("revision"):
        lines.append(f"- **Revision:** {target['revision']}")
    lines.append(f"- **Authorisation:** {_text(scope.get('authorization')) or 'not recorded'}")
    lines.append(
        f"- **Date:** {case.get('updated_at') or case.get('created_at') or 'not recorded'}"
    )
    lines.append(f"- **Gotiq version:** {__version__}")
    lines.append(f"- **Schema version:** {SCHEMA_VERSION}")
    lines.append(f"- **Private:** {'yes' if report.get('private', True) is True else 'no'}")
    lines.append("")

    lines += ["## Summary", "", _text(report.get("summary")) or "Not recorded.", ""]

    if items:
        lines += [
            "## Findings",
            "",
            "Worst first. Every proven finding is listed with its own severity and reason.",
            (
                "Recorded requests are recorded by Gotiq; the conclusion is the agent's unless "
                "code decided it."
            ),
            "",
            "| ID | Severity | Status | Title | Reason |",
            "|---|---|---|---|---|",
        ]
        for item in items:
            safe_title = item["title"].replace("|", "\\|").replace("\n", " ")
            safe_reason = item["severity_reason"].replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| {item['id']} | {item['severity']} | {item.get('status', 'proven')} | "
                f"{safe_title} | {safe_reason or 'not recorded'} |"
            )
        lines.append("")
    else:
        lines += ["## Findings", "", "No proven finding recorded.", ""]

    if _text(report.get("root_cause")):
        lines += ["## Root cause", "", _text(report.get("root_cause")), ""]
    if _text(fix.get("link")):
        lines += ["## Fix link", "", f"Change: {fix['link']}", ""]

    if not items:
        # Draft with no proven finding: keep showing the report fields as recorded.
        lines += ["## Steps to reproduce"]
        steps = report.get("steps")
        if isinstance(steps, list) and steps:
            lines += [f"{i}. {step}" for i, step in enumerate(steps, 1)]
        else:
            lines.append("Not recorded.")
        lines.append("")

        lines += ["## Impact", "", _text(report.get("impact")) or "Not recorded.", ""]
        lines += [
            "## Fix",
            "",
            _text(report.get("fix")) or _text(fix.get("proposal")) or "Not recorded.",
            "",
        ]
        lines += ["## Verification", "", _text(report.get("verification")) or "Not recorded.", ""]

        lines += ["## Evidence"]
        ids = report.get("evidence_ids") if isinstance(report.get("evidence_ids"), list) else []
        if ids:
            for eid in ids:
                source_item = evidence.get(str(eid))
                if source_item is None:
                    lines.append(f"- {eid} (missing)")
                else:
                    rendered = _evidence_rendered(source_item)
                    lines += _render_evidence_block(rendered)
        else:
            lines.append("Not linked.")
        lines.append("")

    for item in items:
        lines += _finding_section_lines(item)

    if retest:
        outcome_display = _retest_display(retest.get("outcome")) or "not set"
        lines += ["## Retest"]
        lines.append(f"- Outcome: {outcome_display}")
        if outcome_display == "not run":
            reason = _text(retest.get("reason")) or _text(retest.get("notes"))
            lines.append(f"- Reason: {reason or 'not recorded'}")
            if _text(retest.get("security_property")):
                lines.append(f"- Security property: {_text(retest.get('security_property'))}")
            if _text(retest.get("revision")):
                lines.append(f"- Revision tested: {_text(retest.get('revision'))}")
            lines.append("- Original proof of concept still works: not run")
            lines.append("- Security property passed: not run")
            if isinstance(retest.get("evidence_ids"), list) and retest["evidence_ids"]:
                lines.append(
                    "- Retest evidence: " + ", ".join(str(x) for x in retest["evidence_ids"])
                )
            if _text(retest.get("notes")) and _text(retest.get("notes")) != reason:
                lines.append(f"- Notes: {_text(retest['notes'])}")
        else:
            lines.append(
                f"- Security property: {_text(retest.get('security_property')) or 'not set'}"
            )
            lines.append(f"- Revision tested: {_text(retest.get('revision')) or 'not set'}")
            poc = retest.get("poc_passed")
            prop = retest.get("property_passed")
            lines.append(
                f"- Original proof of concept still works: {poc if isinstance(poc, bool) else 'not set'}"
            )
            lines.append(
                f"- Security property passed: {prop if isinstance(prop, bool) else 'not set'}"
            )
            if isinstance(retest.get("evidence_ids"), list) and retest["evidence_ids"]:
                lines.append(
                    "- Retest evidence: " + ", ".join(str(x) for x in retest["evidence_ids"])
                )
            if _text(retest.get("notes")):
                lines.append(f"- Notes: {_text(retest['notes'])}")
        lines.append("")

    coverage = report.get("coverage")
    if isinstance(coverage, list) and any(_text(x) for x in coverage):
        lines += [
            "## Coverage and limits",
            "",
            (
                "What was and was not tested. Absence of a finding below is not a clean bill "
                "of health."
            ),
            "",
        ]
        lines += [f"- {_text(x)}" for x in coverage if _text(x)]
        lines.append("")

    lines += _surface_lines(case)

    lines += ["## Scope", ""]
    allow = scope.get("allow") if isinstance(scope.get("allow"), list) else []
    lines.append(f"- In scope: {', '.join(str(x) for x in allow) if allow else 'not recorded'}")
    lines.append(f"- Authorisation: {_text(scope.get('authorization')) or 'not recorded'}")
    lines.append("")

    lines += _approval_lines(case)

    lines += [
        "---",
        "",
        "Generated by Gotiq. Keep this report private until disclosure is approved.",
        "",
    ]
    return _mask("\n".join(lines))


def _target_payload(case: dict[str, Any]) -> dict[str, Any]:
    target = _as_dict(case.get("target"))
    return {
        "name": _text(target.get("name")),
        "kind": _text(target.get("kind")),
        "url": _text(target.get("url")),
        "revision": _text(target.get("revision")),
    }


def _export_meta(case: dict[str, Any]) -> dict[str, Any]:
    target = _target_payload(case)
    return {
        "schema_version": SCHEMA_VERSION,
        "version": __version__,
        "generated_at": _text(case.get("updated_at")) or now_iso(),
        "draft": not _report_gate_passed(case),
        "target": target,
        "authorisation": _text(_as_dict(case.get("scope")).get("authorization")),
    }


def findings_json(case: dict[str, Any]) -> str:
    report = _as_dict(case.get("report"))
    raw_coverage = report.get("coverage")
    coverage = (
        [_text(x) for x in raw_coverage if _text(x)] if isinstance(raw_coverage, list) else []
    )
    meta = _export_meta(case)
    payload = {
        "case_id": case.get("id", ""),
        "title": case.get("title", ""),
        "status": case.get("status", ""),
        "stage": case.get("stage", ""),
        "schema_version": meta["schema_version"],
        "version": meta["version"],
        "generated_at": meta["generated_at"],
        "date": meta["generated_at"],
        "draft": meta["draft"],
        "target": meta["target"],
        "authorisation": meta["authorisation"],
        "coverage": coverage,
        "surface": summarize(case),
        "findings": findings(case),
    }
    return _mask(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")


def _csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text[:1] in _CSV_FORMULA_STARTS:
        return "'" + text
    return text


CSV_COLUMNS = [
    "id",
    "title",
    "severity",
    "status",
    "severity_reason",
    "bug_class",
    "target",
    "impact",
    "proof",
    "steps",
    "fix",
    "verification",
    "evidence_ids",
    "evidence",
    "reported",
    "retest_outcome",
    "draft",
    "tool_version",
    "schema_version",
    "generated_at",
]


def findings_csv(case: dict[str, Any]) -> str:
    meta = _export_meta(case)
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for item in findings(case):
        writer.writerow(
            [
                _csv_safe(item["id"]),
                _csv_safe(item["title"]),
                _csv_safe(item["severity"]),
                _csv_safe(item["status"]),
                _csv_safe(item["severity_reason"]),
                _csv_safe(item["bug_class"]),
                _csv_safe(item["target"]),
                _csv_safe(item["impact"]),
                _csv_safe(item["proof"]),
                _csv_safe("\n".join(item["steps"])),
                _csv_safe(item["fix"]),
                _csv_safe(item["verification"]),
                _csv_safe(";".join(item["evidence_ids"])),
                _csv_safe(
                    "; ".join(
                        (
                            f"{ev['id']} {ev['kind']} [{ev['statement']}]"
                            + (f" (account: {ev['account']})" if ev.get("account") else "")
                            + f" {ev['summary']}"
                        ).strip()
                        for ev in item["evidence"]
                    )
                ),
                "true" if item["reported"] else "false",
                _csv_safe(item["retest_outcome"]),
                "true" if meta["draft"] else "false",
                _csv_safe(meta["version"]),
                _csv_safe(meta["schema_version"]),
                _csv_safe(meta["generated_at"]),
            ]
        )
    return _mask(buffer.getvalue())


def sarif_report(case: dict[str, Any]) -> str:
    """SARIF 2.1.0 for proven findings, with draft state and fixed findings marked."""
    items = findings(case)
    meta = _export_meta(case)
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    level_map = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }
    for item in items:
        rule_id = item["bug_class"] or "security-finding"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": rule_id},
                "properties": {"draft": meta["draft"]},
            }
        message = item["title"] or "Proven security finding"
        if item["proof"]:
            message += f": {item['proof']}"
        if item["severity_reason"]:
            message += f" | Reason: {item['severity_reason']}"
        statements = item.get("evidence_statements") or []
        if statements:
            unique = list(dict.fromkeys(statements))
            message += " | Evidence: " + "; ".join(unique)
        location: dict[str, Any] = {
            "logicalLocations": [{"fullyQualifiedName": item["target"] or "target"}]
        }
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": level_map.get(item["severity"], "note"),
            "message": {"text": message},
            "locations": [location],
            "properties": {
                "case_id": case.get("id", ""),
                "hypothesis_id": item["id"],
                "severity": item["severity"],
                "severity_reason": item["severity_reason"],
                "reported": item["reported"],
                "status": item["status"],
                "retest_outcome": item["retest_outcome"],
                "draft": meta["draft"],
                "evidence_ids": item["evidence_ids"],
                "evidence_statements": item.get("evidence_statements", []),
            },
        }
        if item["status"] == "fixed":
            result["baselineState"] = "absent"
            result["suppressions"] = [
                {
                    "kind": "external",
                    "justification": (
                        f"Retest outcome: {item['retest_outcome'] or 'not_reproduced'}"
                    ),
                }
            ]
        results.append(result)
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Gotiq",
                        "version": __version__,
                        "informationUri": "https://github.com/MantakaMahir/gotiq-harness",
                        "rules": list(rules.values()),
                    }
                },
                "properties": {
                    "draft": meta["draft"],
                    "schema_version": meta["schema_version"],
                    "generated_at": meta["generated_at"],
                    "case_id": case.get("id", ""),
                },
                "results": results,
            }
        ],
    }
    return _mask(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")


def export_content(case: dict[str, Any], fmt: str = "md") -> str:
    clean = (fmt or "md").strip().lower()
    if clean in ("md", "markdown"):
        return render_report(case)
    if clean == "json":
        return findings_json(case)
    if clean == "sarif":
        return sarif_report(case)
    if clean == "csv":
        return findings_csv(case)
    if clean == "coverage":
        from gotiq.coverage import export_coverage

        return _mask(export_coverage(case))
    raise HarnessError(f"unknown export format {fmt!r}. Use md, json, sarif, csv or coverage.")
