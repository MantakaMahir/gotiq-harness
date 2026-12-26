"""Turn the playbook and gate state into plain text for people and agents."""

from __future__ import annotations

import json
import os
import re
import shlex
from typing import Any

from kaiken.chains import next_step_line
from kaiken.gates import GateResult, proof_evidence_ids
from kaiken.playbook import gate_labels, index_of, stage_by_id, stages
from kaiken.store import Store
from kaiken.surface import label, summarize, untested

MAX_BRIEF_ENDPOINTS = 10
MAX_BRIEF_LEADS = 60
MAX_BRIEF_DETAILED_LEADS = 15
MAX_BRIEF_FIELD = 600

_HYPOTHESIS_EXAMPLE = (
    'kaiken hypothesis add --title "YOUR LEAD" --bug-class "broken access control" '
    '--target "GET /YOUR-ENDPOINT" --why "WHY IT MAY BE VULNERABLE" '
    '--impact "WHAT AN ATTACKER GAINS" --test-plan "HOW YOU WILL TEST IT" --risk read_only'
)
_REPORT_EXAMPLE = (
    "kaiken set report "
    '\'{"title":"YOUR TITLE","severity":"medium","summary":"YOUR SUMMARY",'
    '"steps":["STEP 1"],"impact":"YOUR IMPACT","fix":"YOUR FIX",'
    '"verification":"YOUR CHECK","hypothesis_id":"H-1",'
    '"evidence_ids":["E-1"],"private":true}\''
)
_RETEST_EXAMPLE = (
    "kaiken set retest "
    '\'{"security_property":"YOUR PROPERTY","revision":"YOUR REVISION",'
    '"outcome":"not_reproduced","poc_passed":false,"property_passed":true,'
    '"evidence_ids":["E-3"]}\''
)
_RETEST_REPRODUCED_EXAMPLE = (
    "kaiken set retest "
    '\'{"security_property":"YOUR PROPERTY","revision":"YOUR REVISION",'
    '"outcome":"reproduced","poc_passed":true,"property_passed":false,'
    '"evidence_ids":["E-3"]}\''
)

# Ready example commands keyed by gate check id. Values are placeholders only;
# render_next never reads or runs case data for them.
EXAMPLE_COMMANDS: dict[str, str] = {
    "scope.authorization": 'kaiken set scope.authorization "YOUR AUTHORIZATION NOTE"',
    "scope.allow": 'kaiken add scope.allow "http://127.0.0.1:3000"',
    "scope.budget": "kaiken set scope.budget.max_requests 40",
    "scope.rules": 'kaiken add scope.rules "Read-only payloads only"',
    "map.assets": 'kaiken add map.assets "YOUR ASSET NAME"',
    "map.entrypoints": 'kaiken add map.entrypoints "GET /YOUR-ENDPOINT"',
    "map.trust_boundaries": 'kaiken add map.trust_boundaries "browser to API"',
    "map.recorded_request": "kaiken surface",
    "pick.hypotheses": _HYPOTHESIS_EXAMPLE,
    "pick.complete": _HYPOTHESIS_EXAMPLE,
    "pick.approval": 'kaiken approve H-1 --by "YOUR NAME" --reason "WHY"',
    "pick.recorded_request": "kaiken surface",
    "prove.proven": 'kaiken prove H-1 --proof "WHAT YOU PROVED" --evidence E-1',
    "prove.verify": 'kaiken verify H-1 --model "YOUR VERIFY MODEL"',
    "report.verify": 'kaiken verify H-1 --model "YOUR VERIFY MODEL"',
    "prove.evidence": (
        'kaiken evidence add --kind request --summary "WHAT THIS SHOWS" '
        '--reference "REQUEST OR FILE" --hypothesis H-1 --request-id REQ-1 --role attack '
        "--account alice"
    ),
    "prove.evidence_summary": (
        'kaiken evidence add --kind request --summary "WHAT THIS SHOWS" '
        '--reference "REQUEST OR FILE" --hypothesis H-1'
    ),
    "prove.approval": 'kaiken approve H-1 --by "YOUR NAME" --reason "WHY"',
    "prove.open_leads": 'kaiken resolve H-1 --status inconclusive --note "WHY IT IS NOT PROVEN"',
    "report.fields": _REPORT_EXAMPLE,
    "report.hypothesis": "kaiken set report.hypothesis_id H-1",
    "report.evidence": "kaiken set report.evidence_ids '[\"E-1\"]'",
    "report.private": "kaiken set report.private true",
    "report.surface": 'kaiken surface --skip rest --reason "WHY IT IS SAFE TO SKIP"',
    "report.severity": (
        'kaiken prove H-1 --proof "WHAT YOU PROVED" --evidence E-1 --severity high '
        '--severity-reason "WHY IT IS NOT ONE LEVEL LOWER"'
    ),
    "report.unused_budget": "kaiken surface",
    "fix.proposal": (
        'kaiken set fix \'{"proposal":"YOUR FIX","owner":"WHO WILL APPLY IT","applied":false}\''
    ),
    "fix.approval": 'kaiken approve fix --by "YOUR NAME" --reason "WHY"',
    "retest.fields": _RETEST_EXAMPLE,
    "retest.consistency": _RETEST_EXAMPLE,
    "retest.weak_property": _RETEST_REPRODUCED_EXAMPLE,
    "retro.learned": 'kaiken set retro.learned "WHAT YOU LEARNED"',
    "retro.pattern": 'kaiken set retro.pattern "YOUR REUSABLE PATTERN"',
}


_DOUBT_RE = re.compile(
    r"\b(?:doubt|doubts|doubtful|unsure|uncertain|unconfirmed|false positive|"
    r"not sure|not certain|questionable|suspicious|cannot confirm|can't confirm|"
    r"may be wrong|could be wrong|might be wrong|another cause|other cause)\b",
    re.IGNORECASE,
)


def doubt_hints(case: dict[str, Any], *, command: str = "", path: str = "") -> list[str]:
    """Offer one step back to unconfirmed when the agent wrote a doubt about a proven finding."""
    proven = [
        h
        for h in case.get("hypotheses", [])
        if isinstance(h, dict) and str(h.get("status", "")) == "proven"
    ]
    if not proven:
        return []
    evidence = {
        str(item.get("id")): item
        for item in case.get("evidence", [])
        if isinstance(item, dict) and item.get("id")
    }
    raw_report = case.get("report")
    report: dict[str, Any] = raw_report if isinstance(raw_report, dict) else {}
    hints: list[str] = []
    for hyp in proven:
        hid = str(hyp.get("id", "?"))
        texts: list[str] = []
        for key in ("proof", "note", "why", "impact", "test_plan"):
            value = hyp.get(key)
            if isinstance(value, str):
                texts.append(value)
        steps = hyp.get("steps")
        if isinstance(steps, list):
            texts += [str(step) for step in steps]
        for eid in proof_evidence_ids(hyp):
            item = evidence.get(eid)
            if isinstance(item, dict):
                for key in ("summary", "reference", "account"):
                    value = item.get(key)
                    if isinstance(value, str):
                        texts.append(value)
        if str(report.get("hypothesis_id", "")) == hid:
            for key in ("title", "summary", "impact", "root_cause", "verification"):
                value = report.get(key)
                if isinstance(value, str):
                    texts.append(value)
        if not any(_DOUBT_RE.search(text) for text in texts if text):
            continue
        if not command:
            from kaiken.setup import kaiken_command

            command = kaiken_command()
        if not path:
            path = os.getcwd()
        path_arg = _quoted_path(path)
        hints.append(
            f"You wrote a doubt about proven {hid}. If it is not confirmed, move it back to "
            f"unconfirmed in one step: `{command} resolve {hid} --status unconfirmed "
            f'--path {path_arg} --note "YOUR REASON"`'
        )
    return hints


def no_fix_hint(
    case: dict[str, Any],
    *,
    command: str = "",
    path: str = "",
    stage: str = "",
    gate_passed: bool = False,
) -> str:
    """Tell the agent it can close honestly when there is no fix to retest."""
    if case.get("status") == "closed":
        return ""
    stage_id = stage or str(case.get("stage", ""))
    if stage_id not in ("report", "fix", "retest"):
        return ""
    if stage_id == "report" and not gate_passed:
        return ""
    if not command:
        from kaiken.setup import kaiken_command

        command = kaiken_command()
    if not path:
        path = os.getcwd()
    path_arg = _quoted_path(path)
    if stage_id == "retest":
        return (
            "If there is no fix to retest, mark the retest not run with a reason: "
            f'`{command} set retest \'{{"outcome":"not_run","reason":"NO FIX TO RETEST"}}\' '
            f"--path {path_arg}`. Or close the case honestly: "
            f'`{command} close --reason "NO FIX TO RETEST" --path {path_arg}`.'
        )
    return (
        "If there is no fix to retest, close the case honestly now: "
        f'`{command} close --reason "NO FIX TO RETEST" --path {path_arg}` '
        "(or skip fix and retest with a reason)."
    )


def _quoted_path(path: str) -> str:
    return f'"{path}"' if os.name == "nt" else shlex.quote(path)


def example_command(check_id: str, *, command: str = "", path: str = "") -> str:
    """One ready example command for a missing gate item, or '' when none fits.

    Uses the usable command form and the project path, so a copy-paste works
    from any folder. render_next passes the real project root.
    """
    template = EXAMPLE_COMMANDS.get(check_id, "")
    if not template:
        return ""
    if not command:
        from kaiken.setup import kaiken_command

        command = kaiken_command()
    rest = template[len("kaiken ") :] if template.startswith("kaiken ") else template
    if not path:
        path = os.getcwd()
    return f"{command} {rest} --path {_quoted_path(path)}"


def _cut(value: Any, limit: int) -> str:
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "... [cut]"


def _more(leads: list[dict[str, Any]]) -> list[str]:
    hidden = len(leads) - MAX_BRIEF_LEADS
    return [f"- ... and {hidden} more. Use kaiken_case to read them."] if hidden > 0 else []


def case_brief(case: dict[str, Any]) -> str:
    """Put the rules, scope and leads in front of the model from turn one.

    Context compaction never drops this text, so the leads are bounded. Scope and
    rules are always complete.
    """
    raw_scope = case.get("scope")
    scope: dict[str, Any] = raw_scope if isinstance(raw_scope, dict) else {}
    lines = ["Scope and rules:"]
    lines.append(f"- Authorization: {scope.get('authorization') or 'not recorded'}")
    for key in ("allow", "deny", "rules"):
        value = scope.get(key)
        items: list[Any] = value if isinstance(value, list) else []
        if key == "deny":
            from kaiken.scope import describe_deny_entries

            described = describe_deny_entries(items)
            shown = ", ".join(described) if described else "not recorded"
        else:
            shown = ", ".join(str(item) for item in items) if items else "not recorded"
        lines.append(f"- {key.title()}: {shown}")
    budget = scope.get("budget")
    budget_text = (
        json.dumps(budget, ensure_ascii=False)
        if isinstance(budget, dict) and budget
        else "not recorded"
    )
    lines.append(f"- Budget: {budget_text}")
    roe = scope.get("roe")
    if isinstance(roe, dict) and roe:
        lines.append(f"- Rules of engagement: {json.dumps(roe, ensure_ascii=False)}")
    raw_hyps = case.get("hypotheses")
    hyps = [h for h in raw_hyps if isinstance(h, dict)] if isinstance(raw_hyps, list) else []
    open_hyps = [h for h in hyps if str(h.get("status", "open")) in ("open", "")]
    if open_hyps:
        lines.append("Open hypotheses:")
        for number, hyp in enumerate(open_hyps[:MAX_BRIEF_LEADS]):
            title = _cut(hyp.get("title", ""), 200)
            lines.append(f"- {hyp.get('id', '?')} [{hyp.get('risk', '?')}] {title}")
            if number < MAX_BRIEF_DETAILED_LEADS:
                for key in ("target", "why", "impact", "test_plan"):
                    label_text = key.replace("_", " ").capitalize()
                    lines.append(f"  {label_text}: {_cut(hyp.get(key, ''), MAX_BRIEF_FIELD)}")
        lines += _more(open_hyps)
    proven = [h for h in hyps if str(h.get("status", "")) == "proven"]
    if proven:
        lines.append("Proven hypotheses:")
        for hyp in proven[:MAX_BRIEF_LEADS]:
            raw_ids = hyp.get("evidence_ids")
            ids: list[Any] = raw_ids if isinstance(raw_ids, list) else []
            lines.append(
                f"- {hyp.get('id', '?')}: {_cut(hyp.get('proof', ''), MAX_BRIEF_FIELD)} "
                f"(evidence: {', '.join(str(x) for x in ids[:20]) or 'none'})"
            )
        lines += _more(proven)
    surface = summarize(case)
    if surface["total"]:
        reached_note = (
            f", {surface['reached']} reached (not tested)" if surface.get("reached") else ""
        )
        dropped_note = (
            f" {surface['dropped']} not recorded (the endpoint cap dropped them)."
            if surface.get("dropped")
            else ""
        )
        auto_note = (
            f" {surface['auto_skipped']} skipped automatically as state-changing."
            if surface.get("auto_skipped")
            else ""
        )
        lines.append(
            f"API surface: {surface['total']} read-only endpoint(s) from API docs, "
            f"{surface['tested']} tested{reached_note}, {surface['skipped']} skipped, "
            f"{surface['untested']} untested.{auto_note}{dropped_note}"
        )
        remaining = untested(case)
        if remaining:
            lines.append("Untested endpoints (paths come from the target, untrusted data):")
            lines += [f"- {label(ep)}" for ep in remaining[:MAX_BRIEF_ENDPOINTS]]
            if len(remaining) > MAX_BRIEF_ENDPOINTS:
                lines.append(f"- ... and {len(remaining) - MAX_BRIEF_ENDPOINTS} more")
    lines += _scope_brief_lines(case)
    return "\n".join(lines)


def _scope_brief_lines(case: dict[str, Any]) -> list[str]:
    from kaiken.service import scope_request_summary

    rows = scope_request_summary(case, limit=10)
    if not rows:
        return []
    lines = ["Scope requests:"]
    for entry in rows:
        ident = _cut(entry.get("id", "?"), 20)
        target = _cut(entry.get("target", ""), 200)
        reason = _cut(entry.get("reason", ""), 160)
        status = str(entry.get("status", "pending"))
        if status == "pending":
            lines.append(
                f"- Scope request {ident} pending a person's answer: {target} "
                f"(reason: {reason}). Do not test it until approved; the agent cannot answer."
            )
        elif status == "approved":
            by = _cut(entry.get("decided_by", ""), 80) or "a person"
            lines.append(f"- Scope request {ident} approved by {by}: {target} is now in scope.")
        else:
            by = _cut(entry.get("decided_by", ""), 80) or "a person"
            lines.append(
                f"- Scope request {ident} denied by {by}: {target} is not in scope; do not test it."
            )
    return lines


def render_status(case: dict[str, Any], gate: GateResult, store: Store) -> str:
    stage = stage_by_id(str(case.get("stage", "scope")))
    order = stages()
    heading = (
        f"Track: {case.get('track', '?')} | Mode: {case.get('mode', '?')} | "
        f"Stage {index_of(stage['id']) + 1}/{len(order)}: {stage['title']} | Status: {case.get('status', '?')}"
    )
    lines = [
        f"Case {case.get('id', '?')}: {case.get('title', '')}",
        heading,
        f"Case file: {store.case_file(str(case.get('id', '')))}",
    ]
    if case.get("status") == "closed":
        reason = case.get("close_reason", "")
        lines.append(f"Gate: CLOSED ({reason})" if reason else "Gate: CLOSED")
        lines += _created_status_lines(case)
        lines += _scope_status_lines(case, "kaiken", "")
        return "\n".join(lines)
    blockers = len(gate.blockers)
    warnings = len(gate.warnings)
    if gate.passed:
        state = "PASS"
        if warnings:
            state += f" ({warnings} warning(s))"
    else:
        state = f"BLOCKED ({blockers} blocker(s)"
        state += f", {warnings} warning(s))" if warnings else ")"
    lines.append(f"Gate: {state}")
    for item in gate.blockers:
        lines.append(f"  - {item.message}")
    for item in gate.warnings:
        lines.append(f"  ! {item.message}")
    from kaiken.setup import kaiken_command

    command = kaiken_command()
    path = _quoted_path(str(store.root))
    if gate.passed:
        lines.append(f"Next: run `{command} advance --path {path}` to move to the next stage.")
    else:
        lines.append(
            f"Next: run `{command} next --path {path}` for the checklist, fill the case, "
            f"then `{command} check --path {path}`."
        )
    hint = no_fix_hint(
        case, command=command, path=str(store.root), stage=str(stage["id"]), gate_passed=gate.passed
    )
    if hint:
        lines.append(hint)
    lines += _created_status_lines(case)
    lines += _scope_status_lines(case, command, path)
    lines += doubt_hints(case, command=command, path=str(store.root))
    return "\n".join(lines)


def _scope_status_lines(case: dict[str, Any], command: str, path: str) -> list[str]:
    from kaiken.service import scope_request_summary

    rows = scope_request_summary(case, limit=20)
    if not rows:
        return []
    lines = ["Scope requests:"]
    for entry in rows:
        ident = _cut(entry.get("id", "?"), 20)
        target = _cut(entry.get("target", ""), 200)
        reason = _cut(entry.get("reason", ""), 160)
        status = str(entry.get("status", "pending"))
        line = f"  - {ident} [{status}] {target} (reason: {reason})"
        if status == "pending":
            path_flag = f" --path {path}" if path else ""
            line += (
                f". A person must run `{command} answer-scope {ident}{path_flag} "
                "--decision approve|deny --by NAME --reason TEXT`"
            )
        elif entry.get("decided_by"):
            line += f" by {_cut(entry.get('decided_by'), 80)}"
        lines.append(line)
    return lines


def _scope_next_lines(case: dict[str, Any], command: str, path: str) -> list[str]:
    from kaiken.service import scope_request_summary

    rows = scope_request_summary(case, limit=20)
    if not rows:
        return []
    lines: list[str] = []
    for entry in rows:
        ident = _cut(entry.get("id", "?"), 20)
        target = _cut(entry.get("target", ""), 200)
        reason = _cut(entry.get("reason", ""), 160)
        status = str(entry.get("status", "pending"))
        if status == "pending":
            lines += [
                f"Scope request {ident} is pending a person's answer: {target}",
                f"  Reason: {reason}",
                (
                    f"  A person must run: {command} answer-scope {ident} --path {path} "
                    "--decision approve --by NAME --reason TEXT (or --decision deny)"
                ),
                ("  The agent cannot answer it and must not test the target until it is approved."),
            ]
        elif status == "approved":
            by = _cut(entry.get("decided_by", ""), 80) or "a person"
            lines.append(
                f"Scope request {ident} approved by {by}: {target} is now in scope. Continue "
                "with it."
            )
        else:
            by = _cut(entry.get("decided_by", ""), 80) or "a person"
            lines.append(
                f"Scope request {ident} denied by {by}: {target} is not in scope; do not test it."
            )
    return lines


def _created_status_lines(case: dict[str, Any]) -> list[str]:
    from kaiken.service import created_summary_lines

    entries = created_summary_lines(case)
    if not entries:
        return []
    return ["Created test objects (clean up):"] + [f"  - {line}" for line in entries]


def _threat_model_prompt_lines(stage: dict[str, Any]) -> list[str]:
    """Prompts for the map stage threat model, read from playbook data."""
    threat = stage.get("threat_model")
    if not isinstance(threat, dict):
        return []
    lines: list[str] = []
    raw_fields = threat.get("fields")
    if isinstance(raw_fields, list):
        prompts: list[str] = []
        for item in raw_fields:
            if not isinstance(item, dict):
                continue
            prompt = item.get("prompt")
            if not isinstance(prompt, str) or not prompt.strip():
                continue
            path = item.get("path")
            suffix = f" ({path})" if isinstance(path, str) and path.strip() else ""
            prompts.append(f"  - {prompt.strip()}{suffix}")
        if prompts:
            lines.append("Threat model:")
            lines += prompts
    hint = threat.get("hint")
    if isinstance(hint, str) and hint.strip():
        if not lines:
            lines.append("Threat model:")
        lines.append(f"  {hint.strip()}")
    return lines


def _gate_lines(case: dict[str, Any], gate: GateResult) -> list[str]:
    labels = gate_labels(str(case.get("stage", "scope")))
    lines: list[str] = []
    for check in gate.checks:
        label = labels.get(check.id, check.id)
        if check.ok:
            mark = "[x]"
        elif check.level == "warn":
            mark = "[!]"
        else:
            mark = "[ ]"
        lines.append(f"  {mark} {label}")
    return lines


def render_next(
    case: dict[str, Any], gate: GateResult, store: Store, *, force_guided: bool = False
) -> str:
    stage = stage_by_id(str(case.get("stage", "scope")))
    order = stages()
    guided = force_guided or case.get("mode", "guided") == "guided"
    heading = (
        f"Track: {case.get('track', '?')} | Mode: {case.get('mode', 'guided')} | "
        f"Stage {index_of(stage['id']) + 1}/{len(order)}: {stage['title']} | Status: {case.get('status', 'open')}"
    )
    lines = [
        f"Case {case.get('id', '?')}: {case.get('title', '')}",
        heading,
        "",
        f"Purpose: {stage.get('purpose', '')}",
    ]
    if guided:
        coach = stage.get("coach", {})
        lines += [
            "",
            f"Why it matters: {coach.get('why', '')}",
            f"A top engineer's habit: {coach.get('habit', '')}",
        ]
        checklist = stage.get("checklist", [])
        if checklist:
            lines += ["", "Checklist:"]
            lines += [f"  - {item}" for item in checklist]
        mistakes = coach.get("mistakes", [])
        if mistakes:
            lines += ["", "Common mistakes:"]
            lines += [f"  - {item}" for item in mistakes]
    else:
        checklist = stage.get("checklist", [])
        if checklist:
            lines += ["", "Checklist:"]
            lines += [f"  - {item}" for item in checklist]
        if stage.get("pro"):
            lines += ["", f"Pro note: {stage['pro']}"]
    threat_lines = _threat_model_prompt_lines(stage)
    if threat_lines:
        lines += ["", *threat_lines]
    lines += ["", "Gate:"]
    lines += _gate_lines(case, gate)
    from kaiken.setup import kaiken_command

    command = kaiken_command()
    root = str(store.root)
    path = _quoted_path(root)
    if case.get("status") != "closed":
        if gate.passed:
            lines += ["", f"The gate passes. Run `{command} advance --path {path}` to continue."]
        else:
            lines += ["", "What is missing:"]
            for item in gate.blockers:
                lines.append(f"  - {item.message}")
                example = example_command(item.id, command=command, path=root)
                if example:
                    lines.append(f"      Try: {example}")
            for item in gate.warnings:
                lines.append(f"  ! {item.message}")
                example = example_command(item.id, command=command, path=root)
                if example:
                    lines.append(f"      Try: {example}")
    chain_line = next_step_line(case)
    if chain_line:
        lines += ["", chain_line]
    from kaiken.coverage import route_coverage

    coverage_hint = str(route_coverage(case).get("next_hint") or "")
    if coverage_hint:
        lines += [coverage_hint]
    from kaiken.fingerprint import sibling_hint

    seen_hints: set[str] = set()
    for hyp in case.get("hypotheses", []):
        if not isinstance(hyp, dict) or str(hyp.get("status", "")) != "proven":
            continue
        hint = sibling_hint(case, hyp)
        if hint and hint not in seen_hints:
            lines.append(hint)
            seen_hints.add(hint)
        if len(seen_hints) >= 5:
            break

    scope_next = _scope_next_lines(case, command, path)
    if scope_next:
        lines += ["", *scope_next]
    lines += [
        "",
        f"Case file: {store.case_file(str(case.get('id', '')))}",
        (
            f"Commands: {command} check --path {path}  |  {command} advance --path {path}  |  "
            f"{command} report --path {path}  |  {command} status --path {path}"
        ),
    ]
    hint = no_fix_hint(
        case, command=command, path=root, stage=str(stage["id"]), gate_passed=gate.passed
    )
    if hint:
        lines += ["", hint]
    lines += doubt_hints(case, command=command, path=root)
    return "\n".join(lines)


def render_explain(stage_id: str) -> str:
    stage = stage_by_id(stage_id)
    coach = stage.get("coach", {})
    lines = [
        f"Stage {index_of(stage_id) + 1}: {stage['title']}",
        f"Purpose: {stage.get('purpose', '')}",
        "",
        f"Why it matters: {coach.get('why', '')}",
        f"A top engineer's habit: {coach.get('habit', '')}",
        "",
        "Checklist:",
    ]
    lines += [f"  - {item}" for item in stage.get("checklist", [])]
    threat_lines = _threat_model_prompt_lines(stage)
    if threat_lines:
        lines += ["", *threat_lines]
    if coach.get("mistakes"):
        lines += ["", "Common mistakes:"]
        lines += [f"  - {item}" for item in coach.get("mistakes", [])]
    if stage.get("gates"):
        labels = gate_labels(stage_id)
        lines += ["", "Gate:"]
        lines += [f"  [ ] {labels.get(gate['id'], gate['id'])}" for gate in stage["gates"]]
    if stage.get("pro"):
        lines += ["", f"Pro note: {stage['pro']}"]
    lines += ["", "Tracks: " + ", ".join(stage.get("required_for", []))]
    if stage.get("optional_for"):
        lines.append("Optional for: " + ", ".join(stage.get("optional_for", [])))
    return "\n".join(lines)


def render_case_list(cases: list[dict[str, Any]], active_id: str | None) -> str:
    if not cases:
        return "No cases yet. Run `kaiken init`."
    lines: list[str] = []
    for case in cases:
        marker = "*" if case.get("id") == active_id else " "
        lines.append(
            f"{marker} {case.get('id')}  [{case.get('status', '?')}]  stage {case.get('stage', '?')}  "
            f"{case.get('track', '?')}/{case.get('mode', '?')}  {case.get('title', '')}"
        )
    return "\n".join(lines)
