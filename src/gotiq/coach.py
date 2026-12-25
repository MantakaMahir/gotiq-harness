"""Turn the playbook and gate state into plain text for people and agents."""

from __future__ import annotations

import json
from typing import Any

from gotiq.gates import GateResult
from gotiq.playbook import gate_labels, index_of, stage_by_id, stages
from gotiq.store import Store
from gotiq.surface import label, summarize, untested

MAX_BRIEF_ENDPOINTS = 10
MAX_BRIEF_LEADS = 60
MAX_BRIEF_DETAILED_LEADS = 15
MAX_BRIEF_FIELD = 600


def _cut(value: Any, limit: int) -> str:
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "... [cut]"


def _more(leads: list[dict[str, Any]]) -> list[str]:
    hidden = len(leads) - MAX_BRIEF_LEADS
    return [f"- ... and {hidden} more. Use gotiq_case to read them."] if hidden > 0 else []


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
            from gotiq.scope import describe_deny_entries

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
    return "\n".join(lines)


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
    if gate.passed:
        lines.append("Next: run `gotiq advance` to move to the next stage.")
    else:
        lines.append("Next: run `gotiq next` for the checklist, fill the case, then `gotiq check`.")
    return "\n".join(lines)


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
    lines += ["", "Gate:"]
    lines += _gate_lines(case, gate)
    if case.get("status") != "closed":
        if gate.passed:
            lines += ["", "The gate passes. Run `gotiq advance` to continue."]
        else:
            lines += ["", "What is missing:"]
            lines += [f"  - {item.message}" for item in gate.blockers]
            if gate.warnings:
                lines += [f"  ! {item.message}" for item in gate.warnings]
    lines += [
        "",
        f"Case file: {store.case_file(str(case.get('id', '')))}",
        "Commands: gotiq check  |  gotiq advance  |  gotiq report  |  gotiq status",
    ]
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
        return "No cases yet. Run `gotiq init`."
    lines: list[str] = []
    for case in cases:
        marker = "*" if case.get("id") == active_id else " "
        lines.append(
            f"{marker} {case.get('id')}  [{case.get('status', '?')}]  stage {case.get('stage', '?')}  "
            f"{case.get('track', '?')}/{case.get('mode', '?')}  {case.get('title', '')}"
        )
    return "\n".join(lines)
