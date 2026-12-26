"""Chains as data: fixed powers, fixed table of what leads where, and pure analysis.

A proven finding grants the powers it claims in ``grants``. An unproven finding
grants nothing. A fixed table says which power can lead to which and how. Code
finds the shortest path from proven powers to a goal and only exposes the first
step to the next prompt. Everything here is a deterministic pure function of the
case dict.
"""

from __future__ import annotations

import re
from typing import Any

from kaiken.errors import HarnessError
from kaiken.gates import SEVERITIES, changed_data_proof_problem, proof_evidence_ids

MAX_POWERS_PER_FINDING = 5
FAILED_STATUSES = ("not_reproduced", "inconclusive", "dropped", "unconfirmed")

# A short fixed list of powers. Ids are stable; labels are plain words.
POWER_IDS: tuple[str, ...] = (
    "read_file",
    "write_file",
    "run_command",
    "read_database",
    "read_other_user_data",
    "change_user_data",
    "make_server_request",
    "reach_internal_service",
    "hold_user_login",
    "control_admin",
    "control_model_input",
    "call_tool_as_user",
    "make_tool_send_data",
    "move_to_another_host",
)

POWER_LABELS: dict[str, str] = {
    "read_file": "Read a file on the server",
    "write_file": "Write a file on the server",
    "run_command": "Run a command on the server",
    "read_database": "Read a database",
    "read_other_user_data": "Read another user's data",
    "change_user_data": "Change a user's data",
    "make_server_request": "Make the server send a request",
    "reach_internal_service": "Reach an internal service",
    "hold_user_login": "Hold a user's login",
    "control_admin": "Control an admin function",
    "control_model_input": "Control what a model reads",
    "call_tool_as_user": "Call a tool as another user",
    "make_tool_send_data": "Make a tool send data out",
    "move_to_another_host": "Move to another host",
}

_POWER_ORDER = {pid: index for index, pid in enumerate(POWER_IDS)}
_MAX_METHOD_CHARS = 140

# Fixed table: from power, to power, and a short method text in our own words.
EDGES: tuple[dict[str, str], ...] = (
    {
        "from": "read_file",
        "to": "run_command",
        "method": "Read scripts, hooks or deployment keys that let you run a command",
    },
    {
        "from": "read_file",
        "to": "read_database",
        "method": "Read database credentials or connection strings from config files",
    },
    {
        "from": "read_file",
        "to": "hold_user_login",
        "method": "Read session signing keys or saved tokens from config files",
    },
    {
        "from": "read_file",
        "to": "move_to_another_host",
        "method": "Read SSH, cloud or deploy credentials that reach another host",
    },
    {
        "from": "write_file",
        "to": "run_command",
        "method": "Write a script, template, plugin or startup hook the server runs",
    },
    {
        "from": "write_file",
        "to": "control_admin",
        "method": "Replace configuration or template files used by an admin function",
    },
    {
        "from": "write_file",
        "to": "control_model_input",
        "method": "Write a file the model loads as instructions or context",
    },
    {
        "from": "run_command",
        "to": "read_database",
        "method": "Connect to the database from the server and run queries",
    },
    {
        "from": "run_command",
        "to": "read_other_user_data",
        "method": "Read application data or files on the host",
    },
    {
        "from": "run_command",
        "to": "control_admin",
        "method": "Call local admin services or edit local configuration",
    },
    {
        "from": "run_command",
        "to": "move_to_another_host",
        "method": "Use host credentials and tools to reach another machine",
    },
    {
        "from": "read_database",
        "to": "read_other_user_data",
        "method": "Read other users' rows in the database",
    },
    {
        "from": "read_database",
        "to": "hold_user_login",
        "method": "Read session tokens or credential material stored in the database",
    },
    {
        "from": "read_database",
        "to": "change_user_data",
        "method": "Change rows in the database",
    },
    {
        "from": "read_database",
        "to": "control_admin",
        "method": "Read or edit admin records in the database",
    },
    {
        "from": "read_other_user_data",
        "to": "hold_user_login",
        "method": "Reuse tokens or secrets found in another user's data",
    },
    {
        "from": "change_user_data",
        "to": "hold_user_login",
        "method": "Change the account email, password or recovery method to take over login",
    },
    {
        "from": "change_user_data",
        "to": "control_admin",
        "method": "Change a role or owner field to gain admin access",
    },
    {
        "from": "make_server_request",
        "to": "reach_internal_service",
        "method": "Point the server request at an internal address or service",
    },
    {
        "from": "reach_internal_service",
        "to": "read_file",
        "method": "Read internal metadata, configuration files or admin endpoints",
    },
    {
        "from": "reach_internal_service",
        "to": "read_database",
        "method": "Reach an internal database port or its admin API",
    },
    {
        "from": "reach_internal_service",
        "to": "control_admin",
        "method": "Call an internal admin interface that trusts local traffic",
    },
    {
        "from": "reach_internal_service",
        "to": "move_to_another_host",
        "method": "Use the internal service to reach another network host",
    },
    {
        "from": "hold_user_login",
        "to": "read_other_user_data",
        "method": "Act as the user and read their data",
    },
    {
        "from": "hold_user_login",
        "to": "change_user_data",
        "method": "Act as the user and change their data",
    },
    {
        "from": "hold_user_login",
        "to": "control_admin",
        "method": "Use the session on admin pages or admin actions",
    },
    {
        "from": "control_admin",
        "to": "read_other_user_data",
        "method": "Use admin views to read any user's data",
    },
    {
        "from": "control_admin",
        "to": "change_user_data",
        "method": "Use admin actions to change user records",
    },
    {
        "from": "control_admin",
        "to": "call_tool_as_user",
        "method": "Use admin controls to act through another user's tools",
    },
    {
        "from": "control_model_input",
        "to": "call_tool_as_user",
        "method": "Tell the model to call its tools on another user's data",
    },
    {
        "from": "control_model_input",
        "to": "make_tool_send_data",
        "method": "Tell the model to call a tool that sends data to a host you control",
    },
    {
        "from": "control_model_input",
        "to": "change_user_data",
        "method": "Tell the model to take a tool action that changes data",
    },
    {
        "from": "call_tool_as_user",
        "to": "read_other_user_data",
        "method": "Use the tool to read the other user's data",
    },
    {
        "from": "call_tool_as_user",
        "to": "change_user_data",
        "method": "Use the tool to change the other user's data",
    },
    {
        "from": "call_tool_as_user",
        "to": "make_tool_send_data",
        "method": "Use the tool to send data to a destination you control",
    },
    {
        "from": "call_tool_as_user",
        "to": "control_admin",
        "method": "Use an admin tool as another user",
    },
    {
        "from": "move_to_another_host",
        "to": "run_command",
        "method": "Run commands on the second host",
    },
    {
        "from": "move_to_another_host",
        "to": "read_file",
        "method": "Read files on the second host",
    },
    {
        "from": "move_to_another_host",
        "to": "read_database",
        "method": "Read the database reachable from the second host",
    },
)

# Goal powers, most direct first when path lengths tie.
GOALS: tuple[str, ...] = (
    "reach_internal_service",
    "control_admin",
    "hold_user_login",
    "read_database",
    "read_other_user_data",
    "change_user_data",
    "run_command",
    "move_to_another_host",
    "make_tool_send_data",
)

_SPLIT = re.compile(r"[\s,;]+")


def normalize_powers(value: Any) -> list[str]:
    """Validate a claimed power list, deduplicate it and cap it at five."""
    if value is None:
        return []
    if isinstance(value, str):
        raw = [part for part in _SPLIT.split(value.strip()) if part]
    elif isinstance(value, (list, tuple, set, frozenset)):
        raw = []
        for item in value:
            if not isinstance(item, str):
                raise HarnessError("power names must be text.")
            raw.extend(part for part in _SPLIT.split(item.strip()) if part)
    else:
        raise HarnessError("power names must be a list of power ids or comma-separated text.")
    powers: list[str] = []
    for item in raw:
        power = item.strip().lower()
        if not power:
            continue
        if power not in POWER_LABELS:
            raise HarnessError(f"unknown power {power!r}. Valid powers: " + ", ".join(POWER_IDS))
        if power not in powers:
            powers.append(power)
    if len(powers) > MAX_POWERS_PER_FINDING:
        raise HarnessError(
            f"at most {MAX_POWERS_PER_FINDING} powers per finding; got {len(powers)}."
        )
    return powers


def stored_powers(value: Any) -> list[str]:
    """Read powers stored on an old or hand-edited case, keeping only known ids."""
    if isinstance(value, str):
        raw: list[Any] = _SPLIT.split(value.strip())
    elif isinstance(value, (list, tuple)):
        raw = list(value)
    else:
        return []
    powers: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            continue
        power = item.strip().lower()
        if power in POWER_LABELS and power not in powers:
            powers.append(power)
        if len(powers) >= MAX_POWERS_PER_FINDING:
            break
    return powers


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _evidence_by_id(case: dict[str, Any]) -> dict[str, dict[str, Any]]:
    raw = case.get("evidence")
    items = raw if isinstance(raw, list) else []
    return {
        str(item.get("id")): item for item in items if isinstance(item, dict) and item.get("id")
    }


def _hypotheses(case: dict[str, Any]) -> list[dict[str, Any]]:
    raw = case.get("hypotheses")
    items = raw if isinstance(raw, list) else []
    return [item for item in items if isinstance(item, dict)]


def _evidence_ok(hyp: dict[str, Any], by_id: dict[str, dict[str, Any]]) -> bool:
    raw_ids = hyp.get("evidence_ids")
    ids = raw_ids if isinstance(raw_ids, list) else []
    if not ids:
        return False
    for eid in ids:
        item = by_id.get(str(eid))
        if item is None or not _text(item.get("summary")):
            return False
        owner = _text(item.get("hypothesis_id"))
        if owner and owner != str(hyp.get("id", "")):
            return False
    severity = _text(hyp.get("severity")).lower()
    if severity in ("high", "critical"):
        recorded = [by_id.get(eid, {}) for eid in proof_evidence_ids(hyp)]
        has_attack = any(
            item.get("recorded") is True and _text(item.get("role")) == "attack"
            for item in recorded
        )
        has_control = any(
            item.get("recorded") is True and _text(item.get("role")) == "control"
            for item in recorded
        )
        if not (has_attack and has_control):
            return False
    return True


def _live_proven_finding(
    case: dict[str, Any], hyp: dict[str, Any], by_id: dict[str, dict[str, Any]]
) -> bool:
    """True when the engine accepts this hypothesis as proof and it was not cleared."""
    if _text(hyp.get("status")) != "proven":
        return False
    severity = _text(hyp.get("severity")).lower()
    if severity not in SEVERITIES:
        return False  # severity cleared or missing grants nothing
    if not _text(hyp.get("proof")):
        return False
    if not _evidence_ok(hyp, by_id):
        return False
    return not changed_data_proof_problem(case, hyp, root=None, traffic=[])


def _new_evidence_since_resolution(
    hyp: dict[str, Any], by_id: dict[str, dict[str, Any]]
) -> list[str]:
    raw_ids = hyp.get("evidence_ids")
    ids = [str(eid) for eid in raw_ids] if isinstance(raw_ids, list) else []
    raw_resolved = hyp.get("resolved_evidence_ids")
    if isinstance(raw_resolved, list):
        before = {str(eid) for eid in raw_resolved}
        return [eid for eid in ids if eid not in before]
    resolved_at = _text(hyp.get("resolved_at"))
    if resolved_at:
        return [
            eid
            for eid in ids
            if isinstance(by_id.get(eid), dict)
            and _text(by_id[eid].get("created_at")) > resolved_at
        ]
    return []


def _closed_and_reopened(
    hyps: list[dict[str, Any]], by_id: dict[str, dict[str, Any]]
) -> tuple[list[str], list[dict[str, Any]]]:
    closed: list[str] = []
    reopened: list[dict[str, Any]] = []
    for hyp in hyps:
        if _text(hyp.get("status")) not in FAILED_STATUSES:
            continue
        grants = stored_powers(hyp.get("grants"))
        # Only a failed chain step closes a power. A failed lead with no needs says
        # nothing about reaching the same power from something already proven.
        if not grants or not stored_powers(hyp.get("needs")):
            continue
        new_ids = _new_evidence_since_resolution(hyp, by_id)
        if new_ids:
            reopened.append(
                {
                    "finding_id": str(hyp.get("id", "")),
                    "title": _text(hyp.get("title")),
                    "grants": grants,
                    "new_evidence_ids": new_ids,
                }
            )
        else:
            for power in grants:
                if power not in closed:
                    closed.append(power)
    closed.sort(key=lambda pid: _POWER_ORDER.get(pid, 999))
    return closed, reopened


def _available_and_links(
    case: dict[str, Any], hyps: list[dict[str, Any]], by_id: dict[str, dict[str, Any]]
) -> tuple[dict[str, list[str]], list[dict[str, Any]]]:
    proven: list[tuple[dict[str, Any], list[str], list[str]]] = []
    for hyp in hyps:
        if not _live_proven_finding(case, hyp, by_id):
            continue
        grants = stored_powers(hyp.get("grants"))
        if not grants:
            continue
        needs = stored_powers(hyp.get("needs"))
        proven.append((hyp, grants, needs))
    available: dict[str, list[str]] = {}
    satisfied: set[str] = set()
    ordered_links: list[tuple[dict[str, Any], list[str], list[str]]] = []
    changed = True
    while changed:
        changed = False
        for hyp, grants, needs in proven:
            hid = str(hyp.get("id", ""))
            if hid in satisfied:
                continue
            if not all(need in available for need in needs):
                continue
            satisfied.add(hid)
            ordered_links.append((hyp, grants, needs))
            for grant in grants:
                ids = available.setdefault(grant, [])
                if hid not in ids:
                    ids.append(hid)
                    changed = True
    links: list[dict[str, Any]] = []
    # In the order they became reachable, so a step never comes before what feeds it.
    for hyp, grants, needs in ordered_links:
        links.append(
            {
                "finding_id": str(hyp.get("id", "")),
                "title": _text(hyp.get("title")),
                "severity": _text(hyp.get("severity")).lower(),
                "proof": _text(hyp.get("proof")),
                "evidence_ids": [str(eid) for eid in hyp.get("evidence_ids", [])],
                "grants": grants,
                "needs": needs,
            }
        )
    ordered = {
        power: available[power]
        for power in sorted(available, key=lambda pid: _POWER_ORDER.get(pid, 999))
    }
    return ordered, links


def _build_chains(links: list[dict[str, Any]]) -> list[dict[str, Any]]:
    chains: list[list[dict[str, Any]]] = []
    for link in links:
        needs = set(link["needs"])
        if not needs:
            chains.append([link])
            continue
        placed = False
        for chain in chains:
            granted = {power for item in chain for power in item["grants"]}
            if needs <= granted:
                chain.append(link)
                placed = True
                break
        if not placed:
            # The needs come from several chains, so this link joins them into one.
            feeding = [
                chain
                for chain in chains
                if needs & {power for item in chain for power in item["grants"]}
            ]
            chains = [chain for chain in chains if all(chain is not used for used in feeding)]
            chains.append([*(item for chain in feeding for item in chain), link])
    result: list[dict[str, Any]] = []
    for chain in chains:
        grants: list[str] = []
        for item in chain:
            for power in item["grants"]:
                if power not in grants:
                    grants.append(power)
        result.append(
            {
                "finding_ids": [item["finding_id"] for item in chain],
                "links": chain,
                "grants": grants,
            }
        )
    return result


def _adjacency() -> dict[str, list[dict[str, str]]]:
    table: dict[str, list[dict[str, str]]] = {pid: [] for pid in POWER_IDS}
    for edge in EDGES:
        table[edge["from"]].append(edge)
    return table


def _shortest_paths(
    available: dict[str, list[str]], closed: set[str]
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    adjacency = _adjacency()
    paths: list[dict[str, Any]] = []
    for goal in GOALS:
        if goal in available or goal in closed:
            continue
        starts = [power for power in available if power not in closed]
        # Multi-source BFS in a deterministic order.
        queue: list[list[str]] = [[power] for power in starts]
        seen: set[str] = set(starts)
        found: list[str] | None = None
        while queue:
            path = queue.pop(0)
            node = path[-1]
            if node == goal:
                found = path
                break
            for edge in adjacency.get(node, []):
                nxt = edge["to"]
                if nxt in seen or nxt in closed:
                    continue
                seen.add(nxt)
                queue.append([*path, nxt])
        if found is None:
            continue
        steps: list[dict[str, Any]] = []
        for index in range(len(found) - 1):
            source, target = found[index], found[index + 1]
            method = next(edge["method"] for edge in adjacency[source] if edge["to"] == target)
            steps.append(
                {
                    "from": source,
                    "to": target,
                    "method": method,
                    "source_findings": list(available.get(source, [])),
                }
            )
        paths.append({"goal": goal, "steps": steps})
    next_step: dict[str, Any] | None = None
    if paths:
        best = min(paths, key=lambda item: (len(item["steps"]), GOALS.index(item["goal"])))
        first = best["steps"][0]
        next_step = {
            "from": first["from"],
            "to": first["to"],
            "method": first["method"],
            "source_findings": first["source_findings"],
            "goal": best["goal"],
            "steps_left": len(best["steps"]),
        }
    return paths, next_step


def _ready_leads(
    hyps: list[dict[str, Any]],
    available: dict[str, list[str]],
    closed: set[str],
    reopened: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    ready: list[dict[str, Any]] = []
    reopened_ids = {item["finding_id"] for item in reopened}
    for hyp in hyps:
        hid = str(hyp.get("id", ""))
        status = _text(hyp.get("status")) or "open"
        if status != "open" and hid not in reopened_ids:
            continue
        needs = stored_powers(hyp.get("needs"))
        if not needs or not all(need in available for need in needs):
            continue
        grants = stored_powers(hyp.get("grants"))
        if grants and all(grant in closed for grant in grants):
            continue
        ready.append(
            {
                "finding_id": hid,
                "title": _text(hyp.get("title")),
                "needs": needs,
                "grants": grants,
                "reopened": hid in reopened_ids,
            }
        )
    return ready


def analyze(case: dict[str, Any]) -> dict[str, Any]:
    """Return powers, proven links, chains, reachable paths and the first next step."""
    by_id = _evidence_by_id(case)
    hyps = _hypotheses(case)
    available, links = _available_and_links(case, hyps, by_id)
    closed, reopened = _closed_and_reopened(hyps, by_id)
    # A proven power stays proven when another lead for the same power failed.
    closed = [power for power in closed if power not in available]
    closed_set = set(closed)
    paths, next_step = _shortest_paths(available, closed_set)
    return {
        "available": available,
        "closed": closed,
        "reopened": reopened,
        "links": links,
        "chains": _build_chains(links),
        "paths": paths,
        "next_step": next_step,
        "ready_leads": _ready_leads(hyps, available, closed_set, reopened),
    }


def first_step(case: dict[str, Any]) -> dict[str, Any] | None:
    """Only the first step of the shortest chain from proven powers to a goal."""
    return analyze(case).get("next_step")


def next_step_line(case: dict[str, Any]) -> str:
    """One plain line for kaiken next, or '' when there is no proven start."""
    analysis = analyze(case)
    step = analysis.get("next_step")
    if not isinstance(step, dict):
        return ""
    sources = ", ".join(step.get("source_findings") or []) or "a proven finding"
    return (
        f"Chain next step: {sources} proved {step['from']}. Try {step['from']} -> {step['to']}: "
        f"{step['method']}. Goal: {step['goal']} ({step['steps_left']} step(s) from proven powers)."
    )


def report_data(case: dict[str, Any]) -> dict[str, Any]:
    """Links and chains for the report; unproven leads never appear here."""
    analysis = analyze(case)
    return {"links": analysis["links"], "chains": analysis["chains"]}


def label_for(power: str) -> str:
    return POWER_LABELS.get(power, power)
