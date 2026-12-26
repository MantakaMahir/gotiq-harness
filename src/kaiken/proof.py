"""Proof scripts run twice, and harness-run retests.

A saved proof script is executed by the harness in attack mode and in control
mode with a fresh random marker each run. The marker is passed in the
environment and never stored in the script, the case or the traffic log.
Confirmed results become recorded engine proof evidence tied to the traffic
request ids. A retest runs the saved proof against the current app together
with payload variants and one normal request.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import subprocess
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

from kaiken import canaries, traffic
from kaiken.errors import HarnessError
from kaiken.gates import target_mismatch
from kaiken.roe import enforce_roe
from kaiken.store import clean_text, now_iso

MAX_PROOF_SCRIPT_BYTES = 64 * 1024
MAX_PROOF_SCRIPTS = 50
DEFAULT_PROOF_TIMEOUT = 120
MAX_PROOF_TIMEOUT = 600
MAX_RETEST_VARIANTS = 3
MAX_TRAFFIC_WAIT_SECONDS = 2.0
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_PROOF_ID_RE = re.compile(r"^P-(\d+)$")
_OBJECT_ID_RE = re.compile(r"\d+|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_ENGINE_KINDS = ("engine_proof",)
# The relay sees only host and port for these, so they cannot be compared.
_OPAQUE_METHODS = ("TLS", "TCP", "WS")
_RETEST_OUTCOMES = ("reproduced", "partly_reproduced", "not_reproduced", "unclear")


# ---- proof script storage ---------------------------------------------------


def _proofs_dir(harness: Any) -> Path:
    return harness.store.state_dir / "proofs"


def _proof_path(harness: Any, case_id: str, proof_id: str) -> tuple[Path, str]:
    rel = f".kaiken/proofs/{case_id}-{proof_id}.py"
    path = harness.store.root / ".kaiken" / "proofs" / f"{case_id}-{proof_id}.py"
    return path, rel


def _next_proof_id(proofs: list[Any]) -> str:
    highest = 0
    for item in proofs:
        if isinstance(item, dict):
            match = _PROOF_ID_RE.match(str(item.get("id", "")))
            if match:
                highest = max(highest, int(match.group(1)))
    return f"P-{highest + 1}"


def _list_proofs(case: dict[str, Any]) -> list[Any]:
    raw = case.get("proofs")
    return raw if isinstance(raw, list) else []


def _find_proof(case: dict[str, Any], proof_id: str) -> dict[str, Any]:
    wanted = str(proof_id or "").strip().upper()
    for item in _list_proofs(case):
        if isinstance(item, dict) and str(item.get("id", "")).upper() == wanted:
            return item
    raise HarnessError(
        f"no proof script {proof_id!r}. Run `kaiken proof list` to see saved scripts."
    )


def save_script(
    harness: Any,
    script: str,
    *,
    name: str = "",
    hypothesis_id: str = "",
) -> dict[str, Any]:
    """Store a proof script under .kaiken/proofs and its metadata in the case."""
    if not isinstance(script, str) or not script.strip():
        raise HarnessError("script is required.")
    # Store and hash the same text the sandbox will run, whatever line endings came in.
    script = clean_text(script).replace("\r\n", "\n").replace("\r", "\n")
    size = len(script.encode("utf-8"))
    if size > MAX_PROOF_SCRIPT_BYTES:
        raise HarnessError(
            f"proof script is larger than the 64 KiB limit ({MAX_PROOF_SCRIPT_BYTES} bytes)."
        )
    if canaries.guard_output(harness, script) != script:
        raise HarnessError(
            "the script contains a planted canary value, which is never stored. Read it from the "
            "target at run time instead."
        )
    clean_name = name.strip() if isinstance(name, str) else ""
    if clean_name and not _NAME_RE.fullmatch(clean_name):
        raise HarnessError(
            "name must be 1 to 64 letters, digits, dots, underscores or dashes, starting "
            "with a letter or digit."
        )
    linked = hypothesis_id.strip() if isinstance(hypothesis_id, str) else ""
    with harness.store.edit_lock():
        case = harness.case()
        if case.get("status") == "closed":
            raise HarnessError("This case is closed. Start a new case with `kaiken new`.")
        if linked:
            harness._find_hypothesis(case, linked)
        proofs = case.get("proofs")
        if not isinstance(proofs, list):
            proofs = []
            case["proofs"] = proofs
        if len(proofs) >= MAX_PROOF_SCRIPTS:
            raise HarnessError(
                f"case already has the maximum of {MAX_PROOF_SCRIPTS} proof scripts."
            )
        proof_id = _next_proof_id(proofs)
        case_id = str(case.get("id", "case"))
        path, rel = _proof_path(harness, case_id, proof_id)
        harness.store.assert_state_path(path)
        harness.store._atomic_write(path, script)
        record: dict[str, Any] = {
            "id": proof_id,
            "name": clean_name or f"proof-{proof_id.split('-')[-1]}",
            "path": rel,
            "sha256": _script_hash(script),
            "size": size,
            "created_at": now_iso(),
        }
        if linked:
            record["hypothesis_id"] = linked
        proofs.append(record)
        harness.store.append_audit(case, "save_proof", f"{proof_id} ({record['name']})")
        harness.store.save_case(case)
        return dict(record)


def get_script(harness: Any, proof_id: str) -> dict[str, Any]:
    case = harness.case()
    record = _find_proof(case, proof_id)
    path, _rel = _proof_path(harness, str(case.get("id", "case")), str(record["id"]))
    harness.store.assert_state_path(path)
    if not path.is_file():
        raise HarnessError(f"proof script file for {record['id']} is missing from .kaiken/proofs.")
    text = path.read_text(encoding="utf-8")
    if _script_hash(text) != str(record.get("sha256") or ""):
        raise HarnessError(
            f"proof script {record['id']} changed on disk after it was saved. Save the new "
            "version as its own proof script and run that one."
        )
    return {**record, "script": text}


def _script_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _finding_target(case: dict[str, Any], hypothesis_id: str) -> str:
    raw = case.get("hypotheses")
    for item in raw if isinstance(raw, list) else []:
        if isinstance(item, dict) and hypothesis_id and str(item.get("id", "")) == hypothesis_id:
            return str(item.get("target") or "")
    return ""


def _reported_finding(case: dict[str, Any]) -> str:
    """The finding the report is about, so a retest is tied to it by default."""
    report = case.get("report")
    wanted = str(report.get("hypothesis_id") or "").strip() if isinstance(report, dict) else ""
    return wanted if _finding_target(case, wanted) else ""


def _confirmed_before(case: dict[str, Any], script_sha: str, hypothesis_id: str) -> bool:
    """True when this exact script already confirmed the bug, for this finding if one is named."""
    evidence = case.get("evidence")
    for item in evidence if isinstance(evidence, list) else []:
        if not isinstance(item, dict) or item.get("kind") != "engine_proof":
            continue
        meta = item.get("engine_proof")
        if (
            isinstance(meta, dict)
            and meta.get("source") == "proof_script"
            and meta.get("outcome") == "confirmed"
            and meta.get("script_sha256") == script_sha
            and (not hypothesis_id or item.get("hypothesis_id") == hypothesis_id)
        ):
            return True
    return False


def list_scripts(harness: Any) -> list[dict[str, Any]]:
    return [dict(item) for item in _list_proofs(harness.case()) if isinstance(item, dict)]


# ---- traffic helpers --------------------------------------------------------


def _request_of(entry: dict[str, Any]) -> dict[str, Any]:
    raw = entry.get("request")
    return raw if isinstance(raw, dict) else {}


def _route_of(entry: dict[str, Any]) -> tuple[str, str, str, int, str] | None:
    request = _request_of(entry)
    method = str(request.get("method") or "").upper()
    url = str(request.get("url") or "")
    if not method or not url or method in _OPAQUE_METHODS:
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    scheme = parts.scheme.lower()
    port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    return (method, scheme, (parts.hostname or "").lower(), port, path)


def _route_label(route: tuple[str, str, str, int, str] | None) -> str:
    if route is None:
        return ""
    method, scheme, host, port, path = route
    return f"{method} {scheme}://{host}:{port}{path}"


def _requests_differ(first: dict[str, Any], second: dict[str, Any]) -> bool:
    if str(first.get("method") or "").upper() != str(second.get("method") or "").upper():
        return True
    if str(first.get("url") or "") != str(second.get("url") or ""):
        return True
    if str(first.get("body") or "") != str(second.get("body") or ""):
        return True
    first_headers = first.get("headers")
    second_headers = second.get("headers")
    a = first_headers if isinstance(first_headers, dict) else {}
    b = second_headers if isinstance(second_headers, dict) else {}
    return {str(k).lower(): v for k, v in a.items()} != {str(k).lower(): v for k, v in b.items()}


def _valid_entries(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [entry for entry in entries if _route_of(entry) is not None]


def _response_status(entry: dict[str, Any]) -> int | None:
    response = entry.get("response")
    if not isinstance(response, dict):
        return None
    status = response.get("status")
    return status if isinstance(status, int) and not isinstance(status, bool) else None


def _no_traffic(label: str, entries: list[dict[str, Any]]) -> str:
    if any(str(_request_of(entry).get("method") or "").upper() == "TLS" for entry in entries):
        return (
            f"{label} run used HTTPS, where the sandbox relay sees only host and port. Prove "
            "this target with recorded kaiken HTTP requests instead of a script"
        )
    return f"{label} run recorded no HTTP traffic"


def _traffic_pair(
    attack_entries: list[dict[str, Any]],
    control_entries: list[dict[str, Any]],
    *,
    attack_label: str = "attack",
    control_label: str = "control",
    target: str = "",
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str]:
    """Find one attack and one control request on the same route that differ.

    Shared setup requests, such as a login both runs send, are skipped. When the
    script belongs to a finding, the pair must also fit that finding's target.
    """
    from kaiken.gates import _request_fits_target

    attacks = _valid_entries(attack_entries)
    controls = _valid_entries(control_entries)
    if not attacks:
        return None, None, _no_traffic(attack_label, attack_entries)
    if not controls:
        return None, None, _no_traffic(control_label, control_entries)
    same_request = off_target = False
    for attack in attacks:
        for control in controls:
            if _route_of(attack) != _route_of(control):
                continue
            if not _requests_differ(_request_of(attack), _request_of(control)):
                same_request = True
                continue
            if target and not (
                _request_fits_target(target, _request_of(attack))
                and _request_fits_target(target, _request_of(control))
            ):
                off_target = True
                continue
            return attack, control, ""
    if off_target:
        return (
            None,
            None,
            f"{attack_label} and {control_label} did not reach the finding's target {target!r}",
        )
    if same_request:
        return (
            None,
            None,
            (
                f"{attack_label} and {control_label} sent the same request; "
                "they must reach the same route with a different payload or user. The sandbox "
                "relay does not record request bodies, so a difference only in the body is not "
                "visible here"
            ),
        )
    return (
        None,
        None,
        (
            f"{attack_label} and {control_label} traffic did not reach the same route with a "
            "different payload or user"
        ),
    )


def _marker_hash(marker: str) -> str:
    return hashlib.sha256(marker.encode("utf-8")).hexdigest()


def _wait_entries(
    harness: Any,
    case_id: str,
    before: int,
    sandbox: Any,
) -> list[dict[str, Any]]:
    entries = traffic.entries_after(harness, case_id, before)
    if entries or getattr(sandbox, "traffic_recorder", None) is None:
        return entries
    deadline = time.monotonic() + MAX_TRAFFIC_WAIT_SECONDS
    while time.monotonic() < deadline and not entries:
        time.sleep(0.05)
        entries = traffic.entries_after(harness, case_id, before)
    return entries


def _run_mode(
    harness: Any,
    sandbox: Any,
    script: str,
    marker: str,
    *,
    mode: str,
    variant: str,
    timeout: int,
    case_id: str,
) -> dict[str, Any]:
    before = traffic.highest_traffic_number(harness, case_id)
    env = {
        "KAIKEN_MARKER": marker,
        "KAIKEN_MODE": mode,
        "KAIKEN_CONTROL": "1" if mode == "control" else "0",
        "KAIKEN_VARIANT": variant,
    }
    # Scripts saved before 0.8.0 read the old names. Without them such a script stays quiet,
    # and a quiet script in a retest reads as "the bug is gone".
    env.update({name.replace("KAIKEN_", "GOTIQ_", 1): value for name, value in env.items()})
    result: dict[str, Any] = {
        "mode": mode,
        "variant": variant,
        "exit_code": None,
        "timed_out": False,
        "marker_seen": False,
        "error": "",
        "entries": [],
        "request_ids": [],
    }
    try:
        outcome = sandbox.run_python(script, timeout=timeout, env=env)
    except (HarnessError, OSError, subprocess.SubprocessError) as exc:
        result["error"] = str(exc)
        return result
    output = getattr(outcome, "output", "") or ""
    exit_code = getattr(outcome, "exit_code", None)
    result["exit_code"] = exit_code if isinstance(exit_code, int) else None
    result["timed_out"] = bool(getattr(outcome, "timed_out", False))
    result["marker_seen"] = marker in output
    entries = _wait_entries(harness, case_id, before, sandbox)
    result["entries"] = entries
    result["request_ids"] = [str(entry.get("id")) for entry in entries if entry.get("id")]
    return result


def _crashed(run: dict[str, Any]) -> bool:
    return bool(run.get("error") or run.get("timed_out") or run.get("exit_code") != 0)


def _crash_reason(label: str, run: dict[str, Any]) -> str:
    if run.get("error"):
        return f"{label} run failed: {run['error']}"
    if run.get("timed_out"):
        return f"{label} run timed out"
    return f"{label} run crashed (exit code {run.get('exit_code')})"


def _mode_summary(run: dict[str, Any]) -> dict[str, Any]:
    entries = _valid_entries(run.get("entries") or [])
    first = entries[0] if entries else {}
    return {
        "mode": run.get("mode"),
        "variant": run.get("variant"),
        "exit_code": run.get("exit_code"),
        "timed_out": bool(run.get("timed_out")),
        "marker_seen": bool(run.get("marker_seen")),
        "request_ids": list(run.get("request_ids") or []),
        "request_id": str(first.get("id") or ""),
        "route": _route_label(_route_of(first)) if first else "",
        "error": str(run.get("error") or ""),
    }


def _exchange_for(entry: dict[str, Any] | None, harness: Any) -> dict[str, Any] | None:
    if entry is None:
        return None
    from kaiken.service import _exchange_snapshot

    return _exchange_snapshot(entry, harness.store.redact_key())


def _add_engine_evidence(
    harness: Any,
    case: dict[str, Any],
    *,
    summary: str,
    reference: str,
    role: str,
    request_id: str,
    entry: dict[str, Any] | None,
    metadata: dict[str, Any],
    stage: str,
    hypothesis_id: str = "",
) -> dict[str, Any]:
    exchange = _exchange_for(entry, harness)
    item: dict[str, Any] = {
        "kind": "engine_proof",
        "summary": summary,
        "reference": reference,
        "redacted": False,
        "recorded": exchange is not None,
        "stage": stage,
        "role": role,
        "engine_proof": metadata,
        "request_via": str((entry or {}).get("via") or "shell"),
    }
    if request_id:
        item["request_id"] = request_id
    if exchange is not None:
        item["exchange"] = exchange
    if role in ("attack", "control"):
        item["account"] = "sandbox"
    if hypothesis_id:
        item["hypothesis_id"] = hypothesis_id
    added = harness.store.add_item(case, "evidence", item)
    if hypothesis_id:
        hyp = harness._find_hypothesis(case, hypothesis_id)
        ids = hyp.setdefault("evidence_ids", [])
        if isinstance(ids, list) and added["id"] not in ids:
            ids.append(added["id"])
    return added


# ---- box 6.6: run a saved proof script twice -------------------------------


def run_proof_script(
    harness: Any,
    *,
    proof_id: str = "",
    script: str = "",
    name: str = "",
    hypothesis_id: str = "",
    timeout: int = DEFAULT_PROOF_TIMEOUT,
    sandbox: Any = None,
) -> dict[str, Any]:
    if (
        not isinstance(timeout, int)
        or isinstance(timeout, bool)
        or not 1 <= timeout <= MAX_PROOF_TIMEOUT
    ):
        raise HarnessError(f"timeout must be between 1 and {MAX_PROOF_TIMEOUT} seconds")
    if proof_id and script:
        raise HarnessError("pass proof_id or script, not both.")
    if not proof_id:
        if not script:
            raise HarnessError("proof_id or script is required.")
        saved = save_script(harness, script, name=name, hypothesis_id=hypothesis_id)
        proof_id = str(saved["id"])
    if sandbox is None:
        raise HarnessError("sandbox is required to run a proof script")
    loaded = get_script(harness, proof_id)
    case = harness.case()
    if case.get("status") == "closed":
        raise HarnessError("This case is closed. Start a new case with `kaiken new`.")
    proof_text = str(loaded["script"])
    enforce_roe(case, tool="proof_script", command=proof_text, root=harness.store.root)
    script_sha = str(loaded["sha256"])
    proof_name = str(loaded.get("name", proof_id))
    linked = hypothesis_id.strip() if isinstance(hypothesis_id, str) else ""
    linked = linked or str(loaded.get("hypothesis_id") or "")
    if linked:
        harness._find_hypothesis(case, linked)
    case_id = str(case.get("id", ""))
    marker = f"KAIKEN-PROOF-{secrets.token_hex(16)}"
    started = now_iso()

    attack = _run_mode(
        harness,
        sandbox,
        proof_text,
        marker,
        mode="attack",
        variant="old",
        timeout=timeout,
        case_id=case_id,
    )
    control = _run_mode(
        harness,
        sandbox,
        proof_text,
        marker,
        mode="control",
        variant="old",
        timeout=timeout,
        case_id=case_id,
    )

    outcome = "confirmed"
    reason = ""
    attack_entry: dict[str, Any] | None = None
    control_entry: dict[str, Any] | None = None
    if _crashed(attack):
        outcome, reason = "unclear", _crash_reason("attack", attack)
    elif _crashed(control):
        outcome, reason = "unclear", _crash_reason("control", control)
    elif control["marker_seen"]:
        outcome = "failed"
        reason = "control run printed the marker; the script cannot tell control from attack"
    elif not attack["marker_seen"]:
        outcome = "failed"
        reason = "attack run exited cleanly but did not print the marker"
    else:
        attack_entry, control_entry, pair_problem = _traffic_pair(
            attack.get("entries") or [],
            control.get("entries") or [],
            target=_finding_target(case, linked),
        )
        if not pair_problem and linked:
            pair_problem = _off_target(case, linked, attack_entry)
        if pair_problem:
            outcome, reason = "unclear", pair_problem

    result: dict[str, Any] = {
        "outcome": outcome,
        "reason": reason,
        "proof_id": proof_id,
        "proof_name": proof_name,
        "script_sha256": script_sha,
        "marker_sha256": _marker_hash(marker),
        "attack": _mode_summary(attack),
        "control": _mode_summary(control),
        "attack_request_id": "",
        "control_request_id": "",
        "evidence_ids": [],
        "ran_at": started,
    }
    if attack_entry is not None and control_entry is not None:
        result["attack_request_id"] = str(attack_entry.get("id") or "")
        result["control_request_id"] = str(control_entry.get("id") or "")
        result["route"] = _route_label(_route_of(attack_entry))

    with harness.store.edit_lock():
        fresh = harness.case()
        if fresh.get("status") == "closed":
            raise HarnessError("This case is closed. Start a new case with `kaiken new`.")
        if outcome == "confirmed" and attack_entry is not None and control_entry is not None:
            if linked:
                harness._find_hypothesis(fresh, linked)
            evidence_ids: list[str] = []
            for role, entry, seen, mode_run in (
                ("attack", attack_entry, True, attack),
                ("control", control_entry, False, control),
            ):
                request_id = str(entry.get("id") or "")
                meta = {
                    "version": 1,
                    "outcome": "confirmed",
                    "source": "proof_script",
                    "script_id": proof_id,
                    "script_name": proof_name,
                    "script_sha256": script_sha,
                    "marker_sha256": _marker_hash(marker),
                    "marker_seen": seen,
                    "role": role,
                    "mode": mode_run["mode"],
                    "variant": "old",
                    "request_id": request_id,
                    "route": _route_label(_route_of(entry)),
                    "ran_at": started,
                }
                summary = f"Proof script {proof_id} ({proof_name}) {role} run " + (
                    "printed the run marker." if seen else "did not print the run marker."
                )
                added = _add_engine_evidence(
                    harness,
                    fresh,
                    summary=summary,
                    reference=f"proof:{proof_id} request:{request_id}",
                    role=role,
                    request_id=request_id,
                    entry=entry,
                    metadata=meta,
                    stage=str(fresh.get("stage", "")),
                    hypothesis_id=linked,
                )
                evidence_ids.append(str(added["id"]))
            result["evidence_ids"] = evidence_ids
            harness.store.append_audit(
                fresh,
                "proof_script",
                f"{proof_id}: confirmed ({', '.join(evidence_ids)})",
            )
        else:
            harness.store.append_audit(
                fresh, "proof_script", f"{proof_id}: {outcome} ({reason[:120]})"
            )
        harness.store.save_case(fresh)
    return result


def format_retest_result(result: dict[str, Any]) -> str:
    outcome = str(result.get("outcome", "unclear"))
    run = result.get("run")
    lines = [f"Retest result: {outcome}."]
    if result.get("reason"):
        lines.append(f"Reason: {result['reason']}")
    if isinstance(run, dict):
        lines.append(f"- Run: {run.get('id', '?')} (source: {run.get('source', '?')}).")
        for item in run.get("variants") or []:
            if not isinstance(item, dict):
                continue
            label = str(item.get("variant", "?"))
            state = "works" if item.get("works", item.get("marker_seen")) else "does not work"
            req = item.get("request_id") or "no request"
            lines.append(f"- Variant {label}: {state}, request {req}.")
        normal = run.get("normal")
        if isinstance(normal, dict):
            lines.append(
                f"- Normal request: {'works' if normal.get('ok') else 'failed'}, "
                f"request {normal.get('request_id') or 'no request'}."
            )
    if result.get("evidence_ids"):
        lines.append(
            "- Retest engine evidence: " + ", ".join(str(x) for x in result["evidence_ids"]) + "."
        )
    if outcome == "unclear":
        lines.append("An unclear retest never closes a finding. Fix the run and try again.")
    return "\n".join(lines)


def format_proof_result(result: dict[str, Any]) -> str:
    outcome = str(result.get("outcome", "unclear"))
    proof_id = str(result.get("proof_id", ""))
    lines = [f"Proof script {proof_id}: {outcome}."]
    if result.get("reason"):
        lines.append(f"Reason: {result['reason']}")
    for label in ("attack", "control"):
        info = result.get(label)
        if not isinstance(info, dict):
            continue
        state = "crashed" if info.get("exit_code") not in (0, None) else "exit 0"
        if info.get("timed_out"):
            state = "timed out"
        marker = "marker printed" if info.get("marker_seen") else "no marker"
        req = info.get("request_id") or "no request"
        lines.append(f"- {label.capitalize()} run: {state}, {marker}, request {req}.")
    if result.get("route"):
        lines.append(f"- Shared route: {result['route']}.")
    if result.get("evidence_ids"):
        lines.append(
            "- Engine proof evidence: " + ", ".join(str(x) for x in result["evidence_ids"]) + "."
        )
    return "\n".join(lines)


# ---- box 6.7: retest by running the saved proof ----------------------------


def _is_trouble(status: int | None) -> bool:
    """Rate limits and server errors say nothing about whether the bug is fixed."""
    return status is not None and (status == 429 or status >= 500)


def _server_trouble(runs: list[dict[str, Any]]) -> int | None:
    for run in runs:
        for entry in _valid_entries(run.get("entries") or []):
            status = _response_status(entry)
            if _is_trouble(status):
                return status
    return None


def _off_target(case: dict[str, Any], hypothesis_id: str, entry: dict[str, Any] | None) -> str:
    """Why a recorded proof request cannot count for this hypothesis, or "" when it can."""
    from kaiken.tools import target_fit_problem

    request = _request_of(entry or {})
    return target_fit_problem(
        case,
        hypothesis_id,
        method=str(request.get("method") or ""),
        url=str(request.get("url") or ""),
    )


def _run_variant_check(
    old_entry: dict[str, Any] | None,
    entries: list[dict[str, Any]],
    label: str,
) -> str:
    valid = _valid_entries(entries)
    if not valid:
        return f"variant {label} run recorded no HTTP traffic"
    if old_entry is None:
        return ""
    old_route = _route_of(old_entry)
    if any(_route_of(entry) == old_route for entry in valid):
        return ""
    return f"variant {label} did not reach the same route as the old proof"


def _finalize_retest(
    harness: Any,
    *,
    run: dict[str, Any],
    source: str,
    proof_id: str,
    script_sha: str,
    hypothesis_id: str,
    revision: str,
    security_property: str,
    outcome: str,
    poc: bool | None,
    prop: bool | None,
    primary_entry: dict[str, Any] | None,
    metadata_extra: dict[str, Any],
) -> dict[str, Any]:
    with harness.store.edit_lock():
        case = harness.case()
        if case.get("status") == "closed":
            raise HarnessError("This case is closed. Start a new case with `kaiken new`.")
        existing_raw = case.get("retest")
        existing: dict[str, Any] = dict(existing_raw) if isinstance(existing_raw, dict) else {}
        revision_text = (
            revision.strip()
            if isinstance(revision, str) and revision.strip()
            else str(existing.get("revision") or "").strip() or "current"
        )
        property_text = (
            security_property.strip()
            if isinstance(security_property, str) and security_property.strip()
            else str(existing.get("security_property") or "").strip()
            or "The reported issue no longer reproduces and the normal feature still works."
        )
        if hypothesis_id:
            harness._find_hypothesis(case, hypothesis_id)
        request_id = str(primary_entry.get("id") or "") if primary_entry else ""
        route = _route_label(_route_of(primary_entry)) if primary_entry is not None else ""
        meta = {
            "version": 1,
            "outcome": outcome,
            "source": source,
            "run_id": run["id"],
            "proof_id": proof_id,
            "script_sha256": script_sha,
            "request_id": request_id,
            "route": route,
            "revision": revision_text,
            "ran_at": run["ran_at"],
            **metadata_extra,
        }
        summary = f"Harness retest run {run['id']} from {source} proof ended {outcome}."
        added = _add_engine_evidence(
            harness,
            case,
            summary=summary,
            reference=f"retest:{run['id']} request:{request_id}",
            role="retest",
            request_id=request_id,
            entry=primary_entry,
            metadata=meta,
            stage="retest",
            hypothesis_id=hypothesis_id,
        )
        evidence_ids = [str(added["id"])]
        run["evidence_ids"] = evidence_ids
        retest = existing
        retest.update(
            {
                "outcome": outcome,
                "revision": revision_text,
                "security_property": property_text,
                "evidence_ids": evidence_ids,
                "run": run,
            }
        )
        if poc is None:
            retest.pop("poc_passed", None)
        else:
            retest["poc_passed"] = poc
        if prop is None:
            retest.pop("property_passed", None)
        else:
            retest["property_passed"] = prop
        case["retest"] = retest
        harness.store.append_audit(
            case, "retest", f"{run['id']}: {outcome} ({source}, {evidence_ids[0]})"
        )
        harness.store.save_case(case)
    return {
        "outcome": outcome,
        "run": run,
        "evidence_ids": evidence_ids,
        "reason": str(run.get("reason") or ""),
        "revision": revision_text,
        "security_property": property_text,
    }


def _variant_record(name: str, run: dict[str, Any], entry: dict[str, Any] | None) -> dict[str, Any]:
    info = _mode_summary(run)
    return {
        "variant": name,
        "mode": "attack",
        "request_id": str(entry.get("id") or "") if entry else info["request_id"],
        "request_ids": info["request_ids"],
        "exit_code": info["exit_code"],
        "timed_out": info["timed_out"],
        "marker_seen": info["marker_seen"],
        "status": _response_status(entry) if entry else None,
        "route": info["route"],
    }


def run_script_retest(
    harness: Any,
    *,
    proof_id: str,
    sandbox: Any,
    timeout: int = DEFAULT_PROOF_TIMEOUT,
    hypothesis_id: str = "",
    revision: str = "",
    security_property: str = "",
) -> dict[str, Any]:
    if (
        not isinstance(timeout, int)
        or isinstance(timeout, bool)
        or not 1 <= timeout <= MAX_PROOF_TIMEOUT
    ):
        raise HarnessError(f"timeout must be between 1 and {MAX_PROOF_TIMEOUT} seconds")
    loaded = get_script(harness, proof_id)
    case = harness.case()
    if case.get("status") == "closed":
        raise HarnessError("This case is closed. Start a new case with `kaiken new`.")
    proof_text = str(loaded["script"])
    enforce_roe(case, tool="proof_script", command=proof_text, root=harness.store.root)
    script_sha = str(loaded["sha256"])
    linked = hypothesis_id.strip() if isinstance(hypothesis_id, str) else ""
    linked = linked or str(loaded.get("hypothesis_id") or "") or _reported_finding(case)
    if linked:
        harness._find_hypothesis(case, linked)
    case_id = str(case.get("id", ""))
    confirmed_before = _confirmed_before(case, script_sha, linked)
    marker = f"KAIKEN-RETEST-{secrets.token_hex(16)}"
    started = now_iso()

    old = _run_mode(
        harness,
        sandbox,
        proof_text,
        marker,
        mode="attack",
        variant="old",
        timeout=timeout,
        case_id=case_id,
    )
    control = _run_mode(
        harness,
        sandbox,
        proof_text,
        marker,
        mode="control",
        variant="old",
        timeout=timeout,
        case_id=case_id,
    )
    variant_runs: list[tuple[str, dict[str, Any]]] = []
    for variant_name in ("v1", "v2"):
        variant_runs.append(
            (
                variant_name,
                _run_mode(
                    harness,
                    sandbox,
                    proof_text,
                    marker,
                    mode="attack",
                    variant=variant_name,
                    timeout=timeout,
                    case_id=case_id,
                ),
            )
        )
    normal = _run_mode(
        harness,
        sandbox,
        proof_text,
        marker,
        mode="normal",
        variant="old",
        timeout=timeout,
        case_id=case_id,
    )

    reason = ""
    outcome = ""
    for label, mode_run in (("old", old), ("control", control), *variant_runs, ("normal", normal)):
        if _crashed(mode_run):
            outcome, reason = "unclear", _crash_reason(label, mode_run)
            break
    if not outcome and control["marker_seen"]:
        outcome = "unclear"
        reason = "control run printed the marker; the script cannot tell control from attack"
    # The compared attack request, not a shared setup request, stands for the old proof.
    old_entry, _control_entry, pair_problem = _traffic_pair(
        old.get("entries") or [],
        control.get("entries") or [],
        target=_finding_target(case, linked),
    )
    if not pair_problem and linked:
        pair_problem = _off_target(case, linked, old_entry)
    if not outcome and pair_problem:
        outcome, reason = "unclear", f"old proof traffic check: {pair_problem}"
    if old_entry is None:
        valid_old = _valid_entries(old.get("entries") or [])
        old_entry = valid_old[0] if valid_old else None
    if not outcome:
        for label, mode_run in variant_runs:
            problem = _run_variant_check(old_entry, mode_run.get("entries") or [], label)
            if problem:
                outcome, reason = "unclear", problem
                break
    if not outcome:
        normal_entries = _valid_entries(normal.get("entries") or [])
        if not normal_entries:
            outcome, reason = "unclear", _no_traffic("normal", normal.get("entries") or [])
        else:
            # Setup requests come first, so the last answer is the feature itself.
            status = _response_status(normal_entries[-1])
            if status is None or not 200 <= status < 400:
                outcome = "unclear"
                reason = f"normal request failed with status {status if status is not None else 'unknown'}"

    old_works = bool(old.get("marker_seen"))
    working_variants = [name for name, mode_run in variant_runs if mode_run.get("marker_seen")]
    if not outcome:
        failing = _server_trouble([old, *(mode_run for _, mode_run in variant_runs)])
        if old_works:
            outcome = "reproduced"
        elif working_variants:
            outcome = "partly_reproduced"
        elif failing:
            outcome = "unclear"
            reason = f"the app answered {failing}, so a quiet proof does not show a fix"
        elif not confirmed_before:
            outcome = "unclear"
            reason = (
                f"proof script {proof_id} never confirmed "
                + (f"{linked} " if linked else "the bug ")
                + "before the fix, so a quiet run does not show a fix. Run the proof script "
                "against the version that still has the bug first"
            )
        else:
            outcome = "not_reproduced"
    if outcome == "reproduced":
        poc, prop = True, False
    elif outcome == "partly_reproduced":
        poc, prop = False, False
    elif outcome == "not_reproduced":
        poc, prop = False, True
    else:
        poc, prop = None, None

    normal_entries = _valid_entries(normal.get("entries") or [])
    normal_entry = normal_entries[-1] if normal_entries else None
    normal_status = _response_status(normal_entry) if normal_entry else None
    normal_ok = bool(
        normal_entry is not None
        and normal.get("exit_code") == 0
        and not normal.get("timed_out")
        and normal_status is not None
        and 200 <= normal_status < 400
    )
    run_id = f"RT-{secrets.token_hex(4)}"
    variants_payload = []
    for name, mode_run in (("old", old), *variant_runs):
        entries = _valid_entries(mode_run.get("entries") or [])
        variants_payload.append(_variant_record(name, mode_run, entries[0] if entries else None))
    control_entries = _valid_entries(control.get("entries") or [])
    control_entry = control_entries[0] if control_entries else None
    run: dict[str, Any] = {
        "id": run_id,
        "ran_at": started,
        "source": "script",
        "proof_id": proof_id,
        "script_sha256": script_sha,
        "hypothesis_id": linked,
        "outcome": outcome,
        "poc_passed": poc,
        "property_passed": prop,
        "reason": reason,
        "variants": variants_payload,
        "control": _variant_record("control", control, control_entry),
        "normal": {
            "mode": "normal",
            "request_id": str(normal_entry.get("id") or "") if normal_entry else "",
            "request_ids": [
                str(entry.get("id")) for entry in normal.get("entries") or [] if entry.get("id")
            ],
            "exit_code": normal.get("exit_code"),
            "timed_out": bool(normal.get("timed_out")),
            "status": normal_status,
            "ok": normal_ok,
        },
        "traffic_ids": sorted(
            {
                str(entry.get("id"))
                for label_run in (old, control, normal, *(r for _, r in variant_runs))
                for entry in label_run.get("entries") or []
                if entry.get("id")
            },
            key=lambda value: int(value.split("-")[-1]) if value.split("-")[-1].isdigit() else 0,
        ),
        "evidence_ids": [],
    }
    return _finalize_retest(
        harness,
        run=run,
        source="script",
        proof_id=proof_id,
        script_sha=script_sha,
        hypothesis_id=linked,
        revision=revision,
        security_property=security_property,
        outcome=outcome,
        poc=poc,
        prop=prop,
        primary_entry=old_entry or normal_entry or control_entry,
        metadata_extra={
            "proof_name": str(loaded.get("name", proof_id)),
            "marker_sha256": _marker_hash(marker),
            "variants": {item["variant"]: item["marker_seen"] for item in variants_payload},
        },
    )


# ---- recorded request retest -----------------------------------------------


def _clean_spec(spec: Any, *, label: str) -> dict[str, Any]:
    if not isinstance(spec, dict):
        raise HarnessError(f"{label} must be a request object with method, url, headers, body.")
    method = str(spec.get("method") or "GET").strip().upper()
    url = str(spec.get("url") or "").strip()
    if not url:
        raise HarnessError(f"{label} needs a url.")
    raw_headers = spec.get("headers")
    headers: dict[str, str] = {}
    if raw_headers is not None:
        if not isinstance(raw_headers, dict):
            raise HarnessError(f"{label} headers must be an object.")
        for key, value in raw_headers.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise HarnessError(f"{label} headers must map strings to strings.")
            headers[key] = value
    body = spec.get("body")
    if body is not None and not isinstance(body, str):
        raise HarnessError(f"{label} body must be a string.")
    identity = spec.get("identity")
    if identity is not None and not isinstance(identity, str):
        raise HarnessError(f"{label} identity must be text.")
    return {
        "method": method,
        "url": url,
        "headers": headers,
        "body": body,
        "identity": (identity or "").strip(),
    }


def _same_feature(old_spec: dict[str, Any], spec: dict[str, Any], target: str) -> bool:
    """True when a retest request exercises the feature the proof was about.

    Same origin, and either the same path or a path that fits the finding's target.
    The method may differ, for example a read that shows the feature still works.
    """
    from kaiken.gates import _request_fits_target

    old_route = _route_of({"request": old_spec})
    route = _route_of({"request": spec})
    if old_route is None or route is None or route[1:4] != old_route[1:4]:
        return False
    if route[4] == old_route[4]:
        return True
    if not target:
        return _shape(route[4]) == _shape(old_route[4])
    return _request_fits_target(target, {"method": old_route[0], "url": spec["url"]}) or (
        _shape(route[4]) == _shape(old_route[4])
    )


def _shape(path: str) -> str:
    """The path with record ids replaced, so /orders/2 and /orders/7 are one feature."""
    return "/".join(
        "{id}" if re.fullmatch(r"\d+|[0-9a-fA-F-]{16,}", part) else part for part in path.split("/")
    )


def _spec_from_entry(entry: dict[str, Any]) -> dict[str, Any]:
    request = _request_of(entry)
    raw_headers = request.get("headers")
    headers = (
        {str(k): str(v) for k, v in raw_headers.items() if isinstance(v, str)}
        if isinstance(raw_headers, dict)
        else {}
    )
    body = request.get("body") if isinstance(request.get("body"), str) else None
    return {
        "method": str(request.get("method") or "GET").upper(),
        "url": str(request.get("url") or ""),
        "headers": headers,
        "body": body or None,
        "identity": str(request.get("identity") or ""),
    }


def _has_redacted(spec: dict[str, Any]) -> bool:
    from kaiken.tools import _REDACTED_HEADER_RE

    for value in [spec.get("url"), spec.get("body"), *spec.get("headers", {}).values()]:
        if isinstance(value, str) and _REDACTED_HEADER_RE.search(value):
            return True
    return False


def _auto_variants(spec: dict[str, Any], original_entry: dict[str, Any]) -> list[dict[str, Any]]:
    """Build two payload variants from a recorded request where meaningful."""
    variants: list[dict[str, Any]] = []
    method = str(spec.get("method") or "GET")
    url = str(spec.get("url") or "")
    headers = dict(spec.get("headers") or {})
    body = spec.get("body")
    # Query text variants, for example SSRF fetch payloads.
    if "?" in url:
        base, query = url.split("?", 1)
        pairs = parse_qsl(query, keep_blank_values=True)
        changed_query = False
        for name, value in pairs:
            if "127.0.0.1" in value:
                alt = dict(pairs)
                alt[name] = value.replace("127.0.0.1", "localhost")
                variants.append(
                    {
                        "method": method,
                        "url": f"{base}?{urlencode(list(alt.items()), doseq=True)}",
                        "headers": dict(headers),
                        "body": body,
                    }
                )
                alt2 = dict(pairs)
                if "/internal/secret" in value:
                    alt2[name] = value.replace("/internal/secret", "/internal/secret/")
                else:
                    alt2[name] = value.replace("127.0.0.1", "[::1]")
                variants.append(
                    {
                        "method": method,
                        "url": f"{base}?{urlencode(list(alt2.items()), doseq=True)}",
                        "headers": dict(headers),
                        "body": body,
                    }
                )
                changed_query = True
                break
        if not changed_query:
            for name, value in pairs:
                if re.fullmatch(r"-?\d+", value):
                    number = int(value)
                    nums = (-2, -5) if number == -1 else (number + 1, number + 2)
                    for n in nums:
                        alt = dict(pairs)
                        alt[name] = str(n)
                        variants.append(
                            {
                                "method": method,
                                "url": f"{base}?{urlencode(list(alt.items()), doseq=True)}",
                                "headers": dict(headers),
                                "body": body,
                            }
                        )
                    changed_query = True
                    break
        if changed_query:
            return _dedupe_variants(variants)
    # JSON body numeric field variants, for example negative quantity payloads.
    if isinstance(body, str) and body.lstrip().startswith(("{", "[")):
        try:
            data = json.loads(body)
        except ValueError:
            data = None
        if isinstance(data, dict):
            for key, value in data.items():
                if isinstance(value, int) and not isinstance(value, bool):
                    nums = (-2, -5) if value == -1 else (value + 1, value + 2)
                    for n in nums:
                        mutated = dict(data)
                        mutated[key] = n
                        variants.append(
                            {
                                "method": method,
                                "url": url,
                                "headers": dict(headers),
                                "body": json.dumps(mutated),
                            }
                        )
                    return _dedupe_variants(variants)
    # Path id variants, for example /api/orders/2.
    if re.search(r"/\d+(?=$|[?#])", url):
        match = re.search(r"/(\d+)(?=$|[?#])", url)
        if match:
            current = int(match.group(1))
            for n in (current + 1, current + 2):
                mutated_url = url[: match.start(1)] + str(n) + url[match.end(1) :]
                variants.append(
                    {
                        "method": method,
                        "url": mutated_url,
                        "headers": dict(headers),
                        "body": body,
                    }
                )
            return _dedupe_variants(variants)
    if original_entry.get("id"):
        pass
    return _dedupe_variants(variants)


def _dedupe_variants(variants: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in variants:
        key = json.dumps(
            [item.get("method"), item.get("url"), item.get("headers"), item.get("body")],
            sort_keys=True,
            default=str,
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def _require_retest_route(
    case: dict[str, Any],
    hypothesis_id: str,
    old_spec: dict[str, Any],
    variant_specs: list[dict[str, Any]],
) -> None:
    """The old proof and every variant test the finding's own route. Only object ids may change."""
    from kaiken.tools import absolute_url, target_fit_problem

    old_url = str(old_spec["url"])
    problem = target_fit_problem(case, hypothesis_id, method=str(old_spec["method"]), url=old_url)
    if problem:
        raise HarnessError(f"refused: the old proof {problem} This retest was not sent.")
    parts = urlsplit(old_url)
    shape = "/".join(
        "{id}" if _OBJECT_ID_RE.fullmatch(segment) else segment for segment in parts.path.split("/")
    )
    same_route = f"{old_spec['method']} {shape or '/'} on {parts.scheme}://{parts.netloc}"
    for index, spec in enumerate(variant_specs, 1):
        url = absolute_url(case, str(spec["url"]))
        problem = target_fit_problem(case, hypothesis_id, method=str(spec["method"]), url=url)
        if problem and target_mismatch(same_route, str(spec["method"]), url):
            raise HarnessError(f"refused: variant {index} {problem} This retest was not sent.")


def _execute_spec(
    harness: Any,
    spec: dict[str, Any],
    *,
    hypothesis_id: str,
    default_headers: dict[str, str] | None,
    secret_header_names: frozenset[str],
    pacer: Any,
    proxy: str,
    tls_cert: str,
    identity: str = "",
    cookie_jar: str = "",
) -> Any:
    from kaiken.tools import _http_exchange

    return _http_exchange(
        harness,
        method=str(spec.get("method") or "GET"),
        url=str(spec.get("url") or ""),
        headers=dict(spec.get("headers") or {}),
        body=spec.get("body"),
        hypothesis_id=hypothesis_id,
        pacer=pacer,
        default_headers=default_headers,
        secret_header_names=secret_header_names,
        proxy=proxy,
        identity=identity or "operator",
        cookie_jar=cookie_jar,
        tls_cert=tls_cert,
    )


def _json_shape(text: Any) -> frozenset[str] | None:
    """The field names of a JSON object answer, or None for anything else."""
    if not isinstance(text, str) or not text.lstrip().startswith("{"):
        return None
    try:
        parsed = json.loads(text)
    except (ValueError, RecursionError):
        return None
    return frozenset(str(key) for key in parsed) if isinstance(parsed, dict) else None


def _recorded_works(outcome: Any, baseline: dict[str, Any]) -> bool:
    """True when the answer still looks like the one that proved the bug."""
    status = getattr(outcome, "status", None)
    if not isinstance(status, int) or isinstance(status, bool):
        return False
    baseline_status = _response_status(baseline)
    if baseline_status is None or status != baseline_status:
        return False
    raw_response = baseline.get("response")
    before = _json_shape(raw_response.get("body") if isinstance(raw_response, dict) else "")
    if before is None:
        return True
    after = _json_shape(getattr(outcome, "body", "") or "")
    # Same status with none of the old fields, for example only an error, is a refusal.
    return after is None or bool(before & after)


def _sent_login(spec: dict[str, Any]) -> bool:
    return str(spec.get("identity") or "operator").lower() != "none"


def _login_refused(outcome: Any, baseline: dict[str, Any]) -> bool:
    """The app asked for a login where the recorded proof got an answer."""
    status = getattr(outcome, "status", None)
    before = _response_status(baseline)
    if status == before or not isinstance(status, int):
        return False
    if status == 401:
        return True
    headers = getattr(outcome, "headers", None)
    location = ""
    if isinstance(headers, dict):
        location = next((str(v) for k, v in headers.items() if str(k).lower() == "location"), "")
    return 300 <= status < 400 and bool(re.search(r"log-?in|sign-?in|auth", location, re.I))


def run_recorded_retest(
    harness: Any,
    *,
    request_id: str,
    variants: list[dict[str, Any]] | None,
    normal: dict[str, Any] | None,
    hypothesis_id: str = "",
    revision: str = "",
    security_property: str = "",
    default_headers: dict[str, str] | None = None,
    secret_header_names: frozenset[str] = frozenset(),
    pacer: Any = None,
    proxy: str = "",
    tls_cert: str = "",
    identity: str = "",
    cookie_jar: str = "",
) -> dict[str, Any]:
    if not isinstance(request_id, str) or not request_id.strip():
        raise HarnessError("request_id is required for a recorded-proof retest.")
    case = harness.case()
    if case.get("status") == "closed":
        raise HarnessError("This case is closed. Start a new case with `kaiken new`.")
    wanted = request_id.strip().upper()
    entries = traffic.case_entries(harness)
    baseline = next(
        (entry for entry in entries if str(entry.get("id", "")).upper() == wanted), None
    )
    if baseline is None:
        raise HarnessError(f"no recorded request {request_id!r}. Use http_history first.")
    request = _request_of(baseline)
    if str(request.get("method") or "").upper() in ("TLS", "TCP", "WS") or not request.get("url"):
        raise HarnessError(f"{request_id} has no replayable HTTP request.")
    old_spec = _spec_from_entry(baseline)
    if not old_spec["url"] or _has_redacted(old_spec):
        raise HarnessError(
            f"{request_id} is redacted in the traffic log and cannot be replayed as the old "
            "proof. Use a proof script instead."
        )
    if hypothesis_id.strip():
        hypothesis_id = hypothesis_id.strip()
        harness._find_hypothesis(case, hypothesis_id)
    linked = hypothesis_id or _reported_finding(case)
    if linked:
        cited = {
            str(item.get("request_id") or "").upper()
            for item in case.get("evidence", [])
            if isinstance(item, dict)
            and item.get("hypothesis_id") == linked
            and item.get("role") == "attack"
        }
        if wanted not in cited:
            raise HarnessError(
                f"{wanted} is not recorded attack evidence for {linked}. Retest the request that "
                f"proved {linked}" + (f": {', '.join(sorted(cited - {''}))}." if cited else ".")
            )
    target = _finding_target(case, linked)
    normal_spec_raw = normal
    if normal_spec_raw is None and linked:
        for item in case.get("evidence", []):
            if (
                isinstance(item, dict)
                and item.get("hypothesis_id") == linked
                and item.get("role") == "control"
                and item.get("request_id")
            ):
                control_entries = [
                    entry
                    for entry in entries
                    if str(entry.get("id", "")).upper() == str(item["request_id"]).upper()
                ]
                if control_entries:
                    normal_spec_raw = _spec_from_entry(control_entries[0])
                    break
    raw_variants: list[Any]
    if variants is None or variants == []:
        raw_variants = _auto_variants(old_spec, baseline)
        if len(raw_variants) < 2:
            raise HarnessError(
                "retest needs at least two variant requests on the same feature. "
                "Pass variants=[{method,url,headers,body}, ...]."
            )
    else:
        if not isinstance(variants, list):
            raise HarnessError("variants must be a list of request objects.")
        raw_variants = list(variants)
    if len(raw_variants) > MAX_RETEST_VARIANTS:
        raise HarnessError(f"retest runs at most {MAX_RETEST_VARIANTS} variant requests.")
    if len(raw_variants) < 2:
        raise HarnessError("retest needs at least two variant requests.")
    variant_specs = [
        _clean_spec(item, label=f"variant {index}") for index, item in enumerate(raw_variants, 1)
    ]
    if not normal_spec_raw:
        raise HarnessError(
            "retest needs one normal request to check the feature still works. "
            "Pass normal={method,url,headers,body}."
        )
    normal_spec = _clean_spec(normal_spec_raw, label="normal request")
    origin = "{0.scheme}://{0.netloc}".format(urlsplit(old_spec["url"]))
    for label, spec in (
        *((f"variant {index}", item) for index, item in enumerate(variant_specs, 1)),
        ("the normal request", normal_spec),
    ):
        if spec["url"].startswith("/"):
            spec["url"] = origin + spec["url"]
        if not _same_feature(old_spec, spec, target):
            raise HarnessError(
                f"{label} goes to {spec['url']}, which is not the feature the proof was about "
                f"({old_spec['method']} {urlsplit(old_spec['url']).path or '/'}). Variants and the "
                "normal request must use the same feature. Nothing was sent."
            )
    if linked:
        _require_retest_route(case, linked, old_spec, variant_specs)
    old_identity = str(old_spec.get("identity") or identity or "operator")
    normal_identity = str(normal_spec.get("identity") or identity or "operator")
    started = now_iso()

    old_outcome = _execute_spec(
        harness,
        old_spec,
        hypothesis_id=linked,
        default_headers=default_headers,
        secret_header_names=secret_header_names,
        pacer=pacer,
        proxy=proxy,
        tls_cert=tls_cert,
        identity=old_identity,
        cookie_jar=cookie_jar,
    )
    variant_outcomes = [
        (
            f"v{index}",
            spec,
            _execute_spec(
                harness,
                spec,
                hypothesis_id=linked,
                default_headers=default_headers,
                secret_header_names=secret_header_names,
                pacer=pacer,
                proxy=proxy,
                tls_cert=tls_cert,
                identity=str(spec.get("identity") or old_identity),
                cookie_jar=cookie_jar,
            ),
        )
        for index, spec in enumerate(variant_specs, 1)
    ]
    normal_outcome = _execute_spec(
        harness,
        normal_spec,
        hypothesis_id=linked,
        default_headers=default_headers,
        secret_header_names=secret_header_names,
        pacer=pacer,
        proxy=proxy,
        tls_cert=tls_cert,
        identity=normal_identity,
        cookie_jar=cookie_jar,
    )

    reason = ""
    outcome = ""
    for label, item_outcome in (
        ("old proof", old_outcome),
        *((f"variant {name}", item) for name, _spec, item in variant_outcomes),
        ("normal request", normal_outcome),
    ):
        if getattr(item_outcome, "status", None) is None:
            outcome = "unclear"
            reason = f"{label} failed: {getattr(item_outcome, 'error', 'no response')}"
            break
    if not outcome:
        normal_status = getattr(normal_outcome, "status", None)
        if not isinstance(normal_status, int) or not 200 <= normal_status < 400:
            outcome = "unclear"
            reason = f"normal request failed with status {normal_status}"
    if not outcome:
        if _recorded_works(old_outcome, baseline):
            outcome = "reproduced"
        elif any(_recorded_works(item, baseline) for _name, _spec, item in variant_outcomes):
            outcome = "partly_reproduced"
        else:
            answers = [old_outcome, *(item for _name, _spec, item in variant_outcomes)]
            trouble = next((a.status for a in answers if _is_trouble(a.status)), None)
            if trouble is not None and not _is_trouble(_response_status(baseline)):
                outcome = "unclear"
                reason = f"the app answered {trouble}, so a quiet proof does not show a fix"
            elif (
                _sent_login(old_spec)
                and normal_identity != old_identity
                and any(_login_refused(a, baseline) for a in answers)
            ):
                outcome = "unclear"
                reason = (
                    "the app asked for a login where the old proof got an answer, so the login "
                    f"may have expired. Send the normal request as the same user ({old_identity})"
                )
            else:
                outcome = "not_reproduced"
    if outcome == "reproduced":
        poc, prop = True, False
    elif outcome == "partly_reproduced":
        poc, prop = False, False
    elif outcome == "not_reproduced":
        poc, prop = False, True
    else:
        poc, prop = None, None

    entries_by_id = {
        str(entry.get("id", "")).upper(): entry for entry in traffic.case_entries(harness)
    }

    def _entry_for(item_outcome: Any) -> dict[str, Any] | None:
        rid = str(getattr(item_outcome, "request_id", "") or "").upper()
        return entries_by_id.get(rid) if rid else None

    old_entry = _entry_for(old_outcome)
    # Prefer the original baseline when old replay itself failed with no traffic.
    variants_payload: list[dict[str, Any]] = [
        {
            "variant": "old",
            "mode": "attack",
            "request_id": str(getattr(old_outcome, "request_id", "") or ""),
            "request_ids": [str(getattr(old_outcome, "request_id", "") or "")],
            "exit_code": 0,
            "timed_out": False,
            "marker_seen": bool(poc) if outcome == "reproduced" else False,
            "works": _recorded_works(old_outcome, baseline),
            "status": getattr(old_outcome, "status", None),
            "route": _route_label(_route_of(old_entry)) if old_entry else "",
        }
    ]
    for name, spec, item_outcome in variant_outcomes:
        entry = _entry_for(item_outcome)
        variants_payload.append(
            {
                "variant": name,
                "mode": "attack",
                "request_id": str(getattr(item_outcome, "request_id", "") or ""),
                "request_ids": [str(getattr(item_outcome, "request_id", "") or "")],
                "exit_code": 0,
                "timed_out": False,
                "marker_seen": _recorded_works(item_outcome, baseline),
                "works": _recorded_works(item_outcome, baseline),
                "status": getattr(item_outcome, "status", None),
                "route": _route_label(_route_of(entry)) if entry else "",
                "request_url": spec["url"],
            }
        )
    normal_status = getattr(normal_outcome, "status", None)
    normal_ok = bool(
        isinstance(normal_status, int) and 200 <= normal_status < 400 and outcome != "unclear"
    )
    run_id = f"RT-{secrets.token_hex(4)}"
    run: dict[str, Any] = {
        "id": run_id,
        "ran_at": started,
        "source": "recorded",
        "original_request_id": wanted,
        "hypothesis_id": linked,
        "outcome": outcome,
        "poc_passed": poc,
        "property_passed": prop,
        "reason": reason,
        "variants": variants_payload,
        "normal": {
            "mode": "normal",
            "request_id": str(getattr(normal_outcome, "request_id", "") or ""),
            "request_ids": [str(getattr(normal_outcome, "request_id", "") or "")],
            "exit_code": 0 if getattr(normal_outcome, "status", None) is not None else None,
            "timed_out": False,
            "status": normal_status,
            "ok": normal_ok,
        },
        "traffic_ids": [
            str(value)
            for value in (
                getattr(old_outcome, "request_id", ""),
                *(getattr(item, "request_id", "") for _name, _spec, item in variant_outcomes),
                getattr(normal_outcome, "request_id", ""),
            )
            if value
        ],
        "evidence_ids": [],
    }
    return _finalize_retest(
        harness,
        run=run,
        source="recorded",
        proof_id="",
        script_sha="",
        hypothesis_id=linked,
        revision=revision,
        security_property=security_property,
        outcome=outcome,
        poc=poc,
        prop=prop,
        primary_entry=old_entry or baseline,
        metadata_extra={
            "original_request_id": wanted,
            "variants": {item["variant"]: bool(item.get("works")) for item in variants_payload},
        },
    )
