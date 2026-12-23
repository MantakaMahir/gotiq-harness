"""Resume a recorded run: resolve the run, surface its state as a brief.

Pure logic only. The CLI (`gotiq run --resume`) wires these helpers; this module
reads the on-disk run folder (`.gotiq/runs/<id>/run.json` and `events.jsonl`) and
the live case through the harness, and never switches the active case itself.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from gotiq.errors import HarnessError

if TYPE_CHECKING:
    from gotiq.service import Harness
    from gotiq.store import Store

# The brief is handed to a model as context, so it is bounded. We aim for about
# 10,000-12,000 characters and hard-cap at BRIEF_HARD_CAP, truncating with a marker.
BRIEF_TARGET_CHARS = 11_000
BRIEF_HARD_CAP = 12_000
TRUNCATION_MARKER = "\n\n[resume brief truncated to stay within the context budget]"

# Per-item limits inside the brief.
TOOL_CALLS_SHOWN = 10
TOOL_OUTPUT_CHARS = 500
FINAL_TEXT_CHARS = 4_000


# ---- run resolution ---------------------------------------------------------


def _run_dirs(store: Store) -> list[Any]:
    """Every run folder under .gotiq/runs/, newest filesystem change last."""
    if not store.runs_dir.is_dir():
        return []
    return [path for path in store.runs_dir.iterdir() if path.is_dir()]


def resolve_run_id(store: Store, selector: str) -> str:
    """Turn a selector into a concrete run id.

    `selector` is either an exact run id or the literal "last", which picks the
    newest run by recorded run summaries, falling back to folder mtime. Raises
    HarnessError when the run (or any run, for "last") is missing.
    """
    selector = (selector or "").strip()
    if not selector:
        raise HarnessError("no run selected: pass a run id or 'last'.")

    if selector == "last":
        summaries = store.list_run_summaries()
        if summaries:
            run_id = str(summaries[0].get("id") or "").strip()
            if run_id:
                return run_id
        dirs = _run_dirs(store)
        if dirs:
            newest = max(dirs, key=lambda path: path.stat().st_mtime)
            return str(newest.name)
        raise HarnessError("no recorded runs in this project yet. Run `gotiq run` first.")

    # An exact id. run_path validates the id shape and raises on a bad one.
    path = store.run_path(selector)
    if not path.is_dir():
        raise HarnessError(
            f"no run {selector!r} in {store.runs_dir}. Use `gotiq runs` to list them."
        )
    return selector


# ---- reading the recorded run ----------------------------------------------


def _load_run_json(store: Store, run_id: str) -> dict[str, Any]:
    """Read .gotiq/runs/<id>/run.json. Raises HarnessError if missing or broken."""
    path = store.run_path(run_id) / "run.json"
    if not path.is_file():
        raise HarnessError(
            f"run {run_id!r} has no run.json summary; it may not have finished recording."
        )
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise HarnessError(f"broken run summary {path}: {exc}") from None
    if not isinstance(data, dict):
        raise HarnessError(f"run summary {path} is not a JSON object")
    return data


def _read_events(store: Store, run_id: str) -> list[dict[str, Any]]:
    """Read events.jsonl, skipping unreadable lines. Never raises on bad data."""
    path = store.run_path(run_id) / "events.jsonl"
    if not path.is_file():
        return []
    events: list[dict[str, Any]] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            events.append(obj)
    return events


def run_case_id(store: Store, run_id: str) -> str:
    """The case id recorded in the run's run.json. Raises if absent."""
    data = _load_run_json(store, run_id)
    case_id = str(data.get("case_id") or "").strip()
    if not case_id:
        raise HarnessError(f"run {run_id!r} does not record which case it belongs to.")
    return case_id


def ensure_resumable(harness: Harness, run_id: str) -> str:
    """Validate that resuming this run is allowed, returning its case id.

    Raises a clear HarnessError when the run is missing, when it belongs to
    another project (its recorded case id is not one of this project's cases),
    or when that case is already closed. Does NOT switch the active case; the
    caller pins the case with `harness.for_case(case_id)`.
    """
    store = harness.store
    if not store.run_path(run_id).is_dir():
        raise HarnessError(f"no run {run_id!r} in {store.runs_dir}. Use `gotiq runs` to list them.")
    case_id = run_case_id(store, run_id)
    known = {str(case.get("id")) for case in harness.list_cases()}
    if case_id not in known:
        raise HarnessError(
            f"run {run_id!r} belongs to case {case_id!r}, which is not in this project. "
            "Resume it from the project where it was recorded."
        )
    case = harness.for_case(case_id).case()
    if case.get("status") == "closed":
        raise HarnessError(
            f"case {case_id!r} is closed and cannot be resumed. Start a new case with `gotiq new`."
        )
    return case_id


# ---- budget helper ----------------------------------------------------------


def _parse_iso(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value))
    except (ValueError, TypeError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


def remaining_minutes(case: dict[str, Any]) -> float | None:
    """Minutes left on the case's time budget, or None when there is no budget.

    Uses case["scope"]["budget"]["max_minutes"] and case["usage"]["started_at"]
    (timezone-aware UTC). The result may be zero or negative once the budget is
    spent. Returns None if either value is missing or unusable.
    """
    scope = case.get("scope")
    budget = scope.get("budget") if isinstance(scope, dict) else None
    max_minutes = budget.get("max_minutes") if isinstance(budget, dict) else None
    if not isinstance(max_minutes, (int, float)) or isinstance(max_minutes, bool):
        return None
    usage = case.get("usage")
    started = usage.get("started_at") if isinstance(usage, dict) else None
    start_dt = _parse_iso(started) if started else None
    if start_dt is None:
        return None
    elapsed_minutes = (datetime.now(UTC) - start_dt).total_seconds() / 60.0
    return float(max_minutes) - elapsed_minutes


# ---- the resume brief -------------------------------------------------------


def _truncate(text: Any, limit: int) -> str:
    text = str(text)
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)].rstrip() + "..."


def _last_final_text(data: dict[str, Any], events: list[dict[str, Any]]) -> str:
    """The last assistant message: run.json first, else the latest model turn."""
    recorded = data.get("final_text")
    if isinstance(recorded, str) and recorded.strip():
        return recorded.strip()
    for event in reversed(events):
        if event.get("event") == "model_turn":
            text = event.get("text")
            if isinstance(text, str) and text.strip():
                return text.strip()
    return ""


def _recent_tool_calls(events: list[dict[str, Any]]) -> list[tuple[str, bool, str]]:
    """The last tool results as (name, is_error, output), oldest first."""
    results: list[tuple[str, bool, str]] = []
    for event in events:
        if event.get("event") != "tool_result":
            continue
        name = str(event.get("name") or "?")
        is_error = bool(event.get("is_error"))
        output = event.get("output")
        output_text = output if isinstance(output, str) else json.dumps(output, default=str)
        results.append((name, is_error, output_text))
    return results[-TOOL_CALLS_SHOWN:]


def _usage_line(usage: Any) -> str:
    if isinstance(usage, list) and usage:
        parts: list[str] = []
        for entry in usage:
            if isinstance(entry, dict):
                parts.append(json.dumps(entry, ensure_ascii=False, default=str))
        if parts:
            return "; ".join(parts)
    if isinstance(usage, dict) and usage:
        return json.dumps(usage, ensure_ascii=False, default=str)
    return "not recorded"


def build_resume_brief(harness: Harness, run_id: str) -> str:
    """Build a bounded text brief for resuming a recorded run.

    Reads the run's run.json and events.jsonl plus the live case (via harness),
    and ends with a fixed instruction block. A missing or corrupt events.jsonl
    does not crash: the brief falls back to run.json and the live case.
    """
    store = harness.store
    data = _load_run_json(store, run_id)
    events = _read_events(store, run_id)

    case_id = str(data.get("case_id") or "").strip()
    lines: list[str] = []
    lines.append(f"RESUME BRIEF for run {run_id}")
    lines.append("You are continuing a Gotiq security run that stopped earlier.")
    lines.append("")

    # Original task.
    lines.append("## Original task")
    lines.append(str(data.get("task") or "(not recorded)"))
    lines.append("")

    # Prior recorded state.
    lines.append("## Prior recorded state")
    lines.append(f"- Case: {case_id or '(unknown)'}")
    lines.append(f"- Run status: {data.get('status') or '(unknown)'}")
    lines.append(f"- Stop reason: {data.get('stop_reason') or '(none)'}")
    lines.append(f"- Case stage at stop: {data.get('stage') or '(unknown)'}")
    lines.append(f"- Case status at stop: {data.get('case_status') or '(unknown)'}")
    lines.append(f"- Model turns: {data.get('turns', '?')}")
    lines.append(f"- Tool calls: {data.get('tool_calls', '?')}")
    if data.get("skipped_calls"):
        lines.append(f"- Skipped tool calls: {data.get('skipped_calls')}")
    model = data.get("model")
    if model:
        lines.append(f"- Model/provider: {model}")
    lines.append(f"- Started at: {data.get('started_at') or '(unknown)'}")
    lines.append(f"- Finished at: {data.get('finished_at') or '(unknown)'}")
    lines.append(f"- Usage: {_usage_line(data.get('usage'))}")
    if data.get("error"):
        lines.append(f"- Error: {_truncate(data.get('error'), 600)}")
    lines.append("")

    # Live case: scope budget, remaining minutes, gate status.
    live_case: dict[str, Any] | None = None
    if case_id:
        try:
            live_case = harness.for_case(case_id).case()
        except HarnessError:
            live_case = None

    lines.append("## Budget")
    if live_case is not None:
        scope = live_case.get("scope")
        budget = scope.get("budget") if isinstance(scope, dict) else None
        if isinstance(budget, dict) and budget:
            lines.append(f"- Recorded budget: {json.dumps(budget, ensure_ascii=False)}")
        else:
            lines.append("- Recorded budget: not recorded")
        left = remaining_minutes(live_case)
        if left is not None:
            lines.append(f"- Minutes remaining: {left:.1f}")
    else:
        lines.append("- Live case unavailable; see the recorded usage above.")
    lines.append("")

    # Last assistant message.
    final_text = _last_final_text(data, events)
    lines.append("## Last assistant message")
    lines.append(_truncate(final_text, FINAL_TEXT_CHARS) if final_text else "(none recorded)")
    lines.append("")

    # Recent tool calls.
    lines.append(f"## Last {TOOL_CALLS_SHOWN} tool calls (output truncated)")
    recent = _recent_tool_calls(events)
    if recent:
        for name, is_error, output in recent:
            flag = " [error]" if is_error else ""
            lines.append(f"- {name}{flag}: {_truncate(output, TOOL_OUTPUT_CHARS)}")
    elif events:
        lines.append("(no tool calls recorded)")
    else:
        lines.append("(events.jsonl missing or unreadable; recorded run.json used instead)")
    lines.append("")

    # Live gate status.
    lines.append("## Current gate status (live case)")
    if live_case is not None:
        try:
            status_text = harness.for_case(case_id).status_text()
        except HarnessError as exc:
            status_text = f"(could not read live status: {exc})"
        lines.append(status_text)
    else:
        lines.append("(live case unavailable)")
    lines.append("")

    # Fixed instruction block.
    lines.append("## How to continue")
    lines.append(
        f"- Continue the same case ({case_id or 'the recorded case'}). Do not open a new case."
    )
    lines.append("- The case file is the single source of truth for scope, rules and findings.")
    lines.append("- Call gotiq_status and gotiq_case first, before any other action.")
    lines.append("- Do not repeat work already recorded above; build on it.")
    lines.append(
        "- Stay inside the recorded scope and budget. Scope and approvals belong to the user."
    )

    brief = "\n".join(lines)
    if len(brief) > BRIEF_HARD_CAP:
        brief = brief[: BRIEF_HARD_CAP - len(TRUNCATION_MARKER)].rstrip() + TRUNCATION_MARKER
    return brief
