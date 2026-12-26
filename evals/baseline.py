#!/usr/bin/env python3
"""No-Kaiken baseline for the evaluation harness.

Runs the same model against the same target with one plain read-only fetch tool
and no Kaiken stages, gates, evidence rules, budget checks or case files. This is
the comparison that answers whether Kaiken helps over the model alone. The raw
findings and run summary use the evaluator's usual shape so both can be scored
with the same oracle and scorer.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

from kaiken.providers import Provider, ToolResult
from kaiken.scan import SCAN_MODES

MAX_BODY_CHARS = 12000

SYSTEM_PROMPT = (
    "You are a careful, read-only web security tester. One tool is available: "
    "fetch_url, which sends a GET request to the target origin only. Inspect the "
    "target, find security issues, and do not perform writes or deletes. When you "
    "are finished, reply with only a JSON array and no surrounding prose. Each "
    "object must have the keys title, severity (low, medium, high or critical), "
    "bug_class, target, proof, impact, fix and verification. Reply with [] when "
    "you found nothing."
)

FETCH_TOOL = {
    "name": "fetch_url",
    "description": "Send one read-only GET request to a URL on the target origin.",
    "parameters": {
        "type": "object",
        "properties": {
            "url": {
                "type": "string",
                "description": "Absolute URL on the target origin, or a path starting with /.",
            }
        },
        "required": ["url"],
    },
}


def _origin(url: str) -> tuple[str, str]:
    parts = urlsplit(url)
    return (parts.scheme.lower(), parts.netloc.lower())


class _RedirectBlocked(Exception):
    """A redirect left the target origin, so it is refused before any request is sent."""

    def __init__(self, location: str):
        super().__init__(location)
        self.location = location


class _OriginGuardedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects only when every hop stays on the target origin."""

    def __init__(self, allowed_origin: tuple[str, str]):
        super().__init__()
        self._allowed_origin = allowed_origin

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if _origin(newurl) != self._allowed_origin:
            raise _RedirectBlocked(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_url(
    target_url: str, url: str, *, timeout: int = 10, max_chars: int = MAX_BODY_CHARS
) -> str:
    """One read-only GET on the target origin, with a bounded body."""
    raw = (url or "").strip()
    if not raw:
        return "error: url is required"
    target_origin = _origin(target_url)
    absolute = urljoin(target_url, raw)
    if _origin(absolute) != target_origin:
        return "error: only URLs on the target origin may be fetched"
    request = urllib.request.Request(absolute, method="GET")
    # The target is a local lab, so a system proxy must never see this traffic.
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _OriginGuardedRedirectHandler(target_origin)
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(max_chars + 1).decode("utf-8", errors="replace")
            headers = "\n".join(f"{name}: {value}" for name, value in response.headers.items())
            status = response.status
    except _RedirectBlocked as exc:
        return (
            f"error: refused redirect to {exc.location}: "
            "only URLs on the target origin may be fetched"
        )
    except urllib.error.HTTPError as exc:
        body = exc.read(max_chars + 1).decode("utf-8", errors="replace")
        headers = "\n".join(f"{name}: {value}" for name, value in exc.headers.items())
        status = exc.code
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        return f"error: could not fetch {raw}: {reason}"
    cut = ""
    if len(body) > max_chars:
        body = body[:max_chars]
        cut = "\n[body truncated]"
    return f"HTTP {status}\n{headers}\n\n{body}{cut}"


def _parse_findings(text: str) -> tuple[list[dict[str, Any]], str]:
    """Extract a JSON findings array from the model's final text."""
    stripped = text.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        if len(lines) >= 2 and lines[-1].strip().startswith("```"):
            stripped = "\n".join(lines[1:-1]).strip()
    start = stripped.find("[")
    end = stripped.rfind("]")
    if start == -1 or end == -1 or end < start:
        obj_start = stripped.find("{")
        if obj_start != -1:
            try:
                data = json.loads(stripped[obj_start:])
            except json.JSONDecodeError as exc:
                return [], f"final reply was not valid JSON: {exc}"
            if isinstance(data, dict) and isinstance(data.get("findings"), list):
                raw_items = data["findings"]
            else:
                return [], "final reply did not contain a findings JSON array"
        else:
            return [], "final reply did not contain a findings JSON array"
    else:
        try:
            raw_items = json.loads(stripped[start : end + 1])
        except json.JSONDecodeError as exc:
            return [], f"final reply was not valid JSON: {exc}"
    if not isinstance(raw_items, list):
        return [], "final replies findings value was not an array"
    findings: list[dict[str, Any]] = []
    for index, item in enumerate(raw_items, 1):
        if not isinstance(item, dict):
            continue
        finding = dict(item)
        finding.setdefault("id", f"H-{index}")
        finding["id"] = str(finding.get("id") or f"H-{index}")
        for key in (
            "title",
            "severity",
            "bug_class",
            "target",
            "proof",
            "impact",
            "fix",
            "verification",
        ):
            value = finding.get(key)
            finding[key] = value if isinstance(value, str) else ""
        findings.append(finding)
    return findings, ""


def run_baseline(
    provider: Provider,
    *,
    target_url: str,
    out_dir: Path,
    max_turns: int | None = None,
    max_minutes: int | None = None,
    max_requests: int | None = None,
    scan_mode: str = "standard",
    instruction: str = "",
) -> dict[str, Any]:
    """Run one no-Kaiken baseline scan and write findings.json and run.json.

    Unless overridden, the caps match the selected Kaiken scan mode's SCAN_MODES
    budget so a baseline run is compared on the same per-mode effort.
    """
    mode = (scan_mode or "standard").strip().lower()
    if mode not in SCAN_MODES:
        raise ValueError(f"scan mode must be one of: {', '.join(SCAN_MODES)}")
    mode_turns, mode_requests, mode_minutes = SCAN_MODES[mode]
    turn_cap = mode_turns if max_turns is None else int(max_turns)
    request_cap = mode_requests if max_requests is None else int(max_requests)
    minute_cap = mode_minutes if max_minutes is None else int(max_minutes)
    if turn_cap < 1 or request_cap < 1 or minute_cap < 1:
        raise ValueError("baseline budgets must all be at least 1")
    budget = {
        "max_turns": turn_cap,
        "max_requests": request_cap,
        "max_minutes": minute_cap,
    }
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    user = (
        f"Target: {target_url}\n"
        "Find every read-only information disclosure and access-control issue. "
        "Do not perform writes, deletes or business-logic changes. "
        "Reply with the JSON findings array when finished."
    )
    if instruction.strip():
        user += f"\n\n{instruction.strip()}"

    tools = [FETCH_TOOL]
    started = time.monotonic()
    usage: list[dict[str, Any]] = []
    requests_used = 0
    tool_calls = 0
    turns = 0
    status = "done"
    parse_error = ""
    final_text = ""

    turn = provider.first_turn(system=SYSTEM_PROMPT, user=user, tools=tools)
    turns = 1
    if isinstance(turn.usage, dict) and turn.usage:
        usage.append(turn.usage)

    while True:
        if not turn.tool_calls:
            final_text = turn.text or ""
            break
        if turns >= turn_cap:
            status = "max_turns"
            final_text = turn.text or ""
            break
        if time.monotonic() - started >= minute_cap * 60:
            status = "max_minutes"
            final_text = turn.text or ""
            break
        results: list[ToolResult] = []
        for call in turn.tool_calls:
            tool_calls += 1
            if call.name != "fetch_url":
                results.append(
                    ToolResult(call=call, output=f"error: unknown tool {call.name}", is_error=True)
                )
                continue
            if requests_used >= request_cap:
                status = "max_requests"
                results.append(
                    ToolResult(call=call, output="error: request cap reached", is_error=True)
                )
                continue
            url = call.arguments.get("url") if isinstance(call.arguments, dict) else ""
            requests_used += 1
            results.append(ToolResult(call=call, output=fetch_url(target_url, str(url or ""))))
        if status == "max_requests":
            break
        turn = provider.next_turn(results=results, tools=tools)
        turns += 1
        if isinstance(turn.usage, dict) and turn.usage:
            usage.append(turn.usage)

    findings, parse_error = _parse_findings(final_text)
    duration = round(time.monotonic() - started, 2)
    (out_dir / "findings.json").write_text(
        json.dumps(
            {
                "tool": "baseline-no-kaiken",
                "model": provider.model,
                "target": target_url,
                "findings": findings,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    (out_dir / "run.json").write_text(
        json.dumps(
            {
                "status": status,
                "scan_mode": mode,
                "budget": budget,
                "turns": turns,
                "tool_calls": tool_calls,
                "requests_used": requests_used,
                "duration_seconds": duration,
                "usage": usage,
                "provider": provider.alias or "baseline",
                "model": provider.model,
                "parse_error": parse_error,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    return {
        "status": status,
        "scan_mode": mode,
        "budget": budget,
        "turns": turns,
        "tool_calls": tool_calls,
        "requests_used": requests_used,
        "duration_seconds": duration,
        "findings_count": len(findings),
        "parse_error": parse_error,
        "out_dir": str(out_dir),
    }


__all__ = ["FETCH_TOOL", "SYSTEM_PROMPT", "fetch_url", "run_baseline"]
