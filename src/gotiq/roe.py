"""Rules of engagement: optional test hours, max rate and forbidden techniques.

Stored under ``scope.roe`` in the case file. Standard library only. Every tool
path (HTTP requests, shell/Python sandbox tools, browser and shell network
policies) calls :func:`roe_denial` or :func:`enforce_roe` so the shell cannot
bypass the same rules.

Shape:

    {
      "hours": {
        "start": "09:00",
        "end": "17:00",
        "days": ["mon", "tue", "wed", "thu", "fri"],
        "utc_offset": "+00:00"
      },
      "max_requests_per_minute": 30,
      "forbidden": ["sqlmap", "brute-force", "destructive", "dos", "fuzzing"]
    }

``hours`` may be one window or a list of windows. ``start``/``end`` are
half-open local times in minutes (``end`` is outside). ``days`` defaults to all
days. ``utc_offset`` is a fixed offset from UTC (``UTC``, ``Z`` or ``+HH:MM``,
default ``+00:00``). Overnight windows (``start`` later than ``end``) work.
Forbidden entries name a technique class or a literal command/tool word.
"""

from __future__ import annotations

import re
import threading
import time
from collections import deque
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from gotiq.errors import HarnessError

ROE_KEYS = ("hours", "max_requests_per_minute", "forbidden")
WINDOW_KEYS = ("start", "end", "days", "utc_offset")
WEEKDAYS = {
    "mon": 0,
    "monday": 0,
    "tue": 1,
    "tues": 1,
    "tuesday": 1,
    "wed": 2,
    "wednesday": 2,
    "thu": 3,
    "thur": 3,
    "thurs": 3,
    "thursday": 3,
    "fri": 4,
    "friday": 4,
    "sat": 5,
    "saturday": 5,
    "sun": 6,
    "sunday": 6,
}
DAY_LABELS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_HHMM_RE = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")
_OFFSET_RE = re.compile(r"^([+-])(\d{1,2}):?([0-5]\d)$")

_RATE_LOCK = threading.Lock()
_RATE_EVENTS: dict[tuple[str, str], deque[float]] = {}
RATE_WINDOW_SECONDS = 60.0


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _parse_hhmm(raw: Any, field: str) -> int:
    if not isinstance(raw, str) or not _HHMM_RE.fullmatch(raw.strip()):
        raise HarnessError(
            f"scope.roe.hours.{field} must be a 24-hour time such as 09:00 or 17:30."
        )
    match = _HHMM_RE.fullmatch(raw.strip())
    assert match is not None
    return int(match.group(1)) * 60 + int(match.group(2))


def _parse_offset(raw: Any) -> int:
    if raw is None or raw == "":
        return 0
    if not isinstance(raw, str):
        raise HarnessError(
            "scope.roe.hours.utc_offset must be a fixed offset such as +02:00, -05:30 or UTC."
        )
    text = raw.strip().upper()
    if text in ("UTC", "Z", "+00:00", "-00:00", "00:00"):
        return 0
    match = _OFFSET_RE.fullmatch(text)
    if not match:
        raise HarnessError(
            "scope.roe.hours.utc_offset must be a fixed offset such as +02:00, -05:30 or UTC."
        )
    hours = int(match.group(2))
    minutes = int(match.group(3))
    total = hours * 60 + minutes
    if total > 14 * 60:
        raise HarnessError("scope.roe.hours.utc_offset must be within 14 hours of UTC.")
    return total if match.group(1) == "+" else -total


def _validate_window(raw: Any) -> None:
    if not isinstance(raw, dict):
        raise HarnessError(
            "scope.roe.hours must be an object with start and end, or a list of them."
        )
    unknown = set(raw) - set(WINDOW_KEYS)
    if unknown:
        raise HarnessError(
            "unknown scope.roe.hours field(s): " + ", ".join(sorted(str(x) for x in unknown))
        )
    if "start" not in raw or "end" not in raw:
        raise HarnessError("scope.roe.hours needs both start and end, for example 09:00 and 17:00.")
    start = _parse_hhmm(raw.get("start"), "start")
    end = _parse_hhmm(raw.get("end"), "end")
    if start == end:
        raise HarnessError("scope.roe.hours start and end must differ.")
    if "days" in raw:
        days = raw.get("days")
        if not isinstance(days, list) or not days:
            raise HarnessError(
                "scope.roe.hours.days must be a list of day names such as ['mon', 'tue']."
            )
        for day in days:
            if not isinstance(day, str) or day.strip().lower() not in WEEKDAYS:
                raise HarnessError(
                    f"scope.roe.hours.days entry {day!r} is not a day name such as mon or tuesday."
                )
    _parse_offset(raw.get("utc_offset"))


def validate_roe(value: Any) -> None:
    """Validate an optional scope.roe value. Raises HarnessError with a clear fix."""
    if value is None:
        return
    if not isinstance(value, dict):
        raise HarnessError(
            "scope.roe must be a JSON object with hours, max_requests_per_minute or forbidden."
        )
    unknown = set(value) - set(ROE_KEYS)
    if unknown:
        raise HarnessError(
            "unknown scope.roe field(s): "
            + ", ".join(sorted(str(x) for x in unknown))
            + ". Valid fields: hours, max_requests_per_minute, forbidden."
        )
    if "hours" in value:
        hours = value.get("hours")
        if isinstance(hours, list):
            if not hours:
                raise HarnessError("scope.roe.hours list cannot be empty.")
            for item in hours:
                _validate_window(item)
        else:
            _validate_window(hours)
    if "max_requests_per_minute" in value:
        limit = value.get("max_requests_per_minute")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise HarnessError("scope.roe.max_requests_per_minute must be a positive whole number.")
        if limit > 100_000:
            raise HarnessError("scope.roe.max_requests_per_minute is too large (max 100000).")
    if "forbidden" in value:
        forbidden = value.get("forbidden")
        if not isinstance(forbidden, list):
            raise HarnessError(
                "scope.roe.forbidden must be a list of technique names such as ['sqlmap']."
            )
        for item in forbidden:
            if not isinstance(item, str) or not item.strip():
                raise HarnessError("scope.roe.forbidden entries must be non-empty text.")
            if len(item.strip()) > 60:
                raise HarnessError("scope.roe.forbidden entries must be at most 60 characters.")


def _roe(case: dict[str, Any]) -> dict[str, Any]:
    scope = case.get("scope")
    raw = scope.get("roe") if isinstance(scope, dict) else None
    return raw if isinstance(raw, dict) else {}


def _windows(roe: dict[str, Any]) -> list[dict[str, Any]]:
    raw = roe.get("hours")
    if isinstance(raw, dict):
        return [raw]
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, dict)]
    return []


def _days_of(window: dict[str, Any]) -> set[int]:
    raw = window.get("days")
    if not isinstance(raw, list) or not raw:
        return set(range(7))
    days: set[int] = set()
    for item in raw:
        if isinstance(item, str):
            day = WEEKDAYS.get(item.strip().lower())
            if day is not None:
                days.add(day)
    return days


def _describe_window(window: dict[str, Any]) -> str:
    start = str(window.get("start", "?"))
    end = str(window.get("end", "?"))
    days = _days_of(window)
    day_text = ",".join(DAY_LABELS[d] for d in sorted(days)) if len(days) < 7 else "every day"
    offset = _parse_offset(window.get("utc_offset"))
    sign = "+" if offset >= 0 else "-"
    offset_text = f"{sign}{abs(offset) // 60:02d}:{abs(offset) % 60:02d}"
    return f"{day_text} {start}-{end} UTC{offset_text}"


def _in_window(window: dict[str, Any], weekday: int, minute: int) -> bool:
    days = _days_of(window)
    start = _parse_hhmm(window.get("start"), "start")
    end = _parse_hhmm(window.get("end"), "end")
    if start < end:
        return weekday in days and start <= minute < end
    # Overnight window: start today through end tomorrow, or started yesterday.
    return (weekday in days and minute >= start) or (((weekday - 1) % 7) in days and minute < end)


def check_hours(case: dict[str, Any], *, now: datetime | None = None) -> str:
    """Return a refusal message when now is outside the allowed test hours, else ''."""
    roe = _roe(case)
    windows = _windows(roe)
    if not windows:
        return ""
    moment = now if now is not None else datetime.now(UTC)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    utc_now = moment.astimezone(UTC)
    for raw in windows:
        offset = _parse_offset(raw.get("utc_offset"))
        local = utc_now + timedelta(minutes=offset)
        minute = local.hour * 60 + local.minute
        if _in_window(raw, local.weekday(), minute):
            return ""
    allowed = "; ".join(_describe_window(window) for window in windows)
    local_text = utc_now.strftime("%a %H:%M UTC")
    return (
        "refused by rules of engagement: outside allowed test hours "
        f"(now {local_text}; allowed {allowed})"
    )


def _normalize_entry(entry: str) -> str:
    return " ".join(entry.strip().lower().replace("_", " ").split())


def _keyword_hit(text: str, pattern: str) -> bool:
    return re.search(pattern, text, flags=re.IGNORECASE) is not None


_CLASS_PATTERNS = {
    "sqlmap": r"(?<![a-z0-9])sqlmap(?![a-z0-9])",
    "brute-force": (
        r"(?<![a-z0-9])(hydra|medusa|ncrack|john|hashcat|patator|crowbar|brute[- ]?force|"
        r"bruteforce|credential[- ]?stuffing|password[- ]?spray|spray)(?![a-z0-9])"
    ),
    "fuzzing": (
        r"(?<![a-z0-9])(ffuf|wfuzz|gobuster|feroxbuster|dirb|dirsearch|fuzz|fuzzer|"
        r"nuclei|nikto)(?![a-z0-9])"
    ),
    "destructive": (
        r"(?<![a-z0-9])(rm|rmdir|shred|mkfs|dropdb|shutdown|reboot|halt|poweroff|"
        r"destroy|wipe)(?![a-z0-9])|--no-preserve-root|\bdd\s+if=|"
        r"\bdrop\s+(table|database|schema|index)\b|\btruncate\s+table\b|"
        r"\bdelete\s+from\b"
    ),
    "dos": (
        r"(?<![a-z0-9])(ddos?|slowloris|hping3|goldeneye|loic|flood|synflood|"
        r"syn\s+flood)(?![a-z0-9])|\bab\s+-[nc]\b|\bwrk\s+|\bhey\s+"
    ),
}
_ALIASES = {
    "sqlmap": "sqlmap",
    "brute-force": "brute-force",
    "brute": "brute-force",
    "bruteforce": "brute-force",
    "brute force": "brute-force",
    "credential-stuffing": "brute-force",
    "fuzzing": "fuzzing",
    "fuzz": "fuzzing",
    "fuzzer": "fuzzing",
    "destructive": "destructive",
    "destructive-methods": "destructive",
    "destructive methods": "destructive",
    "dos": "dos",
    "ddos": "dos",
    "denial-of-service": "dos",
    "denial of service": "dos",
}


def _forbidden_reason(
    case: dict[str, Any],
    *,
    tool: str = "",
    action: str = "",
    command: str = "",
    method: str = "",
    url: str = "",
    text: str = "",
) -> str:
    roe = _roe(case)
    raw_forbidden = roe.get("forbidden")
    entries = (
        [str(item) for item in raw_forbidden if isinstance(item, str)]
        if isinstance(raw_forbidden, list)
        else []
    )
    if not entries:
        return ""
    method_upper = method.strip().upper() if isinstance(method, str) else ""
    haystack = "\n".join(
        part for part in (tool, action, command, url, text) if isinstance(part, str) and part
    ).lower()
    for raw_entry in entries:
        entry = _normalize_entry(raw_entry)
        if not entry:
            continue
        klass = _ALIASES.get(entry, entry)
        if klass in _CLASS_PATTERNS:
            if klass == "destructive" and method_upper == "DELETE":
                return (
                    "refused by rules of engagement: forbidden technique 'destructive' "
                    "(HTTP DELETE is a destructive method)"
                )
            if klass in ("brute-force", "fuzzing", "dos") and (
                str(tool).lower() == "http_batch" or str(action).lower() == "batch"
            ):
                return (
                    f"refused by rules of engagement: forbidden technique '{klass}' "
                    "(bulk batch requests)"
                )
            if _keyword_hit(haystack, _CLASS_PATTERNS[klass]):
                return (
                    f"refused by rules of engagement: forbidden technique '{klass}' "
                    f"({_first_context(raw_entry, klass, tool, command, method, url)})"
                )
            continue
        # A literal word or phrase chosen by the person who set the rules.
        literal = re.escape(entry)
        if entry[:1].isalnum() and entry[-1:].isalnum():
            literal = rf"(?<![a-z0-9]){literal}(?![a-z0-9])"
        if _keyword_hit(haystack, literal):
            return (
                f"refused by rules of engagement: forbidden technique {raw_entry.strip()!r} "
                f"(matched {tool or action or 'request'})"
            )
    return ""


def _first_context(
    raw_entry: str, klass: str, tool: str, command: str, method: str, url: str
) -> str:
    if klass == "destructive" and method.upper() == "DELETE":
        return "HTTP DELETE"
    if command:
        return f"command matches {raw_entry.strip()}"
    if url:
        return f"request URL matches {raw_entry.strip()}"
    if tool:
        return f"tool {tool} matches {raw_entry.strip()}"
    return "matched request details"


def _rate_key(case: dict[str, Any], root: str | Path | None) -> tuple[str, str]:
    try:
        root_text = str(Path(root).resolve()) if root not in (None, "") else ""
    except OSError:
        root_text = str(root)
    case_id = str(case.get("id") or case.get("title") or "case")
    return root_text, case_id


def reset_rate_limits() -> None:
    """Clear the in-memory sliding windows (used by tests and fresh runs)."""
    with _RATE_LOCK:
        _RATE_EVENTS.clear()


def check_rate(
    case: dict[str, Any],
    *,
    root: str | Path | None = None,
    clock: float | None = None,
    consume: bool = True,
) -> str:
    """Shared sliding-window limit per case. Refuses when the limit is reached."""
    roe = _roe(case)
    raw_limit = roe.get("max_requests_per_minute")
    if raw_limit is None:
        return ""
    if isinstance(raw_limit, bool) or not isinstance(raw_limit, int) or raw_limit < 1:
        return "refused by rules of engagement: scope.roe.max_requests_per_minute is invalid"
    stamp = time.monotonic() if clock is None else float(clock)
    key = _rate_key(case, root)
    with _RATE_LOCK:
        events = _RATE_EVENTS.setdefault(key, deque())
        cutoff = stamp - RATE_WINDOW_SECONDS
        while events and events[0] <= cutoff:
            events.popleft()
        if len(events) >= raw_limit:
            wait = max(0.0, RATE_WINDOW_SECONDS - (stamp - events[0])) if events else 0.0
            return (
                "refused by rules of engagement: max_requests_per_minute "
                f"{raw_limit} reached (retry in {wait:.1f}s)"
            )
        if consume:
            events.append(stamp)
    return ""


def roe_denial(
    case: dict[str, Any],
    *,
    tool: str = "",
    action: str = "",
    command: str = "",
    method: str = "",
    url: str = "",
    text: str = "",
    root: str | Path | None = None,
    now: datetime | None = None,
    clock: float | None = None,
    check_rate_limit: bool = True,
    consume_rate: bool = True,
) -> str:
    """One shared check for every tool path. Returns a clear refusal or ''."""
    roe = _roe(case)
    if not roe:
        return ""
    hours = check_hours(case, now=now)
    if hours:
        return hours
    forbidden = _forbidden_reason(
        case, tool=tool, action=action, command=command, method=method, url=url, text=text
    )
    if forbidden:
        return forbidden
    if check_rate_limit:
        return check_rate(case, root=root, clock=clock, consume=consume_rate)
    return ""


def enforce_roe(
    case: dict[str, Any],
    *,
    tool: str = "",
    action: str = "",
    command: str = "",
    method: str = "",
    url: str = "",
    text: str = "",
    root: str | Path | None = None,
    now: datetime | None = None,
    clock: float | None = None,
    check_rate_limit: bool = True,
    consume_rate: bool = True,
) -> None:
    """Raise HarnessError with the shared refusal when rules of engagement say no."""
    denial = roe_denial(
        case,
        tool=tool,
        action=action,
        command=command,
        method=method,
        url=url,
        text=text,
        root=root,
        now=now,
        clock=clock,
        check_rate_limit=check_rate_limit,
        consume_rate=consume_rate,
    )
    if denial:
        raise HarnessError(denial)
