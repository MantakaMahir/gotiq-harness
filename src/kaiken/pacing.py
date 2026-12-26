"""Request pacing for Kaiken's own loop.

A single ``RequestPacer`` is shared by the root loop and every subagent through
``ToolOptions``. It spaces outgoing HTTP requests by a minimum interval so a live
target is not hit too fast. At interval 0 it does nothing and never sleeps until
a target asks for slower traffic or a login is refused.

The pacer reacts to "too many requests" (HTTP 429): it waits as long as the
server asks (``Retry-After``), halves the rate (doubles the interval), then
recovers slowly after successful answers. After two refused logins with
credentials on a login-like path it refuses further requests for 30 minutes so a
real account is not locked out.

The pacer keeps its own lock, held only long enough to reserve the next slot. It
is never held during the sleep or the dispatch that follows, and never together
with the store edit lock: callers wait() before taking any case lock.
"""

from __future__ import annotations

import email.utils
import re
import threading
import time
from datetime import UTC, datetime
from typing import Any

from kaiken.errors import HarnessError

LOGIN_LOCKOUT_SECONDS = 30 * 60
MAX_ADAPTIVE_INTERVAL_MS = 60_000
THROTTLE_START_INTERVAL_MS = 250.0
RECOVERY_FACTOR = 0.9
_LOGIN_PATH = re.compile(
    r"(?i)(?:^|/)(?:login|log-in|signin|sign-in|logon|authenticate|auth/login|"
    r"api/login|api/auth|token|session|sessions)(?:[/?#.]|$)"
)


def _retry_after_seconds(headers: dict[str, Any] | None) -> float:
    """Seconds requested by a Retry-After header (seconds or an HTTP date), or 0."""
    if not isinstance(headers, dict):
        return 0.0
    value = ""
    for key, item in headers.items():
        if str(key).lower() == "retry-after":
            value = str(item).strip()
            break
    if not value:
        return 0.0
    try:
        seconds = float(value)
    except ValueError:
        try:
            when = email.utils.parsedate_to_datetime(value)
        except (TypeError, ValueError, IndexError):
            return 0.0
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        seconds = (when - datetime.now(UTC)).total_seconds()
    if seconds != seconds:  # NaN
        return 0.0
    return max(0.0, min(seconds, float(LOGIN_LOCKOUT_SECONDS)))


class RequestPacer:
    """Thread-safe adaptive minimum-interval limiter shared across a run."""

    def __init__(self, min_interval_ms: int = 0) -> None:
        if not isinstance(min_interval_ms, int) or isinstance(min_interval_ms, bool):
            raise ValueError("min_interval_ms must be an integer")
        if min_interval_ms < 0:
            raise ValueError("min_interval_ms must be zero or greater")
        self.min_interval_ms = min_interval_ms
        self.base_interval_ms = float(min_interval_ms)
        self.current_interval_ms = float(min_interval_ms)
        self._lock = threading.Lock()
        self._next_allowed = 0.0
        self._last_grant = float("-inf")
        self._blocked_until = 0.0
        self._refused_logins = 0
        self._login_blocked_until = 0.0

    # ---- state for callers and tests ------------------------------------

    def blocked_reason(self) -> str:
        """Why requests are paused right now, or '' when they are allowed."""
        with self._lock:
            now = time.monotonic()
            if self._login_blocked_until > now:
                left = int(self._login_blocked_until - now)
                minutes = max(1, (left + 59) // 60)
                return (
                    "refused: two login attempts were refused; stopping for "
                    f"{minutes} minute(s) to protect the account"
                )
        return ""

    def ensure_allowed(self) -> None:
        reason = self.blocked_reason()
        if reason:
            raise PacingBlocked(reason)

    # ---- pacing ---------------------------------------------------------

    def wait(self) -> None:
        """Block until the next request slot. Returns at once at interval 0."""
        with self._lock:
            interval = self.current_interval_ms / 1000.0
            now = time.monotonic()
            slot = max(now, self._next_allowed, self._blocked_until)
            self._next_allowed = slot + interval if interval > 0 else slot
        delay = slot - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        if interval <= 0:
            return
        # A late wake must not compress the gap to the next dispatch. Anchor
        # the spacing to the time this caller actually gets its slot.
        while True:
            with self._lock:
                now = time.monotonic()
                earliest = max(self._last_grant + interval, self._blocked_until)
                if now >= earliest:
                    self._last_grant = now
                    self._next_allowed = max(self._next_allowed, now + interval)
                    return
                delay = earliest - now
            if delay > 0:
                time.sleep(delay)

    def observe(
        self,
        status: int | None,
        headers: dict[str, Any] | None = None,
        *,
        url: str = "",
        method: str = "GET",
        credentialed: bool = False,
    ) -> None:
        """Adapt pacing to a response: back off on 429, recover slowly, guard logins."""
        if not isinstance(status, int):
            return
        with self._lock:
            now = time.monotonic()
            if status == 429:
                asked = _retry_after_seconds(headers)
                if asked > 0:
                    self._blocked_until = max(self._blocked_until, now + asked)
                interval = self.current_interval_ms * 2 if self.current_interval_ms > 0 else 0.0
                if interval <= 0:
                    interval = THROTTLE_START_INTERVAL_MS
                self.current_interval_ms = min(float(MAX_ADAPTIVE_INTERVAL_MS), interval)
                return
            if self._is_login_path(url) and status in (401, 403) and credentialed:
                self._refused_logins += 1
                if self._refused_logins >= 2:
                    self._login_blocked_until = now + LOGIN_LOCKOUT_SECONDS
                return
            if 200 <= status < 400:
                if self._is_login_path(url):
                    self._refused_logins = 0
                if self.current_interval_ms > self.base_interval_ms:
                    recovered = self.current_interval_ms * RECOVERY_FACTOR
                    self.current_interval_ms = max(self.base_interval_ms, recovered)
            # 5xx and other statuses leave the rate unchanged: a 500 may be our own payload.

    @staticmethod
    def _is_login_path(url: str) -> bool:
        text = str(url or "")
        # Ignore query strings that merely mention login on a non-login path.
        path = text.split("?", 1)[0]
        return bool(_LOGIN_PATH.search(path))

    def reset_login_refusals(self) -> None:
        with self._lock:
            self._refused_logins = 0


class PacingBlocked(HarnessError):
    """Raised when the pacer refuses a request (for example after two refused logins)."""
