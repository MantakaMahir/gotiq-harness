"""Request pacing for Gotiq's own loop.

A single ``RequestPacer`` is shared by the root loop and every subagent through
``ToolOptions``. It spaces outgoing HTTP requests by a minimum interval so a live
target is not hit too fast. At interval 0 it does nothing and never sleeps.

The pacer keeps its own lock. It is never held together with the store edit lock:
callers wait() before taking any case lock.
"""

from __future__ import annotations

import threading
import time


class RequestPacer:
    """Thread-safe minimum-interval limiter shared across a run."""

    def __init__(self, min_interval_ms: int = 0) -> None:
        if not isinstance(min_interval_ms, int) or isinstance(min_interval_ms, bool):
            raise ValueError("min_interval_ms must be an integer")
        if min_interval_ms < 0:
            raise ValueError("min_interval_ms must be zero or greater")
        self.min_interval_ms = min_interval_ms
        self._lock = threading.Lock()
        self._next_allowed = 0.0

    def wait(self) -> None:
        """Block until the next request slot. Returns at once when the interval is 0."""
        if self.min_interval_ms <= 0:
            return
        interval = self.min_interval_ms / 1000.0
        with self._lock:
            now = time.monotonic()
            if now < self._next_allowed:
                time.sleep(self._next_allowed - now)
                now = time.monotonic()
            self._next_allowed = max(now, self._next_allowed) + interval
