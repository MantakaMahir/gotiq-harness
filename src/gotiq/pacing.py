"""Request pacing for Gotiq's own loop.

A single ``RequestPacer`` is shared by the root loop and every subagent through
``ToolOptions``. It spaces outgoing HTTP requests by a minimum interval so a live
target is not hit too fast. At interval 0 it does nothing and never sleeps.

The pacer keeps its own lock, held only long enough to reserve the next slot. It
is never held during the sleep or the dispatch that follows, and never together
with the store edit lock: callers wait() before taking any case lock.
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
            slot = max(time.monotonic(), self._next_allowed)
            self._next_allowed = slot + interval
        delay = slot - time.monotonic()
        if delay > 0:
            time.sleep(delay)
