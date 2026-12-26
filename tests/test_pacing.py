"""RequestPacer: spacing, thread sharing and validation."""

from __future__ import annotations

import threading
import time

import pytest

from kaiken.pacing import RequestPacer


def test_zero_interval_never_sleeps():
    pacer = RequestPacer(0)
    start = time.monotonic()
    for _ in range(50):
        pacer.wait()
    assert time.monotonic() - start < 0.05


def test_sequential_calls_are_spaced_by_the_interval():
    pacer = RequestPacer(60)
    start = time.monotonic()
    calls = 5
    for _ in range(calls):
        pacer.wait()
    elapsed = time.monotonic() - start
    # The first call returns at once; the next four are each spaced by the interval.
    # Aggregate spacing is robust to the coarse Windows sleep clock; allow 15% slack.
    expected = (calls - 1) * 0.060
    assert elapsed >= expected * 0.85, (elapsed, expected)


def test_two_threads_share_one_pacer():
    pacer = RequestPacer(50)
    stamps: list[float] = []
    lock = threading.Lock()

    def worker():
        for _ in range(3):
            pacer.wait()
            with lock:
                stamps.append(time.monotonic())

    threads = [threading.Thread(target=worker) for _ in range(2)]
    start = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    # Six paced calls across two threads take at least ~5 intervals total.
    assert time.monotonic() - start >= 0.20
    assert len(stamps) == 6


def test_concurrent_callers_get_distinct_spaced_slots():
    # N threads reserve slots at once; each returns at its own slot, so the
    # timestamps spread across (N-1) intervals. Proves slots are distinct and
    # increasing, not all bunched at one moment.
    interval = 0.060
    pacer = RequestPacer(60)
    n = 5
    stamps: list[float] = []
    lock = threading.Lock()
    ready = threading.Barrier(n)

    def worker():
        ready.wait()
        pacer.wait()
        stamp = time.monotonic()
        with lock:
            stamps.append(stamp)

    threads = [threading.Thread(target=worker) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    span = max(stamps) - min(stamps)
    assert span >= (n - 1) * interval * 0.85, (span, sorted(stamps))


def test_wait_releases_lock_before_sleeping():
    # Reserve the first slot (returns at once), then a second caller must sleep
    # until its slot. While it sleeps, the pacer lock must be free: the fix moved
    # the sleep outside the lock. The old code held the lock across the sleep.
    pacer = RequestPacer(120)
    pacer.wait()
    started = threading.Event()
    done = threading.Event()

    def sleeper():
        started.set()
        pacer.wait()
        done.set()

    thread = threading.Thread(target=sleeper)
    thread.start()
    started.wait()
    time.sleep(0.03)  # let the sleeper reserve its slot and enter time.sleep()
    assert not done.is_set()  # still inside its interval sleep
    acquired = pacer._lock.acquire(blocking=False)
    if acquired:
        pacer._lock.release()
    thread.join()
    assert acquired, "wait() held its lock during sleep"


def test_late_wake_does_not_compress_the_next_interval(monkeypatch):
    class OvershootTime:
        def __init__(self):
            self.now = 1000.0
            self.sleeps = 0

        def monotonic(self) -> float:
            return self.now

        def sleep(self, seconds: float) -> None:
            self.now += seconds
            if self.sleeps == 0:
                self.now += 0.045
            self.sleeps += 1

    fake = OvershootTime()
    monkeypatch.setattr("kaiken.pacing.time", fake)
    pacer = RequestPacer(100)
    stamps: list[float] = []
    for _ in range(3):
        pacer.wait()
        stamps.append(fake.now)
    gaps = [stamps[i + 1] - stamps[i] for i in range(len(stamps) - 1)]
    assert all(gap >= 0.1 - 1e-9 for gap in gaps), gaps


def test_validation_rejects_bad_values():
    with pytest.raises(ValueError):
        RequestPacer(-1)
    with pytest.raises(ValueError):
        RequestPacer(True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        RequestPacer(10.0)  # type: ignore[arg-type]
