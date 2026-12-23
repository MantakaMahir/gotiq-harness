"""RequestPacer: spacing, thread sharing and validation."""

from __future__ import annotations

import threading
import time

import pytest

from gotiq.pacing import RequestPacer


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


def test_validation_rejects_bad_values():
    with pytest.raises(ValueError):
        RequestPacer(-1)
    with pytest.raises(ValueError):
        RequestPacer(True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        RequestPacer(10.0)  # type: ignore[arg-type]
