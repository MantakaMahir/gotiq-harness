"""Soak test: many processes share one Kaiken case while some of them get killed.

    uv run python evals/soak.py --minutes 10 --processes 6

Every worker edits the case, sends HTTP requests to a local server, replays
recorded traffic and reads the log, as fast as it can. A worker writes a line to
its own journal only after Kaiken confirmed a write. At the end every confirmed
write must exist, ids must be unique, the request budget must hold and no file
may be corrupt. Nothing leaves this machine.
"""

from __future__ import annotations

import argparse
import json
import platform
import random
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from kaiken.errors import HarnessError
from kaiken.service import Harness
from kaiken.store import read_jsonl
from kaiken.tools import _http_history, _http_log_entries, _http_replay, _http_request


class _Target(BaseHTTPRequestHandler):
    """Answers with sizes from empty to larger than the response limit."""

    hits = 0
    lock = threading.Lock()

    def do_GET(self) -> None:
        with _Target.lock:
            _Target.hits += 1
            size = (0, 50, 5_000, 60_000, 250_000)[_Target.hits % 5]
        body = ("line\u2028 " * (size // 7 + 1)).encode()[:size]
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        return


class _Server(ThreadingHTTPServer):
    def handle_error(self, request: Any, client_address: Any) -> None:
        return  # A killed worker drops its connection. That is the point of the test.


def _worker(root: str, url: str, journal: str, seconds: float, seed: int) -> None:
    harness = Harness(root)
    rng = random.Random(seed)
    deadline = time.monotonic() + seconds
    with open(journal, "a", encoding="utf-8", buffering=1) as done:

        def confirm(kind: str, value: str) -> None:
            done.write(json.dumps({"kind": kind, "value": value}) + "\n")

        while time.monotonic() < deadline:
            action = rng.choice(["evidence", "evidence", "request", "request", "read", "replay"])
            try:
                if action == "evidence":
                    note = f"note {seed}-{rng.random()}"
                    harness.add_evidence(kind="note", summary=note)
                    confirm("evidence", note)
                elif action == "request":
                    text = _http_request(harness, url=url + f"/{seed}")
                    confirm("request", text.split("Request ID: ", 1)[1].split("\n", 1)[0])
                elif action == "read":
                    _http_history(harness, limit=20)
                    harness.status()
                else:
                    _http_replay(harness, request_id="REQ-1")
                    confirm("replay", "REQ-1")
            except HarnessError as exc:
                expected = "budget reached" in str(exc) or "no HTTP request with id" in str(exc)
                confirm("refused" if expected else "error", str(exc)[:200])


def run(seconds: float, processes: int, max_requests: int, kills: bool = True) -> dict[str, Any]:
    """Run the soak and return what happened. problems is empty when it passed."""
    server = _Server(("127.0.0.1", 0), _Target)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    _Target.hits = 0
    url = f"http://127.0.0.1:{server.server_port}"
    killed = 0
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        harness = Harness(folder)
        harness.init()
        harness.set_field("scope.authorization", "Local soak test")
        harness.set_field("scope.allow", [url])
        harness.set_field("scope.budget", {"max_requests": max_requests})
        harness.set_field("scope.rules", ["Local only"])
        journals = Path(folder) / "journals"
        journals.mkdir()
        deadline = time.monotonic() + seconds

        def start(seed: int) -> subprocess.Popen[bytes]:
            left = max(0.5, deadline - time.monotonic())
            args = ["--worker", folder, url, str(journals / f"{seed}.jsonl"), str(left), str(seed)]
            return subprocess.Popen([sys.executable, __file__, *args])

        workers = [start(seed) for seed in range(processes)]
        seed = processes
        rng = random.Random(7)
        while kills and time.monotonic() < deadline - 1.5:
            time.sleep(min(rng.uniform(1.0, 3.0), max(0.1, deadline - 1.5 - time.monotonic())))
            victim = rng.randrange(processes)
            workers[victim].kill()
            workers[victim].wait()
            workers[victim] = start(seed)
            killed += 1
            seed += 1
        codes = [worker.wait(timeout=seconds + 120) for worker in workers]
        result = _verify(harness, journals, max_requests, codes)
    server.shutdown()
    server.server_close()
    result.update(
        seconds=seconds,
        processes=processes,
        killed=killed,
        server_hits=_Target.hits,
        platform=f"{platform.system()} {platform.release()}, Python {platform.python_version()}",
    )
    if _Target.hits > max_requests:
        result["problems"].append(f"{_Target.hits} requests were sent, budget {max_requests}")
    return result


def _verify(
    harness: Harness, journals: Path, max_requests: int, codes: list[int]
) -> dict[str, Any]:
    problems = [f"worker exit code {code}" for code in codes if code != 0]
    records = [record for path in journals.glob("*.jsonl") for record in read_jsonl(path)]
    confirmed: dict[str, list[str]] = {}
    for record in records:
        confirmed.setdefault(str(record["kind"]), []).append(str(record["value"]))
    problems += [f"unexpected error: {text}" for text in sorted(set(confirmed.get("error", [])))]

    case = harness.case()  # Raises when the file is corrupt.
    evidence = case["evidence"]
    lost = set(confirmed.get("evidence", [])) - {item["summary"] for item in evidence}
    if lost:
        problems.append(f"{len(lost)} confirmed evidence items are missing")
    if len({item["id"] for item in evidence}) != len(evidence):
        problems.append("evidence ids are not unique")

    used = case["usage"]["http_requests"]
    if used > max_requests:
        problems.append(f"{used} requests were counted, budget {max_requests}")
    requests = confirmed.get("request", [])
    if len(set(requests)) != len(requests):
        problems.append("two requests got the same id")
    logged = [str(entry["id"]) for entry in _http_log_entries(harness)]
    if missing := set(requests) - set(logged):
        problems.append(f"{len(missing)} confirmed requests are missing from the traffic log")
    if len(set(logged)) != len(logged):
        problems.append("the traffic log repeats a request id")
    leftovers = list(harness.store.cases_dir.glob("*.tmp"))
    return {
        "problems": problems,
        "confirmed": {kind: len(values) for kind, values in sorted(confirmed.items())},
        "evidence_items": len(evidence),
        "requests_counted": used,
        "case_kb": round(harness.store.case_path(case["id"]).stat().st_size / 1024),
        "log_mb": round(harness.store.evidence_path().stat().st_size / 1_048_576, 1),
        "temp_files_left_by_kills": len(leftovers),
    }


def main() -> int:
    if sys.argv[1:2] == ["--worker"]:
        root, url, journal, seconds, seed = sys.argv[2:]
        _worker(root, url, journal, float(seconds), int(seed))
        return 0
    parser = argparse.ArgumentParser(description="Soak test for shared Kaiken cases.")
    parser.add_argument("--minutes", type=float, default=10)
    parser.add_argument("--processes", type=int, default=6)
    parser.add_argument("--max-requests", type=int, default=20_000)
    args = parser.parse_args()
    result = run(args.minutes * 60, args.processes, args.max_requests)
    print(json.dumps(result, indent=2))
    return 1 if result["problems"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
