"""Concurrency, crash recovery, scale and path edge cases for the case store."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from kaiken import store as store_module
from kaiken.errors import HarnessError
from kaiken.loop import run_loop
from kaiken.providers import ModelTurn, Provider, ToolCall
from kaiken.resume import build_resume_brief
from kaiken.service import Harness
from kaiken.store import append_jsonl, read_jsonl
from kaiken.tools import _http_history, _http_replay, _http_request, _search_files

SOAK = Path(__file__).resolve().parent.parent / "evals" / "soak.py"


def _ready(root, url="http://127.0.0.1:9", max_requests=50):
    h = Harness(root)
    h.init()
    h.set_field("scope.authorization", "Self-owned test range")
    h.set_field("scope.allow", [url])
    h.set_field("scope.budget", {"max_requests": max_requests})
    h.set_field("scope.rules", ["read-only"])
    return h


# ---- concurrency -----------------------------------------------------------


def test_killed_processes_lose_no_confirmed_write():
    done = subprocess.run(
        [sys.executable, str(SOAK), "--minutes", "0.06", "--processes", "3"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    result = json.loads(done.stdout)
    assert result["problems"] == []
    assert result["killed"] >= 1
    assert result["confirmed"]["evidence"] > 0 and result["confirmed"]["request"] > 0


def test_parallel_requests_never_exceed_the_budget(tmp_path, http_server):
    h = _ready(tmp_path, http_server.url, max_requests=15)

    def send(_):
        try:
            return _http_request(h, url="/api/orders").split("Request ID: ")[1].split("\n")[0]
        except HarnessError as exc:
            assert "budget reached" in str(exc)
            return ""

    with ThreadPoolExecutor(12) as pool:
        ids = [rid for rid in pool.map(send, range(40)) if rid]
    assert sorted(ids) == sorted({f"REQ-{i}" for i in range(1, 16)})
    assert len(http_server.records) == 15


def test_readers_and_writers_do_not_collide(tmp_path):
    # Windows refuses to replace a file that is open, or to open one being replaced.
    h = _ready(tmp_path)
    stop = threading.Event()
    errors = []

    def read():
        while not stop.is_set():
            try:
                h.case()
            except Exception as exc:
                errors.append(exc)

    readers = [threading.Thread(target=read) for _ in range(6)]
    for thread in readers:
        thread.start()
    try:
        for i in range(40):
            h.add_evidence(kind="note", summary=f"note {i}")
    finally:
        stop.set()
        for thread in readers:
            thread.join()
    assert errors == []
    assert len(h.case()["evidence"]) == 40


def test_a_file_that_stays_locked_still_fails(monkeypatch):
    monkeypatch.setattr(store_module, "SHARE_WAIT_SECONDS", 0.05)
    calls = []

    def locked():
        calls.append(1)
        raise PermissionError("in use")

    with pytest.raises(PermissionError):
        store_module._when_free(locked)
    # Only Windows reports a busy file this way. Elsewhere it is a real refusal.
    assert len(calls) > 1 if os.name == "nt" else len(calls) == 1


# ---- traffic log and transcripts -------------------------------------------


def test_each_case_sees_only_its_own_traffic(tmp_path, http_server):
    h = _ready(tmp_path, http_server.url)
    _http_request(h, url="/api/orders?first=1")
    first = h.case()["id"]
    h.new_case(title="Second")
    for field in ("authorization", "allow", "budget", "rules"):
        h.set_field(f"scope.{field}", h.store.load_case(first)["scope"][field])

    assert _http_history(h) == "No matching HTTP traffic recorded."
    with pytest.raises(HarnessError, match="no HTTP request with id"):
        _http_replay(h, request_id="REQ-1")
    _http_request(h, url="/api/orders?second=1")
    assert "second=1" in _http_history(h) and "first=1" not in _http_history(h)
    # Both cases have a REQ-1, and replay picks the one from the active case.
    _http_replay(h, request_id="req-1")
    assert [r["path"] for r in http_server.records][-1].endswith("second=1")
    h.use_case(first)
    assert "first=1" in _http_history(h) and "second=1" not in _http_history(h)


def test_records_from_before_case_ids_stay_readable(tmp_path):
    h = _ready(tmp_path)
    record = {"id": "REQ-1", "request": {"method": "GET", "url": "http://a.test/old"}}
    append_jsonl(h.store.evidence_path(), record)
    assert "http://a.test/old" in _http_history(h)


def test_jsonl_survives_line_separators_and_torn_writes(tmp_path):
    path = tmp_path / "log" / "x.jsonl"
    tricky = "a\u2028b\u2029c\x85d\x0be\r\nf"
    append_jsonl(path, {"id": 1, "body": tricky})
    with path.open("ab") as handle:
        handle.write(b'{"id": 2, "body": "killed half w')
    append_jsonl(path, {"id": 3, "body": "after the crash"})
    with path.open("ab") as handle:
        handle.write(b"[" * 200_000 + b"\n\xff\xfe\n[1]\n")
    append_jsonl(path, {"id": 4})
    assert [r["id"] for r in read_jsonl(path)] == [1, 3, 4]
    assert next(read_jsonl(path))["body"] == tricky
    assert [r["id"] for r in read_jsonl(path, containing="crash")] == [3]


# ---- interrupt and resume ---------------------------------------------------


class Scripted(Provider):
    """Plays back fixed turns. An exception in the list is raised, like a crash."""

    name = "scripted"

    def __init__(self, turns):
        super().__init__("scripted")
        self.turns = turns
        self.first_message = ""

    def first_turn(self, *, system, user, tools):
        self.first_message = user
        return self._play()

    def next_turn(self, *, results, tools):
        return self._play()

    def note(self, *, text, tools):
        return ModelTurn(text="")

    def _play(self):
        turn = self.turns.pop(0)
        if isinstance(turn, BaseException):
            raise turn
        return turn


def _note(i):
    args = {"kind": "note", "summary": f"observation {i}"}
    return ModelTurn(tool_calls=[ToolCall(f"c{i}", "kaiken_add_evidence", args)])


def test_an_interrupted_run_keeps_its_work_and_resumes(tmp_path):
    h = _ready(tmp_path)
    options = {"allow_agents": False, "sandbox_enabled": False, "browser_enabled": False}
    with pytest.raises(KeyboardInterrupt):
        run_loop(h, Scripted([_note(1), _note(2), KeyboardInterrupt()]), "Look", **options)

    summary = h.store.list_run_summaries()[0]
    assert (summary["status"], summary["tool_calls"]) == ("interrupted", 2)
    assert [e["summary"] for e in h.case()["evidence"]] == ["observation 1", "observation 2"]

    # A crash can also cut the transcript in half.
    events = h.store.run_path(summary["id"]) / "events.jsonl"
    with events.open("ab") as handle:
        handle.write(b'{"type": "tool_ca')
    brief = build_resume_brief(h, summary["id"])
    again = Scripted([_note(3), ModelTurn(text="Done")])
    result = run_loop(h, again, brief, resumed_from=summary["id"], **options)
    assert result.status != "error"
    assert len(h.case()["evidence"]) == 3
    resumed = [r.get("resumed_from") for r in h.store.list_run_summaries()]
    assert resumed.count(summary["id"]) == 1


# ---- scale ------------------------------------------------------------------


def test_a_large_case_stays_usable(tmp_path):
    h = _ready(tmp_path)
    case = h.case()
    fields = ("title", "bug_class", "target", "why", "impact", "test_plan")
    case["hypotheses"] = [
        {**dict.fromkeys(fields, "x" * 200), "id": f"H-{i}", "risk": "read_only", "status": "open"}
        for i in range(1, 1001)
    ]
    case["evidence"] = [
        {"id": f"E-{i}", "kind": "note", "summary": "y" * 500, "redacted": True}
        for i in range(1, 2001)
    ]
    h.store.save_case(case)
    started = time.monotonic()
    h.add_evidence(kind="note", summary="one more")
    h.status()
    h.gate()
    report = h.report_markdown()
    assert time.monotonic() - started < 10
    assert h.case()["evidence"][-1]["id"] == "E-2001"
    assert len(report) < 5_000_000
    provider = Scripted([ModelTurn(text="ok")])
    run_loop(h, provider, "Look", allow_agents=False, sandbox_enabled=False, browser_enabled=False)
    # The first message must fit a model's context however large the case gets.
    assert len(provider.first_message) < 60_000
    assert "- ... and 940 more. Use kaiken_case to read them." in provider.first_message
    assert "Allow: http://127.0.0.1:9" in provider.first_message


def test_search_handles_deep_and_wide_trees(tmp_path):
    deep = tmp_path
    for i in range(30):
        deep = deep / f"d{i}"
    deep.mkdir(parents=True)
    (deep / "end.txt").write_text("needle at the bottom", encoding="utf-8")
    for i in range(1500):
        (tmp_path / f"f{i}.txt").write_text("hay\n" * 20, encoding="utf-8")
    started = time.monotonic()
    assert "end.txt:1: needle at the bottom" in _search_files(tmp_path, "needle")
    assert _search_files(tmp_path, "hay").endswith("stopped at 60 matches")
    assert time.monotonic() - started < 20


# ---- paths ------------------------------------------------------------------


@pytest.mark.parametrize(
    "name", ["with space", "ünï-コード", "a'b & (c) #1", "[brackets]", "x" * 90]
)
def test_project_folders_with_unusual_names(tmp_path, name, http_server):
    root = tmp_path / name
    root.mkdir()
    h = _ready(root, http_server.url)
    _http_request(h, url="/api/orders")
    h.add_evidence(kind="note", summary="ok")
    again = Harness(root)
    assert again.case()["evidence"][0]["summary"] == "ok"
    assert "REQ-1" in _http_history(again)
    done = subprocess.run(
        [sys.executable, "-m", "kaiken", "status", "--path", str(root)],
        capture_output=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize(
    "case_id", ["../../evil", "..", "a/b", "a\\b", "C:evil", "", ".", "x\x00y", "con/../x"]
)
def test_case_ids_cannot_leave_the_store(tmp_path, case_id):
    h = _ready(tmp_path)
    before = sorted(p.name for p in tmp_path.rglob("*"))
    with pytest.raises(HarnessError):
        h.use_case(case_id)
    with pytest.raises(HarnessError):
        h.store.save_case({**h.case(), "id": case_id})
    assert sorted(p.name for p in tmp_path.rglob("*")) == before
