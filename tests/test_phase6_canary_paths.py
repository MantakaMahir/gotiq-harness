"""Planted canaries on every path that can carry target text.

Two promises: the value is in no .kaiken file and in no tool result, and a match
counts as proof only when the value came back from the target.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, quote, urlsplit
from urllib.request import ProxyHandler, build_opener

import pytest
from test_loop import ScriptedProvider
from test_loop import _call as _tool_call
from test_phase4_core_browser import FakePage, FakeRoute, _install_fake_playwright
from test_phase4_core_http import _WebSocketLab
from test_phase6_traffic import _har_entry
from test_sandbox import FakeDocker

from kaiken import canaries, traffic
from kaiken import sandbox as sandbox_module
from kaiken.browser import BrowserManager
from kaiken.errors import HarnessError
from kaiken.loop import run_loop
from kaiken.providers import ModelTurn
from kaiken.scope import ScopePolicy
from kaiken.service import Harness
from kaiken.store import Store
from kaiken.tools import MAX_LOG_BODY, ToolOptions, _http_request, build_tools


class _Target(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _answer(self) -> None:
        state = self.server.state  # type: ignore[attr-defined]
        value = state["value"]
        parts = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        kind = "text/plain"
        data = b"clean"
        if parts.path == "/leak":
            data = f"debug {value} end".encode()
        elif parts.path == "/page":
            kind = "text/html"
            data = f'<html><a href="/next">{value}</a></html>'.encode()
        elif parts.path == "/late":
            data = b"y" * 600_000 + value.encode() + b" tail"
        elif parts.path == "/cut":
            data = b"y" * (MAX_LOG_BODY - 25) + value.encode()
        elif parts.path == "/dump":
            kind = "application/octet-stream"
            data = b"\x00\x01" + b"padpad\x00" * 40 + value.encode() + b"\x00"
        elif parts.path == "/echo":
            query = parse_qs(parts.query)
            text = query.get("q", [""])[0] or body or self.headers.get("X-Input", "")
            if query.get("decode"):
                text = base64.b64decode(text).decode("latin-1")
            data = f"you sent {text}".encode()
        elif parts.path == "/store":
            state["stored"] = parse_qs(parts.query).get("q", [""])[0]
        elif parts.path == "/stored":
            data = state.get("stored", "").encode()
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = _answer
    do_POST = _answer


@pytest.fixture
def target():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Target)
    server.state = {"value": ""}  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield SimpleNamespace(
            url=f"http://127.0.0.1:{server.server_port}",
            state=server.state,  # type: ignore[attr-defined]
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _harness(tmp_path, *allow: str, budget: int = 60) -> Harness:
    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    h.set_field("scope.authorization", "Self-owned local lab")
    h.set_field("scope.allow", list(allow))
    h.set_field("scope.budget", {"max_requests": budget})
    h.set_field("scope.rules", ["Local lab only"])
    return h


def _plant(h: Harness, name: str = "Planted") -> str:
    return str(canaries.add_canary(h, name=name, location="GET /leak")["value"])


def _tools(h: Harness, options: ToolOptions | None = None) -> dict:
    return {tool.name: tool for tool in build_tools(h, options or ToolOptions())}


def _files_with(root: Path, value: str) -> list[str]:
    """Files holding the value, or enough of it to matter, in any letter case."""
    needles = (value.lower().encode(), value[:20].lower().encode(), value[-20:].lower().encode())
    return [
        path.relative_to(root).as_posix()
        for path in (root / ".kaiken").rglob("*")
        if path.is_file()
        and path.name != ".lock"
        and any(needle in path.read_bytes().lower() for needle in needles)
    ]


def _assert_hidden(h: Harness, value: str, *texts: str) -> None:
    assert _files_with(h.store.root, value) == []
    for text in texts:
        assert value.lower() not in text.lower()
        assert value[-20:].lower() not in text.lower()


def _proofs(h: Harness) -> list[tuple[str, list[str]]]:
    return [
        (proof["details"]["canary_id"], proof["request_ids"])
        for proof in h.case()["engine_proofs"]
        if proof["checker"] == "canary"
    ]


# ---- shared checks ------------------------------------------------------------


def test_no_state_write_can_store_a_value(tmp_path):
    h = _harness(tmp_path, "http://127.0.0.1:9")
    value = _plant(h)
    store = h.store
    store.append_run_event("run-1", {"event": "tool_result", "output": f"page {value}"})
    store.append_child_event("run-1", "agent-1", {"output": value.upper()})
    store.save_run_summary("run-1", {"final_text": f"found {value}"})
    store.save_run_output("run-1", "tool-001.txt", f"cut at the end {value[:30]}")
    store.save_run_artifact("run-1", "notes.txt", value)
    store.save_verification_transcript(h.case()["id"], "V-1", {"text": value})
    h.set_field("map.summary", f"the debug page shows {value}")
    h.close(f"done with {value}")
    _assert_hidden(h, value, json.dumps(h.case()))
    assert "[canary CAN-1 redacted]" in h.case()["map"]["summary"]


def test_unreadable_store_masks_instead_of_leaking(tmp_path, target):
    h = _harness(tmp_path, target.url)
    value = _plant(h)
    target.state["value"] = value
    (tmp_path / ".kaiken" / "canaries.json").write_text("{broken", encoding="utf-8")
    h.store.append_run_event("run-1", {"output": value})
    # Without the hashes nobody can tell what is being sent, so nothing is sent.
    with pytest.raises(HarnessError, match="canaries store is unreadable") as refused:
        _tools(h)["http_request"].handler(url=f"/leak?q={value}")
    with pytest.raises(HarnessError, match="canaries store is unreadable"):
        _tools(h)["canary"].handler(action="check")
    _assert_hidden(h, value, str(refused.value))


def test_projects_without_canaries_are_untouched(tmp_path, target):
    h = _harness(tmp_path, target.url)
    target.state["value"] = "GQCNRY-" + "ab" * 16
    out = _tools(h)["http_request"].handler(url="/leak")
    assert target.state["value"] in out
    assert target.state["value"] in h.store.evidence_path().read_text(encoding="utf-8")
    assert not (tmp_path / ".kaiken" / "canaries.json").exists()


def test_removed_and_other_case_canaries_stay_redacted_without_proof(tmp_path, target):
    h = _harness(tmp_path, target.url)
    first = _plant(h)
    canaries.remove_canary(h, "CAN-1")
    assert canaries.list_canaries(h) == []
    target.state["value"] = first
    out = _tools(h)["http_request"].handler(url="/leak")
    _assert_hidden(h, first, out)
    second = _plant(h)
    h.new_case(title="Another case")
    other = Harness(tmp_path)
    for field, item in (
        ("scope.authorization", "Self-owned local lab"),
        ("scope.allow", [target.url]),
        ("scope.budget", {"max_requests": 5}),
        ("scope.rules", ["Local lab only"]),
    ):
        other.set_field(field, item)
    target.state["value"] = second
    out = _tools(other)["http_request"].handler(url="/leak")
    _assert_hidden(other, second, out)
    assert "[canary redacted]" in out
    assert _proofs(other) == []


# ---- HTTP -----------------------------------------------------------------------


def test_http_scans_the_whole_body_and_leaves_no_cut_value(tmp_path, target):
    h = _harness(tmp_path, target.url)
    value = _plant(h)
    target.state["value"] = value
    tools = _tools(h)
    late = tools["http_request"].handler(url="/late")
    assert "engine proof EP-1" in late
    cut = tools["http_request"].handler(url="/cut")
    body = tools["http_body"].handler(request_id="REQ-1", offset=599_990, limit=100)
    assert "[canary CAN-1 redacted]" in body
    _assert_hidden(h, value, late, cut, body)
    assert _proofs(h) == [("CAN-1", ["REQ-1"]), ("CAN-1", ["REQ-2"])]


def test_binary_answer_can_prove_a_leak_without_storing_it(tmp_path, target):
    h = _harness(tmp_path, target.url)
    value = _plant(h)
    target.state["value"] = value
    out = _tools(h)["http_request"].handler(url="/dump")
    assert "binary response body" in out and "engine proof EP-1" in out
    _assert_hidden(h, value, out)


def test_malformed_answer_text_is_redacted(tmp_path):
    server = socket.create_server(("127.0.0.1", 0))
    h = _harness(tmp_path, f"http://127.0.0.1:{server.getsockname()[1]}")
    value = _plant(h)

    def serve() -> None:
        conn, _ = server.accept()
        with conn:
            conn.recv(4096)
            conn.sendall(f"{value} is not a status line\r\n\r\n".encode())

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        out = _http_request(h, url="/")
    finally:
        thread.join(timeout=5)
        server.close()
    assert "HTTP request failed" in out and "[canary CAN-1 redacted]" in out
    _assert_hidden(h, value, out)


@pytest.mark.parametrize("how", ["query", "encoded", "base64", "header", "body", "split"])
def test_an_echo_of_a_sent_value_is_not_proof(tmp_path, target, how):
    h = _harness(tmp_path, target.url)
    h.approve("http-write", "Lab writes", approved_by="Owner")
    value = _plant(h)
    http = _tools(h)["http_request"].handler
    if how == "query":
        out = http(url=f"/echo?q={value}")
    elif how == "encoded":
        out = http(url="/echo?q=" + "".join(f"%{ord(char):02X}" for char in value))
    elif how == "base64":
        token = quote(base64.b64encode(value.encode()).decode(), safe="")
        out = http(url=f"/echo?decode=1&q={token}")
    elif how == "header":
        out = http(url="/echo", headers={"X-Input": value})
    elif how == "body":
        out = http(url="/echo", method="POST", body=value)
    else:
        # The page adds the prefix itself, so the request never held the full value.
        target.state["value"] = value
        out = http(url=f"/leak?id={value[7:]}")
    assert "seen but not counted as proof: CAN-1" in out
    assert _proofs(h) == []
    log = h.store.evidence_path().read_text(encoding="utf-8")
    assert "canary_hits" not in log
    if how == "split":
        # The hex part alone is what the tester typed. The value itself stays out.
        assert value not in out and value not in log
    else:
        _assert_hidden(h, value, out)


def test_a_value_sent_earlier_is_not_proof_when_it_comes_back(tmp_path, target):
    h = _harness(tmp_path, target.url)
    planted, sent = _plant(h, "Real"), _plant(h, "Sent")
    _http_request(h, url=f"/store?q={sent}")
    out = _http_request(h, url="/stored")
    assert "not counted as proof: CAN-2" in out
    # Another canary is not affected.
    target.state["value"] = planted
    assert "CAN-1 (engine proof EP-1)" in _http_request(h, url="/leak")
    assert _proofs(h) == [("CAN-1", ["REQ-3"])]
    items = {item["id"]: item for item in canaries.list_canaries(h)}
    assert items["CAN-2"]["sent_from"] == 1 and "sent_from" not in items["CAN-1"]


def test_parallel_requests_share_what_was_sent(tmp_path, target):
    h = _harness(tmp_path, target.url)
    h.approve("active-tests", "Lab tests", approved_by="Owner")
    value = _plant(h)
    requests = [{"url": f"/store?q={value}"}, *([{"url": "/stored"}] * 6)]
    out = _tools(h)["http_batch"].handler(requests=requests)
    assert _proofs(h) == []
    _assert_hidden(h, value, out)


def test_crawl_and_replay_keep_values_out(tmp_path, target):
    h = _harness(tmp_path, target.url)
    value = _plant(h)
    target.state["value"] = value
    tools = _tools(h)
    out = tools["crawl_site"].handler(url="/page", max_pages=2)
    _assert_hidden(h, value, out, tools["http_history"].handler())
    assert _proofs(h) and _proofs(h)[0][0] == "CAN-1"
    http = tools["http_request"].handler(url=f"/echo?q={value}")
    rid = http.split("Request ID: ")[1].split()[0]
    with pytest.raises(HarnessError, match="is redacted in the traffic log"):
        tools["http_replay"].handler(request_id=rid)


# ---- WebSocket ------------------------------------------------------------------


def test_websocket_messages_are_scanned_and_echoes_do_not_count(tmp_path):
    lab = _WebSocketLab()
    try:
        h = _harness(tmp_path, f"http://127.0.0.1:{lab.port}")
        h.approve("http-write", "Lab writes", approved_by="Owner")
        planted, sent = _plant(h, "Real"), _plant(h, "Sent")
        plain = lab._server_frame
        lab._server_frame = lambda opcode, payload: plain(
            opcode, f"token={planted}".encode() if payload == b"HELLO" else payload
        )
        ws = _tools(h)["websocket"].handler
        outputs = [ws(url=lab.url, action="connect"), ws(action="send", message="hello")]
        outputs.append(ws(action="receive", timeout=2))
        assert "Planted canary matched: CAN-1 (engine proof EP-1)" in outputs[-1]
        # The lab answers in upper case, which is still the same value.
        outputs.append(ws(action="send", message=f"say {sent}"))
        outputs.append(ws(action="receive", timeout=2))
        assert "not counted as proof: CAN-2" in outputs[-1]
        ws(action="close")
    finally:
        lab.close()
    assert _proofs(h) == [("CAN-1", ["REQ-3"])]
    _assert_hidden(h, planted, *outputs)
    _assert_hidden(h, sent, *outputs)


# ---- browser ----------------------------------------------------------------------


PAGE_URL = "http://127.0.0.1:9/app"


def _browser(tmp_path, monkeypatch, h: Harness):
    """The real session and tool on a fake page whose goto logs one page load."""
    state = _install_fake_playwright(monkeypatch)
    page_text = {"body": "Page body text", "title": "Example app"}
    monkeypatch.setattr(FakePage, "inner_text", lambda self, selector: page_text["body"])
    monkeypatch.setattr(FakePage, "title", lambda self: page_text["title"])

    def goto(self, url, timeout=None, wait_until=None):
        self._url = url
        route = FakeRoute(url, navigation=True, page=self, resource_type="document")
        state["context"].route_calls[0][1](route)
        assert route.result == "continue"

    monkeypatch.setattr(FakePage, "goto", goto)
    manager = BrowserManager(h.store.state_dir / "runs" / "run-1", ScopePolicy(h))
    act = _tools(h, ToolOptions(browser=manager))["browser"].handler
    return act, page_text, state


def test_browser_page_text_is_redacted_and_proves_the_leak(tmp_path, monkeypatch):
    h = _harness(tmp_path, "http://127.0.0.1:9")
    value = _plant(h)
    act, page, _state = _browser(tmp_path, monkeypatch, h)
    # Past and across the 8000 character limit of the shown text, and in upper case.
    page["body"] = "x" * 7_980 + value.upper()
    page["title"] = f"Profile {value}"
    first = act(action="goto", url=PAGE_URL)
    assert "Planted canary matched: CAN-1 (engine proof EP-1)" in first
    again = act(action="snapshot")
    assert "already recorded" in again
    _assert_hidden(h, value, first, again)
    proof = h.case()["engine_proofs"][0]
    assert proof["request_ids"] == ["REQ-1"] and proof["details"]["source"] == "browser"
    assert "browser page" in proof["reason"]
    assert traffic.case_entries(h)[0]["via"] == "browser"


def test_browser_events_evaluate_and_elements_are_redacted(tmp_path, monkeypatch):
    h = _harness(tmp_path, "http://127.0.0.1:9")
    values = [_plant(h, name) for name in ("console", "dialog", "error", "script", "field")]
    act, _page, state = _browser(tmp_path, monkeypatch, h)
    outputs = [act(action="goto", url=PAGE_URL)]
    page = state["page"]
    page.emit("console", SimpleNamespace(type="log", text=f"token={values[0]}"))
    page.emit(
        "dialog", SimpleNamespace(type="alert", message="z" * 280 + values[1], dismiss=lambda: None)
    )
    page.emit("pageerror", ValueError(f"boom {values[2]}"))
    page.elements = {"total": 1, "elements": [{"tag": "input", "text": values[4]}]}
    outputs.append(act(action="snapshot"))
    monkeypatch.setattr(FakePage, "evaluate", lambda self, script: {"secret": values[3]})
    outputs.append(act(action="evaluate", script="window.config"))
    for value in values:
        _assert_hidden(h, value, *outputs)
    assert sorted(item for item, _ in _proofs(h)) == [f"CAN-{n}" for n in range(1, 6)]


def test_browser_value_typed_by_the_tester_is_not_proof(tmp_path, monkeypatch):
    h = _harness(tmp_path, "http://127.0.0.1:9")
    value = _plant(h)
    act, page, _state = _browser(tmp_path, monkeypatch, h)
    act(action="goto", url=PAGE_URL)
    page["body"] = f"Results for {value}"
    out = act(action="fill", selector="#q", text=value)
    assert "not counted as proof: CAN-1" in out
    assert _proofs(h) == []
    _assert_hidden(h, value, out)


def test_browser_match_without_a_logged_page_is_reported_but_not_proof(tmp_path, monkeypatch):
    h = _harness(tmp_path, "http://127.0.0.1:9")
    value = _plant(h)
    act, page, _state = _browser(tmp_path, monkeypatch, h)
    page["body"] = value
    out = act(action="snapshot")
    assert "no logged in-scope request" in out
    assert _proofs(h) == []
    _assert_hidden(h, value, out)


def test_screenshot_never_pictures_a_value_but_still_works(tmp_path, monkeypatch):
    h = _harness(tmp_path, "http://127.0.0.1:9")
    value = _plant(h)
    act, page, _state = _browser(tmp_path, monkeypatch, h)
    act(action="goto", url=PAGE_URL)
    assert "Screenshot saved to" in act(action="screenshot")
    shots = list((tmp_path / ".kaiken").rglob("*.png"))
    assert len(shots) == 1
    page["body"] = f"secret {value}"
    out = act(action="screenshot")
    assert "Screenshot not saved" in out and "matched: CAN-1" in out
    assert list((tmp_path / ".kaiken").rglob("*.png")) == shots
    _assert_hidden(h, value, out)


# ---- own loop, sandbox, callbacks, MCP -----------------------------------------------


def test_own_loop_shows_and_records_no_value(tmp_path, target, monkeypatch):
    h = _harness(tmp_path, target.url)
    value = _plant(h)
    target.state["value"] = value
    _install_fake_playwright(monkeypatch)
    monkeypatch.setattr(FakePage, "inner_text", lambda self, selector: f"page {value}")
    provider = ScriptedProvider(
        [
            ModelTurn(
                tool_calls=[
                    _tool_call("http_request", "c1", url="/leak"),
                    _tool_call("browser", "c2", action="snapshot"),
                    _tool_call("read_file", "c3", path="planted.env"),
                    _tool_call("no_such_tool", "c4", note=value),
                ]
            ),
            ModelTurn(text=f"Done. The value was {value}"),
        ]
    )
    (tmp_path / "planted.env.txt").write_text(f"KEY={value}\n", encoding="utf-8")
    provider._turns[0].tool_calls[2].arguments["path"] = "planted.env.txt"
    run_loop(h, provider, "Look around", sandbox_enabled=False, allow_agents=False)
    results = [item.output for batch in provider.results for item in batch]
    assert len(results) == 4
    assert any("matched: CAN-1" in item for item in results)
    _assert_hidden(h, value, *results)
    events = next((tmp_path / ".kaiken" / "runs").glob("*/events.jsonl"))
    assert "[canary CAN-1 redacted]" in events.read_text(encoding="utf-8")


def _sandbox_tools(h: Harness, monkeypatch, output: str) -> dict:
    """Real sandbox code around a fake Docker command."""
    docker = FakeDocker(h.store.root)
    docker.exec_return = (0, output, "")
    docker.install(monkeypatch)
    return _tools(h, ToolOptions(sandbox=sandbox_module.SandboxManager(h.store.root)))


@pytest.mark.parametrize("tool", ["terminal", "python_exec"])
def test_sandbox_output_is_redacted_and_explains_the_next_step(tmp_path, monkeypatch, tool):
    h = _harness(tmp_path, "http://127.0.0.1:9")
    value = _plant(h)
    run = _sandbox_tools(h, monkeypatch, f"API_KEY={value}")[tool].handler
    out = run(**{"command" if tool == "terminal" else "code": "read the env file"})
    assert "API_KEY=[canary CAN-1 redacted]" in out
    assert "Command output is not proof" in out
    assert _proofs(h) == []
    _assert_hidden(h, value, out)


def test_sandbox_redacts_before_dropping_the_middle(tmp_path, monkeypatch):
    h = _harness(tmp_path, "http://127.0.0.1:9")
    value = _plant(h)
    limit = sandbox_module.MAX_OUTPUT_CHARS
    # The kept end of the output would start inside the value.
    raw = "a" * limit + value + "b" * (limit // 2 - 25)
    assert value[-20:] in sandbox_module._truncate(raw)[0]
    out = _sandbox_tools(h, monkeypatch, raw)["terminal"].handler(command="cat big.log")
    assert "output truncated" in out
    _assert_hidden(h, value, out)


def test_shell_traffic_marks_what_was_sent(tmp_path, target):
    h = _harness(tmp_path, target.url)
    value = _plant(h)
    traffic.record_shell_event(h, {"method": "GET", "url": f"{target.url}/store?q={value}"})
    target.state["value"] = value
    assert "not counted as proof" in _http_request(h, url="/leak")
    _assert_hidden(h, value)


def test_callback_text_is_redacted_and_a_custom_reply_is_not_proof(tmp_path, target):
    h = _harness(tmp_path, target.url)
    value, reply = _plant(h, "Exfil"), _plant(h, "Reply")
    tools = _tools(h, ToolOptions())
    tools["oob_start"].handler()
    try:
        url = json.loads(tools["oob_new_url"].handler(reply_body=reply))["url"]
        build_opener(ProxyHandler({})).open(f"{url}?d={value}", timeout=5).read()
        polled = tools["oob_poll"].handler()
    finally:
        tools["oob_stop"].handler()
    assert json.loads(polled)["callbacks"][0]["query"] == "d=[canary CAN-1 redacted]"
    _assert_hidden(h, value, polled)
    target.state["value"] = reply
    assert "not counted as proof: CAN-2" in _http_request(h, url="/leak")


def test_proof_script_with_a_value_is_refused(tmp_path):
    h = _harness(tmp_path, "http://127.0.0.1:9")
    value = _plant(h)
    with pytest.raises(HarnessError, match="planted canary value"):
        h.save_proof_script(f"assert {value!r} in page")
    assert "P-1" in h.save_proof_script("print('ok')")


def test_mcp_results_and_errors_are_redacted(tmp_path, target):
    pytest.importorskip("mcp")
    from mcp import Client

    from kaiken.mcp_server import build_server

    h = _harness(tmp_path, target.url)
    value = _plant(h)
    target.state["value"] = value

    async def scenario() -> list[str]:
        texts = []
        async with Client(build_server(tmp_path)) as client:
            for name, arguments in (
                ("kaiken_http_request", {"url": "/leak"}),
                ("kaiken_case", {}),
                ("kaiken_resolve", {"hypothesis_id": value, "status": "rejected"}),
                ("kaiken_explain", {"stage": value}),
            ):
                result = await client.call_tool(name, arguments)
                texts.append("\n".join(getattr(item, "text", "") for item in result.content))
        return texts

    texts = asyncio.run(scenario())
    assert "engine proof EP-1" in texts[0]
    _assert_hidden(h, value, *texts)


# ---- HAR import ------------------------------------------------------------------------


def test_har_import_redacts_and_stays_a_lead_until_replayed(tmp_path, target):
    h = _harness(tmp_path, target.url)
    value, echoed = _plant(h, "Real"), _plant(h, "Echoed")
    entries = [
        _har_entry(f"{target.url}/leak", resp_body=f'{{"token": "{value}"}}'),
        _har_entry(f"{target.url}/echo?q={echoed}", resp_body=f"you sent {echoed}"),
        _har_entry(f"{target.url}/a", req_headers=[("X-Note", value)], req_body=f"note={value}"),
        _har_entry(f"{target.url}/b", resp_body="y" * (MAX_LOG_BODY - 25) + value),
    ]
    entries[0]["response"]["headers"].append({"name": "X-Debug", "value": value})
    har = tmp_path / "capture.har"
    har.write_text(json.dumps({"log": {"entries": entries}}), encoding="utf-8")
    out = h.import_har(str(har))
    assert "matched and redacted in REQ-1, REQ-4" in out and "not proof" in out
    _assert_hidden(h, value, out)
    _assert_hidden(h, echoed, out)
    assert _proofs(h) == []
    tools = _tools(h)
    checked = json.loads(tools["canary"].handler(action="check"))
    assert [item["request_id"] for item in checked["matches"]] == ["REQ-1", "REQ-4"]
    assert all(
        item["proof_id"] == "" and "lead" in item["not_proof"] for item in checked["matches"]
    )
    assert _proofs(h) == []
    # A capture may show the owner planting the value, so it does not spoil later proof.
    target.state["value"] = value
    assert "engine proof EP-1" in tools["http_request"].handler(url="/leak")


# ---- canary check on older files ----------------------------------------------------------


def _assert_script_hash_matches(h: Harness) -> None:
    script = h.store.state_dir / "proofs" / f"{h.case()['id']}-P-1.py"
    assert h.case()["proofs"][0]["sha256"] == hashlib.sha256(script.read_bytes()).hexdigest()


def _legacy(h: Harness, value: str) -> dict[str, str]:
    """Plaintext as older versions left it: log, body file, case, run and verify files."""
    state = h.store.state_dir
    case_id = h.case()["id"]

    def entry(number: int, body: str, url: str = "http://127.0.0.1:9/old", **extra) -> str:
        response = {"status": 200, "headers": {}, "body": body, **extra}
        request = {"method": "GET", "url": url}
        record = {"id": f"REQ-{number}", "case": case_id, "request": request, "response": response}
        return json.dumps(record)

    bodies = state / "evidence" / "bodies"
    bodies.mkdir(parents=True, exist_ok=True)
    name = f"{case_id}-REQ-3.txt"
    (bodies / name).write_text("y" * 60_000 + value, encoding="utf-8")
    clean = entry(1, "nothing here \u2028 same line")
    lines = [
        clean,
        entry(2, f"old {value}"),
        entry(3, "y" * 100, body_file=f"bodies/{name}"),
        f'{{"id": "REQ-4", "torn {value}',
        entry(5, f"you sent {value}", url=f"http://127.0.0.1:9/echo?q={value}"),
        entry(6, f"stored {value}"),
    ]
    log = state / "evidence" / "http.jsonl"
    log.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    run = state / "runs" / "run-old"
    (run / "agents").mkdir(parents=True)
    (run / "tool-output").mkdir()
    event = json.dumps({"event": "tool_result", "output": f"page {value} end"})
    (run / "events.jsonl").write_text(event + "\n", encoding="utf-8", newline="\n")
    (run / "agents" / "agent-1.jsonl").write_text(event + "\n", encoding="utf-8", newline="\n")
    (run / "tool-output" / "tool-001.txt").write_text(value, encoding="utf-8")
    verify = state / "verify" / case_id
    verify.mkdir(parents=True)
    (verify / "V-1.json").write_text(json.dumps({"text": value}), encoding="utf-8")
    case_path = h.store.case_path(case_id)
    case = json.loads(case_path.read_text(encoding="utf-8"))
    case["map"]["summary"] = f"shows {value}"
    script = f"assert {value!r} not in page\n".encode()
    (state / "proofs").mkdir()
    (state / "proofs" / f"{case_id}-P-1.py").write_bytes(script)
    case["proofs"] = [{"id": "P-1", "sha256": hashlib.sha256(script).hexdigest()}]
    case_path.write_text(json.dumps(case), encoding="utf-8")
    return {"clean": clean, "log": str(log), "events": str(run / "events.jsonl")}


def test_check_cleans_every_old_file_and_keeps_ids_and_proof(tmp_path):
    h = _harness(tmp_path, "http://127.0.0.1:9")
    value = _plant(h)
    paths = _legacy(h, value)
    assert len(_files_with(tmp_path, value)) == 8
    check = _tools(h)["canary"].handler
    first = json.loads(check(action="check", request_id="REQ-2"))
    _assert_hidden(h, value, json.dumps(first), json.dumps(h.case()))
    assert first["files_redacted"] == 8 and "files_not_redacted" not in first
    # REQ-3 only shows it in the stored body file. REQ-5 and REQ-6 follow a sent value.
    assert [item["request_id"] for item in first["matches"]] == ["REQ-2"]
    assert first["not_checked"] == ["REQ-3"]
    json.loads(check(action="check"))
    assert _proofs(h) == [("CAN-1", ["REQ-2"]), ("CAN-1", ["REQ-3"])]
    lines = Path(paths["log"]).read_text(encoding="utf-8").split("\n")
    assert lines[0].startswith('{"id": "REQ-1"') and len(lines) == 7
    ids = [json.loads(line)["id"] for index, line in enumerate(lines) if line and index != 3]
    assert ids == ["REQ-1", "REQ-2", "REQ-3", "REQ-5", "REQ-6"]
    for line in Path(paths["events"]).read_text(encoding="utf-8").splitlines():
        assert "[canary CAN-1 redacted]" in json.loads(line)["output"]
    _assert_script_hash_matches(h)
    again = json.loads(check(action="check"))
    assert again["files_redacted"] == 0
    assert all(item["already_recorded"] for item in again["matches"])
    assert len(_proofs(h)) == 2


@pytest.mark.parametrize("stop_at", ["log", "body", "script", "proof"])
def test_interrupted_check_loses_nothing(tmp_path, monkeypatch, stop_at):
    h = _harness(tmp_path, "http://127.0.0.1:9")
    value = _plant(h)
    paths = _legacy(h, value)
    before = Path(paths["log"]).read_bytes()
    real = Store._atomic_write_bytes
    folder = "bodies" if stop_at == "body" else "proofs"

    def stop(path, data):
        if (stop_at == "log" and path.name == "http.jsonl") or (
            stop_at in ("body", "script") and path.parent.name == folder
        ):
            raise KeyboardInterrupt
        real(path, data)

    with monkeypatch.context() as patch:
        patch.setattr(Store, "_atomic_write_bytes", staticmethod(stop))
        if stop_at == "proof":

            def killed(*args, **kwargs):
                raise KeyboardInterrupt

            patch.setattr(canaries, "record_canary_hits", killed)
        with pytest.raises(KeyboardInterrupt):
            _tools(h)["canary"].handler(action="check")
    if stop_at == "log":
        assert Path(paths["log"]).read_bytes() == before
    assert _proofs(h) == []
    _tools(h)["canary"].handler(action="check")
    assert _proofs(h) == [("CAN-1", ["REQ-2"]), ("CAN-1", ["REQ-3"])]
    _assert_script_hash_matches(h)
    _assert_hidden(h, value)


def test_reading_history_first_does_not_lose_an_old_match(tmp_path):
    h = _harness(tmp_path, "http://127.0.0.1:9")
    value = _plant(h)
    _legacy(h, value)
    tools = _tools(h)
    # This rewrites raw records from older versions, which also redacts them.
    history = tools["http_history"].handler()
    assert "[masked" not in history and value not in history
    log = h.store.evidence_path().read_text(encoding="utf-8")
    assert '"masked_by"' in log and value not in log
    tools["canary"].handler(action="check")
    assert _proofs(h) == [("CAN-1", ["REQ-2"]), ("CAN-1", ["REQ-3"])]
    _assert_hidden(h, value)


def test_check_does_not_lose_lines_of_a_live_run(tmp_path):
    h = _harness(tmp_path, "http://127.0.0.1:9")
    value = _plant(h)
    events = Path(_legacy(h, value)["events"])
    line = events.read_text(encoding="utf-8")
    events.write_text(line * 400, encoding="utf-8", newline="\n")
    stop = threading.Event()
    written = [0]

    def live() -> None:
        while not stop.is_set():
            h.store.append_run_event("run-old", {"event": "live", "n": written[0]})
            traffic.append_traffic(
                h, {"request": {"method": "GET", "url": "http://127.0.0.1:9/live"}}
            )
            written[0] += 1

    thread = threading.Thread(target=live)
    thread.start()
    try:
        for _ in range(3):
            _tools(h)["canary"].handler(action="check")
    finally:
        stop.set()
        thread.join(timeout=30)
    records = [json.loads(item) for item in events.read_text(encoding="utf-8").splitlines()]
    assert [item["n"] for item in records if item["event"] == "live"] == list(range(written[0]))
    assert len(records) == 400 + written[0]
    live_requests = [
        item for item in traffic.case_entries(h) if item["request"]["url"].endswith("/live")
    ]
    assert len(live_requests) == written[0]
    assert len({item["id"] for item in live_requests}) == written[0]
    _assert_hidden(h, value)


def test_check_leaves_proof_for_the_case_that_owns_the_record(tmp_path):
    h = _harness(tmp_path, "http://127.0.0.1:9")
    value = _plant(h)
    _legacy(h, value)
    owner = h.case()["id"]
    h.new_case(title="Second case")
    second = Harness(tmp_path)
    result = json.loads(_tools(second)["canary"].handler(action="check"))
    assert result["matches"] == [] and result["files_redacted"] == 8
    _assert_hidden(second, value)
    assert _proofs(second) == []
    first = second.for_case(owner)
    _tools(first)["canary"].handler(action="check")
    assert _proofs(first) == [("CAN-1", ["REQ-2"]), ("CAN-1", ["REQ-3"])]
