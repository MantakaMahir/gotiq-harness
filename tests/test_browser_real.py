"""Browser scope checks in a real headless Chromium, against local servers only.

Off by default, because the suite must run without Playwright. CI runs it:

    KAIKEN_BROWSER_TESTS=1 uv run --extra browser pytest tests/test_browser_real.py
"""

from __future__ import annotations

import base64
import hashlib
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from kaiken.browser import BrowserSession
from kaiken.errors import HarnessError
from kaiken.scope import ScopePolicy
from kaiken.service import Harness

pytestmark = pytest.mark.skipif(
    os.environ.get("KAIKEN_BROWSER_TESTS") != "1",
    reason="set KAIKEN_BROWSER_TESTS=1 to use a real browser",
)

SERVICE_WORKER = """
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(clients.claim()));
self.addEventListener('message', async e => {
  const answer = await fetch(e.data).then(r => String(r.status), () => 'blocked');
  e.source.postMessage(answer);
});
"""
ASK_WORKER = """async () => {
  const reg = await navigator.serviceWorker.register('/sw.js');
  await navigator.serviceWorker.ready;
  return await new Promise(done => {
    navigator.serviceWorker.onmessage = e => done(e.data);
    reg.active.postMessage('%s');
  });
}"""
OPEN_SOCKET = """() => new Promise(done => {
  const ws = new WebSocket('%s');
  ws.onmessage = e => done('message ' + e.data);
  ws.onclose = e => done('closed ' + e.code);
})"""
FETCH = "() => fetch('%s', %s).then(r => 'status ' + r.status, () => 'blocked')"
GATHER_ICE = """async () => {
  const pc = new RTCPeerConnection({iceServers: [{urls: 'stun:127.0.0.1:%d'}]});
  pc.createDataChannel('x');
  await pc.setLocalDescription(await pc.createOffer());
  await new Promise(done => setTimeout(done, 1500));
}"""


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.hits.append(f"{self.command} {self.path}")
        if self.headers.get("Upgrade") == "websocket":
            magic = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
            accept = base64.b64encode(hashlib.sha1(magic.encode()).digest()).decode()
            self.send_response(101)
            for name, value in (("Upgrade", "websocket"), ("Connection", "Upgrade")):
                self.send_header(name, value)
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.wfile.write(b"\x81\x02hi")
            self.rfile.read(1)
            return
        body = b"<body>page</body>"
        kind = "text/html"
        if self.path == "/sw.js":
            body, kind = SERVICE_WORKER.encode(), "text/javascript"
        if self.path == "/links":
            body = b"<body><a id=popup target=_blank href=/popup>open</a></body>"
        if self.path.startswith("/to?"):
            self.send_response(302)
            self.send_header("Location", self.path[4:])
        else:
            self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET

    def log_message(self, *args):
        return


def _serve():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.hits = []
    server.url = f"http://127.0.0.1:{server.server_port}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    inside, outside = _serve(), _serve()
    root = tmp_path_factory.mktemp("project")
    harness = Harness(root)
    harness.init()
    harness.set_field("scope.authorization", "Self-owned local browser test range")
    harness.set_field("scope.allow", [inside.url])
    harness.set_field("scope.deny", [f"{inside.url}/denied"])
    harness.set_field("scope.budget", {"max_requests": 100})
    harness.set_field("scope.rules", ["Read-only unless approved; local test range only."])
    policy = ScopePolicy(harness)
    policy.REFRESH_SECONDS = 0.0
    session = BrowserSession(root / "artifacts", policy)
    yield session, inside, outside, harness
    session.close()
    for server in (inside, outside):
        server.shutdown()
        server.server_close()


@pytest.fixture
def page(lab):
    session, inside, outside, _ = lab
    session.act("goto", url=inside.url + "/start")
    inside.hits.clear()
    outside.hits.clear()
    return session


def test_in_scope_traffic_works(page, lab):
    _, inside, _, _ = lab
    assert f"URL: {inside.url}/next" in page.act("goto", url=inside.url + "/to?/next")
    ws = inside.url.replace("http", "ws") + "/live"
    assert "message hi" in page.act("evaluate", script=OPEN_SOCKET % ws)
    assert '"200"' in page.act("evaluate", script=ASK_WORKER % "/from-worker")
    assert "GET /from-worker" in inside.hits


@pytest.mark.parametrize("target", ["outside", "denied"])
def test_redirects_out_of_scope_are_stopped(page, lab, target):
    _, inside, outside, _ = lab
    url = outside.url + "/x" if target == "outside" else inside.url + "/denied"
    with pytest.raises(HarnessError, match="Blocked by Kaiken, not sent") as caught:
        page.act("goto", url=f"{inside.url}/to?{url}")
    assert url in str(caught.value)
    page.act("goto", url=inside.url + "/start")
    out = page.act("evaluate", script=FETCH % (f"/to?{url}", "{}"))
    assert '"blocked"' in out and url in out
    assert outside.hits == []
    assert "GET /denied" not in inside.hits


def test_sockets_and_workers_cannot_leave_scope(page, lab):
    _, inside, outside, _ = lab
    outside_ws = outside.url.replace("http", "ws") + "/live"
    assert "closed 1008" in page.act("evaluate", script=OPEN_SOCKET % outside_ws)
    denied_ws = inside.url.replace("http", "ws") + "/denied"
    assert "closed 1008" in page.act("evaluate", script=OPEN_SOCKET % denied_ws)
    assert '"blocked"' in page.act("evaluate", script=ASK_WORKER % (outside.url + "/sw"))
    # A worker redirect skips page routes and the guard. The proxy still stops it.
    hop = f"/to?{outside.url}/sw"
    assert '"blocked"' in page.act("evaluate", script=ASK_WORKER % hop)
    assert outside.hits == []
    assert "GET /denied" not in inside.hits


def test_popups_are_reported_and_not_requested(page, lab):
    _, inside, _, _ = lab
    page.act("goto", url=inside.url + "/links")
    page.act("click", selector="#popup")
    page.act("wait", text="300")
    assert any(f"popup {inside.url}/popup" in item for item in page.blocked)
    assert "GET /popup" not in inside.hits


def test_writes_need_approval(page, lab):
    _, inside, _, harness = lab
    post = FETCH % ("/orders", "{method: 'POST', body: 'x'}")
    out = page.act("evaluate", script=post)
    assert '"blocked"' in out and "needs a recorded http-write approval" in out
    assert "POST /orders" not in inside.hits
    harness.approve("http-write", "Lab", approved_by="Owner")
    assert "status 200" in page.act("evaluate", script=post)
    assert "POST /orders" in inside.hits


def test_webrtc_sends_nothing_around_the_proxy(page):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(0.5)
        page.act("evaluate", script=GATHER_ICE % udp.getsockname()[1])
        with pytest.raises(TimeoutError):
            udp.recvfrom(2048)


def test_subagent_threads_can_use_the_browser(page, lab):
    _, inside, _, _ = lab
    results = []

    def visit():
        results.append(page.act("goto", url=inside.url + "/subagent"))

    thread = threading.Thread(target=visit)
    thread.start()
    thread.join(30)
    assert len(results) == 1 and "/subagent" in results[0]
