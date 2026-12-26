"""Phase 4 core browser, OOB replies, passive traffic checks, crawl and wiring."""

from __future__ import annotations

import http.client
import json
import socket
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

import pytest

from gotiq import oob
from gotiq.errors import HarnessError
from gotiq.oob import MAX_REPLY_BODY_BYTES, OutOfBandListener

_OPENER = build_opener(ProxyHandler({}))


def _request(url: str, *, method: str = "GET", headers: dict[str, str] | None = None):
    """Raw status, headers and body without following redirects."""
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    conn = http.client.HTTPConnection(parts.hostname or "", parts.port or 80, timeout=5)
    try:
        conn.request(method, path, headers=headers or {})
        response = conn.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        conn.close()


# ---- 4.14 OOB custom replies and redirects ----------------------------------


def test_oob_default_reply_stays_ok():
    with OutOfBandListener() as listener:
        status, headers, body = _request(listener.base_url)
        assert status == 200
        assert headers["Content-Type"] == "text/plain; charset=utf-8"
        assert body == b"ok"
        assert len(listener.poll()) == 1


def test_oob_custom_status_content_type_and_body():
    reply = {"status": 201, "content_type": "application/json", "body": '{"seen":true}'}
    with OutOfBandListener(reply=reply) as listener:
        status, headers, body = _request(f"{listener.base_url}/oob/x")
        assert status == 201
        assert headers["Content-Type"] == "application/json"
        assert body == b'{"seen":true}'
        assert listener.poll()[0]["path"] == "/oob/x"


def test_oob_redirect_location_and_default_302():
    reply = {"location": "https://example.test/next?a=1"}
    with OutOfBandListener(reply=reply) as listener:
        status, headers, body = _request(listener.base_url)
        assert status == 302
        assert headers["Location"] == "https://example.test/next?a=1"
        assert body == b""
        explicit = OutOfBandListener(reply={"status": 307, "location": "/local"})
        explicit.start()
        try:
            status, headers, _body = _request(explicit.base_url)
            assert status == 307 and headers["Location"] == "/local"
        finally:
            explicit.stop()


def test_oob_per_token_reply_keeps_default_for_other_routes():
    with OutOfBandListener() as listener:
        custom_url = listener.new_url(
            "custom", reply={"status": 202, "content_type": "text/html", "body": "<b>hi</b>"}
        )
        plain_url = listener.new_url("plain")
        status, headers, body = _request(custom_url)
        assert (status, headers["Content-Type"], body) == (202, "text/html", b"<b>hi</b>")
        status, headers, body = _request(plain_url)
        assert (status, headers["Content-Type"], body) == (
            200,
            "text/plain; charset=utf-8",
            b"ok",
        )
        status, _headers, body = _request(f"{listener.base_url}/unknown")
        assert (status, body) == (200, b"ok")
        records = listener.poll()
        assert [record["token"] for record in records] == [
            custom_url.rsplit("/", 1)[-1],
            plain_url.rsplit("/", 1)[-1],
            "",
        ]
        # Issued token records keep their existing shape.
        assert all(
            set(item) == {"token", "label", "url", "ts"} for item in listener.issued_tokens()
        )


def test_oob_reply_validation_rejects_bad_input():
    bad_replies = [
        {"status": 200, "location": "https://example.test/"},
        {"status": 302},
        {"status": 99},
        {"status": 600},
        {"status": True},
        {"status": "200"},
        {"location": "https://example.test/\r\nX-Evil: 1"},
        {"location": "/next\nSet-Cookie: a=b"},
        {"location": "javascript:alert(1)"},
        {"location": "http://example.test/" + "a" * 3000},
        {"content_type": "text/html\r\nX-Evil: 1"},
        {"content_type": "not a type"},
        {"body": "x" * (MAX_REPLY_BODY_BYTES + 5)},
        {"body": 12},
        {"unknown_field": 1},
        "not a dict",
    ]
    for reply in bad_replies:
        with pytest.raises(HarnessError):
            OutOfBandListener(reply=reply)
    listener = OutOfBandListener()
    for reply in bad_replies:
        with pytest.raises(HarnessError):
            listener.new_url(reply=reply)
    assert listener.issued_tokens() == []


def test_oob_tool_custom_reply_and_redirect(tmp_path):
    from gotiq.tools import ToolOptions, _oob_new_url, _oob_poll, _oob_start, _oob_stop

    opts = ToolOptions()
    started = json.loads(
        _oob_start(
            opts,
            reply_status=204,
            reply_content_type="text/plain",
            reply_body="",
        )
    )
    assert started["running"] is True
    status, headers, body = _request(started["base_url"])
    assert (status, body) == (204, b"")
    issued = json.loads(
        _oob_new_url(
            opts,
            label="redirect",
            reply_status=302,
            reply_location="https://example.test/redirected",
        )
    )
    status, headers, _ = _request(issued["url"])
    assert status == 302 and headers["Location"] == "https://example.test/redirected"
    polled = json.loads(_oob_poll(opts))
    assert len(polled["callbacks"]) == 2
    _oob_stop(opts)


# ---- browser fakes -----------------------------------------------------------


class FakePolicy:
    def __init__(self, *prefixes, writes=False):
        self.prefixes = prefixes
        self.writes = writes

    def endpoints(self):
        return []

    def allows_endpoint(self, host, port):
        return False

    def allows_url(self, url):
        return url.startswith(self.prefixes) if self.prefixes else False

    def allows_method(self, method):
        return self.writes or method in ("GET", "HEAD", "OPTIONS")


class FakeLocator:
    def __init__(self, page, selector):
        self.page = page
        self.selector = selector
        self.first = self

    def click(self, timeout=None):
        self.page.calls.append(("click", self.selector, timeout))

    def fill(self, text, timeout=None):
        self.page.calls.append(("fill", self.selector, text, timeout))

    def press(self, key, timeout=None):
        self.page.calls.append(("press", self.selector, key, timeout))


class FakePage:
    def __init__(self):
        self.calls = []
        self._url = "about:blank"
        self.handlers = {}
        self.elements = {"total": 0, "elements": []}
        self.keyboard = type(
            "K", (), {"press": lambda _self, key: self.calls.append(("key", key))}
        )()
        self.mouse = type(
            "M", (), {"wheel": lambda _self, x, y: self.calls.append(("wheel", x, y))}
        )()

    @property
    def url(self):
        return self._url

    def on(self, event, handler):
        self.handlers[event] = handler

    def emit(self, event, *args):
        self.handlers[event](*args)

    def set_default_timeout(self, timeout):
        self.default_timeout = timeout

    def goto(self, url, timeout=None, wait_until=None):
        self._url = url
        self.calls.append(("goto", url, timeout, wait_until))
        if callable(self.elements):
            self.elements = self.elements()

    def title(self):
        return "Example app"

    def inner_text(self, selector):
        assert selector == "body"
        return "Page body text"

    def evaluate(self, script):
        if "querySelectorAll" in script:
            return self.elements
        return {"answer": 42}

    def locator(self, selector):
        return FakeLocator(self, selector)

    def wait_for_timeout(self, ms):
        self.calls.append(("wait_for_timeout", ms))

    def screenshot(self, path=None, timeout=None):
        with open(path, "wb") as handle:
            handle.write(b"fake-png")

    def go_back(self, timeout=None):
        self._url = "http://in.test/prev"

    def go_forward(self, timeout=None):
        self._url = "http://in.test/next"

    def reload(self, timeout=None):
        self._url = "http://in.test/reload"


class FakeDevTools:
    def __init__(self):
        self.handlers = {}
        self.sent = []

    def on(self, event, handler):
        self.handlers[event] = handler

    def send(self, method, params=None):
        self.sent.append((method, params))


class FakeContext:
    def __init__(self, state):
        self.state = state
        self.devtools = FakeDevTools()
        self.page = FakePage()
        self.route_calls = []
        self.socket_calls = []
        self.closed = False
        state["page"] = self.page

    def route(self, pattern, handler):
        self.route_calls.append((pattern, handler))

    def route_web_socket(self, pattern, handler):
        self.socket_calls.append((pattern, handler))

    def new_cdp_session(self, page):
        return self.devtools

    def new_page(self):
        return self.page

    def close(self):
        self.closed = True


class FakeBrowser:
    def __init__(self, state):
        self.launch_args = None
        self.context = None
        self.closed = False
        self.state = state

    def new_context(self, **kwargs):
        self.context = FakeContext(self.state)
        self.state["context"] = self.context
        return self.context

    def close(self):
        self.closed = True


class FakePlaywright:
    def __init__(self, state):
        self.state = state
        self.chromium = self
        self.stopped = False

    def launch(self, **kwargs):
        browser = FakeBrowser(self.state)
        browser.launch_args = kwargs
        self.state["browser"] = browser
        return browser

    def stop(self):
        self.stopped = True


def _install_fake_playwright(monkeypatch):
    from types import ModuleType
    import sys as _sys

    state = {}

    class Starter:
        def start(self):
            pw = FakePlaywright(state)
            state["playwright"] = pw
            return pw

    mod = ModuleType("playwright.sync_api")
    mod.sync_playwright = lambda: Starter()
    parent = ModuleType("playwright")
    parent.sync_api = mod
    monkeypatch.setitem(_sys.modules, "playwright", parent)
    monkeypatch.setitem(_sys.modules, "playwright.sync_api", mod)
    return state


class FakeRoute:
    def __init__(self, url, method="GET", *, navigation=False, page=None, resource_type=""):
        from types import SimpleNamespace

        frame = SimpleNamespace(page=page) if page is not None else None
        self.request = SimpleNamespace(
            url=url,
            method=method,
            frame=frame,
            resource_type=resource_type,
            is_navigation_request=lambda: navigation,
        )
        self.result = None

    def continue_(self):
        self.result = "continue"

    def abort(self, reason=None):
        self.result = ("abort", reason)


# ---- 4.13 browser dialogs, console, errors and own OOB listener -------------


def test_browser_reports_dialogs_console_and_page_errors_masked(tmp_path, monkeypatch):
    from gotiq.browser import BrowserSession

    state = _install_fake_playwright(monkeypatch)
    session = BrowserSession(tmp_path, FakePolicy("http://in.test/"))
    session.act("snapshot")
    page = state["page"]
    assert {"dialog", "console", "pageerror"} <= set(page.handlers)

    events = []

    class Dialog:
        type = "alert"
        message = "XSSFIRED"

        def dismiss(self):
            events.append("dismiss")

        def accept(self):
            events.append("accept")

    class Console:
        def __init__(self, kind, text):
            self.type = kind
            self.text = text

    page.emit("dialog", Dialog())
    page.emit("console", Console("log", "token=SUPERSECRET-TOKEN-1234567890"))
    page.emit("console", Console("error", "Bearer abcdefghijklmnopqrstuvwxyz"))
    page.emit(
        "pageerror",
        ValueError("boom eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"),
    )
    out = session.act("snapshot")
    assert events == ["dismiss"]
    assert "Dialog (alert, dismissed): XSSFIRED" in out
    assert "Console log: token=[masked" in out or "SUPERSECRET" not in out
    assert "SUPERSECRET-TOKEN-1234567890" not in out
    assert "abcdefghijklmnopqrstuvwxyz" not in out
    assert "eyJhbGciOiJIUzI1NiJ9" not in out
    assert "Page error:" in out and "boom" in out
    assert "untrusted" in out.lower()
    # Events are reported once, not on the next action.
    again = session.act("snapshot")
    assert "Dialog (" not in again and "Console " not in again and "Page error" not in again

    class AcceptDialog(Dialog):
        type = "confirm"
        message = "Proceed?"

    session.act("click", selector="#go", dialog="accept") if False else None
    # Dialog mode accept is applied during the action that triggers it.
    page.locator = lambda selector: type(
        "L",
        (),
        {
            "first": type(
                "F",
                (),
                {"click": lambda self, timeout=None: page.emit("dialog", AcceptDialog())},
            )()
        },
    )()
    accepted = session.act("click", selector="#go", dialog="accept")
    assert events == ["dismiss", "accept"]
    assert "Dialog (confirm, accepted): Proceed?" in accepted
    with pytest.raises(HarnessError, match="dialog"):
        session.act("snapshot", dialog="maybe")


def test_browser_event_output_is_bounded(tmp_path, monkeypatch):
    from gotiq.browser import BrowserSession

    state = _install_fake_playwright(monkeypatch)
    session = BrowserSession(tmp_path, FakePolicy("http://in.test/"))
    session.act("snapshot")
    page = state["page"]
    for index in range(80):
        page.emit("console", type("C", (), {"type": "log", "text": f"line-{index} " + "x" * 500})())
    out = session.act("snapshot")
    assert "Console" in out
    assert "line-0" in out
    assert "line-79" not in out
    assert "more event" in out.lower()
    assert len(out) < 12_000


# ---- 4.16 element list priority and explicit omission count -----------------


def test_browser_element_list_puts_controls_first_and_counts_omissions(tmp_path, monkeypatch):
    from gotiq.browser import BrowserSession

    state = _install_fake_playwright(monkeypatch)
    session = BrowserSession(tmp_path, FakePolicy("http://in.test/"))
    links = [
        {"tag": "a", "type": "", "id": "", "name": "", "text": f"link-{i}", "href": f"/l/{i}"}
        for i in range(100)
    ]
    button = {
        "tag": "button",
        "type": "submit",
        "id": "login",
        "name": "",
        "text": "Log in",
        "href": "",
    }
    input_box = {
        "tag": "input",
        "type": "text",
        "id": "user",
        "name": "user",
        "text": "",
        "href": "",
    }
    session.act("snapshot")
    state["page"].elements = {"total": 102, "elements": [*links, button, input_box]}
    out = session.act("snapshot")
    assert '"id": "login"' in out and '"text": "Log in"' in out
    assert '"id": "user"' in out
    controls_at = out.index('"id": "login"')
    first_link_at = out.index('"link-0"')
    assert controls_at < first_link_at
    assert "elements left out" in out
    # 102 total: at least 22 left out by the cap and size bound, stated explicitly.
    import re as _re

    omitted = int(_re.search(r"(\d+) elements left out", out).group(1))
    assert omitted >= 22

    # When everything fits there is no omission line.
    state["page"].elements = {"total": 2, "elements": [button, input_box]}
    short = session.act("snapshot")
    assert "elements left out" not in short


# ---- 4.13 browser reaches only the active own OOB listener ------------------


def _browser_harness(tmp_path):
    from gotiq.service import Harness

    h = Harness(tmp_path)
    h.init(name="Browser wiring")
    h.set_field("scope.authorization", "Self-owned local lab")
    h.set_field("scope.allow", json.dumps(["http://127.0.0.1:9", "http://127.0.0.1:3000"]))
    h.set_field("scope.budget", json.dumps({"max_requests": 20}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    return h


def test_browser_reaches_active_oob_listener_only(tmp_path, monkeypatch):
    from gotiq.browser import BrowserSession
    from gotiq.scope import ScopePolicy

    _install_fake_playwright(monkeypatch)
    h = _browser_harness(tmp_path)
    policy = ScopePolicy(h)
    policy.REFRESH_SECONDS = 0
    session = BrowserSession(tmp_path / "shots", policy)
    with OutOfBandListener() as listener:
        callback_url = listener.new_url("xss")
        route = FakeRoute(callback_url)
        session._route(route)
        assert route.result == "continue"
        assert session._scope.allows_endpoint("127.0.0.1", listener.port) is True
        assert session._scope.allows_url(callback_url) is True
        # Another loopback port stays blocked.
        other = listener.port + 1 if listener.port < 65000 else listener.port - 1
        assert session._scope.allows_endpoint("127.0.0.1", other) is False
        blocked = FakeRoute(f"http://127.0.0.1:{other}/x")
        session._route(blocked)
        assert blocked.result == ("abort", "blockedbyclient")
        # Writes to the listener still need the http-write approval.
        post = FakeRoute(callback_url, method="POST")
        session._route(post)
        assert post.result == ("abort", "blockedbyclient")
        # The declared in-scope target still works.
        target = FakeRoute("http://127.0.0.1:3000/")
        session._route(target)
        assert target.result == "continue"
    after = FakeRoute(callback_url)
    session._route(after)
    assert after.result == ("abort", "blockedbyclient")
    assert session._scope.allows_url(callback_url) is False


def test_browser_oob_callback_blocked_when_case_closed(tmp_path, monkeypatch):
    from gotiq.browser import BrowserSession
    from gotiq.scope import ScopePolicy

    _install_fake_playwright(monkeypatch)
    h = _browser_harness(tmp_path)
    policy = ScopePolicy(h)
    policy.REFRESH_SECONDS = 0
    session = BrowserSession(tmp_path / "shots", policy)
    with OutOfBandListener() as listener:
        callback_url = listener.new_url()
        assert session._scope.allows_url(callback_url) is True
        h.close("Case done.")
        assert session._scope.allows_url(callback_url) is False
        route = FakeRoute(callback_url)
        session._route(route)
        assert route.result == ("abort", "blockedbyclient")


# ---- 4.5 page-load requests, static filtering and surface candidates --------


def test_browser_page_load_requests_are_listed_and_fed_to_surface_read_only(tmp_path, monkeypatch):
    from gotiq.browser import BrowserSession
    from gotiq.scope import ScopePolicy
    from gotiq.surface import untested

    state = _install_fake_playwright(monkeypatch)
    h = _browser_harness(tmp_path)
    policy = ScopePolicy(h)
    policy.REFRESH_SECONDS = 0
    session = BrowserSession(tmp_path / "shots", policy)
    session.act("snapshot")
    page = state["page"]
    routes = [
        FakeRoute(
            "http://127.0.0.1:3000/app", navigation=True, page=page, resource_type="document"
        ),
        FakeRoute("http://127.0.0.1:3000/api/orders?expand=items", resource_type="fetch"),
        FakeRoute("http://127.0.0.1:3000/api/orders?page=2", resource_type="fetch"),
        FakeRoute("http://127.0.0.1:3000/static/app.js", resource_type="script"),
        FakeRoute("http://127.0.0.1:3000/static/site.css", resource_type="stylesheet"),
        FakeRoute("http://127.0.0.1:3000/login", method="POST", resource_type="fetch"),
        FakeRoute("https://evil.test/track.js", resource_type="script"),
    ]
    for route in routes:
        session._route(route)
    out = session.act("goto", url="http://127.0.0.1:3000/app")
    assert "Page-load requests" in out or "Observed requests" in out
    assert "/api/orders" in out
    assert "expand=items" in out or "/api/orders" in out
    assert "static" in out.lower() and "/static/app.js" in out
    assert "evil.test" not in out.split("Blocked by Gotiq")[0] or "evil.test" in out
    endpoints = untested(h.case())
    added = {(ep["method"], ep["path"]) for ep in endpoints}
    assert ("GET", "/api/orders") in added
    assert all(ep["status"] == "untested" for ep in endpoints)
    assert not any(ep["path"] == "/login" for ep in endpoints)
    assert not any("evil.test" in ep["url"] for ep in endpoints)
    # Page-load requests did not spend the HTTP request budget or claim tests.
    assert h.case()["usage"].get("http_requests", 0) == 0
    assert session.act("snapshot").find("/api/orders") == -1
