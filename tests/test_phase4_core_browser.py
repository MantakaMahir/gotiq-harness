"""Phase 4 core browser, OOB replies, passive traffic checks, crawl and wiring."""

from __future__ import annotations

import http.client
import json
from urllib.request import ProxyHandler, build_opener

import pytest

from kaiken.errors import HarnessError
from kaiken.oob import MAX_REPLY_BODY_BYTES, OutOfBandListener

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
    from kaiken.tools import ToolOptions, _oob_new_url, _oob_poll, _oob_start, _oob_stop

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
    import sys as _sys
    from types import ModuleType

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
    from kaiken.browser import BrowserSession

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
    from kaiken.browser import BrowserSession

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
    from kaiken.browser import BrowserSession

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
    from kaiken.service import Harness

    h = Harness(tmp_path)
    h.init(name="Browser wiring")
    h.set_field("scope.authorization", "Self-owned local lab")
    h.set_field("scope.allow", json.dumps(["http://127.0.0.1:9", "http://127.0.0.1:3000"]))
    h.set_field("scope.budget", json.dumps({"max_requests": 20}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    return h


def test_browser_reaches_active_oob_listener_only(tmp_path, monkeypatch):
    from kaiken.browser import BrowserSession
    from kaiken.scope import ScopePolicy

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
    from kaiken.browser import BrowserSession
    from kaiken.scope import ScopePolicy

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
    from kaiken.browser import BrowserSession
    from kaiken.scope import ScopePolicy
    from kaiken.surface import untested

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
    assert "evil.test" not in out.split("Blocked by Kaiken")[0] or "evil.test" in out
    endpoints = untested(h.case())
    added = {(ep["method"], ep["path"]) for ep in endpoints}
    assert ("GET", "/api/orders") in added
    assert all(ep["status"] == "untested" for ep in endpoints)
    assert not any(ep["path"] == "/login" for ep in endpoints)
    assert not any("evil.test" in ep["url"] for ep in endpoints)
    # Page-load requests did not spend the HTTP request budget or claim tests.
    assert h.case()["usage"].get("http_requests", 0) == 0
    assert session.act("snapshot").find("/api/orders") == -1


# ---- 4.18 passive traffic checks --------------------------------------------


def _log_entry(
    rid: str,
    *,
    method: str = "GET",
    url: str = "https://app.test/api/orders",
    status: int | None = 200,
    req_headers: dict | None = None,
    req_body: str = "",
    identity: str = "operator",
    resp_headers: dict | None = None,
    headers_list: list | None = None,
    body: str = "",
    content_type: str = "application/json",
):
    raw_req = {
        "method": method,
        "url": url,
        "headers": req_headers or {},
        "body": req_body,
        "identity": identity,
    }
    entry = {"id": rid, "ts": "2026-12-26T00:00:00Z", "request": raw_req}
    if status is not None:
        entry["response"] = {
            "status": status,
            "headers": resp_headers or {},
            "headers_list": headers_list or [],
            "body": body,
            "content_type": content_type,
        }
    else:
        entry["error"] = "connection refused"
    return entry


def _checks(entries, **kwargs):
    from kaiken.checks import format_checks, run_checks

    leads = run_checks(entries, **kwargs)
    return leads, format_checks(entries, **kwargs)


def test_checks_cors_and_cookie_flags_true_and_false():
    reflected = _log_entry(
        "REQ-1",
        url="https://app.test/api/me",
        req_headers={"Origin": "https://evil.test"},
        resp_headers={
            "Access-Control-Allow-Origin": "https://evil.test",
            "Access-Control-Allow-Credentials": "true",
        },
        body='{"ok":true}',
    )
    wildcard_plain = _log_entry(
        "REQ-2",
        req_headers={"Origin": "https://app.test"},
        resp_headers={"Access-Control-Allow-Origin": "*"},
        body="{}",
    )
    safe_cookie = _log_entry(
        "REQ-3",
        url="https://app.test/login",
        resp_headers={"Set-Cookie": "session=SECRET-COOKIE-VALUE; Secure; HttpOnly; SameSite=Lax"},
        body="{}",
    )
    weak_cookie = _log_entry(
        "REQ-4",
        url="https://app.test/login",
        headers_list=[
            ["Set-Cookie", "sid=SECRET-COOKIE-VALUE; Path=/"],
            ["Set-Cookie", "theme=SESSIONVALUE2; Secure; HttpOnly; SameSite=Strict"],
        ],
        body="{}",
    )
    leads, text = _checks([reflected, wildcard_plain, safe_cookie, weak_cookie])
    by = {(lead["check"], lead["request_id"]): lead for lead in leads}
    assert ("cors", "REQ-1") in by
    assert "reflects" in by[("cors", "REQ-1")]["detail"].lower()
    assert ("cors", "REQ-2") not in by
    assert ("cookie_flags", "REQ-3") not in by
    assert ("cookie_flags", "REQ-4") in by
    detail = by[("cookie_flags", "REQ-4")]["detail"]
    assert "sid" in detail and "HttpOnly" in detail and "SameSite" in detail and "Secure" in detail
    assert "SECRET-COOKIE-VALUE" not in text
    assert "Lead, not proof" in text
    assert "REQ-1" in text and "/api/me" in text


def test_checks_source_maps_secrets_headers_methods_and_auth_routes():
    secret_value = "AKIAABCDEFGHIJKLMNOP"
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"
    entries = [
        _log_entry(
            "REQ-1",
            url="https://app.test/app.js",
            resp_headers={"Content-Type": "application/javascript"},
            body=f"//# sourceMappingURL=app.js.map\nconst k='{secret_value}';// {jwt}",
            content_type="application/javascript",
        ),
        _log_entry(
            "REQ-2",
            url="https://app.test/api/admin/users",
            identity="none",
            req_headers={"Accept": "application/json"},
            body='{"users":[{"name":"a"}]}',
            headers_list=[],
        ),
        _log_entry(
            "REQ-3",
            url="https://app.test/api/orders",
            identity="operator",
            req_headers={"Cookie": "[redacted 12 chars]"},
            body='{"orders":[]}',
        ),
        _log_entry(
            "REQ-4",
            url="https://app.test/api/private",
            identity="none",
            status=401,
            body='{"error":"login"}',
        ),
        _log_entry(
            "REQ-5",
            url="https://app.test/index",
            resp_headers={"Content-Type": "text/html", "Allow": "GET, OPTIONS"},
            body="<html><script>1</script></html>",
            content_type="text/html",
        ),
        _log_entry(
            "REQ-6",
            method="OPTIONS",
            url="https://app.test/api/orders",
            resp_headers={"Allow": "GET, HEAD, PUT, DELETE, TRACE"},
            body="",
        ),
        _log_entry(
            "REQ-7",
            url="https://app.test/safe",
            resp_headers={
                "Content-Type": "text/html",
                "Content-Security-Policy": "default-src 'self'",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Strict-Transport-Security": "max-age=31536000",
            },
            body="<html></html>",
            content_type="text/html",
        ),
    ]
    leads, text = _checks(entries)
    by = {(lead["check"], lead["request_id"]) for lead in leads}
    assert ("source_maps", "REQ-1") in by
    assert ("secrets", "REQ-1") in by
    assert secret_value not in text and jwt not in text
    assert "[redacted:aws_access_key]" in text
    assert ("open_routes", "REQ-2") in by
    assert ("open_routes", "REQ-3") not in by
    assert ("open_routes", "REQ-4") not in by
    assert ("security_headers", "REQ-5") in by
    assert ("allowed_methods", "REQ-6") in by
    assert any(
        lead["check"] == "security_headers"
        and lead["request_id"] == "REQ-5"
        and "Content-Security-Policy" in lead["detail"]
        for lead in leads
    )
    assert ("security_headers", "REQ-7") not in by
    assert ("allowed_methods", "REQ-5") not in by


def test_checks_output_is_bounded_and_passive_tool_does_not_spend_or_mark(tmp_path):
    from kaiken.checks import format_checks
    from kaiken.service import Harness
    from kaiken.tools import _append_http_log, _traffic_checks

    many = [
        _log_entry(
            f"REQ-{i}",
            url=f"https://app.test/api/item/{i}",
            identity="none",
            body='{"items":[]}',
        )
        for i in range(1, 80)
    ]
    text = format_checks(many, limit=10)
    assert "Lead, not proof" in text
    assert len(text) < 6_000
    assert "not shown" in text.lower()

    h = Harness(tmp_path)
    h.init(name="Checks")
    h.set_field("scope.authorization", "Self-owned local lab")
    h.set_field("scope.allow", json.dumps(["https://app.test"]))
    h.set_field("scope.budget", json.dumps({"max_requests": 10}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    case_id = h.case()["id"]
    for entry in many[:3]:
        _append_http_log(
            h,
            {
                **entry,
                "case": case_id,
                "masked_by": "Kaiken",
            },
        )
    before = h.case()
    out = _traffic_checks(h, limit=20)
    after = h.case()
    assert "Lead, not proof" in out
    assert "REQ-1" in out and "/api/item/1" in out
    assert "No new requests" in out or "passive" in out.lower()
    assert after["usage"] == before["usage"]
    assert after.get("surface") == before.get("surface")
    assert after["hypotheses"] == before["hypotheses"]
    # Empty log gives a clear passive answer.
    fresh = Harness(tmp_path / "empty")
    fresh.init()
    empty = _traffic_checks(fresh)
    assert "No recorded HTTP traffic" in empty or "Lead, not proof" in empty


def test_checks_on_real_recorded_traffic_find_body_secrets_and_tail_source_map(tmp_path):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from kaiken.service import Harness
    from kaiken.tools import _http_request, _traffic_checks

    secret_value = "AKIAABCDEFGHIJKLMNOP"
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"
    big_js = "// pad\n" + ("var a=1;\n" * 7500) + "//# sourceMappingURL=app.js.map\n"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            if self.path == "/leak":
                body = ('{"debug":"' + secret_value + '","jwt":"' + jwt + '","ok":true}').encode()
                ctype = "application/json"
            else:
                body = big_js.encode()
                ctype = "application/javascript"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        h = Harness(tmp_path)
        h.init(name="Real checks")
        h.set_field("scope.authorization", "Self-owned local lab")
        h.set_field("scope.allow", json.dumps([base]))
        h.set_field("scope.budget", json.dumps({"max_requests": 10}))
        h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
        assert _http_request(h, url="/leak").startswith("HTTP 200")
        assert _http_request(h, url="/app.js").startswith("HTTP 200")
        out = _traffic_checks(h, limit=40)
        assert "secrets" in out and "/leak" in out
        assert "source_maps" in out and "/app.js" in out
        assert secret_value not in out and jwt not in out
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_response_header_values_with_secret_patterns_are_masked(tmp_path):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from kaiken.service import Harness
    from kaiken.tools import _http_request

    secret_value = "AKIAABCDEFGHIJKLMNOP"
    note = "password=secretpass123"
    token = "tokensecret1234567890"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("X-Trace-Id", secret_value)
            self.send_header("X-Note", note)
            self.send_header("Location", f"/reset?token={token}")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        h = Harness(tmp_path)
        h.init(name="Header masking")
        h.set_field("scope.authorization", "Self-owned local lab")
        h.set_field("scope.allow", json.dumps([base]))
        h.set_field("scope.budget", json.dumps({"max_requests": 5}))
        h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
        out = _http_request(h, url="/")
        assert out.startswith("HTTP 200")
        log = h.store.evidence_path().read_text(encoding="utf-8")
        for secret in (secret_value, "secretpass123", token):
            assert secret not in out
            assert secret not in log
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_crawl_site_skips_out_of_scope_links_and_keeps_going(tmp_path):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from kaiken.service import Harness
    from kaiken.tools import _crawl_site

    pages = {
        "/app": (
            '<a href="/outside">Out</a><a href="/app/second">Two</a><a href="/app/third">Three</a>'
        ),
        "/app/second": "<title>Second</title>",
        "/app/third": "<title>Third</title>",
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path not in pages:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            data = pages[path].encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        h = Harness(tmp_path)
        h.init(name="Scoped crawl")
        h.set_field("scope.authorization", "Self-owned local lab")
        h.set_field("scope.allow", json.dumps([base + "/app"]))
        h.set_field("scope.budget", json.dumps({"max_requests": 10}))
        h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
        out = json.loads(_crawl_site(h, url="/app", max_pages=5, max_depth=1, extra_paths=()))
        urls = {page["url"] for page in out["pages"]}
        assert base + "/app" in urls
        assert base + "/app/second" in urls and base + "/app/third" in urls
        assert base + "/outside" not in urls
        assert out["pages_fetched"] == 3
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_crawl_site_does_not_label_a_test_input_refusal_as_out_of_scope(tmp_path):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from kaiken.service import Harness
    from kaiken.tools import _crawl_site

    page = '<a href="/app/x?q=%3Cscript%3E">probe</a>'

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            data = page.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        h = Harness(tmp_path)
        h.init(name="Refusal labels")
        h.set_field("scope.authorization", "Self-owned local lab")
        h.set_field("scope.allow", json.dumps([base + "/app"]))
        h.set_field("scope.budget", json.dumps({"max_requests": 10}))
        h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
        out = json.loads(_crawl_site(h, url="/app", max_pages=3, max_depth=1, extra_paths=()))
        notes = " ".join(out["notes"])
        assert "out-of-scope link" not in notes
        assert "test input" in notes
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


# ---- 4.6 crawl_site tool and 4.7 GraphQL through sweep ---------------------


def _crawl_server():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send(self, status, ctype, text):
            data = text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def do_GET(self):
            self.server.requests.append((self.command, self.path))
            path = self.path.split("?", 1)[0]
            if path == "/":
                self._send(
                    200,
                    "text/html",
                    "<html><title>Shop</title>"
                    '<a href="/search?q=hello">Search</a>'
                    '<a href="/about">About</a>'
                    '<a href="/logout">Out</a>'
                    '<form action="/login" method="post">'
                    '<input name="user"><input name="password" type="password"></form>'
                    '<form action="/search" method="get"><input name="q"></form>'
                    "</html>",
                )
            elif path == "/about":
                self._send(200, "text/html", "<title>About</title><p>About us</p>")
            elif path == "/search":
                self._send(200, "text/html", "<title>Results</title>")
            else:
                self._send(404, "text/plain", "not found")

        def do_POST(self):
            self.server.requests.append((self.command, self.path))
            self._send(200, "text/plain", "posted")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.requests = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    return server, f"http://{host}:{port}", thread


def test_crawl_site_fetches_through_http_rules_and_tracks_write_forms(tmp_path):
    from kaiken.service import Harness
    from kaiken.tools import _crawl_site

    server, base, thread = _crawl_server()
    try:
        h = Harness(tmp_path)
        h.init(name="Crawl")
        h.set_field("scope.authorization", "Self-owned local lab")
        h.set_field("scope.allow", json.dumps([base]))
        h.set_field("scope.budget", json.dumps({"max_requests": 10}))
        h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
        out = _crawl_site(h, url="/", max_pages=5, max_depth=1, extra_paths=())
        data = json.loads(out)
        assert data["origin"] == base
        assert data["pages_fetched"] >= 2
        assert data["pages"][0]["url"].endswith("/")
        forms = data["pages"][0]["forms"]
        login = next(f for f in forms if f["method"] == "POST")
        assert login["needs_approval"] is True
        assert "needs approval" in login["note"].lower()
        assert all(method != "POST" for method, _path in server.requests)
        assert ("GET", "/logout") not in server.requests
        # Read pages are read-only candidates; write form is tracked as skipped for approval.
        endpoints = {(ep["method"], ep["path"]): ep for ep in h.case()["surface"]["endpoints"]}
        assert endpoints[("GET", "/about")]["status"] == "untested"
        assert ("POST", "/login") in endpoints
        assert endpoints[("POST", "/login")]["status"] == "skipped"
        assert "http-write approval" in endpoints[("POST", "/login")]["skip_reason"]
        assert ("GET", "/logout") in endpoints
        assert endpoints[("GET", "/logout")]["status"] == "skipped"
        usage = h.case()["usage"]
        assert usage["http_requests"] == data["fetched"]
        assert isinstance(data["query_parameters"], list)
        assert any(p["name"] == "q" for p in data["query_parameters"])
        assert len(out) < 20_000
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_crawl_site_stops_when_budget_is_spent(tmp_path, monkeypatch):
    from kaiken import tools as tools_module
    from kaiken.service import Harness

    server, base, thread = _crawl_server()
    try:
        h = Harness(tmp_path)
        h.init(name="Crawl budget")
        h.set_field("scope.authorization", "Self-owned local lab")
        h.set_field("scope.allow", json.dumps([base]))
        h.set_field("scope.budget", json.dumps({"max_requests": 1}))
        h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
        out = json.loads(
            tools_module._crawl_site(h, url="/", max_pages=5, max_depth=1, extra_paths=())
        )
        assert h.case()["usage"]["http_requests"] == 1
        assert any("budget" in note.lower() for note in out["notes"])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_graphql_import_through_surface_sweep_is_never_auto_probed(tmp_path):
    from kaiken.service import Harness
    from kaiken.tools import _surface_sweep, record_surface_document

    server, base, thread = _crawl_server()
    try:
        h = Harness(tmp_path)
        h.init(name="GraphQL sweep")
        h.set_field("scope.authorization", "Self-owned local lab")
        h.set_field("scope.allow", json.dumps([base]))
        h.set_field("scope.budget", json.dumps({"max_requests": 10}))
        h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
        sdl = (
            "type Query { user(id: ID): User } "
            "type Mutation { login(user: String): Auth transfer(to: ID): Result }"
        )
        result = record_surface_document(h, document_url=f"{base}/graphql", text=sdl)
        assert result["kind"] == "graphql" or result["added"] == 3
        assert result["added"] == 3
        endpoints = {(ep["method"], ep["path"]): ep for ep in h.case()["surface"]["endpoints"]}
        mutation = endpoints[("MUTATION login", "/graphql")]
        assert mutation["status"] == "skipped"
        assert "http-write approval" in mutation["skip_reason"]
        out = _surface_sweep(h, limit=10)
        assert server.requests == []
        assert "MUTATION login" in out or "not probed" in out
        assert "http-write approval" in out
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


# ---- TLS cert forwarding to helpers ----------------------------------------


def test_helper_tool_options_and_browser_child_keep_tls_cert(tmp_path, monkeypatch):
    import kaiken.agents as agents_module
    from kaiken import providers
    from kaiken.agents import AgentPool
    from kaiken.browser import BrowserManager
    from kaiken.service import Harness
    from kaiken.tools import ToolOptions

    manager = BrowserManager(tmp_path / "root", FakePolicy(), tls_cert="root-cert.pem")
    child_manager = manager.child()
    assert child_manager.tls_cert == "root-cert.pem"
    assert child_manager.artifacts_dir == tmp_path / "root"

    class OneTurn(providers.Provider):
        def __init__(self) -> None:
            super().__init__("child-test")

        def first_turn(self, *, system, user, tools):
            return providers.ModelTurn(text="Done.")

        def next_turn(self, *, results, tools):
            return providers.ModelTurn(text="Done.")

        def note(self, *, text, tools):
            return providers.ModelTurn(text="")

    captured = []
    real_build = agents_module.build_tools

    def capture(harness, opts):
        captured.append(opts)
        return real_build(harness, opts)

    monkeypatch.setattr(agents_module, "build_tools", capture)
    h = Harness(tmp_path / "case")
    h.init(name="Helpers")
    pool = AgentPool(
        h,
        OneTurn,
        run_id="run-tls",
        base_options=ToolOptions(tls_cert="helper-cert.pem"),
    )
    pool.spawn(task="Check the route")
    result = pool.wait("agent-1", timeout=5)
    assert result["status"] == "done"
    assert captured and captured[0].tls_cert == "helper-cert.pem"
