"""Optional Playwright browser tool: scope blocking, actions and lifecycle."""

from __future__ import annotations

import sys
import threading
import time
from types import ModuleType, SimpleNamespace

import pytest

from kaiken import browser as browser_module
from kaiken.browser import BROWSER_INSTALL_HINT, BrowserManager, BrowserSession
from kaiken.errors import HarnessError


class Policy:
    """Scope by URL prefix, with writes off unless a test approves them."""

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


IN_SCOPE = Policy("http://in.test/")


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


class FakeKeyboard:
    def __init__(self, page):
        self.page = page

    def press(self, key):
        self.page.calls.append(("keyboard.press", key))


class FakeMouse:
    def __init__(self, page):
        self.page = page

    def wheel(self, dx, dy):
        self.page.calls.append(("wheel", dx, dy))


class FakePage:
    def __init__(self):
        self.calls = []
        self._url = "about:blank"
        self.threads = set()
        self.keyboard = FakeKeyboard(self)
        self.mouse = FakeMouse(self)

    @property
    def url(self):
        return self._url

    def set_default_timeout(self, timeout):
        self.default_timeout = timeout

    def goto(self, url, timeout=None, wait_until=None):
        self._url = url
        self.threads.add(threading.current_thread().name)
        self.calls.append(("goto", url, timeout, wait_until))

    def title(self):
        return "Example app"

    def inner_text(self, selector):
        assert selector == "body"
        return "Page body text"

    def evaluate(self, script):
        if "querySelectorAll" in script:
            return [{"tag": "a", "text": "Home", "href": "/"}]
        return {"answer": 42}

    def locator(self, selector):
        return FakeLocator(self, selector)

    def wait_for_timeout(self, ms):
        self.calls.append(("wait_for_timeout", ms))

    def screenshot(self, path=None, timeout=None):
        self.calls.append(("screenshot", path, timeout))
        with open(path, "wb") as handle:
            handle.write(b"fake-png")

    def go_back(self, timeout=None):
        self._url = "http://in.test/prev"
        self.calls.append(("go_back", timeout))

    def go_forward(self, timeout=None):
        self._url = "http://in.test/next"
        self.calls.append(("go_forward", timeout))

    def reload(self, timeout=None):
        self.calls.append(("reload", timeout))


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
        self.route_calls = []
        self.socket_calls = []
        self.devtools = FakeDevTools()
        self.page = FakePage()
        self.closed = False

    def route(self, pattern, handler):
        self.route_calls.append((pattern, handler))

    def route_web_socket(self, pattern, handler):
        self.socket_calls.append((pattern, handler))

    def new_cdp_session(self, page):
        assert page is self.page
        return self.devtools

    def new_page(self):
        return self.page

    def close(self):
        self.closed = True


class FakeBrowser:
    def __init__(self, state):
        self.state = state
        self.launch_args = None
        self.context_kwargs = None
        self.context = None
        self.closed = False

    def new_context(self, **kwargs):
        self.context_kwargs = kwargs
        self.context = FakeContext(self.state)
        self.state["context"] = self.context
        return self.context

    def close(self):
        self.closed = True


class FakeChromium:
    def __init__(self, state):
        self.state = state
        self.browser = None

    def launch(self, **kwargs):
        self.browser = FakeBrowser(self.state)
        self.browser.launch_args = kwargs
        self.state["browser"] = self.browser
        return self.browser


class FakePlaywright:
    def __init__(self, state):
        self.state = state
        self.chromium = FakeChromium(state)
        self.stopped = False

    def stop(self):
        self.stopped = True


class FakeStarter:
    def __init__(self, state):
        self.state = state

    def start(self):
        pw = FakePlaywright(self.state)
        self.state["playwright"] = pw
        return pw


def _install_fake_playwright(monkeypatch):
    state: dict = {}
    mod = ModuleType("playwright.sync_api")
    mod.sync_playwright = lambda: FakeStarter(state)  # type: ignore[attr-defined]
    parent = ModuleType("playwright")
    parent.sync_api = mod  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "playwright", parent)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", mod)
    return state


def test_browser_missing_playwright_and_out_of_scope_goto(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "playwright.sync_api", None)
    session = BrowserSession(tmp_path, IN_SCOPE)
    with pytest.raises(HarnessError, match="Browser tool needs Playwright"):
        session.act("snapshot")
    assert BROWSER_INSTALL_HINT in str(BROWSER_INSTALL_HINT)

    outside = BrowserSession(tmp_path, Policy())
    with pytest.raises(HarnessError, match="outside recorded scope"):
        outside.act("goto", url="http://evil.test/")
    with pytest.raises(HarnessError, match="http\\(s\\) url"):
        outside.act("goto", url="ftp://evil.test/")
    with pytest.raises(HarnessError, match="action must be one of"):
        outside.act("explode")
    with pytest.raises(HarnessError, match="timeout"):
        outside.act("snapshot", timeout=5)


def test_browser_missing_chromium_only_asks_for_the_download(tmp_path, monkeypatch):
    state = _install_fake_playwright(monkeypatch)
    error = "BrowserType.launch: Executable doesn't exist at /tmp/chrome\nRun: playwright install"

    def launch(self, **kwargs):
        raise RuntimeError(error)

    monkeypatch.setattr(FakeChromium, "launch", launch)
    session = BrowserSession(tmp_path, IN_SCOPE)
    with pytest.raises(HarnessError) as caught:
        session.act("snapshot")
    message = str(caught.value)
    assert "Run `playwright install chromium`" in message
    assert error in message
    assert BROWSER_INSTALL_HINT not in message
    assert "github.com/GotiqLab/kaiken" not in message
    assert state["playwright"].stopped is True


OUR_PAGE = object()


class Route:
    def __init__(self, url, method="GET", navigation=False, page=None):
        frame = SimpleNamespace(page=page) if page is not None else None
        self.request = SimpleNamespace(
            url=url, method=method, frame=frame, is_navigation_request=lambda: navigation
        )
        self.result = None

    def continue_(self):
        self.result = "continue"

    def abort(self, reason=None):
        self.result = ("abort", reason)


BLOCKED = ("abort", "blockedbyclient")


def _routed(session, *args, **kwargs):
    route = Route(*args, **kwargs)
    session._route(route)
    return route.result


def test_browser_route_blocks_non_scope_and_allows_scope(tmp_path):
    session = BrowserSession(tmp_path, IN_SCOPE)
    assert _routed(session, "http://in.test/app") == "continue"
    assert _routed(session, "about:blank") == "continue"
    assert _routed(session, "data:text/html,hi") == "continue"
    assert session.blocked == []
    assert _routed(session, "http://evil.test/steal") == BLOCKED
    assert session.blocked == [
        "GET http://evil.test/steal (outside recorded scope, denied or budget spent)"
    ]

    class Broken(Policy):
        def allows_url(self, url):
            raise RuntimeError("scope unavailable")

    assert _routed(BrowserSession(tmp_path, Broken()), "http://in.test/app") == BLOCKED


def test_browser_writes_need_the_http_write_approval(tmp_path):
    policy = Policy("http://in.test/")
    session = BrowserSession(tmp_path, policy)
    assert _routed(session, "http://in.test/orders", method="DELETE") == BLOCKED
    assert "DELETE http://in.test/orders (needs a recorded http-write approval)" in session.blocked
    policy.writes = True
    assert _routed(session, "http://in.test/orders", method="DELETE") == "continue"
    assert _routed(session, "http://evil.test/", method="POST") == BLOCKED


def test_browser_popups_are_reported_instead_of_opened(tmp_path):
    session = BrowserSession(tmp_path, IN_SCOPE)
    session._page = OUR_PAGE
    url = "http://in.test/popup"
    assert _routed(session, url, navigation=True, page=OUR_PAGE) == "continue"
    assert _routed(session, url, navigation=True, page=object()) == BLOCKED
    # Playwright cannot name the frame of a brand new popup.
    assert _routed(session, url, navigation=True) == BLOCKED
    assert session.blocked == [f"popup {url} (open it with goto instead)"]


def test_browser_web_sockets_follow_scope(tmp_path):
    session = BrowserSession(tmp_path, Policy("http://in.test/live", "https://in.test/live"))

    def opened(url):
        calls = []
        session._web_socket(
            SimpleNamespace(
                url=url,
                connect_to_server=lambda: calls.append("connect"),
                close=lambda **kwargs: calls.append(kwargs["code"]),
            )
        )
        return calls

    assert opened("ws://in.test/live") == ["connect"]
    assert opened("wss://in.test/live") == ["connect"]
    assert opened("wss://in.test/admin") == [1008]
    assert opened("ws://evil.test/live") == [1008]


def test_browser_checks_every_redirect_hop(tmp_path, monkeypatch):
    state = _install_fake_playwright(monkeypatch)
    session = BrowserSession(tmp_path, IN_SCOPE)
    session.act("snapshot")
    devtools = state["context"].devtools

    def hop(url, method="GET"):
        event = {"requestId": "r1", "request": {"url": url, "method": method}}
        devtools.handlers["Fetch.requestPaused"](event)
        return devtools.sent[-1]

    assert hop("http://in.test/next") == ("Fetch.continueRequest", {"requestId": "r1"})
    refused = ("Fetch.failRequest", {"requestId": "r1", "errorReason": "BlockedByClient"})
    assert hop("http://evil.test/") == refused
    assert hop("http://in.test/transfer", "POST") == refused

    out = session.act("snapshot")
    assert "Blocked by Kaiken, not sent:\n- GET http://evil.test/ (outside" in out
    # Each refusal is reported once.
    assert "Blocked by Kaiken" not in session.act("snapshot")
    for i in range(30):
        hop(f"http://evil.test/{i}")
    assert "- and 20 more" in session.act("snapshot")
    session.close()


def test_browser_is_shared_safely_between_agent_threads(tmp_path, monkeypatch):
    state = _install_fake_playwright(monkeypatch)
    session = BrowserSession(tmp_path, IN_SCOPE)
    threads = [
        threading.Thread(target=session.act, args=("goto",), kwargs={"url": f"http://in.test/{i}"})
        for i in range(8)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    page = state["context"].page
    assert len(page.calls) == 8
    # Playwright raises when a second thread touches its objects.
    assert page.threads == {"kaiken-browser"}
    session.close()


def test_a_hung_page_does_not_hang_the_run(tmp_path, monkeypatch):
    state = _install_fake_playwright(monkeypatch)
    session = BrowserSession(tmp_path, IN_SCOPE)
    session.act("snapshot")
    first = state["browser"]
    release = threading.Event()
    monkeypatch.setattr(FakePage, "evaluate", lambda self, script: release.wait(10))
    monkeypatch.setattr(browser_module, "HANG_SECONDS", -29.8)
    started = time.monotonic()
    with pytest.raises(HarnessError, match="stopped responding"):
        session.act("evaluate", script="while (true) {}")
    assert time.monotonic() - started < 5
    release.set()
    monkeypatch.undo()
    state = _install_fake_playwright(monkeypatch)
    assert "Page body text" in session.act("snapshot")
    assert state["browser"] is not first
    session.close()


def test_browser_session_actions_and_cleanup(tmp_path, monkeypatch):
    state = _install_fake_playwright(monkeypatch)
    session = BrowserSession(tmp_path, IN_SCOPE)
    out = session.act("goto", url="http://in.test/login")
    assert "URL: http://in.test/login" in out
    assert "Title: Example app" in out
    assert "Page body text" in out
    assert '"text": "Home"' in out
    ctx = state["context"]
    browser = state["browser"]
    page = ctx.page
    assert ctx.route_calls[0][0] == "**/*"
    assert ctx.socket_calls[0][0] == "**/*"
    assert ctx.devtools.sent == [("Fetch.enable", {"patterns": [{"urlPattern": "*"}]})]
    assert browser.launch_args["headless"] is True
    # Chromium has no network path besides the scope proxy.
    assert browser.launch_args["proxy"]["server"].startswith("http://127.0.0.1:")
    assert (
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in browser.launch_args["args"]
    )
    assert browser.context_kwargs["viewport"] == {"width": 1280, "height": 800}
    assert page.default_timeout == 10_000
    assert ("goto", "http://in.test/login", 10_000, "load") in page.calls

    grab = session.act("snapshot")
    assert "Page body text" in grab

    filled = session.act("fill", selector="#user", text="alice", timeout=500)
    assert "Page body text" in filled
    assert ("fill", "#user", "alice", 500) in page.calls
    session.act("click", selector="button")
    assert ("click", "button", 10_000) in page.calls
    session.act("press", text="Enter")
    assert ("keyboard.press", "Enter") in page.calls
    session.act("press", selector="#user", text="Tab")
    assert ("press", "#user", "Tab", 10_000) in page.calls
    session.act("wait", text="500")
    assert ("wait_for_timeout", 500) in page.calls
    session.act("wait", timeout=250)
    assert ("wait_for_timeout", 250) in page.calls

    evaluated = session.act("evaluate", script="() => ({answer: 42})")
    assert "Evaluation result (untrusted data)" in evaluated
    assert '"answer": 42' in evaluated

    shot = session.act("screenshot")
    shot_path = tmp_path / "browser" / "shot-001.png"
    assert shot_path.is_file()
    assert str(shot_path) in shot
    assert "Screenshot saved to" in shot
    assert shot_path.read_bytes() == b"fake-png"

    back = session.act("back")
    assert "http://in.test/prev" in back
    forward = session.act("forward")
    assert "http://in.test/next" in forward
    reloaded = session.act("reload")
    assert "http://in.test/next" in reloaded
    scrolled = session.act("scroll")
    assert "Page body text" in scrolled
    assert ("wheel", 0, 700) in page.calls

    with pytest.raises(HarnessError, match="click needs a selector"):
        session.act("click")
    with pytest.raises(HarnessError, match="fill needs a selector"):
        session.act("fill", selector=" ", text="x")
    with pytest.raises(HarnessError, match="fill needs text"):
        session.act("fill", selector="#a", text=1)  # type: ignore[arg-type]
    with pytest.raises(HarnessError, match="press needs a key"):
        session.act("press", text="")
    with pytest.raises(HarnessError, match="evaluate needs script"):
        session.act("evaluate", script=" ")
    with pytest.raises(HarnessError, match="wait time"):
        session.act("wait", text="5")

    session.close()
    assert ctx.closed is True
    assert browser.closed is True
    assert state["playwright"].stopped is True


def test_browser_manager_lazy_and_disabled(tmp_path, monkeypatch):
    disabled = BrowserManager(tmp_path, IN_SCOPE, enabled=False)
    with pytest.raises(HarnessError, match="browser tool is disabled"):
        disabled.get()
    with pytest.raises(HarnessError, match="browser tool is disabled"):
        disabled.act("snapshot")
    disabled.close()

    created: list[object] = []

    class FakeSession:
        def __init__(self, artifacts_dir, policy):
            self.artifacts_dir = artifacts_dir
            self.policy = policy
            self.blocked = ["GET http://evil.test/ (outside recorded scope or denied)"]
            self.calls = []
            self.closed = False
            created.append(self)

        def act(self, action, **kwargs):
            self.calls.append((action, kwargs))
            return "acted"

        def close(self):
            self.closed = True

    monkeypatch.setattr("kaiken.browser.BrowserSession", FakeSession)
    manager = BrowserManager(tmp_path / "shots", IN_SCOPE)
    assert manager.describe() == {"enabled": True, "blocked": []}
    first = manager.get()
    second = manager.get()
    assert first is second
    assert len(created) == 1
    assert manager.act("snapshot", selector="#a") == "acted"
    assert first.calls == [("snapshot", {"selector": "#a"})]
    manager.close()
    assert first.closed is True
    first.blocked.append("GET http://evil.test/cb?token=abc (outside recorded scope or denied)")
    assert manager.describe()["blocked"] == [
        "GET http://evil.test/ (outside recorded scope or denied)",
        "GET http://evil.test/cb?... (outside recorded scope or denied)",
    ]
    assert manager.get() is not first
    manager.close()
