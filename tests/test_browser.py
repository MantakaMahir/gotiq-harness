"""Optional Playwright browser tool: scope blocking, actions and lifecycle."""

from __future__ import annotations

import sys
from types import ModuleType, SimpleNamespace

import pytest

from gotiq.browser import BROWSER_INSTALL_HINT, BrowserManager, BrowserSession
from gotiq.errors import HarnessError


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
        self.keyboard = FakeKeyboard(self)
        self.mouse = FakeMouse(self)

    @property
    def url(self):
        return self._url

    def set_default_timeout(self, timeout):
        self.default_timeout = timeout

    def goto(self, url, timeout=None, wait_until=None):
        self._url = url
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


class FakeContext:
    def __init__(self, state):
        self.state = state
        self.route_calls = []
        self.page = FakePage()
        self.closed = False

    def route(self, pattern, handler):
        self.route_calls.append((pattern, handler))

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
    session = BrowserSession(tmp_path, lambda url: True)
    with pytest.raises(HarnessError, match="Browser tool needs Playwright"):
        session.act("snapshot")
    assert BROWSER_INSTALL_HINT in str(BROWSER_INSTALL_HINT)

    outside = BrowserSession(tmp_path, lambda url: False)
    with pytest.raises(HarnessError, match="outside recorded scope"):
        outside.act("goto", url="http://evil.test/")
    with pytest.raises(HarnessError, match="http\\(s\\) url"):
        outside.act("goto", url="ftp://evil.test/")
    with pytest.raises(HarnessError, match="action must be one of"):
        outside.act("explode")
    with pytest.raises(HarnessError, match="timeout"):
        outside.act("snapshot", timeout=5)


def test_browser_route_blocks_non_scope_and_allows_scope(tmp_path):
    allowed = {"http://in.test/app"}
    session = BrowserSession(tmp_path, lambda url: url in allowed)

    class Route:
        def __init__(self, url):
            self.request = SimpleNamespace(url=url)
            self.result = None

        def continue_(self):
            self.result = "continue"

        def abort(self, reason=None):
            self.result = ("abort", reason)

    inside = Route("http://in.test/app")
    session._route(inside)
    assert inside.result == "continue"

    outside = Route("http://evil.test/steal")
    session._route(outside)
    assert outside.result == ("abort", "blockedbyclient")

    about = Route("about:blank")
    session._route(about)
    assert about.result == "continue"

    data = Route("data:text/html,hi")
    session._route(data)
    assert data.result == "continue"

    def boom(url):
        raise RuntimeError("scope unavailable")

    failing = BrowserSession(tmp_path, boom)
    blocked = Route("http://in.test/app")
    failing._route(blocked)
    assert blocked.result == ("abort", "blockedbyclient")


def test_browser_session_actions_and_cleanup(tmp_path, monkeypatch):
    state = _install_fake_playwright(monkeypatch)
    session = BrowserSession(tmp_path, lambda url: url.startswith("http://in.test/"))
    out = session.act("goto", url="http://in.test/login")
    assert "URL: http://in.test/login" in out
    assert "Title: Example app" in out
    assert "Page body text" in out
    assert '"text": "Home"' in out
    ctx = state["context"]
    browser = state["browser"]
    page = ctx.page
    assert ctx.route_calls[0][0] == "**/*"
    assert browser.launch_args == {"headless": True, "args": ["--disable-dev-shm-usage"]}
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
    disabled = BrowserManager(tmp_path, lambda url: True, enabled=False)
    with pytest.raises(HarnessError, match="browser tool is disabled"):
        disabled.get()
    with pytest.raises(HarnessError, match="browser tool is disabled"):
        disabled.act("snapshot")
    disabled.close()

    created: list[object] = []

    class FakeSession:
        def __init__(self, artifacts_dir, check_url):
            self.artifacts_dir = artifacts_dir
            self.check_url = check_url
            self.calls = []
            self.closed = False
            created.append(self)

        def act(self, action, **kwargs):
            self.calls.append((action, kwargs))
            return "acted"

        def close(self):
            self.closed = True

    monkeypatch.setattr("gotiq.browser.BrowserSession", FakeSession)
    manager = BrowserManager(tmp_path / "shots", lambda url: True)
    first = manager.get()
    second = manager.get()
    assert first is second
    assert len(created) == 1
    assert manager.act("snapshot", selector="#a") == "acted"
    assert first.calls == [("snapshot", {"selector": "#a"})]
    manager.close()
    assert first.closed is True
    assert manager.get() is not first
    manager.close()
