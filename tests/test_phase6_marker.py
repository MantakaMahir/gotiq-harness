"""Optional client-name header that names the test (C-39)."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from types import ModuleType

import pytest

from kaiken.errors import HarnessError
from kaiken.marker import DEFAULT_MARKER_HEADER, apply_marker, marker_settings, validate_marker
from kaiken.scope import ScopePolicy, ShellNetworkPolicy
from kaiken.service import Harness
from kaiken.tools import _http_batch, _http_request


def _ready(tmp_path, *, target="http://127.0.0.1:3009", marker=None) -> Harness:
    h = Harness(tmp_path)
    h.init(name="Shop")
    h.set_field("scope.authorization", "Self-owned test range")
    h.set_field("scope.allow", json.dumps([target]))
    h.set_field("scope.budget", json.dumps({"max_requests": 10}))
    h.set_field("scope.rules", json.dumps(["read-only only"]))
    if marker is not None:
        h.set_field("scope.marker", json.dumps(marker))
    return h


def test_marker_settings_and_validation(tmp_path):
    h = _ready(tmp_path)
    assert marker_settings(h.case()) == (False, DEFAULT_MARKER_HEADER)
    for bad in (
        "on",
        1,
        {"enabled": "yes"},
        {"enabled": True, "header": "Bad Header"},
        {"enabled": True, "header": "Host"},
        {"enabled": True, "header": "Authorization"},
        {"enabled": True, "header": "X-Test", "extra": 1},
    ):
        with pytest.raises(HarnessError):
            validate_marker(bad)
    h.set_field("scope.marker", json.dumps({"enabled": True, "header": "X-Test-Name"}))
    assert h.case()["scope"]["marker"] == {"enabled": True, "header": "X-Test-Name"}
    h.set_field("scope.marker.enabled", "false")
    assert h.case()["scope"]["marker"]["enabled"] is False
    with pytest.raises(HarnessError):
        h.set_field("scope.marker.header", "Bad Header")
    with pytest.raises(HarnessError):
        h.set_field("scope", json.dumps({"authorization": "x", "marker": {"header": "Host"}}))
    # Default off: no marker token is generated just by checking settings.
    assert "marker_token" not in h.store.load_config()


def test_marker_header_is_off_by_default(http_server, tmp_path):
    h = _ready(tmp_path, target=http_server.url)
    before = len(http_server.records)
    _http_request(h, method="GET", url="/", headers={})
    sent = http_server.records[before:]
    assert sent
    headers = sent[0]["headers"]
    assert "x-kaiken-client" not in headers
    assert "marker_token" not in h.store.load_config()


def test_marker_header_added_to_http_and_batch(http_server, tmp_path):
    h = _ready(tmp_path, target=http_server.url, marker=True)
    before = len(http_server.records)
    out = _http_request(h, method="GET", url="/", headers={})
    assert "HTTP 404" in out
    sent = http_server.records[before:]
    assert sent
    headers = sent[0]["headers"]
    token = headers.get("x-kaiken-client", "")
    assert re.fullmatch(r"kaiken-[0-9a-f]{12}", token)
    # The token lives in the project's config, not a fixed install id.
    assert h.store.load_config()["marker_token"] == token
    # Another case in the same project uses the same per-project token.
    h.new_case(title="Second")
    h.set_field("scope.authorization", "Self-owned test range")
    h.set_field("scope.allow", json.dumps([http_server.url]))
    h.set_field("scope.budget", json.dumps({"max_requests": 10}))
    h.set_field("scope.rules", json.dumps(["read-only only"]))
    h.set_field("scope.marker", "true")
    before = len(http_server.records)
    _http_request(h, method="GET", url="/", headers={})
    headers = http_server.records[before:][0]["headers"]
    assert headers.get("x-kaiken-client") == token
    # A different project gets its own random token.
    other = _ready(
        tmp_path / "other",
        target=http_server.url,
        marker={"enabled": True, "header": "X-Other-Client"},
    )
    before = len(http_server.records)
    _http_request(other, method="GET", url="/", headers={})
    other_headers = http_server.records[before:][0]["headers"]
    other_token = other_headers.get("x-other-client", "")
    assert re.fullmatch(r"kaiken-[0-9a-f]{12}", other_token)
    assert other_token != token
    assert "x-kaiken-client" not in other_headers


def test_marker_header_custom_header_and_batch(http_server, tmp_path):
    h = _ready(
        tmp_path,
        target=http_server.url,
        marker={"enabled": True, "header": "X-Test-Name"},
    )
    h.approve("active-tests", "batch test", "Tester", method="api")
    before = len(http_server.records)
    out = _http_batch(
        h,
        requests=[
            {"method": "GET", "url": "/"},
            {"method": "GET", "url": "/?x=1"},
        ],
    )
    assert "HTTP 404" in out
    sent = http_server.records[before:]
    assert len(sent) == 2
    for record in sent:
        headers = record["headers"]
        assert headers.get("x-test-name", "").startswith("kaiken-")
        assert "x-kaiken-client" not in headers


def test_scope_policy_exposes_marker_header_for_browser_and_sandbox(tmp_path):
    h = _ready(tmp_path, marker=True)
    policy = ScopePolicy(h)
    headers = policy.marker_header()
    assert list(headers) == [DEFAULT_MARKER_HEADER]
    assert headers[DEFAULT_MARKER_HEADER].startswith("kaiken-")
    env = ShellNetworkPolicy(h).marker_env()
    assert env["KAIKEN_CLIENT_HEADER"] == DEFAULT_MARKER_HEADER
    assert env["KAIKEN_CLIENT_VALUE"] == headers[DEFAULT_MARKER_HEADER]
    h.set_field("scope.marker", "false")
    assert ScopePolicy(h).marker_header() == {}
    assert ShellNetworkPolicy(h).marker_env() == {}


def test_browser_context_gets_marker_header(tmp_path, monkeypatch):
    from kaiken.browser import BrowserSession

    h = _ready(tmp_path, target="http://127.0.0.1:3009", marker=True)
    state: dict = {}

    class FakeDevTools:
        def on(self, event, handler):
            pass

        def send(self, method, params=None):
            pass

    class FakePage:
        def on(self, event, handler):
            pass

        def set_default_timeout(self, ms):
            pass

        def wait_for_url(self, *args, **kwargs):
            pass

    class FakeContext:
        def __init__(self):
            self.page = FakePage()

        def route(self, pattern, handler):
            pass

        def route_web_socket(self, pattern, handler):
            pass

        def new_cdp_session(self, page):
            return FakeDevTools()

        def new_page(self):
            return self.page

        def close(self):
            pass

    class FakeBrowser:
        def __init__(self):
            self.context_kwargs = None

        def new_context(self, **kwargs):
            self.context_kwargs = kwargs
            state["browser"] = self
            return FakeContext()

        def close(self):
            pass

    class FakeChromium:
        def launch(self, **kwargs):
            return FakeBrowser()

    class FakeStarter:
        def start(self):
            pw = ModuleType("pw")
            pw.chromium = FakeChromium()  # type: ignore[attr-defined]
            pw.stop = lambda: None  # type: ignore[attr-defined]
            return pw

    mod = ModuleType("playwright.sync_api")
    mod.sync_playwright = lambda: FakeStarter()  # type: ignore[attr-defined]
    parent = ModuleType("playwright")
    parent.sync_api = mod  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "playwright", parent)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", mod)
    policy = ScopePolicy(h)
    session = BrowserSession(tmp_path / "browser", policy)
    session._ensure()
    extra = state["browser"].context_kwargs.get("extra_http_headers")
    assert extra == policy.marker_header()
    session.close()


def test_sandbox_container_gets_marker_env(tmp_path, monkeypatch):
    from kaiken import sandbox as sb

    h = _ready(tmp_path, marker=True)
    policy = ShellNetworkPolicy(h)
    calls: list[list[str]] = []

    def fake_call(args, *, input_text=None, timeout=30):
        calls.append(list(args))
        if args[:2] == ["docker", "run"]:
            return subprocess.CompletedProcess(args, 0, "cid123\n", "")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(sb, "_call", fake_call)
    monkeypatch.setattr(sb, "docker_available", lambda: (True, "ok"))
    monkeypatch.setattr(sb, "image_exists", lambda image: True)
    sandbox = sb.DockerSandbox(tmp_path, policy=policy)
    sandbox.start()
    args = next(call for call in calls if call[:2] == ["docker", "run"])
    env = ShellNetworkPolicy(h).marker_env()
    assert "-e" in args
    assert f"KAIKEN_CLIENT_HEADER={env['KAIKEN_CLIENT_HEADER']}" in args
    assert f"KAIKEN_CLIENT_VALUE={env['KAIKEN_CLIENT_VALUE']}" in args
    # With the marker off there is no marker environment variable.
    h.set_field("scope.marker", "false")
    calls.clear()
    sandbox2 = sb.DockerSandbox(tmp_path, policy=ShellNetworkPolicy(h))
    sandbox2.start()
    run_args = next(call for call in calls if call[:2] == ["docker", "run"])
    assert not any(str(arg).startswith("KAIKEN_CLIENT_") for arg in run_args)


@pytest.mark.parametrize(
    "header",
    [
        "X-Forwarded-For",
        "x-forwarded-for",
        "X-Forwarded-Proto",
        "X-Forwarded-Port",
        "Forwarded",
        "X-Real-IP",
        "X-Client-IP",
        "True-Client-IP",
        "CF-Connecting-IP",
        "X-Remote-User",
        "X-Original-Host",
        "X-Host",
        "Via",
        "Origin",
        "Referer",
        "Sec-WebSocket-Key",
        "Sec-Fetch-Site",
        "Content-Encoding",
        "Accept-Encoding",
        "Proxy-Authorization",
        "X-Api-Key",
        "X-Csrf-Token",
        "X-Middleware-Subrequest",
        "Host",
        "Cookie",
    ],
)
def test_marker_refuses_routing_identity_and_credential_headers(tmp_path, header):
    with pytest.raises(HarnessError, match="cannot be"):
        validate_marker({"enabled": True, "header": header})
    # A case saved by an older version sends no marker instead of a risky one.
    case = {"scope": {"marker": {"enabled": True, "header": header}}}
    assert marker_settings(case) == (False, DEFAULT_MARKER_HEADER)


@pytest.mark.parametrize(
    "header",
    ["X-Kaiken-Client", "X-Test-Name", "X-Bug-Bounty", "X-HackerOne-Research", "Pentest-Id"],
)
def test_marker_accepts_plain_custom_names(header):
    validate_marker({"enabled": True, "header": header})
    assert marker_settings({"scope": {"marker": {"header": header}}}) == (True, header)


def test_marker_replaces_the_same_header_in_any_letter_case(http_server, tmp_path):
    h = _ready(tmp_path, target=http_server.url, marker=True)
    _http_request(h, method="GET", url="/", headers={"x-KAIKEN-client": "spoofed", "X-Other": "1"})
    headers = http_server.records[-1]["headers"]
    assert re.fullmatch(r"kaiken-[0-9a-f]{12}", headers["x-kaiken-client"])
    assert headers["x-other"] == "1"
    logged = json.loads(h.store.evidence_path().read_text(encoding="utf-8").splitlines()[-1])
    names = [name for name in logged["request"]["headers"] if name.lower() == "x-kaiken-client"]
    assert names == [DEFAULT_MARKER_HEADER]
    # The WebSocket handshake writes every entry as its own line, so it needs one name only.
    handshake = {"x-kaiken-client": "spoofed", "X-KAIKEN-CLIENT": "again", "Host": "h"}
    apply_marker(h.case(), h.store, handshake)
    assert sorted(name.lower() for name in handshake) == ["host", "x-kaiken-client"]
    assert handshake[DEFAULT_MARKER_HEADER] == headers["x-kaiken-client"]
    # With the option off nothing is touched.
    h.set_field("scope.marker", "false")
    own = {"x-kaiken-client": "mine"}
    apply_marker(h.case(), h.store, own)
    assert own == {"x-kaiken-client": "mine"}
