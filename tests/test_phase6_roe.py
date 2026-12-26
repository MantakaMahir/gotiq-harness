"""Rules of engagement (C-38): test hours, max rate and forbidden techniques."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from gotiq.errors import HarnessError
from gotiq.roe import (
    check_hours,
    enforce_roe,
    reset_rate_limits,
    validate_roe,
)
from gotiq.scope import ScopePolicy, ShellNetworkPolicy
from gotiq.service import Harness
from gotiq.tools import ToolOptions, _http_request, build_tools


def _ready(tmp_path, *, roe=None, write=False, budget=20, target=None) -> Harness:
    h = Harness(tmp_path)
    h.init(name="Shop")
    h.set_field("scope.authorization", "Self-owned test range")
    h.set_field("scope.allow", json.dumps([target or "http://127.0.0.1:3009"]))
    h.set_field("scope.budget", json.dumps({"max_requests": budget}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    if write:
        h.approve("http-write", "change test objects", "Tester", method="api")
    if roe is not None:
        h.set_field("scope.roe", json.dumps(roe))
    return h


def test_roe_validation_and_reserved_edits(tmp_path):
    h = _ready(tmp_path)
    assert validate_roe(None) is None
    for bad in (
        "no",
        {"unknown": 1},
        {"hours": {"start": "9am", "end": "17:00"}},
        {"hours": {"start": "09:00", "end": "09:00"}},
        {"hours": {"start": "09:00", "end": "17:00", "days": ["funday"]}},
        {"hours": {"start": "09:00", "end": "17:00", "utc_offset": "Mars"}},
        {"max_requests_per_minute": 0},
        {"max_requests_per_minute": True},
        {"forbidden": "sqlmap"},
        {"forbidden": [""]},
    ):
        with pytest.raises(HarnessError):
            validate_roe(bad)
    h.set_field("scope.roe", json.dumps({"max_requests_per_minute": 5}))
    assert h.case()["scope"]["roe"] == {"max_requests_per_minute": 5}
    h.set_field("scope.roe.forbidden", json.dumps(["sqlmap", "destructive"]))
    assert h.case()["scope"]["roe"]["forbidden"] == ["sqlmap", "destructive"]
    with pytest.raises(HarnessError):
        h.set_field("scope.roe.hours", json.dumps({"start": "bad", "end": "10:00"}))
    with pytest.raises(HarnessError):
        h.set_field(
            "scope", json.dumps({"authorization": "x", "roe": {"max_requests_per_minute": -1}})
        )
    # A whole scope.roe bad value is rejected before saving.
    with pytest.raises(HarnessError):
        h.set_field("scope.roe", json.dumps({"forbidden": [""]}))
    assert h.case()["scope"]["roe"]["forbidden"] == ["sqlmap", "destructive"]


def test_hours_window_utc_offset_and_days(tmp_path):
    h = _ready(
        tmp_path,
        roe={
            "hours": {
                "start": "09:00",
                "end": "17:00",
                "days": ["mon", "tue"],
                "utc_offset": "+02:00",
            }
        },
    )
    case = h.case()
    # Monday 07:30 UTC is Monday 09:30 at +02:00: inside.
    inside = datetime(2026, 12, 21, 7, 30, tzinfo=UTC)
    assert check_hours(case, now=inside) == ""
    # Monday 06:59 UTC is 08:59 local: outside.
    outside = datetime(2026, 12, 21, 6, 59, tzinfo=UTC)
    message = check_hours(case, now=outside)
    assert "outside allowed test hours" in message
    assert "Mon" in message or "mon" in message.lower()
    # Tuesday 17:00 local is the end boundary and is outside.
    boundary = datetime(2026, 12, 22, 15, 0, tzinfo=UTC)
    assert "outside allowed test hours" in check_hours(case, now=boundary)
    # Wednesday is not an allowed day.
    wednesday = datetime(2026, 12, 23, 8, 0, tzinfo=UTC)
    assert "outside allowed test hours" in check_hours(case, now=wednesday)


def test_http_outside_hours_is_refused_before_budget(http_server):
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as folder:
        h = _ready(
            Path(folder),
            target=http_server.url,
            roe={"hours": {"start": "09:00", "end": "17:00", "days": ["mon"]}},
        )
        # Make the allowed window impossible by using a day far away is not enough:
        # a window with start and end one minute apart at an hour that cannot work now.
        h.set_field(
            "scope.roe.hours",
            json.dumps(
                {
                    "start": "09:00",
                    "end": "09:01",
                    "days": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
                    "utc_offset": "+00:00",
                }
            ),
        )
        # If the test happens to run at 09:00 UTC, flip to another minute window.
        now = datetime.now(UTC)
        if now.hour == 9 and now.minute == 0:
            h.set_field(
                "scope.roe.hours",
                json.dumps({"start": "03:00", "end": "03:01", "utc_offset": "+00:00"}),
            )
        before = h.case()["usage"]["http_requests"]
        with pytest.raises(HarnessError, match="outside allowed test hours"):
            _http_request(h, method="GET", url="/", headers={})
        assert h.case()["usage"]["http_requests"] == before


def test_http_forbidden_destructive_and_rate_limit(http_server, tmp_path):
    reset_rate_limits()
    h = _ready(
        tmp_path,
        target=http_server.url,
        write=True,
        roe={"forbidden": ["destructive"], "max_requests_per_minute": 2},
    )
    with pytest.raises(HarnessError, match="forbidden technique"):
        _http_request(h, method="DELETE", url="/", headers={})
    assert h.case()["usage"]["http_requests"] == 0
    assert "HTTP 404" in _http_request(h, method="GET", url="/", headers={})
    assert "HTTP 404" in _http_request(h, method="GET", url="/", headers={})
    with pytest.raises(HarnessError, match="max_requests_per_minute"):
        _http_request(h, method="GET", url="/", headers={})
    assert h.case()["usage"]["http_requests"] == 2
    # Without any ROE, destructive methods and bursts are untouched.
    reset_rate_limits()
    h2 = _ready(tmp_path / "free", target=http_server.url, write=True)
    assert "HTTP 404" in _http_request(h2, method="DELETE", url="/", headers={})
    for _ in range(4):
        assert "HTTP 404" in _http_request(h2, method="GET", url="/", headers={})


def test_terminal_and_python_refuse_forbidden_techniques_and_hours(tmp_path):
    h = _ready(tmp_path, roe={"forbidden": ["sqlmap", "destructive"], "max_requests_per_minute": 5})
    opts = ToolOptions(sandbox=SimpleNamespace(run_shell=lambda *a, **k: None))
    tools = {tool.name: tool for tool in build_tools(h, opts)}
    with pytest.raises(HarnessError, match="forbidden technique 'sqlmap'"):
        tools["terminal"].handler(command="sqlmap -u http://127.0.0.1:3009/?id=1")
    with pytest.raises(HarnessError, match="forbidden technique 'destructive'"):
        tools["terminal"].handler(command="rm -rf /workspace/tmp")
    with pytest.raises(HarnessError, match="forbidden technique 'sqlmap'"):
        tools["python_exec"].handler(code="print('sqlmap')")
    h.set_field(
        "scope.roe.hours",
        json.dumps({"start": "03:00", "end": "03:01", "utc_offset": "+00:00"}),
    )
    now = datetime.now(UTC)
    if now.hour == 3 and now.minute == 0:
        h.set_field(
            "scope.roe.hours",
            json.dumps({"start": "04:00", "end": "04:01", "utc_offset": "+00:00"}),
        )
    with pytest.raises(HarnessError, match="outside allowed test hours"):
        tools["terminal"].handler(command="echo hello")


def test_browser_and_shell_policies_refuse_by_roe(tmp_path):
    h = _ready(
        tmp_path,
        target="http://127.0.0.1:3009",
        roe={"forbidden": ["destructive"]},
    )
    policy = ScopePolicy(h)
    assert policy.allows_url("http://127.0.0.1:3009/") is True
    assert policy.allows_method("GET") is True
    assert policy.allows_method("DELETE") is False
    assert "forbidden technique" in policy.last_refusal
    # Outside hours: both browser and shell policies refuse.
    h.set_field(
        "scope.roe.hours",
        json.dumps({"start": "03:00", "end": "03:01", "utc_offset": "+00:00"}),
    )
    now = datetime.now(UTC)
    if now.hour == 3 and now.minute == 0:
        h.set_field(
            "scope.roe.hours",
            json.dumps({"start": "04:00", "end": "04:01", "utc_offset": "+00:00"}),
        )
    policy = ScopePolicy(h)
    assert policy.allows_url("http://127.0.0.1:3009/") is False
    assert "outside allowed test hours" in policy.last_refusal
    shell = ShellNetworkPolicy(h)
    assert shell.allows_url("http://127.0.0.1:3009/") is False
    assert shell.allows_endpoint("127.0.0.1", 3009) is False
    # A person's own case without ROE is untouched.
    h2 = _ready(tmp_path / "free", target="http://127.0.0.1:3009")
    assert ScopePolicy(h2).allows_method("DELETE") is False  # still needs http-write
    assert ScopePolicy(h2).allows_method("GET") is True


def test_forbidden_scan_matches_commands_through_enforce(tmp_path):
    h = _ready(tmp_path, roe={"forbidden": ["brute-force", "fuzzing", "dos"]})
    case = h.case()
    for command in (
        "hydra -l admin -P words.txt 127.0.0.1 http-post-form",
        "ffuf -w words.txt -u http://127.0.0.1:3009/FUZZ",
        "ab -n 100000 -c 50 http://127.0.0.1:3009/",
    ):
        with pytest.raises(HarnessError, match="forbidden technique"):
            enforce_roe(case, tool="terminal", command=command, root=tmp_path)
    # Harmless commands pass.
    enforce_roe(case, tool="terminal", command="curl -s http://127.0.0.1:3009/", root=tmp_path)
    # Literal custom forbidden entry also matches as a word.
    h.set_field("scope.roe.forbidden", json.dumps(["nmap"]))
    with pytest.raises(HarnessError, match="nmap"):
        enforce_roe(h.case(), tool="terminal", command="nmap -sT 127.0.0.1", root=tmp_path)


def test_roe_scope_edit_needs_confirmation_after_scope_stage(tmp_path):
    from gotiq.cli import _set_needs_scope_confirmation

    h = _ready(tmp_path)
    case = h.case()
    case["stage"] = "map"
    h.store.save_case(case)
    assert _set_needs_scope_confirmation(h, "scope.roe", "{}")
    assert _set_needs_scope_confirmation(h, "scope.roe.forbidden", "[]")
