"""Rules of engagement (C-38): test hours, max rate and forbidden techniques."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from kaiken.errors import HarnessError
from kaiken.proof import run_proof_script
from kaiken.roe import (
    check_hours,
    enforce_roe,
    reset_rate_limits,
    validate_roe,
)
from kaiken.scope import ScopePolicy, ShellNetworkPolicy
from kaiken.service import Harness
from kaiken.tools import ToolOptions, _http_request, build_tools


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
    from kaiken.cli import _set_needs_scope_confirmation

    h = _ready(tmp_path)
    case = h.case()
    case["stage"] = "map"
    h.store.save_case(case)
    assert _set_needs_scope_confirmation(h, "scope.roe", "{}")
    assert _set_needs_scope_confirmation(h, "scope.roe.forbidden", "[]")


def _denied(case, **request) -> bool:
    from kaiken.roe import roe_denial

    return "forbidden technique" in roe_denial(case, **request)


@pytest.mark.parametrize(
    "command",
    [
        "s''qlmap -u http://127.0.0.1:3009/?id=1",
        's""qlmap -u x',
        "'sql'map -u x",
        "s\\qlmap -u x",
        "sql\\\nmap -u x",
        "$'\\x73qlmap' -u x",
        "$'\\163qlmap' -u x",
        "sql$@map -u x",
        "sql${nothing}map -u x",
        "a=sql; b=map; $a$b -u x",
        "bash -c \"s''qlmap -u x\"",
        'eval "s\\\\qlmap -u x"',
        "/usr/bin/SQLMAP -u x",
        "echo ok && python3 /opt/s'q'lmap.py",
        "curl http://127.0.0.1:3009/?q=%73qlmap",
        "r''m -rf /workspace/tmp",
        "r\\m -rf /workspace/tmp",
        "mysql -e 'DROP${IFS}TABLE users'",
    ],
)
def test_shell_spellings_of_a_forbidden_word_are_refused(tmp_path, command):
    case = _ready(tmp_path, roe={"forbidden": ["sqlmap", "destructive"]}).case()
    assert _denied(case, tool="terminal", command=command)


@pytest.mark.parametrize(
    "code",
    [
        "import os; os.system(\"s''qlmap -u x\")",
        "subprocess.run(['sql' + 'map', '-u', 'x'])",
        'subprocess.run(["sql" \'x\', "sql" "map"])',
        "run('\\x73qlmap')",
    ],
)
def test_code_spellings_of_a_forbidden_word_are_refused(tmp_path, code):
    case = _ready(tmp_path, roe={"forbidden": ["sqlmap"]}).case()
    assert _denied(case, tool="python_exec", command=code)


@pytest.mark.parametrize(
    "request_parts",
    [
        {"url": "/search?q=sqlmap"},
        {"url": "/search?q=%73%71%6c%6d%61%70"},
        {"url": "/search?q=%2573qlmap"},
        {"url": "/search?q=%252573qlmap"},
        {"url": "/%73qlmap/run"},
        {"text": '{"q":"%73%71%6c%6d%61%70"}'},
        {"text": '{"q":"\\u0073qlmap"}'},
        {"text": '{"q":"\\u0064estroy"}'},
        {"text": "<q>&#115;qlmap</q>"},
        {"url": "/search?q=1;DROP/**/TABLE%20users"},
        {"text": "q=\uff53\uff51\uff4c\uff4d\uff41\uff50"},
        {"text": "q=sql\u200bmap"},
        {"text": "q=drop+table+users"},
        {"text": "q=drop%20table%20users"},
        {"text": '{"_method":"DELETE"}'},
        {"text": "name=x&_method=delete"},
    ],
)
def test_encoded_request_words_are_refused(tmp_path, request_parts):
    case = _ready(tmp_path, roe={"forbidden": ["sqlmap", "destructive"]}).case()
    assert _denied(case, tool="http", action="request", method="POST", **request_parts)


@pytest.mark.parametrize(
    ("entry", "text"),
    [
        ("password reset", "run password_reset now"),
        ("password_reset", "run password-reset now"),
        ("Password-Reset", "PASSWORD  RESET"),
        ("--os-shell", "tool --os-shell"),
        ("w\u00fcrfel", "ein W\u00fcrfel"),
        ("credential stuffing", "hydra -l admin"),
        ("denial_of_service", "slowloris host"),
    ],
)
def test_owner_words_match_however_they_are_joined(tmp_path, entry, text):
    case = _ready(tmp_path, roe={"forbidden": [entry]}).case()
    assert _denied(case, tool="terminal", command=text)


def test_words_that_only_contain_a_forbidden_word_are_allowed(tmp_path):
    forbidden = ["sqlmap", "destructive", "brute-force", "dos", "fuzzing", "nmap", "scan"]
    case = _ready(tmp_path, roe={"forbidden": forbidden}).case()
    for command in (
        "curl -s http://127.0.0.1:3009/farm/form/confirm/alarm",
        "grep -rn 'transform' src && echo \"it's a fuzzy kudos\"",
        "echo \"the do's and don'ts\"",
        "cat sqlmapper.py unmapped.txt scanner.md rmarkdown",
        "date +%F_%H%M; printf '%s\\n' \"$HOME\"",
        'for f in *.txt; do wc -l "$f"; done',
        "a=far; echo ${a}m",
        "echo W\u00fcrm Sch\u00e4dlinge",
    ):
        assert not _denied(case, tool="terminal", command=command), command
    for code in (
        "print('do' + 'ne')",
        'x = "farm" + "er"\nprint("don\'t do \'s", x)',
        "items = ['r', 'm']",
    ):
        assert not _denied(case, tool="python_exec", command=code), code
    for request in (
        {"url": "/farms/7?format=json&q=confirm%20alarm"},
        {"url": "/search?q=W%C3%BCrm"},
        {"url": "/users/john?name=John"},
        {"text": '{"message":"hey there, the do\'s and don\'ts of a fuzzy transform"}'},
        {"text": "name=John+Hey&note=100%25+sure"},
        {"text": '{"path":"C:\\\\farm\\\\transform","emoji":"\\u263a"}'},
        {"text": "_method=put&note=delete+nothing"},
    ):
        assert not _denied(case, tool="http", action="request", method="POST", **request), request
    # Typed text in the browser is data too.
    assert not _denied(case, tool="browser", action="type", command="John")
    # The same names still count as tools in a command.
    assert _denied(case, tool="terminal", command="john hashes.txt")
    assert _denied(case, tool="terminal", command="hey -n 100 http://127.0.0.1:3009/")


def test_base64_body_is_checked_like_a_text_body(http_server, tmp_path):
    h = _ready(tmp_path, target=http_server.url, write=True, roe={"forbidden": ["sqlmap"]})
    body = base64.b64encode(b'{"q":"sqlmap"}').decode()
    with pytest.raises(HarnessError, match="forbidden technique 'sqlmap'"):
        _http_request(h, method="POST", url="/api/orders", body_base64=body, headers={})
    assert http_server.records == []
    clean = base64.b64encode(b'{"q":"book"}').decode()
    out = _http_request(h, method="POST", url="/api/orders", body_base64=clean, headers={})
    assert "HTTP 201" in out


def test_browser_checks_every_argument(tmp_path):
    h = _ready(tmp_path, roe={"forbidden": ["sqlmap"]})
    calls: list[str] = []
    browser = SimpleNamespace(act=lambda action, **kwargs: calls.append(action) or "ok")
    tools = {tool.name: tool for tool in build_tools(h, ToolOptions(browser=browser))}
    with pytest.raises(HarnessError, match="forbidden technique 'sqlmap'"):
        tools["browser"].handler(action="type", selector="#q", text="sqlmap", script="1")
    assert calls == []
    tools["browser"].handler(action="type", selector="#q", text="book")
    assert calls == ["type"]


def test_proof_scripts_follow_the_rules_of_engagement(tmp_path):
    h = _ready(tmp_path, roe={"forbidden": ["sqlmap"]})
    runs: list[str] = []

    def run_python(script, timeout=0, env=None):
        runs.append(script)
        return SimpleNamespace(output="", exit_code=0, timed_out=False)

    sandbox = SimpleNamespace(run_python=run_python)
    with pytest.raises(HarnessError, match="forbidden technique 'sqlmap'"):
        run_proof_script(h, script="import os\nos.system(\"s''qlmap\")\n", sandbox=sandbox)
    assert runs == []
    run_proof_script(h, script="print('hello')\n", sandbox=sandbox)
    assert len(runs) == 2


def test_websocket_send_follows_the_rules_of_engagement(tmp_path):
    reset_rate_limits()
    h = _ready(tmp_path, write=True, roe={"forbidden": ["sqlmap"]})
    sent: list[bytes] = []
    conn = SimpleNamespace(
        sock=SimpleNamespace(sendall=sent.append, close=lambda: None, shutdown=lambda how: None),
        buffer=b"",
        ws_url="ws://127.0.0.1:3009/socket",
        http_url="http://127.0.0.1:3009/socket",
        identity="operator",
        scrub_values=[],
    )
    options = ToolOptions(websocket_sessions={"default": conn})
    tools = {tool.name: tool for tool in build_tools(h, options)}
    for message in ("run sqlmap", "run %73qlmap"):
        with pytest.raises(HarnessError, match="forbidden technique 'sqlmap'"):
            tools["websocket"].handler(action="send", message=message)
    assert sent == [] and h.case()["usage"]["http_requests"] == 0
    assert "message sent" in tools["websocket"].handler(action="send", message="hello")
    h.set_field("scope.roe", json.dumps({"max_requests_per_minute": 1}))
    tools["websocket"].handler(action="send", message="hello")
    with pytest.raises(HarnessError, match="max_requests_per_minute"):
        tools["websocket"].handler(action="send", message="hello")
    hour = (datetime.now(UTC).hour + 12) % 24
    closed = {"start": f"{hour:02d}:00", "end": f"{hour:02d}:01", "utc_offset": "+00:00"}
    h.set_field("scope.roe", json.dumps({"hours": closed}))
    for action in ("send", "receive"):
        with pytest.raises(HarnessError, match="outside allowed test hours"):
            tools["websocket"].handler(action=action, message="hello")
    assert len(sent) == 2
    # Closing the connection is always possible.
    assert "closed" in tools["websocket"].handler(action="close")
