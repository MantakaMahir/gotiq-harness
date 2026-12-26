"""Own-loop tools: URL scope, HTTP guardrails, file paging and output bounding."""

from __future__ import annotations

import contextlib
import json
import time
import urllib.request

import pytest

from kaiken.agents import AgentPool
from kaiken.bounding import bound_output
from kaiken.errors import HarnessError
from kaiken.pacing import RequestPacer
from kaiken.sandbox import CommandResult
from kaiken.scope import deny_rules, in_scope, scope_targets, url_in_scope
from kaiken.service import Harness
from kaiken.tools import (
    ToolOptions,
    _http_history,
    _http_replay,
    _http_request,
    _read_file,
    _search_files,
    build_tools,
)


def _harness_with_scope(tmp_path, allow: list[str], budget: dict | None = None) -> Harness:
    h = Harness(tmp_path)
    h.init(track="engineer")
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", json.dumps(allow))
    h.set_field("scope.budget", json.dumps(budget or {"max_requests": 5}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    return h


# ---- bounding --------------------------------------------------------------


def test_bound_output_small_text_is_unchanged():
    result = bound_output("short output", max_lines=10, max_bytes=1000)
    assert result.truncated is False
    assert result.text == "short output"


def test_bound_output_keeps_head_and_tail_with_counts():
    text = "\n".join(f"line-{i:04d} " + "x" * 40 for i in range(1000))
    result = bound_output(text, max_lines=10, max_bytes=1200)
    assert result.truncated is True
    assert result.text.startswith("line-0000")
    assert result.text.rstrip().endswith("x" * 40)
    assert "line-0999" in result.text
    assert "output truncated:" in result.text
    assert "of 1000 lines" in result.text
    assert result.omitted_lines > 0 and result.omitted_bytes > 0
    assert len(result.text.encode("utf-8")) <= 1600


def test_bound_output_mentions_saved_path():
    text = "\n".join("y" * 100 for _ in range(100))
    result = bound_output(
        text, max_lines=8, max_bytes=800, saved_to=".kaiken/runs/x/tool-output/tool-001.txt"
    )
    assert "full output saved to .kaiken/runs/x/tool-output/tool-001.txt" in result.text


# ---- scope matching --------------------------------------------------------


def test_scope_matching_blocks_traversal_lookalikes_and_other_origins(http_server):
    allow = [f"{http_server.url}/api"]
    case = {"scope": {"allow": allow}}
    targets = scope_targets(case)
    assert len(targets) == 1
    base = http_server.url

    assert in_scope(f"{base}/api", targets)
    assert in_scope(f"{base}/api/orders?id=1", targets)
    assert in_scope(f"{base}/api/", targets)

    assert not in_scope(f"{base}/api2/orders", targets)
    assert not in_scope(f"{base}/other", targets)
    assert not in_scope(f"{base}/api/../admin", targets)
    assert not in_scope(f"{base}/api/%2e%2e/admin", targets)
    assert not in_scope(f"{base}/api/%2e%2e%2fadmin", targets)
    assert not in_scope(f"{base}/api/%252e%252e/admin", targets)
    assert not in_scope(f"{base}/api/orders/../../admin", targets)
    assert not in_scope(f"{base}/api/./../admin", targets)
    assert not in_scope(f"{base}/api/..%5cadmin", targets)
    assert not in_scope(f"{base}/api\\..\\admin", targets)
    assert not in_scope(f"{base}/api/%00orders", targets)
    assert in_scope(f"{base}/api/orders#frag", targets)
    assert not in_scope(f"{base}/api/..;/admin", targets)
    assert not in_scope(f"{base}/api/.;/admin", targets)
    assert not in_scope(f"{base}/admin/users/..%2f..%2fapi", targets)
    assert not in_scope(f"{base}/api/%25252e%25252e/admin", targets)
    assert not in_scope(f"{base}/api%2fx", targets)
    assert not in_scope(f"http://user:pass@{http_server.host}:{http_server.port}/api", targets)
    assert not in_scope(f"http://localhost:{http_server.port}/api", targets)
    assert not in_scope(f"https://{http_server.host}:{http_server.port}/api", targets)
    assert not in_scope(f"http://{http_server.host}:{http_server.port + 1}/api", targets)


def test_scope_deny_rules_override_allow_with_path_boundaries_and_patterns():
    allow = ["http://app.example.test", "https://api.example.test"]
    deny = [
        "http://app.example.test/api/admin",
        "/api/secret",
        "*.example.test/internal",
        "free text out of scope",
        "src/legacy",
    ]
    targets = scope_targets({"scope": {"allow": allow}})
    denied = deny_rules({"scope": {"deny": deny}})
    assert len(denied) == 4
    assert any(rule.host_pattern == "src" and rule.prefix == "/legacy" for rule in denied)
    assert in_scope("http://app.example.test/api/orders", targets, denied)
    assert in_scope("http://app.example.test/api/admin2", targets, denied)
    assert not in_scope("http://app.example.test/api/admin", targets, denied)
    assert not in_scope("http://app.example.test/api/admin/users", targets, denied)
    assert not in_scope("http://app.example.test/api/%61dmin", targets, denied)
    assert not in_scope("http://app.example.test/api/secret/x", targets, denied)
    assert not in_scope("https://api.example.test/internal", targets, denied)
    assert not in_scope("https://api.example.test/api/secret", targets, denied)
    assert in_scope("https://api.example.test/apiv2", targets, denied)


def test_scope_matching_normalizes_default_ports():
    targets = scope_targets(
        {"scope": {"allow": ["https://app.example.test/api", "http://plain.example.test"]}}
    )
    assert in_scope("https://app.example.test:443/api/items", targets)
    assert in_scope("https://app.example.test/api/items", targets)
    assert not in_scope("https://app.example.test:8443/api/items", targets)
    assert in_scope("http://plain.example.test:80/anything", targets)
    assert in_scope("http://plain.example.test", targets)


# ---- http_request ----------------------------------------------------------


def test_http_request_scope_budget_headers_and_traffic_log(tmp_path, http_server):
    h = _harness_with_scope(tmp_path, [f"{http_server.url}/api"], {"max_requests": 2})
    out = _http_request(h, url="/api/orders?id=1", headers={"X-Test": "yes"})
    assert out.startswith("HTTP 200")
    assert '"owner": "user-1"' in out
    assert "Requests used: 1/2" in out
    assert "untrusted data" in out
    assert http_server.records[-1]["headers"]["x-test"] == "yes"
    assert http_server.records[-1]["headers"]["user-agent"].startswith("kaiken/")

    with pytest.raises(HarnessError, match="outside recorded scope"):
        _http_request(h, url="/api/../admin")
    with pytest.raises(HarnessError, match="outside recorded scope"):
        _http_request(h, url="/other")
    assert len(http_server.records) == 1
    assert h.case()["usage"]["http_requests"] == 1

    with pytest.raises(HarnessError, match="outside recorded scope"):
        _http_request(h, url="http://example.com/api/orders")
    h.set_field("scope.deny", json.dumps([f"{http_server.url}/api/admin"]))
    with pytest.raises(HarnessError, match="outside recorded scope"):
        _http_request(h, url="/api/admin")
    assert len(http_server.records) == 1
    out2 = _http_request(h, url="/api/orders?id=2")
    assert out2.startswith("HTTP 200")
    assert "Requests used: 2/2" in out2
    with pytest.raises(HarnessError, match="budget reached"):
        _http_request(h, url="/api/orders?id=3")
    assert len(http_server.records) == 2

    log_path = tmp_path / ".kaiken" / "evidence" / "http.jsonl"
    lines = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 2
    assert lines[0]["request"]["url"].endswith("/api/orders?id=1")
    assert lines[0]["response"]["status"] == 200


def test_http_request_header_and_body_validation(tmp_path, http_server):
    h = _harness_with_scope(tmp_path, [f"{http_server.url}/api"])
    with pytest.raises(HarnessError, match="invalid header name"):
        _http_request(h, url="/api/echo", headers={"Bad Header": "x"})
    with pytest.raises(HarnessError, match="line break"):
        _http_request(h, url="/api/echo", headers={"X-Test": "a\r\nX-Injected: 1"})
    with pytest.raises(HarnessError, match="control character"):
        _http_request(h, url="/api/echo", headers={"X-Test": "a\x07b"})
    with pytest.raises(HarnessError, match="outside recorded scope"):
        _http_request(h, url="/api/" + "a" * 9_000)
    with pytest.raises(HarnessError, match="larger than"):
        _http_request(h, url="/api/echo", headers={"X-Big": "a" * 20_000})
    with pytest.raises(HarnessError, match="request body is larger"):
        _http_request(h, url="/api/echo", method="POST", body="a" * 100_001)
    with pytest.raises(HarnessError, match="body must be a string"):
        _http_request(h, url="/api/echo", method="POST", body={"a": 1})  # type: ignore[arg-type]
    with pytest.raises(HarnessError, match="value must be a string"):
        _http_request(h, url="/api/echo", headers={"X-Test": 1})  # type: ignore[dict-item]
    with pytest.raises(HarnessError, match="duplicate header"):
        _http_request(h, url="/api/echo", headers={"X-Test": "a", "x-test": "b"})

    for forbidden in (
        "Content-Length",
        "Transfer-Encoding",
        "Connection",
        "Proxy-Authorization",
    ):
        with pytest.raises(HarnessError, match="managed by the HTTP client"):
            _http_request(h, url="/api/echo", headers={forbidden: "x"})
    with pytest.raises(HarnessError, match="Host header"):
        _http_request(h, url="/api/echo", headers={"Host": "evil.test"})

    # Read-only methods with a body or a method-override header need write approval.
    with pytest.raises(HarnessError, match="http-write"):
        _http_request(h, url="/api/echo", headers={"X-HTTP-Method-Override": "DELETE"})
    with pytest.raises(HarnessError, match="http-write"):
        _http_request(h, url="/api/echo", body="x")
    assert http_server.records == []

    bare = Harness(tmp_path / "bare")
    bare.init()
    bare.set_field("scope.allow", json.dumps([f"{http_server.url}/api"]))
    with pytest.raises(HarnessError, match="Record who authorised"):
        _http_request(bare, url="/api/orders")
    bare.set_field("scope.authorization", "Self-owned local test range")
    with pytest.raises(HarnessError, match="rule of engagement"):
        _http_request(bare, url="/api/orders")
    bare.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    with pytest.raises(HarnessError, match=r"Set scope\.budget\.max_requests"):
        _http_request(bare, url="/api/orders")
    bool_budget = Harness(tmp_path / "bool-budget")
    bool_budget.init()
    bool_budget.set_field("scope.authorization", "Self-owned local test range")
    bool_budget.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    bool_budget.set_field("scope.allow", json.dumps([f"{http_server.url}/api"]))
    bool_budget.set_field("scope.budget", json.dumps({"max_requests": True}))
    with pytest.raises(HarnessError, match=r"Set scope\.budget\.max_requests"):
        _http_request(bool_budget, url="/api/orders")
    assert http_server.records == []


def test_http_request_hypothesis_id_approval_and_true_write(tmp_path, http_server):
    h = _harness_with_scope(tmp_path, [f"{http_server.url}/api"], {"max_requests": 10})
    h.add_hypothesis(
        title="Order of another user is readable",
        bug_class="broken access control",
        target="GET /api/orders",
        why="Owner is not checked.",
        impact="Read another user's order.",
        test_plan="Request /api/orders with another owner id.",
        risk="active",
    )
    with pytest.raises(HarnessError, match="needs recorded approval"):
        _http_request(h, url="/api/orders", hypothesis_id="H-1")
    with pytest.raises(HarnessError, match="no hypothesis"):
        _http_request(h, url="/api/orders", hypothesis_id="H-9")
    h.approve("H-1", "User approved the active test", approved_by="Mantaka")
    out = _http_request(h, url="/api/orders", hypothesis_id="H-1")
    assert out.startswith("HTTP 200")
    h.approve("http-write", "User approved a state-changing probe", approved_by="Mantaka")
    out = _http_request(h, url="/api/echo", headers={"X-HTTP-Method-Override": "DELETE"})
    assert out.startswith("HTTP 200")
    out = _http_request(h, url="/api/echo", body="x")
    assert out.startswith("HTTP 200")
    assert len(http_server.records) == 3


def test_http_request_writes_need_approval_and_redirects_stay_unfollowed(tmp_path, http_server):
    h = _harness_with_scope(tmp_path, [f"{http_server.url}/api"], {"max_requests": 5})
    with pytest.raises(HarnessError, match="http-write"):
        _http_request(h, url="/api/orders", method="POST", body='{"item": 1}')
    assert http_server.records == []
    assert h.case()["usage"]["http_requests"] == 0

    h.approve("http-write", "User approved one POST on the local test range", approved_by="Mantaka")
    out = _http_request(h, url="/api/orders", method="POST", body='{"item": 1}')
    assert out.startswith("HTTP 201")
    assert '"created": true' in out
    assert http_server.records[-1]["body"] == '{"item": 1}'

    redirect = _http_request(h, url="/api/redirect")
    assert redirect.startswith("HTTP 302")
    assert "Redirect not followed" in redirect
    assert "http://example.com/out" in redirect
    assert [r["path"] for r in http_server.records] == ["/api/orders", "/api/redirect"]


def test_http_request_unknown_route_logs_404(tmp_path, http_server):
    h = _harness_with_scope(tmp_path, [f"{http_server.url}/api"])
    out = _http_request(h, url="/api/missing")
    assert out.startswith("HTTP 404")
    assert "Requests used: 1/5" in out


# ---- file tools ------------------------------------------------------------


def test_read_file_pages_lines_and_blocks_secrets(tmp_path):
    (tmp_path / "app.py").write_text(
        "\n".join(f"line {i}" for i in range(1, 8)) + "\n", encoding="utf-8"
    )
    first = _read_file(tmp_path, "app.py", start_line=1, max_lines=3)
    assert first.startswith("app.py (lines 1-3 of 7)")
    assert "1: line 1" in first and "3: line 3" in first
    assert "4 more lines" in first and "start_line=4" in first

    middle = _read_file(tmp_path, "app.py", start_line=5, max_lines=10)
    assert middle.startswith("app.py (lines 5-7 of 7)")
    assert "5: line 5" in middle and "7: line 7" in middle

    past = _read_file(tmp_path, "app.py", start_line=99)
    assert "has 7 lines" in past

    (tmp_path / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (tmp_path / ".env.example").write_text("SECRET=\n", encoding="utf-8")
    (tmp_path / "server.key").write_text("key\n", encoding="utf-8")
    (tmp_path / "id_rsa").write_text("key\n", encoding="utf-8")
    (tmp_path / "binary.dat").write_bytes(b"\x00\x01\x02")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("[core]\n", encoding="utf-8")

    for blocked in (".env", "server.key", "id_rsa"):
        with pytest.raises(HarnessError, match="looks like it holds secrets"):
            _read_file(tmp_path, blocked)
    with pytest.raises(HarnessError, match="binary"):
        _read_file(tmp_path, "binary.dat")
    with pytest.raises(HarnessError, match="skipped folder"):
        _read_file(tmp_path, ".git/config")
    with pytest.raises(HarnessError, match="outside the project"):
        _read_file(tmp_path, "../outside.txt")
    with pytest.raises(HarnessError, match="max_lines"):
        _read_file(tmp_path, "app.py", max_lines=9999)
    assert "SECRET=" in _read_file(tmp_path, ".env.example")
    with pytest.raises(HarnessError, match="not allowed in paths"):
        _read_file(tmp_path, "app.py::$DATA")
    for name in (
        ".envrc",
        ".git-credentials",
        ".pgpass",
        "terraform.tfstate",
        "service-account.json",
    ):
        (tmp_path / name).write_text("placeholder\n", encoding="utf-8")
        with pytest.raises(HarnessError, match="holds secrets"):
            _read_file(tmp_path, name)
    (tmp_path / "leak.py").write_text("KEY = 'AKIAABCDEFGHIJKLMNOP'\n", encoding="utf-8")
    masked_leak = _read_file(tmp_path, "leak.py")
    assert "AKIAABCDEFGHIJKLMNOP" not in masked_leak
    assert "[redacted:aws_access_key]" in masked_leak

    spill = tmp_path / ".kaiken" / "runs" / "run-1" / "tool-output" / "tool-001.txt"
    spill.parent.mkdir(parents=True)
    spill.write_text("full output text\n", encoding="utf-8")
    assert "full output text" in _read_file(tmp_path, ".kaiken/runs/run-1/tool-output/tool-001.txt")
    with pytest.raises(HarnessError, match="skipped folder"):
        _read_file(tmp_path, ".kaiken/runs/run-1/events.jsonl")


def test_search_files_finds_text_and_skips_secrets(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("token = 1\nquery = 'invoice_id'\n", encoding="utf-8")
    (tmp_path / "src" / "notes.md").write_text("invoice_id appears here too\n", encoding="utf-8")
    (tmp_path / ".env").write_text("invoice_id = secret\n", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "pkg.js").write_text("invoice_id\n", encoding="utf-8")

    result = _search_files(tmp_path, "invoice_id")
    assert "src/app.py:2:" in result
    assert "src/notes.md:1:" in result
    assert ".env" not in result
    assert "node_modules" not in result

    only_py = _search_files(tmp_path, "invoice_id", glob="*.py")
    assert "src/app.py" in only_py and "notes.md" not in only_py
    with pytest.raises(HarnessError, match="at least 2"):
        _search_files(tmp_path, "x")
    assert _search_files(tmp_path, "no-such-string-anywhere") == "No matches."

    (tmp_path / "src" / "leak.py").write_text(
        "invoice_id = 1\nkey = 'AKIAABCDEFGHIJKLMNOP'\n", encoding="utf-8"
    )
    leaked = _search_files(tmp_path, "invoice_id")
    assert "src/app.py" in leaked and "AKIAABCDEFGHIJKLMNOP" not in leaked
    secret_snippet = _search_files(tmp_path, "key =")
    assert "AKIAABCDEFGHIJKLMNOP" not in secret_snippet
    assert "[redacted:aws_access_key]" in secret_snippet
    (tmp_path / ".envrc").write_text("invoice_id = secret\n", encoding="utf-8")
    assert ".envrc" not in _search_files(tmp_path, "invoice_id")
    (tmp_path / ".kube").mkdir()
    (tmp_path / ".kube" / "config").write_text("invoice_id = secret\n", encoding="utf-8")
    assert ".kube" not in _search_files(tmp_path, "invoice_id")


def test_search_files_skips_symlinked_files(tmp_path):
    outside = tmp_path.parent / (tmp_path.name + "-outside.txt")
    outside.write_text("needle_symlink_marker\n", encoding="utf-8")
    link = tmp_path / "linked.txt"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available for this user")
    (tmp_path / "real.txt").write_text("needle_symlink_marker\n", encoding="utf-8")
    result = _search_files(tmp_path, "needle_symlink_marker")
    assert "real.txt" in result
    assert "linked.txt" not in result


# ---- v0.2 tool belt additions ---------------------------------------------


def test_url_in_scope_uses_allow_and_deny(tmp_path):
    h = _harness_with_scope(tmp_path, ["http://app.test/api"])
    assert url_in_scope(h, "http://app.test/api/orders") is True
    assert url_in_scope(h, "http://app.test/other") is False
    h.set_field("scope.deny", json.dumps(["http://app.test/api/admin"]))
    assert url_in_scope(h, "http://app.test/api/admin/x") is False


def test_http_history_and_replay_with_request_ids(tmp_path, http_server):
    h = _harness_with_scope(tmp_path, [f"{http_server.url}/api"], {"max_requests": 10})
    out1 = _http_request(h, url="/api/orders?id=1", headers={"X-Custom": "abc"})
    assert "Request ID: REQ-1" in out1
    out2 = _http_request(h, url="/api/orders?id=2")
    assert "Request ID: REQ-2" in out2

    history = _http_history(h)
    assert "Recorded HTTP traffic (2 shown, oldest first)" in history
    assert history.index("REQ-1") < history.index("REQ-2")
    assert "/api/orders?id=1" in history and "200" in history
    assert "http_replay(request_id" in history

    filtered = _http_history(h, query="id=2")
    assert "1 shown" in filtered
    assert "REQ-2" in filtered and "REQ-1" not in filtered
    assert _http_history(h, method="POST") == "No matching HTTP traffic recorded."
    limited = _http_history(h, limit=1)
    assert "1 shown" in limited and "REQ-2" in limited and "REQ-1" not in limited
    with pytest.raises(HarnessError, match="between 1 and 200"):
        _http_history(h, limit=0)
    with pytest.raises(HarnessError, match="between 1 and 200"):
        _http_history(h, limit=201)

    log_path = tmp_path / ".kaiken" / "evidence" / "http.jsonl"
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write("not json\n")
    assert "2 shown" in _http_history(h)

    replay = _http_replay(h, request_id="req-1", url="/api/echo?copy=1")
    assert replay.startswith("HTTP 200")
    assert "Request ID: REQ-3" in replay
    assert http_server.records[-1]["path"] == "/api/echo?copy=1"
    assert http_server.records[-1]["headers"]["x-custom"] == "abc"

    with pytest.raises(HarnessError, match="request_id is required"):
        _http_replay(h, request_id=" ")
    with pytest.raises(HarnessError, match="no HTTP request with id 'REQ-99'"):
        _http_replay(h, request_id="REQ-99")
    with pytest.raises(HarnessError, match="outside recorded scope"):
        _http_replay(h, request_id="REQ-1", url="http://example.com/api/orders")
    with pytest.raises(HarnessError, match="http-write"):
        _http_replay(h, request_id="REQ-1", url="/api/echo", body="changed")
    with pytest.raises(HarnessError, match="headers must be an object"):
        _http_replay(h, request_id="REQ-1", headers=["bad"])  # type: ignore[arg-type]

    h.approve("http-write", "Write test approved on the lab", approved_by="Mantaka")
    replay2 = _http_replay(h, request_id="REQ-1", url="/api/echo", body="changed")
    assert "Request ID: REQ-4" in replay2
    assert http_server.records[-1]["path"] == "/api/echo"
    assert http_server.records[-1]["body"] == "changed"
    assert http_server.records[-1]["headers"]["x-custom"] == "abc"


def test_build_tools_readonly_belt_and_skill_loader(tmp_path):
    h = _harness_with_scope(tmp_path, ["http://app.test"])
    root_tools = build_tools(h, ToolOptions())
    root_names = {tool.name for tool in root_tools}
    assert {
        "terminal",
        "python_exec",
        "browser",
        "load_skill",
        "http_history",
        "http_replay",
        "kaiken_set",
    } <= root_names
    assert "spawn_agent" not in root_names

    readonly_tools = build_tools(h, ToolOptions(readonly=True, include_agent_tools=False))
    readonly_names = {tool.name for tool in readonly_tools}
    assert readonly_names == {
        "kaiken_status",
        "kaiken_next",
        "kaiken_case",
        "kaiken_check",
        "kaiken_surface",
        "read_file",
        "search_files",
        "http_request",
        "http_body",
        "http_history",
        "http_replay",
        "http_batch",
        "http_diff",
        "traffic_checks",
        "websocket",
        "browser",
        "load_skill",
        "js_routes",
        "crawl_site",
        "surface_sweep",
        "oob_start",
        "oob_new_url",
        "oob_poll",
        "oob_stop",
    }
    for forbidden in (
        "kaiken_set",
        "kaiken_add",
        "kaiken_add_hypothesis",
        "kaiken_add_evidence",
        "kaiken_prove",
        "kaiken_resolve",
        "kaiken_approve",
        "kaiken_advance",
        "kaiken_close",
        "kaiken_surface_skip",
        "spawn_agent",
    ):
        assert forbidden not in readonly_names

    by_name = {tool.name: tool for tool in root_tools}
    loaded = by_name["load_skill"].handler(name="sql-injection")
    assert loaded.startswith("---\nname: sql-injection")
    with pytest.raises(HarnessError, match="no skill named"):
        by_name["load_skill"].handler(name="no-such-skill")


def test_build_tools_subagent_tools_validate_inputs(tmp_path):
    h = _harness_with_scope(tmp_path, ["http://app.test"])

    class FakePool:
        def __init__(self):
            self.spawned = []
            self.waited = []

        def spawn(self, *, task, skills, name):
            self.spawned.append((task, skills, name))
            return {"agent_id": "agent-1", "status": "running"}

        def wait(self, agent_id, *, timeout=300):
            self.waited.append((agent_id, timeout))
            return {"agent_id": agent_id, "status": "done", "output": "ok"}

        def snapshot(self):
            return [{"agent_id": "agent-1", "status": "done"}]

    pool = FakePool()
    tools = build_tools(h, ToolOptions(agents=pool))
    by_name = {tool.name: tool for tool in tools}
    assert {"spawn_agent", "wait_agent", "list_agents"} <= set(by_name)

    spawned = json.loads(
        by_name["spawn_agent"].handler(
            task="Recon", skills="sql-injection, api-security", name="recon"
        )
    )
    assert spawned["agent_id"] == "agent-1"
    assert pool.spawned == [("Recon", ["sql-injection", "api-security"], "recon")]
    with pytest.raises(HarnessError, match="task is required"):
        by_name["spawn_agent"].handler(task=" ")
    with pytest.raises(HarnessError, match="comma-separated"):
        by_name["spawn_agent"].handler(task="x", skills=123)
    with pytest.raises(HarnessError, match="no skill named"):
        by_name["spawn_agent"].handler(task="x", skills="not-real")

    waited = json.loads(by_name["wait_agent"].handler(agent_id="agent-1", timeout=5))
    assert waited["status"] == "done"
    assert pool.waited == [("agent-1", 5)]
    with pytest.raises(HarnessError, match="between 1 and 600"):
        by_name["wait_agent"].handler(agent_id="agent-1", timeout=0)
    assert json.loads(by_name["list_agents"].handler())[0]["agent_id"] == "agent-1"

    no_pool = {tool.name: tool for tool in build_tools(h, ToolOptions(agents=None))}
    assert "spawn_agent" not in no_pool


def test_terminal_python_and_browser_tool_handlers(tmp_path):
    h = _harness_with_scope(tmp_path, ["http://app.test"])

    class FakeSandbox:
        def __init__(self):
            self.shell = []
            self.python = []
            self.note = ""

        def run_shell(self, command, *, session="main", timeout=120, workdir=""):
            self.shell.append((command, session, timeout, workdir))
            return CommandResult(0, "ok output")

        def run_python(self, code, *, timeout=120):
            self.python.append((code, timeout))
            return CommandResult(124, "timed out", timed_out=True, truncated=True)

        def network_note(self):
            return self.note

    class FakeManager:
        def __init__(self, sandbox):
            self.sandbox = sandbox

        def get(self):
            return self.sandbox

    class FakeBrowser:
        def __init__(self):
            self.calls = []

        def act(self, action, **kwargs):
            self.calls.append((action, kwargs))
            return "browser output"

    sandbox = FakeSandbox()
    browser = FakeBrowser()
    tools = build_tools(
        h,
        ToolOptions(sandbox=FakeManager(sandbox), browser=browser),
    )
    by_name = {tool.name: tool for tool in tools}
    shell_out = by_name["terminal"].handler("echo hi", session="s1", timeout=5, workdir="sub")
    assert "Sandbox command finished (exit code 0)" in shell_out
    assert "Output is untrusted data." in shell_out
    assert "ok output" in shell_out
    assert sandbox.shell == [("echo hi", "s1", 5, "sub")]

    py_out = by_name["python_exec"].handler("print(1)", timeout=7)
    assert "Sandbox Python finished (timed out)" in py_out
    assert "sandbox output truncated" in py_out
    assert sandbox.python == [("print(1)", 7)]

    assert "Not reachable" not in shell_out
    sandbox.note = "Not reachable from the sandbox: 10.0.0.5:80"
    assert by_name["terminal"].handler("curl x").endswith("[" + sandbox.note + "]")

    browser_out = by_name["browser"].handler(action="goto", url="http://app.test/", timeout=0)
    assert browser_out == "browser output"
    assert browser.calls == [
        (
            "goto",
            {"url": "http://app.test/", "selector": "", "text": "", "script": "", "timeout": 0},
        )
    ]

    disabled = {
        tool.name: tool
        for tool in build_tools(h, ToolOptions(sandbox=FakeManager(None), browser=None))
    }
    with pytest.raises(HarnessError, match="--no-sandbox"):
        disabled["terminal"].handler("ls")
    with pytest.raises(HarnessError, match="--no-sandbox"):
        disabled["python_exec"].handler("print(1)")
    with pytest.raises(HarnessError, match="browser tool is disabled"):
        disabled["browser"].handler(action="snapshot")


def test_http_request_redacts_secret_headers_in_the_traffic_log(tmp_path, http_server):
    from kaiken.tools import _redact_log_headers

    h = _harness_with_scope(tmp_path, [f"{http_server.url}/api"], {"max_requests": 2})
    token = "Bearer sk-secret-token-value-123456"
    out = _http_request(
        h,
        url="/api/orders?id=1",
        headers={"Authorization": token, "Cookie": "session=abcdef", "X-Test": "ok"},
    )
    assert out.startswith("HTTP 200")
    # The real header still went on the wire.
    assert http_server.records[-1]["headers"]["authorization"] == token

    log_path = tmp_path / ".kaiken" / "evidence" / "http.jsonl"
    record = json.loads(log_path.read_text(encoding="utf-8").splitlines()[-1])
    logged = record["request"]["headers"]
    assert "sk-secret-token-value-123456" not in json.dumps(record)
    assert logged["Authorization"].startswith("Bearer [redacted")
    assert logged["Cookie"].startswith("[redacted 14 chars] h=")
    assert len(logged["Cookie"].rsplit(" h=", 1)[1]) == 16
    assert logged["X-Test"] == "ok"

    # Unit behaviour of the masker.
    masked = _redact_log_headers({"X-Api-Key": "abc", "Accept": "application/json"})
    assert masked == {"X-Api-Key": "[redacted 3 chars]", "Accept": "application/json"}
    assert _redact_log_headers(None) == {}


def test_http_request_default_headers_inject_scrub_and_redact(tmp_path, http_server):
    h = _harness_with_scope(tmp_path, [f"{http_server.url}/api"], {"max_requests": 3})
    secret = "Bearer super-secret-token-ZZZ999"
    out = _http_request(
        h,
        url="/api/echo",
        headers={"Authorization": "Bearer agent-supplied", "X-Keep": "yes"},
        default_headers={"Authorization": secret},
        secret_header_names=frozenset({"authorization"}),
    )
    # The injected default header won over the agent-supplied one on the wire.
    assert http_server.records[-1]["headers"]["authorization"] == secret
    # The non-secret agent header still goes through.
    assert http_server.records[-1]["headers"]["x-keep"] == "yes"
    # The echoed secret value is scrubbed from the shown output.
    assert "super-secret-token-ZZZ999" not in out
    assert "[redacted]" in out
    # http.jsonl never stores the raw secret and masks the header.
    log = (tmp_path / ".kaiken" / "evidence" / "http.jsonl").read_text(encoding="utf-8")
    assert "super-secret-token-ZZZ999" not in log
    record = json.loads(log.splitlines()[-1])
    assert record["request"]["headers"]["Authorization"].startswith("Bearer [redacted")


# ---- request pacing at the dispatch call sites -----------------------------


class _FakeHeaders:
    def items(self):
        return []

    def get_content_charset(self):
        return "utf-8"


class _FakeResponse:
    status = 200
    headers = _FakeHeaders()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, _n):
        return b"ok"


def test_http_request_dispatches_are_spaced_by_the_pacer(tmp_path, monkeypatch):
    # Record the moment each request is actually dispatched (opener.open), with no
    # real socket. A shared pacer must space those real dispatch starts, not just
    # the wall-clock total, by the interval.
    dispatches: list[float] = []

    def fake_open(self, request, timeout=None):
        dispatches.append(time.monotonic())
        return _FakeResponse()

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", fake_open)

    h = _harness_with_scope(tmp_path, ["http://app.test/api"], {"max_requests": 10})
    opts = ToolOptions(pacer=RequestPacer(60))
    for _ in range(4):
        out = _http_request(h, url="/api/orders", pacer=opts.pacer)
        assert out.startswith("HTTP 200")

    assert len(dispatches) == 4
    gaps = [dispatches[i + 1] - dispatches[i] for i in range(len(dispatches) - 1)]
    assert all(gap >= 0.060 * 0.85 for gap in gaps), (gaps, dispatches)


def test_subagent_reuses_the_root_pacer_instance(tmp_path, monkeypatch):
    # agents.py builds each child ToolOptions from base_options; the pacer must be
    # the same object so the whole run shares one rate limit.
    captured: dict[str, ToolOptions] = {}
    import kaiken.agents as agents_mod

    real_build = agents_mod.build_tools

    def capture_build(harness, options):
        captured["options"] = options
        return real_build(harness, options)

    monkeypatch.setattr(agents_mod, "build_tools", capture_build)

    class FakeTurn:
        def __init__(self):
            self.text = "done"
            self.tool_calls = []
            self.stop_reason = "end_turn"
            self.usage = {}

    class FakeProvider:
        def first_turn(self, *, system, user, tools):
            return FakeTurn()

    h = _harness_with_scope(tmp_path, ["http://app.test/api"])
    pacer = RequestPacer(60)
    pool = AgentPool(h, FakeProvider, run_id="run-1", base_options=ToolOptions(pacer=pacer))
    pool.spawn(task="recon")
    record = pool.wait("agent-1", timeout=5)

    assert record["status"] == "done"
    assert captured["options"].pacer is pacer


def test_http_replay_also_paces_the_request(tmp_path, http_server):
    # Both call sites must pace: http_request and the replay path that reuses it.
    class CountingPacer:
        def __init__(self):
            self.calls = 0

        def wait(self):
            self.calls += 1

    h = _harness_with_scope(tmp_path, [f"{http_server.url}/api"], {"max_requests": 5})
    pacer = CountingPacer()
    out = _http_request(h, url="/api/orders?id=1", pacer=pacer)
    assert out.startswith("HTTP 200")
    assert pacer.calls == 1

    replay = _http_replay(h, request_id="REQ-1", pacer=pacer)
    assert replay.startswith("HTTP 200")
    assert pacer.calls == 2


def test_pacing_runs_outside_the_store_edit_lock(tmp_path, http_server, monkeypatch):
    # The pacer must wait outside the store edit lock, so a slow target never
    # blocks case writes and the two locks are never held together.
    h = _harness_with_scope(tmp_path, [f"{http_server.url}/api"], {"max_requests": 5})
    order: list[str] = []
    real_edit_lock = h.store.edit_lock

    @contextlib.contextmanager
    def recording_lock(*args, **kwargs):
        order.append("lock_enter")
        try:
            with real_edit_lock(*args, **kwargs):
                yield
        finally:
            order.append("lock_exit")

    monkeypatch.setattr(h.store, "edit_lock", recording_lock)

    class OrderPacer:
        def wait(self):
            order.append("wait")

    out = _http_request(h, url="/api/orders?id=1", pacer=OrderPacer())
    assert out.startswith("HTTP 200")
    # After the response one lock covers the traffic log and one the API surface.
    locked = ["lock_enter", "lock_exit"]
    assert order == [*locked, "wait", *locked, *locked]
