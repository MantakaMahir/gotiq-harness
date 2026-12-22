"""Own-loop tools: URL scope, HTTP guardrails, file paging and output bounding."""

from __future__ import annotations

import json

import pytest

from gotiq.bounding import bound_output
from gotiq.errors import HarnessError
from gotiq.service import Harness
from gotiq.tools import (
    _deny_rules,
    _http_request,
    _in_scope,
    _read_file,
    _scope_targets,
    _search_files,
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
        text, max_lines=8, max_bytes=800, saved_to=".gotiq/runs/x/tool-output/tool-001.txt"
    )
    assert "full output saved to .gotiq/runs/x/tool-output/tool-001.txt" in result.text


# ---- scope matching --------------------------------------------------------


def test_scope_matching_blocks_traversal_lookalikes_and_other_origins(http_server):
    allow = [f"{http_server.url}/api"]
    case = {"scope": {"allow": allow}}
    targets = _scope_targets(case)
    assert len(targets) == 1
    base = http_server.url

    assert _in_scope(f"{base}/api", targets)
    assert _in_scope(f"{base}/api/orders?id=1", targets)
    assert _in_scope(f"{base}/api/", targets)

    assert not _in_scope(f"{base}/api2/orders", targets)
    assert not _in_scope(f"{base}/other", targets)
    assert not _in_scope(f"{base}/api/../admin", targets)
    assert not _in_scope(f"{base}/api/%2e%2e/admin", targets)
    assert not _in_scope(f"{base}/api/%2e%2e%2fadmin", targets)
    assert not _in_scope(f"{base}/api/%252e%252e/admin", targets)
    assert not _in_scope(f"{base}/api/orders/../../admin", targets)
    assert not _in_scope(f"{base}/api/./../admin", targets)
    assert not _in_scope(f"{base}/api/..%5cadmin", targets)
    assert not _in_scope(f"{base}/api\\..\\admin", targets)
    assert not _in_scope(f"{base}/api/%00orders", targets)
    assert not _in_scope(f"{base}/api/orders#frag", targets)
    assert not _in_scope(f"{base}/api/..;/admin", targets)
    assert not _in_scope(f"{base}/api/.;/admin", targets)
    assert not _in_scope(f"{base}/admin/users/..%2f..%2fapi", targets)
    assert not _in_scope(f"{base}/api/%25252e%25252e/admin", targets)
    assert not _in_scope(f"{base}/api%2fx", targets)
    assert not _in_scope(f"http://user:pass@{http_server.host}:{http_server.port}/api", targets)
    assert not _in_scope(f"http://localhost:{http_server.port}/api", targets)
    assert not _in_scope(f"https://{http_server.host}:{http_server.port}/api", targets)
    assert not _in_scope(f"http://{http_server.host}:{http_server.port + 1}/api", targets)


def test_scope_deny_rules_override_allow_with_path_boundaries_and_patterns():
    allow = ["http://app.example.test", "https://api.example.test"]
    deny = [
        "http://app.example.test/api/admin",
        "/api/secret",
        "*.example.test/internal",
        "free text out of scope",
        "src/legacy",
    ]
    targets = _scope_targets({"scope": {"allow": allow}})
    denied = _deny_rules({"scope": {"deny": deny}})
    assert len(denied) == 3
    assert _in_scope("http://app.example.test/api/orders", targets, denied)
    assert _in_scope("http://app.example.test/api/admin2", targets, denied)
    assert not _in_scope("http://app.example.test/api/admin", targets, denied)
    assert not _in_scope("http://app.example.test/api/admin/users", targets, denied)
    assert not _in_scope("http://app.example.test/api/%61dmin", targets, denied)
    assert not _in_scope("http://app.example.test/api/secret/x", targets, denied)
    assert not _in_scope("https://api.example.test/internal", targets, denied)
    assert not _in_scope("https://api.example.test/api/secret", targets, denied)
    assert _in_scope("https://api.example.test/apiv2", targets, denied)


def test_scope_matching_normalizes_default_ports():
    targets = _scope_targets(
        {"scope": {"allow": ["https://app.example.test/api", "http://plain.example.test"]}}
    )
    assert _in_scope("https://app.example.test:443/api/items", targets)
    assert _in_scope("https://app.example.test/api/items", targets)
    assert not _in_scope("https://app.example.test:8443/api/items", targets)
    assert _in_scope("http://plain.example.test:80/anything", targets)
    assert _in_scope("http://plain.example.test", targets)


# ---- http_request ----------------------------------------------------------


def test_http_request_scope_budget_headers_and_traffic_log(tmp_path, http_server):
    h = _harness_with_scope(tmp_path, [f"{http_server.url}/api"], {"max_requests": 2})
    out = _http_request(h, url="/api/orders?id=1", headers={"X-Test": "yes"})
    assert out.startswith("HTTP 200")
    assert '"owner": "user-1"' in out
    assert "Requests used: 1/2" in out
    assert "untrusted data" in out
    assert http_server.records[-1]["headers"]["x-test"] == "yes"
    assert http_server.records[-1]["headers"]["user-agent"].startswith("gotiq-harness/")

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

    log_path = tmp_path / ".gotiq" / "evidence" / "http.jsonl"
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
        "Host",
        "Content-Length",
        "Transfer-Encoding",
        "Connection",
        "Proxy-Authorization",
    ):
        with pytest.raises(HarnessError, match="managed by the HTTP client"):
            _http_request(h, url="/api/echo", headers={forbidden: "x"})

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
    with pytest.raises(HarnessError, match="holds secrets"):
        _read_file(tmp_path, "leak.py")

    spill = tmp_path / ".gotiq" / "runs" / "run-1" / "tool-output" / "tool-001.txt"
    spill.parent.mkdir(parents=True)
    spill.write_text("full output text\n", encoding="utf-8")
    assert "full output text" in _read_file(tmp_path, ".gotiq/runs/run-1/tool-output/tool-001.txt")
    with pytest.raises(HarnessError, match="skipped folder"):
        _read_file(tmp_path, ".gotiq/runs/run-1/events.jsonl")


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
    assert "src/app.py" in leaked and "leak.py" not in leaked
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
