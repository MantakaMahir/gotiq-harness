"""Phase 6.6 and 6.7: proof scripts run twice, retest by running saved proof."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from kaiken import gates, proof, traffic
from kaiken import range as range_module
from kaiken import sandbox as sandbox_module
from kaiken.cli import main as cli_main
from kaiken.errors import HarnessError
from kaiken.service import Harness
from kaiken.store import read_jsonl
from kaiken.tools import ToolOptions, _http_request, build_tools


def _case(tmp_path: Path, allow: list[str], *, budget: int = 30) -> Harness:
    h = Harness(tmp_path)
    h.init(name="Proof case")
    h.set_field("scope.authorization", "Self-owned test target")
    h.set_field("scope.allow", json.dumps(allow))
    h.set_field("scope.budget", json.dumps({"max_requests": budget}))
    h.set_field("scope.rules", json.dumps(["read-only checks"]))
    return h


def _proof_evidence(h: Harness) -> list[dict]:
    return [e for e in h.case().get("evidence", []) if e.get("kind", "").startswith("engine_proof")]


def _raw_case(h: Harness) -> str:
    return h.store.case_path(h.case()["id"]).read_text(encoding="utf-8")


def _raw_traffic(h: Harness) -> str:
    path = h.store.evidence_path()
    return path.read_text(encoding="utf-8") if path.is_file() else ""


class LocalScriptSandbox:
    """Runs a proof script in a host Python subprocess against loopback only.

    It mirrors the real sandbox protocol by passing env vars and logging the
    requests the local target actually received as via=shell traffic.
    """

    def __init__(self, harness: Harness, server, *, records_attr: str = "records") -> None:
        self.harness = harness
        self.server = server
        self.records_source = getattr(server, records_attr)
        self.calls: list[dict[str, str]] = []
        self.run_python_available = True

    def run_python(self, code: str, *, timeout: int = 120, env: dict[str, str] | None = None):
        env_map = dict(env or {})
        self.calls.append(env_map)
        before = len(self.records_source)
        proc = subprocess.run(
            [sys.executable, "-"],
            input=code,
            text=True,
            capture_output=True,
            timeout=timeout,
            env={**os.environ, **env_map},
        )
        new_records = self.records_source[before:]
        for record in new_records:
            headers = record.get("headers") or {}
            traffic.record_shell_event(
                self.harness,
                {
                    "host": "127.0.0.1",
                    "port": self.server.port,
                    "method": str(record.get("method", "GET")),
                    "url": f"http://127.0.0.1:{self.server.port}{record.get('path', '/')}",
                    "headers": headers,
                    "status": int(record.get("status", 200)),
                },
            )
        output = (proc.stdout or "") + (proc.stderr or "")
        return SimpleNamespace(
            exit_code=proc.returncode, output=output, timed_out=False, truncated=False
        )


def _orders_script(
    base_url: str,
    *,
    crash_control: bool = False,
    always_print: bool = False,
    no_attack_request: bool = False,
    same_request: bool = False,
) -> str:
    return f"""import json
import os
import sys
import urllib.request

BASE = {base_url!r}
MARKER = os.environ["KAIKEN_MARKER"]
MODE = os.environ.get("KAIKEN_MODE", "attack")
if {crash_control!r} and MODE == "control":
    sys.exit(7)
if {always_print!r}:
    print(MARKER)
    sys.exit(0)
if MODE == "attack" and {no_attack_request!r}:
    print(MARKER)
    sys.exit(0)
if {same_request!r}:
    path = "/api/orders?id=1"
else:
    path = "/api/orders?id=1" if MODE in ("control", "normal") else "/api/orders?id=2"
try:
    with urllib.request.urlopen(BASE + path, timeout=5) as resp:
        status = resp.status
        data = json.loads(resp.read().decode("utf-8"))
except Exception as exc:
    print("request failed: " + str(exc), file=sys.stderr)
    sys.exit(4)
if {same_request!r}:
    if MODE == "attack":
        print(MARKER)
    sys.exit(0)
if MODE == "attack" and status == 200 and data.get("owner") == "user-2":
    print(MARKER)
"""


def _range_script(base_url: str) -> str:
    return f"""import os
import urllib.error
import urllib.request

BASE = {base_url!r}
MARKER = os.environ.get("KAIKEN_MARKER", "")
MODE = os.environ.get("KAIKEN_MODE", "attack")
VARIANT = os.environ.get("KAIKEN_VARIANT", "old")
PAYLOADS = {{
    "old": "http://127.0.0.1/internal/secret",
    "v1": "http://localhost/internal/secret",
    "v2": "http://127.0.0.1/internal/secret/",
}}
if MODE == "normal":
    url = BASE + "/"
else:
    target = PAYLOADS.get(VARIANT, PAYLOADS["old"])
    if MODE == "control":
        target = "http://127.0.0.1/api/orders/1"
    url = BASE + "/fetch?url=" + target
try:
    with urllib.request.urlopen(url, timeout=5) as resp:
        status = resp.status
        body = resp.read().decode("utf-8")
except urllib.error.HTTPError as exc:
    status = exc.code
    body = exc.read().decode("utf-8")
if MODE == "attack" and status == 200 and "FAKE-INTERNAL-SECRET" in body:
    print(MARKER)
"""


class FakeManager:
    def __init__(self, sandbox) -> None:
        self.sandbox = sandbox

    def get(self):
        return self.sandbox


# ---- box 6.6: saved proof scripts -----------------------------------------


def test_proof_script_is_stored_bounded_retrievable_and_reserved(tmp_path):
    h = _case(tmp_path, ["http://127.0.0.1:9"])
    script = "print('hello')\n"
    out = h.save_proof_script(script, name="orders-proof")
    assert "P-1" in out
    info = h.get_proof_script("P-1")
    assert info["id"] == "P-1"
    assert info["name"] == "orders-proof"
    assert info["script"] == script
    assert info["sha256"] == hashlib.sha256(script.encode("utf-8")).hexdigest()
    files = list((h.store.state_dir / "proofs").glob("*.py"))
    assert len(files) == 1 and files[0].read_text(encoding="utf-8") == script
    assert "print('hello')" not in _raw_case(h)
    listed = h.list_proof_scripts()
    assert len(listed) == 1 and listed[0]["id"] == "P-1"

    with pytest.raises(HarnessError, match="managed by the harness"):
        h.set_field("proofs", "[]")
    with pytest.raises(HarnessError, match="managed by the harness"):
        h.add_item("proofs", {"id": "P-9"})
    with pytest.raises(HarnessError, match="managed by the harness"):
        h.set_field("proofs", json.dumps([{"id": "P-9"}]))
    with pytest.raises(HarnessError, match="required"):
        h.save_proof_script("   ")
    too_big = "x" * (64 * 1024 + 1)
    with pytest.raises(HarnessError, match="64"):
        h.save_proof_script(too_big)
    with pytest.raises(HarnessError, match="P-404"):
        h.get_proof_script("P-404")
    with pytest.raises(HarnessError, match="name"):
        h.save_proof_script("print(1)\n", name="bad name/../../x")


def test_missing_proof_id_points_to_kaiken_proof_list(tmp_path):
    h = _case(tmp_path, ["http://127.0.0.1:9"])
    h.save_proof_script("print('hello')\n", name="orders-proof")
    with pytest.raises(HarnessError) as exc:
        h.get_proof_script("P-404")
    message = str(exc.value)
    assert "kaiken proof list" in message
    # The old "proof script list" wording must never come back.
    assert "proof script list" not in message


def test_proof_script_attack_and_control_confirms_and_records_engine_evidence(
    tmp_path, http_server
):
    h = _case(tmp_path, [f"{http_server.url}/api"])
    target = f"GET /api/orders on http://127.0.0.1:{http_server.port}"
    h.add_hypothesis(
        title="Other user's order",
        bug_class="IDOR",
        target=target,
        why="order id is not tied to user",
        impact="read another user's order",
        test_plan="request order 2 as another user",
        risk="read_only",
        severity="high",
    )
    script = _orders_script(http_server.url)
    saved = h.save_proof_script(script, name="orders-idor", hypothesis_id="H-1")
    assert "P-1" in saved
    fake = LocalScriptSandbox(h, http_server)
    result = h.run_proof_script("P-1", sandbox=fake)
    assert result["outcome"] == "confirmed"
    assert len(fake.calls) == 2
    attack_env, control_env = fake.calls
    assert attack_env["KAIKEN_MODE"] == "attack"
    assert attack_env["KAIKEN_CONTROL"] == "0"
    assert control_env["KAIKEN_MODE"] == "control"
    assert control_env["KAIKEN_CONTROL"] == "1"
    marker = attack_env["KAIKEN_MARKER"]
    assert marker == control_env["KAIKEN_MARKER"]
    assert marker not in script
    assert marker not in _raw_case(h)
    assert marker not in _raw_traffic(h)
    assert marker not in h.get_proof_script("P-1")["script"]

    evidence = _proof_evidence(h)
    assert len(evidence) == 2
    by_role = {e["role"]: e for e in evidence}
    assert set(by_role) == {"attack", "control"}
    for item in evidence:
        assert item["recorded"] is True
        assert item["hypothesis_id"] == "H-1"
        assert item["request_id"].startswith("REQ-")
        meta = item["engine_proof"]
        assert meta["outcome"] == "confirmed"
        assert meta["script_id"] == "P-1"
        assert meta["marker_sha256"] == hashlib.sha256(marker.encode()).hexdigest()
    assert by_role["attack"]["engine_proof"]["marker_seen"] is True
    assert by_role["control"]["engine_proof"]["marker_seen"] is False
    assert by_role["attack"]["request_id"] != by_role["control"]["request_id"]
    assert "E-1" in result["evidence_ids"] and "E-2" in result["evidence_ids"]
    assert result["attack_request_id"] and result["control_request_id"]
    entries = list(read_jsonl(h.store.evidence_path()))
    assert [e["id"] for e in entries[:2]] == [
        by_role["attack"]["request_id"],
        by_role["control"]["request_id"],
    ]
    assert {e["via"] for e in entries[:2]} == {"shell"}

    # The proof is accepted by the existing prove gate and marked high severity.
    prove_out = h.prove_hypothesis(
        "H-1", "Order 2 is readable by another user.", ["E-1", "E-2"], severity="high"
    )
    assert "proven" in prove_out.lower()
    check = gates.prove_evidence(h.case())
    assert check.ok is True, check.message

    # A second run creates a fresh marker and fresh evidence.
    second = h.run_proof_script("P-1", sandbox=fake)
    assert second["outcome"] == "confirmed"
    second_marker = fake.calls[-2]["KAIKEN_MARKER"]
    assert second_marker != marker
    assert len(_proof_evidence(h)) == 4


def test_engine_proof_kind_cannot_be_spoofed_through_public_evidence(tmp_path):
    h = _case(tmp_path, ["http://127.0.0.1:9"])
    h.add_hypothesis(
        title="Spoof",
        bug_class="IDOR",
        target="GET /api/orders on http://127.0.0.1:9",
        why="x",
        impact="x",
        test_plan="x",
    )
    with pytest.raises(HarnessError, match="engine_proof"):
        h.add_evidence(
            kind="engine_proof",
            summary="fake",
            hypothesis_id="H-1",
        )
    with pytest.raises(HarnessError, match="engine_proof"):
        h.record_finding(
            hypothesis_id="H-1",
            evidence=[{"kind": "engine_proof", "summary": "fake"}],
            proof="fake",
        )
    assert _proof_evidence(h) == []


def test_proof_script_control_crash_is_unclear(tmp_path, http_server):
    h = _case(tmp_path, [f"{http_server.url}/api"])
    h.save_proof_script(_orders_script(http_server.url, crash_control=True))
    fake = LocalScriptSandbox(h, http_server)
    result = h.run_proof_script("P-1", sandbox=fake)
    assert result["outcome"] == "unclear"
    assert "control" in result["reason"].lower()
    assert result["evidence_ids"] == []
    assert _proof_evidence(h) == []


def test_proof_script_control_printing_marker_is_failed(tmp_path, http_server):
    h = _case(tmp_path, [f"{http_server.url}/api"])
    h.save_proof_script(_orders_script(http_server.url, always_print=True))
    fake = LocalScriptSandbox(h, http_server)
    result = h.run_proof_script("P-1", sandbox=fake)
    assert result["outcome"] == "failed"
    assert "control" in result["reason"].lower()
    assert "marker" in result["reason"].lower()
    assert _proof_evidence(h) == []


def test_proof_script_missing_marker_in_attack_is_not_confirmed(tmp_path, http_server):
    h = _case(tmp_path, [f"{http_server.url}/api"])
    h.save_proof_script(_orders_script(http_server.url))
    # Force an attack miss by pointing the attack at a benign order id.
    h.save_proof_script(
        _orders_script(http_server.url).replace(
            '"/api/orders?id=1" if MODE in ("control", "normal") else "/api/orders?id=2"',
            '"/api/orders?id=1"',
        )
    )
    fake = LocalScriptSandbox(h, http_server)
    result = h.run_proof_script("P-2", sandbox=fake)
    assert result["outcome"] in ("failed", "unclear")
    assert _proof_evidence(h) == []


def test_proof_script_no_attack_traffic_is_unclear(tmp_path, http_server):
    h = _case(tmp_path, [f"{http_server.url}/api"])
    h.save_proof_script(_orders_script(http_server.url, no_attack_request=True))
    fake = LocalScriptSandbox(h, http_server)
    result = h.run_proof_script("P-1", sandbox=fake)
    assert result["outcome"] == "unclear"
    assert "traffic" in result["reason"].lower()
    assert _proof_evidence(h) == []


def test_proof_script_same_request_in_control_is_unclear(tmp_path, http_server):
    h = _case(tmp_path, [f"{http_server.url}/api"])
    h.save_proof_script(_orders_script(http_server.url, same_request=True))
    fake = LocalScriptSandbox(h, http_server)
    result = h.run_proof_script("P-1", sandbox=fake)
    assert result["outcome"] == "unclear"
    assert "same request" in result["reason"].lower() or "different" in result["reason"].lower()
    assert _proof_evidence(h) == []


def test_proof_script_reports_sandbox_unavailable_honestly(tmp_path, http_server, monkeypatch):
    h = _case(tmp_path, [f"{http_server.url}/api"])
    h.save_proof_script(_orders_script(http_server.url))
    monkeypatch.setattr(sandbox_module, "docker_available", lambda: (False, "docker missing"))
    with pytest.raises(HarnessError, match="Docker sandbox is unavailable"):
        h.run_proof_script("P-1")


def test_proof_script_tool_is_available_and_excluded_from_readonly_belt(tmp_path, http_server):
    h = _case(tmp_path, [f"{http_server.url}/api"])
    fake = LocalScriptSandbox(h, http_server)
    tools = {tool.name: tool for tool in build_tools(h, ToolOptions(sandbox=FakeManager(fake)))}
    assert "proof_script" in tools
    saved = tools["proof_script"].handler(
        action="save", name="orders", script=_orders_script(http_server.url)
    )
    assert "P-1" in str(saved)
    listed = tools["proof_script"].handler(action="list")
    assert "P-1" in str(listed)
    got = tools["proof_script"].handler(action="get", proof_id="P-1")
    assert "KAIKEN_MARKER" in str(got)
    run = tools["proof_script"].handler(action="run", proof_id="P-1")
    assert "confirmed" in str(run).lower()
    readonly = {
        tool.name for tool in build_tools(h, ToolOptions(sandbox=FakeManager(fake), readonly=True))
    }
    assert "proof_script" not in readonly


# ---- box 6.7: retest runs ---------------------------------------------------


class _RecordingRangeHandler(range_module._RangeHandler):
    def _json(self, status: int, payload: dict) -> None:
        self.server.request_records.append(
            {
                "method": self.command,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "status": status,
            }
        )
        super()._json(status, payload)


def _range_server(mode: str):
    server = range_module._RangeHTTPServer(("127.0.0.1", 0), _RecordingRangeHandler, mode)
    server.request_records = []
    wrapped = range_module.RangeServer(server, mode)
    wrapped.request_records = server.request_records
    return wrapped


def _save_range_proof(h: Harness, server) -> str:
    h.save_proof_script(_range_script(server.url), name="ssrf-proof")
    return "P-1"


def _confirm_then_switch(h: Harness, server, fake, mode: str, proof_id: str = "P-1") -> None:
    """Prove the bug on the vulnerable range first, then ship the "fix"."""
    server.server.mode = "vulnerable"
    assert h.run_proof_script(proof_id, sandbox=fake)["outcome"] == "confirmed"
    server.server.mode = mode


def test_retest_weak_fix_is_partly_reproduced_range_loopback_only(tmp_path):
    server = _range_server("weak")
    try:
        h = _case(tmp_path, [f"{server.url}/fetch", f"{server.url}/"])
        proof_id = _save_range_proof(h, server)
        fake = LocalScriptSandbox(h, server, records_attr="request_records")
        result = h.retest(
            proof_id=proof_id,
            sandbox=fake,
            revision="weak-1",
            security_property="SSRF fetch must not reveal the internal secret.",
        )
        assert result["outcome"] in ("partly_reproduced", "partially_reproduced")
        case = h.case()
        retest = case["retest"]
        assert retest["outcome"] in ("partly_reproduced", "partially_reproduced")
        assert retest["poc_passed"] is False
        assert retest["property_passed"] is False
        assert retest["revision"] == "weak-1"
        run = retest["run"]
        assert run["source"] == "script"
        assert run["outcome"] == retest["outcome"]
        variants = {item["variant"]: item for item in run["variants"]}
        assert set(variants) >= {"old", "v1", "v2"}
        assert variants["old"]["marker_seen"] is False
        assert variants["v1"]["marker_seen"] is True
        assert run["normal"]["ok"] is True
        assert run["normal"]["request_id"]
        assert gates.retest_fields(case).ok is True
        assert gates.retest_consistency(case).ok is True
        assert gates.retest_weak_property(case).ok is True
        evidence = [e for e in case["evidence"] if e["id"] in retest["evidence_ids"]]
        assert evidence and all(e["stage"] == "retest" for e in evidence)
        assert all(e["kind"].startswith("engine_proof") for e in evidence)
        assert evidence[0]["engine_proof"]["outcome"] == run["outcome"]
    finally:
        server.stop()


def test_retest_fixed_range_is_not_reproduced(tmp_path):
    server = _range_server("fixed")
    try:
        h = _case(tmp_path, [f"{server.url}/fetch", f"{server.url}/"])
        proof_id = _save_range_proof(h, server)
        fake = LocalScriptSandbox(h, server, records_attr="request_records")
        _confirm_then_switch(h, server, fake, "fixed")
        result = h.retest(
            proof_id=proof_id,
            sandbox=fake,
            revision="fixed-1",
            security_property="SSRF fetch must not reveal the internal secret.",
        )
        assert result["outcome"] == "not_reproduced"
        case = h.case()
        assert case["retest"]["outcome"] == "not_reproduced"
        assert case["retest"]["poc_passed"] is False
        assert case["retest"]["property_passed"] is True
        assert gates.retest_fields(case).ok is True
        assert gates.retest_consistency(case).ok is True
        assert gates.retest_weak_property(case).ok is True
    finally:
        server.stop()


def test_retest_vulnerable_range_is_reproduced(tmp_path):
    server = _range_server("vulnerable")
    try:
        h = _case(tmp_path, [f"{server.url}/fetch", f"{server.url}/"])
        proof_id = _save_range_proof(h, server)
        fake = LocalScriptSandbox(h, server, records_attr="request_records")
        result = h.retest(
            proof_id=proof_id,
            sandbox=fake,
            revision="vuln-1",
            security_property="SSRF fetch must not reveal the internal secret.",
        )
        assert result["outcome"] == "reproduced"
        assert h.case()["retest"]["poc_passed"] is True
        assert gates.retest_consistency(h.case()).ok is True
    finally:
        server.stop()


def test_retest_crash_or_bad_normal_is_unclear_and_never_closes(tmp_path, http_server):
    server = _range_server("fixed")
    try:
        h = _case(tmp_path, [f"{server.url}/fetch", f"{server.url}/"])
        h.save_proof_script(
            _range_script(server.url).replace(
                'if MODE == "normal":\n    url = BASE + "/"',
                'if MODE == "normal":\n    url = BASE + "/missing-normal"',
            )
        )
        fake = LocalScriptSandbox(h, server, records_attr="request_records")
        result = h.retest(
            proof_id="P-1",
            sandbox=fake,
            revision="fixed-1",
            security_property="SSRF fetch must not reveal the internal secret.",
        )
        assert result["outcome"] == "unclear"
        case = h.case()
        assert case["retest"]["outcome"] == "unclear"
        assert gates.retest_fields(case).ok is False
        assert gates.retest_consistency(case).ok is False
    finally:
        server.stop()


def test_retest_gates_run_backed_matching_and_contradictions(tmp_path):
    good = {
        "retest": {
            "outcome": "not_reproduced",
            "poc_passed": False,
            "property_passed": True,
            "security_property": "x",
            "revision": "r1",
            "evidence_ids": ["E-1"],
            "run": {
                "id": "RT-1",
                "source": "script",
                "outcome": "not_reproduced",
                "poc_passed": False,
                "property_passed": True,
                "evidence_ids": ["E-1"],
                "variants": [{"variant": "old", "marker_seen": False}],
                "normal": {"ok": True},
            },
        },
        "evidence": [
            {
                "id": "E-1",
                "kind": "engine_proof",
                "stage": "retest",
                "summary": "retest run",
                "recorded": True,
                "engine_proof": {"outcome": "not_reproduced", "source": "script"},
            }
        ],
    }
    assert gates.retest_fields(good).ok is True
    assert gates.retest_consistency(good).ok is True
    assert gates.retest_weak_property(good).ok is True

    wrong_outcome = json.loads(json.dumps(good))
    wrong_outcome["retest"]["outcome"] = "reproduced"
    wrong_outcome["retest"]["poc_passed"] = True
    assert gates.retest_fields(wrong_outcome).ok is False
    assert gates.retest_consistency(wrong_outcome).ok is False

    wrong_bool = json.loads(json.dumps(good))
    wrong_bool["retest"]["property_passed"] = False
    assert gates.retest_fields(wrong_bool).ok is False

    wrong_evidence = json.loads(json.dumps(good))
    wrong_evidence["retest"]["evidence_ids"] = ["E-9"]
    assert gates.retest_fields(wrong_evidence).ok is False

    unclear = {
        "retest": {
            "outcome": "unclear",
            "security_property": "x",
            "revision": "r1",
            "evidence_ids": ["E-1"],
            "run": {
                "id": "RT-1",
                "source": "script",
                "outcome": "unclear",
                "poc_passed": None,
                "property_passed": None,
                "evidence_ids": ["E-1"],
                "variants": [],
                "normal": {"ok": False},
            },
        },
        "evidence": [
            {
                "id": "E-1",
                "kind": "engine_proof",
                "stage": "retest",
                "summary": "unclear retest run",
                "recorded": True,
                "engine_proof": {"outcome": "unclear", "source": "script"},
            }
        ],
    }
    assert gates.retest_fields(unclear).ok is False
    assert gates.retest_consistency(unclear).ok is False
    assert gates.retest_weak_property(unclear).ok is False

    # Old-style cases without a run record keep working.
    old_style = {
        "retest": {
            "outcome": "not_reproduced",
            "poc_passed": False,
            "property_passed": True,
            "security_property": "x",
            "revision": "r1",
            "evidence_ids": ["E-1"],
        },
        "evidence": [
            {"id": "E-1", "kind": "note", "stage": "retest", "summary": "fresh retest note"}
        ],
    }
    assert gates.retest_fields(old_style).ok is True
    assert gates.retest_consistency(old_style).ok is True
    assert gates.retest_weak_property(old_style).ok is True


def test_retest_recorded_request_path_runs_variants_and_normal(tmp_path, http_server):
    h = _case(tmp_path, [f"{http_server.url}/api"], budget=10)
    _http_request(h, url="/api/orders?id=2")
    _http_request(h, url="/api/orders?id=1")
    h.add_hypothesis(
        title="Order 2 IDOR",
        bug_class="IDOR",
        target=f"GET /api/orders on http://127.0.0.1:{http_server.port}",
        why="no ownership check",
        impact="read another user's order",
        test_plan="request id=2 as another user",
        risk="read_only",
    )
    h.add_evidence(
        kind="http",
        summary="attack request",
        hypothesis_id="H-1",
        request_id="REQ-1",
        role="attack",
    )
    h.add_evidence(
        kind="http",
        summary="control request",
        hypothesis_id="H-1",
        request_id="REQ-2",
        role="control",
    )
    h.prove_hypothesis("H-1", "Order 2 is readable.", ["E-1", "E-2"])
    result = h.retest(
        request_id="REQ-1",
        variants=[
            {"method": "GET", "url": "/api/orders?id=3"},
            {"method": "GET", "url": "/api/orders?id=4"},
        ],
        normal={"method": "GET", "url": "/api/orders?id=1"},
        hypothesis_id="H-1",
        revision="rec-1",
        security_property="Order access is scoped to the owner.",
    )
    assert result["outcome"] == "reproduced"
    case = h.case()
    run = case["retest"]["run"]
    assert run["source"] == "recorded"
    assert len(run["variants"]) == 3
    assert run["normal"]["ok"] is True
    assert {item["variant"] for item in run["variants"]} == {"old", "v1", "v2"}
    assert all(item["request_id"].startswith("REQ-") for item in run["variants"])
    assert run["normal"]["request_id"].startswith("REQ-")
    assert gates.retest_fields(case).ok is True
    assert gates.retest_consistency(case).ok is True

    # Scope is enforced for variant requests: an out-of-scope variant raises.
    with pytest.raises(HarnessError):
        h.retest(
            request_id="REQ-1",
            variants=[
                {"method": "GET", "url": "http://example.test/api/orders?id=3"},
                {"method": "GET", "url": "/api/orders?id=4"},
            ],
            normal={"method": "GET", "url": "/api/orders?id=1"},
            revision="rec-2",
            security_property="Order access is scoped to the owner.",
        )


def test_retest_recorded_normal_failure_is_unclear(tmp_path, http_server):
    h = _case(tmp_path, [f"{http_server.url}/api"], budget=10)
    _http_request(h, url="/api/orders?id=2")
    result = h.retest(
        request_id="REQ-1",
        variants=[
            {"method": "GET", "url": "/api/orders?id=3"},
            {"method": "GET", "url": "/api/orders?id=4"},
        ],
        normal={"method": "GET", "url": "/api/orders/"},
        revision="rec-1",
        security_property="Order access is scoped to the owner.",
    )
    assert result["outcome"] == "unclear"
    assert gates.retest_consistency(h.case()).ok is False


def test_retest_and_proof_cli_commands(tmp_path, http_server, capsys, monkeypatch):
    h = _case(tmp_path, [f"{http_server.url}/api"])
    script_path = tmp_path / "proof.py"
    script_path.write_text(_orders_script(http_server.url), encoding="utf-8")
    code = cli_main(
        ["proof", "save", "orders", "--file", str(script_path), "--path", str(tmp_path)]
    )
    assert code == 0
    assert "P-1" in capsys.readouterr().out
    code = cli_main(["proof", "list", "--path", str(tmp_path)])
    assert code == 0
    assert "P-1" in capsys.readouterr().out
    code = cli_main(["proof", "show", "P-1", "--path", str(tmp_path)])
    assert code == 0
    assert "KAIKEN_MARKER" in capsys.readouterr().out

    fake = LocalScriptSandbox(h, http_server)

    class FakeManager:
        def __init__(self, *args, **kwargs):
            self.traffic_recorder = None

        def get(self):
            return fake

        def close(self):
            pass

    monkeypatch.setattr("kaiken.cli.SandboxManager", FakeManager)
    code = cli_main(
        [
            "proof",
            "run",
            "P-1",
            "--path",
            str(tmp_path),
        ]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "confirmed" in out.lower()
    code = cli_main(
        [
            "retest",
            "P-1",
            "--revision",
            "cli-1",
            "--property",
            "Order access is scoped to the owner.",
            "--path",
            str(tmp_path),
        ]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "reproduced" in out.lower()

    code = cli_main(["retest", "P-404", "--path", str(tmp_path)])
    assert code != 0


def test_mcp_proof_script_retest_and_import_har(tmp_path, http_server):
    pytest.importorskip("mcp")
    from mcp import Client

    from kaiken.mcp_server import build_server

    h = _case(tmp_path, [f"{http_server.url}/api"], budget=10)
    _http_request(h, url="/api/orders?id=2")
    h.add_hypothesis(
        title="Order 2 IDOR",
        bug_class="IDOR",
        target=f"GET /api/orders on http://127.0.0.1:{http_server.port}",
        why="no ownership check",
        impact="read another user's order",
        test_plan="request id=2 as another user",
        risk="read_only",
    )
    h.add_evidence(
        kind="http",
        summary="attack request",
        hypothesis_id="H-1",
        request_id="REQ-1",
        role="attack",
    )
    har_file = tmp_path / "capture.har"
    har_file.write_text(
        json.dumps(
            {
                "log": {
                    "version": "1.2",
                    "entries": [
                        {
                            "request": {
                                "method": "GET",
                                "url": f"{http_server.url}/api/orders?id=2",
                                "headers": [],
                            },
                            "response": {"status": 200, "headers": [], "content": {"text": "ok"}},
                        }
                    ],
                }
            }
        ),
        encoding="utf-8",
    )

    async def call(client, name, arguments=None):
        result = await client.call_tool(name, arguments or {})
        text = "\n".join(getattr(item, "text", "") for item in result.content)
        return bool(result.is_error), text

    async def scenario():
        async with Client(build_server(tmp_path)) as client:
            is_error, text = await call(
                client,
                "kaiken_proof_script",
                {"action": "save", "name": "orders-mcp", "script": _orders_script(http_server.url)},
            )
            assert is_error is False, text
            assert "P-1" in text
            is_error, text = await call(client, "kaiken_proof_script", {"action": "list"})
            assert is_error is False and "P-1" in text
            is_error, text = await call(
                client, "kaiken_proof_script", {"action": "get", "proof_id": "P-1"}
            )
            assert is_error is False and "KAIKEN_MARKER" in text
            is_error, text = await call(client, "kaiken_import_har", {"path": str(har_file)})
            assert is_error is False, text
            assert "Imported 1" in text and "REQ-2" in text
            is_error, text = await call(
                client,
                "kaiken_retest",
                {
                    "request_id": "REQ-1",
                    "variants": [
                        {"method": "GET", "url": "/api/orders?id=3"},
                        {"method": "GET", "url": "/api/orders?id=4"},
                    ],
                    "normal": {"method": "GET", "url": "/api/orders?id=1"},
                    "hypothesis_id": "H-1",
                    "revision": "mcp-1",
                    "security_property": "Order access is scoped to the owner.",
                },
            )
            assert is_error is False, text
            assert "reproduced" in text.lower()
            is_error, text = await call(
                client, "kaiken_proof_script", {"action": "get", "proof_id": "P-404"}
            )
            assert is_error is True and "P-404" in text

    asyncio.run(scenario())
    case = h.case()
    assert case["retest"]["run"]["source"] == "recorded"
    entries = list(read_jsonl(h.store.evidence_path()))
    imported = [entry for entry in entries if entry.get("via") == "har"]
    assert len(imported) == 1
    assert imported[0]["id"] == "REQ-2"
    assert imported[0]["source"] == "har:capture.har#0"


# ---- a quiet run is not a fix ----------------------------------------------


def _idor_finding(h: Harness, server) -> None:
    h.add_hypothesis(
        title="Order 2 IDOR",
        bug_class="IDOR",
        target=f"GET /api/orders on http://127.0.0.1:{server.port}",
        why="no ownership check",
        impact="read another user's order",
        test_plan="request id=2 as another user",
        risk="read_only",
    )


def test_script_that_never_confirmed_cannot_show_a_fix(tmp_path):
    server = _range_server("fixed")
    try:
        h = _case(tmp_path, [f"{server.url}/fetch", f"{server.url}/"])
        _save_range_proof(h, server)
        fake = LocalScriptSandbox(h, server, records_attr="request_records")
        result = h.retest(proof_id="P-1", sandbox=fake, revision="r1", security_property="x")
        assert result["outcome"] == "unclear"
        assert "never confirmed" in result["reason"]
        assert gates.retest_verified_fix(h.case()) is False
        assert gates.retest_fields(h.case()).ok is False
    finally:
        server.stop()


def test_script_confirmed_for_another_finding_cannot_close_this_one(tmp_path, http_server):
    h = _case(tmp_path, [f"{http_server.url}/api"])
    _idor_finding(h, http_server)
    h.add_hypothesis(
        title="Another bug",
        bug_class="IDOR",
        target=f"GET /api/orders on http://127.0.0.1:{http_server.port}",
        why="w",
        impact="i",
        test_plan="p",
    )
    h.save_proof_script(_orders_script(http_server.url), hypothesis_id="H-1")
    fake = LocalScriptSandbox(h, http_server)
    assert h.run_proof_script("P-1", sandbox=fake)["outcome"] == "confirmed"
    case = h.case()
    sha = case["proofs"][0]["sha256"]
    assert proof._confirmed_before(case, sha, "H-1") is True
    assert proof._confirmed_before(case, sha, "H-2") is False


def test_saved_script_changed_on_disk_is_refused(tmp_path, http_server):
    h = _case(tmp_path, [f"{http_server.url}/api"])
    h.save_proof_script("print('one')\r\nprint('two')\r\n")
    assert h.get_proof_script("P-1")["script"] == "print('one')\nprint('two')\n"
    path = next((h.store.state_dir / "proofs").glob("*.py"))
    path.write_text("print('other')\n", encoding="utf-8")
    fake = LocalScriptSandbox(h, http_server)
    with pytest.raises(HarnessError, match="changed on disk"):
        h.run_proof_script("P-1", sandbox=fake)
    assert fake.calls == []


def test_shared_setup_request_does_not_hide_the_real_difference(tmp_path, http_server):
    h = _case(tmp_path, [f"{http_server.url}/api"])
    _idor_finding(h, http_server)
    setup = (
        "import os, urllib.request\n"
        f"urllib.request.urlopen({http_server.url!r} + '/api/echo', timeout=5).read()\n"
    )
    h.save_proof_script(setup + _orders_script(http_server.url), hypothesis_id="H-1")
    fake = LocalScriptSandbox(h, http_server)
    result = h.run_proof_script("P-1", sandbox=fake)
    assert result["outcome"] == "confirmed", result["reason"]
    by_id = {e["id"]: e for e in read_jsonl(h.store.evidence_path())}
    assert "id=2" in by_id[result["attack_request_id"]]["request"]["url"]
    assert "id=1" in by_id[result["control_request_id"]]["request"]["url"]


def test_script_that_misses_the_finding_target_is_unclear(tmp_path, http_server):
    h = _case(tmp_path, [f"{http_server.url}/api"])
    h.add_hypothesis(
        title="Other route",
        bug_class="IDOR",
        target=f"GET /api/invoices on http://127.0.0.1:{http_server.port}",
        why="w",
        impact="i",
        test_plan="p",
    )
    h.save_proof_script(_orders_script(http_server.url), hypothesis_id="H-1")
    result = h.run_proof_script("P-1", sandbox=LocalScriptSandbox(h, http_server))
    assert result["outcome"] == "unclear"
    assert "target" in result["reason"]
    assert _proof_evidence(h) == []


def test_https_script_run_says_why_it_cannot_be_compared():
    entries = [{"id": "REQ-1", "request": {"method": "TLS", "url": "https://127.0.0.1:8443/"}}]
    attack, control, reason = proof._traffic_pair(entries, entries)
    assert attack is None and control is None
    assert "HTTPS" in reason


def _proven_idor(h: Harness, server) -> None:
    _http_request(h, url="/api/orders?id=2")
    _http_request(h, url="/api/orders?id=1")
    _idor_finding(h, server)
    for rid, role in (("REQ-1", "attack"), ("REQ-2", "control")):
        h.add_evidence(kind="http", summary=role, hypothesis_id="H-1", request_id=rid, role=role)
    h.prove_hypothesis("H-1", "Order 2 is readable.", ["E-1", "E-2"])


GOOD_VARIANTS = [
    {"method": "GET", "url": "/api/orders?id=3"},
    {"method": "GET", "url": "/api/orders?id=4"},
]


def test_recorded_retest_refuses_requests_on_another_feature_before_sending(tmp_path, http_server):
    h = _case(tmp_path, [f"{http_server.url}/api"])
    _proven_idor(h, http_server)
    sent = len(http_server.records)
    with pytest.raises(HarnessError, match="same feature"):
        h.retest(
            request_id="REQ-1",
            variants=[{"url": "/api/echo?a=1"}, {"url": "/api/echo?a=2"}],
            normal={"url": "/api/orders?id=1"},
            hypothesis_id="H-1",
        )
    with pytest.raises(HarnessError, match="same feature"):
        h.retest(
            request_id="REQ-1",
            variants=GOOD_VARIANTS,
            normal={"url": "/api/echo"},
            hypothesis_id="H-1",
        )
    with pytest.raises(HarnessError, match="not recorded attack evidence"):
        h.retest(
            request_id="REQ-2",
            variants=GOOD_VARIANTS,
            normal={"url": "/api/orders?id=1"},
            hypothesis_id="H-1",
        )
    assert len(http_server.records) == sent


def test_same_feature_accepts_record_ids_and_target_paths():
    old = {"method": "GET", "url": "http://127.0.0.1:8/api/orders/2"}
    ok = {"method": "GET", "url": "http://127.0.0.1:8/api/orders/7"}
    assert proof._same_feature(old, ok, "") is True
    assert proof._same_feature(old, ok, "GET /api/orders/{id}") is True
    assert proof._same_feature(old, {**ok, "url": "http://127.0.0.1:9/api/orders/7"}, "") is False
    assert proof._same_feature(old, {**ok, "url": "http://127.0.0.1:8/health"}, "") is False


@pytest.mark.parametrize("status", [429, 500, 503])
def test_server_trouble_after_the_fix_is_unclear(tmp_path, http_server, monkeypatch, status):
    h = _case(tmp_path, [f"{http_server.url}/api"])
    _proven_idor(h, http_server)
    answers = [status, 403, 403, 200]

    def fake_execute(harness, spec, **kwargs):
        return SimpleNamespace(
            status=answers.pop(0), body="", headers={}, request_id="REQ-1", error=""
        )

    monkeypatch.setattr(proof, "_execute_spec", fake_execute)
    result = h.retest(
        request_id="REQ-1",
        variants=GOOD_VARIANTS,
        normal={"url": "/api/orders?id=1"},
        hypothesis_id="H-1",
    )
    assert result["outcome"] == "unclear"
    assert str(status) in result["reason"]


def test_refusal_after_the_fix_counts_and_expired_login_does_not(
    tmp_path, http_server, monkeypatch
):
    h = _case(tmp_path, [f"{http_server.url}/api"])
    _proven_idor(h, http_server)
    h.set_field("report.hypothesis_id", "H-1")

    def run(answers, normal_identity=""):
        queue = list(answers)

        def fake_execute(harness, spec, **kwargs):
            return SimpleNamespace(
                status=queue.pop(0), body="", headers={}, request_id="REQ-1", error=""
            )

        monkeypatch.setattr(proof, "_execute_spec", fake_execute)
        normal = {"url": "/api/orders?id=1"}
        if normal_identity:
            normal["identity"] = normal_identity
        return h.retest(request_id="REQ-1", variants=GOOD_VARIANTS, normal=normal)

    fixed = run([403, 403, 403, 200])
    assert fixed["outcome"] == "not_reproduced"
    # No hypothesis was named, so the run is tied to the reported finding.
    assert fixed["run"]["hypothesis_id"] == "H-1"
    expired = run([401, 401, 401, 200], normal_identity="none")
    assert expired["outcome"] == "unclear"
    assert "login" in expired["reason"]
    # The same user still gets the feature, so 401 on the attack is a real refusal.
    assert run([401, 401, 401, 200])["outcome"] == "not_reproduced"


def test_run_for_another_finding_does_not_close_the_reported_one():
    case = {
        "report": {"hypothesis_id": "H-1"},
        "retest": {
            "outcome": "not_reproduced",
            "poc_passed": False,
            "property_passed": True,
            "security_property": "x",
            "revision": "r1",
            "evidence_ids": ["E-1"],
            "run": {
                "id": "RT-1",
                "hypothesis_id": "H-2",
                "outcome": "not_reproduced",
                "poc_passed": False,
                "property_passed": True,
                "evidence_ids": ["E-1"],
            },
        },
        "evidence": [
            {
                "id": "E-1",
                "kind": "engine_proof",
                "stage": "retest",
                "summary": "s",
                "engine_proof": {"outcome": "not_reproduced"},
            }
        ],
    }
    assert gates.retest_fields(case).ok is False
    assert gates.retest_consistency(case).ok is False
    assert gates.retest_verified_fix(case) is False
    case["retest"]["run"]["hypothesis_id"] = "H-1"
    assert gates.retest_fields(case).ok is True
    assert gates.retest_verified_fix(case) is True
