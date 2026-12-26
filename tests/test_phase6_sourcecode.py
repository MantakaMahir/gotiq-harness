"""Phase 6.13 and 6.22: source routes, exact code quotes and scanner leads."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from kaiken import sourcecode, toolbox
from kaiken.cli import EXIT_ERROR, EXIT_OK, main
from kaiken.errors import HarnessError
from kaiken.report import findings, findings_json, render_html, render_report, sarif_report
from kaiken.service import Harness


def _harness(tmp_path, base: str = "http://127.0.0.1:9") -> Harness:
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.authorization", "Self-owned local lab")
    h.set_field("scope.allow", json.dumps([base]))
    h.set_field("scope.budget", json.dumps({"max_requests": 10}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    return h


def _write(path: Path, text: str, encoding: str = "utf-8") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode(encoding))


def _source_tree(tmp_path: Path) -> Path:
    root = tmp_path / "src"
    _write(
        root / "app" / "main.py",
        "from fastapi import FastAPI, APIRouter, Depends\n"
        "app = FastAPI()\n"
        "router = APIRouter(prefix='/api')\n"
        "\n"
        "def auth():\n"
        "    return True\n"
        "\n"
        "@app.get('/health')\n"
        "def health():\n"
        "    return {'ok': True}\n"
        "\n"
        "@router.get('/users/{user_id}', dependencies=[Depends(auth)])\n"
        "async def get_user(user_id: int):\n"
        "    return eval(user_id)\n",
    )
    _write(
        root / "server" / "routes.js",
        "const express = require('express');\n"
        "const app = express();\n"
        "const router = express.Router();\n"
        "function auth(req, res, next) { next(); }\n"
        "function updateUser(req, res) { res.json({ ok: true }); }\n"
        "app.get('/health', (req, res) => res.send('ok'));\n"
        "router.post('/users/:id', auth, updateUser);\n"
        "app.use('/api', router);\n"
        "app.get('/run', (req, res) => { eval(req.query.x); res.send('done'); });\n",
    )
    _write(
        root / "web" / "pages" / "api" / "orders" / "[id].ts",
        "export default function handler(req, res) {\n"
        "  if (req.method === 'DELETE') {\n"
        "    res.status(200).json({ deleted: true });\n"
        "    return;\n"
        "  }\n"
        "  if (req.method === 'GET') {\n"
        "    res.status(200).json({ id: req.query.id });\n"
        "    return;\n"
        "  }\n"
        "}\n",
    )
    _write(
        root / "web" / "app" / "api" / "users" / "[id]" / "route.ts",
        "export async function GET(request: Request) {\n"
        "  return Response.json({ ok: true });\n"
        "}\n"
        "export async function DELETE(request: Request) {\n"
        "  return new Response(null, { status: 204 });\n"
        "}\n"
        "export const POST = async (req: Request) => {\n"
        "  return Response.json({ created: true });\n"
        "};\n",
    )
    # Files that must never be read or scanned.
    _write(root / ".env", "@app.get('/from-env')\ndef leak(): pass\n")
    _write(root / ".git" / "config", "@app.get('/from-git')\ndef leak(): pass\n")
    _write(root / "node_modules" / "pkg" / "index.js", "app.get('/from-modules', h)\n")
    return root


# ---- source routes and risky-call leads ------------------------------------


def test_extract_routes_for_fastapi_express_and_nextjs(tmp_path):
    _source_tree(tmp_path)
    result = sourcecode.scan_source_tree(tmp_path, "src")
    routes = result["routes"]
    by_key = {(r["framework"], r["method"], r["path"]): r for r in routes}

    fast = by_key[("fastapi", "GET", "/health")]
    assert fast["file"] == "src/app/main.py"
    assert fast["line"] == 8
    assert fast["handler"] == "health"
    users = by_key[("fastapi", "GET", "/api/users/{user_id}")]
    assert users["line"] == 12
    assert users["handler"] == "get_user"
    assert "auth" in users["middleware"]

    health = by_key[("express", "GET", "/health")]
    assert health["file"] == "src/server/routes.js"
    assert health["line"] == 6
    post = by_key[("express", "POST", "/api/users/{id}")]
    assert post["line"] == 7
    assert post["handler"] == "updateUser"
    assert "auth" in post["middleware"]
    run = by_key[("express", "GET", "/run")]
    assert run["line"] == 9

    page_delete = by_key[("nextjs", "DELETE", "/api/orders/{id}")]
    assert page_delete["file"] == "src/web/pages/api/orders/[id].ts"
    assert page_delete["line"] == 2
    page_get = by_key[("nextjs", "GET", "/api/orders/{id}")]
    assert page_get["line"] == 6
    app_get = by_key[("nextjs", "GET", "/api/users/{id}")]
    assert app_get["file"] == "src/web/app/api/users/[id]/route.ts"
    assert app_get["line"] == 1
    assert by_key[("nextjs", "DELETE", "/api/users/{id}")]["line"] == 4
    assert by_key[("nextjs", "POST", "/api/users/{id}")]["line"] == 7

    paths = {r["path"] for r in routes}
    assert "/from-env" not in paths
    assert "/from-git" not in paths
    assert "/from-modules" not in paths
    # Risky pattern hits are leads with file and line, never findings.
    leads = result["leads"]
    assert any(
        lead["pattern"] == "python-eval"
        and lead["file"] == "src/app/main.py"
        and lead["line"] == 14
        for lead in leads
    )
    assert any(
        lead["pattern"] == "js-eval"
        and lead["file"] == "src/server/routes.js"
        and lead["line"] == 9
        for lead in leads
    )
    assert all(lead["label"] == "Lead, not proof" for lead in leads)


def test_source_routes_feed_the_surface_ledger_as_untested_source_derived(tmp_path):
    _source_tree(tmp_path)
    h = _harness(tmp_path)
    out = h.record_source_routes("src")
    assert len(out["routes"]) == 10
    assert out["added"] >= 5
    case = h.case()
    assert case["hypotheses"] == []
    assert case["evidence"] == []
    endpoints = {ep["path"]: ep for ep in case["surface"]["endpoints"]}
    health = next(ep for ep in endpoints.values() if ep["path"] == "/health")
    assert health["source_derived"] is True
    assert health["status"] == "untested"
    assert health["handler"] == "health"
    assert health["file"] == "src/app/main.py"
    assert health["line"] == 8
    assert health["source"].startswith("source:")
    post = next(
        ep
        for ep in case["surface"]["endpoints"]
        if ep["path"] == "/api/users/{id}" and ep["method"] == "POST"
    )
    assert post["source_derived"] is True
    assert post["status"] == "skipped"
    assert "approval" in post["skip_reason"]
    leads = case["surface"]["leads"]
    assert leads and all(lead["kind"] == "source-pattern" for lead in leads)
    assert all(lead["label"] == "Lead, not proof" for lead in leads)
    summary = h.surface_summary()
    assert summary["total"] == len(case["surface"]["endpoints"])
    assert summary["leads"] == len(leads)
    # A second scan does not duplicate existing endpoints.
    again = h.record_source_routes("src")
    assert again["added"] == 0


def test_source_scan_is_bounded_and_refuses_escape_missing_and_secret(tmp_path, monkeypatch):
    _source_tree(tmp_path)
    h = _harness(tmp_path)
    for bad in ("../outside", str(tmp_path / "src"), "", "src/../src"):
        with pytest.raises(HarnessError):
            h.record_source_routes(bad)
    with pytest.raises(HarnessError):
        h.record_source_routes("missing-dir")

    monkeypatch.setattr(sourcecode, "MAX_SOURCE_FILES", 1)
    bounded = sourcecode.scan_source_tree(tmp_path, "src")
    assert bounded["files_scanned"] <= 1
    assert "file_limit" in bounded["truncated"]

    # A symlink inside the tree is never followed.
    link = tmp_path / "src" / "linked.py"
    outside = tmp_path / "outside.py"
    _write(outside, "@app.get('/from-symlink')\ndef x(): pass\n")
    try:
        os.symlink(outside, link)
    except (OSError, NotImplementedError):
        link = None
    if link is not None:
        result = sourcecode.scan_source_tree(tmp_path, "src")
        assert "/from-symlink" not in {route["path"] for route in result["routes"]}


def test_cli_source_scan_prints_routes_and_leads(tmp_path, capsys):
    _source_tree(tmp_path)
    _harness(tmp_path)
    code = main(["source", "--path", str(tmp_path), "src"])
    assert code == EXIT_OK
    out = capsys.readouterr().out
    assert "source-derived" in out.lower() or "source route" in out.lower()
    assert "/health" in out and "/api/users/{user_id}" in out
    assert "Lead, not proof" in out
    assert "python-eval" in out
    code = main(["source", "--path", str(tmp_path), "src", "--json"])
    assert code == EXIT_OK
    data = json.loads(capsys.readouterr().out)
    assert data["route_count"] == 10
    assert data["routes"]
    assert data["leads"] and all(lead["label"] == "Lead, not proof" for lead in data["leads"])


# ---- exact code quotes, metadata and SARIF ---------------------------------


def test_code_evidence_accepts_exact_quote_with_crlf_and_flows_to_sarif(tmp_path):
    _write(
        tmp_path / "src" / "app.py",
        "def handler():\n"
        '    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n'
        "    return rows\n",
    )
    # Rewrite with CRLF line endings; the quote below uses LF only.
    raw = (tmp_path / "src" / "app.py").read_bytes().replace(b"\n", b"\r\n")
    (tmp_path / "src" / "app.py").write_bytes(raw)
    h = _harness(tmp_path)
    h.add_hypothesis(
        title="SQL built from user input",
        bug_class="sql injection",
        target="src/app.py",
        why="Query string is interpolated.",
        impact="Read other rows.",
        test_plan="Send an id with a quote.",
        severity="low",
    )
    quote = '    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")'
    out = h.add_evidence(
        kind="code",
        summary="Raw SQL is built from user input",
        hypothesis_id="H-1",
        redacted=True,
        file="src/app.py",
        start_line=2,
        end_line=2,
        quote=quote,
    )
    assert "Added evidence E-1" in out
    case = h.case()
    item = case["evidence"][0]
    assert item["kind"] == "code"
    assert item["file"] == "src/app.py"
    assert item["start_line"] == 2 and item["end_line"] == 2
    assert item["quote"] == quote
    assert item["reference"] == "src/app.py:2-2"
    assert case["hypotheses"][0]["file"] == "src/app.py"
    assert case["hypotheses"][0]["line"] == 2
    h.prove_hypothesis("H-1", "The quote shows raw SQL built from user input.", ["E-1"])
    case = h.case()
    found = findings(case)
    assert found[0]["file"] == "src/app.py" and found[0]["line"] == 2
    assert json.loads(findings_json(case))["findings"][0]["file"] == "src/app.py"
    sarif = json.loads(sarif_report(case))
    location = sarif["runs"][0]["results"][0]["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "src/app.py"
    assert location["physicalLocation"]["region"]["startLine"] == 2
    md = render_report(case)
    assert "**Location:** src/app.py:2" in md
    assert "SELECT * FROM users" in md
    html = render_html(case)
    assert "Exact code quote (src/app.py:2)" in html
    assert "SELECT * FROM users" in html


def test_code_evidence_refuses_mismatch_missing_range_and_unsafe_paths(tmp_path):
    _write(tmp_path / "src" / "app.py", "line one\nline two\nline three\n")
    _write(tmp_path / ".env", "SECRET=value\n")
    h = _harness(tmp_path)
    h.add_hypothesis(
        title="Bug",
        bug_class="x",
        target="src/app.py",
        why="w",
        impact="i",
        test_plan="p",
    )
    good = {"kind": "code", "summary": "s", "redacted": True, "file": "src/app.py"}
    with pytest.raises(HarnessError, match=r"does not match"):
        h.add_evidence(**good, start_line=1, end_line=2, quote="line one\nline 2")
    with pytest.raises(HarnessError, match=r"start line|end line|line range"):
        h.add_evidence(**good, start_line=2, quote="line two")
    with pytest.raises(HarnessError, match=r"start line|end line|line range"):
        h.add_evidence(**good, end_line=2, quote="line two")
    with pytest.raises(HarnessError, match=r"start line|end line|line range"):
        h.add_evidence(**good, start_line=3, end_line=2, quote="line two")
    with pytest.raises(HarnessError, match=r"start line|end line|line range"):
        h.add_evidence(**good, start_line=1, end_line=9, quote="x")
    with pytest.raises(HarnessError, match=r"not a file|missing"):
        h.add_evidence(**{**good, "file": "src/missing.py"}, start_line=1, end_line=1, quote="x")
    with pytest.raises(HarnessError, match=r"secrets|refused"):
        h.add_evidence(**{**good, "file": ".env"}, start_line=1, end_line=1, quote="SECRET=value")
    with pytest.raises(HarnessError, match=r"outside|refused"):
        h.add_evidence(**{**good, "file": "../outside.py"}, start_line=1, end_line=1, quote="x")
    with pytest.raises(HarnessError, match="code"):
        h.add_evidence(
            kind="log", summary="s", file="src/app.py", start_line=1, end_line=1, quote="line one"
        )
    # Nothing was written for any refused attempt.
    assert h.case()["evidence"] == []
    assert h.case()["hypotheses"][0].get("file") is None

    # record_finding with a mismatched code entry leaves the case unchanged.
    before = h.case()
    with pytest.raises(HarnessError, match=r"does not match"):
        h.record_finding(
            hypothesis_id="H-1",
            evidence=[
                {
                    "kind": "code",
                    "summary": "bad",
                    "file": "src/app.py",
                    "start_line": 1,
                    "end_line": 1,
                    "quote": "not the line",
                    "redacted": True,
                }
            ],
        )
    assert h.case() == before


def test_record_finding_accepts_code_evidence_entry_and_cli_evidence_add(tmp_path, capsys):
    _write(tmp_path / "src" / "app.py", "first\nsecond\n")
    h = _harness(tmp_path)
    h.add_hypothesis(
        title="Bug",
        bug_class="x",
        target="src/app.py",
        why="w",
        impact="i",
        test_plan="p",
    )
    out = h.record_finding(
        hypothesis_id="H-1",
        evidence=[
            {
                "kind": "code",
                "summary": "Quote of the sink",
                "file": "src/app.py",
                "start_line": 2,
                "end_line": 2,
                "quote": "second",
                "redacted": True,
            }
        ],
        proof="The sink is in the quoted line.",
    )
    assert "Added evidence E-1" in out and "Marked H-1 as proven" in out
    assert h.case()["evidence"][0]["file"] == "src/app.py"

    # CLI path also validates the quote.
    code = main(
        [
            "evidence",
            "add",
            "--path",
            str(tmp_path),
            "--kind",
            "code",
            "--summary",
            "CLI quote",
            "--file",
            "src/app.py",
            "--start-line",
            "1",
            "--end-line",
            "1",
            "--quote",
            "first",
            "--hypothesis",
            "H-1",
            "--redacted",
        ]
    )
    assert code == EXIT_OK
    assert "Added evidence E-2" in capsys.readouterr().out
    bad = main(
        [
            "evidence",
            "add",
            "--path",
            str(tmp_path),
            "--kind",
            "code",
            "--summary",
            "Bad quote",
            "--file",
            "src/app.py",
            "--start-line",
            "1",
            "--end-line",
            "1",
            "--quote",
            "wrong",
            "--redacted",
        ]
    )
    assert bad == EXIT_ERROR
    assert "does not match" in capsys.readouterr().err
    assert len(h.case()["evidence"]) == 2


# ---- scanner leads ---------------------------------------------------------


GITLEAKS_OUTPUT = (
    "Finding:     token = 'FAKE-DEBUG-SECRET-do-not-use'\n"
    "Secret:      FAKE-DEBUG-SECRET-do-not-use\n"
    "RuleID:      generic-api-key\n"
    "File:        app/config.py\n"
    "Line:        12\n"
    "leaks found: 1\n"
)

OSV_TABLE = (
    "Total 1 package affected by 1 known vulnerability from 1 ecosystem.\n"
    "+--------------------------------------+------+---------+---------+--------------------------------+\n"
    "| https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc | 7.5 | npm | lodash | 4.17.15 | Prototype Pollution in lodash | 4.17.21 |\n"
)

OPENGREP_OUTPUT = (
    "/workspace/app/handler.py\n"
    "  > app/handler.py:12\n"
    "    kaiken-python-eval: Review eval call for untrusted input.\n"
    "Ran 5 rules on 42 files: 1 finding.\n"
)


def test_scanner_readers_turn_hits_into_leads_and_keep_secrets_out():
    gl = toolbox.parse_scanner_output("gitleaks", GITLEAKS_OUTPUT)
    assert gl["status"] == "leads"
    assert len(gl["leads"]) == 1
    hit = gl["leads"][0]
    assert hit["tool"] == "gitleaks"
    assert hit["rule"] == "generic-api-key"
    assert hit["file"] == "app/config.py" and hit["line"] == 12
    assert hit["label"] == "Lead, not proof"
    assert "FAKE-DEBUG-SECRET-do-not-use" not in json.dumps(gl)
    assert "Lead, not proof" in gl["summary"]

    osv = toolbox.parse_scanner_output("osv-scanner", OSV_TABLE)
    assert osv["status"] == "leads"
    assert osv["leads"][0]["tool"] == "osv-scanner"
    assert osv["leads"][0]["rule"] == "GHSA-aaaa-bbbb-cccc"
    assert osv["leads"][0]["package"] == "lodash"
    assert osv["leads"][0]["label"] == "Lead, not proof"

    og = toolbox.parse_scanner_output("opengrep", OPENGREP_OUTPUT)
    assert og["status"] == "leads"
    assert og["leads"][0]["tool"] == "opengrep"
    assert og["leads"][0]["rule"] == "kaiken-python-eval"
    assert og["leads"][0]["file"] == "app/handler.py"
    assert og["leads"][0]["line"] == 12

    # Honest clean, offline and unknown summaries.
    clean_gl = toolbox.parse_scanner_output("gitleaks", "no leaks found")
    assert clean_gl["status"] == "clean" and clean_gl["leads"] == []
    assert "not proof" in clean_gl["summary"].lower()
    offline = toolbox.parse_scanner_output(
        "osv-scanner",
        "Error running vulnmatch/osvdev enricher: dial tcp: lookup api.osv.dev: "
        "network is unreachable\nTotal 0 packages affected by 0 known vulnerabilities.\n",
    )
    assert offline["status"] == "offline" and offline["leads"] == []
    assert "not clean" in offline["summary"].lower() or "incomplete" in offline["summary"].lower()
    clean_osv = toolbox.parse_scanner_output(
        "osv-scanner", "No issues found\nTotal 0 packages affected by 0 known vulnerabilities.\n"
    )
    assert clean_osv["status"] == "clean"
    clean_og = toolbox.parse_scanner_output("opengrep", "Ran 5 rules on 42 files: 0 findings.\n")
    assert clean_og["status"] == "clean"
    unknown = toolbox.parse_scanner_output("gitleaks", "something else entirely")
    assert unknown["status"] == "unknown"
    assert "not" in unknown["summary"].lower()


def test_scanner_hits_are_recorded_as_surface_leads_never_findings(tmp_path):
    h = _harness(tmp_path)
    result = h.record_scanner_result("gitleaks", GITLEAKS_OUTPUT)
    assert result["status"] == "leads"
    assert result["recorded"] == 1
    case = h.case()
    assert case["hypotheses"] == []
    assert case["evidence"] == []
    leads = case["surface"]["leads"]
    assert len(leads) == 1
    lead = leads[0]
    assert lead["kind"] == "scanner" and lead["tool"] == "gitleaks"
    assert lead["file"] == "app/config.py" and lead["line"] == 12
    assert lead["label"] == "Lead, not proof"
    assert "FAKE-DEBUG-SECRET" not in json.dumps(case)
    # Offline and clean summaries are recorded honestly without pretending clean.
    offline = h.record_scanner_result(
        "osv-scanner",
        "Error running vulnmatch/osvdev enricher: dial tcp: lookup api.osv.dev: "
        "network is unreachable\nTotal 0 packages affected by 0 known vulnerabilities.\n",
    )
    assert offline["status"] == "offline"
    assert offline["recorded"] == 0
    runs = h.case()["surface"]["scanner_runs"]
    assert runs[-1]["tool"] == "osv-scanner" and runs[-1]["status"] == "offline"
    assert "not clean" in runs[-1]["summary"].lower()


def test_terminal_records_scanner_output_as_leads(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from kaiken import tools as tools_module
    from kaiken.sandbox import CommandResult
    from kaiken.tools import ToolOptions, _terminal

    h = _harness(tmp_path)
    fake = SimpleNamespace(
        run_shell=lambda command, **kw: CommandResult(1, GITLEAKS_OUTPUT, timed_out=False),
        network_note=lambda: "",
    )
    monkeypatch.setattr(tools_module, "_sandbox_for", lambda options: fake)
    out = _terminal(
        ToolOptions(),
        "gitleaks dir /workspace --no-banner --redact --exit-code 0 --verbose",
        harness=h,
    )
    assert "Lead, not proof" in out
    assert "Recorded 1 gitleaks lead" in out
    assert h.case()["surface"]["leads"][0]["tool"] == "gitleaks"
    assert h.case()["hypotheses"] == []
