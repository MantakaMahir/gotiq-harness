"""Phase 5 docs, CLI edges, CI and contributor health tests."""

from __future__ import annotations

import json
import shlex
from pathlib import Path

import pytest

import kaiken
from kaiken.cli import (
    EXIT_ERROR,
    EXIT_FINDINGS,
    EXIT_OK,
    EXIT_UNFINISHED,
    EXIT_USAGE,
    main,
)
from kaiken.doctor import FAIL, run_checks
from kaiken.range import make_range_server
from kaiken.service import Harness

# ---- 5.10 exit codes -------------------------------------------------------


def test_usage_exit_code_is_separate_from_finding_code(capsys):
    assert EXIT_USAGE == 64
    assert EXIT_FINDINGS == 2
    with pytest.raises(SystemExit) as exc:
        main(["scan", "--target", "http://127.0.0.1:9"])
    assert exc.value.code == EXIT_USAGE
    assert "usage:" in capsys.readouterr().err


def test_help_documents_exit_codes(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    text = capsys.readouterr().out
    assert "64" in text
    assert "usage" in text.lower()
    assert "2" in text
    with pytest.raises(SystemExit) as exc:
        main(["scan", "--help"])
    assert exc.value.code == 0
    scan_help = capsys.readouterr().out
    assert "64" in scan_help
    assert "unfinished" in scan_help.lower()


# ---- 5.10 rough CLI edges --------------------------------------------------


def test_runs_prints_multiline_task_on_one_line(tmp_path, capsys):
    store = Harness(tmp_path).store
    task = "first line\nsecond line that is quite long " + ("x" * 120)
    store.save_run_summary(
        "run-20260102-000000-aaaa",
        {
            "id": "run-20260102-000000-aaaa",
            "status": "final",
            "stage": "report",
            "model": "scripted",
            "turns": 3,
            "task": task,
            "started_at": "2026-01-02T00:00:00+00:00",
        },
    )
    assert main(["runs", "--path", str(tmp_path)]) == EXIT_OK
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert len(lines) == 1
    assert "\n" not in lines[0]
    assert lines[0].endswith("...")
    assert "first line second line" in lines[0]


def test_init_refuses_missing_project_folder(tmp_path, capsys):
    missing = tmp_path / "typo"
    assert main(["init", "--path", str(missing)]) == EXIT_ERROR
    assert not missing.exists()
    err = capsys.readouterr().err
    assert "does not exist" in err


@pytest.mark.parametrize(
    "argv",
    [
        ["set", "title", "x"],
        ["add", "scope.allow", "http://127.0.0.1:9"],
        ["mode", "pro"],
        ["advance"],
        ["close", "--reason", "no finding"],
        ["surface", "--skip", "EP-1", "--reason", "wont test"],
        [
            "hypothesis",
            "add",
            "--title",
            "t",
            "--bug-class",
            "b",
            "--target",
            "GET /x",
            "--why",
            "w",
            "--impact",
            "i",
            "--test-plan",
            "p",
        ],
        ["evidence", "add", "--kind", "request", "--summary", "s"],
    ],
)
def test_commands_without_a_case_leave_no_lock_artifacts(tmp_path, argv, capsys):
    assert main([*argv, "--path", str(tmp_path)]) == EXIT_ERROR
    assert not (tmp_path / ".kaiken").exists()
    assert "No Kaiken case" in capsys.readouterr().err


def test_doctor_reports_missing_project_folder(tmp_path, capsys):
    missing = tmp_path / "missing"
    results = run_checks(missing)
    assert len(results) == 1
    assert results[0].status == FAIL
    assert "does not exist" in results[0].detail
    assert main(["doctor", "--path", str(missing), "--json"]) == EXIT_ERROR
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["checks"][0]["id"] == "project_folder"


def test_install_checks_config_before_creating_a_case(tmp_path, capsys):
    bad = "{ this is not valid json"
    config = tmp_path / ".mcp.json"
    config.write_text(bad, encoding="utf-8")
    assert main(["install", "claude", "--path", str(tmp_path)]) == EXIT_ERROR
    assert not (tmp_path / ".kaiken").exists()
    assert config.read_text(encoding="utf-8") == bad
    assert "not valid JSON" in capsys.readouterr().err


def test_install_preflight_rejects_bad_config_shape_before_creating_case(tmp_path, capsys):
    shapes = [
        ("claude", ".mcp.json", "[]", "JSON object"),
        ("claude", ".mcp.json", '{"mcpServers": []}', "mcpServers is not an object"),
        ("opencode", "opencode.json", '{"mcp": "oops"}', "mcp is not an object"),
        ("opencode", "opencode.json", '{"mcp": {"servers": []}}', "mcp.servers is not an object"),
    ]
    for index, (host, rel, text, expected) in enumerate(shapes):
        project = tmp_path / f"case-{index}"
        project.mkdir()
        config = project / rel
        config.write_text(text, encoding="utf-8")
        assert main(["install", host, "--path", str(project)]) == EXIT_ERROR
        assert not (project / ".kaiken").exists()
        assert config.read_text(encoding="utf-8") == text
        assert expected in capsys.readouterr().err


def test_install_preflight_rejects_unreadable_config_path(tmp_path, capsys):
    project = tmp_path / "dir-config"
    project.mkdir()
    (project / ".mcp.json").mkdir()
    assert main(["install", "claude", "--path", str(project)]) == EXIT_ERROR
    assert not (project / ".kaiken").exists()
    assert "cannot edit" in capsys.readouterr().err


def test_setup_preflight_rejects_bad_config_shape_before_creating_case(tmp_path, capsys):
    project = tmp_path / "setup-bad-shape"
    project.mkdir()
    (project / ".claude").mkdir()
    config = project / ".mcp.json"
    config.write_text("[]", encoding="utf-8")
    assert main(["setup", "--path", str(project)]) == EXIT_ERROR
    assert not (project / ".kaiken").exists()
    assert config.read_text(encoding="utf-8") == "[]"


def test_setup_refuses_missing_project_folder(tmp_path, capsys):
    missing = tmp_path / "missing"
    assert main(["setup", "--path", str(missing)]) == EXIT_ERROR
    assert not missing.exists()
    assert "does not exist" in capsys.readouterr().err


# ---- 5.10 second range on the same port ------------------------------------


def test_second_range_on_same_port_errors_clearly():
    with make_range_server(mode="vulnerable") as first:
        with pytest.raises(OSError) as exc:
            make_range_server(port=first.port, mode="fixed")
        message = str(exc.value)
        assert "cannot bind" in message
        assert str(first.port) in message
        # The first range keeps serving its own mode.
        from urllib.request import urlopen

        body = json.loads(urlopen(first.url + "/", timeout=5).read().decode("utf-8"))
        assert body["mode"] == "vulnerable"


# ---- 5.25 README quick start, linked retest and SARIF fields ---------------

ROOT = Path(__file__).resolve().parents[1]


def _quick_start_commands() -> list[str]:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    quick = text.split("## Quick start", 1)[1].split("To run the steps by hand", 1)[0]
    block = quick.split("```bash", 1)[1].split("```", 1)[0]
    joined = block.replace("\\\n", " ")
    commands = []
    for line in joined.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        commands.append(line.split(" #", 1)[0].strip())
    return commands


def test_readme_quick_start_commands_run_with_scripted_provider(tmp_path, monkeypatch, capsys):
    from kaiken.providers import ModelTurn, Provider

    lines = _quick_start_commands()
    assert any("kaiken.range --port 8765" in line for line in lines)
    assert any("uv sync --extra mcp" in line for line in lines)
    setup_cmd = next(line for line in lines if line.endswith("kaiken setup"))
    assert setup_cmd == "uv run --extra mcp kaiken setup"
    doctor_cmd = next(line for line in lines if " kaiken doctor" in line)
    assert "--extra mcp" in doctor_cmd
    scan_cmd = next(line for line in lines if " kaiken scan " in line)
    assert "--model" in scan_cmd
    assert "--no-sandbox" in scan_cmd
    assert "--authorized-by" in scan_cmd
    assert "YOUR-MODEL" in scan_cmd

    project = tmp_path / "project"
    project.mkdir()
    assert main(["setup", "--path", str(project)]) == EXIT_OK
    monkeypatch.setattr("kaiken.doctor.docker_available", lambda: (False, "test"))
    monkeypatch.setattr("kaiken.doctor.image_exists", lambda image: False)
    assert main(["doctor", "--path", str(project)]) == EXIT_OK
    capsys.readouterr()

    class QuietProvider(Provider):
        def __init__(self) -> None:
            super().__init__("scripted-docs")

        def first_turn(self, *, system, user, tools):
            return ModelTurn(text="Nothing else to test.")

        def next_turn(self, *, results, tools):
            return ModelTurn(text="Stopping as scripted.")

    captured: dict[str, object] = {}

    def fake_provider(**kwargs):
        captured.update(kwargs)
        return QuietProvider()

    monkeypatch.setattr("kaiken.cli.resolve_provider", fake_provider)
    with make_range_server(mode="vulnerable") as server:
        tokens = shlex.split(scan_cmd)
        assert tokens[:6] == ["uv", "run", "--extra", "mcp", "kaiken", "scan"]
        args = tokens[6 - 1 :]
        args = tokens[tokens.index("kaiken") + 1 :]
        args[args.index("--target") + 1] = server.url
        args[args.index("--model") + 1] = "scripted-model"
        args.extend(["--path", str(project), "--quiet"])
        code = main(args)
    err = capsys.readouterr().err
    assert code == EXIT_UNFINISHED
    assert captured["model"] == "scripted-model"
    assert "[Kaiken scan] case" in err
    assert "INCOMPLETE" in err


def _harness_with_report(tmp_path: Path) -> Harness:
    h = Harness(tmp_path)
    h.init(name="Shop", track="engineer", mode="pro")
    h.set_field("scope.authorization", "Self-owned test application")
    h.set_field("scope.allow", ["https://shop.example.test"])
    h.set_field("scope.budget", {"max_requests": 20})
    h.set_field("scope.rules", ["Read-only tests only."])
    h.advance()
    h.set_field("map.assets", ["web"])
    h.set_field("map.entrypoints", ["GET /account"])
    h.set_field("map.trust_boundaries", ["internet -> app"])
    h.advance()
    h.add_hypothesis(
        title="IDOR on account",
        bug_class="broken access control",
        target="GET /account",
        why="No ownership check.",
        impact="Read another user's card.",
        test_plan="Request another user's account.",
        severity="medium",
    )
    h.advance()
    h.add_evidence(
        kind="request",
        summary="User 1 reads user 3's card",
        hypothesis_id="H-1",
        redacted=True,
    )
    h.prove_hypothesis(
        "H-1",
        "User 1 reads user 3's card by changing user_id.",
        ["E-1"],
        steps=["Request /account?user_id=3 as user 1."],
        fix="Check ownership before returning the row.",
        verification="Repeat and expect 404.",
        severity="medium",
    )
    h.advance()
    h.set_field(
        "report",
        json.dumps(
            {
                "title": "Any user can read another user's card",
                "severity": "medium",
                "summary": "The account endpoint skips the ownership check.",
                "steps": ["Request /account?user_id=3 as user 1."],
                "impact": "A user can read another user's card.",
                "fix": "Check ownership before returning the row.",
                "verification": "Repeat and expect 404.",
                "hypothesis_id": "H-1",
                "evidence_ids": ["E-1"],
                "private": True,
            }
        ),
    )
    assert h.advance().startswith("Advanced to")
    return h


def test_linked_retest_evidence_does_not_break_the_report_gate(tmp_path):
    from kaiken.gates import report_evidence, report_recorded

    h = _harness_with_report(tmp_path)
    h.set_field(
        "fix",
        json.dumps({"proposal": "Check ownership before returning the row.", "owner": "backend"}),
    )
    assert h.advance().startswith("Advanced to Verify")
    # Natural retest evidence linked to the finding (the R-1 path).
    assert "E-2" in h.add_evidence(
        kind="response",
        summary="Repeat request after the fix returns 404.",
        reference="GET /account?user_id=3 -> 404",
        hypothesis_id="H-1",
        redacted=True,
    )
    case = h.case()
    assert "E-2" in case["hypotheses"][0]["evidence_ids"]
    assert report_evidence(case).ok
    assert report_recorded(case) is True
    h.set_field(
        "retest",
        json.dumps(
            {
                "security_property": "A session can read only its own account.",
                "revision": "abc1234",
                "outcome": "not_reproduced",
                "poc_passed": False,
                "property_passed": True,
                "evidence_ids": ["E-2"],
            }
        ),
    )
    assert h.advance().startswith("Advanced to Close")
    h.set_field(
        "retro",
        json.dumps({"learned": "Ownership checks belong at the data fetch.", "pattern": "IDOR"}),
    )
    assert "Case closed" in h.advance()
    assert h.case()["status"] == "closed"


XSS_CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"


def test_sarif_fields_required_for_github_code_scanning(tmp_path):
    from kaiken.report import sarif_report

    h = _harness_with_report(tmp_path)
    (tmp_path / "src").mkdir(exist_ok=True)
    (tmp_path / "src" / "app.py").write_text(
        "".join(f"line {number}\n" for number in range(1, 43)), encoding="utf-8"
    )
    h.set_field("report.cwe", "CWE-79")
    h.set_field("report.cvss", XSS_CVSS)
    h.set_field("report.file", "src/app.py")
    h.set_field("report.line", 42)
    sarif = json.loads(sarif_report(h.case()))
    run = sarif["runs"][0]
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["id"] == "CWE-79"
    assert rule["help"]["text"]
    assert rule["helpUri"] == "https://cwe.mitre.org/data/definitions/79.html"
    assert rule["properties"]["security-severity"] == "6.1"
    result = run["results"][0]
    assert result["partialFingerprints"]["kaikenFinding/v1"]
    location = result["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "src/app.py"
    assert location["physicalLocation"]["region"]["startLine"] == 42
    assert result["properties"]["has_physical_location"] is True


def test_sarif_web_target_uses_logical_location_and_says_so(tmp_path):
    from kaiken.report import sarif_report

    h = _harness_with_report(tmp_path)
    sarif = json.loads(sarif_report(h.case()))
    run = sarif["runs"][0]
    rule = run["tool"]["driver"]["rules"][0]
    result = run["results"][0]
    assert "physicalLocation" not in result["locations"][0]
    assert result["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == "GET /account"
    assert result["properties"]["has_physical_location"] is False
    assert "security-severity" not in rule["properties"]
    assert result["partialFingerprints"]["kaikenFinding/v1"]
    note = run["properties"]["github_code_scanning_note"]
    assert "GitHub code scanning" in note and "physicalLocation" in note


# ---- 5.26 sandbox image, pinned base and CI --------------------------------


def test_dockerfile_pins_one_base_image_by_digest_and_matches_label():
    import re

    text = (ROOT / "src/kaiken/data/sandbox/Dockerfile").read_text(encoding="utf-8")
    froms = [line for line in text.splitlines() if line.startswith("FROM ")]
    assert len(froms) == 1
    assert re.search(r"FROM \S+@sha256:[0-9a-f]{64}$", froms[0])
    assert 'LABEL co.gotiq.sandbox.version="6"' in text


def test_sandbox_image_workflow_builds_weekly_runs_ten_examples_and_never_publishes():
    yaml = pytest.importorskip("yaml")
    data = yaml.safe_load(
        (ROOT / ".github/workflows/sandbox-image.yml").read_text(encoding="utf-8")
    )
    triggers = data.get(True, data.get("on"))
    assert any("cron" in item for item in triggers["schedule"])
    jobs = data["jobs"]
    steps = [step for job in jobs.values() for step in job["steps"]]
    runs = "\n".join(str(step.get("run", "")) for step in steps)
    uses = "\n".join(str(step.get("uses", "")) for step in steps)
    assert "uv run kaiken sandbox build" in runs
    pytest_step = next(
        step for step in steps if "pytest tests/test_sandbox_docker.py" in step.get("run", "")
    )
    env = pytest_step["env"]
    assert env["KAIKEN_DOCKER_TESTS"] == "1"
    assert env["KAIKEN_REAL_IMAGE_EXAMPLES"] == "1"
    lowered = (runs + "\n" + uses).lower()
    for forbidden in ("docker push", "docker/login-action", "build-push-action", "ghcr.io", "pypi"):
        assert forbidden not in lowered


def test_ci_runs_full_checks_on_linux_windows_and_macos():
    yaml = pytest.importorskip("yaml")
    data = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    job = data["jobs"]["test"]
    matrix = job["strategy"]["matrix"]
    assert matrix["os"] == ["ubuntu-latest"]
    assert matrix["python-version"] == ["3.11", "3.12", "3.13"]
    included = {(row["os"], row["python-version"]) for row in matrix["include"]}
    assert ("windows-latest", "3.12") in included
    assert ("macos-latest", "3.12") in included
    runs = "\n".join(str(step.get("run", "")) for step in job["steps"])
    for command in (
        "uv run ruff check src tests evals",
        "uv run ruff format --check src tests evals",
        "uv run mypy",
        "uv run pytest",
    ):
        assert command in runs


# ---- 5.27 contributor files and thin spots ---------------------------------


def test_contributor_health_files_exist_and_agree():
    yaml = pytest.importorskip("yaml")
    coc = (ROOT / "CODE_OF_CONDUCT.md").read_text(encoding="utf-8")
    assert "Contributor Covenant" in coc
    assert "hello@gotiq.co" in coc
    assert "version/2/1" in coc
    owners = (ROOT / "CODEOWNERS").read_text(encoding="utf-8")
    assert "* @MantakaMahir" in owners
    dependabot = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text(encoding="utf-8"))
    assert dependabot["version"] == 2
    ecosystems = {item["package-ecosystem"]: item for item in dependabot["updates"]}
    assert set(ecosystems) == {"uv", "docker", "github-actions"}
    assert all(item["schedule"]["interval"] == "weekly" for item in ecosystems.values())
    docker_dir = ecosystems["docker"]["directory"].lstrip("/")
    assert (ROOT / docker_dir / "Dockerfile").is_file()
    template = (ROOT / ".github/PULL_REQUEST_TEMPLATE.md").read_text(encoding="utf-8")
    assert "src tests evals" in template
    contributing = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    assert "CODE_OF_CONDUCT.md" in contributing
    assert "Dependabot" in contributing
    for term in ("macOS", "Sandbox", "Soak", "src tests evals"):
        assert term in contributing
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "[CONTRIBUTING.md](CONTRIBUTING.md)" in readme
    assert "[SECURITY.md](SECURITY.md)" in readme
    assert "[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)" in readme


def test_scope_refuses_backslash_and_encoded_after_one_decode_paths():
    from kaiken.scope import in_scope, normalize_path, parse_http_url, path_kind, scope_targets

    assert normalize_path("/api\\admin") is None
    assert normalize_path("/api/%5cadmin") is None
    assert normalize_path("/api/%252e%252e/admin") is None
    assert normalize_path("/api/%25252e%25252e/admin") is None
    assert path_kind("/api\\admin") == ("invalid", "backslash")
    assert path_kind("/api/%2e%2e/admin") == ("traversal", "/api/%2e%2e/admin")
    assert path_kind("/api/%252e%252e/admin") == ("traversal", "/api/%252e%252e/admin")
    assert parse_http_url("http://127.0.0.1:9/api\\admin") is None
    assert parse_http_url("http://127.0.0.1:9/api\\..\\admin") is None
    base = "http://127.0.0.1:9"
    targets = scope_targets({"scope": {"allow": [base + "/api"]}})
    for bad in (
        base + "/api\\admin",
        base + "/api/%5cadmin",
        base + "/api/%252e%252e/admin",
        base + "/api/%25252e%25252e/admin",
        base + "/api/%252fadmin",
    ):
        assert not in_scope(bad, targets), bad
    assert in_scope(base + "/api/orders", targets)


def test_docs_keep_exit_codes_quick_start_and_stale_claims_honest():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for name in (
        "README.md",
        "docs/STAGES.md",
        "docs/LIVE_SCAN_RUNBOOK.md",
        "skills/kaiken/SKILL.md",
    ):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "64" in text, name
        assert "usage" in text.lower(), name
    assert "usage or argument error" in readme
    assert "found none of the scored bugs on Juice Shop" in readme
    reference = (ROOT / "docs/REFERENCE.md").read_text(encoding="utf-8")
    assert "usage or argument error" in reference
    for name in ("README.md", "skills/kaiken/SKILL.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        for old in ("claude-sonnet-4-5", "z-ai/glm-5.3", "llama3.2"):
            assert old not in text, (name, old)
    stages = (ROOT / "docs/STAGES.md").read_text(encoding="utf-8")
    assert "56 built-in security packs" in stages
    assert "46 built-in" not in stages and "all 46 packs" not in stages
    releasing = (ROOT / "docs/RELEASING.md").read_text(encoding="utf-8")
    tag = f"v{kaiken.__version__}"
    assert f"latest published tag is {tag}." in " ".join(releasing.split())
    install = f"git+https://github.com/GotiqLab/kaiken@{tag}"
    assert install in readme and install in reference
    benchmark = (ROOT / "docs/BENCHMARK.md").read_text(encoding="utf-8")
    assert "website comparison" not in benchmark
    for target in ("juice_shop", "vampi"):
        assert f"| 0.4.0 | direct, 10 min cap | {target} | 3 | 0.00 " in benchmark
    architecture = (ROOT / "docs/ARCHITECTURE.md").read_text(encoding="utf-8")
    assert "SPA JavaScript bundles and hidden endpoints are not parsed" not in architecture
    assert "read as text" in architecture
    for name in ("README.md", "docs/ARCHITECTURE.md", "docs/PLAN.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "does not ship scanner" in text or "does not ship SAST" in text, name
        assert "host package does not ship scanner engines" in text or "host package" in text, name
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "GitHub Security Advisories" in security
    assert security.index("GitHub Security Advisories") < security.index("hello@gotiq.co")
    coverage = (ROOT / "docs/SKILL_COVERAGE.md").read_text(encoding="utf-8")
    assert "| `tooling/sqlmap.md` | `recon-tooling`, `sql-injection` |" in coverage
    for pack in ("recon-tooling", "sql-injection"):
        pack_text = (ROOT / f"src/kaiken/data/skills/{pack}/SKILL.md").read_text(encoding="utf-8")
        assert "sqlmap" in pack_text
    assert "not how deep the coverage is" in coverage
    plan = (ROOT / "docs/PLAN.md").read_text(encoding="utf-8")
    assert "33 gates, 56 skill packs" in plan
    assert "54 MCP tools, 50 own-loop tools" in plan


# ---- helpers used by the remaining tests -----------------------------------
