"""Phase 4A: sandbox tool guide, pinned Dockerfile tools and new skill packs."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from kaiken import toolbox
from kaiken.errors import HarnessError
from kaiken.skills import list_skills, skill_text

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / "src" / "kaiken" / "data" / "sandbox" / "Dockerfile"
MAIN_SKILL = ROOT / "src" / "kaiken" / "data" / "skill" / "SKILL.md"
SKILL_COPY = ROOT / "skills" / "kaiken" / "SKILL.md"

TOOL_NAMES = [
    "nmap",
    "ffuf",
    "nuclei",
    "sqlmap",
    "httpx",
    "katana",
    "gitleaks",
    "osv-scanner",
    "opengrep",
    "jq",
]
NETWORK_TOOLS = {"nmap", "ffuf", "nuclei", "sqlmap", "httpx", "katana", "jq"}
PROJECT_TOOLS = {"gitleaks", "osv-scanner", "opengrep"}
PLACEHOLDERS = ("{target_url}", "{target_host}", "{target_port}")


def _dockerfile() -> str:
    return DOCKERFILE.read_text(encoding="utf-8")


def test_registry_lists_ten_tools():
    assert list(toolbox.tool_names()) == TOOL_NAMES
    assert set(toolbox.TOOLS) == set(TOOL_NAMES)
    for name in TOOL_NAMES:
        info = toolbox.get_tool(name)
        assert info.name == name
        assert len(info.purpose) >= 20
        assert info.example_command.strip()
        assert "\u2014" not in info.purpose + info.example_command
    with pytest.raises(HarnessError, match="unknown sandbox tool"):
        toolbox.get_tool("masscan")


def test_dockerfile_installs_and_wires_every_tool():
    dockerfile = _dockerfile()
    for package in (
        "nmap",
        "ffuf",
        "nuclei",
        "sqlmap",
        "jq",
        "httpx-toolkit",
        "katana",
        "gitleaks",
    ):
        assert re.search(rf"\b{re.escape(package)}\b", dockerfile), package
    assert "/usr/local/bin/httpx" in dockerfile
    assert "httpx-toolkit" in dockerfile
    assert "/usr/local/bin/osv-scanner" in dockerfile
    assert "/usr/local/bin/opengrep" in dockerfile
    assert toolbox.WORDLIST_PATH in dockerfile
    assert toolbox.OPENGREP_RULES_PATH in dockerfile
    assert "printf" in dockerfile
    assert "USER pentester" in dockerfile
    assert 'LABEL co.gotiq.sandbox.version="6"' in dockerfile
    assert "nuclei-templates/archive/refs/tags" in dockerfile
    assert "nuclei -tl -silent -duc" in dockerfile


def test_example_commands_are_templated_and_stay_in_scope():
    target_url = "http://127.0.0.1:8765"
    for name in TOOL_NAMES:
        info = toolbox.get_tool(name)
        command = info.example_command
        assert command.strip()
        if name in NETWORK_TOOLS:
            assert any(marker in command for marker in PLACEHOLDERS), name
        if name in PROJECT_TOOLS:
            assert "/workspace" in command, name
        assert "example.com" not in command
        assert "https://" not in command
        raw_urls = re.findall(r"http://[^\s\"']+", command)
        assert all(url.startswith("{target_url}") for url in raw_urls), name
        rendered = toolbox.format_command(
            name,
            target_url=target_url,
            target_host="127.0.0.1",
            target_port=8765,
        )
        assert "{target_" not in rendered, name
        for url in re.findall(r"https?://[^\s\"']+", rendered):
            assert url.startswith(target_url), (name, url)
        assert target_url in rendered or "127.0.0.1" in rendered or name in PROJECT_TOOLS
    assert toolbox.WORDLIST_PATH in toolbox.get_tool("ffuf").example_command
    assert toolbox.OPENGREP_RULES_PATH in toolbox.get_tool("opengrep").example_command
    sqlmap = toolbox.get_tool("sqlmap").example_command
    assert "--batch" in sqlmap
    assert re.search(r"--level(?:=|\s+)1\b", sqlmap)
    assert re.search(r"--risk(?:=|\s+)1\b", sqlmap)


NOISY_SAMPLES = {
    "nmap": (
        "Starting Nmap 7.95 ( https://nmap.org )\n"
        "Nmap scan report for 127.0.0.1\n"
        "Host is up (0.00020s latency).\n"
        "Other addresses for 127.0.0.1 (not scanned): 127.0.0.1\n"
        + "".join(f"DEBUG noise line {i} ignore this row\n" for i in range(40))
        + "PORT     STATE SERVICE VERSION\n"
        "8765/tcp open  http    Kaiken local range\n"
        "Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel\n"
    ),
    "ffuf": (
        "        /'___\\  /'___\\           /'___\\\n"
        "       /\\ \\__/ /\\ \\__/  __  __  /\\ \\__/\n"
        + "".join(
            f"noise row {i} ------------------------------------------------------------------\n"
            for i in range(30)
        )
        + "admin                   [Status: 403, Size: 22, Words: 4, Lines: 1, Duration: 4ms]\n"
        "openapi.json            [Status: 200, Size: 5120, Words: 20, Lines: 9, Duration: 5ms]\n"
        "                        [Status: 404, Size: 0, Words: 1, Lines: 1, Duration: 1ms]\n"
    ),
    "nuclei": (
        "[INF] Templates loaded for current scan: 12456\n"
        + "".join(f"[DBG] noise template debug {i}\n" for i in range(40))
        + "[http-missing-security-headers] [http] [info] http://127.0.0.1:8765\n"
        "[tech-detect:python] [http] [info] http://127.0.0.1:8765\n"
    ),
    "sqlmap": (
        "        ___\n"
        " ___ ___[.]_____ ___ ___  {1.8.2#stable}\n"
        + "".join(f"[DEBUG] noise log row {i}\n" for i in range(40))
        + "[INFO] testing connection to the target URL\n"
        "[INFO] GET parameter 'id' appears to be 'AND boolean-based blind' injectable\n"
        "Parameter: id (GET)\n"
        "    Type: boolean-based blind\n"
        "    Title: AND boolean-based blind - WHERE or HAVING clause\n"
        "    Payload: id=1 AND 1768=1768\n"
        "[INFO] the back-end DBMS is SQLite\n"
    ),
    "httpx": (
        "".join(
            f"noise line {i} -------------------------------------------------------------------\n"
            for i in range(30)
        )
        + "http://127.0.0.1:8765 [200] [Kaiken range] [application/json]\n"
    ),
    "katana": (
        "".join(f"[INF] noise crawler status {i}\n" for i in range(40)) + "http://127.0.0.1:8765/\n"
        "http://127.0.0.1:8765/openapi.json\n"
        "http://127.0.0.1:8765/api/orders/1\n"
    ),
    "gitleaks": (
        "".join(f"INF noise scan progress row {i}\n" for i in range(40))
        + "Finding:     FAKE_KEY = 'FAKE-DEBUG-SECRET-do-not-use'\n"
        "Secret:      FAKE-DEBUG-SECRET-do-not-use\n"
        "RuleID:      generic-api-key\n"
        "File:        app/config.py\n"
        "Line:        12\n"
        "leaks found: 1\n"
    ),
    "osv-scanner": (
        "".join(f"Scanning noise row {i}\n" for i in range(40))
        + "Total 1 package affected by 1 known vulnerability\n"
        "Package: urllib3@1.26.0\n"
        "Vulnerability: GHSA-xxxx-yyyy-zzzz\n"
        "Summary: urllib3 allows request smuggling\n"
        "Fixed versions: 1.26.5\n"
    ),
    "opengrep": (
        "".join(f"Scanning noise progress row {i}\n" for i in range(40)) + "  > app/handler.py:12\n"
        "    kaiken-python-eval: Review eval call for untrusted input.\n"
        "Ran 5 rules on 42 files: 1 finding.\n"
    ),
    "jq": (
        "/admin\n"
        "/api/debug/config\n"
        "/api/orders/{id}\n"
        "/openapi.json\n" + "".join(f"/noise/{i}/{'x' * 40}\n" for i in range(40))
    ),
}

KEY_LINES = {
    "nmap": "8765/tcp open",
    "ffuf": "openapi.json",
    "nuclei": "http-missing-security-headers",
    "sqlmap": "injectable",
    "httpx": "http://127.0.0.1:8765",
    "katana": "/api/orders/1",
    "gitleaks": "RuleID",
    "osv-scanner": "GHSA-xxxx-yyyy-zzzz",
    "opengrep": "kaiken-python-eval",
    "jq": "/api/orders/{id}",
}


def test_summary_shortens_noisy_output_and_marks_leads():
    assert toolbox.MAX_SUMMARY_CHARS <= 1000
    for name in TOOL_NAMES:
        noisy = NOISY_SAMPLES[name]
        summary = toolbox.summarize_output(name, noisy)
        assert isinstance(summary, str)
        assert len(summary) <= toolbox.MAX_SUMMARY_CHARS, name
        assert len(summary) < len(noisy) or len(noisy) < toolbox.MAX_SUMMARY_CHARS, name
        assert "lead" in summary.lower(), name
        assert "not proof" in summary.lower(), name
        assert KEY_LINES[name] in summary, (name, summary)
        assert "\x1b" not in summary
    limited = toolbox.summarize_output("ffuf", NOISY_SAMPLES["ffuf"], limit=180)
    assert len(limited) <= 180
    assert "lead" in limited.lower() and "not proof" in limited.lower()
    empty = toolbox.summarize_output("nmap", "")
    assert "lead" in empty.lower() and "not proof" in empty.lower()
    assert empty.strip()
    with pytest.raises(HarnessError, match="unknown sandbox tool"):
        toolbox.summarize_output("masscan", "x")


def test_pinned_binaries_have_versions_urls_and_checksums():
    dockerfile = _dockerfile()
    assert "ARG TARGETARCH" in dockerfile
    assert "OSV_SCANNER_VERSION=v2.8.1" in dockerfile
    assert "OPENGREP_VERSION=v2.2.0" in dockerfile
    assert "github.com/google/osv-scanner/releases/download/${OSV_SCANNER_VERSION}" in dockerfile
    assert "github.com/opengrep/opengrep/releases/download/${OPENGREP_VERSION}" in dockerfile
    for asset in (
        "osv-scanner_linux_amd64",
        "osv-scanner_linux_arm64",
        "osv-scanner_SHA256SUMS",
        "opengrep_linux_x86",
        "opengrep_linux_aarch64",
    ):
        assert asset in dockerfile, asset
    for digest in (
        "57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f",
        "883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc",
        "c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74",
        "135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca",
    ):
        assert len(digest) == 64
        assert digest in dockerfile
    assert dockerfile.count("sha256sum -c") >= 2
    assert "amd64" in dockerfile and "arm64" in dockerfile
    assert "aarch64" in dockerfile and "x86" in dockerfile
    assert "/releases/latest" not in dockerfile
    assert "curl -fsSL" in dockerfile


def test_which_tool_when_guide_is_early_in_main_skill():
    text = MAIN_SKILL.read_text(encoding="utf-8")
    assert text == SKILL_COPY.read_text(encoding="utf-8")
    heading = "## Which tool, when"
    assert heading in text
    start = text.index(heading)
    assert start < text.index("## Tools")
    assert text[:start].count("\n") < 100
    section = text[start : text.index("\n## ", start + len(heading))]
    lowered = section.lower()
    for name in TOOL_NAMES:
        assert name in section, name
    assert "lead" in lowered and "never proof" in lowered
    assert "recorded attack" in lowered
    assert "control" in lowered
    assert "code-decided" in lowered
    assert "sandbox" in lowered


NEW_PACKS = {
    "ai-agent-security": [
        "prompt injection",
        "indirect",
        "untrusted",
        "exfil",
        "over-permission",
        "approval",
        "sandbox",
    ],
    "mcp-servers": [
        "tool poisoning",
        "token passthrough",
        "after approval",
        "config",
        "name clash",
        "supply chain",
    ],
}


def test_new_skill_packs_cover_agent_and_mcp_security():
    installed = {item.name for item in list_skills()}
    assert {"ai-agent-security", "mcp-servers"} <= installed
    for name, topics in NEW_PACKS.items():
        text = skill_text(name)
        assert text.startswith(f"---\nname: {name}\n")
        assert "description:" in text.split("---", 2)[1]
        assert "\u2014" not in text
        lowered = text.lower()
        for topic in topics:
            assert topic in lowered, (name, topic)
        assert "proof rule" in lowered
        assert "false positive" in lowered
        assert "own claim" in lowered
        assert "planted secret" in lowered
        assert "callback" in lowered
        assert "unauthorized tool" in lowered
        assert "recorded difference" in lowered
        assert "sources" in lowered
        assert "```" in text
        urls = re.findall(r"https?://[^\s)>]+", text)
        assert urls
        assert any("owasp.org" in url for url in urls), name
        if name == "mcp-servers":
            assert any("modelcontextprotocol.io" in url for url in urls)
        assert "test steps" in lowered or "## test" in lowered


def test_dockerfile_fixes_nmap_and_ships_small_nuclei_set():
    dockerfile = _dockerfile()
    assert "setcap -r /usr/lib/nmap/nmap" in dockerfile
    assert 'exec /usr/lib/nmap/nmap "$@"' in dockerfile
    assert 'LABEL co.gotiq.sandbox.version="6"' in dockerfile
    assert toolbox.NUCLEI_TEMPLATES_PATH in dockerfile
    assert "http-missing-security-headers.yaml" in dockerfile
    for name in TOOL_NAMES:
        if name in NETWORK_TOOLS:
            assert any(
                marker in toolbox.get_tool(name).example_command for marker in PLACEHOLDERS
            ), name
    assert "-t " + toolbox.NUCLEI_TEMPLATES_PATH in toolbox.get_tool("nuclei").example_command
    assert "--verbose" in toolbox.get_tool("gitleaks").example_command


def test_summary_handles_real_tool_output_lines():
    real = {
        "ffuf": "admin\napi/debug/config\napi/orders/1\nopenapi.json\n",
        "sqlmap": "[19:24:07] [CRITICAL] not authorized, try to provide right HTTP authentication type and valid credentials (401).\n",
        "gitleaks": "Finding:     token = 'REDACTED\nRuleID:      github-pat\nFile:        /tmp/gl/leak.txt\nLine:        1\n7:24PM WRN leaks found: 1\n",
        "osv-scanner": "Error running vulnmatch/osvdev enricher: dial tcp: lookup api.osv.dev: network is unreachable\nTotal 0 packages affected by 0 known vulnerabilities (0 Critical, 0 High, 0 Medium, 0 Low, 0 Unknown) from 0 ecosystems.\n",
        "opengrep": "/workspace/vuln.py\n\n  warn  opt.kaiken.rules.kaiken-python-eval\n  Review eval call for untrusted input.\n",
    }
    expected = {
        "ffuf": "api/debug/config",
        "sqlmap": "not authorized",
        "gitleaks": "RuleID",
        "osv-scanner": "Error running",
        "opengrep": "/workspace/vuln.py",
    }
    for name, raw in real.items():
        summary = toolbox.summarize_output(name, raw)
        assert "Lead, not proof" in summary, (name, summary)
        assert expected[name] in summary, (name, summary)


def test_sandbox_tool_output_adds_short_lead_summary(monkeypatch):
    from types import SimpleNamespace

    from kaiken import tools as tools_module
    from kaiken.sandbox import CommandResult
    from kaiken.tools import ToolOptions, _terminal

    nmap_fake = SimpleNamespace(
        run_shell=lambda command, **kw: CommandResult(
            0,
            "Nmap scan report for 127.0.0.1\n8765/tcp open http\n",
            timed_out=False,
        ),
        network_note=lambda: "",
    )
    monkeypatch.setattr(tools_module, "_sandbox_for", lambda options: nmap_fake)
    out = _terminal(ToolOptions(), "nmap -sT -Pn -p 8765 127.0.0.1")
    assert "Lead, not proof" in out
    assert "8765/tcp open" in out

    jq_fake = SimpleNamespace(
        run_shell=lambda command, **kw: CommandResult(
            0, "/admin\n/api/debug/config\n", timed_out=False
        ),
        network_note=lambda: "",
    )
    monkeypatch.setattr(tools_module, "_sandbox_for", lambda options: jq_fake)
    out2 = _terminal(
        ToolOptions(), "curl -s http://127.0.0.1:8765/openapi.json | jq -r '.paths | keys[]'"
    )
    assert "Lead, not proof" in out2
    assert "/api/debug/config" in out2

    plain_fake = SimpleNamespace(
        run_shell=lambda command, **kw: CommandResult(0, "hello\n", timed_out=False),
        network_note=lambda: "",
    )
    monkeypatch.setattr(tools_module, "_sandbox_for", lambda options: plain_fake)
    assert "Lead, not proof" not in _terminal(ToolOptions(), "echo hello")


def test_sqlmap_and_osv_commands_work_against_the_range_offline():
    dockerfile = _dockerfile()
    sqlmap = toolbox.get_tool("sqlmap").example_command
    assert "{target_url}/?id=1" in sqlmap
    assert "X-User" not in sqlmap
    osv = toolbox.get_tool("osv-scanner").example_command
    assert "--offline-vulnerabilities" in osv
    assert "--offline" in osv
    assert "--download-offline-databases" in dockerfile
    assert "osv-seed" in dockerfile
    honest = toolbox.summarize_output(
        "osv-scanner",
        "Scanned /workspace/requirements.txt file and found 1 package\n"
        "Error running vulnmatch/osvdev enricher: dial tcp: lookup api.osv.dev: "
        "network is unreachable\n"
        "Total 0 packages affected by 0 known vulnerabilities (0 Critical, 0 High, "
        "0 Medium, 0 Low, 0 Unknown) from 0 ecosystems.\n",
    )
    assert "Lead, not proof" in honest
    assert "Error running" in honest or "network is unreachable" in honest
    assert "do not treat as clean" in honest
    assert "Total 0 packages affected" not in honest
    table = toolbox.summarize_output(
        "osv-scanner",
        "Total 1 package affected by 2 known vulnerabilities from 1 ecosystem.\n"
        "+---------+\n"
        "| https://osv.dev/GHSA-aaaa-bbbb-cccc |      |         |\n"
        "| https://osv.dev/PYSEC-2018-2        | 6.1  | PyPI    |\n",
    )
    assert "GHSA-aaaa-bbbb-cccc" not in table
    assert "PYSEC-2018-2" in table
    assert "6.1" in table
