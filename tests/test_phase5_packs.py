"""Phase 5 knowledge pack invariants: tools, approvals, facts, depth and counts."""

from __future__ import annotations

import re
from pathlib import Path

from gotiq.service import Harness
from gotiq.skills import list_skills, skill_text
from gotiq.tools import build_tools

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / "src" / "gotiq" / "data" / "sandbox" / "Dockerfile"

EXPECTED_PACKS = {
    "access-control-idor",
    "ai-agent-security",
    "api-security",
    "api-surface-testing",
    "argument-and-parser-edge-cases",
    "authentication-jwt",
    "browser-security",
    "business-logic-race",
    "cache-host-header-redirect",
    "clickjacking",
    "cloud-and-secrets",
    "cloud-providers",
    "command-injection-rce",
    "cors",
    "counterevidence-and-severity",
    "csrf",
    "desktop-apps",
    "expert-methodology",
    "exploit-chaining",
    "file-upload-path-traversal",
    "fix-verification",
    "framework-deep-dives",
    "graphql-and-websockets",
    "grpc",
    "header-injection",
    "http-request-smuggling",
    "identity-platforms",
    "information-disclosure",
    "kubernetes-and-containers",
    "ldap-and-xpath",
    "llm-and-ai-apps",
    "mass-assignment",
    "mcp-servers",
    "nosql-injection",
    "oauth-sso-saml",
    "observability-stacks",
    "passkeys",
    "php-and-aspnet",
    "planner-executor-discipline",
    "prototype-pollution",
    "query-language-injection",
    "recon-and-attack-surface",
    "recon-tooling",
    "resource-exhaustion",
    "saml",
    "scan-strategies",
    "session-mfa-ato",
    "source-audit-playbook",
    "sql-injection",
    "ssti-and-deserialization",
    "ssrf",
    "subdomain-takeover",
    "supply-chain-and-ci",
    "tooling-code-and-browser",
    "xss",
    "xxe",
}

REMOVED_PACKS = {"frameworks-and-source-review", "observability-and-desktop", "web-edge-cases"}

MCP_TOOLS = {
    "gotiq_init",
    "gotiq_status",
    "gotiq_next",
    "gotiq_case",
    "gotiq_explain",
    "gotiq_set",
    "gotiq_add",
    "gotiq_add_hypothesis",
    "gotiq_add_evidence",
    "gotiq_prove",
    "gotiq_record_finding",
    "gotiq_resolve",
    "gotiq_list_cases",
    "gotiq_new_case",
    "gotiq_use_case",
    "gotiq_approve",
    "gotiq_check",
    "gotiq_advance",
    "gotiq_close",
    "gotiq_report",
    "gotiq_http_request",
    "gotiq_http_replay",
    "gotiq_http_body",
    "gotiq_http_batch",
    "gotiq_websocket",
    "gotiq_http_cookies",
    "gotiq_http_history",
    "gotiq_http_diff",
    "gotiq_surface",
    "gotiq_surface_import",
    "gotiq_surface_sweep",
    "gotiq_js_routes",
    "gotiq_crawl",
    "gotiq_traffic_checks",
    "gotiq_surface_skip",
    "gotiq_surface_test",
    "gotiq_coverage",
    "gotiq_http_login",
    "gotiq_access_matrix",
    "gotiq_browser",
    "gotiq_oob",
    "gotiq_sandbox",
    "gotiq_skill",
    "gotiq_proof_script",
    "gotiq_retest",
    "gotiq_import_har",
}

HELPER_TOOLS = {"spawn_agent", "wait_agent", "list_agents", "stop_agent", "message_agent"}

# Command names supplied by apt packages or pinned binaries in the sandbox image.
PACKAGE_COMMANDS = {
    "curl": ["curl"],
    "wget": ["wget"],
    "git": ["git"],
    "jq": ["jq"],
    "ripgrep": ["rg"],
    "less": ["less"],
    "procps": ["ps"],
    "file": ["file"],
    "xxd": ["xxd"],
    "python3": ["python3", "python"],
    "dnsutils": ["dig", "nslookup"],
    "netcat-openbsd": ["nc"],
    "iproute2": ["ip"],
    "iputils-ping": ["ping"],
    "whois": ["whois"],
    "nmap": ["nmap"],
    "sqlmap": ["sqlmap"],
    "ffuf": ["ffuf"],
    "nuclei": ["nuclei"],
    "subfinder": ["subfinder"],
    "naabu": ["naabu"],
    "whatweb": ["whatweb"],
    "wafw00f": ["wafw00f"],
    "httpx-toolkit": ["httpx"],
    "katana": ["katana"],
    "gitleaks": ["gitleaks"],
    "tar": ["tar"],
}

OS_UTILITIES = {
    "sh",
    "bash",
    "gotiq",
    "base64",
    "printf",
    "echo",
    "cat",
    "grep",
    "sed",
    "awk",
    "head",
    "tail",
    "sort",
    "uniq",
    "wc",
    "cut",
    "tr",
    "find",
    "xargs",
    "tee",
    "timeout",
    "mktemp",
    "rm",
    "mkdir",
    "cp",
    "mv",
    "ls",
    "env",
    "sleep",
    "id",
    "hostname",
    "uname",
    "date",
    "touch",
    "chmod",
    "dd",
    "od",
    "strings",
    "which",
    "true",
    "false",
    "test",
    "expr",
    "sha256sum",
    "md5sum",
    "stat",
    "seq",
    "kill",
    "pwd",
    "whoami",
    "dirname",
    "basename",
    "nl",
    "diff",
    "cmp",
    "hexdump",
    "readlink",
    "realpath",
}

ABSENT_TOOLS = {
    "hurl",
    "hypothesis",
    "ast-grep",
    "tree-sitter",
    "trivy",
    "kubectl",
    "helm",
    "aws",
    "gcloud",
    "az",
    "govulncheck",
    "npm",
    "npx",
    "pnpm",
    "yarn",
    "bunx",
    "grpcurl",
    "grpcui",
    "evans",
    "ldapsearch",
    "smbclient",
    "masscan",
    "gobuster",
    "dirb",
    "wfuzz",
    "nikto",
    "jwt_tool",
    "hashcat",
    "hydra",
    "openssl",
    "ssh",
    "scp",
    "socat",
    "ncat",
}

SHELL_KEYWORDS = {
    "if",
    "for",
    "while",
    "do",
    "done",
    "then",
    "fi",
    "export",
    "set",
    "cd",
    "trap",
    "case",
    "esac",
    "function",
    "return",
    "exit",
    "else",
    "elif",
}


def _dockerfile_tools() -> set[str]:
    text = DOCKERFILE.read_text(encoding="utf-8")
    block = re.search(r"apt-get install[^\n]*\n(.*?)&& rm -rf", text, re.DOTALL)
    assert block, "could not find the apt install block in the Dockerfile"
    packages = re.findall(r"[a-z0-9][a-z0-9.+-]*", block.group(1))
    tools: set[str] = set()
    for package in packages:
        tools.update(PACKAGE_COMMANDS.get(package, []))
    for binary in re.findall(r"/usr/local/bin/([a-z0-9][a-z0-9-]*)", text):
        tools.add(binary)
    return tools


def _own_loop_tools(tmp_path: Path) -> set[str]:
    Harness(tmp_path).init()
    return {tool.name for tool in build_tools(Harness(tmp_path))}


def _all_pack_text() -> str:
    return "\n\n".join(skill_text(item.name) for item in list_skills())


def _sources_urls(text: str, name: str) -> list[str]:
    match = re.search(r"^## Sources\s*\n(.*?)(?=^## |\Z)", text, re.M | re.DOTALL)
    assert match, name
    urls = re.findall(r"https?://[^\s)>]+", match.group(1))
    assert urls, name
    assert all(url.startswith("https://") for url in urls), name
    return urls


def test_pack_count_and_names():
    names = [item.name for item in list_skills()]
    assert names == sorted(names)
    assert set(names) == EXPECTED_PACKS
    assert len(names) == 56
    assert not (set(names) & REMOVED_PACKS)


def test_every_pack_has_with_gotiq_section_and_approval(tmp_path):
    known = _own_loop_tools(tmp_path) | MCP_TOOLS | HELPER_TOOLS
    for item in list_skills():
        text = skill_text(item.name)
        match = re.search(r"^## With Gotiq\s*\n(.*?)(?=^## |\Z)", text, re.M | re.DOTALL)
        assert match, f"{item.name} has no '## With Gotiq' section"
        section = match.group(1)
        lowered = section.lower()
        assert "http-write" in lowered, item.name
        assert "approval" in lowered, item.name
        assert "never self-approve" in lowered, item.name
        named = {token for token in re.findall(r"`([a-z][a-z0-9_]*)`", section) if token in known}
        assert named, f"{item.name} With Gotiq section names no current Gotiq tool"
        assert "gotiq " in lowered or "(" in section, f"{item.name} has no ready call"


def test_pack_tools_exist_in_sandbox_image_or_gotiq_tools(tmp_path):
    docker_tools = _dockerfile_tools()
    for required in (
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
    ):
        assert required in docker_tools, required
    allowed = docker_tools | OS_UTILITIES
    candidates = allowed | ABSENT_TOOLS
    own = _own_loop_tools(tmp_path)
    for item in list_skills():
        text = skill_text(item.name)
        lowered = text.lower()
        for absent in ("hurl", "ast-grep", "tree-sitter", "trivy", "kubectl"):
            assert absent not in lowered, f"{item.name} still names absent tool {absent}"
        for absent in ABSENT_TOOLS:
            if f"`{absent}`" in text:
                raise AssertionError(f"{item.name} names absent tool `{absent}`")
        for token in re.findall(r"`([a-z][a-z0-9._-]*)`", text):
            if token in candidates:
                assert token in allowed or token in own or token in MCP_TOOLS, (
                    item.name,
                    token,
                )
        for lang, code in re.findall(r"```([a-z]*)\n(.*?)```", text, re.DOTALL):
            if lang not in {"bash", "sh", "shell", "console", "text", ""}:
                continue
            for line in code.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or stripped.startswith("$"):
                    stripped = stripped.lstrip("$ ").strip()
                if not stripped:
                    continue
                for part in re.split(r"\|\||&&|\||;", stripped):
                    words = part.strip().split()
                    if not words:
                        continue
                    first = words[0].strip("'\"")
                    if first in SHELL_KEYWORDS or "=" in first or first.startswith("("):
                        continue
                    if first in candidates:
                        assert first in allowed, f"{item.name} code block uses absent {first}"
        for token in re.findall(r"\b(gotiq_[a-z0-9_]+)\b", text):
            assert token in MCP_TOOLS, f"{item.name} names unknown MCP tool {token}"
        for unused in ("subfinder", "naabu"):
            assert unused not in lowered, f"{item.name} relies on {unused}"


def test_merged_and_split_packs_are_discoverable():
    loaded = {item.name for item in list_skills()}
    for name in (
        "framework-deep-dives",
        "observability-stacks",
        "desktop-apps",
        "argument-and-parser-edge-cases",
        "query-language-injection",
    ):
        assert name in loaded
    merged = skill_text("framework-deep-dives").lower()
    assert "source review" in merged and "source-aware" in merged
    assert "grafana" in skill_text("observability-stacks").lower()
    assert "electron" in skill_text("desktop-apps").lower()
    assert "argument injection" in skill_text("argument-and-parser-edge-cases").lower()
    assert "jsonpath" in skill_text("query-language-injection").lower()
    assert "weak password" in skill_text("authentication-jwt").lower()


def test_content_fixes():
    smuggling = skill_text("http-request-smuggling").lower()
    assert "separate connection" in smuggling
    assert "http/2 downgrade" in smuggling
    assert "pipelining control" in smuggling
    assert "a second own request on the same connection receives" not in smuggling

    tooling = skill_text("tooling-code-and-browser").lower()
    assert "fails on the vulnerable build" in tooling
    assert "passes on the fixed build" in tooling
    assert "passes against the vulnerable build and fails against the fixed build" not in tooling

    cloud = skill_text("cloud-providers").lower()
    assert "globally unique" in cloud
    assert "404" in cloud and "wrong region" in cloud and "not" in cloud
    assert "metadata: true" in cloud
    assert "no cloud cli" in cloud or "no cloud command-line client" in cloud
    secrets = skill_text("cloud-and-secrets").lower()
    assert "imdsv1" in secrets and "no special header" in secrets
    assert "azure" in secrets and "metadata: true" in secrets
    assert "metadata-flavor: google" in secrets
    assert "imdsv1" in cloud and ("no special header" in cloud or "without a token" in cloud)
    assert "metadata: true" in cloud

    strategies = skill_text("scan-strategies").lower()
    assert "not a `--mode diff` flag" in strategies or "not a --mode diff flag" in strategies
    assert "way to work" in strategies
    assert "`--mode diff`" not in strategies.replace("not a `--mode diff` flag", "")

    cache = skill_text("cache-host-header-redirect")
    assert "X-Original-URL" in cache
    assert "path override" in cache.lower()
    assert "not a host header" in cache.lower()

    pollution = skill_text("prototype-pollution")
    assert "Object.assign" in pollution
    assert "not the usual" in pollution.lower() or "not a global" in pollution.lower()

    jwt = skill_text("authentication-jwt")
    prove = re.search(r"^## (?:Prove it|Proof rule)\s*\n(.*?)(?=^## |\Z)", jwt, re.M | re.DOTALL)
    assert prove
    assert "expected safe result" not in prove.group(1).lower()

    csrf = skill_text("csrf").lower()
    assert "localhost" not in csrf
    assert "oob_start" in csrf and "text/html" in csrf


def test_deep_packs_have_payloads_results_sources_and_proof_rule():
    deep = [
        "recon-tooling",
        "tooling-code-and-browser",
        "http-request-smuggling",
        "file-upload-path-traversal",
        "graphql-and-websockets",
        "authentication-jwt",
        "oauth-sso-saml",
        "sql-injection",
        "xss",
    ]
    for name in deep:
        text = skill_text(name)
        lowered = text.lower()
        assert "```" in text, name
        assert "expected result" in lowered, name
        assert "## Proof rule" in text, name
        assert "## False positive check" in text, name
        assert "## Sources" in text, name
        assert "http-write" in lowered, name
        assert "## With Gotiq" in text, name
        _sources_urls(text, name)


def test_core_pack_techniques():
    jwt = skill_text("authentication-jwt").lower()
    for topic in (
        "kid",
        "jku",
        "x5u",
        "jwk",
        "weak secret",
        "aud",
        "iss",
        "alg:none",
        "rs256",
        "hs256",
    ):
        assert topic in jwt, topic

    oauth = skill_text("oauth-sso-saml").lower()
    for topic in ("redirect_uri", "pkce", "state", "nonce", "mix-up", "device"):
        assert topic in oauth, topic

    saml = skill_text("saml").lower()
    for topic in ("xsw", "signature", "replay", "audience", "destination", "comment"):
        assert topic in saml, topic

    sql = skill_text("sql-injection").lower()
    for topic in (
        "union",
        "boolean",
        "time-based",
        "second-order",
        "sqlmap",
        "sqlite",
        "postgresql",
        "mysql",
        "mssql",
        "oracle",
        "control",
    ):
        assert topic in sql, topic

    xss = skill_text("xss").lower()
    for topic in ("csp", "bypass", "context", "browser", "oob", "callback", "mutation"):
        assert topic in xss, topic


NEW_TOPICS = {
    "clickjacking": ["frame-ancestors", "x-frame-options", "overlay"],
    "passkeys": ["webauthn", "challenge", "rp id", "origin", "sign count"],
    "resource-exhaustion": ["rate limit", "timeout", "pagination", "bounded"],
    "cors": ["access-control-allow-origin", "credentials", "origin", "preflight"],
    "saml": ["xsw", "signature", "replay", "audience"],
    "grpc": ["http/2", "reflection", "protobuf", "status"],
    "ldap-and-xpath": ["ldap", "xpath", "blind", "*)(uid=*)"],
    "header-injection": ["crlf", "%0d%0a", "host", "split"],
    "php-and-aspnet": ["php", "__viewstate", "event validation", ".php"],
}


def test_new_topic_packs():
    loaded = {item.name for item in list_skills()}
    for name, topics in NEW_TOPICS.items():
        assert name in loaded
        text = skill_text(name)
        lowered = text.lower()
        assert "## When to use" in text, name
        assert "```" in text, name
        assert "expected result" in lowered, name
        assert "## Proof rule" in text, name
        assert "## False positive check" in text, name
        assert "## Limitations" in text, name
        assert "## With Gotiq" in text, name
        assert "## Sources" in text, name
        assert "http-write" in lowered, name
        assert "never self-approve" in lowered, name
        for topic in topics:
            assert topic in lowered, (name, topic)
        _sources_urls(text, name)


def test_api_security_does_not_promise_missing_grpc_steps():
    api = skill_text("api-security").lower()
    assert "grpc" in api
    assert "`grpc`" in api or "grpc pack" in api


def test_docs_counts_and_lists_match():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "56 built-in security knowledge packs" in readme
    assert "all 56 packs" in readme
    assert "56 built-in security packs" in readme
    load_line = next(line for line in readme.splitlines() if "load one of 56" in line)
    for name in EXPECTED_PACKS:
        assert f"`{name}`" in load_line, name
    for name in REMOVED_PACKS:
        assert f"`{name}`" not in load_line, name

    arch = (ROOT / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")
    assert "56 packs ship in the wheel" in arch
    assert "all 56 packs" in arch
    for name in EXPECTED_PACKS:
        assert name in arch, name

    vision = (ROOT / "docs" / "VISION.md").read_text(encoding="utf-8")
    assert "56 built-in skill packs" in vision

    coverage = (ROOT / "docs" / "SKILL_COVERAGE.md").read_text(encoding="utf-8")
    assert "Gotiq has 56 built-in skill packs" in coverage
    for name in EXPECTED_PACKS:
        assert f"`{name}`" in coverage, name
    for name in REMOVED_PACKS:
        assert f"`{name}`" not in coverage, name

    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "56 built-in" in changelog or "Fifty-six" in changelog


def test_skill_guides_state_pack_count_and_match():
    main = (ROOT / "src" / "gotiq" / "data" / "skill" / "SKILL.md").read_text(encoding="utf-8")
    copy = (ROOT / "skills" / "gotiq" / "SKILL.md").read_text(encoding="utf-8")
    assert main == copy
    assert main.count("56 packs") >= 2
    assert "all 56 pack names" in main
    assert "all 46" not in main
