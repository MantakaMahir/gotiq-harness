"""Phase 5 knowledge pack invariants: tools, approvals, facts, depth and counts."""

from __future__ import annotations

import asyncio
import builtins
import re
from difflib import get_close_matches
from pathlib import Path
from types import SimpleNamespace
from typing import NamedTuple

import pytest

from kaiken.service import Harness
from kaiken.skills import list_skills, skill_text
from kaiken.tools import ToolOptions, build_tools

ROOT = Path(__file__).resolve().parents[1]
PACKS_DIR = ROOT / "src" / "kaiken" / "data" / "skills"
DOCKERFILE = ROOT / "src" / "kaiken" / "data" / "sandbox" / "Dockerfile"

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
    "kaiken_init",
    "kaiken_status",
    "kaiken_next",
    "kaiken_case",
    "kaiken_explain",
    "kaiken_set",
    "kaiken_add",
    "kaiken_add_hypothesis",
    "kaiken_add_evidence",
    "kaiken_prove",
    "kaiken_record_finding",
    "kaiken_resolve",
    "kaiken_list_cases",
    "kaiken_new_case",
    "kaiken_use_case",
    "kaiken_approve",
    "kaiken_check",
    "kaiken_advance",
    "kaiken_close",
    "kaiken_report",
    "kaiken_http_request",
    "kaiken_http_replay",
    "kaiken_http_body",
    "kaiken_http_batch",
    "kaiken_websocket",
    "kaiken_http_cookies",
    "kaiken_http_history",
    "kaiken_http_diff",
    "kaiken_surface",
    "kaiken_surface_import",
    "kaiken_surface_sweep",
    "kaiken_js_routes",
    "kaiken_crawl",
    "kaiken_traffic_checks",
    "kaiken_surface_skip",
    "kaiken_surface_test",
    "kaiken_coverage",
    "kaiken_http_login",
    "kaiken_access_matrix",
    "kaiken_browser",
    "kaiken_oob",
    "kaiken_sandbox",
    "kaiken_skill",
    "kaiken_proof_script",
    "kaiken_retest",
    "kaiken_import_har",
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
    "kaiken",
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


def test_every_pack_has_with_kaiken_section_and_approval(tmp_path):
    known = _own_loop_tools(tmp_path) | MCP_TOOLS | HELPER_TOOLS
    for item in list_skills():
        text = skill_text(item.name)
        match = re.search(r"^## With Kaiken\s*\n(.*?)(?=^## |\Z)", text, re.M | re.DOTALL)
        assert match, f"{item.name} has no '## With Kaiken' section"
        section = match.group(1)
        lowered = section.lower()
        assert "http-write" in lowered, item.name
        assert "approval" in lowered, item.name
        assert "never self-approve" in lowered, item.name
        named = {token for token in re.findall(r"`([a-z][a-z0-9_]*)`", section) if token in known}
        assert named, f"{item.name} With Kaiken section names no current Kaiken tool"
        assert "kaiken " in lowered or "(" in section, f"{item.name} has no ready call"


def test_pack_tools_exist_in_sandbox_image_or_kaiken_tools(tmp_path):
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
        for token in re.findall(r"\b(kaiken_[a-z0-9_]+)\b", text):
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
        assert "## With Kaiken" in text, name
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
        assert "## With Kaiken" in text, name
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
    assert "**56 skill packs**" in readme
    reference = (ROOT / "docs" / "REFERENCE.md").read_text(encoding="utf-8")
    assert "56 built-in security knowledge packs" in reference
    assert "all 56 packs" in reference
    assert "56 built-in security packs" in reference
    load_line = next(line for line in reference.splitlines() if "load one of 56" in line)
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
    assert "Kaiken has 56 built-in skill packs" in coverage
    for name in EXPECTED_PACKS:
        assert f"`{name}`" in coverage, name
    for name in REMOVED_PACKS:
        assert f"`{name}`" not in coverage, name

    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "56 built-in" in changelog or "Fifty-six" in changelog


def test_skill_guides_state_pack_count_and_match():
    main = (ROOT / "src" / "kaiken" / "data" / "skill" / "SKILL.md").read_text(encoding="utf-8")
    copy = (ROOT / "skills" / "kaiken" / "SKILL.md").read_text(encoding="utf-8")
    assert main == copy
    assert main.count("56 packs") >= 2
    assert "all 56 pack names" in main
    assert "all 46" not in main


# Tool names and example calls in the packs, checked against the registered schemas.


class ToolArgs(NamedTuple):
    order: list[str]
    allowed: set[str]
    required: set[str]


class Mismatch(NamedTuple):
    line: int
    tool: str
    argument: str
    problem: str


class PackCheck(NamedTuple):
    calls: int
    names: int
    mismatches: list[Mismatch]


CALL_START = re.compile(r"(?<![\w.$/-])(?<!def )(?<!function )([a-z][a-z0-9_]*)\(")
KEYWORD_ARG = re.compile(r"\s*([A-Za-z_]\w*)\s*=(?!=)")
BARE_NAME = re.compile(r"(?<!`)`([a-z][a-z0-9_]*)`(?!`)")
PREFIXED_NAME = re.compile(r"\bkaiken_[a-z0-9_]+\b")
CLOSERS = {"(": ")", "[": "]", "{": "}"}


def _registered_tools(root: Path) -> dict[str, ToolArgs]:
    """Every own-loop and MCP tool with its arguments, read from the real registries."""
    from kaiken.mcp_server import build_server

    Harness(root).init()
    # An agent pool turns on the helper tools. Building the tool belt never calls it.
    own = build_tools(Harness(root), ToolOptions(agents=SimpleNamespace()))
    schemas = [(tool.name, tool.parameters) for tool in own]
    schemas += [(t.name, t.input_schema) for t in asyncio.run(build_server(root).list_tools())]
    tools: dict[str, ToolArgs] = {}
    for name, schema in schemas:
        order = list(schema.get("properties", {}))
        args = ToolArgs(order, set(order), set(schema.get("required") or []))
        if name in tools:  # In both registries, so an example has to work in both.
            seen = tools[name]
            args = ToolArgs(order, args.allowed & seen.allowed, args.required | seen.required)
        tools[name] = args
    return tools


def _split_args(text: str, start: int) -> list[str] | None:
    """Split a call's top-level arguments, starting after its open bracket. None if unclosed."""
    args: list[str] = []
    closers = [")"]
    quote = ""
    begin = pos = start
    while pos < len(text):
        char = text[pos]
        if quote:
            if char == "\\":
                pos += 1
            elif char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char in CLOSERS:
            closers.append(CLOSERS[char])
        elif char == closers[-1]:
            closers.pop()
            if not closers:
                args.append(text[begin:pos])
                return [arg.strip() for arg in args if arg.strip()]
        elif char == "," and len(closers) == 1:
            args.append(text[begin:pos])
            begin = pos + 1
        pos += 1
    return None


def _unknown_tool_name(name: str, tools: dict[str, ToolArgs]) -> bool:
    """True when a bare name is not registered but is clearly meant to be one of our tools."""
    if name in tools or "_" not in name:
        return False
    if name.startswith("kaiken_") or f"kaiken_{name}" in tools:
        return True
    return bool(get_close_matches(name, tools, n=1, cutoff=0.85))


def _check_pack_calls(text: str, tools: dict[str, ToolArgs]) -> PackCheck:
    """Compare tool names and call arguments in one markdown text with the schemas."""
    calls = 0
    found: set[Mismatch] = set()

    def report(offset: int, tool: str, argument: str, problem: str) -> None:
        found.add(Mismatch(text.count("\n", 0, offset) + 1, tool, argument, problem))

    for match in CALL_START.finditer(text):
        name = match.group(1)
        args = _split_args(text, match.end())
        if name not in tools:
            keyword_only = bool(args) and all(KEYWORD_ARG.match(arg) for arg in args or [])
            if keyword_only and not hasattr(builtins, name):
                report(match.start(), name, "", "unknown tool")
            continue
        calls += 1
        if args is None:
            report(match.start(), name, "", "call is not closed")
            continue
        spec = tools[name]
        abbreviated = any(arg in {"...", "\u2026"} for arg in args)
        args = [arg for arg in args if arg not in {"...", "\u2026"}]
        keywords = [found_kw.group(1) for arg in args if (found_kw := KEYWORD_ARG.match(arg))]
        positional = len(args) - len(keywords)
        if positional > len(spec.order):
            report(match.start(), name, "", "too many arguments")
        for keyword in keywords:
            if keyword not in spec.allowed:
                report(match.start(), name, keyword, "unknown argument")
        if not abbreviated:
            for missing in spec.required - set(keywords) - set(spec.order[:positional]):
                report(match.start(), name, missing, "missing required argument")

    bare = [(match.start(), match.group(1)) for match in BARE_NAME.finditer(text)]
    prefixed = [(match.start(), match.group(0)) for match in PREFIXED_NAME.finditer(text)]
    for offset, name in bare + prefixed:
        if _unknown_tool_name(name, tools):
            report(offset, name, "", "unknown tool")
    names = sum(name in tools for _, name in bare)
    return PackCheck(calls, names, sorted(found))


@pytest.fixture
def registered_tools(tmp_path: Path) -> dict[str, ToolArgs]:
    pytest.importorskip("mcp")
    return _registered_tools(tmp_path)


def test_pack_calls_match_registered_schemas(registered_tools):
    calls = names = 0
    problems: list[str] = []
    for path in sorted(PACKS_DIR.rglob("*.md")):
        result = _check_pack_calls(path.read_text(encoding="utf-8"), registered_tools)
        calls += result.calls
        names += result.names
        where = path.relative_to(PACKS_DIR).as_posix()
        problems += [
            f"{where}:{item.line} {item.tool} {item.argument or '-'} ({item.problem})"
            for item in result.mismatches
        ]
    print(f"checked {calls} calls and {names} bare tool names")
    assert calls and names, "the parser found no tool calls or names in the packs"
    assert not problems, "\n".join(problems)


def test_pack_calls_checker_reports_wrong_names_and_arguments(registered_tools):
    text = "\n".join(
        [
            "# Made-up pack",
            'Send `http_request(url="http://127.0.0.1/a?b=(1", methd="GET")` first.',
            'Then `http_reply(request_id="r1")`, and read it with `http_histroy`.',
            "Finish with `kaiken_surface_skp`.",
            '`http_diff(baseline_id="r1")` is short one argument.',
        ]
    )
    result = _check_pack_calls(text, registered_tools)
    assert result.mismatches == [
        Mismatch(2, "http_request", "methd", "unknown argument"),
        Mismatch(3, "http_histroy", "", "unknown tool"),
        Mismatch(3, "http_reply", "", "unknown tool"),
        Mismatch(4, "kaiken_surface_skp", "", "unknown tool"),
        Mismatch(5, "http_diff", "comparison_id", "missing required argument"),
    ]


def test_pack_calls_checker_accepts_correct_and_abbreviated_calls(registered_tools):
    text = "\n".join(
        [
            '`http_request(url="http://127.0.0.1/", headers={"X-A": "b=c, d=e"})`',
            "`http_diff(baseline_id=<id>, ...)`, `kaiken_status()` and `http_history`.",
            '`terminal("ls", timeout=5)` and `kaiken_http_diff(',
            '    baseline_id="r1",',
            '    comparison_id="r2",',
            ")`",
            "Unrelated code: `requests.get(url=u)`, `dict(a=1)`, `sleep(5)`, `redirect_uri`.",
        ]
    )
    assert _check_pack_calls(text, registered_tools) == PackCheck(calls=5, names=1, mismatches=[])
