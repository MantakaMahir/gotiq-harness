"""Registry of the ten sandbox security tools.

Each entry says what the tool is for and how to call it from the sandbox
against an in-scope host or port. Scanner output is a lead, never proof. The
summary helper keeps a result short and always carries that label so an agent
does not paste raw scanner output into a finding.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from gotiq.errors import HarnessError

LEAD_LABEL = "Lead, not proof"
MAX_SUMMARY_CHARS = 700
MAX_SUMMARY_LINES = 8
MAX_LINE_CHARS = 160
WORDLIST_PATH = "/opt/gotiq/wordlists/common.txt"
OPENGREP_RULES_PATH = "/opt/gotiq/rules/opengrep-minimal.yml"
NUCLEI_TEMPLATES_PATH = "/opt/gotiq/nuclei-templates"
FULL_NUCLEI_TEMPLATES_PATH = "/home/pentester/.local/nuclei-templates"

_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_OSV_DB_ERROR = re.compile(
    r"Error running|could not load db|network is unreachable|"
    r"no offline version of the OSV database|failed resolution",
    re.IGNORECASE,
)
# OSV table rows for alternate IDs (GHSA next to PYSEC) carry empty columns;
# skip them so the summary keeps the rows that show CVSS and fixed versions.
_OSV_ALIAS_ROW = re.compile(r"^\|\s*https?://\S+\s*\|[\s|]*$")
_GITLEAKS_SKIP = re.compile(
    r"permission denied|unable to read|failed to read|cannot read|can't read|"
    r"access denied|skipping|skipped|error opening",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ToolInfo:
    name: str
    purpose: str
    example_command: str
    extra_commands: tuple[str, ...] = ()


TOOLS: dict[str, ToolInfo] = {
    "nmap": ToolInfo(
        name="nmap",
        purpose="Check which ports and service versions answer on an in-scope host and port.",
        example_command="nmap -sT -Pn -sV --version-light -p {target_port} {target_host}",
    ),
    "ffuf": ToolInfo(
        name="ffuf",
        purpose=(
            "Find hidden paths under an in-scope URL with a few thousand common web and API "
            "paths bundled in the image."
        ),
        example_command=(
            "ffuf -s -u {target_url}/FUZZ -w "
            + WORDLIST_PATH
            + " -mc 200,204,301,302,401,403 -rate 100 -t 10"
        ),
    ),
    "nuclei": ToolInfo(
        name="nuclei",
        purpose="Match bundled offline templates for known misconfigurations and CVEs.",
        example_command=(
            "nuclei -u {target_url} -silent -nc -duc -ni -rl 10 -c 2 "
            f"-t {NUCLEI_TEMPLATES_PATH} -severity info,low,medium,high,critical"
        ),
        extra_commands=(
            (
                "timeout 60 nuclei -u {target_url} -silent -nc -duc -ni -rl 10 -c 3 "
                "--timeout 5 -etags dos,fuzz,intrusive -severity high,critical "
                f"-t {FULL_NUCLEI_TEMPLATES_PATH}/http/exposures/configs "
                f"-t {FULL_NUCLEI_TEMPLATES_PATH}/http/exposures/backups "
                f"-t {FULL_NUCLEI_TEMPLATES_PATH}/http/exposures/logs "
                f"-t {FULL_NUCLEI_TEMPLATES_PATH}/http/exposures/apis "
                f"-t {FULL_NUCLEI_TEMPLATES_PATH}/http/misconfiguration/springboot "
                f"-t {FULL_NUCLEI_TEMPLATES_PATH}/http/default-logins/apache"
            ),
        ),
    ),
    "sqlmap": ToolInfo(
        name="sqlmap",
        purpose="Probe one parameter for SQL injection with low-risk batch flags.",
        example_command=(
            'sqlmap -u "{target_url}/?id=1" '
            "--batch --smart --level 1 --risk 1 --threads 1 --timeout 10 --retries 0 "
            "--flush-session --output-dir=/tmp/gotiq-sqlmap"
        ),
    ),
    "httpx": ToolInfo(
        name="httpx",
        purpose="Confirm that an in-scope URL answers and show status, title and content type.",
        example_command="httpx -u {target_url} -sc -title -ct -silent -nc -duc -timeout 5",
    ),
    "katana": ToolInfo(
        name="katana",
        purpose="Crawl one level of an in-scope site to collect linked URLs and forms.",
        example_command="katana -u {target_url} -d 1 -silent -nc -duc -rl 10 -c 2",
    ),
    "gitleaks": ToolInfo(
        name="gitleaks",
        purpose="Scan the mounted project in /workspace locally for hardcoded secrets.",
        example_command=("gitleaks dir /workspace --no-banner --redact --exit-code 0 --verbose"),
    ),
    "osv-scanner": ToolInfo(
        name="osv-scanner",
        purpose=(
            "Scan project lockfiles in /workspace for known dependency advisories using "
            "the bundled offline database. If the database is missing, the summary says so."
        ),
        example_command=(
            "osv-scanner scan source -r /workspace --offline-vulnerabilities --offline --format table"
        ),
    ),
    "opengrep": ToolInfo(
        name="opengrep",
        purpose=(
            "Run the bundled minimal offline rules over source files in /workspace "
            "to find risky sinks."
        ),
        example_command=f"opengrep scan --config {OPENGREP_RULES_PATH} --quiet /workspace",
    ),
    "jq": ToolInfo(
        name="jq",
        purpose="Read and filter JSON such as the range OpenAPI document or recorded responses.",
        example_command="curl -s {target_url}/openapi.json | jq -r '.paths | keys[]'",
    ),
}

_FILTERS: dict[str, re.Pattern[str]] = {
    "nmap": re.compile(
        r"Nmap scan report|Host is up|^\d+/(?:tcp|udp)\s+open|Service Info|MAC Address",
        re.IGNORECASE,
    ),
    "ffuf": re.compile(r"\[Status:\s*\d+|^\S+$", re.IGNORECASE),
    "nuclei": re.compile(r"\[(?:info|low|medium|high|critical)\]\s+\S+", re.IGNORECASE),
    "sqlmap": re.compile(
        r"\binjectable\b|vulnerable|back-end DBMS|Parameter:|Type:|Title:|Payload:|DBMS|"
        r"not authorized|does not appear to be injectable|all tested parameters",
        re.IGNORECASE,
    ),
    "httpx": re.compile(r"https?://\S+", re.IGNORECASE),
    "katana": re.compile(r"^https?://\S+", re.IGNORECASE),
    "gitleaks": re.compile(
        r"RuleID:|Secret:|File:|Line:|Finding:|leaks? found|no leaks",
        re.IGNORECASE,
    ),
    "osv-scanner": re.compile(
        r"Vulnerability|Package|Summary|CVE-\d{4}-\d+|GHSA-|PYSEC-|OSV-|Total \d+|"
        r"https://osv\.dev/\S+|No issues found|Fixed|Error running|network is unreachable|"
        r"could not load db",
        re.IGNORECASE,
    ),
    "opengrep": re.compile(
        r"gotiq-[a-z0-9-]+|\.\w+:\d+|findings?|^/\S+\.(?:py|js|ts|jsx|tsx|go|java|rb|php)$",
        re.IGNORECASE,
    ),
    "jq": re.compile(r"\S"),
}


def tool_names() -> tuple[str, ...]:
    """Return the registered tool names in guide order."""
    return tuple(TOOLS)


def get_tool(name: str) -> ToolInfo:
    """Look up one tool or raise an actionable error."""
    info = TOOLS.get(name)
    if info is None:
        available = ", ".join(TOOLS)
        raise HarnessError(f"unknown sandbox tool {name!r}. Available: {available}")
    return info


def _format_values(target_url: str, target_host: str, target_port: int | str) -> dict[str, str]:
    return {
        "target_url": str(target_url).rstrip("/"),
        "target_host": str(target_host),
        "target_port": str(int(target_port)),
    }


def format_command(
    name: str,
    *,
    target_url: str,
    target_host: str,
    target_port: int | str,
) -> str:
    """Fill the range placeholders in a tool example command."""
    info = get_tool(name)
    return info.example_command.format(**_format_values(target_url, target_host, target_port))


def format_extra_commands(
    name: str,
    *,
    target_url: str,
    target_host: str,
    target_port: int | str,
) -> list[str]:
    """Fill placeholders in the extra examples for a tool."""
    info = get_tool(name)
    values = _format_values(target_url, target_host, target_port)
    return [command.format(**values) for command in info.extra_commands]


def summarize_output(tool: str, output: str, limit: int = MAX_SUMMARY_CHARS) -> str:
    """Keep the useful lines of a tool result and mark it as a lead.

    The result length is bounded by ``limit`` characters and always starts with
    the lead label. An empty or unrecognised result still says what happened.
    """
    get_tool(tool)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 40:
        raise HarnessError("summary limit must be an integer of at least 40 characters")
    prefix = f"{LEAD_LABEL}: "
    raw_text = output if isinstance(output, str) else str(output)
    text = _ANSI.sub("", raw_text)
    if tool == "osv-scanner" and _OSV_DB_ERROR.search(text):
        errors: list[str] = []
        for raw_line in text.splitlines():
            line = " ".join(raw_line.strip().split())
            if not line or not _OSV_DB_ERROR.search(line):
                continue
            if len(line) > MAX_LINE_CHARS:
                line = line[: MAX_LINE_CHARS - 3].rstrip() + "..."
            errors.append(line)
            if len(errors) >= 3:
                break
        detail = " | ".join(errors) if errors else "vulnerability database error"
        body = f"{detail} (results incomplete; do not treat as clean)"
        budget = limit - len(prefix)
        if len(body) > budget:
            body = body[: max(0, budget - 3)].rstrip() + "..."
        return prefix + body
    pattern = _FILTERS[tool]
    picked: list[str] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = " ".join(raw_line.strip().split())
        if tool == "osv-scanner" and _OSV_ALIAS_ROW.match(line):
            continue
        if not line or line in seen or not pattern.search(line):
            continue
        seen.add(line)
        if len(line) > MAX_LINE_CHARS:
            line = line[: MAX_LINE_CHARS - 3].rstrip() + "..."
        picked.append(line)
        if len(picked) >= MAX_SUMMARY_LINES:
            break
    body = " | ".join(picked) if picked else "no matching output; check the command and exit status"
    if tool == "gitleaks" and _GITLEAKS_SKIP.search(text):
        body = "results incomplete; some files could not be read | " + body
    budget = limit - len(prefix)
    if len(body) > budget:
        body = body[: max(0, budget - 3)].rstrip() + "..." if budget > 3 else ""
    return prefix + body
