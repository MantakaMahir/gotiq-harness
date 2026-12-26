"""Read-only, offline health check for a Kaiken project.

`run_checks` inspects the interpreter, the project state and the local
environment, then returns a list of `CheckResult`. It is strictly read-only and
offline: it never writes a file, never reaches the network, never pulls a Docker
image and never prints a secret value. For providers it reports only whether an
environment variable is set, never its contents. For the browser it detects
Playwright with `importlib.util.find_spec` and does not launch anything.

Checks are limited to true blockers for `fail`; a missing key, Docker, image or
browser is a `warn`, because `--no-sandbox` and offline work still function. In
a fresh repo with no keys, `run_checks` therefore yields only pass/warn so
`doctor --json` works in CI.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from importlib.util import find_spec
from pathlib import Path

from kaiken import __version__
from kaiken.errors import HarnessError
from kaiken.install import GITHUB_INSTALL_COMMAND, HOST_NAMES, configured_hosts
from kaiken.sandbox import DEFAULT_IMAGE, docker_available, image_exists
from kaiken.service import Harness
from kaiken.store import Store

PASS = "pass"
WARN = "warn"
FAIL = "fail"

# Any one of these means a model provider is configured. We only ever report
# whether the name is set, never the value.
PROVIDER_ENV_VARS = (
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "OPENROUTER_API_KEY",
    "OLLAMA_API_KEY",
    "KAIKEN_API_KEY",
)
MODEL_ENV_VAR = "KAIKEN_MODEL"

GITIGNORE_LINE = ".kaiken/"
_GITIGNORE_COVERS = {".kaiken", ".kaiken/", "/.kaiken", "/.kaiken/", ".kaiken/*", "/.kaiken/*"}
# Every covering form, negated, so a later `!.kaiken/*` also flips the result to WARN.
_GITIGNORE_NEGATES = {"!" + form for form in _GITIGNORE_COVERS}

_STATUS_MARK = {PASS: "ok  ", WARN: "warn", FAIL: "FAIL"}


@dataclass
class CheckResult:
    id: str
    status: str  # "pass" | "warn" | "fail"
    detail: str
    fix: str = ""


# --- individual checks --------------------------------------------------


def _check_python() -> CheckResult:
    version = sys.version_info
    if version < (3, 11):
        return CheckResult(
            "python_version",
            FAIL,
            f"Python {version.major}.{version.minor} is too old; Kaiken needs 3.11 or newer.",
            "Install Python 3.11+ and reinstall Kaiken in that interpreter.",
        )
    return CheckResult(
        "python_version",
        PASS,
        f"Python {version.major}.{version.minor}.{version.micro}.",
    )


def _check_case(root: Path) -> CheckResult:
    store = Store(root)
    try:
        initialized = store.is_initialized()
    except HarnessError as exc:  # an old case folder; this message holds no case data
        return CheckResult("case", FAIL, str(exc), "Rename the folder, then run `kaiken doctor`.")
    if not initialized:
        return CheckResult(
            "case",
            WARN,
            "No Kaiken case in this project yet.",
            "Run `kaiken setup` (or `kaiken init`) to create the first case.",
        )
    try:
        broken = store.broken_case_files()
        if broken:
            return CheckResult(
                "case",
                FAIL,
                f"Corrupt case file(s) under .kaiken/cases: {', '.join(broken)}.",
                "Restore the file from version control or remove it, then re-run.",
            )
        status = Harness(root).status()
    except HarnessError:
        # Never echo the exception text: it can carry a raw state value.
        return CheckResult(
            "case",
            FAIL,
            "Kaiken state is unreadable (a case file under .kaiken is corrupt or invalid).",
            "Fix or remove the broken file under .kaiken/, then run `kaiken setup`.",
        )
    detail = (
        f"Active case {status.get('case_id')} at stage "
        f"{status.get('stage')} ({status.get('stage_title')})."
    )
    return CheckResult("case", PASS, detail)


def _check_provider() -> CheckResult:
    present = [name for name in PROVIDER_ENV_VARS if os.environ.get(name)]
    model_set = bool(os.environ.get(MODEL_ENV_VAR))
    if present or model_set:
        names = list(present)
        if model_set:
            names.append(MODEL_ENV_VAR)
        # Names only; values are never read into the message.
        return CheckResult(
            "provider",
            PASS,
            "Provider configuration set: " + ", ".join(names) + ".",
        )
    return CheckResult(
        "provider",
        WARN,
        "No provider API key or KAIKEN_MODEL is set (needed for `kaiken run`/`scan`).",
        "Set one of " + ", ".join(PROVIDER_ENV_VARS) + " or KAIKEN_MODEL.",
    )


# Docker Desktop's built-in local contexts; both talk to a local socket.
_LOCAL_DOCKER_CONTEXT_NAMES = frozenset({"desktop-linux", "desktop-windows"})
_LOCAL_DOCKER_TRANSPORTS = ("unix://", "npipe://", "fd://")


def _docker_config_dir() -> Path:
    config_dir = os.environ.get("DOCKER_CONFIG")
    if config_dir:
        return Path(config_dir)
    return Path.home() / ".docker"


def _current_docker_context() -> str:
    config = _docker_config_dir() / "config.json"
    try:
        data = json.loads(config.read_text(encoding="utf-8"))
    except Exception:
        return ""
    context = data.get("currentContext") if isinstance(data, dict) else None
    return context.strip() if isinstance(context, str) else ""


def _context_docker_host(context: str) -> str:
    """The docker endpoint host recorded for a named Docker context, or '' when unknown."""
    meta_root = _docker_config_dir() / "contexts" / "meta"
    try:
        meta_files = sorted(meta_root.glob("*/meta.json"))
    except OSError:
        return ""
    for meta_file in meta_files:
        try:
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(meta, dict) or meta.get("Name") != context:
            continue
        endpoints = meta.get("Endpoints")
        docker = endpoints.get("docker") if isinstance(endpoints, dict) else None
        host = docker.get("Host") if isinstance(docker, dict) else None
        return host.strip() if isinstance(host, str) else ""
    return ""


def _docker_context_is_local() -> bool:
    """True when the selected Docker CLI context points at a local daemon.

    The default context and Docker Desktop's known contexts are local. Any other
    context is local only when its metadata names a local transport (unix, npipe
    or fd). A missing or unreadable metadata entry is treated as unknown, so
    doctor never runs a docker probe that could reach a remote daemon.
    """
    context = _current_docker_context()
    if context in ("", "default"):
        return True
    if context in _LOCAL_DOCKER_CONTEXT_NAMES:
        return True
    host = _context_docker_host(context).lower()
    return host.startswith(_LOCAL_DOCKER_TRANSPORTS)


def _check_docker() -> CheckResult:
    # Stay strictly offline: DOCKER_HOST/DOCKER_CONTEXT can select a remote
    # daemon, so never run a docker subprocess when either is set.
    if os.environ.get("DOCKER_HOST") or os.environ.get("DOCKER_CONTEXT"):
        return CheckResult(
            "docker",
            WARN,
            "Skipped Docker probe: DOCKER_HOST/DOCKER_CONTEXT is set (doctor stays offline).",
            "Unset DOCKER_HOST/DOCKER_CONTEXT and re-run doctor, or check the sandbox manually.",
        )
    # A Docker CLI context can also select a remote daemon; allow only local
    # socket contexts and keep the probe offline.
    if not _docker_context_is_local():
        return CheckResult(
            "docker",
            WARN,
            "Skipped Docker probe: the selected Docker context is not a local socket "
            "context (doctor stays offline).",
            "Select a local Docker context (`docker context use default`) and re-run, "
            "or check the sandbox manually.",
        )
    try:
        ok, _ = docker_available()
    except HarnessError:
        ok = False
    if not ok:
        # Never echo docker stderr or the exception text: use a fixed message.
        return CheckResult(
            "docker",
            WARN,
            "Docker sandbox unavailable (Docker not running or not installed).",
            "Install/start Docker for sandboxed tools, or scan with --no-sandbox.",
        )
    if not image_exists(DEFAULT_IMAGE):
        return CheckResult(
            "docker",
            WARN,
            f"Docker is available but the sandbox image {DEFAULT_IMAGE} is missing.",
            "Build it with `kaiken sandbox build`, or scan with --no-sandbox.",
        )
    return CheckResult(
        "docker",
        PASS,
        f"Docker available; sandbox image {DEFAULT_IMAGE} present.",
    )


def _check_browser() -> CheckResult:
    # Detect only; importing or launching Playwright is never done here.
    if find_spec("playwright") is None:
        return CheckResult(
            "browser",
            WARN,
            "Playwright is not installed; the optional browser tool is unavailable.",
            f"Install Kaiken from GitHub with `{GITHUB_INSTALL_COMMAND}`, then "
            "`playwright install chromium`.",
        )
    return CheckResult("browser", PASS, "Playwright is importable.")


def _check_mcp_extra() -> CheckResult:
    if find_spec("mcp") is None:
        return CheckResult(
            "mcp_extra",
            WARN,
            "The optional mcp package is not installed; generated MCP server configs cannot start.",
            "Install it with `uv sync --extra mcp` (from a checkout) or "
            f"`{GITHUB_INSTALL_COMMAND}`, then run `kaiken setup` again.",
        )
    return CheckResult("mcp_extra", PASS, "The optional mcp package is importable.")


def _check_hosts(root: Path) -> CheckResult:
    # Config-based: only a host wired to the kaiken server through its OWN config
    # counts, so a shared `.agents` skill never yields a false pass.
    hosts = configured_hosts(root)
    if hosts:
        return CheckResult(
            "host_setup",
            PASS,
            "Kaiken server connected for: " + ", ".join(HOST_NAMES[h] for h in hosts) + ".",
        )
    return CheckResult(
        "host_setup",
        WARN,
        "No coding-agent host is connected to Kaiken yet.",
        "Connect one with `kaiken setup` or `kaiken install claude`.",
    )


def _check_git(root: Path) -> CheckResult:
    if not (root / ".git").exists():
        return CheckResult("git_hygiene", PASS, "Not a git repository; nothing to ignore.")
    gitignore = root / ".gitignore"
    covered = False
    if gitignore.is_file():
        try:
            lines = gitignore.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            lines = []
        # Later lines win, like git: the last line to cover or negate `.kaiken` decides.
        for line in lines:
            stripped = line.strip()
            if stripped in _GITIGNORE_COVERS:
                covered = True
            elif stripped in _GITIGNORE_NEGATES:
                covered = False
    if covered:
        return CheckResult("git_hygiene", PASS, ".kaiken/ is covered by .gitignore.")
    return CheckResult(
        "git_hygiene",
        WARN,
        ".kaiken/ holds local case state and is not covered by .gitignore.",
        f"Add this line to .gitignore:\n{GITIGNORE_LINE}",
    )


def run_checks(root: Path) -> list[CheckResult]:
    """Run every doctor check against `root`. Read-only and offline."""
    root = Path(root)
    if not root.exists():
        return [
            CheckResult(
                "project_folder",
                FAIL,
                f"Project folder {root} does not exist.",
                f"Check the --path value and create the folder or point at an existing one: {root}",
            )
        ]
    if not root.is_dir():
        return [
            CheckResult(
                "project_folder",
                FAIL,
                f"Project path {root} is not a folder.",
                "Pass a project folder with --path.",
            )
        ]
    return [
        _check_python(),
        _check_case(root),
        _check_provider(),
        _check_docker(),
        _check_browser(),
        _check_mcp_extra(),
        _check_hosts(root),
        _check_git(root),
    ]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def preflight_targets(targets: list[str], *, timeout: float = 5.0) -> list[CheckResult]:
    """Check that HTTP(S) scan targets answer before Docker or the model is started.

    One unauthenticated GET per HTTP(S) target, redirects not followed, short
    timeout. Any HTTP answer (including 4xx/5xx) counts as answering; a
    connection, DNS or TLS failure is a FAIL with the fix to apply.
    """
    results: list[CheckResult] = []
    for target in targets:
        if not isinstance(target, str) or not target.startswith(("http://", "https://")):
            continue
        request = urllib.request.Request(
            target,
            method="GET",
            headers={"User-Agent": f"kaiken/{__version__}"},
        )
        opener = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=timeout) as response:
                code = int(response.status)
        except urllib.error.HTTPError as exc:
            code = int(exc.code)
        except Exception as exc:
            reason_obj = exc.reason if isinstance(exc, urllib.error.URLError) else exc
            detail = str(reason_obj) or type(reason_obj).__name__
            results.append(
                CheckResult(
                    "target_answer",
                    FAIL,
                    f"Target {target} did not answer: {detail}.",
                    "Check the URL, host and port spelling and that the server is running; "
                    "then run the scan again (exit code 3, nothing was tested). --no-sandbox "
                    "does not skip this check.",
                )
            )
            continue
        results.append(CheckResult("target_answer", PASS, f"Target {target} answered HTTP {code}."))
    return results


# --- rendering and exit code -------------------------------------------


def exit_code(results: list[CheckResult]) -> int:
    """0 when there are no `fail` items (warnings do not fail), else 1."""
    return 1 if any(r.status == FAIL for r in results) else 0


def next_command(results: list[CheckResult]) -> str:
    """The single most useful next thing to run, given the results."""
    by_id = {r.id: r for r in results}
    for result in results:
        if result.status == FAIL:
            return result.fix.splitlines()[0] if result.fix else "fix the failing check above"
    case = by_id.get("case")
    if case is not None and case.status == WARN:
        return "kaiken setup"
    provider = by_id.get("provider")
    if provider is not None and provider.status == WARN:
        return "set a provider key (e.g. ANTHROPIC_API_KEY) or KAIKEN_MODEL, then run `kaiken scan`"
    return 'kaiken scan --target http://127.0.0.1:3000 --authorized-by "<you>"'


def render_text(results: list[CheckResult]) -> str:
    """Compact human report ending with the single next command to run."""
    lines = ["Kaiken doctor"]
    for result in results:
        mark = _STATUS_MARK.get(result.status, result.status)
        lines.append(f"  [{mark}] {result.id}: {result.detail}")
        if result.status != PASS and result.fix:
            for fix_line in result.fix.splitlines():
                lines.append(f"         fix: {fix_line}")
    fails = sum(1 for r in results if r.status == FAIL)
    warns = sum(1 for r in results if r.status == WARN)
    lines.append("")
    lines.append(f"{fails} failed, {warns} warning(s).")
    lines.append(f"Next: {next_command(results)}")
    return "\n".join(lines)


def to_json(results: list[CheckResult]) -> dict[str, object]:
    """A JSON-able structure for `doctor --json`."""
    return {
        "ok": exit_code(results) == 0,
        "exit_code": exit_code(results),
        "next": next_command(results),
        "checks": [
            {"id": r.id, "status": r.status, "detail": r.detail, "fix": r.fix} for r in results
        ],
    }
