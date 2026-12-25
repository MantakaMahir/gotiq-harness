"""Non-interactive project setup: create the first case and connect hosts.

`setup_project` reuses the existing safe installer (`gotiq.install`) and the
`Harness`. It never overwrites or damages an existing case or host config:

* An existing case is kept untouched; setup is idempotent.
* A host already connected via its own config is kept as-is; only hosts that are
  not yet connected are installed, so a customized config is never rewritten.
* Selected host configs are parsed before any write: a malformed one stops setup
  before it creates the case or touches another host.
* Host skills and MCP config are written by the existing installer, which
  refuses (does not rewrite) invalid existing JSON/TOML.
* `dry_run=True` computes the plan and writes nothing.

Host auto-detection uses simple project markers mapped to the real host ids in
`gotiq.install`. The mapping lives here so `install.py` stays untouched.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from gotiq.errors import HarnessError
from gotiq.install import (
    GITHUB_INSTALL_COMMAND,
    HOSTS,
    host_configured,
    install_host,
    mcp_extra_warning,
    private_files_note,
)
from gotiq.service import Harness

# Markers that say a coding-agent host is used in this project, mapped to the
# host ids in gotiq.install (HOSTS).
HOST_MARKERS: dict[str, tuple[str, ...]] = {
    "claude": (".claude",),
    "opencode": (".opencode",),
    "codex": (".codex",),
    "cursor": (".cursor",),
    "gemini": (".gemini",),
    "copilot": (".github/copilot-instructions.md",),
    "windsurf": (".windsurf",),
}

# Command-line tools that suggest each host is installed, mapped to host ids.
HOST_COMMANDS: dict[str, tuple[str, ...]] = {
    "claude": ("claude",),
    "opencode": ("opencode",),
    "codex": ("codex",),
    "cursor": ("cursor", "cursor-agent"),
    "gemini": ("gemini",),
    "copilot": ("copilot",),
    "windsurf": ("windsurf",),
}

# The config file each host would edit, and how to parse it. A host missing here
# (windsurf, agents) writes only the non-destructive skill, so there is nothing
# to pre-check.
_HOST_CONFIGS: dict[str, tuple[str, str]] = {
    "claude": (".mcp.json", "json"),
    "copilot": (".mcp.json", "json"),
    "cursor": (".cursor/mcp.json", "json"),
    "gemini": (".gemini/settings.json", "json"),
    "opencode": ("opencode.json", "json"),
    "codex": (".codex/config.toml", "toml"),
}


@dataclass
class SetupResult:
    actions: list[str] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)
    created_case: bool = False
    host: str = "auto"
    hosts: list[str] = field(default_factory=list)
    dry_run: bool = False


def gotiq_command() -> str:
    """The command form a person can run in their own shell to invoke Gotiq."""
    under_uv = os.environ.get("UV") or os.environ.get("UV_RUN_RECURSION_DEPTH")
    if under_uv and shutil.which("uv"):
        return "uv run gotiq"
    if shutil.which("gotiq"):
        return "gotiq"
    if os.environ.get("VIRTUAL_ENV"):
        return "python -m gotiq"
    if shutil.which("uv"):
        return "uv run gotiq"
    if " " in sys.executable:
        return f'"{sys.executable}" -m gotiq'
    return f"{sys.executable} -m gotiq"


def detect_host_commands() -> list[str]:
    """Supported hosts whose command-line tool is on PATH, in HOSTS order."""
    found: list[str] = []
    for host in HOSTS:
        commands = HOST_COMMANDS.get(host, ())
        if any(shutil.which(command) for command in commands):
            found.append(host)
    return found


def detect_hosts(root: Path) -> list[str]:
    """Supported hosts whose project marker is present under `root`."""
    found: list[str] = []
    for host, markers in HOST_MARKERS.items():
        for marker in markers:
            try:
                present = (root / marker).exists()
            except OSError:
                present = False
            if present:
                found.append(host)
                break
    return found


def _resolve_hosts(root: Path, host: str) -> list[str]:
    if host == "auto":
        return detect_hosts(root)
    if host == "all":
        return list(HOSTS)
    if host in HOSTS:
        return [host]
    raise HarnessError(f"unknown host {host!r}. Use 'auto', 'all' or one of: {', '.join(HOSTS)}")


def _preflight_host_configs(root: Path, hosts: list[str]) -> None:
    """Fail before any write if a host config we would edit cannot be parsed.

    `install_host` refuses to edit malformed JSON/TOML, but only after the case is
    created. Parsing it here first means a bad config stops setup before it creates
    the case or writes an earlier host.
    """
    for host in hosts:
        spec = _HOST_CONFIGS.get(host)
        if spec is None:
            continue
        rel, fmt = spec
        path = root / rel
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue  # no config yet; install_host will create it
        try:
            if fmt == "toml":
                tomllib.loads(text)
            else:
                json.loads(text)
        except (json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
            raise HarnessError(
                f"cannot edit {path}: it is not valid {fmt.upper()} ({exc}). File left unchanged."
            ) from None


def setup_project(
    root: Path,
    *,
    host: str = "auto",
    track: str = "engineer",
    mode: str = "guided",
    name: str = "",
    dry_run: bool = False,
) -> SetupResult:
    """Set up Gotiq in `root`: create the case if none exists, connect hosts.

    Idempotent and non-destructive. With `dry_run=True`, nothing is written.
    """
    root = Path(root)
    hosts = _resolve_hosts(root, host)
    command = gotiq_command()
    result = SetupResult(host=host, hosts=list(hosts), dry_run=dry_run)

    harness = Harness(root)

    # Hosts already connected via their own config are kept untouched (P0-5), so a
    # customized Codex table or MCP entry survives setup.
    configured = {item for item in hosts if host_configured(root, item)}
    to_install = [item for item in hosts if item not in configured]

    # Validate the configs we would edit before writing anything, so a malformed
    # host config cannot leave a half-created project (P1-6).
    if not dry_run:
        _preflight_host_configs(root, to_install)

    # --- case ---------------------------------------------------------
    if harness.is_initialized():
        try:
            case_id = harness.status().get("case_id")
            result.actions.append(f"Kept existing case {case_id} (setup is idempotent).")
        except HarnessError:
            result.actions.append("Kept existing Gotiq state (setup is idempotent).")
    elif dry_run:
        result.actions.append(f"Would create the first case (track {track}, mode {mode}).")
    else:
        case = harness.init(name=name or None, track=track, mode=mode)
        result.created_case = True
        result.actions.append(f"Created case {case.get('id')} (track {track}, mode {mode}).")

    # --- hosts --------------------------------------------------------
    detected = detect_host_commands()
    if not hosts:
        picks = detected[:2] if detected else ["claude"]
        examples = " or ".join(f"`{command} install {name}`" for name in picks)
        if detected:
            lead = (
                "No coding-agent host folder detected in this project. Agent commands found "
                f"on PATH: {', '.join(detected)}."
            )
        else:
            lead = "No coding-agent host detected in this project."
        result.actions.append(
            f"{lead} Connect one with {examples}, or `{command} install all`. "
            f"Hosts: {', '.join(HOSTS)}."
        )
    elif dry_run:
        for item in hosts:
            result.actions.append(f"Would connect host {item} (`{command} install {item}`).")
    else:
        for item in hosts:
            if item in configured:
                result.actions.append(f"Kept existing {item} config (already connected).")
            else:
                result.actions.extend(install_host(root, item))

    if not dry_run:
        note = private_files_note(root)
        if note:
            result.actions.append(note)
        if hosts:
            warning = mcp_extra_warning()
            if warning:
                result.actions.append(warning)

    # --- next steps ---------------------------------------------------
    if hosts:
        primary = hosts[0]
        connect = f"Connect your coding agent: reload it, or run `{command} install {primary}`."
    else:
        primary = detected[0] if detected else "claude"
        others = ", ".join(item for item in HOSTS if item != primary)
        connect = (
            f"Connect your coding agent: run `{command} install {primary}` "
            f"(other hosts: {others}), then reload it."
        )
    result.next_steps = [
        connect,
        f"Verify the setup: run `{command} doctor`.",
        (
            "Scan something you own: "
            f'`{command} scan --target http://127.0.0.1:3000 --authorized-by "YOUR NAME" '
            "--model YOUR-MODEL --no-sandbox`."
        ),
    ]
    warning = mcp_extra_warning()
    if warning:
        result.next_steps.insert(
            0,
            "Install the MCP server extra before restarting your agent: "
            f"`uv sync --extra mcp` in this checkout, or `{GITHUB_INSTALL_COMMAND}`.",
        )
    return result
