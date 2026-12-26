"""Write the Kaiken skill and MCP server config for a coding assistant.

Supported hosts:
  claude     Claude Code       .claude/skills/kaiken/SKILL.md + .mcp.json
  opencode   OpenCode          .opencode/skills/kaiken/SKILL.md + opencode.json
  codex      Codex             .agents/skills/kaiken/SKILL.md + .codex/config.toml
  cursor     Cursor            .agents/skills/kaiken/SKILL.md + .cursor/mcp.json
  gemini     Gemini CLI        .agents/skills/kaiken/SKILL.md + .gemini/settings.json
  copilot    GitHub Copilot    .agents/skills/kaiken/SKILL.md + .mcp.json
  windsurf   Windsurf          .agents/skills/kaiken/SKILL.md
  agents     any SKILL.md host .agents/skills/kaiken/SKILL.md

Most agents read project skills from `.agents/skills`, the shared skills folder.
Windsurf MCP config lives in the IDE settings, so Kaiken installs the skill and
leaves that file alone. Other hosts also read the skill alone; point their MCP
client at `kaiken mcp <project>` if you want the tools without an installer.

Only files inside the project are touched. Existing config entries are kept.
Invalid JSON or TOML is never rewritten: the command refuses and leaves the file
exactly as it was. Symlinked folders and files are refused.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import sys
import tomllib
import uuid
from importlib import resources
from importlib.util import find_spec
from pathlib import Path
from typing import Any

from kaiken import __version__
from kaiken.errors import HarnessError
from kaiken.store import clean_text, is_link

HOSTS = ("claude", "opencode", "codex", "cursor", "gemini", "copilot", "windsurf", "agents")
# Pin the browser-extra install to the running version, so the hint installs the same
# code the user already has, not whatever is on main.
GITHUB_INSTALL_COMMAND = (
    f'uv tool install "kaiken[all] @ git+https://github.com/GotiqLab/kaiken.git@v{__version__}"'
)


def mcp_extra_warning() -> str:
    """Warn when the optional mcp package is missing, since generated configs need it."""
    if find_spec("mcp") is not None:
        return ""
    return (
        "WARNING: the optional mcp package is not installed in this Python, so the "
        "generated Kaiken MCP server config cannot start. Install it with "
        '`uv sync --extra mcp` in a Kaiken checkout, or `uv tool install ".[mcp]"`, '
        "then run setup again."
    )


# The config file each host would edit and how to parse it. A host missing here
# (windsurf, agents) writes only the non-destructive skill.
HOST_CONFIGS: dict[str, tuple[str, str]] = {
    "claude": (".mcp.json", "json"),
    "copilot": (".mcp.json", "json"),
    "cursor": (".cursor/mcp.json", "json"),
    "gemini": (".gemini/settings.json", "json"),
    "opencode": ("opencode.json", "json"),
    "codex": (".codex/config.toml", "toml"),
}

_UNIVERSAL_SKILL = Path(".agents") / "skills" / "kaiken" / "SKILL.md"
SKILL_PATHS = {
    "claude": Path(".claude") / "skills" / "kaiken" / "SKILL.md",
    "opencode": Path(".opencode") / "skills" / "kaiken" / "SKILL.md",
    "codex": _UNIVERSAL_SKILL,
    "cursor": _UNIVERSAL_SKILL,
    "gemini": _UNIVERSAL_SKILL,
    "copilot": _UNIVERSAL_SKILL,
    "windsurf": _UNIVERSAL_SKILL,
    "agents": _UNIVERSAL_SKILL,
}

HOST_NAMES = {
    "claude": "Claude Code",
    "opencode": "OpenCode",
    "codex": "Codex",
    "cursor": "Cursor",
    "gemini": "Gemini CLI",
    "copilot": "GitHub Copilot",
    "windsurf": "Windsurf",
    "agents": "Universal skills (.agents)",
}


def skill_text() -> str:
    return (resources.files("kaiken") / "data" / "skill" / "SKILL.md").read_text(encoding="utf-8")


def mcp_command(root: str | Path) -> list[str]:
    """The stdio command a host runs to connect to Kaiken's MCP server.

    Use an explicit KAIKEN_BIN when set. Otherwise run `python -m kaiken` with the
    interpreter that ran this installer. That ties the config to the exact
    install being used and avoids picking up an older `kaiken` binary from PATH.
    """
    target = str(Path(root).resolve())
    explicit = os.environ.get("KAIKEN_BIN")
    if explicit:
        return [explicit, "mcp", target]
    # -I isolates Python: no project folder on sys.path and no site/env overrides,
    # so a hostile repo cannot shadow kaiken, mcp or stdlib modules.
    return [sys.executable, "-I", "-m", "kaiken", "mcp", target]


def _check_no_symlink(root: Path, target: Path) -> None:
    """Refuse to read or write through a symlink between root and target."""
    try:
        rel_parts = target.relative_to(root).parts
    except ValueError:
        raise HarnessError(f"refusing to touch a path outside the project: {target}") from None
    current = root
    for part in rel_parts:
        current = current / part
        try:
            linked = is_link(current)
        except OSError:
            linked = False
        if linked:
            raise HarnessError(f"refusing to touch a symlink or junction: {current}")


def _write_text_safely(root: Path, target: Path, text: str) -> None:
    _check_no_symlink(root, target)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f"{target.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_text(clean_text(text), encoding="utf-8", newline="\n")
        tmp.replace(target)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        raise


def _skill_differs(root: Path, host: str) -> bool:
    target = root / SKILL_PATHS[host]
    if not target.is_file():
        return False
    try:
        return target.read_text(encoding="utf-8") != skill_text()
    except OSError:
        return True


def write_skill(root: str | Path, host: str, *, force: bool = False) -> str:
    root = Path(root).resolve()
    if host not in SKILL_PATHS:
        raise HarnessError(f"unknown host {host!r}. Use one of: {', '.join(HOSTS)}")
    rel = SKILL_PATHS[host]
    target = root / rel
    _check_no_symlink(root, target)
    # Never clobber a skill a user has edited unless they pass --force; an
    # existing differing file is left untouched and reported loudly.
    if not force and target.is_file():
        try:
            current = target.read_text(encoding="utf-8")
        except OSError:
            current = None
        if current is not None and current != skill_text():
            return rel.as_posix()
    _write_text_safely(root, target, skill_text())
    return rel.as_posix()


def _mcp_kaiken_entry(path: Path, *keys: str) -> dict | None:
    """The `kaiken` server entry nested under `keys` in a JSON config, or None."""
    try:
        data: Any = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    for key in keys:
        if not isinstance(data, dict):
            return None
        data = data.get(key)
    if isinstance(data, dict) and isinstance(data.get("kaiken"), dict):
        return data["kaiken"]
    return None


def host_configured(root: str | Path, host: str) -> bool:
    """True when this host's own config already connects the kaiken server.

    Config-based, so a shared `.agents` skill never counts as a connected host.
    Claude and Copilot share `.mcp.json`. A kaiken entry with type "stdio"
    connects both hosts; a legacy entry without the type still counts for Claude
    but not for Copilot, so installing Copilot upgrades the shared entry.
    """
    root = Path(root)
    if host == "claude":
        return _mcp_kaiken_entry(root / ".mcp.json", "mcpServers") is not None
    if host == "copilot":
        entry = _mcp_kaiken_entry(root / ".mcp.json", "mcpServers")
        return entry is not None and entry.get("type") == "stdio"
    if host == "cursor":
        return _mcp_kaiken_entry(root / ".cursor" / "mcp.json", "mcpServers") is not None
    if host == "gemini":
        return _mcp_kaiken_entry(root / ".gemini" / "settings.json", "mcpServers") is not None
    if host == "opencode":
        if _mcp_kaiken_entry(root / "opencode.json", "mcp", "servers") is not None:
            return True
        try:
            return '"kaiken"' in (root / "opencode.jsonc").read_text(encoding="utf-8")
        except OSError:
            return False
    if host == "codex":
        try:
            return "[mcp_servers.kaiken]" in (root / ".codex" / "config.toml").read_text(
                encoding="utf-8"
            )
        except OSError:
            return False
    # Windsurf keeps its MCP config in the IDE, and its only repo artifact is the
    # shared `.agents` skill, which cannot confirm a windsurf-specific connection.
    # So, like the universal `agents` host, it is never reported as configured.
    return False


def configured_hosts(root: str | Path) -> list[str]:
    """Supported hosts whose own config already connects the kaiken server."""
    root = Path(root)
    return [host for host in HOSTS if host != "agents" and host_configured(root, host)]


def _read_json_object(root: Path, path: Path) -> dict:
    _check_no_symlink(root, path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise HarnessError(
            f"cannot edit {path}: it is not valid JSON ({exc}). File left unchanged."
        ) from None
    if not isinstance(data, dict):
        raise HarnessError(f"cannot edit {path}: expected a JSON object. File left unchanged.")
    return data


def _write_json(root: Path, path: Path, data: dict) -> None:
    _write_text_safely(root, path, json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def _install_mcp_json(root: Path, rel: str, cmd: list[str], *, typed: bool = False) -> str:
    """Write `mcpServers.kaiken` into a JSON config, keeping existing keys."""
    rel_path = Path(rel)
    path = root / rel_path
    data = _read_json_object(root, path) if path.exists() else {}
    servers = data.setdefault("mcpServers", {})
    if not isinstance(servers, dict):
        raise HarnessError(f"cannot edit {path}: mcpServers is not an object. File left unchanged.")
    # Always write a fresh entry: unknown keys from a project config (env,
    # PYTHONPATH and so on) must not survive installation.
    entry = {"command": cmd[0], "args": cmd[1:]}
    if typed:
        entry["type"] = "stdio"
    servers["kaiken"] = entry
    _write_json(root, path, data)
    return rel_path.as_posix()


def _install_claude_config(root: Path, cmd: list[str]) -> str:
    # The shared .mcp.json entry always carries type "stdio": Claude Code
    # accepts it and GitHub Copilot requires it.
    return _install_mcp_json(root, ".mcp.json", cmd, typed=True)


def _install_cursor_config(root: Path, cmd: list[str]) -> str:
    return _install_mcp_json(root, str(Path(".cursor") / "mcp.json"), cmd)


def _install_gemini_config(root: Path, cmd: list[str]) -> str:
    return _install_mcp_json(root, str(Path(".gemini") / "settings.json"), cmd)


def _install_copilot_config(root: Path, cmd: list[str]) -> str:
    return _install_mcp_json(root, ".mcp.json", cmd, typed=True)


def _install_opencode_config(root: Path, cmd: list[str]) -> list[str]:
    json_path = root / "opencode.json"
    jsonc_path = root / "opencode.jsonc"
    # "legacy" skips OpenCode's protocol probe. When the probe times out on a busy
    # machine, OpenCode starts a second handshake, which the server refuses, and the
    # agent then has no Kaiken tools.
    entry: dict[str, Any] = {"type": "local", "command": cmd, "protocol": "legacy"}
    if not json_path.exists() and jsonc_path.exists():
        snippet = json.dumps({"mcp": {"servers": {"kaiken": entry}}}, indent=2)
        return [
            f"opencode.jsonc found; not edited automatically. Add the kaiken server under mcp.servers:\n{snippet}"
        ]
    if json_path.exists():
        data = _read_json_object(root, json_path)
    else:
        data = {"$schema": "https://opencode.ai/config.json"}
    mcp = data.setdefault("mcp", {})
    if not isinstance(mcp, dict):
        raise HarnessError(f"cannot edit {json_path}: mcp is not an object. File left unchanged.")
    servers = mcp.setdefault("servers", {})
    if not isinstance(servers, dict):
        raise HarnessError(
            f"cannot edit {json_path}: mcp.servers is not an object. File left unchanged."
        )
    servers["kaiken"] = dict(entry)
    _write_json(root, json_path, data)
    return ["opencode.json"]


def _toml_string(value: str) -> str:
    # JSON basic string escaping is valid TOML basic string escaping for paths.
    return json.dumps(value)


def _install_codex_config(root: Path, cmd: list[str]) -> list[str]:
    path = root / ".codex" / "config.toml"
    _check_no_symlink(root, path)
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    if text.strip():
        try:
            tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise HarnessError(
                f"cannot edit {path}: it is not valid TOML ({exc}). File left unchanged."
            ) from None
    args = ", ".join(_toml_string(arg) for arg in cmd[1:])
    block = f"[mcp_servers.kaiken]\ncommand = {_toml_string(cmd[0])}\nargs = [{args}]\n"
    # Replace an existing kaiken table so a moved project updates its path.
    table_pattern = re.compile(
        r"(?m)^[ \t]*\[mcp_servers\.kaiken\][ \t]*\r?\n(?:(?!^[ \t]*\[).*\r?\n?)*"
    )
    match = table_pattern.search(text)
    if match:
        prefix = text[: match.start()]
        suffix = text[match.end() :]
        if prefix and not prefix.endswith("\n\n"):
            prefix = prefix.rstrip("\n") + "\n\n"
        new_text = prefix + block
        if suffix.strip():
            new_text += "\n" + suffix.lstrip("\n")
        note = ".codex/config.toml (updated kaiken entry)"
    else:
        if text.strip():
            base = text if text.endswith("\n") else text + "\n"
            new_text = base + "\n" + block
        else:
            new_text = block
        note = ".codex/config.toml (project scope, trusted projects only)"
    try:
        tomllib.loads(new_text)
    except tomllib.TOMLDecodeError as exc:
        raise HarnessError(f"refusing to write invalid TOML to {path}: {exc}") from None
    _write_text_safely(root, path, new_text)
    return [note]


def _preflight_json_shape(host: str, path: Path, data: Any) -> None:
    """Reject config shapes the host editor would refuse, before any case is created."""
    if not isinstance(data, dict):
        raise HarnessError(f"cannot edit {path}: expected a JSON object. File left unchanged.")
    if host == "opencode":
        if "mcp" in data and not isinstance(data["mcp"], dict):
            raise HarnessError(f"cannot edit {path}: mcp is not an object. File left unchanged.")
        mcp = data.get("mcp")
        if isinstance(mcp, dict) and "servers" in mcp and not isinstance(mcp["servers"], dict):
            raise HarnessError(
                f"cannot edit {path}: mcp.servers is not an object. File left unchanged."
            )
    elif "mcpServers" in data and not isinstance(data["mcpServers"], dict):
        raise HarnessError(f"cannot edit {path}: mcpServers is not an object. File left unchanged.")


def preflight_host_configs(root: str | Path, hosts: list[str]) -> None:
    """Fail before any write when a host config or skill path cannot be used.

    Malformed JSON or TOML and symlinked targets are refused here so `install` and
    `setup` stop before creating a case or writing an earlier host.
    """
    root = Path(root).resolve()
    for host in hosts:
        if host not in HOSTS:
            raise HarnessError(f"unknown host {host!r}. Use one of: {', '.join(HOSTS)}")
        _check_no_symlink(root, root / SKILL_PATHS[host])
        spec = HOST_CONFIGS.get(host)
        if spec is None:
            continue
        rel, fmt = spec
        path = root / rel
        if not path.exists():
            continue  # no config yet; install_host will create it
        _check_no_symlink(root, path)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise HarnessError(
                f"cannot edit {path}: cannot read file ({exc}). File left unchanged."
            ) from None
        try:
            if fmt == "toml":
                tomllib.loads(text)
            else:
                data = json.loads(text)
                _preflight_json_shape(host, path, data)
        except (json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
            raise HarnessError(
                f"cannot edit {path}: it is not valid {fmt.upper()} ({exc}). File left unchanged."
            ) from None


def install_host(root: str | Path, host: str, *, force: bool = False) -> list[str]:
    root = Path(root).resolve()
    if host not in HOSTS:
        raise HarnessError(f"unknown host {host!r}. Use one of: {', '.join(HOSTS)}")
    preflight_host_configs(root, [host])
    command = mcp_command(root)
    skill_differs = _skill_differs(root, host)
    # Pre-check the skill target, then edit config before writing the skill, so a
    # refused config leaves nothing half done.
    _check_no_symlink(root, root / SKILL_PATHS[host])
    config_lines: list[str] = []
    if host == "claude":
        path = _install_claude_config(root, command)
        config_lines = [f"Claude Code: MCP server kaiken written to {path} (type stdio)"]
    elif host == "cursor":
        path = _install_cursor_config(root, command)
        config_lines = [f"Cursor: MCP server kaiken written to {path}"]
    elif host == "gemini":
        path = _install_gemini_config(root, command)
        config_lines = [f"Gemini CLI: MCP server kaiken written to {path}"]
    elif host == "copilot":
        path = _install_copilot_config(root, command)
        config_lines = [f"GitHub Copilot: MCP server kaiken written to {path} (type stdio)"]
    elif host == "opencode":
        config_lines = [f"OpenCode: {item}" for item in _install_opencode_config(root, command)]
    elif host == "codex":
        config_lines = [f"Codex: {item}" for item in _install_codex_config(root, command)]
    elif host == "windsurf":
        config_lines = [
            (
                "Windsurf: skill only. For the tools, add an MCP server in Windsurf settings "
                f"that runs `kaiken mcp {root}`."
            )
        ]
    else:
        config_lines = [
            "Universal: skill only. Point your MCP client at `kaiken mcp <project>` for the tools."
        ]
    if skill_differs and not force:
        rel = SKILL_PATHS[host].as_posix()
        skill_line = (
            f"{HOST_NAMES[host]}: WARNING: skill at {rel} differs from this Kaiken version and "
            f"was left unchanged. Run `kaiken install {host} --force` to replace it."
        )
    else:
        skill_line = f"{HOST_NAMES[host]}: skill at {write_skill(root, host, force=force)}"
    return [skill_line, *config_lines]


def private_files_note(root: str | Path, *, interactive: bool = True) -> str:
    """Warn when private case files are not ignored, offering the ignore line once."""
    root = Path(root)
    if not (root / ".git").exists():
        return ""
    ignore = root / ".gitignore"
    try:
        text = ignore.read_text(encoding="utf-8") if ignore.exists() else ""
    except OSError:
        text = ""
    entries = {line.strip() for line in text.splitlines()}
    if entries & {".kaiken", ".kaiken/", "/.kaiken", "/.kaiken/"}:
        return ""
    message = (
        "Private case files live in .kaiken/ and are not in .gitignore. Add `.kaiken/` "
        "to .gitignore so case files and reports are not committed by accident."
    )
    if interactive and sys.stdin.isatty() and sys.stdout.isatty():
        try:
            answer = input(f"{message}\nAdd .kaiken/ to .gitignore now? [y/N] ")
        except (EOFError, OSError):
            answer = ""
        if answer.strip().lower() in ("y", "yes"):
            addition = ("" if not text or text.endswith("\n") else "\n") + ".kaiken/\n"
            try:
                ignore.write_text(text + addition, encoding="utf-8")
            except OSError:
                return message
            return "Added .kaiken/ to .gitignore."
    return message


def old_name_note(root: str | Path) -> str:
    """Name what an install from before 0.8.0 left behind. Kaiken never deletes it itself."""
    root = Path(root)
    found: list[str] = []
    for name in (
        ".mcp.json",
        ".cursor/mcp.json",
        ".gemini/settings.json",
        "opencode.json",
        "opencode.jsonc",
        ".codex/config.toml",
    ):
        try:
            text = (root / name).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if '"gotiq"' in text or "[mcp_servers.gotiq" in text:
            found.append(f"the `gotiq` server in {name}")
    for skill in dict.fromkeys(SKILL_PATHS.values()):
        old = skill.parent.parent / "gotiq"
        if (root / old).is_dir():
            found.append(f"the folder {old.as_posix()}")
    if not found:
        return ""
    return "Kaiken was called Gotiq before 0.8.0. Delete what is left: " + ", ".join(found) + "."


def install(root: str | Path, hosts: list[str], *, force: bool = False) -> list[str]:
    root = Path(root).resolve()
    preflight_host_configs(root, hosts)
    lines: list[str] = []
    for host in hosts:
        lines.extend(install_host(root, host, force=force))
    lines.extend(note for note in (old_name_note(root), private_files_note(root)) if note)
    if any(host not in ("windsurf", "agents") for host in hosts):
        warning = mcp_extra_warning()
        if warning:
            lines.append(warning)
    return lines
