"""Shared file-safety rules for reading project files.

The own-loop file tools, source route scanning and code evidence all use these
rules so secret files, skipped folders and symlinks are refused in one place.
"""

from __future__ import annotations

import os
from pathlib import Path

from kaiken.errors import HarnessError
from kaiken.store import is_link

SKIP_DIRS = {
    ".git",
    ".kaiken",
    ".gotiq",  # the case folder before the rename to Kaiken: still private
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".next",
    ".turbo",
    ".tox",
    "target",
    "vendor",
}

SENSITIVE_SUFFIXES = (
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".kdbx",
    ".tfstate",
    ".tfvars",
)
SENSITIVE_NAMES = {
    ".env",
    ".envrc",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "_netrc",
    ".htpasswd",
    ".git-credentials",
    ".pgpass",
    ".dockercfg",
    ".vault-token",
    "auth.json",
    "kubeconfig",
    "gcp-key.json",
    "wp-config.php",
    "database.yml",
    "local.settings.json",
    ".claude.json",
    "token.txt",
    "apikey.txt",
    "credentials",
    "credentials.json",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
    "terraform.tfstate",
    "service-account.json",
}
SENSITIVE_DIRS = {".aws", ".kube", ".ssh", ".gnupg", ".docker", "secrets"}
SAFE_ENV_NAMES = {".env.example", ".env.sample", ".env.template"}
SECRET_MESSAGE = "looks like it holds secrets. Read config or code without secret values."


def is_sensitive(path: Path) -> bool:
    """True when a path names a secret-like file or sits in a secret folder."""
    name = path.name.lower()
    if name in SAFE_ENV_NAMES:
        return False
    if any(part.lower() in SENSITIVE_DIRS for part in path.parts):
        return True
    if name in SENSITIVE_NAMES:
        return True
    if name.startswith((".env", "env.", ".envrc")) or name.endswith(".env"):
        return True
    if ".env." in name or ("wp-config" in name and name.endswith(".php")):
        return True
    if name.endswith(SENSITIVE_SUFFIXES) or name.endswith(".tfstate.backup"):
        return True
    if ".key." in name or name.endswith("-key.json"):
        return True
    if any(key in name for key in ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")):
        return True
    if name.startswith((".git-credentials", ".netrc", "_netrc")):
        return True
    return name.startswith(("credential", "secret")) and not name.endswith((".md", ".txt.example"))


def has_link_component(root: Path, target: Path) -> bool:
    """True when any existing path component between root and target is a link."""
    try:
        rel = target.relative_to(root)
    except ValueError:
        return True
    current = root
    for part in rel.parts:
        current = current / part
        if not current.exists() and not current.is_symlink():
            continue
        try:
            if is_link(current):
                return True
        except OSError:
            return True
    return False


def resolve_inside_root(root: Path, rel_path: str, *, kind: str = "path") -> Path:
    """Resolve a relative path inside root, refusing escape, links and drive tricks."""
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise HarnessError(f"{kind} is required")
    if ":" in rel_path:
        raise HarnessError(f"refused: ':' is not allowed in {kind}s")
    candidate = Path(rel_path)
    if candidate.is_absolute():
        raise HarnessError(f"use a {kind} relative to the project root")
    if ".." in candidate.parts:
        raise HarnessError(f"refused: '..' is not allowed in {kind}s")
    base = root.resolve()
    resolved = (base / candidate).resolve()
    try:
        resolved.relative_to(base)
    except ValueError:
        raise HarnessError(f"refused: {rel_path!r} is outside the project") from None
    if has_link_component(base, base / candidate):
        raise HarnessError(f"refused: {rel_path!r} goes through a symlink or junction")
    return resolved


def resolve_project_file(
    root: Path, rel_path: str, *, kind: str = "path", allow_dirs: bool = False
) -> Path:
    """Resolve one project file for reading or quoting, applying skip and secret rules."""
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise HarnessError(f"{kind} is required")
    resolved = resolve_inside_root(root, rel_path, kind=kind)
    rel = resolved.relative_to(root.resolve())
    if any(part in SKIP_DIRS for part in rel.parts):
        raise HarnessError(f"refused: {rel.as_posix()} is inside a skipped folder")
    if is_sensitive(rel):
        raise HarnessError(f"refused: {rel.as_posix()} {SECRET_MESSAGE}")
    if resolved.is_dir():
        if not allow_dirs:
            raise HarnessError(f"not a file: {rel.as_posix()}")
        return resolved
    if not resolved.is_file():
        raise HarnessError(f"not a file: {rel.as_posix()} (missing)")
    return resolved


def walk_project_files(root: Path, start: Path) -> list[Path]:
    """Deterministic walk that never follows links and skips blocked folders."""
    files: list[Path] = []
    if start.is_file():
        return [start]
    base = root.resolve()
    for current, dirs, names in os.walk(start):
        current_path = Path(current)
        dirs[:] = sorted(
            name for name in dirs if name not in SKIP_DIRS and not is_link(current_path / name)
        )
        for name in sorted(names):
            path = current_path / name
            if is_link(path):
                continue
            try:
                rel = path.relative_to(base)
            except ValueError:
                continue
            if any(part in SKIP_DIRS for part in rel.parts):
                continue
            if is_sensitive(rel):
                continue
            files.append(path)
    return files
