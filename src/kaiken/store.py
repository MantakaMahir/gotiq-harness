"""Case store: one project, one .kaiken folder, one active security case."""

from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import stat
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeVar

from kaiken.errors import HarnessError
from kaiken.playbook import validate_mode, validate_track
from kaiken.redact import login_secrets, mask_exchange_snapshot, mask_sensitive_text
from kaiken.untrusted import UNTRUSTED_START

_PROCESS_LOCK = threading.RLock()
_LOCK_STATE = threading.local()


def _thread_lock_depths() -> dict[str, int]:
    depths = getattr(_LOCK_STATE, "depths", None)
    if depths is None:
        depths = {}
        _LOCK_STATE.depths = depths
    return depths


STATE_DIR = ".kaiken"
OLD_STATE_DIR = ".gotiq"  # the name before 0.8.0
CASES_DIR = "cases"
EVIDENCE_DIR = "evidence"
RUNS_DIR = "runs"
CONFIG_FILE = "config.json"
HTTP_EVIDENCE_FILE = "http.jsonl"
KNOWN_ISSUES_FILE = "known_issues.json"
SHARE_WAIT_SECONDS = 10.0
SCHEMA_VERSION = "0.1.0"

# Fields that only the harness commands may change. Approvals, usage and the
# stage flow are never writable through generic set/add, by anyone.
RESERVED_FIELDS = {
    "id",
    "schema_version",
    "created_at",
    "updated_at",
    "stage",
    "status",
    "audit",
    "track",
    "mode",
    "closed_at",
    "close_reason",
    "approvals",
    "skipped",
    "usage",
    "surface",
    "scope_locked",
    "proofs",
    "known_issues",
    "engine_proofs",
    "created",
    "scope_requests",
}


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def duration_seconds(started_at: str, finished_at: str) -> int | None:
    """Whole seconds between two ISO timestamps, or None if either is unusable."""
    try:
        start = datetime.fromisoformat(started_at)
        end = datetime.fromisoformat(finished_at)
    except (ValueError, TypeError):
        return None
    return max(0, round((end - start).total_seconds()))


def _private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        with contextlib.suppress(OSError):
            path.chmod(0o700)


def clean_text(text: str) -> str:
    """Make text safe to write as UTF-8. Lone surrogates become replacement characters."""
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        return text.encode("utf-8", "replace").decode("utf-8")


def is_link(path: Path) -> bool:
    """True for symlinks and Windows junctions or reparse points."""
    if path.is_symlink():
        return True
    checker = getattr(path, "is_junction", None)
    if callable(checker):
        with contextlib.suppress(OSError):
            if checker():
                return True
    if os.name == "nt":
        try:
            attributes = getattr(os.lstat(path), "st_file_attributes", 0)
        except OSError:
            return False
        return bool(attributes & 0x400)  # FILE_ATTRIBUTE_REPARSE_POINT
    return False


def _new_case_id(existing: set[str]) -> str:
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    base = f"case-{stamp}"
    if base not in existing:
        return base
    n = 2
    while f"{base}-{n}" in existing:
        n += 1
    return f"{base}-{n}"


def new_case(title: str, track: str, mode: str, case_id: str) -> dict[str, Any]:
    stamp = now_iso()
    return {
        "schema_version": SCHEMA_VERSION,
        "id": case_id,
        "title": title,
        "created_at": stamp,
        "updated_at": stamp,
        "track": track,
        "mode": mode,
        "stage": "scope",
        "status": "open",
        "scope_locked": False,
        "target": {"name": title, "kind": "", "revision": "", "url": ""},
        "scope": {"authorization": "", "allow": [], "deny": [], "budget": {}, "rules": []},
        "map": {"summary": "", "assets": [], "entrypoints": [], "trust_boundaries": []},
        "hypotheses": [],
        "proofs": [],
        "evidence": [],
        "report": {"private": True},
        "fix": {},
        "retest": {},
        "retro": {},
        "approvals": [],
        "skipped": [],
        "created": [],
        "scope_requests": [],
        "usage": {"http_requests": 0},
        "surface": {"endpoints": []},
        "known_issues": [],
        "engine_proofs": [],
        "audit": [{"ts": stamp, "action": "created", "detail": f"{track} track, {mode} mode"}],
    }


def parse_value(raw: str) -> Any:
    """Parse a CLI or tool value. Valid JSON becomes a value; anything else stays text."""
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return raw


def path_parts(path: str) -> list[str]:
    """Split a case field path the same way everywhere, dropping blank segments."""
    return [part for part in str(path).strip().split(".") if part]


def _next_id(prefix: str, items: list[Any]) -> str:
    highest = 0
    pattern = re.compile(rf"^{re.escape(prefix)}-(\d+)$")
    for item in items:
        if isinstance(item, dict):
            match = pattern.match(str(item.get("id", "")))
            if match:
                highest = max(highest, int(match.group(1)))
    return f"{prefix}-{highest + 1}"


def _prepare_item(path: str, item: Any, existing: list[Any]) -> Any:
    if not isinstance(item, dict):
        return item
    item = dict(item)
    list_name = path.rsplit(".", 1)[-1]
    if list_name == "hypotheses":
        item.setdefault("id", _next_id("H", existing))
        item.setdefault("status", "open")
    elif list_name == "evidence":
        item.setdefault("id", _next_id("E", existing))
        item.setdefault("created_at", now_iso())
        item.setdefault("redacted", False)
    elif list_name == "approvals":
        item.setdefault("id", _next_id("A", existing))
        item.setdefault("created_at", now_iso())
    elif list_name == "created":
        item.setdefault("id", _next_id("C", existing))
        item.setdefault("created_at", now_iso())
    elif list_name == "scope_requests":
        item.setdefault("id", _next_id("SR", existing))
        item.setdefault("requested_at", now_iso())
        item.setdefault("status", "pending")
    elif path == "surface.endpoints":
        item = {"id": _next_id("EP", existing), **item}
    return item


_T = TypeVar("_T")


def _when_free(action: Callable[[], _T]) -> _T:
    """Retry while Windows reports a file as in use by another thread or process.

    Windows cannot replace a file that someone is reading, or open one that is
    being replaced. Both states last milliseconds. POSIX never needs the retry.
    """
    deadline = time.monotonic() + SHARE_WAIT_SECONDS
    while True:
        try:
            return action()
        except PermissionError:
            if os.name != "nt" or time.monotonic() >= deadline:
                raise
            time.sleep(0.005)


def read_shared(path: Path) -> str:
    """Read a state file that another thread or process may be replacing."""
    return _when_free(lambda: path.read_text(encoding="utf-8"))


def _without_canaries(path: Path, text: str) -> str:
    """Remove planted canary values from text that goes to or comes from a state file.

    Every state write and JSONL read passes here, so a value cannot reach disk
    through a path that forgot to scan its own text.
    """
    state_dir = next((parent for parent in path.parents if parent.name == STATE_DIR), None)
    if state_dir is None:
        return text
    from kaiken import canaries

    return canaries.redact_text(state_dir, text)


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    """Append one record to a private JSONL file."""
    _private_dir(path.parent)
    text = clean_text(json.dumps(record, ensure_ascii=False, default=str))
    line = _without_canaries(path, text) + "\n"
    with _when_free(lambda: path.open("a+b")) as handle:
        # A killed process can leave half a line. Do not glue this record to it.
        torn = handle.seek(0, os.SEEK_END) > 0
        if torn:
            handle.seek(-1, os.SEEK_END)
            torn = handle.read(1) != b"\n"
        handle.write((b"\n" if torn else b"") + line.encode("utf-8"))
    if os.name == "posix":
        with contextlib.suppress(OSError):
            path.chmod(0o600)


def read_jsonl(path: Path, containing: str = "") -> Iterator[dict[str, Any]]:
    """Yield the readable records of a JSONL file one at a time, oldest first.

    Lines end at a newline only. str.splitlines() would also split at characters
    such as U+2028, which are valid inside a record. containing skips lines
    without that text before they are parsed.
    """
    with _when_free(lambda: path.open(encoding="utf-8", errors="replace", newline="\n")) as handle:
        for line in handle:
            if containing not in line:
                continue
            try:
                record = json.loads(_without_canaries(path, line))
            except (json.JSONDecodeError, RecursionError):
                continue
            if isinstance(record, dict):
                yield record


_UNMASKED_CASE_KEYS = {
    "allow",
    "approvals",
    "created",
    "created_at",
    "deny",
    "id",
    "schema_version",
    "scope_locked",
    "scope_requests",
    "skipped",
    "stage",
    "status",
    "surface",
    "updated_at",
    "usage",
}


def _mask_case_text(value: Any, hash_key: str | bytes | None) -> Any:
    """Mask sensitive text values in a nested case field without changing shapes."""
    if isinstance(value, dict):
        changed = False
        out: dict[str, Any] = {}
        for key, item in value.items():
            if str(key) in _UNMASKED_CASE_KEYS:
                out[key] = item
                continue
            masked = _mask_case_text(item, hash_key)
            out[key] = masked
            if masked is not item:
                changed = True
        return out if changed else value
    if isinstance(value, list):
        changed = False
        items: list[Any] = []
        for item in value:
            masked = _mask_case_text(item, hash_key)
            items.append(masked)
            if masked is not item:
                changed = True
        return items if changed else value
    if isinstance(value, str):
        masked_text = mask_sensitive_text(value, hash_key=hash_key, mask_known=False)
        return masked_text if masked_text != value else value
    return value


def _mask_evidence_item(item: Any, hash_key: str | bytes | None) -> Any:
    if not isinstance(item, dict):
        return item
    changed = False
    out: dict[str, Any] = {}
    for key, value in item.items():
        if key == "exchange" and isinstance(value, dict):
            masked = mask_exchange_snapshot(value, hash_key=hash_key)
        else:
            masked = _mask_case_text(value, hash_key)
        out[key] = masked
        if masked is not value:
            changed = True
    return out if changed else item


def _mask_evidence_snapshots(
    case: dict[str, Any], hash_key: str | bytes | None = None
) -> dict[str, Any]:
    """Return a case copy whose snapshots and free-text fields are masked.

    Old case files can hold raw snapshots or raw target output in findings.
    Saving and loading clean them without mutating the caller's case.
    """
    changed = False
    updated: dict[str, Any] = {}
    for root, value in case.items():
        if str(root) in _UNMASKED_CASE_KEYS:
            continue
        if root == "evidence" and isinstance(value, list):
            masked_value: Any = [_mask_evidence_item(item, hash_key) for item in value]
            if all(a is b for a, b in zip(masked_value, value, strict=True)):
                masked_value = value
        else:
            masked_value = _mask_case_text(value, hash_key)
        updated[root] = masked_value
        if masked_value is not value:
            changed = True
    if not changed:
        return case
    result = dict(case)
    result.update(updated)
    return result


def _is_read_only(path: Path) -> bool:
    try:
        return not bool(path.stat().st_mode & stat.S_IWRITE)
    except OSError:
        return True


class Store:
    """Read and write the project's Kaiken state under .kaiken/."""

    def __init__(self, root: str | Path = ".") -> None:
        self.root = Path(root).resolve()
        self.state_dir = self.root / STATE_DIR
        self.config_path = self.state_dir / CONFIG_FILE
        self.cases_dir = self.state_dir / CASES_DIR
        self.evidence_dir = self.state_dir / EVIDENCE_DIR
        self.runs_dir = self.state_dir / RUNS_DIR
        self._named_users: dict[str, Any] = {}

    # ---- lifecycle -----------------------------------------------------

    def is_initialized(self) -> bool:
        self.refuse_old_folder()
        return self.config_path.is_file()

    def refuse_old_folder(self) -> None:
        """Never start empty next to cases from before the rename."""
        old = self.root / OLD_STATE_DIR / CONFIG_FILE
        if old.is_file() and not self.config_path.is_file():
            raise HarnessError(
                f"This project has cases from before the rename, in {OLD_STATE_DIR}/. "
                f"Rename that folder to {STATE_DIR} and use the new name in .gitignore."
            )

    def initialize(
        self, *, name: str | None = None, track: str = "engineer", mode: str = "guided"
    ) -> dict[str, Any]:
        track = validate_track(track)
        mode = validate_mode(mode)
        if self.is_initialized():
            raise HarnessError(
                "Kaiken is already set up in this project. Use `kaiken status` or `kaiken new` for another case."
            )
        self._check_state_symlinks(self.state_dir)
        title = (name or self.root.name or "security-case").strip() or "security-case"
        case_id = _new_case_id(set())
        case = new_case(title, track, mode, case_id)
        _private_dir(self.state_dir)
        _private_dir(self.cases_dir)
        _private_dir(self.evidence_dir)
        case["known_issues"] = self.load_known_issues()
        self.save_case(case)
        self._write_config(
            {
                "version": SCHEMA_VERSION,
                "active_case": case_id,
                "track": track,
                "mode": mode,
            }
        )
        return case

    def ensure_initialized(self) -> dict[str, Any]:
        if not self.is_initialized():
            return self.initialize()
        return self.load_case()

    def _check_state_symlinks(self, path: Path) -> None:
        """Refuse to use a .kaiken path that goes through a symlink or junction."""
        try:
            rel = path.relative_to(self.root)
        except ValueError:
            return
        current = self.root
        for part in rel.parts:
            current = current / part
            if not current.exists() and not current.is_symlink():
                continue
            try:
                linked = is_link(current)
            except OSError:
                linked = False
            if linked:
                raise HarnessError(
                    f"refused: {current} is a symlink or junction. Kaiken state must be plain files."
                )

    def assert_state_path(self, path: Path) -> None:
        """Public wrapper so tools can refuse a symlinked evidence log."""
        self._check_state_symlinks(path)

    @contextlib.contextmanager
    def edit_lock(self) -> Iterator[None]:
        """Serialize case edits across threads and processes."""
        lock_path = self.state_dir / ".lock"
        lock_key = os.path.normcase(str(lock_path.resolve()))
        depths = _thread_lock_depths()
        if depths.get(lock_key, 0) > 0:
            depths[lock_key] += 1
            try:
                yield
            finally:
                depths[lock_key] -= 1
                if depths[lock_key] <= 0:
                    depths.pop(lock_key, None)
            return
        with _PROCESS_LOCK:
            self._check_state_symlinks(self.state_dir)
            self.refuse_old_folder()
            _private_dir(self.state_dir)
            if is_link(lock_path):
                raise HarnessError("refused: .kaiken/.lock is a symlink")
            handle = lock_path.open("a+b")
            locked = False
            depths = _thread_lock_depths()
            depths[lock_key] = depths.get(lock_key, 0) + 1
            try:
                if os.name == "posix":
                    import fcntl

                    fcntl_api: Any = fcntl
                    fcntl_api.flock(handle.fileno(), fcntl_api.LOCK_EX)
                    locked = True
                    with contextlib.suppress(OSError):
                        lock_path.chmod(0o600)
                else:
                    import msvcrt

                    msvcrt_api: Any = msvcrt
                    handle.seek(0, os.SEEK_END)
                    if handle.tell() == 0:
                        handle.write(b"\0")
                        handle.flush()
                    deadline = time.monotonic() + 15
                    while True:
                        handle.seek(0)
                        try:
                            msvcrt_api.locking(handle.fileno(), msvcrt_api.LK_NBLCK, 1)
                            locked = True
                            break
                        except OSError:
                            if time.monotonic() >= deadline:
                                raise HarnessError(
                                    "timed out waiting for the Kaiken case lock"
                                ) from None
                            time.sleep(0.02)
                yield
            finally:
                if locked:
                    with contextlib.suppress(OSError):
                        if os.name == "posix":
                            import fcntl

                            fcntl_api = fcntl
                            fcntl_api.flock(handle.fileno(), fcntl_api.LOCK_UN)
                        else:
                            import msvcrt

                            msvcrt_api = msvcrt
                            handle.seek(0)
                            msvcrt_api.locking(handle.fileno(), msvcrt_api.LK_UNLCK, 1)
                handle.close()
                remaining = depths.get(lock_key, 1) - 1
                if remaining <= 0:
                    depths.pop(lock_key, None)
                else:
                    depths[lock_key] = remaining

    def load_config(self) -> dict[str, Any]:
        self.refuse_old_folder()
        if not self.config_path.is_file():
            raise HarnessError("No Kaiken case in this project. Run `kaiken init` first.")
        self._check_state_symlinks(self.config_path)
        try:
            config = json.loads(read_shared(self.config_path))
        except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
            raise HarnessError(f"broken config file {self.config_path}: {exc}") from None
        if not isinstance(config, dict) or not config.get("active_case"):
            raise HarnessError(f"config file {self.config_path} has no active_case")
        return config

    def _write_config(self, config: dict[str, Any]) -> None:
        self._atomic_write(self.config_path, json.dumps(config, indent=2) + "\n")

    def update_config(self, **changes: Any) -> dict[str, Any]:
        """Update top-level config keys, keeping the active case."""
        config = self.load_config()
        config.update(changes)
        self._write_config(config)
        return config

    def marker_token(self) -> str:
        """Random per-project token for the optional client-name header."""
        with self.edit_lock():
            config = self.load_config()
            raw = config.get("marker_token")
            # A token from before 0.8.0 stays: the target owner may already filter on it.
            if isinstance(raw, str) and re.fullmatch(r"(?:kaiken|gotiq)-[0-9a-f]{12}", raw):
                return raw
            token = "kaiken-" + secrets.token_hex(6)
            config["marker_token"] = token
            self._write_config(config)
            return token

    def active_case_id(self) -> str:
        return str(self.load_config()["active_case"])

    def set_active_case(self, case_id: str) -> None:
        if not self.case_path(case_id).is_file():
            raise HarnessError(f"no case {case_id!r}")
        config = self.load_config()
        config["active_case"] = case_id
        self._write_config(config)

    # ---- cases ---------------------------------------------------------

    def case_path(self, case_id: str) -> Path:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", case_id):
            raise HarnessError(f"invalid case id {case_id!r}")
        return self.cases_dir / f"{case_id}.json"

    def case_file(self, case_id: str) -> str:
        return f"{STATE_DIR}/{CASES_DIR}/{case_id}.json"

    def list_cases(self) -> list[dict[str, Any]]:
        self.refuse_old_folder()
        if not self.cases_dir.is_dir():
            return []
        cases: list[dict[str, Any]] = []
        for case in self._read_case_files():
            cases.append(case)
        cases.sort(key=lambda c: str(c.get("created_at", "")))
        return cases

    def _read_case_files(self) -> list[dict[str, Any]]:
        cases: list[dict[str, Any]] = []
        for path in sorted(self.cases_dir.glob("*.json")):
            if is_link(path):
                continue
            try:
                case = json.loads(read_shared(path))
            except (json.JSONDecodeError, UnicodeDecodeError, OSError):
                continue
            if isinstance(case, dict):
                cases.append(case)
        return cases

    def broken_case_files(self) -> list[str]:
        self._check_state_symlinks(self.cases_dir)
        if not self.cases_dir.is_dir():
            return []
        broken: list[str] = []
        for path in sorted(self.cases_dir.glob("*.json")):
            try:
                case = json.loads(read_shared(path))
            except (json.JSONDecodeError, UnicodeDecodeError, OSError):
                broken.append(path.name)
                continue
            if not isinstance(case, dict):
                broken.append(path.name)
        return broken

    def load_case(self, case_id: str | None = None) -> dict[str, Any]:
        cid = case_id or self.active_case_id()
        path = self.case_path(cid)
        self._check_state_symlinks(path)
        if not path.is_file():
            raise HarnessError(f"no case {cid!r} in {self.cases_dir}")
        try:
            case = json.loads(read_shared(path))
        except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
            raise HarnessError(f"broken case file {path}: {exc}") from None
        if not isinstance(case, dict):
            raise HarnessError(f"case file {path} is not a JSON object")
        key = self.redact_key()
        masked = self._mask_case(case, key)
        if masked is not case:
            try:
                repaired = self._repair_case_file(cid, key)
            except (HarnessError, OSError):
                repaired = None
            if repaired is not None:
                return repaired
        return masked

    def _repair_case_file(self, case_id: str, key: str) -> dict[str, Any] | None:
        """Rewrite a case file whose evidence snapshots still hold raw secrets.

        Re-reads the file under the edit lock so a concurrent edit is kept, and
        can be called while this thread already holds the same edit lock.
        """
        path = self.case_path(case_id)
        with self.edit_lock():
            self._check_state_symlinks(path)
            if not path.is_file():
                return None
            try:
                fresh = json.loads(read_shared(path))
            except (json.JSONDecodeError, UnicodeDecodeError, OSError):
                return None
            if not isinstance(fresh, dict):
                return None
            masked = self._mask_case(fresh, key)
            if masked is fresh:
                return fresh
            if _is_read_only(path):
                return masked
            with contextlib.suppress(OSError):
                self._atomic_write(path, json.dumps(masked, indent=2, ensure_ascii=False) + "\n")
            return masked

    def _mask_case(self, case: dict[str, Any], key: str) -> dict[str, Any]:
        """Mask secrets in a case and remember its named users for `scrub`."""
        scope = case.get("scope")
        identities = scope.get("identities") if isinstance(scope, dict) else None
        self._named_users[str(case.get("id", ""))] = {"scope": {"identities": identities}}
        # Known passwords first: the general mask keeps two characters and the length.
        return _mask_evidence_snapshots(self.scrub(case), key)

    def scrub(self, value: _T, *, target: bool = False) -> _T:
        """Mask named-user passwords and TOTP secrets in text or nested data.

        Every place that shows or saves target text goes through here. Text from
        the target (`target`, or text inside Kaiken's untrusted markers) uses the
        stricter rule for short passwords. The secrets are read from the
        environment on each call and never written.
        """
        prose = not target and not (isinstance(value, str) and UNTRUSTED_START in value)
        if not self._named_users:
            with contextlib.suppress(HarnessError, OSError):
                self.load_case()
        for case in list(self._named_users.values()):
            value = login_secrets(case).scrub_tree(value, prose=prose)
        return value

    def save_case(self, case: dict[str, Any]) -> None:
        case["updated_at"] = now_iso()
        path = self.case_path(case["id"])
        self._check_state_symlinks(path)
        self.cases_dir.mkdir(parents=True, exist_ok=True)
        saved = self._mask_case(case, self.redact_key())
        self._atomic_write(path, json.dumps(saved, indent=2, ensure_ascii=False) + "\n")

    def new_case(
        self, *, title: str | None = None, track: str | None = None, mode: str | None = None
    ) -> dict[str, Any]:
        config = self.load_config()
        track = validate_track(track or str(config.get("track", "engineer")))
        mode = validate_mode(mode or str(config.get("mode", "guided")))
        existing = (
            {path.stem for path in self.cases_dir.glob("*.json")}
            if self.cases_dir.is_dir()
            else set()
        )
        case_id = _new_case_id(existing)
        case = new_case(
            (title or self.root.name or "security-case").strip() or "security-case",
            track,
            mode,
            case_id,
        )
        case["known_issues"] = self.load_known_issues()
        self.save_case(case)
        config.update({"active_case": case_id, "track": track, "mode": mode})
        self._write_config(config)
        return case

    def append_audit(self, case: dict[str, Any], action: str, detail: str = "") -> None:
        if not isinstance(case.get("audit"), list):
            case["audit"] = []
        case["audit"].append({"ts": now_iso(), "action": action, "detail": detail})

    def evidence_path(self) -> Path:
        return self.evidence_dir / HTTP_EVIDENCE_FILE

    # ---- known issues --------------------------------------------------

    def known_issues_path(self) -> Path:
        path = self.state_dir / KNOWN_ISSUES_FILE
        self._check_state_symlinks(path)
        return path

    def load_known_payload(self) -> dict[str, Any]:
        """Read the target-scoped known issues file, or an empty payload if absent."""
        path = self.known_issues_path()
        if not path.is_file():
            return {"version": 1, "targets": [], "issues": []}
        try:
            data = json.loads(read_shared(path))
        except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
            raise HarnessError(f"broken known issues file {path}: {exc}") from None
        if isinstance(data, list):
            raw_issues: Any = data
            raw_targets: Any = []
            version = 1
        elif isinstance(data, dict):
            raw_issues = data.get("issues", data.get("known_issues", []))
            raw_targets = data.get("targets", [])
            raw_version = data.get("version", 1)
            version = raw_version if isinstance(raw_version, int) and raw_version > 0 else 1
        else:
            raise HarnessError(f"known issues file {path} must hold an object or a list.")
        if not isinstance(raw_issues, list):
            raise HarnessError(f"known issues file {path} has no issues list.")
        issues = [dict(item) for item in raw_issues if isinstance(item, dict)]
        targets = [
            str(item).strip()
            for item in (raw_targets if isinstance(raw_targets, list) else [])
            if isinstance(item, str) and item.strip()
        ]
        return {"version": version, "targets": targets, "issues": issues}

    def load_known_issues(self) -> list[dict[str, Any]]:
        return list(self.load_known_payload()["issues"])

    def save_known_payload(self, payload: dict[str, Any]) -> None:
        path = self.known_issues_path()
        _private_dir(path.parent)
        self._atomic_write(
            path, json.dumps(self.scrub(payload), indent=2, ensure_ascii=False) + "\n"
        )

    def redact_key(self) -> str:
        """Random per-project key for comparing redacted credential headers."""
        path = self.state_dir / "redact.key"
        self._check_state_symlinks(path)
        if path.is_file():
            text = read_shared(path).strip()
            if len(text) >= 32:
                return text
        key = os.urandom(32).hex()
        _private_dir(self.state_dir)
        self._atomic_write(path, key + "\n")
        return key

    # ---- runs ----------------------------------------------------------

    def run_path(self, run_id: str) -> Path:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", run_id):
            raise HarnessError(f"invalid run id {run_id!r}")
        return self.runs_dir / run_id

    def new_run_id(self) -> str:
        stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
        existing = (
            {path.name for path in self.runs_dir.iterdir()} if self.runs_dir.is_dir() else set()
        )
        while True:
            candidate = f"run-{stamp}-{uuid.uuid4().hex[:4]}"
            if candidate not in existing:
                return candidate

    def append_run_event(self, run_id: str, event: dict[str, Any]) -> None:
        path = self.run_path(run_id) / "events.jsonl"
        self._check_state_symlinks(path)
        append_jsonl(path, self.scrub(event))

    def save_run_summary(self, run_id: str, summary: dict[str, Any]) -> None:
        path = self.run_path(run_id) / "run.json"
        self._check_state_symlinks(path)
        self._atomic_write(
            path,
            json.dumps(self.scrub(summary), indent=2, ensure_ascii=False, default=str) + "\n",
        )

    def save_run_output(self, run_id: str, name: str, text: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
            raise HarnessError(f"invalid run output name {name!r}")
        path = self.run_path(run_id) / "tool-output" / name
        self._check_state_symlinks(path)
        self._atomic_write(path, self.scrub(text))
        return f"{STATE_DIR}/{RUNS_DIR}/{run_id}/tool-output/{name}"

    def append_child_event(self, run_id: str, child_id: str, event: dict[str, Any]) -> None:
        if not re.fullmatch(r"agent-[0-9]{1,4}", child_id):
            raise HarnessError(f"invalid subagent id {child_id!r}")
        path = self.run_path(run_id) / "agents" / f"{child_id}.jsonl"
        self._check_state_symlinks(path)
        append_jsonl(path, self.scrub(event))

    def save_run_artifact(self, run_id: str, name: str, text: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
            raise HarnessError(f"invalid artifact name {name!r}")
        path = self.run_path(run_id) / "artifacts" / name
        self._check_state_symlinks(path)
        self._atomic_write(path, self.scrub(text))
        return f"{STATE_DIR}/{RUNS_DIR}/{run_id}/artifacts/{name}"

    def save_verification_transcript(
        self, case_id: str, verify_id: str, payload: dict[str, Any]
    ) -> str:
        """Save a masked second-check transcript under .kaiken/verify/<case>/."""
        from kaiken.redact import mask_sensitive_text

        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", case_id):
            raise HarnessError(f"invalid case id {case_id!r}")
        if not re.fullmatch(r"V-[0-9]{1,4}", verify_id):
            raise HarnessError(f"invalid verification id {verify_id!r}")
        path = self.state_dir / "verify" / case_id / f"{verify_id}.json"
        self._check_state_symlinks(path)
        text = json.dumps(self.scrub(payload), indent=2, ensure_ascii=False, default=str) + "\n"
        self._atomic_write(path, mask_sensitive_text(text))
        return f"{STATE_DIR}/verify/{case_id}/{verify_id}.json"

    def list_run_summaries(self) -> list[dict[str, Any]]:
        if not self.runs_dir.is_dir():
            return []
        runs: list[dict[str, Any]] = []
        for path in sorted(self.runs_dir.glob("*/run.json")):
            try:
                data = json.loads(read_shared(path))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(data, dict):
                runs.append(data)
        runs.sort(key=lambda item: str(item.get("started_at", "")), reverse=True)
        return runs

    # ---- editing helpers ----------------------------------------------

    @staticmethod
    def set_path(case: dict[str, Any], path: str, value: Any) -> None:
        parts = path_parts(path)
        if not parts:
            raise HarnessError("empty field path")
        if parts[0] in RESERVED_FIELDS:
            raise HarnessError(
                f"{parts[0]!r} is managed by the harness. Use `kaiken advance`, `kaiken close` or `kaiken mode`."
            )
        node: dict[str, Any] = case
        i = 0
        while i < len(parts) - 1:
            part = parts[i]
            child = node.get(part)
            if child is None:
                child = {}
                node[part] = child
            if isinstance(child, list):
                # Lists of records can be addressed by item id: evidence.E-1.redacted.
                i += 1
                if i >= len(parts) - 1:
                    raise HarnessError(
                        f"cannot set {path!r}: {part!r} is a list. Use {part}.<id>.<field>."
                    )
                wanted = parts[i]
                match = next(
                    (
                        item
                        for item in child
                        if isinstance(item, dict) and str(item.get("id", "")) == wanted
                    ),
                    None,
                )
                if match is None:
                    raise HarnessError(
                        f"cannot set {path!r}: no item with id {wanted!r} in {part!r}"
                    )
                node = match
            elif isinstance(child, dict):
                node = child
            else:
                raise HarnessError(f"cannot set {path!r}: {part!r} is not an object")
            i += 1
        node[parts[-1]] = value

    @staticmethod
    def add_item(
        case: dict[str, Any], path: str, item: Any, *, allow_reserved: bool = False
    ) -> Any:
        parts = path_parts(path)
        if not parts:
            raise HarnessError("empty list path")
        if parts[0] in RESERVED_FIELDS and not allow_reserved:
            raise HarnessError(f"{parts[0]!r} is managed by the harness and cannot be appended to")
        node: dict[str, Any] = case
        for part in parts[:-1]:
            child = node.get(part)
            if child is None:
                child = {}
                node[part] = child
            if not isinstance(child, dict):
                raise HarnessError(f"cannot add to {path!r}: {part!r} is not an object")
            node = child
        key = parts[-1]
        target = node.get(key)
        if target is None:
            target = []
            node[key] = target
        if not isinstance(target, list):
            raise HarnessError(f"cannot add to {path!r}: it is not a list")
        if isinstance(item, list):
            added: list[Any] = []
            for entry in item:
                # Append each item before preparing the next so auto ids stay unique.
                prepared_entry = _prepare_item(path, entry, target)
                target.append(prepared_entry)
                added.append(prepared_entry)
            return added
        prepared = _prepare_item(path, item, target)
        target.append(prepared)
        return prepared

    # ---- filesystem ----------------------------------------------------

    @staticmethod
    def _atomic_write(path: Path, text: str) -> None:
        """Write a private text file atomically."""
        Store._atomic_write_bytes(path, _without_canaries(path, clean_text(text)).encode("utf-8"))

    @staticmethod
    def _atomic_write_bytes(path: Path, data: bytes) -> None:
        """Write a private file atomically. Temp files never outlive a failed write."""
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f"{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
        try:
            tmp.write_bytes(data)
            if os.name == "posix":
                with contextlib.suppress(OSError):
                    tmp.chmod(0o600)
            _when_free(lambda: tmp.replace(path))
        except BaseException:
            with contextlib.suppress(OSError):
                tmp.unlink(missing_ok=True)
            raise
