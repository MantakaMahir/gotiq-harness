"""Docker sandbox used by the own loop for terminal, Python and recon tools.

The project is mounted at /workspace. It is read-only unless the operator
explicitly asks for a writable workspace. Commands run in a throwaway container
with no host environment passed in, a memory limit and no-new-privileges.

The container has no network of its own. In-scope hosts and ports are reachable
through the relay in egress.py, which checks recorded scope for every connection.
Only the operator can opt out, with --open-egress.
"""

from __future__ import annotations

import contextlib
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

from kaiken import canaries
from kaiken.egress import (
    LOOPBACK_NAMES,
    Policy,
    RoutePlan,
    SandboxEgress,
    TrafficLog,
    plan_routes,
    relay_command,
)
from kaiken.errors import HarnessError
from kaiken.store import STATE_DIR

DEFAULT_IMAGE = "kaiken-sandbox:latest"
IMAGE_VERSION = "6"  # must match the label in data/sandbox/Dockerfile
OUTDATED_NOTE = (
    "The image was built by an older Kaiken and lacks current sandbox tools and offline data. "
    "Run `kaiken sandbox build` to rebuild it, because sandbox commands cannot download them."
)
MAX_OUTPUT_CHARS = 200_000
SESSION_NAME = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def _is_linux_host() -> bool:
    return sys.platform.startswith("linux")


def _non_root_ids(uid: int, gid: int) -> tuple[int, int]:
    """Use the project owner's IDs on Linux, never root."""
    if uid == 0:
        return (65534, 65534)
    return (uid, gid)


def _project_owner_ids(root: Path) -> tuple[int, int]:
    stat = os.stat(root)
    return _non_root_ids(int(stat.st_uid), int(stat.st_gid))


def _container_user_args(root: Path) -> list[str]:
    if not _is_linux_host():
        return []
    uid, gid = _project_owner_ids(root)
    return ["--user", f"{uid}:{gid}"]


@dataclass
class CommandResult:
    exit_code: int
    output: str
    timed_out: bool = False
    truncated: bool = False


def _truncate(text: str, limit: int = MAX_OUTPUT_CHARS) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    head = text[: limit // 2]
    tail = text[-(limit // 2) :]
    note = f"\n... [{len(text) - limit} chars dropped in the middle]\n"
    return head + note + tail, True


def _call(
    args: list[str],
    *,
    input_text: str | None = None,
    timeout: float = 30,
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            args,
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        raise HarnessError(
            "Docker is not installed or not on PATH. Install Docker Desktop or Docker Engine, "
            "or run with sandbox tools disabled."
        ) from None
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args, 124, "", f"command timed out after {timeout}s")


def docker_available() -> tuple[bool, str]:
    if shutil.which("docker") is None:
        return False, "docker command not found on PATH"
    result = _call(["docker", "info", "--format", "{{.ServerVersion}}"], timeout=10)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "docker info failed").strip()
        return False, detail[:300]
    return True, f"Docker {result.stdout.strip() or 'available'}"


def _sandbox_dockerfile() -> str:
    return str(resources.files("kaiken") / "data" / "sandbox" / "Dockerfile")


def image_exists(image: str) -> bool:
    result = _call(["docker", "image", "inspect", image], timeout=20)
    return result.returncode == 0


def image_is_outdated(image: str) -> bool:
    """True when the bundled image was built from an older Dockerfile. Custom images never are."""
    if image != DEFAULT_IMAGE:
        return False
    label = '{{index .Config.Labels "co.gotiq.sandbox.version"}}'
    result = _call(["docker", "image", "inspect", "--format", label, image], timeout=20)
    return result.returncode == 0 and result.stdout.strip() != IMAGE_VERSION


def build_sandbox_image(image: str = DEFAULT_IMAGE, dockerfile: str = "") -> str:
    source = Path(dockerfile) if dockerfile else Path(_sandbox_dockerfile())
    if not source.is_file():
        raise HarnessError(f"sandbox Dockerfile not found: {source}")
    result = _call(
        ["docker", "build", "-t", image, "-f", str(source), str(source.parent)],
        timeout=1800,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "docker build failed").strip()
        raise HarnessError(f"could not build sandbox image {image!r}: {detail[-1000:]}")
    return image


class DockerSandbox:
    """One container for one run. Start lazily, close at the end of the run."""

    def __init__(
        self,
        root: str | Path,
        *,
        image: str = "",
        writable: bool = False,
        memory: str = "2g",
        cpus: str = "2",
        policy: Policy | None = None,
        open_egress: bool = False,
        log: TrafficLog | None = None,
        traffic_recorder: Callable[[dict[str, Any]], object] | None = None,
    ) -> None:
        self.root = Path(root).resolve()
        self.image = image or os.environ.get("KAIKEN_SANDBOX_IMAGE") or DEFAULT_IMAGE
        self.writable = writable
        self.memory = memory
        self.cpus = cpus
        self.policy = policy
        self.open_egress = open_egress
        self.log = log or TrafficLog()
        self.traffic_recorder = traffic_recorder
        self.container_id = ""
        self.container_name = ""
        self._egress: SandboxEgress | None = None
        self._plan: RoutePlan | None = None

    # ---- lifecycle -----------------------------------------------------

    def ensure_image(self) -> None:
        if image_exists(self.image):
            return
        if self.image != DEFAULT_IMAGE:
            raise HarnessError(
                f"sandbox image {self.image!r} was not found. Pull it with `docker pull {self.image}` "
                "or run `kaiken sandbox build`."
            )
        build_sandbox_image(self.image)

    def start(self) -> None:
        if self.container_id:
            return
        ok, detail = docker_available()
        if not ok:
            raise HarnessError(
                f"Docker sandbox is unavailable: {detail}. Start Docker and try again, "
                "or disable sandbox tools with --no-sandbox."
            )
        self.ensure_image()
        plan = self._route_plan()
        self.container_name = f"kaiken-sandbox-{uuid.uuid4().hex[:12]}"
        mount = f"{self.root}:/workspace:{'rw' if self.writable else 'ro'}"
        args = [
            "docker",
            "run",
            "-d",
            "--rm",
            "--name",
            self.container_name,
            "--init",
            "--memory",
            self.memory,
            "--cpus",
            self.cpus,
            "--pids-limit",
            "512",
            "--security-opt",
            "no-new-privileges",
            *_container_user_args(self.root),
            "-v",
            mount,
            "-w",
            "/workspace",
        ]
        if self.open_egress:
            approved = getattr(self.policy, "approved", None)
            if not callable(approved) or not approved():
                raise HarnessError(
                    "open egress needs the shell-network approval. Ask the user to run "
                    "`kaiken approve shell-network` in their own terminal first."
                )
        else:
            args += ["--network", "none"]
        for name, address in plan.hosts.items():
            args += ["--add-host", f"{name}:{address}"]
        marker_getter = getattr(self.policy, "marker_env", None)
        if callable(marker_getter):
            try:
                marker_env = marker_getter()
            except Exception:
                marker_env = {}
            if isinstance(marker_env, dict):
                for name, value in marker_env.items():
                    if (
                        isinstance(name, str)
                        and re.fullmatch(r"[A-Za-z0-9_]+", name)
                        and isinstance(value, str)
                        and value
                    ):
                        args += ["-e", f"{name}={value}"]
        args += [self.image, "sleep", "infinity"]
        result = _call(args, timeout=60)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "docker run failed").strip()
            raise HarnessError(f"could not start the sandbox container: {detail[-1000:]}")
        self.container_id = result.stdout.strip()
        if not self.container_id:
            raise HarnessError("docker run did not return a container id")
        if plan.routes:
            try:
                self._start_egress(plan)
            except BaseException:
                self.close()
                raise
        self._plan = plan

    def _route_plan(self) -> RoutePlan:
        """Hosts and ports the relay offers inside the container.

        With open egress only localhost targets need it: they live on this
        computer, so the container cannot reach them by itself.
        """
        refresh = getattr(self.policy, "refresh", None)
        if callable(refresh):
            refresh()
        endpoints = self.policy.endpoints() if self.policy is not None else []
        if self.open_egress:
            endpoints = [(host, port) for host, port in endpoints if host in LOOPBACK_NAMES]
        return plan_routes(endpoints)

    def _start_egress(self, plan: RoutePlan) -> None:
        assert self.policy is not None
        for address in plan.aliases:
            # An IP literal target needs its address on the loopback interface. Only
            # this one command is privileged; the sandbox shell never is.
            size = 128 if ":" in address else 32
            alias = ["ip", "address", "add", f"{address}/{size}", "dev", "lo"]
            _call(
                ["docker", "exec", "--privileged", "-u", "0", self.container_id, *alias],
                timeout=20,
            )
        # Root inside the container, so sandbox commands cannot stop the relay.
        python = ["docker", "exec", "-i", "-u", "0", "-w", "/", self.container_id, "python3", "-u"]
        if self.traffic_recorder is not None:
            self._egress = SandboxEgress(
                relay_command(python, plan),
                self.policy,
                self.log,
                on_traffic=self.traffic_recorder,
            )
        else:
            self._egress = SandboxEgress(relay_command(python, plan), self.policy, self.log)
        self._egress.start()

    def network_note(self) -> str:
        """One line for the model when an in-scope target cannot be reached, or ""."""
        if self._egress is None:
            return ""
        if not self._egress.running:
            return "The sandbox network relay stopped. Use http_request for target traffic."
        if self._egress.unreachable:
            return "Not reachable from the sandbox: " + "; ".join(self._egress.unreachable)
        return ""

    def close(self) -> None:
        egress, self._egress = self._egress, None
        if egress is not None:
            egress.close()
        container = self.container_id or self.container_name
        if container:
            with contextlib.suppress(Exception):
                _call(["docker", "rm", "-f", container], timeout=20)
        self.container_id = ""
        self.container_name = ""
        self._plan = None

    # ---- commands ------------------------------------------------------

    @staticmethod
    def _env_args(env: dict[str, str] | None) -> list[str]:
        if env is None:
            return []
        if not isinstance(env, dict):
            raise HarnessError("env must be an object")
        args: list[str] = []
        for raw_key, raw_value in env.items():
            key = str(raw_key)
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", key):
                raise HarnessError(f"invalid environment variable name {key!r}")
            value = str(raw_value)
            if "\x00" in value or len(value) > 16_384:
                raise HarnessError(f"environment variable {key} is not valid")
            args += ["-e", f"{key}={value}"]
        return args

    def _exec(
        self,
        argv: list[str],
        *,
        input_text: str | None = None,
        timeout: float = 120,
        env: dict[str, str] | None = None,
    ) -> CommandResult:
        if self.container_id and self._plan != self._route_plan():
            # A network approval or scope change alters which relay routes the
            # container needs. Recreate it so a granted shell-network approval
            # applies even after earlier offline commands, and a revoked one
            # drops the relay immediately.
            self.close()
        self.start()
        full = [
            "docker",
            "exec",
            "-i",
            *self._env_args(env),
            *_container_user_args(self.root),
            self.container_id,
            *argv,
        ]
        guard = max(5.0, float(timeout) + 10.0)
        try:
            proc = subprocess.run(
                full,
                input=input_text,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=guard,
                check=False,
            )
        except FileNotFoundError:
            raise HarnessError("Docker is not installed or not on PATH.") from None
        except subprocess.TimeoutExpired as exc:
            partial = ""
            if exc.stdout:
                partial = (
                    exc.stdout
                    if isinstance(exc.stdout, str)
                    else exc.stdout.decode("utf-8", errors="replace")
                )
            return CommandResult(124, self._redacted(partial), timed_out=True)
        output = proc.stdout or ""
        if proc.stderr:
            output = (output + "\n" + proc.stderr) if output else proc.stderr
        output, truncated = _truncate(self._redacted(output))
        code = int(proc.returncode)
        timed_out = code in (124, 137)
        return CommandResult(code, output.rstrip(), timed_out=timed_out, truncated=truncated)

    def _redacted(self, output: str) -> str:
        # Before truncation, which could keep only the end of a planted value.
        return canaries.redact_text(self.root / STATE_DIR, output)

    def _timeout_prefix(self, timeout: int) -> list[str]:
        seconds = max(1, min(int(timeout), 600))
        # `timeout` is present in coreutils and busybox images. If an image
        # lacks it the host-side subprocess timeout still stops the client.
        return ["timeout", "-s", "KILL", str(seconds)]

    def run_shell(
        self,
        command: str,
        *,
        session: str = "main",
        timeout: int = 120,
        workdir: str = "",
    ) -> CommandResult:
        if not isinstance(command, str) or not command.strip():
            raise HarnessError("command is required")
        if not SESSION_NAME.fullmatch(session):
            raise HarnessError("session must use letters, digits, '_' or '-' (max 32 chars)")
        if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 600:
            raise HarnessError("timeout must be between 1 and 600 seconds")
        work = ""
        if workdir:
            if not isinstance(workdir, str):
                raise HarnessError("workdir must be a string")
            raw_workdir = workdir.strip()
            path_parts = [part for part in re.split(r"[\\/]+", raw_workdir) if part and part != "."]
            if (
                raw_workdir.startswith(("/", "\\"))
                or re.match(r"^[A-Za-z]:", raw_workdir)
                or ".." in path_parts
            ):
                raise HarnessError("workdir must be a relative path inside /workspace")
            work = "/workspace/" + "/".join(path_parts)
        cwd_file = f"/tmp/kaiken-cwd-{session}"
        lines = ["set -u", f"CWD_FILE={shlex.quote(cwd_file)}"]
        if work:
            lines.append(f"cd {shlex.quote(work)}")
        else:
            lines.append(
                'if [ -f "$CWD_FILE" ]; then cd "$(cat "$CWD_FILE")" 2>/dev/null || cd /workspace; '
                "else cd /workspace; fi"
            )
        lines.append(command)
        lines.append("__kaiken_rc=$?")
        lines.append('pwd > "$CWD_FILE" 2>/dev/null || true')
        lines.append("exit $__kaiken_rc")
        script = "\n".join(lines)
        argv = [*self._timeout_prefix(timeout), "sh", "-c", script]
        return self._exec(argv, timeout=timeout)

    def run_python(
        self,
        code: str,
        *,
        timeout: int = 120,
        env: dict[str, str] | None = None,
    ) -> CommandResult:
        if not isinstance(code, str) or not code.strip():
            raise HarnessError("code is required")
        if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 600:
            raise HarnessError("timeout must be between 1 and 600 seconds")
        argv = [*self._timeout_prefix(timeout), "python3", "-"]
        return self._exec(argv, input_text=code, timeout=timeout, env=env)


class SandboxManager:
    """Lazily start one sandbox per run and close it at the end."""

    def __init__(
        self,
        root: str | Path,
        *,
        writable: bool = False,
        image: str = "",
        enabled: bool = True,
        policy: Policy | None = None,
        open_egress: bool = False,
    ) -> None:
        self.root = Path(root)
        self.policy = policy
        self.open_egress = open_egress
        self.log = TrafficLog()
        self.traffic_recorder: Callable[[dict[str, Any]], object] | None = None
        self.writable = writable
        self.image = image
        self.enabled = enabled
        self._sandbox: DockerSandbox | None = None
        self._lock = threading.Lock()

    def get(self) -> DockerSandbox | None:
        if not self.enabled:
            return None
        with self._lock:
            if self._sandbox is None:
                sandbox = DockerSandbox(
                    self.root,
                    writable=self.writable,
                    image=self.image,
                    policy=self.policy,
                    open_egress=self.open_egress,
                    log=self.log,
                    traffic_recorder=self.traffic_recorder,
                )
                sandbox.start()
                self._sandbox = sandbox
            return self._sandbox

    def ensure_ready(self) -> str:
        """Check Docker and the image without starting a container yet."""
        if not self.enabled:
            return "sandbox disabled"
        ok, detail = docker_available()
        if not ok:
            raise HarnessError(
                f"Docker sandbox is unavailable: {detail}. Start Docker and try again, "
                "or pass --no-sandbox for a scan without terminal and Python tools."
            )
        sandbox = DockerSandbox(self.root, writable=self.writable, image=self.image)
        sandbox.ensure_image()
        ready = f"Sandbox ready: image {sandbox.image} (Docker {detail.removeprefix('Docker ')})"
        return f"{ready}. {OUTDATED_NOTE}" if image_is_outdated(sandbox.image) else ready

    def preflight(self) -> str:
        """Check Docker and start the sandbox before a scan spends model calls."""
        sandbox = self.get()
        if sandbox is None:
            return "sandbox disabled"
        return f"sandbox ready: {sandbox.container_name} ({sandbox.image})"

    def close(self) -> None:
        with self._lock:
            sandbox = self._sandbox
            self._sandbox = None
        if sandbox is not None:
            sandbox.close()

    def describe(self) -> dict[str, Any]:
        with self._lock:
            sandbox = self._sandbox
            return {
                "enabled": self.enabled,
                "started": sandbox is not None,
                "container": sandbox.container_name if sandbox else "",
                "image": sandbox.image if sandbox else (self.image or DEFAULT_IMAGE),
                "writable": self.writable,
                "egress": "open" if self.open_egress else "scoped",
                "connections": self.log.snapshot(),
            }
