"""Docker sandbox used by the own loop for terminal, Python and recon tools.

The project is mounted at /workspace. It is read-only unless the operator
explicitly asks for a writable workspace. Commands run in a throwaway container
with no host environment passed in, a memory limit and no-new-privileges.
"""

from __future__ import annotations

import contextlib
import os
import re
import shlex
import shutil
import subprocess
import threading
import uuid
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from gotiq.errors import HarnessError

DEFAULT_IMAGE = "gotiq-sandbox:latest"
MAX_OUTPUT_CHARS = 200_000
SESSION_NAME = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
HOST_GATEWAY = "host.docker.internal"
MAX_FORWARDED_PORTS = 10
LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "0.0.0.0", "::1")

# Runs inside the container. It listens on 127.0.0.1:<port> and relays each
# connection to the same port on the host, so a target on the host's localhost
# keeps its URL inside the sandbox.
_FORWARDER = """
import socket, sys, threading
port, host = int(sys.argv[1]), sys.argv[2]
def pipe(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    try:
        dst.shutdown(socket.SHUT_WR)
    except OSError:
        pass
def serve(conn):
    try:
        up = socket.create_connection((host, port), timeout=10)
    except OSError:
        conn.close()
        return
    up.settimeout(None)
    back = threading.Thread(target=pipe, args=(up, conn), daemon=True)
    back.start()
    pipe(conn, up)
    back.join()
    conn.close()
    up.close()
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(64)
while True:
    conn, _ = srv.accept()
    threading.Thread(target=serve, args=(conn,), daemon=True).start()
"""


def loopback_ports(entries: Any) -> list[int]:
    """Ports of in-scope targets that live on this computer's localhost."""
    ports: list[int] = []
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, str) or not entry.startswith(("http://", "https://")):
            continue
        try:
            parsed = urlsplit(entry)
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            continue
        if (parsed.hostname or "").lower() in LOOPBACK_HOSTS and port not in ports:
            ports.append(port)
    return ports[:MAX_FORWARDED_PORTS]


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
    return str(resources.files("gotiq") / "data" / "sandbox" / "Dockerfile")


def image_exists(image: str) -> bool:
    result = _call(["docker", "image", "inspect", image], timeout=20)
    return result.returncode == 0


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
        network: bool = True,
        local_ports: list[int] | None = None,
    ) -> None:
        self.root = Path(root).resolve()
        self.image = image or os.environ.get("GOTIQ_SANDBOX_IMAGE") or DEFAULT_IMAGE
        self.writable = writable
        self.memory = memory
        self.cpus = cpus
        self.network = network
        self.local_ports = list(local_ports or []) if network else []
        self.container_id = ""
        self.container_name = ""

    # ---- lifecycle -----------------------------------------------------

    def ensure_image(self) -> None:
        if image_exists(self.image):
            return
        if self.image != DEFAULT_IMAGE:
            raise HarnessError(
                f"sandbox image {self.image!r} was not found. Pull it with `docker pull {self.image}` "
                "or run `gotiq sandbox build`."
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
        self.container_name = f"gotiq-sandbox-{uuid.uuid4().hex[:12]}"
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
            "-v",
            mount,
            "-w",
            "/workspace",
        ]
        if not self.network:
            args += ["--network", "none"]
        if self.local_ports:
            args += ["--add-host", f"{HOST_GATEWAY}:host-gateway"]
        args += [self.image, "sleep", "infinity"]
        result = _call(args, timeout=60)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "docker run failed").strip()
            raise HarnessError(f"could not start the sandbox container: {detail[-1000:]}")
        self.container_id = result.stdout.strip()
        if not self.container_id:
            raise HarnessError("docker run did not return a container id")
        self._forward_local_ports()

    def _forward_local_ports(self) -> None:
        """Relay in-scope localhost ports to the host. Without this, a target on
        127.0.0.1 is unreachable from the container and commands fail silently."""
        for port in self.local_ports:
            _call(
                [
                    "docker",
                    "exec",
                    "-d",
                    self.container_id,
                    "python3",
                    "-c",
                    _FORWARDER,
                    str(port),
                    HOST_GATEWAY,
                ],
                timeout=20,
            )
        if self.local_ports:
            wait = (
                "import socket,sys,time\n"
                "for p in map(int, sys.argv[1:]):\n"
                "    for _ in range(40):\n"
                "        try:\n"
                "            socket.create_connection(('127.0.0.1', p), 0.25).close(); break\n"
                "        except OSError:\n"
                "            time.sleep(0.05)\n"
            )
            _call(
                ["docker", "exec", self.container_id, "python3", "-c", wait]
                + [str(port) for port in self.local_ports],
                timeout=20,
            )

    def close(self) -> None:
        container = self.container_id or self.container_name
        if container:
            with contextlib.suppress(Exception):
                _call(["docker", "rm", "-f", container], timeout=20)
        self.container_id = ""
        self.container_name = ""

    # ---- commands ------------------------------------------------------

    def _exec(
        self,
        argv: list[str],
        *,
        input_text: str | None = None,
        timeout: float = 120,
    ) -> CommandResult:
        self.start()
        full = ["docker", "exec", "-i", self.container_id, *argv]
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
            return CommandResult(124, partial, timed_out=True)
        output = proc.stdout or ""
        if proc.stderr:
            output = (output + "\n" + proc.stderr) if output else proc.stderr
        output, truncated = _truncate(output)
        code = int(proc.returncode)
        timed_out = code in (124, 137)
        return CommandResult(code, output.rstrip(), timed_out=timed_out, truncated=truncated)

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
        cwd_file = f"/tmp/gotiq-cwd-{session}"
        lines = ["set -u", f"CWD_FILE={shlex.quote(cwd_file)}"]
        if work:
            lines.append(f"cd {shlex.quote(work)}")
        else:
            lines.append(
                'if [ -f "$CWD_FILE" ]; then cd "$(cat "$CWD_FILE")" 2>/dev/null || cd /workspace; '
                "else cd /workspace; fi"
            )
        lines.append(command)
        lines.append("__gotiq_rc=$?")
        lines.append('pwd > "$CWD_FILE" 2>/dev/null || true')
        lines.append("exit $__gotiq_rc")
        script = "\n".join(lines)
        argv = [*self._timeout_prefix(timeout), "sh", "-c", script]
        return self._exec(argv, timeout=timeout)

    def run_python(self, code: str, *, timeout: int = 120) -> CommandResult:
        if not isinstance(code, str) or not code.strip():
            raise HarnessError("code is required")
        if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 600:
            raise HarnessError("timeout must be between 1 and 600 seconds")
        argv = [*self._timeout_prefix(timeout), "python3", "-"]
        return self._exec(argv, input_text=code, timeout=timeout)


class SandboxManager:
    """Lazily start one sandbox per run and close it at the end."""

    def __init__(
        self,
        root: str | Path,
        *,
        writable: bool = False,
        image: str = "",
        enabled: bool = True,
        local_ports: list[int] | None = None,
    ) -> None:
        self.root = Path(root)
        self.local_ports = list(local_ports or [])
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
                    local_ports=self.local_ports,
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
        return f"Sandbox ready: image {sandbox.image} (Docker {detail.removeprefix('Docker ')})"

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
            }
