"""Docker sandbox lifecycle, command construction and safety limits."""

from __future__ import annotations

import subprocess

import pytest

from gotiq import sandbox as sb
from gotiq.errors import HarnessError


class FakeDocker:
    def __init__(self, tmp_path, *, writable=False):
        self.tmp_path = tmp_path
        self.writable = writable
        self.calls: list[list[str]] = []
        self.execs: list[tuple[list[str], str | None, float | None]] = []
        self.exec_return = (0, "hello\n", "")

    def call(self, args, *, input_text=None, timeout=30):
        self.calls.append(list(args))
        if args[:2] == ["docker", "run"]:
            return subprocess.CompletedProcess(args, 0, "cid123\n", "")
        return subprocess.CompletedProcess(args, 0, "", "")

    def run(
        self,
        full,
        *,
        input=None,
        capture_output=True,
        text=True,
        encoding=None,
        errors=None,
        timeout=None,
        check=False,
    ):
        self.execs.append((list(full), input, timeout))
        code, out, err = self.exec_return
        return subprocess.CompletedProcess(full, code, out, err)

    def install(self, monkeypatch):
        monkeypatch.setattr(sb, "docker_available", lambda: (True, "Docker 29.0"))
        monkeypatch.setattr(sb, "image_exists", lambda image: True)
        monkeypatch.setattr(sb, "_call", self.call)
        monkeypatch.setattr(sb.subprocess, "run", self.run)


def test_docker_sandbox_starts_once_and_runs_shell(tmp_path, monkeypatch):
    docker = FakeDocker(tmp_path)
    docker.install(monkeypatch)
    sandbox = sb.DockerSandbox(tmp_path, writable=False)
    result = sandbox.run_shell("echo hello", session="s1", timeout=30)
    assert result.exit_code == 0
    assert result.output == "hello"
    assert result.timed_out is False
    assert sandbox.container_id == "cid123"
    run_args = docker.calls[0]
    assert run_args[:3] == ["docker", "run", "-d"]
    assert "--rm" in run_args
    assert "--init" in run_args
    assert "no-new-privileges" in run_args
    assert "512" in run_args
    assert f"{tmp_path.resolve()}:/workspace:ro" in run_args
    assert run_args[-3:] == ["gotiq-sandbox:latest", "sleep", "infinity"]
    # No host environment variables are passed into the container.
    assert not any(arg.startswith("GOTIQ") or arg.startswith("ANTHROPIC") for arg in run_args)

    full, input_text, timeout = docker.execs[0]
    assert full[:3] == ["docker", "exec", "-i"]
    assert full[3] == "cid123"
    assert full[4:10] == ["timeout", "-s", "KILL", "30", "sh", "-c"]
    script = full[10]
    assert "CWD_FILE=/tmp/gotiq-cwd-s1" in script
    assert "cd /workspace" in script
    assert "echo hello" in script
    assert "__gotiq_rc=$?" in script
    assert input_text is None
    assert timeout == 40.0

    # Second command reuses the same container and reads the stored working dir.
    sandbox.run_shell("pwd", session="s1")
    assert len([c for c in docker.calls if c[:2] == ["docker", "run"]]) == 1
    script2 = docker.execs[1][0][10]
    assert 'if [ -f "$CWD_FILE" ]' in script2
    assert 'cat "$CWD_FILE"' in script2

    sandbox.close()
    assert any(c[:3] == ["docker", "rm", "-f"] for c in docker.calls)
    assert sandbox.container_id == ""


def test_docker_sandbox_rw_mount_workdir_and_python(tmp_path, monkeypatch):
    docker = FakeDocker(tmp_path, writable=True)
    docker.install(monkeypatch)
    sandbox = sb.DockerSandbox(tmp_path, writable=True, network=False)
    out = sandbox.run_shell("ls", workdir="sub/dir", timeout=15)
    assert out.output == "hello"
    run_args = docker.calls[0]
    assert f"{tmp_path.resolve()}:/workspace:rw" in run_args
    assert "--network" in run_args and "none" in run_args
    script = docker.execs[0][0][10]
    assert "cd /workspace/sub/dir" in script

    py = sandbox.run_python("print(1 + 1)\n", timeout=20)
    assert py.exit_code == 0
    full, input_text, timeout = docker.execs[-1]
    assert full[4:] == ["timeout", "-s", "KILL", "20", "python3", "-"]
    assert input_text == "print(1 + 1)\n"
    assert timeout == 30.0


def test_docker_sandbox_marks_timeout_and_truncates(tmp_path, monkeypatch):
    docker = FakeDocker(tmp_path)
    docker.install(monkeypatch)
    docker.exec_return = (124, "", "")
    sandbox = sb.DockerSandbox(tmp_path)
    timed = sandbox.run_shell("sleep 100")
    assert timed.exit_code == 124
    assert timed.timed_out is True

    docker.exec_return = (0, "a" * (sb.MAX_OUTPUT_CHARS + 100), "")
    big = sandbox.run_shell("cat big")
    assert big.truncated is True
    assert "chars dropped in the middle" in big.output
    assert len(big.output) < len("a" * (sb.MAX_OUTPUT_CHARS + 100))


def test_docker_sandbox_argument_validation(tmp_path):
    sandbox = sb.DockerSandbox(tmp_path)
    with pytest.raises(HarnessError, match="command is required"):
        sandbox.run_shell("  ")
    with pytest.raises(HarnessError, match="session"):
        sandbox.run_shell("ls", session="bad session")
    with pytest.raises(HarnessError, match="timeout"):
        sandbox.run_shell("ls", timeout=0)
    with pytest.raises(HarnessError, match="timeout"):
        sandbox.run_shell("ls", timeout=601)
    with pytest.raises(HarnessError, match="relative path"):
        sandbox.run_shell("ls", workdir="/etc")
    with pytest.raises(HarnessError, match="relative path"):
        sandbox.run_shell("ls", workdir="../escape")
    with pytest.raises(HarnessError, match="code is required"):
        sandbox.run_python(" ")
    with pytest.raises(HarnessError, match="timeout"):
        sandbox.run_python("print(1)", timeout=True)  # type: ignore[arg-type]


def test_docker_sandbox_image_handling(tmp_path, monkeypatch):
    calls: list[list[str]] = []

    def fake_call(args, *, input_text=None, timeout=30):
        calls.append(list(args))
        return subprocess.CompletedProcess(args, 0, "ok", "")

    monkeypatch.setattr(sb, "_call", fake_call)
    monkeypatch.setattr(sb, "image_exists", lambda image: False)
    built: list[tuple[str, str]] = []
    monkeypatch.setattr(
        sb,
        "build_sandbox_image",
        lambda image, dockerfile="": built.append((image, dockerfile)) or image,
    )
    sandbox = sb.DockerSandbox(tmp_path)
    sandbox.ensure_image()
    assert built == [(sb.DEFAULT_IMAGE, "")]
    assert sb.build_sandbox_image("custom:tag") == "custom:tag"

    custom = sb.DockerSandbox(tmp_path, image="python:3.12-slim")
    with pytest.raises(HarnessError, match="was not found"):
        custom.ensure_image()


def test_docker_unavailable_and_missing_docker(tmp_path, monkeypatch):
    monkeypatch.setattr(sb.shutil, "which", lambda name: None)
    ok, detail = sb.docker_available()
    assert ok is False
    assert "not found" in detail

    def fake_call(args, *, input_text=None, timeout=30):
        return subprocess.CompletedProcess(args, 1, "", "daemon not running")

    monkeypatch.setattr(sb.shutil, "which", lambda name: "docker")
    monkeypatch.setattr(sb, "_call", fake_call)
    ok, detail = sb.docker_available()
    assert ok is False
    assert "daemon not running" in detail

    sandbox = sb.DockerSandbox(tmp_path)
    with pytest.raises(HarnessError, match="Docker sandbox is unavailable"):
        sandbox.start()


def test_build_sandbox_image_reports_errors(tmp_path, monkeypatch):
    with pytest.raises(HarnessError, match="Dockerfile not found"):
        sb.build_sandbox_image(dockerfile=str(tmp_path / "missing"))

    def fail(args, *, input_text=None, timeout=30):
        return subprocess.CompletedProcess(args, 1, "", "build blew up")

    monkeypatch.setattr(sb, "_call", fail)
    with pytest.raises(HarnessError, match="could not build sandbox image"):
        sb.build_sandbox_image("x:y")


def test_sandbox_manager_lazy_start_ready_and_close(tmp_path, monkeypatch):
    events: list[str] = []

    class FakeSandbox:
        def __init__(self, root, *, writable=False, image="", local_ports=None):
            self.root = root
            self.writable = writable
            self.image = image or sb.DEFAULT_IMAGE
            self.local_ports = list(local_ports or [])
            self.container_name = "gotiq-sandbox-fake"
            events.append("new")

        def start(self):
            events.append("start")

        def ensure_image(self):
            events.append("ensure_image")

        def close(self):
            events.append("close")

    monkeypatch.setattr(sb, "DockerSandbox", FakeSandbox)
    manager = sb.SandboxManager(tmp_path, writable=True, image="custom:1")
    assert manager.describe()["started"] is False
    first = manager.get()
    second = manager.get()
    assert first is second
    assert events == ["new", "start"]
    desc = manager.describe()
    assert desc["started"] is True
    assert desc["writable"] is True
    assert desc["image"] == "custom:1"
    manager.close()
    assert events == ["new", "start", "close"]
    assert manager.get() is not first
    assert manager.describe()["started"] is True
    manager.close()

    disabled = sb.SandboxManager(tmp_path, enabled=False)
    assert disabled.get() is None
    assert disabled.preflight() == "sandbox disabled"
    assert disabled.ensure_ready() == "sandbox disabled"
    disabled.close()

    monkeypatch.setattr(sb, "docker_available", lambda: (False, "docker command not found on PATH"))
    ready = sb.SandboxManager(tmp_path)
    with pytest.raises(HarnessError, match="--no-sandbox"):
        ready.ensure_ready()

    monkeypatch.setattr(sb, "docker_available", lambda: (True, "Docker 29.8.2"))
    events.clear()
    ensure_manager = sb.SandboxManager(tmp_path)
    line = ensure_manager.ensure_ready()
    assert "Sandbox ready: image" in line
    assert events == ["new", "ensure_image"]


def test_bundled_dockerfile_exists_and_lists_tools():
    from pathlib import Path

    dockerfile = Path(sb._sandbox_dockerfile())
    assert dockerfile.is_file()
    text = dockerfile.read_text(encoding="utf-8")
    assert "FROM kalilinux/kali-rolling" in text
    for tool in ("curl", "nmap", "sqlmap", "ffuf", "nuclei", "python3"):
        assert tool in text
    assert "USER pentester" in text
    assert 'CMD ["sleep", "infinity"]' in text


def test_loopback_ports_reads_only_local_http_targets():
    entries = [
        "http://127.0.0.1:3000",
        "http://localhost:8080/api",
        "https://localhost",
        "http://127.0.0.1:3000/admin",
        "https://example.com:8443",
        "src/app",
        42,
    ]
    assert sb.loopback_ports(entries) == [3000, 8080, 443]
    assert sb.loopback_ports(None) == []
    assert sb.loopback_ports(["http://localhost:99999"]) == []


def test_docker_sandbox_forwards_in_scope_localhost_ports(tmp_path, monkeypatch):
    docker = FakeDocker(tmp_path)
    docker.install(monkeypatch)
    sandbox = sb.DockerSandbox(tmp_path, local_ports=[3000, 8080])
    sandbox.start()
    run_args = docker.calls[0]
    assert run_args[run_args.index("--add-host") + 1] == "host.docker.internal:host-gateway"
    forwards = [c for c in docker.calls if c[:3] == ["docker", "exec", "-d"]]
    assert [c[-2:] for c in forwards] == [
        ["3000", "host.docker.internal"],
        ["8080", "host.docker.internal"],
    ]
    assert all(c[3] == "cid123" and c[4] == "python3" for c in forwards)

    plain = FakeDocker(tmp_path)
    plain.install(monkeypatch)
    sb.DockerSandbox(tmp_path).start()
    assert "--add-host" not in plain.calls[0]
    assert len(plain.calls) == 1

    manager = sb.SandboxManager(tmp_path, local_ports=[3000])
    started = manager.get()
    assert started is not None and started.local_ports == [3000]
    manager.close()
