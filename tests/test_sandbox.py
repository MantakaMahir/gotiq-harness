"""Docker sandbox lifecycle, command construction and safety limits."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import ClassVar

import pytest

from kaiken import sandbox as sb
from kaiken.errors import HarnessError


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
    assert run_args[-3:] == ["kaiken-sandbox:latest", "sleep", "infinity"]
    # No policy means nothing is in scope, so the container has no network at all.
    assert run_args[run_args.index("--network") + 1] == "none"
    # No host environment variables are passed into the container.
    assert not any(arg.startswith("KAIKEN") or arg.startswith("ANTHROPIC") for arg in run_args)

    full, input_text, timeout = docker.execs[0]
    assert full[:3] == ["docker", "exec", "-i"]
    assert "cid123" in full
    start = full.index("timeout")
    assert full[start : start + 6] == ["timeout", "-s", "KILL", "30", "sh", "-c"]
    script = full[start + 6]
    assert "CWD_FILE=/tmp/kaiken-cwd-s1" in script
    assert "cd /workspace" in script
    assert "echo hello" in script
    assert "__kaiken_rc=$?" in script
    assert input_text is None
    assert timeout == 40.0

    # Second command reuses the same container and reads the stored working dir.
    sandbox.run_shell("pwd", session="s1")
    assert len([c for c in docker.calls if c[:2] == ["docker", "run"]]) == 1
    script2 = docker.execs[1][0][-1]
    assert 'if [ -f "$CWD_FILE" ]' in script2
    assert 'cat "$CWD_FILE"' in script2

    sandbox.close()
    assert any(c[:3] == ["docker", "rm", "-f"] for c in docker.calls)
    assert sandbox.container_id == ""


def test_docker_sandbox_rw_mount_workdir_and_python(tmp_path, monkeypatch):
    docker = FakeDocker(tmp_path, writable=True)
    docker.install(monkeypatch)
    sandbox = sb.DockerSandbox(tmp_path, writable=True)
    out = sandbox.run_shell("ls", workdir="sub/dir", timeout=15)
    assert out.output == "hello"
    run_args = docker.calls[0]
    assert f"{tmp_path.resolve()}:/workspace:rw" in run_args
    script = docker.execs[0][0][-1]
    assert "cd /workspace/sub/dir" in script

    py = sandbox.run_python("print(1 + 1)\n", timeout=20)
    assert py.exit_code == 0
    full, input_text, timeout = docker.execs[-1]
    assert full[full.index("timeout") :] == ["timeout", "-s", "KILL", "20", "python3", "-"]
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
        def __init__(self, root, *, writable=False, image="", **options):
            self.root = root
            self.writable = writable
            self.image = image or sb.DEFAULT_IMAGE
            self.options = options
            self.container_name = "kaiken-sandbox-fake"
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
    monkeypatch.setattr(sb, "image_is_outdated", lambda image: False)
    events.clear()
    ensure_manager = sb.SandboxManager(tmp_path)
    line = ensure_manager.ensure_ready()
    assert "Sandbox ready: image" in line
    assert events == ["new", "ensure_image"]


def test_outdated_bundled_image_is_reported(tmp_path, monkeypatch):
    label = {"value": ""}

    def inspect(args, *, input_text=None, timeout=30):
        return subprocess.CompletedProcess(args, 0, label["value"] + "\n", "")

    monkeypatch.setattr(sb, "_call", inspect)
    monkeypatch.setattr(sb, "docker_available", lambda: (True, "Docker 29.8.2"))
    assert sb.image_is_outdated(sb.DEFAULT_IMAGE) is True
    assert "kaiken sandbox build" in sb.SandboxManager(tmp_path).ensure_ready()
    label["value"] = sb.IMAGE_VERSION
    assert sb.image_is_outdated(sb.DEFAULT_IMAGE) is False
    label["value"] = ""
    assert sb.image_is_outdated("python:3.12-slim") is False
    dockerfile = Path(sb._sandbox_dockerfile()).read_text(encoding="utf-8")
    assert f'LABEL co.gotiq.sandbox.version="{sb.IMAGE_VERSION}"' in dockerfile


def test_bundled_dockerfile_exists_and_lists_tools():
    dockerfile = Path(sb._sandbox_dockerfile())
    assert dockerfile.is_file()
    text = dockerfile.read_text(encoding="utf-8")
    assert "FROM kalilinux/kali-rolling" in text
    for tool in ("curl", "nmap", "sqlmap", "ffuf", "nuclei", "python3"):
        assert tool in text
    assert "USER pentester" in text
    # A scoped sandbox cannot download templates, so the image must carry them.
    assert "NUCLEI_TEMPLATES_VERSION" in text
    assert "nuclei-templates/archive/refs/tags" in text
    assert "nuclei -tl -silent -duc" in text
    # A Linux container runs as the host project owner, not the pentester user.
    assert "chmod 0755 /home/pentester" in text
    assert 'CMD ["sleep", "infinity"]' in text


class ScopePolicy:
    def __init__(self, endpoints):
        self._endpoints = endpoints

    def endpoints(self):
        return self._endpoints

    def approved(self):
        return True


class FakeEgress:
    """Stands in for the relay process and records how it was started."""

    started: ClassVar[list] = []
    fail = False

    def __init__(self, command, policy, log):
        self.command = command
        self.policy = policy
        self.log = log
        self.running = False
        self.unreachable: list[str] = []

    def start(self):
        if FakeEgress.fail:
            raise HarnessError("relay needs python3")
        self.running = True
        FakeEgress.started.append(self)

    def close(self):
        self.running = False


@pytest.fixture
def fake_egress(monkeypatch):
    FakeEgress.started = []
    FakeEgress.fail = False
    monkeypatch.setattr(sb, "SandboxEgress", FakeEgress)
    return FakeEgress


SCOPE = [("shop.test", 443), ("127.0.0.1", 3000), ("10.0.0.5", 8080), ("fd00::5", 80)]


def test_scoped_sandbox_has_no_network_and_a_relay_for_scope(tmp_path, monkeypatch, fake_egress):
    docker = FakeDocker(tmp_path)
    docker.install(monkeypatch)
    policy = ScopePolicy(SCOPE)
    sandbox = sb.DockerSandbox(tmp_path, policy=policy)
    sandbox.start()

    run_args = docker.calls[0]
    assert run_args[run_args.index("--network") + 1] == "none"
    assert run_args[run_args.index("--add-host") + 1] == "shop.test:127.77.0.1"
    assert "--privileged" not in run_args
    # Only the loopback alias commands are privileged, never the sandbox shell.
    aliases = [c for c in docker.calls if "--privileged" in c]
    assert [c[-5:] for c in aliases] == [
        ["address", "add", "10.0.0.5/32", "dev", "lo"],
        ["address", "add", "fd00::5/128", "dev", "lo"],
    ]

    relay = fake_egress.started[0]
    assert relay.policy is policy
    assert relay.command[:9] == [
        *("docker", "exec", "-i", "-u", "0", "-w", "/", "cid123", "python3"),
    ]
    assert json.loads(relay.command[-1]) == [
        ["127.77.0.1", "shop.test", 443],
        ["127.0.0.1", "127.0.0.1", 3000],
        ["10.0.0.5", "10.0.0.5", 8080],
        ["fd00::5", "fd00::5", 80],
    ]
    sandbox.run_shell("id")
    assert "--privileged" not in docker.execs[0][0] and "-u" not in docker.execs[0][0]

    assert sandbox.network_note() == ""
    relay.unreachable = ["10.0.0.5:8080 (no address)"]
    assert sandbox.network_note() == "Not reachable from the sandbox: 10.0.0.5:8080 (no address)"
    relay.running = False
    assert "relay stopped" in sandbox.network_note()
    sandbox.close()
    assert sandbox.network_note() == ""


def test_open_egress_uses_the_relay_only_for_localhost(tmp_path, monkeypatch, fake_egress):
    docker = FakeDocker(tmp_path)
    docker.install(monkeypatch)
    sb.DockerSandbox(tmp_path, policy=ScopePolicy(SCOPE), open_egress=True).start()
    assert "--network" not in docker.calls[0] and "--add-host" not in docker.calls[0]
    assert json.loads(fake_egress.started[0].command[-1]) == [["127.0.0.1", "127.0.0.1", 3000]]

    remote = ScopePolicy([("shop.test", 443)])
    sb.DockerSandbox(tmp_path, policy=remote, open_egress=True).start()
    assert len(fake_egress.started) == 1


def test_a_failed_relay_removes_the_container(tmp_path, monkeypatch, fake_egress):
    docker = FakeDocker(tmp_path)
    docker.install(monkeypatch)
    fake_egress.fail = True
    sandbox = sb.DockerSandbox(tmp_path, policy=ScopePolicy(SCOPE))
    with pytest.raises(HarnessError, match="needs python3"):
        sandbox.start()
    assert ["docker", "rm", "-f", "cid123"] in docker.calls
    assert sandbox.container_id == ""


def test_manager_passes_scope_to_the_sandbox_and_reports_it(tmp_path, monkeypatch, fake_egress):
    docker = FakeDocker(tmp_path)
    docker.install(monkeypatch)
    manager = sb.SandboxManager(tmp_path, policy=ScopePolicy(SCOPE))
    started = manager.get()
    assert started is not None and started.log is manager.log
    manager.log.add("shop.test", 443, allowed=2)
    described = manager.describe()
    assert described["egress"] == "scoped"
    assert described["connections"][0]["allowed"] == 2
    manager.close()
    assert sb.SandboxManager(tmp_path, open_egress=True).describe()["egress"] == "open"


def test_sandbox_restarts_container_when_shell_network_approval_changes(tmp_path, monkeypatch):
    docker = FakeDocker(tmp_path)
    docker.install(monkeypatch)

    class FakeEgress:
        instances: ClassVar[list[FakeEgress]] = []

        def __init__(self, command, policy, log):
            self.command = command
            self.policy = policy
            self.log = log
            self.running = False
            self.unreachable: list[str] = []
            FakeEgress.instances.append(self)

        def start(self):
            self.running = True

        def close(self):
            self.running = False

    class Policy:
        approved_flag = False

        def endpoints(self):
            return [("127.0.0.1", 8765)] if self.approved_flag else []

    monkeypatch.setattr(sb, "SandboxEgress", FakeEgress)
    policy = Policy()
    sandbox = sb.DockerSandbox(tmp_path, policy=policy)
    sandbox.run_shell("curl http://127.0.0.1:8765/")
    runs = [c for c in docker.calls if c[:2] == ["docker", "run"]]
    assert len(runs) == 1
    assert not FakeEgress.instances

    policy.approved_flag = True
    sandbox.run_shell("curl http://127.0.0.1:8765/")
    runs = [c for c in docker.calls if c[:2] == ["docker", "run"]]
    assert len(runs) == 2
    assert any(c[:3] == ["docker", "rm", "-f"] for c in docker.calls)
    assert len(FakeEgress.instances) == 1
    assert FakeEgress.instances[0].running is True

    policy.approved_flag = False
    sandbox.run_shell("curl http://127.0.0.1:8765/")
    runs = [c for c in docker.calls if c[:2] == ["docker", "run"]]
    assert len(runs) == 3
    assert FakeEgress.instances[0].running is False
    assert len(FakeEgress.instances) == 1
    sandbox.close()
