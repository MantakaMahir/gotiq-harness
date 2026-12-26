"""Sandbox egress against a real Docker daemon.

Off by default, because the suite must run without Docker. CI runs it on Linux:

    KAIKEN_DOCKER_TESTS=1 uv run pytest tests/test_sandbox_docker.py

KAIKEN_DOCKER_IMAGE picks the image (default python:3.12-slim, which is small).
"""

from __future__ import annotations

import os
import shlex
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from kaiken.sandbox import DockerSandbox
from kaiken.scope import ScopePolicy
from kaiken.service import Harness

pytestmark = pytest.mark.skipif(
    os.environ.get("KAIKEN_DOCKER_TESTS") != "1", reason="set KAIKEN_DOCKER_TESTS=1 to use Docker"
)

FETCH = """
import sys, urllib.request
try:
    print("OK", urllib.request.urlopen(sys.argv[1], timeout=5).read().decode())
except Exception as exc:
    print("BLOCKED", type(exc).__name__)
"""


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"reached " + self.server.label
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


def _serve(label, host):
    server = ThreadingHTTPServer((host, 0), _Handler)
    server.label = label
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    # The second server listens on every interface, so only the sandbox boundary
    # can stop a connection to it.
    inside, outside = _serve(b"inside", "127.0.0.1"), _serve(b"outside", "0.0.0.0")
    root = tmp_path_factory.mktemp("project")
    harness = Harness(root)
    harness.init()
    harness.set_field("scope.authorization", "Self-owned local sandbox test range")
    harness.set_field("scope.rules", ["Read-only; local test range only."])
    harness.set_field("scope.budget", {"max_requests": 100})
    scope = [
        f"http://127.0.0.1:{inside.server_port}",
        f"http://localhost:{inside.server_port}",
        "https://shop.test",
        "http://192.0.2.10",
    ]
    harness.set_field("scope.allow", scope)
    sandbox = DockerSandbox(
        root,
        image=os.environ.get("KAIKEN_DOCKER_IMAGE", "python:3.12-slim"),
        policy=ScopePolicy(harness),
    )
    sandbox.start()
    yield sandbox, inside.server_port, outside.server_port
    sandbox.close()
    for server in (inside, outside):
        server.shutdown()
        server.server_close()


def _fetch(sandbox, url):
    command = f"python3 -c {shlex.quote(FETCH)} {shlex.quote(url)}"
    return sandbox.run_shell(command, timeout=20).output.strip()


def test_in_scope_port_works(lab):
    sandbox, inside, _ = lab
    assert _fetch(sandbox, f"http://127.0.0.1:{inside}/") == "OK reached inside"
    assert _fetch(sandbox, f"http://localhost:{inside}/") == "OK reached inside"


def test_out_of_scope_destinations_are_unreachable(lab):
    sandbox, _, outside = lab
    try:
        own_address = socket.gethostbyname(socket.gethostname())
    except OSError:
        own_address = "10.0.0.1"
    for host in ("127.0.0.1", "host.docker.internal", "172.17.0.1", own_address):
        assert _fetch(sandbox, f"http://{host}:{outside}/").startswith("BLOCKED"), host
    for url in ("http://169.254.169.254/", "http://1.1.1.1/", "http://pypi.org/"):
        assert _fetch(sandbox, url).startswith("BLOCKED"), url


def test_container_has_only_loopback_and_pinned_names(lab):
    sandbox, _, _ = lab
    assert sandbox.run_shell("ls /sys/class/net").output == "lo"
    assert sandbox.run_shell("getent hosts shop.test").output.split() == ["127.77.0.1", "shop.test"]


@pytest.mark.skipif(
    os.environ.get("KAIKEN_REAL_IMAGE_EXAMPLES") != "1",
    reason="set KAIKEN_REAL_IMAGE_EXAMPLES=1 to run all tool examples on the real image",
)
def test_all_ten_example_commands_run_on_real_image(tmp_path):
    import json
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from kaiken import toolbox

    class ExampleHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/openapi.json":
                body = json.dumps({"openapi": "3.0.3", "paths": {"/": {}}}).encode()
                status = 200
            elif self.path in ("/", "/?id=1"):
                body = b'{"ok": true, "id": 1}'
                status = 200
            else:
                body = b'{"error": "not found"}'
                status = 404
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), ExampleHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        root = tmp_path / "project"
        root.mkdir()
        (root / "app.py").write_text(
            "def run(user_input):\n    eval(user_input)\n", encoding="utf-8"
        )
        (root / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
        harness = Harness(root)
        harness.init()
        harness.set_field("scope.authorization", "Self-owned local sandbox test range")
        harness.set_field("scope.rules", ["Read-only; local test range only."])
        harness.set_field("scope.budget", {"max_requests": 10_000})
        url = f"http://127.0.0.1:{server.server_port}"
        harness.set_field("scope.allow", [url])
        sandbox = DockerSandbox(
            root,
            image=os.environ.get("KAIKEN_DOCKER_IMAGE", "kaiken-sandbox:latest"),
            policy=ScopePolicy(harness),
        )
        sandbox.start()
        try:
            for name in toolbox.tool_names():
                command = toolbox.format_command(
                    name,
                    target_url=url,
                    target_host="127.0.0.1",
                    target_port=server.server_port,
                )
                timeout = 180 if name == "ffuf" else 120
                result = sandbox.run_shell(command, timeout=timeout)
                assert not result.timed_out, (name, result.output[-500:])
                assert result.exit_code not in (126, 127), (name, result.output[-500:])
                assert "not found" not in result.output.lower() or name in (
                    "ffuf",
                    "nuclei",
                    "sqlmap",
                ), (
                    name,
                    result.output[-500:],
                )
        finally:
            sandbox.close()
    finally:
        server.shutdown()
        server.server_close()
