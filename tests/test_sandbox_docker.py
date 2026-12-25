"""Sandbox egress against a real Docker daemon.

Off by default, because the suite must run without Docker. CI runs it on Linux:

    GOTIQ_DOCKER_TESTS=1 uv run pytest tests/test_sandbox_docker.py

GOTIQ_DOCKER_IMAGE picks the image (default python:3.12-slim, which is small).
"""

from __future__ import annotations

import os
import shlex
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from gotiq.sandbox import DockerSandbox
from gotiq.scope import ScopePolicy
from gotiq.service import Harness

pytestmark = pytest.mark.skipif(
    os.environ.get("GOTIQ_DOCKER_TESTS") != "1", reason="set GOTIQ_DOCKER_TESTS=1 to use Docker"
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
        image=os.environ.get("GOTIQ_DOCKER_IMAGE", "python:3.12-slim"),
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
