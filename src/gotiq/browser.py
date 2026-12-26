"""Optional Playwright browser tool for the own loop.

The browser is headless Chromium. Recorded scope is enforced in three places:

- Page routes check the URL and method of every request, WebSocket and service
  worker fetch before it leaves the browser.
- A DevTools guard checks each redirect hop, which page routes do not see.
- Chromium has no direct network path. All its traffic goes through ScopeProxy,
  which checks scope again for every connection.

State-changing methods need the same `http-write` approval as http_request.
The browser extra is optional: install `gotiq[browser]` and run
`playwright install chromium`.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import importlib
import json
import os
import queue
import re
import threading
from collections.abc import Callable
from concurrent.futures import Future
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from gotiq.egress import Policy, ScopeProxy
from gotiq.errors import HarnessError
from gotiq.install import GITHUB_INSTALL_COMMAND
from gotiq.scope import METHOD_OVERRIDE_HEADERS, time_budget_error
from gotiq.untrusted import break_fake_markers, wrap_untrusted

BROWSER_INSTALL_HINT = (
    "Browser tool needs Playwright. Install Gotiq with the browser extra from GitHub: "
    + GITHUB_INSTALL_COMMAND
    + ", then run `playwright install chromium`."
)
MAX_TEXT_CHARS = 8_000
MAX_EVAL_CHARS = 8_000
MAX_BLOCKED_SHOWN = 10
MAX_BLOCKED_KEPT = 200
HANG_SECONDS = 20.0  # on top of the action's own timeout
LAUNCH_ARGS = [
    "--disable-dev-shm-usage",
    # WebRTC would otherwise send UDP around the proxy.
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--dns-prefetch-disable",
]


def _der_tlv(data: bytes, pos: int) -> tuple[int, int, int, int]:
    """Read one DER tag-length-value. Returns tag, element start, value start, end."""
    start = pos
    if pos + 2 > len(data):
        raise ValueError("short DER element")
    tag = data[pos]
    first = data[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise ValueError("bad DER length")
        length = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    end = pos + length
    if end > len(data):
        raise ValueError("DER element runs past the certificate")
    return tag, start, pos, end


def _der_children(data: bytes, start: int, end: int) -> list[tuple[int, int, int, int]]:
    children: list[tuple[int, int, int, int]] = []
    pos = start
    while pos < end:
        child = _der_tlv(data, pos)
        children.append(child)
        pos = child[3]
    return children


def cert_spki_pin(cert_path: str | Path) -> str:
    """Return the base64 SHA-256 SubjectPublicKeyInfo pin for a PEM or DER cert."""
    path = Path(cert_path)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise HarnessError(f"TLS certificate could not be read: {exc}") from None
    if b"-----BEGIN CERTIFICATE-----" in raw:
        text = raw.decode("ascii", errors="ignore")
        match = re.search(
            r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", text, re.DOTALL
        )
        if not match:
            raise HarnessError("TLS certificate PEM block not found")
        try:
            der = base64.b64decode("".join(match.group(1).split()), validate=True)
        except Exception:
            raise HarnessError("TLS certificate PEM could not be decoded") from None
    else:
        der = raw
    try:
        tag, outer_start, _, outer_end = _der_tlv(der, 0)
        if tag != 0x30 or outer_start != 0 or outer_end != len(der):
            raise ValueError("certificate is not a DER sequence")
        outer = _der_children(der, _der_tlv(der, 0)[2], outer_end)
        if not outer or outer[0][0] != 0x30:
            raise ValueError("certificate has no tbsCertificate")
        tbs = _der_children(der, outer[0][2], outer[0][3])
        index = 1 if tbs and tbs[0][0] == 0xA0 else 0
        spki_index = index + 5
        if spki_index >= len(tbs):
            raise ValueError("certificate has no subjectPublicKeyInfo")
        spki_tag, spki_start, _, spki_end = tbs[spki_index]
        if spki_tag != 0x30:
            raise ValueError("subjectPublicKeyInfo is not a sequence")
        spki = der[spki_start:spki_end]
    except (ValueError, IndexError):
        raise HarnessError("TLS certificate is not a readable DER certificate") from None
    return base64.b64encode(hashlib.sha256(spki).digest()).decode("ascii")


class _Worker:
    """Runs every call on one daemon thread.

    Playwright objects only work on the thread that created them, but the main
    agent and its subagents share the browser from different threads.
    """

    def __init__(self) -> None:
        self._jobs: queue.SimpleQueue[tuple[Future[Any], Callable[[], Any]] | None] = (
            queue.SimpleQueue()
        )
        threading.Thread(target=self._run, name="gotiq-browser", daemon=True).start()

    def _run(self) -> None:
        while (job := self._jobs.get()) is not None:
            future, work = job
            try:
                future.set_result(work())
            except BaseException as exc:
                future.set_exception(exc)

    def call(self, work: Callable[[], Any], timeout: float) -> Any:
        future: Future[Any] = Future()
        self._jobs.put((future, work))
        return future.result(timeout)

    def stop(self) -> None:
        self._jobs.put(None)


class BrowserSession:
    def __init__(
        self,
        artifacts_dir: str | Path,
        policy: Policy,
        *,
        timeout_ms: int = 10_000,
        tls_cert: str = "",
    ) -> None:
        self.artifacts_dir = Path(artifacts_dir)
        self.policy = policy
        self.timeout_ms = timeout_ms
        self.tls_cert = tls_cert
        self._tls_pin = cert_spki_pin(tls_cert) if tls_cert else ""
        self.blocked: list[str] = []
        self._shown = 0
        self._lock = threading.RLock()
        self._worker: _Worker | None = None
        self._proxy: ScopeProxy | None = None
        self._playwright: Any = None
        self._browser: Any = None
        self._context: Any = None
        self._page: Any = None
        self._shot_count = 0
        self._started = False

    def _ensure(self) -> None:
        if self._started:
            return
        try:
            module = importlib.import_module("playwright.sync_api")
        except ImportError:
            raise HarnessError(BROWSER_INSTALL_HINT) from None
        try:
            sync_playwright = module.sync_playwright
            self._playwright = sync_playwright().start()
            self._proxy = ScopeProxy(self.policy, on_block=self._note)
            launch_args = list(LAUNCH_ARGS)
            if self._tls_pin:
                launch_args.append(f"--ignore-certificate-errors-spki-list={self._tls_pin}")
            self._browser = self._playwright.chromium.launch(
                headless=True, args=launch_args, proxy={"server": self._proxy.start()}
            )
            self._context = self._browser.new_context(
                viewport={"width": 1280, "height": 800},
                user_agent="gotiq-browser/0.2",
            )
            self._context.route("**/*", self._route)
            self._context.route_web_socket("**/*", self._web_socket)
            self._page = self._context.new_page()
            self._guard_redirects(self._page)
            self._page.set_default_timeout(self.timeout_ms)
            self._started = True
        except HarnessError:
            self._shut_down()
            raise
        except Exception as exc:
            self._shut_down()
            if "Executable doesn't exist" in str(exc) or "playwright install" in str(exc):
                raise HarnessError(f"{BROWSER_INSTALL_HINT} ({exc})") from None
            raise HarnessError(f"could not start the browser: {exc}") from None

    def _note(self, message: str) -> None:
        if message not in self.blocked[self._shown :] and len(self.blocked) < MAX_BLOCKED_KEPT:
            self.blocked.append(message)

    def _permits(self, method: str, url: str, headers: Any = None) -> bool:
        """Check one request against live scope and approvals, and note a refusal."""
        if url.startswith(("about:", "data:", "blob:")):
            return True
        try:
            blocker = getattr(self.policy, "path_override_blocked", None)
            if callable(blocker) and blocker(headers):
                self._note(f"{method} {url} (path override header refused by path rules)")
                return False
            if not self.policy.allows_url(url):
                self._note(f"{method} {url} (outside recorded scope, denied or budget spent)")
                return False
            override = isinstance(headers, dict) and any(
                str(name).lower() in METHOD_OVERRIDE_HEADERS for name in headers
            )
            if not override:
                try:
                    query_keys = list(parse_qs(urlsplit(url).query, keep_blank_values=True))
                except ValueError:
                    query_keys = []
                override = any(str(key).lower() == "_method" for key in query_keys)
            if override and not self.policy.allows_method("DELETE"):
                self._note(f"{method} {url} (method-override needs a recorded http-write approval)")
                return False
            if not self.policy.allows_method(method):
                self._note(f"{method} {url} (needs a recorded http-write approval)")
                return False
        except Exception:
            self._note(f"{method} {url} (scope could not be checked)")
            return False
        return True

    def _route(self, route: Any) -> None:
        request = route.request
        url = str(request.url or "")
        headers: Any = None
        with contextlib.suppress(Exception):
            headers = dict(request.headers)
        allowed = self._permits(str(request.method), url, headers)
        if allowed and request.is_navigation_request() and not self._on_our_page(request):
            # Only this session's page has the redirect guard, and only it is visible.
            self._note(f"popup {url} (open it with goto instead)")
            allowed = False
        if allowed:
            route.continue_()
        else:
            route.abort("blockedbyclient")

    def _on_our_page(self, request: Any) -> bool:
        try:
            return bool(request.frame.page == self._page)
        except Exception:
            return False  # A new popup has no frame yet when it sends its first request.

    def _web_socket(self, socket: Any) -> None:
        url = str(socket.url)
        # ws and wss use the same hosts, ports and paths as http and https.
        if self._permits("GET", "http" + url[2:] if url.startswith("ws") else url):
            socket.connect_to_server()
        else:
            socket.close(code=1008, reason="outside recorded scope")

    def _guard_redirects(self, page: Any) -> None:
        """Check every hop of a redirect. Page routes only see the first request."""
        devtools = self._context.new_cdp_session(page)

        def paused(event: dict[str, Any]) -> None:
            request = event["request"]
            reply: dict[str, Any] = {"requestId": event["requestId"]}
            verdict = "Fetch.continueRequest"
            headers = request.get("headers") if isinstance(request, dict) else None
            if not self._permits(str(request["method"]), str(request["url"]), headers):
                verdict = "Fetch.failRequest"
                reply["errorReason"] = "BlockedByClient"
            with contextlib.suppress(Exception):  # The page may have moved on already.
                devtools.send(verdict, reply)

        devtools.on("Fetch.requestPaused", paused)
        devtools.send("Fetch.enable", {"patterns": [{"urlPattern": "*"}]})

    def _blocked_note(self) -> str:
        new = self.blocked[self._shown :]
        self._shown = len(self.blocked)
        if not new:
            return ""
        shown = "\n".join(f"- {item[:300]}" for item in new[:MAX_BLOCKED_SHOWN])
        more = len(new) - MAX_BLOCKED_SHOWN
        return f"\n\nBlocked by Gotiq, not sent:\n{shown}" + (
            f"\n- and {more} more" if more > 0 else ""
        )

    def _page_summary(self) -> str:
        page = self._page
        try:
            title = page.title()
        except Exception:
            title = ""
        try:
            url = page.url
        except Exception:
            url = ""
        try:
            body_text = page.inner_text("body")
        except Exception:
            body_text = ""
        shown = body_text[:MAX_TEXT_CHARS]
        note = (
            f"\n... [page text truncated; {len(body_text)} chars total]"
            if len(body_text) > len(shown)
            else ""
        )
        try:
            elements = page.evaluate(
                """() => Array.from(document.querySelectorAll(
                    'a,button,input,textarea,select,[role=button]'
                )).slice(0, 80).map(el => ({
                    tag: el.tagName.toLowerCase(),
                    type: el.getAttribute('type') || '',
                    id: el.id || '',
                    name: el.getAttribute('name') || '',
                    text: (el.innerText || el.value || el.getAttribute('aria-label') || '')
                        .trim().slice(0, 80),
                    href: el.getAttribute('href') || ''
                }))"""
            )
            controls = json.dumps(elements, ensure_ascii=False)[:4_000]
        except Exception:
            controls = "[]"
        return (
            f"URL: {break_fake_markers(url)}\nTitle: {break_fake_markers(title)}\n\n"
            f"Page text (untrusted data):\n{wrap_untrusted(shown + note, 'page text')}\n\n"
            f"Interactive elements (untrusted data):\n"
            f"{wrap_untrusted(controls, 'page elements')}"
        )

    def act(
        self,
        action: str,
        *,
        url: str = "",
        selector: str = "",
        text: str = "",
        script: str = "",
        timeout: int = 0,
    ) -> str:
        if not isinstance(action, str) or action not in {
            "goto",
            "snapshot",
            "click",
            "fill",
            "press",
            "wait",
            "evaluate",
            "screenshot",
            "back",
            "forward",
            "reload",
            "scroll",
        }:
            raise HarnessError(
                "action must be one of: goto, snapshot, click, fill, press, wait, evaluate, "
                "screenshot, back, forward, reload, scroll"
            )
        if timeout and (not isinstance(timeout, int) or isinstance(timeout, bool)):
            raise HarnessError("timeout must be an integer number of milliseconds")
        if timeout and not 100 <= timeout <= 60_000:
            raise HarnessError("timeout must be between 100 and 60000 milliseconds")
        if action == "goto":
            if not isinstance(url, str) or not url.startswith(("http://", "https://")):
                raise HarnessError("goto needs an http(s) url")
            check_url = url.split("#", 1)[0] or url
            if not self.policy.allows_url(check_url):
                raise HarnessError(f"refused: {url} is outside recorded scope or denied")

        def work() -> str:
            self._ensure()
            try:
                shown = self._perform(action, url, selector, text, script, timeout)
            except HarnessError as exc:
                raise HarnessError(f"{exc}{self._blocked_note()}") from None
            return shown + self._blocked_note()

        with self._lock:
            if self._worker is None:
                self._worker = _Worker()
            limit = max(timeout or self.timeout_ms, 30_000) / 1000 + HANG_SECONDS
            try:
                return str(self._worker.call(work, limit))
            except TimeoutError:
                self._abandon()
                raise HarnessError(
                    "the browser stopped responding, so it was dropped. The next browser action "
                    "starts a new one with an empty session"
                ) from None

    def _perform(
        self, action: str, url: str, selector: str, text: str, script: str, timeout: int
    ) -> str:
        page = self._page
        timeout_ms = timeout or self.timeout_ms
        try:
            if action == "goto":
                try:
                    page.goto(url, timeout=timeout_ms, wait_until="load")
                except Exception:
                    # Chromium shows its error page a moment later. Without this wait,
                    # that late navigation would interrupt the next goto.
                    with contextlib.suppress(Exception):
                        page.wait_for_url("chrome-error://chromewebdata/", timeout=1_000)
                    raise
                return self._page_summary()
            if action == "snapshot":
                return self._page_summary()
            if action == "click":
                if not isinstance(selector, str) or not selector.strip():
                    raise HarnessError("click needs a selector")
                page.locator(selector).first.click(timeout=timeout_ms)
                return self._page_summary()
            if action == "fill":
                if not isinstance(selector, str) or not selector.strip():
                    raise HarnessError("fill needs a selector")
                if not isinstance(text, str):
                    raise HarnessError("fill needs text")
                page.locator(selector).first.fill(text, timeout=timeout_ms)
                return self._page_summary()
            if action == "press":
                if not isinstance(text, str) or not text:
                    raise HarnessError("press needs a key name in text")
                if selector:
                    page.locator(selector).first.press(text, timeout=timeout_ms)
                else:
                    page.keyboard.press(text)
                return self._page_summary()
            if action == "wait":
                ms = timeout or (int(text) if text.isdigit() else 1000)
                if not 100 <= ms <= 30_000:
                    raise HarnessError("wait time must be between 100 and 30000 ms")
                page.wait_for_timeout(ms)
                return self._page_summary()
            if action == "evaluate":
                if not isinstance(script, str) or not script.strip():
                    raise HarnessError("evaluate needs script")
                result = page.evaluate(script)
                return self._format_value(result, "Evaluation result (untrusted data)")
            if action == "screenshot":
                self._shot_count += 1
                out_dir = self.artifacts_dir / "browser"
                out_dir.mkdir(parents=True, exist_ok=True)
                if os.name == "posix":
                    with contextlib.suppress(OSError):
                        out_dir.chmod(0o700)
                out = out_dir / f"shot-{self._shot_count:03d}.png"
                page.screenshot(path=str(out), timeout=timeout_ms)
                if os.name == "posix":
                    with contextlib.suppress(OSError):
                        out.chmod(0o600)
                return f"Screenshot saved to {out}\n{self._page_summary()}"
            if action == "back":
                page.go_back(timeout=timeout_ms)
                return self._page_summary()
            if action == "forward":
                page.go_forward(timeout=timeout_ms)
                return self._page_summary()
            if action == "reload":
                page.reload(timeout=timeout_ms)
                return self._page_summary()
            if action == "scroll":
                page.mouse.wheel(0, 700)
                return self._page_summary()
        except HarnessError:
            raise
        except Exception as exc:
            raise HarnessError(f"browser action failed: {exc}") from None
        raise HarnessError(f"unsupported browser action {action!r}")

    def _format_value(self, value: Any, label: str) -> str:
        try:
            shown = json.dumps(value, ensure_ascii=False, default=str)
        except TypeError:
            shown = str(value)
        if len(shown) > MAX_EVAL_CHARS:
            shown = shown[:MAX_EVAL_CHARS] + f"\n... [truncated; {len(shown)} chars total]"
        return f"{label}:\n{shown}"

    def _shut_down(self) -> None:
        """Close the browser. Runs on the worker thread."""
        for part, method in (
            (self._context, "close"),
            (self._browser, "close"),
            (self._playwright, "stop"),
            (self._proxy, "close"),
        ):
            if part is not None:
                with contextlib.suppress(Exception):
                    getattr(part, method)()
        self._reset()

    def _reset(self) -> None:
        self._playwright = None
        self._browser = None
        self._context = None
        self._page = None
        self._proxy = None
        self._started = False

    def _abandon(self) -> None:
        """Forget a stuck browser. Without its proxy it has no network left."""
        proxy, worker = self._proxy, self._worker
        self._worker = None
        self._reset()
        if worker is not None:
            worker.stop()
        if proxy is not None:
            proxy.close()

    def close(self) -> None:
        with self._lock:
            worker = self._worker
            if worker is None:
                return
            try:
                worker.call(self._shut_down, HANG_SECONDS)
            except TimeoutError:
                self._abandon()
                return
            worker.stop()
            self._worker = None


def ensure_case_usable(case: dict[str, Any]) -> None:
    """Refuse browser actions on a closed case or a spent time budget."""
    if case.get("status") == "closed":
        raise HarnessError("This case is closed. Start a new case with `gotiq new`.")
    spent = time_budget_error(case)
    if spent:
        raise HarnessError(spent)


class BrowserManager:
    """Lazily start one browser per run and close it at the end."""

    def __init__(
        self,
        artifacts_dir: str | Path,
        policy: Policy,
        *,
        enabled: bool = True,
        guard: Callable[[], None] | None = None,
        tls_cert: str = "",
    ) -> None:
        self.artifacts_dir = Path(artifacts_dir)
        self.policy = policy
        self.enabled = enabled
        self.guard = guard
        self.tls_cert = tls_cert
        self._session: BrowserSession | None = None
        self._blocked: list[str] = []
        self._lock = threading.Lock()

    def child(self) -> BrowserManager:
        """Return an independent manager for one helper.

        The helper gets the same scope policy, artifacts dir, enabled flag and
        case guard, but starts and closes its own browser session so it never
        shares pages with the root agent or another helper.
        """
        return BrowserManager(
            self.artifacts_dir,
            self.policy,
            enabled=self.enabled,
            guard=self.guard,
            tls_cert=self.tls_cert,
        )

    def get(self) -> BrowserSession:
        if not self.enabled:
            raise HarnessError("browser tool is disabled")
        with self._lock:
            if self._session is None:
                if self.tls_cert:
                    self._session = BrowserSession(
                        self.artifacts_dir, self.policy, tls_cert=self.tls_cert
                    )
                else:
                    self._session = BrowserSession(self.artifacts_dir, self.policy)
            return self._session

    def act(self, action: str, **kwargs: Any) -> str:
        if self.guard is not None:
            self.guard()
        return self.get().act(action, **kwargs)

    def close(self) -> None:
        with self._lock:
            session = self._session
            self._session = None
        if session is not None:
            session.close()
            self._blocked = session.blocked

    def describe(self) -> dict[str, Any]:
        """Summary for run.json: what the browser tried to reach and was refused."""
        blocked = self._session.blocked if self._session is not None else self._blocked
        # Query strings can hold tokens, and run.json is meant to be shared.
        return {
            "enabled": self.enabled,
            "blocked": [re.sub(r"\?\S*", "?...", item) for item in blocked],
        }
