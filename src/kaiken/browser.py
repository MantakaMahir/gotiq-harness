"""Optional Playwright browser tool for the own loop.

The browser is headless Chromium. Recorded scope is enforced in three places:

- Page routes check the URL and method of every request, WebSocket and service
  worker fetch before it leaves the browser.
- A DevTools guard checks each redirect hop, which page routes do not see.
- Chromium has no direct network path. All its traffic goes through ScopeProxy,
  which checks scope again for every connection.

State-changing methods need the same `http-write` approval as http_request.
The browser extra is optional: install `kaiken[browser]` and run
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

from kaiken import canaries, jsroutes, traffic
from kaiken.egress import Policy, ScopeProxy
from kaiken.errors import HarnessError
from kaiken.install import GITHUB_INSTALL_COMMAND
from kaiken.oob import active_loopback_endpoints
from kaiken.redact import mask_sensitive_text, mask_sensitive_url
from kaiken.scope import (
    METHOD_OVERRIDE_HEADERS,
    READ_ONLY_METHODS,
    deny_rules,
    in_scope,
    scope_targets,
    time_budget_error,
)
from kaiken.surface import doc_source, is_template, normalize_path
from kaiken.untrusted import break_fake_markers, wrap_untrusted

BROWSER_INSTALL_HINT = (
    "Browser tool needs Playwright. Install Kaiken with the browser extra from GitHub: "
    + GITHUB_INSTALL_COMMAND
    + ", then run `playwright install chromium`."
)
MAX_TEXT_CHARS = 8_000
MAX_EVAL_CHARS = 8_000
MAX_BLOCKED_SHOWN = 10
MAX_BLOCKED_KEPT = 200
HANG_SECONDS = 20.0  # on top of the action's own timeout
MAX_EVENT_ITEMS = 30
MAX_EVENT_CHARS = 300
MAX_EVENTS_BLOCK_CHARS = 4_000
MAX_OBSERVED_KEPT = 200
MAX_OBSERVED_SHOWN = 15
MAX_STATIC_SHOWN = 8
MAX_ELEMENT_ITEMS = 80
MAX_ELEMENT_CHARS = 4_000
STATIC_RESOURCE_TYPES = frozenset({"script", "stylesheet", "image", "font", "media", "imageset"})
STATIC_PATH = re.compile(
    r"\.(?:m?js|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|mp[34]|webm|pdf)$",
    re.I,
)
API_LIKE_PATH = re.compile(
    r"^/(?:[\w.-]+/){0,3}(?:api|rest|graphql|gql|rpc|trpc|ajax|v\d{1,2}|wp-json)(?:/|$)", re.I
)
_ELEMENT_QUERY = """() => {
    const nodes = Array.from(document.querySelectorAll(
        'a,button,input,textarea,select,[role=button]'
    ));
    const first = (el) => {
        const tag = el.tagName.toLowerCase();
        const role = (el.getAttribute('role') || '').toLowerCase();
        return (tag === 'input' || tag === 'button' || tag === 'textarea'
            || tag === 'select' || role === 'button') ? 0 : 1;
    };
    const ordered = nodes.map((el, index) => ({el, index}))
        .sort((a, b) => first(a.el) - first(b.el) || a.index - b.index)
        .map((item) => item.el);
    return {
        total: nodes.length,
        elements: ordered.slice(0, 80).map((el) => ({
            tag: el.tagName.toLowerCase(),
            type: el.getAttribute('type') || '',
            id: el.id || '',
            name: el.getAttribute('name') || '',
            text: (el.innerText || el.value || el.getAttribute('aria-label') || '')
                .trim().slice(0, 80),
            href: (el.getAttribute('href') || '').slice(0, 200)
        }))
    };
}"""
_FIELD_VALUES_QUERY = """() => Array.from(document.querySelectorAll('input,textarea,select'))
    .map((el) => String(el.value || '')).join('\\n')"""
_ELEMENT_PRIORITY = {"input": 0, "button": 0, "textarea": 0, "select": 0}


class _CallbackAwarePolicy:
    """Let the browser reach the run's own loopback callback listener only.

    Every other URL, host and port goes through the wrapped scope policy. The
    listener endpoint is allowed only while that listener is running and the
    case still passes the base policy's traffic checks. Methods still go through
    the base policy, so writes still need the http-write approval.
    """

    def __init__(self, base: Any) -> None:
        self._base = base

    def __getattr__(self, name: str) -> Any:
        return getattr(self._base, name)

    def _ready(self) -> bool:
        try:
            return bool(self._base.allows_method("GET"))
        except Exception:
            return False

    @staticmethod
    def _callback_endpoint(host: str, port: int) -> bool:
        normalized = str(host).strip("[]").lower().rstrip(".")
        if normalized not in ("127.0.0.1", "localhost", "::1"):
            return False
        return (normalized, int(port)) in active_loopback_endpoints()

    def _callback_url(self, url: str) -> bool:
        try:
            parts = urlsplit(url)
            if parts.scheme.lower() != "http":
                return False
            port = parts.port or 80
            host = (parts.hostname or "").lower()
        except ValueError:
            return False
        return self._callback_endpoint(host, port)

    def allows_url(self, url: str) -> bool:
        if self._callback_url(url):
            roe = getattr(self._base, "roe_check", None)
            if callable(roe) and not roe(url=url, method="GET"):
                return False
            return self._ready()
        return bool(self._base.allows_url(url))

    def allows_endpoint(self, host: str, port: int) -> bool:
        if self._callback_endpoint(host, port):
            return self._ready()
        return bool(self._base.allows_endpoint(host, port))

    def allows_method(self, method: str) -> bool:
        return bool(self._base.allows_method(method))


def _element_priority(item: dict[str, Any]) -> int:
    tag = str(item.get("tag") or "").lower()
    return 0 if tag in _ELEMENT_PRIORITY else 1


def _sanitize_element(item: Any) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    return {
        "tag": str(item.get("tag") or "").lower()[:20],
        "type": str(item.get("type") or "")[:30],
        "id": str(item.get("id") or "")[:80],
        "name": str(item.get("name") or "")[:80],
        "text": str(item.get("text") or "")[:80],
        "href": str(item.get("href") or "")[:200],
    }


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
        threading.Thread(target=self._run, name="kaiken-browser", daemon=True).start()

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
        self._scope = _CallbackAwarePolicy(policy)
        self.timeout_ms = timeout_ms
        self.tls_cert = tls_cert
        self._tls_pin = cert_spki_pin(tls_cert) if tls_cert else ""
        self.blocked: list[str] = []
        self._shown = 0
        self._lock = threading.RLock()
        self._events_lock = threading.Lock()
        self._events: list[str] = []
        self._events_dropped = 0
        self._observed: list[dict[str, str]] = []
        self._observed_dropped = 0
        self._dialog_mode = "dismiss"
        self._canary_hits: list[canaries.CanaryHit] = []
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
            self._proxy = ScopeProxy(self._scope, on_block=self._note)
            launch_args = list(LAUNCH_ARGS)
            if self._tls_pin:
                launch_args.append(f"--ignore-certificate-errors-spki-list={self._tls_pin}")
            self._browser = self._playwright.chromium.launch(
                headless=True, args=launch_args, proxy={"server": self._proxy.start()}
            )
            context_kwargs: dict[str, Any] = {
                "viewport": {"width": 1280, "height": 800},
                "user_agent": "kaiken-browser/0.2",
            }
            marker_getter = getattr(self._scope, "marker_header", None)
            if callable(marker_getter):
                try:
                    marker = marker_getter()
                except Exception:
                    marker = {}
                if isinstance(marker, dict) and marker:
                    context_kwargs["extra_http_headers"] = marker
            self._context = self._browser.new_context(**context_kwargs)
            self._context.route("**/*", self._route)
            self._context.route_web_socket("**/*", self._web_socket)
            self._page = self._context.new_page()
            self._guard_redirects(self._page)
            self._attach_page_events(self._page)
            self._page.set_default_timeout(self.timeout_ms)
            self._started = True
        except HarnessError:
            self._shut_down()
            raise
        except Exception as exc:
            self._shut_down()
            if "Executable doesn't exist" in str(exc):
                raise HarnessError(
                    f"Chromium is not downloaded. Run `playwright install chromium`. ({exc})"
                ) from None
            if "playwright install" in str(exc):
                raise HarnessError(f"{BROWSER_INSTALL_HINT} ({exc})") from None
            raise HarnessError(f"could not start the browser: {exc}") from None

    def _harness(self) -> Any:
        return getattr(self._scope, "_harness", None)

    def _redact(self, value: Any) -> str:
        """Remove planted canaries from page text, and keep each hit for _settle_canaries.

        Runs before any masking or clipping, which could hide or split a value.
        """
        text = str(value if value is not None else "")
        harness = self._harness()
        if harness is None:
            return text
        safe, hits = canaries.scan_output(harness, text)
        if hits:
            with self._events_lock:
                self._canary_hits.extend(hits)
        return safe

    def _settle_canaries(self, *, keep_unlinked: bool = False) -> str:
        """Record proof for canaries this page showed, tied to the logged page request."""
        with self._events_lock:
            pending = {hit.canary_id: hit for hit in self._canary_hits}
            self._canary_hits = []
        harness = self._harness()
        if not pending or harness is None:
            return ""
        page_url = ""
        with contextlib.suppress(Exception):
            page_url = str(self._page.url or "")
        request_id = ""
        with contextlib.suppress(HarnessError, OSError):
            case = harness.case()
            if in_scope(page_url.split("#", 1)[0], scope_targets(case), deny_rules(case)):
                request_id = traffic.browser_request_id(harness, page_url)
        echoes = [hit for hit in pending.values() if hit.sent_from]
        hits = [hit for hit in pending.values() if not hit.sent_from]
        note = ""
        if hits and not request_id:
            if keep_unlinked:
                with self._events_lock:
                    self._canary_hits.extend(hits)
                return ""
            ids = ", ".join(hit.canary_id for hit in hits)
            note = (
                f"\nPlanted canary seen but not counted as proof: {ids}. The value was redacted, but "
                "no logged in-scope request explains this page. Request it with http_request."
            )
            hits = []
        return note + canaries.settle(
            harness,
            hits=hits,
            echoes=echoes,
            request_id=request_id,
            target_url=page_url,
            source="browser",
        )

    def _page_shows_canary(self) -> bool:
        """True when a screenshot would picture a planted value. Pixels cannot be redacted."""
        harness = self._harness()
        if harness is None or not canaries.any_registered(harness):
            return False
        texts: list[Any] = []
        for frame in [self._page, *(getattr(self._page, "frames", None) or [])]:
            with contextlib.suppress(Exception):
                texts.append(frame.inner_text("body"))
            with contextlib.suppress(Exception):
                texts.append(frame.evaluate(_FIELD_VALUES_QUERY))
        return any(self._redact(text) != str(text) for text in texts if text is not None)

    def _note(self, message: str) -> None:
        message = self._redact(message)
        if message not in self.blocked[self._shown :] and len(self.blocked) < MAX_BLOCKED_KEPT:
            self.blocked.append(message)

    def _permits(self, method: str, url: str, headers: Any = None) -> bool:
        """Check one request against live scope and approvals, and note a refusal."""
        if url.startswith(("about:", "data:", "blob:")):
            return True
        try:
            blocker = getattr(self._scope, "path_override_blocked", None)
            if callable(blocker) and blocker(headers):
                self._note(f"{method} {url} (path override header refused by path rules)")
                return False
            if not self._scope.allows_url(url):
                refusal = getattr(self._scope, "last_refusal", "")
                reason = refusal or "outside recorded scope, denied or budget spent"
                self._note(f"{method} {url} ({reason})")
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
            if override and not self._scope.allows_method("DELETE"):
                self._note(f"{method} {url} (method-override needs a recorded http-write approval)")
                return False
            if not self._scope.allows_method(method):
                refusal = getattr(self._scope, "last_refusal", "")
                reason = (
                    refusal
                    if isinstance(refusal, str) and refusal.startswith("refused by rules")
                    else "needs a recorded http-write approval"
                )
                self._note(f"{method} {url} ({reason})")
                return False
        except Exception:
            self._note(f"{method} {url} (scope could not be checked)")
            return False
        return True

    def _route(self, route: Any) -> None:
        request = route.request
        url = str(request.url or "")
        method = str(request.method or "GET").upper()
        headers: Any = None
        with contextlib.suppress(Exception):
            headers = dict(request.headers)
        allowed = self._permits(method, url, headers)
        if allowed and request.is_navigation_request() and not self._on_our_page(request):
            # Only this session's page has the redirect guard, and only it is visible.
            self._note(f"popup {url} (open it with goto instead)")
            allowed = False
        if allowed:
            self._note_observed(method, url, request)
            route.continue_()
        else:
            route.abort("blockedbyclient")

    def _note_observed(self, method: str, url: str, request: Any) -> None:
        if not url.startswith(("http://", "https://")):
            return
        resource_type = ""
        with contextlib.suppress(Exception):
            resource_type = str(getattr(request, "resource_type", "") or "")
        with self._events_lock:
            if len(self._observed) >= MAX_OBSERVED_KEPT:
                self._observed_dropped += 1
                return
            self._observed.append(
                {"method": method, "url": url, "resource_type": resource_type[:30]}
            )

    def _attach_page_events(self, page: Any) -> None:
        add = getattr(page, "on", None)
        if not callable(add):
            return
        for event, handler in (
            ("dialog", self._on_dialog),
            ("console", self._on_console),
            ("pageerror", self._on_page_error),
        ):
            with contextlib.suppress(Exception):
                add(event, handler)

    def _scrub(self, value: Any) -> str:
        """Mask named-user passwords before the general mask, which keeps two characters."""
        text = str(value if value is not None else "")
        store = getattr(getattr(self._scope, "_harness", None), "store", None)
        scrub = getattr(store, "scrub", None)
        return str(scrub(text, target=True)) if callable(scrub) else text

    def _mask_event_text(self, value: Any) -> str:
        masked = mask_sensitive_text(self._scrub(self._redact(value)), None)
        masked = re.sub(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}", r"\1 [masked]", masked)
        if len(masked) > MAX_EVENT_CHARS:
            masked = masked[:MAX_EVENT_CHARS] + "... [truncated]"
        return break_fake_markers(masked)

    def _add_event(self, line: str) -> None:
        with self._events_lock:
            if len(self._events) >= MAX_EVENT_ITEMS:
                self._events_dropped += 1
                return
            self._events.append(line)

    def _on_dialog(self, dialog: Any) -> None:
        kind = "dialog"
        message: Any = ""
        with contextlib.suppress(Exception):
            kind = str(getattr(dialog, "type", "") or "dialog")[:30]
            message = getattr(dialog, "message", "") or ""
        action = "accepted" if self._dialog_mode == "accept" else "dismissed"
        with contextlib.suppress(Exception):
            if self._dialog_mode == "accept":
                dialog.accept()
            else:
                dialog.dismiss()
        self._add_event(f"Dialog ({kind}, {action}): {self._mask_event_text(message)}")

    def _on_console(self, message: Any) -> None:
        kind = "log"
        text: Any = ""
        with contextlib.suppress(Exception):
            kind = str(getattr(message, "type", "") or "log")[:20]
            text = getattr(message, "text", "")
        self._add_event(f"Console {kind}: {self._mask_event_text(text)}")

    def _on_page_error(self, error: Any) -> None:
        self._add_event(f"Page error: {self._mask_event_text(error)}")

    def _take_events_report(self) -> str:
        with self._events_lock:
            items = list(self._events)
            dropped = self._events_dropped
            self._events = []
            self._events_dropped = 0
        if not items and not dropped:
            return ""
        lines: list[str] = []
        used = 0
        hidden = 0
        for line in items:
            if used + len(line) + 1 > MAX_EVENTS_BLOCK_CHARS:
                hidden += 1
                continue
            lines.append(line)
            used += len(line) + 1
        hidden += dropped
        if hidden:
            lines.append(f"... and {hidden} more event(s) not shown")
        body = "\n".join(lines)
        return (
            "\n\nBrowser events since the last action (untrusted target text):\n"
            + wrap_untrusted(body, "browser events")
        )

    def _take_observed_report(self) -> tuple[str, str]:
        with self._events_lock:
            observed = list(self._observed)
            dropped = self._observed_dropped
            self._observed = []
            self._observed_dropped = 0
        if not observed:
            return "", ""
        raw = [{**item, "url": self._redact(item["url"])} for item in observed]
        harness = getattr(self._scope, "_harness", None)
        if harness is not None and callable(getattr(harness, "case", None)):
            with contextlib.suppress(HarnessError, OSError):
                traffic.record_browser_observations(harness, raw)
        report, candidates, page_url = self._summarize_observed(raw, dropped)
        surface_note = self._record_surface(page_url, candidates)
        return report, surface_note

    def _page_origin(self) -> str:
        try:
            url = str(self._page.url or "") if self._page is not None else ""
        except Exception:
            url = ""
        origin = jsroutes.origin_of(url)
        return origin if origin and origin != "null" else ""

    def _summarize_observed(
        self, raw: list[dict[str, str]], dropped: int
    ) -> tuple[str, list[dict[str, Any]], str]:
        page_url = ""
        with contextlib.suppress(Exception):
            page_url = str(self._page.url or "") if self._page is not None else ""
        page_origin = self._page_origin()
        useful: list[dict[str, str]] = []
        static: list[dict[str, str]] = []
        other = 0
        for item in raw:
            url = str(item.get("url") or "")
            try:
                parts = urlsplit(url)
                _ = parts.port
            except ValueError:
                continue
            if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
                continue
            origin = jsroutes.origin_of(url)
            if page_origin and origin != page_origin:
                other += 1
                continue
            kind = str(item.get("resource_type") or "").lower()
            if kind in STATIC_RESOURCE_TYPES or STATIC_PATH.search(parts.path or ""):
                static.append(item)
            else:
                useful.append(item)
        # Deduplicate with the same helper the JS route reader uses.
        merged = jsroutes.merge_observed(
            [],
            [{"method": item["method"], "url": item["url"]} for item in useful],
            page_origin=page_origin,
        )
        shown_paths = {(route.method, route.path) for route in merged[:MAX_OBSERVED_SHOWN]}
        display: list[str] = []
        first: dict[tuple[str, str], dict[str, str]] = {}
        for item in useful:
            key = (item["method"], jsroutes.clean_path(urlsplit(item["url"]).path))
            first.setdefault(key, item)
        for method, path in sorted(shown_paths, key=lambda pair: (pair[1], pair[0])):
            item = first.get((method, path)) or {"url": path, "resource_type": ""}
            masked = mask_sensitive_url(str(item.get("url") or path), None)
            try:
                parts = urlsplit(masked)
                shown = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
            except ValueError:
                shown = mask_sensitive_url(path, None)
            kind = str(item.get("resource_type") or "") or "request"
            display.append(f"- {method} {shown}  ({kind})")
        lines = [
            f"Page-load requests observed (untrusted target text): {len(merged)} same-origin"
            + (f", {len(static)} static asset(s)" if static else "")
            + (f", {other} other-origin" if other else "")
            + ".",
            *display,
        ]
        hidden_useful = max(0, len(merged) - len(display))
        if hidden_useful:
            lines.append(f"... and {hidden_useful} more same-origin request(s) not shown")
        static_paths: list[str] = []
        for item in static:
            try:
                path = urlsplit(item["url"]).path or "/"
            except ValueError:
                path = "/"
            if path not in static_paths and len(static_paths) < MAX_STATIC_SHOWN:
                static_paths.append(path)
        if static_paths:
            more = len(static) - len(static_paths)
            suffix = f" and {more} more" if more > 0 else ""
            lines.append("Static assets (not API candidates): " + ", ".join(static_paths) + suffix)
        if dropped:
            lines.append(f"... and {dropped} more request(s) were dropped at the cap")
        body = "\n".join(lines)
        if len(body) > 2_000:
            body = body[:2_000] + "\n... [observed requests truncated]"
        origin = page_origin or self._origin_of_first(raw)
        candidates: list[dict[str, Any]] = []
        if origin:
            read_only = READ_ONLY_METHODS
            for route in merged:
                method = route.method.upper()
                path = normalize_path(route.path)
                if not path or method not in read_only:
                    continue
                item = first.get((route.method, route.path), {})
                kind = str(item.get("resource_type") or "").lower()
                api_like = kind in ("fetch", "xhr", "eventsource") or bool(
                    API_LIKE_PATH.match(route.path)
                )
                if not api_like or route.path == "/" or STATIC_PATH.search(route.path):
                    continue
                candidates.append(
                    {
                        "method": method,
                        "path": path,
                        "url": origin + path,
                        "template": is_template(path),
                    }
                )
        candidates = candidates[:40]
        report = "\n\nPage-load requests (untrusted data):\n" + wrap_untrusted(
            body, "page requests"
        )
        return report, candidates, page_url

    @staticmethod
    def _origin_of_first(raw: list[dict[str, str]]) -> str:
        for item in raw:
            origin = jsroutes.origin_of(str(item.get("url") or ""))
            if origin and origin != "null":
                return origin
        return ""

    def _record_surface(self, page_url: str, candidates: list[dict[str, Any]]) -> str:
        if not candidates:
            return ""
        harness = getattr(self._scope, "_harness", None)
        if harness is None or not hasattr(harness, "record_surface"):
            return ""
        try:
            case = harness.case()
            targets, denied = scope_targets(case), deny_rules(case)
            usable = [ep for ep in candidates if in_scope(ep["url"], targets, denied)][:40]
            if not usable:
                return ""
            counts = harness.record_surface(
                discovered=usable, source=doc_source("browser", page_url)
            )
        except (HarnessError, OSError):
            return ""
        if counts.get("added"):
            return (
                f"\nAdded {counts['added']} read-only API candidate(s) from page requests to the "
                "surface ledger as untested. Use surface_sweep or http_request to test them."
            )
        return ""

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
        return f"\n\nBlocked by Kaiken, not sent:\n{shown}" + (
            f"\n- and {more} more" if more > 0 else ""
        )

    def _page_summary(self) -> str:
        page = self._page
        try:
            title = self._redact(page.title())
        except Exception:
            title = ""
        try:
            url = self._redact(page.url)
        except Exception:
            url = ""
        try:
            body_text = self._redact(page.inner_text("body"))
        except Exception:
            body_text = ""
        shown = body_text[:MAX_TEXT_CHARS]
        note = (
            f"\n... [page text truncated; {len(body_text)} chars total]"
            if len(body_text) > len(shown)
            else ""
        )
        try:
            raw_elements = page.evaluate(_ELEMENT_QUERY)
        except Exception:
            raw_elements = []
        controls, omission = self._format_elements(raw_elements)
        element_note = f"\n{omission}" if omission else ""
        return (
            f"URL: {break_fake_markers(url)}\nTitle: {break_fake_markers(title)}\n\n"
            f"Page text (untrusted data):\n{wrap_untrusted(shown + note, 'page text')}\n\n"
            f"Interactive elements (untrusted data):\n"
            f"{wrap_untrusted(controls, 'page elements')}{element_note}"
        )

    def _format_elements(self, raw: Any) -> tuple[str, str]:
        total = 0
        items: list[Any] = []
        if isinstance(raw, dict):
            raw_items = raw.get("elements")
            if isinstance(raw_items, list):
                items = raw_items
            raw_total = raw.get("total")
            if isinstance(raw_total, int) and not isinstance(raw_total, bool) and raw_total >= 0:
                total = raw_total
        elif isinstance(raw, list):
            items = raw
        clean = [item for item in (_sanitize_element(entry) for entry in items) if item is not None]
        total = max(total, len(clean))
        clean.sort(key=_element_priority)
        shown: list[dict[str, Any]] = []
        for item in clean[:MAX_ELEMENT_ITEMS]:
            candidate = [*shown, item]
            if len(json.dumps(candidate, ensure_ascii=False)) > MAX_ELEMENT_CHARS:
                break
            shown = candidate
        safe = self._scrub(self._redact(json.dumps(shown, ensure_ascii=False)))
        controls = mask_sensitive_text(safe, None)
        omitted = max(0, total - len(shown))
        if omitted <= 0:
            return controls + (
                "\n... [element list cut at the output size limit]"
                if len(clean) > len(shown)
                else ""
            ), ""
        omission = (
            f"{omitted} elements left out ({len(shown)} of {total} shown; "
            f"cap {MAX_ELEMENT_ITEMS} elements and {MAX_ELEMENT_CHARS} chars). "
            "Use evaluate with a narrower selector for more."
        )
        return controls, omission

    def act(
        self,
        action: str,
        *,
        url: str = "",
        selector: str = "",
        text: str = "",
        script: str = "",
        timeout: int = 0,
        dialog: str = "dismiss",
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
        if not isinstance(dialog, str) or dialog not in ("accept", "dismiss"):
            raise HarnessError("dialog must be accept or dismiss")
        if action == "goto":
            if not isinstance(url, str) or not url.startswith(("http://", "https://")):
                raise HarnessError("goto needs an http(s) url")
            check_url = url.split("#", 1)[0] or url
            if not self._scope.allows_url(check_url):
                raise HarnessError(f"refused: {url} is outside recorded scope or denied")
        harness = self._harness()
        if harness is not None:
            canaries.note_sent(harness, url, text, script)

        def work() -> str:
            self._ensure()
            self._dialog_mode = dialog
            try:
                shown = self._perform(action, url, selector, text, script, timeout)
            except HarnessError as exc:
                raise HarnessError(
                    f"{exc}{self._take_events_report()}{self._blocked_note()}"
                    f"{self._settle_canaries(keep_unlinked=True)}"
                ) from None
            events_report = self._take_events_report()
            observed_report, surface_note = self._take_observed_report()
            # After the observed requests are logged, so a proof can cite the page load.
            return (
                shown
                + events_report
                + observed_report
                + surface_note
                + self._blocked_note()
                + self._settle_canaries()
            )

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
                refused = (
                    "Screenshot not saved: the page shows a planted canary, and a picture cannot be "
                    "redacted. The redacted page text is below."
                )
                if self._page_shows_canary():
                    return f"{refused}\n{self._page_summary()}"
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
                # The value can appear while the picture is being taken.
                if self._page_shows_canary():
                    out.unlink(missing_ok=True)
                    return f"{refused}\n{self._page_summary()}"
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
            raise HarnessError(f"browser action failed: {self._redact(exc)}") from None
        raise HarnessError(f"unsupported browser action {action!r}")

    def _format_value(self, value: Any, label: str) -> str:
        try:
            shown = json.dumps(value, ensure_ascii=False, default=str)
        except TypeError:
            shown = str(value)
        shown = self._redact(shown)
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
        raise HarnessError("This case is closed. Start a new case with `kaiken new`.")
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
