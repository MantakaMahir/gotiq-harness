"""Optional Playwright browser tool for the own loop.

The browser is headless Chromium. Every request the page makes is checked
against the recorded scope before it leaves the machine; anything else is
aborted. The browser extra is optional: install `gotiq[browser]` and run
`playwright install chromium`.
"""

from __future__ import annotations

import contextlib
import importlib
import json
import os
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from gotiq.errors import HarnessError

BROWSER_INSTALL_HINT = (
    "Browser tool needs Playwright. Install the extra with `pip install 'gotiq[browser]'` or "
    "`uv tool install 'gotiq[all]'`, then run `playwright install chromium`."
)
MAX_TEXT_CHARS = 8_000
MAX_EVAL_CHARS = 8_000


class BrowserSession:
    def __init__(
        self,
        artifacts_dir: str | Path,
        check_url: Callable[[str], bool],
        *,
        timeout_ms: int = 10_000,
    ) -> None:
        self.artifacts_dir = Path(artifacts_dir)
        self.check_url = check_url
        self.timeout_ms = timeout_ms
        self._lock = threading.RLock()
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
            self._browser = self._playwright.chromium.launch(
                headless=True, args=["--disable-dev-shm-usage"]
            )
            self._context = self._browser.new_context(
                viewport={"width": 1280, "height": 800},
                user_agent="gotiq-browser/0.2",
            )
            self._context.route("**/*", self._route)
            self._page = self._context.new_page()
            self._page.set_default_timeout(self.timeout_ms)
            self._started = True
        except HarnessError:
            self.close()
            raise
        except Exception as exc:
            self.close()
            if "Executable doesn't exist" in str(exc) or "playwright install" in str(exc):
                raise HarnessError(f"{BROWSER_INSTALL_HINT} ({exc})") from None
            raise HarnessError(f"could not start the browser: {exc}") from None

    def _route(self, route: Any) -> None:
        url = str(route.request.url or "")
        if url.startswith(("about:", "data:", "blob:")):
            route.continue_()
            return
        try:
            allowed = self.check_url(url)
        except Exception:
            allowed = False
        if allowed:
            route.continue_()
        else:
            route.abort("blockedbyclient")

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
            f"URL: {url}\nTitle: {title}\n\nPage text (untrusted data):\n{shown}{note}\n\n"
            f"Interactive elements (untrusted data):\n{controls}"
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
            if not self.check_url(url):
                raise HarnessError(f"refused: {url} is outside recorded scope or denied")
        with self._lock:
            self._ensure()
            page = self._page
            timeout_ms = timeout or self.timeout_ms
            try:
                if action == "goto":
                    page.goto(url, timeout=timeout_ms, wait_until="load")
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

    def close(self) -> None:
        with contextlib.suppress(Exception):
            if self._context is not None:
                self._context.close()
        with contextlib.suppress(Exception):
            if self._browser is not None:
                self._browser.close()
        with contextlib.suppress(Exception):
            if self._playwright is not None:
                self._playwright.stop()
        self._playwright = None
        self._browser = None
        self._context = None
        self._page = None
        self._started = False


class BrowserManager:
    """Lazily start one browser per run and close it at the end."""

    def __init__(
        self,
        artifacts_dir: str | Path,
        check_url: Callable[[str], bool],
        *,
        enabled: bool = True,
    ) -> None:
        self.artifacts_dir = Path(artifacts_dir)
        self.check_url = check_url
        self.enabled = enabled
        self._session: BrowserSession | None = None
        self._lock = threading.Lock()

    def get(self) -> BrowserSession:
        if not self.enabled:
            raise HarnessError("browser tool is disabled")
        with self._lock:
            if self._session is None:
                self._session = BrowserSession(self.artifacts_dir, self.check_url)
            return self._session

    def act(self, action: str, **kwargs: Any) -> str:
        return self.get().act(action, **kwargs)

    def close(self) -> None:
        with self._lock:
            session = self._session
            self._session = None
        if session is not None:
            session.close()
