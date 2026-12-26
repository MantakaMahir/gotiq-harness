---
name: clickjacking
description: "Load when a page with a sensitive action or consent form may be framed by another site, or when X-Frame-Options or CSP frame-ancestors is missing or weak."
---

# Clickjacking

## When to use
- A page contains a state-changing action authenticated by cookies: password or email change, delete, transfer, payout, API key creation, role change, OAuth consent or admin action.
- The response lacks `X-Frame-Options` or CSP `frame-ancestors`, or has a weak value such as `ALLOW-FROM`, `SAMEORIGIN` on a sibling-subdomain flow, or only on some routes.
- You need to prove that a victim can be tricked into clicking or typing in an invisible or disguised frame.
- Only test pages in recorded scope. A state-changing click needs approval and a test account you own.

## What to check
1. Fetch the page with `http_request` and inspect `X-Frame-Options` and `Content-Security-Policy` response headers. Note status and whether the page is a login shell, error page or the real action page.
2. `X-Frame-Options: DENY` or `SAMEORIGIN` blocks framing in modern browsers. `ALLOW-FROM` is obsolete and widely ignored. Multiple conflicting values may be treated as invalid.
3. CSP `frame-ancestors` overrides `X-Frame-Options` where both exist. Check the exact source list for `'none'`, `'self'`, allowed origins, wildcards and missing directive (falls back to no restriction unless set elsewhere).
4. Check whether framing is blocked only on the home page while the settings, OAuth consent or delete route is frameable. Test the exact action route, not only the root.
5. Check frame-busting JavaScript (`top !== self` redirects) as a defense layer, not as a header. Test with script enabled and disabled.
6. Check SameSite cookies. Cross-site iframes usually do not send `SameSite=Lax` or `Strict` cookies, so a missing header on a cookie-only action may need `SameSite=None` or a top-level navigation trick. Record the condition honestly.

## Test steps and payload shapes
- Start the loopback callback listener with a custom HTML page:
```text
oob_start(reply_content_type="text/html", reply_body="<iframe src='{target_url}/settings'></iframe>")
oob_new_url(label="frame")
```
- Or use any in-scope controlled page you own. The scope-checked `browser` blocks out-of-scope frames and allows only the run's own loopback callback page while the listener is running. Never use an out-of-scope attacker site.
- Open the demo page with `browser(action="goto", url="...")`, then take a `snapshot` or `screenshot`. Expected result with a proper defense: the browser refuses to frame the target or shows an empty blocked frame, and `browser` output notes the blocked request. Expected result without a defense: the target page loads inside the frame.
- For an overlay proof, use a harmless visual overlay on a page you control:
```html
<style>
  iframe { position: fixed; inset: 0; width: 100vw; height: 100vh; opacity: 0.15; z-index: 1; }
  .bait { position: absolute; top: 240px; left: 260px; z-index: 2; padding: 12px 24px; }
</style>
<iframe src="https://target.test/settings"></iframe>
<button class="bait">Continue</button>
```
- Expected result: the frame loads and the target's button sits under the bait button. Clicking the bait with `browser(action="click", selector=".bait")` triggers the target action only if the frame is interactive and cookies are sent. Verify with a before and after read of the test account state, and keep a control session where the same click is made without framing.
- For a drag or cursorjacking test, keep it in an isolated test page and stop if the victim UI is unclear.

## Proof rule
- Proof requires both: the target page actually renders inside an in-scope frame, and a real user-like interaction in the browser causes a protected state change, consent or data action on the victim test account. Capture the frame response headers, the browser screenshot or snapshot, the click action, the before and after state and the request ids.
- A missing `X-Frame-Options` or `frame-ancestors` header alone is a lead, not proof of clickjacking. A frameable marketing page with no sensitive action is not a finding.
- Pair the framed action with a control: the same action clicked directly or in a clean unframed session, and a page that should block framing.

## False positive check
- The page loads in the frame but the sensitive action is protected by another control, such as re-authentication, a CSRF token bound to the frame's origin or a confirmation dialog you did not pass.
- `SameSite=Lax` or `Strict` prevents the session cookie from being sent in the cross-site frame, so the frame shows a login page and no action occurs.
- The target sends `frame-ancestors 'none'` or `X-Frame-Options: DENY` and the browser blocks it; check console and blocked request notes.
- The frame is blocked by the scope-checked browser, not by the target. Test from an allowed in-scope page.
- The page is a static or logged-out view with no impact.
- The click changed only UI state, not server data or consent.

## Limitations
- The `browser` tool blocks out-of-scope origins and frames. Use the loopback callback listener with a custom HTML reply or a second in-scope controlled origin; you cannot load an arbitrary external attacker page.
- The browser needs the optional `browser` extra and Chromium installed. If it is unavailable, header and frame-policy analysis is a lead only.
- SameSite behavior and third-party cookie blocking vary by browser and version. State the browser used and any cookie condition tested.

## Retest property
- The protected page sends `X-Frame-Options: DENY` or a CSP `frame-ancestors` policy that excludes the attacker origin, the old frame fails to load, and the legitimate same-origin or allowed flow still works.

## Reporting notes
- Include the target route, response headers with cookies redacted, frame demo page, browser version, click sequence and before and after state on the test account.
- State the interaction required, the victim role and whether SameSite or another condition limits exploitability.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`) for headers, `browser` (MCP: `kaiken_browser`) for frame load and click proof, `oob_start` and `oob_new_url` (MCP: `kaiken_oob`) for the controlled HTML demo page, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/settings")`; then `oob_start(reply_content_type="text/html", reply_body="<iframe src=\"{target_url}/settings\"></iframe>")`, `oob_new_url(label="frame")`, `browser(action="goto", url="...")`, `browser(action="screenshot")`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).

## Sources
- OWASP Clickjacking Defense Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html
- MDN X-Frame-Options: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Frame-Options
- MDN CSP frame-ancestors: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/frame-ancestors
- W3C Content Security Policy Level 3: https://www.w3.org/TR/CSP3/
