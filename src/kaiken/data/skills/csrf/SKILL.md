---
name: csrf
description: "Load when state-changing actions rely on cookies and may accept cross-site requests, including SameSite Lax and the Chrome Lax+POST window."
---

# Cross-site request forgery

## When to use
- State-changing actions authenticated by cookies: email change, password change, transfers, settings, admin actions.
- APIs that accept simple content types and rely on ambient cookies.
- Only test targets listed in recorded scope and actions on test accounts you own.

## Understand the surface
- Check session cookie attributes: SameSite (Lax, Strict, None), Secure, Domain, Path and whether the cookie is host-only.
- Note whether state changes require a CSRF token, a custom header, an Origin or Referer check, or re-authentication.
- List accepted methods and content types per action. JSON endpoints can break when sent as form data, while some frameworks parse `text/plain` or form-encoded bodies into the same model.
- Check token validation: tied to the session, per request, reusable across sessions, or not checked.
- SameSite=Lax still allows cookies on top-level GET navigation. Look for state changes on GET.
- Chrome has a Lax+POST window: a cookie set without `SameSite` or with `Lax` may be sent on a top-level cross-site POST for up to about two minutes after it was created. Test with a freshly logged-in test session and record the browser version and cookie age; do not assume modern SameSite blocks every cross-site POST.

## High-value probes
- Remove the CSRF token, send an empty one, send another user's token from your second test account, and send a token from an old session.
- Change content type from `application/json` to `text/plain` or `application/x-www-form-urlencoded` and see whether the server accepts the same action. A simple request with `text/plain` can avoid a CORS preflight.
- Add `X-HTTP-Method-Override` or use GET on an action that expects POST. A body or method override needs the `http-write` approval through Kaiken tools.
- Check whether Origin and Referer are enforced. Omit them, send a sibling subdomain that is also in scope, and send a null or malformed Origin.
- Test login CSRF and logout CSRF separately from action CSRF.
- On JSON APIs, check for a CORS misconfiguration or a null Origin acceptance that allows cross-origin reads; use the `cors` pack for the browser read proof.

## Building an in-scope PoC page
- The scope-checked `browser` refuses out-of-scope pages, so do not try to host the PoC on an arbitrary loopback server outside Kaiken or on an external site. Use one of these allowed approaches instead:
  1. **Loopback callback listener.** Start `oob_start` with a custom HTML reply: `reply_content_type="text/html"` and a `reply_body` containing the form or script. Call `oob_new_url(label="csrf-poc")` and open that URL with `browser(action="goto", url="...")`. The browser allows the run's own loopback callback port while the listener is running.
  2. **A second in-scope test origin** authorized by the program, for example a staging app host already in scope. Put the test page there if you control it.
- Example auto-submitting form body served from the callback listener:
```html
<form id="f" method="POST" action="{target_url}/settings/email">
  <input name="email" value="attacker-test@example.test">
  <input name="csrf" value="">
</form>
<script>document.getElementById('f').submit()</script>
```
- Expected safe result: the target rejects the cross-site action, the victim test account's email or setting stays unchanged, and the response is a denial or requires a token. Vulnerable result: the server accepts the request without a valid token and the setting changes.
- Check whether the browser actually sent the session cookie. On the callback page, a cross-site form POST to the target is governed by SameSite. If the cookie is `SameSite=Strict` or `Lax` and older than the Lax+POST window, the cookie may be absent and the action is anonymous. Record the cookie attributes, browser version and whether the request was authenticated. Use a fresh test login for the Lax+POST check.
- After the browser action, read the target state with a separate `http_request` as the victim test account. Show before and after values and keep request ids.

## Proof rule
- Show a state change caused by a cross-site request without attacker knowledge of the token, on a test account you own. Record the server state before and after, the cross-site page, the browser action and proof that the session cookie was sent.
- In a real browser with `browser`, confirm the cookie is sent in the cross-site context. SameSite may block it; that is a control, not a failure of the test.
- A missing token that is still rejected by an Origin, Referer or same-site check is not a finding.
- Login CSRF has limited impact. Spell out what the victim loses, such as actions landing in the attacker's test account or a forced logout.

## False positive check
- The action still requires a token that the PoC did not include, or the server rejects the missing or wrong token.
- Origin or Referer validation rejects the cross-site request even without a token.
- SameSite blocked the session cookie so the request was unauthenticated and changed nothing.
- The action is a GET with no state change, or the page is a login form with no protected effect.
- The state change came from your own test request sent directly, not from the cross-site context.
- A 200 HTML response is only a login page or error shell; check server state.

## Retest property
- State-changing requests without a valid session-bound token or from a foreign Origin are rejected, cross-site cookies do not carry out actions, and the victim test account's state stays unchanged when the PoC page is opened. Normal in-app actions still work.

## Reporting notes
- Include the in-scope PoC page, the exact request and headers with cookies redacted, cookie attributes, browser version, before and after state and request ids.
- Avoid claiming CSRF on unauthenticated endpoints or on actions with no security impact.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `http_diff` (MCP: `kaiken_http_diff`), `oob_start`, `oob_new_url` and `oob_poll` (MCP: `kaiken_oob`) for the in-scope PoC page, `browser` (MCP: `kaiken_browser`) for the cross-site action, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/settings")` for baseline state; `oob_start(reply_content_type="text/html", reply_body="<form method='POST' action='{target_url}/settings/email'>...</form>")`, `oob_new_url(label="csrf-poc")`, `browser(action="goto", url="...")`; then read state again with `http_request` and compare with `http_diff`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body (including the CSRF action) needs the `http-write` approval; active tests need a hypothesis approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).

## Sources
- OWASP Cross-Site Request Forgery Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- OWASP WSTG, Testing for Cross Site Request Forgery: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/05-Testing_for_Cross_Site_Request_Forgery
- PortSwigger Web Security Academy, CSRF: https://portswigger.net/web-security/csrf
- MDN SameSite cookies: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie/SameSite
