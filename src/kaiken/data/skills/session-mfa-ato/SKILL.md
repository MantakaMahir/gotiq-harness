---
name: session-mfa-ato
description: "Load when testing sessions, logout, MFA and OTP, password reset, email change or account takeover chains."
---

# Sessions, MFA and account takeover

## When to use
- Login, logout, remember-me, session cookies or device sessions.
- MFA enrolment, OTP verification, recovery codes, step-up checks.
- Password reset, email change, invite and social recovery flows.
- Prove takeover only on test accounts you own. Keep active tests within scope and approvals.

## Session probes
- Compare the session identifier before and after login, password change, email change, role change and MFA completion. A pre-login id that survives login is session fixation.
- Reuse an old cookie or token after logout, password change and account disable. Note what actually gets revoked.
- Check cookie attributes: HttpOnly, Secure, SameSite, Path and Domain, and whether sibling subdomains can set cookies.
- Look for weak or predictable remember-me tokens, unsigned client-side session data and tokens without expiry or revocation.
- Test concurrent sessions and whether one session can view or revoke another.

## MFA and OTP probes
- Check whether MFA is required on every sensitive route, not only the UI: password change, email change, role or permission change, payout settings, API keys, recovery code regeneration.
- Try direct navigation to post-login URLs, skipping the MFA step, replaying an accepted code, and reusing a code from one account on another.
- Check code expiry, length, attempt limits and lockout behavior. Use a small number of attempts and stop.
- Test response manipulation: a client-side `mfa_required: false` flag or step counter in a cookie or body.
- Check recovery codes for reuse, predictability and reset. Check factor downgrade from app OTP to SMS or email.

## Password reset and recovery
- Compare responses for a known test account and a nonexistent one: status, text, length and timing.
- Inspect the reset token: length, randomness, single use, expiry, binding to the account or email parameter.
- Check whether the token is returned in the response, logged in a URL, reusable or still valid after a new request.
- Check host header and redirect poisoning of the reset link and whether the link can be leaked through referrer or caching.
- Check email change and social recovery for missing re-authentication, old-address notification and domain rules.

## Building the chain
- Map the pieces: user enumeration, reset or email-change token flaw, missing step-up, weak session invalidation.
- Combine only what you can demonstrate step by step with request ids. Prove the final step by reading account B's private data or performing an account B action with account A's session or token.
- Do not touch real customer accounts. Use a second test account as the victim.

## Prove it and retest
- Show a before and after identity change, the request that crossed the boundary and the protected data or action reached.
- For missing MFA, show the sensitive route succeeded without the challenge that another route enforces.
- Retest: old sessions are invalidated, reset tokens are single-use and bound, and every sensitive route enforces step-up. The old proof fails while normal login and MFA still work.

## Reporting notes
- Include the flow in order, the broken control and the exact impact on the account. Redact cookies, tokens, OTPs and personal data.
- Avoid reporting missing cookie flags alone unless a demonstrated theft or cross-site path exists.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `http_replay` (MCP: `kaiken_http_replay`), `http_diff` (MCP: `kaiken_http_diff`), `http_history` (MCP: `kaiken_http_history`), `http_cookies` (MCP: `kaiken_http_cookies`), `browser` (MCP: `kaiken_browser`), `oob_start` (MCP: `kaiken_oob`), `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/api/me", headers={"Cookie": "session=<user-b>"}, identity="custom")` for the victim baseline; after logout or password change replay the old session with `http_replay(request_id="REQ-1")` and compare with `http_diff`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body (including login, password change and reset POSTs) needs the `http-write` approval; active tests need a hypothesis approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
