---
name: csrf
description: "Load when state-changing actions rely on cookies and may accept cross-site requests."
---

# Cross-site request forgery

## When to use
- State-changing actions authenticated by cookies: email change, password change, transfers, settings.
- APIs that accept simple content types and rely on ambient cookies.
- Only test targets listed in recorded scope.

## Understand the surface
- Check session cookie attributes: SameSite (Lax, Strict, None), Secure, Domain.
- Note whether state changes require a CSRF token, a custom header, or an Origin/Referer check.
- List accepted methods and content types per action. JSON endpoints can break when sent as form data.
- Check token validation: tied to session, per request, or not checked.
- SameSite=Lax still allows top-level GET navigation. Look for state changes on GET.

## High-value probes
- Remove the CSRF token, send an empty one, and send another user's token.
- Change content type from `application/json` to `text/plain` or `application/x-www-form-urlencoded` and see if the server accepts it.
- Add `X-HTTP-Method-Override` or use GET on an action that expects POST.
- With a test account you own, build an HTML page on localhost that submits a form to the target.
- Check whether Origin and Referer are enforced. Omit them, and try a sibling subdomain if it is in scope.
- Test login CSRF and logout CSRF separately from action CSRF.
- On JSON APIs, check for a CORS misconfiguration or a null Origin acceptance that allows cross-origin reads.

## Prove it
- Show a state change caused by a cross-site request without attacker knowledge of the token. Read server state before and after.
- In a real browser, confirm the cookie is sent in the cross-site context. SameSite may block it.
- A missing token that is still rejected by an Origin check is not a finding.
- Login CSRF has limited impact. Spell out what the victim loses.

## Retest property
- State-changing requests without a valid token or from a foreign Origin are rejected, and the victim's state stays unchanged when the PoC page is opened.

## Reporting notes
- Include the PoC HTML, request headers with cookies redacted, and before and after state.
- Avoid claiming CSRF on unauthenticated endpoints or on actions with no security impact.
