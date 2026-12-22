---
name: authentication-jwt
description: "Load when testing login, sessions, password reset, MFA, OAuth tokens or JWT handling."
---

# Authentication and JWT

## When to use
- Login, signup, password reset, session cookies, remember-me tokens.
- Bearer tokens, OAuth/OIDC access tokens, refresh tokens, JWTs.
- MFA enrolment and step-up checks.
- Only test targets listed in recorded scope.

## Understand the surface
- List every auth entry point: login, logout, register, reset, invite, SSO callback, token refresh, MFA verify.
- Note the token format and where it is stored: cookie, localStorage, Authorization header.
- Decode a JWT header and payload. Record claims: sub, aud, iss, exp, role, tenant.
- Check cookie flags: HttpOnly, Secure, SameSite, Path, Domain.
- Note whether sessions are server-side or stateless.

## High-value probes
- Call a protected route with no token, an expired token, a malformed token (`Bearer abc`), and a token signed with a wrong key.
- Try a JWT with `alg` set to `none` and an empty signature.
- Test RS256 to HS256 key confusion when the server exposes a public key.
- Change a claim such as `sub` or `role` and keep the original signature. Expect rejection.
- After logout or password change, reuse the old token or session cookie.
- Request two password resets and compare tokens. Check randomness, single use and expiry.
- Skip the MFA step. Replay a used MFA code. Check whether email change or password change requires step-up.
- Compare login and reset responses for a known test account and a made-up one. Look at status, body and timing.

## Prove it
- With two test accounts you own, show that account A's token or session reaches account B's data or an admin-only action.
- Confirm with a clean request: the same call succeeds with the rightful identity's token, and the forged one should fail.
- A 200 response that contains only an error field is not a bypass. Read the body.
- For alg confusion, capture the full request and response plus proof that the server accepted the claimed identity.
- Missing cookie flags alone are a hardening note. Prove the attack path before calling it a finding.

## Retest property
- Every protected route rejects missing, expired, malformed and forged tokens, and logout or password change invalidates prior sessions. The old proof fails while a normal login still works.

## Reporting notes
- Capture request and response with tokens masked. Record token type, claim changed, endpoint and resulting identity.
- Avoid overclaiming: role names in a login response are not privilege escalation. A logged-in page with no sensitive data is not account takeover.
