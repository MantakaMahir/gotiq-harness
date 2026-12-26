---
name: oauth-sso-saml
description: "Load when a target uses OAuth, OIDC, social login, SSO callbacks, device code flow or account linking. Use the saml pack for SAML assertions."
---

# OAuth, OIDC and SSO

## When to use
- Login or signup with Google, GitHub, Microsoft, Okta, Auth0 or a custom OIDC provider.
- Account linking, invite acceptance, email verification and SSO domain rules.
- Authorization code, device authorization, refresh token and logout flows.
- Only test targets in recorded scope and accounts you control. Never attack a real identity provider or another tenant.
- For SAML assertions, signature wrapping and assertion replay, load the dedicated `saml` pack.

## OAuth and OIDC: map the flow
- Record `client_id`, `redirect_uri`, `response_type`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method` and callback behaviour.
- Note whether the client is public or confidential and whether PKCE is required. Read the discovery document from `/.well-known/openid-configuration` if in scope; it is public configuration, not a secret.
- Note how the app links an IdP identity to a local account: email match, verified email, `sub`, or a user-supplied field. Email match without verified email is a known takeover shape.
- Record which issuer and audience the client accepts, and whether one client trusts tokens from several issuers.

## OAuth and OIDC: high-value probes
1. **`redirect_uri` validation.** Try exact match, an extra path, a path traversal, a suffix trick, encoded characters, a fragment and an allowed open redirect on the client:
```text
https://target.test/authorize?client_id=CLIENT&response_type=code&scope=openid&redirect_uri=https://target.test/callback/extra
https://target.test/authorize?client_id=CLIENT&response_type=code&scope=openid&redirect_uri=https://target.test/callback/../attacker
https://target.test/authorize?client_id=CLIENT&response_type=code&scope=openid&redirect_uri=https://target.test/callback%2f..%2fattacker
```
   Expected safe result: the authorization server rejects any value that is not an exact registered URI and does not redirect with a code or token. Vulnerable result: the server redirects with a code or token to a destination you control or to an in-scope redirector. A permissive error page without a delivered code or token is only a lead.
2. **`state` and `nonce`.** Test a missing `state`, a static `state` reused across two logins, a `state` not bound to the browser session, and a missing or replayed `nonce` in an ID token. Expected safe result: the callback rejects missing or mismatched state and nonce and binds them to the session. Vulnerable result: a callback from another browser or a replayed ID token logs into the victim test account.
3. **PKCE downgrade and verification.** For a public client, try removing `code_challenge`, using `plain` when the server expects `S256`, reusing one `code_verifier` with a new code, and sending a missing or wrong verifier at the token endpoint. Expected safe result: the token endpoint requires the exact verifier and rejects downgrade. Vulnerable result: a stolen authorization code can be exchanged without the verifier.
4. **Code replay and injection.** Exchange the same authorization code twice, exchange a code issued for client A at client B, and exchange a code after its expiry. Expected safe result: single use, exact client binding and expiry. Vulnerable result: a second exchange or cross-client exchange yields tokens.
5. **Mix-up attack.** When a client trusts more than one IdP, take an authorization code or response issued by IdP A and present it to the token endpoint or callback path the client uses for IdP B. Check whether the client validates the issuer and token endpoint per IdP. Expected safe result: the client rejects a response whose issuer does not match the configured IdP and never sends the wrong code to the wrong token endpoint. Vulnerable result: a token issued by attacker-controlled IdP A is accepted as an identity from IdP B or for another test account.
6. **Token validation.** Send a token with the wrong audience, wrong issuer, missing signature, `alg:none`, an expired token or a token issued for another client. Expected safe result: rejection for `aud`, `iss`, signature and expiry. For JWT-specific payloads and key confusion, use the `authentication-jwt` pack.
7. **Device authorization grant.** When the app exposes a device flow, inspect the device authorization and token endpoints. Test whether an unapproved or expired `device_code` succeeds, whether the polling interval and expiry are enforced, and whether a test user_code can be approved under your own test account. Never phish a real person or approve another user's code. Expected safe result: tokens appear only after the user approves the exact code, once, and expire. Vulnerable result: token issuance without approval, code reuse or approval for a different device or scope.
8. **Login CSRF and consent CSRF.** Force a victim browser to finish a flow into an attacker-controlled test account or replay an approval request without state. Expected safe result: state and consent binding reject it. Vulnerable result: the victim's browser is logged into the test account and actions land there.
9. **Scope escalation, refresh and logout.** Request a scope the client is not allowed, use a refresh token after logout or password change, reuse a revoked refresh token, and test token revocation. Expected safe result: least privilege and revocation hold. Vulnerable result: tokens or scopes survive revocation.

- Expected result for the flow probes: each invalid redirect, state, nonce, PKCE or token case is rejected and delivers no session or code, while the genuine test-account login still succeeds as the control.

## OAuth and OIDC: SSO and domain rules
- Check whether local password login can bypass SSO, or whether an unverified email can enter an SSO domain.
- Check invite and email change flows for domain enforcement bypasses.
- Check whether admin role or group claims from the IdP are trusted without allowlists, and whether a role claim from one tenant is accepted by another.

## Proof rule
- Show a login, token exchange or callback that reaches the victim test account or an account you do not control, using your own second test account as the target.
- For mix-up or token reuse, show the issuer, audience, code or token structure redacted, the request sequence with request ids, and the resulting session or protected data.
- Pair the exploit with a normal login or token exchange that still works, and with a rejected control request (wrong state, wrong client or clean session).
- A permissive `redirect_uri` without a delivered code or token is only a lead, not proof.

## False positive check
- The redirect went only to an allowed client path or an in-scope host you control, with no code or token delivered to an attacker.
- The app is a single-page or native public client where PKCE is required and present; do not report public clients as a bug by themselves.
- The `state` was missing but the server still rejected the callback on a session or nonce check.
- The test token was issued to your own client for your own test account.
- Mix-up failed because the client validates the issuer or token endpoint even though configuration lists several IdPs.
- The error text looks permissive but no credential or session changed.

## Retest property
- Redirect URIs match exactly, state and nonce are verified and single-use, PKCE is required for public clients without downgrade, codes are single-use and bound to client and redirect URI, tokens are validated for issuer, audience and algorithm, and account linking requires verified ownership. The old exploit fails while normal SSO works.

## Reporting notes
- Include the full flow with requests in order, the trust boundary that broke and the affected identity. Redact codes, tokens, assertions and personal data.
- State the client type, provider, scopes, redirect URI test and any precondition such as an open redirect or email match.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `http_history` (MCP: `kaiken_http_history`), `http_diff` (MCP: `kaiken_http_diff`), `browser` (MCP: `kaiken_browser`) for the login redirect flow, `oob_start` (MCP: `kaiken_oob`) for a loopback callback page, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/authorize?client_id=CLIENT&response_type=code&scope=openid&redirect_uri={target_url}/callback&state=kaiken-test")`; callback checks with a session use `browser(action="goto", url="...")` and `http_diff` between the victim and control responses.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body (including token exchange POSTs and code redemption) needs the `http-write` approval; active tests need a hypothesis approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).

## Sources
- RFC 6749, The OAuth 2.0 Authorization Framework: https://www.rfc-editor.org/rfc/rfc6749
- RFC 7636, Proof Key for Code Exchange by OAuth Public Clients: https://www.rfc-editor.org/rfc/rfc7636
- RFC 8628, OAuth 2.0 Device Authorization Grant: https://www.rfc-editor.org/rfc/rfc8628
- RFC 9700, Best Current Practice for OAuth 2.0 Security: https://www.rfc-editor.org/rfc/rfc9700
- OpenID Connect Core 1.0: https://openid.net/specs/openid-connect-core-1_0.html
- OWASP Authorization Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
