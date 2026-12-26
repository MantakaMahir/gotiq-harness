---
name: passkeys
description: "Load when testing WebAuthn or passkey registration, assertion verification, challenge and origin binding, sign count, credential recovery or fallback login."
---

# Passkeys and WebAuthn

## When to use
- Login or step-up with a passkey, security key or platform authenticator using WebAuthn.
- Registration and assertion endpoints that return `PublicKeyCredentialCreationOptions` or `PublicKeyCredentialRequestOptions`.
- Fallback flows: password, email link, OTP, recovery codes, account linking or device enrollment.
- Only test accounts and browsers you own or the engagement provides. Never attempt to enroll a real user's authenticator or overwrite real credentials.

## Map the ceremony
1. Call the registration options endpoint and the login options endpoint with `http_request`. Record fields: `challenge`, `rp.id`, `rp.name`, `user.id`, `user.name`, `pubKeyCredParams`, `timeout`, `excludeCredentials`, `authenticatorSelection` and `allowCredentials`.
2. Expected safe result: a fresh random challenge per request, `rp.id` matches the configured site domain, `pubKeyCredParams` allows only modern algorithms, and `user.id` is opaque and not another user's email or id. A static challenge, an `rp.id` that does not cover the origin, or a wildcard RP id is a lead.
3. Note how the server verifies the assertion: expected challenge, expected origin, `rpIdHash`, credential public key, `signCount`, user handle, UV/UP flags and credential revocation.
4. Note fallback paths: can an attacker bypass passkeys with a password reset, email change, OTP, recovery code or linking flow? Does adding a passkey require an existing session or step-up?

## Test steps and payload shapes
- Expected result baseline: every test below compares a changed property that the server should reject against the genuine test credential control that must succeed. If the genuine control fails, fix your authenticator or fixture before judging the probe.
### Registration and assertion response structure
- A captured WebAuthn response has this shape. Decode fields locally with Python and redact real authenticator data:
```json
{
  "id": "credential-id",
  "rawId": "credential-id",
  "type": "public-key",
  "response": {
    "clientDataJSON": "base64url({\"type\":\"webauthn.get\",\"challenge\":\"...\",\"origin\":\"https://target.test\",\"crossOrigin\":false})",
    "authenticatorData": "base64url(rpIdHash || flags || signCount || ...)",
    "signature": "base64url(signature)",
    "userHandle": "base64url(user-id)"
  }
}
```
- Expected safe result: the server decodes `clientDataJSON`, checks `type`, exact `challenge`, exact `origin` or allowed origins, `rpIdHash == SHA-256(rp.id)`, and the signature over `authenticatorData || SHA-256(clientDataJSON)` with the stored credential public key. Any mismatch is rejected with no session or credential change.

### Challenge, origin and RP ID binding
- Replay the same assertion twice with the same `challenge`. Expected safe result: the second request is rejected because challenges are single-use and expire. Vulnerable result: the assertion is accepted twice, creating two sessions or two credential updates.
- Change `clientDataJSON.origin` to another origin you control and re-encode the field. Without the private key the signature will also fail; if the server verifies the origin before signature, an error difference is a lead. With your own test key, sign the modified payload over the new origin. Expected safe result: rejection because origin does not match `rp.id` or the configured origin allowlist. Vulnerable result: the server accepts an assertion from an unrecognized origin.
- Test `crossOrigin: true` and iframe contexts against your own test credential. Expected safe result: the server rejects cross-origin assertions unless explicitly configured.
- Send a credential with a different `rpIdHash` for the same credential id. Expected safe result: rejection.

### Sign count, user handle and credential confusion
- Replay an older assertion with a lower `signCount` than the stored value. Expected safe result: rejection or a counter update with a warning; some authenticators always report 0 (for example many platform passkeys), so sign count alone is not a universal oracle. Record whether the authenticator uses a counter.
- Replace `userHandle` with another test user's handle or omit it. Expected safe result: the server resolves the user from the stored credential id and rejects a mismatched handle. Vulnerable result: the assertion logs into the wrong test account.
- Use a credential id registered to test account A while claiming test account B in the request body. Expected safe result: credential binding wins. Vulnerable result: account B's session is issued or account A's credential is attached to B.
- Test unknown or revoked credential ids. Expected safe result: denial. Check whether error text distinguishes valid from unknown credential ids, and prove only a real account or credential effect.

### Attestation and policy
- Check whether registration accepts any attestation or requires a specific one. Expected safe result: policy matches the threat model; `none` attestation is normal for consumer passkeys. A missing attestation check is only a finding when the stated policy requires it.
- Check `excludeCredentials` and whether a user can register an unlimited number of passkeys without re-authentication. Expected safe result: duplicate credentials are refused or step-up is required for adding a new authenticator.

### Recovery and fallback
- Inspect password reset, email change, OTP and recovery code paths for a way to remove or bypass passkeys with weaker authentication. Expected safe result: passkey removal and recovery require the same or stronger authentication and notify the user. Vulnerable result: a reset token or OTP alone removes a passkey or logs into a passkey-only account. Use your own test account.
- Check device enrollment and QR or cross-device flows for challenge reuse across sessions. Expected safe result: each ceremony has its own challenge bound to the session.

## Proof rule
- Show a recorded registration or assertion request that the server accepted with a changed property the server promised to check: reused challenge, wrong origin, wrong `rp.id` hash, wrong user handle, wrong credential owner or a downgraded recovery path. Pair it with a control that uses the genuine test credential and succeeds, and a rejected control with the property changed.
- A static challenge or an origin mismatch that is rejected is a lead, not proof. Proof requires the protected session, credential or account state to change.
- Never claim a passkey bypass from a client-side option change alone; show the server-issued session or accepted credential change.

## False positive check
- The assertion was rejected and the error was only verbose or confusing.
- The credential belongs to your own test account and the server correctly bound it to that account.
- The origin was accepted because it is an explicitly allowed sibling origin or a documented test origin.
- The sign count did not increase because the authenticator always reports zero. This is normal for synced passkeys; do not report it as a bug by itself.
- Recovery worked only because you used a valid recovery token issued to your own account.
- The browser or device virtual authenticator made the request look different from a real passkey.

## Limitations
- Neither the sandbox image nor the Kaiken browser tool includes a WebAuthn virtual authenticator or authenticator emulator. Creating a genuine signed assertion needs your own test passkey on a device or an operator-provided authenticator setup.
- You can still inspect options endpoints, decode and compare responses with Python, replay recorded assertions and test server-side verification rules with your own test credential.
- Cross-device QR and platform biometric dialogs cannot be driven by the headless `browser` tool. State what you could not execute.

## Retest property
- Each challenge is single-use and bound to the session, origin and RP ID checks reject modified client data, credentials are bound to their user handle and credential id, sign count or authenticator policy is enforced, and recovery requires equivalent step-up. The old accepted assertion or recovery path fails while a genuine passkey login still works.

## Reporting notes
- Include the ceremony, endpoint, options or assertion fields with signatures and user handles redacted, the modified property, response status, resulting session or state and the control credential result.
- State the authenticator and browser used and what was simulated versus genuinely signed.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`) for options and assertion endpoints, `http_replay` (MCP: `kaiken_http_replay`), `http_diff` (MCP: `kaiken_http_diff`), `python_exec` (MCP: `kaiken_sandbox`) for base64url decoding and comparing fields, `browser` (MCP: `kaiken_browser`) for the page flow, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/webauthn/login/options")`; the assertion POST needs approval: `http_request(method="POST", url="{target_url}/webauthn/login/verify", headers={"Content-Type": "application/json"}, body="{\"id\":\"...\",\"type\":\"public-key\",\"response\":{...}}", hypothesis_id="H-1")`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body (including registration and assertion verification) needs the `http-write` approval; active tests need a hypothesis approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).

## Sources
- W3C Web Authentication Level 2: https://www.w3.org/TR/webauthn-2/
- FIDO Alliance passkeys: https://fidoalliance.org/passkeys/
- OWASP Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
- MDN PublicKeyCredential: https://developer.mozilla.org/en-US/docs/Web/API/PublicKeyCredential
