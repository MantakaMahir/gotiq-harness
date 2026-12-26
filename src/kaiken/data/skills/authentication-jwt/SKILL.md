---
name: authentication-jwt
description: "Load when testing login, sessions, JWT or OAuth tokens, weak passwords, password reset, MFA or token validation."
---

# Authentication and JWT

## When to use
- Login, signup, password reset, session cookies, remember-me tokens.
- Bearer tokens, OAuth and OIDC access tokens, refresh tokens and JWTs.
- MFA enrolment, step-up checks, token refresh and logout.
- Weak password and credential checks on approved test accounts only.
- Only test targets listed in recorded scope.

## Understand the surface
- List every auth entry point: login, logout, register, reset, invite, SSO callback, token refresh, MFA verify and device token endpoints.
- Note the token format and where it is stored: cookie, localStorage, Authorization header, mobile storage. Record cookie flags: HttpOnly, Secure, SameSite, Path, Domain.
- Decode a sample JWT header and payload locally. Record algorithm, key id and claims: `sub`, `aud`, `iss`, `exp`, `nbf`, `iat`, `jti`, `role`, `tenant`, `scope`. Decoding is local; do not paste a live token into notes.
- Find the key discovery endpoint: `/.well-known/openid-configuration`, `/.well-known/jwks.json`, certificate endpoints or a public key published in docs. Fetch it read-only if in scope.
- Note whether sessions are server-side or stateless. Check logout, password change, role change and MFA completion for session invalidation.
- Compare login and reset responses for a known test account and a made-up one: status, body, headers and timing. A single timing sample is not proof.

## High-value probes
### Algorithm and signature handling
1. **`alg: none` variants.** Change the header to `{"alg":"none","typ":"JWT"}`, then also test `"none"` case variants, empty `alg` and an empty signature segment. Example header and payload shape:
```json
{"alg":"none","typ":"JWT"}
{"sub":"victim-test-user","role":"admin","aud":"target-api","iss":"https://issuer.example"}
```
   Expected safe result: 401 or 403 with no protected data; the server rejects unsigned tokens and requires a configured algorithm. Vulnerable result: the token is accepted and reaches the victim test account or an admin action.
2. **RS256 to HS256 key confusion.** When the server verifies RS256 tokens with a public key, try a token with header `{"alg":"HS256","typ":"JWT"}` signed with HMAC-SHA256 using the server's public key bytes (PEM or DER) as the secret. Build it locally with the standard library:
```python
import base64, hashlib, hmac, json


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


header = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
payload = b64(json.dumps({"sub": "victim-test", "role": "admin"}).encode())
public_key_bytes = open("server-public.pem", "rb").read()  # from an in-scope public endpoint
sig = b64(hmac.new(public_key_bytes, f"{header}.{payload}".encode(), hashlib.sha256).digest())
print(f"{header}.{payload}.{sig}")
```
   Expected safe result: rejection because the server pins RS256 and does not use the public key as an HMAC secret. Vulnerable result: the HS256 token signed with the public key verifies and reaches protected data.
3. **`kid` header injection.** Try a key id that selects another key or breaks the key lookup:
```json
{"alg":"HS256","kid":"../../../../../../dev/null"}
{"alg":"HS256","kid":"' UNION SELECT 'kaiken-key'--"}
{"alg":"RS256","kid":"../../../../etc/passwd"}
```
   Expected safe result: unknown `kid` is rejected, path traversal resolves only inside a fixed key directory, and SQL or command characters are parameterized or rejected. Vulnerable result: the server loads a key you control (for example `/dev/null` or a known file), or accepts a token signed with a key derived from the injected value. Prove only on your own test service with harmless paths.
4. **`jku` and `x5u` URL injection.** Add a header field `jku` or `x5u` pointing at a URL you control with a harmless JWKS or certificate response:
```json
{"alg":"RS256","kid":"kaiken-test","jku":"http://127.0.0.1:9000/jwks.json"}
```
   Start `oob_start` and poll with `oob_poll`. Expected safe result: the server ignores untrusted `jku`/`x5u` hosts, keeps an allowlist of key origins, and no callback arrives. Vulnerable result: the target fetches your URL or accepts a token from your key for a protected account. A callback alone is a lead; accepting the attacker-signed token is proof.
5. **Embedded `jwk` header.** Send a header with an attacker-generated public key:
```json
{"alg":"RS256","jwk":{"kty":"RSA","kid":"kaiken-test","n":"...","e":"AQAB"}}
```
   Expected safe result: the server ignores an embedded `jwk` and uses only a trusted, configured key set. Vulnerable result: the server trusts the embedded key and accepts a token you signed. Use a disposable lab key pair, not a real identity provider.

### Claims and time
6. **`aud` and `iss` mismatch.** Use a token issued for a different audience or issuer, such as a token for client B sent to API A, or a token from a test issuer with a changed `iss`. Expected safe result: the server validates the exact audience and issuer and rejects with 401 or 403. Vulnerable result: cross-service token reuse reaches API A's data or actions. Check token validation for the exact `aud` list and normalized issuer URL.
7. **Expiry and replay.** Test an expired token (`exp` in the past), a token with `nbf` in the future, a token with no `exp`, a token with a very long lifetime and the same token replayed after logout. Expected safe result: rejection or revocation; no reuse after logout. A small clock skew allowance is normal; state the skew you observe.
8. **Claim tampering with the original signature.** Change `sub`, `role`, `tenant` or `aud` and keep the original signature. Expected safe result: rejection. A 200 with only an error field is not a bypass; read the body.
9. **Signature stripping and malformed tokens.** Send no token, a malformed token (`Bearer abc`), a token signed with a wrong key and a token with a valid structure but a different key id. Expected result: rejection with no protected data.
- Expected result for the whole algorithm and claim group: every modified or forged token is rejected with 401 or 403 and no protected data, while the genuine token still reaches the test account as the control.

### Sessions, reset and MFA
- Reuse an old cookie or token after logout, password change and account disable. Record what actually gets revoked.
- Request two password resets for your own test account and compare token length, randomness, single use, expiry and binding to the account or email parameter. Check whether the token is returned in a response or reused after a new request.
- Skip the MFA step, replay a used code, and check whether email change, password change, payout settings and API key creation require step-up. A client-side `mfa_required: false` or step counter is a lead until the server action succeeds.
- Check recovery codes for reuse, predictability and reset, and test factor downgrade from app code to SMS or email with a small number of attempts.

### Weak password and credential checks
- Test default and weak credentials only on test accounts or explicitly approved login endpoints. Never spray production users or use breached credential lists against real accounts.
- Before any password guess sequence, check rate limit, lockout, CAPTCHA, MFA and account recovery. Use a small approved list and stop on lockout.
- Password policy baseline: minimum length for single-factor use, screening against common and breached passwords, support for long passphrases, no silent truncation. Missing complexity rules alone are not a vulnerability.
- Prove weak credentials only by logging in with the test account and reaching data that account owns. State the attempt count, window and observed lockout rule.

## Proof rule
- With two test accounts you own, show that account A's token or session reaches account B's data or an admin-only action, or that a forged token with a changed header or claim is accepted as another identity.
- For `alg:none`, key confusion, `kid`, `jku`, `x5u`, `jwk` or weak secret findings, capture the full request, the forged token structure with signature and secret redacted, the server response and proof that the server accepted the claimed identity.
- Pair the exploit with a clean control request: the same call with the rightful identity's token succeeds, and the unmodified or wrongly signed token is rejected. Record both request ids.
- For weak credentials or MFA bypass, show the sensitive route or account state reached without the control that another route enforces.
- Missing cookie flags alone are a hardening note. Prove the theft or cross-site path before calling it a finding.

## False positive check
- The token was accepted but the response contains only an error, a login page or public data.
- The forged token worked only because the test endpoint is a mock or lacks the production verifier. Compare with the real protected route.
- The `kid`, `jku` or `x5u` payload was rejected and the callback came from your own browser or test client.
- The token was issued for the same audience or issuer under a different spelling that the server normalizes correctly.
- The session survived logout because logout only cleared the client cookie while the token is stateless; report the server-side revocation gap only with a recorded accepted request after logout.
- A role name in a login response is not privilege escalation. A logged-in page with no sensitive data is not account takeover.
- A timestamp difference is clock skew or network jitter; repeat with a control and check the allowed skew.

## Retest property
- Every protected route rejects missing, expired, malformed and forged tokens, pins the accepted algorithms and keys, validates `aud`, `iss`, `exp` and `kid` against trusted configuration, and logout or password change invalidates prior sessions. The old proof fails while a normal login still works.

## Reporting notes
- Capture request and response with tokens masked. Record token type, algorithm, header or claim changed, endpoint, resulting identity and approval references.
- Avoid overclaiming: state the exact account or data reached and what you did not test.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `http_replay` (MCP: `kaiken_http_replay`), `http_diff` (MCP: `kaiken_http_diff`), `http_batch` (MCP: `kaiken_http_batch`), `oob_start` and `oob_poll` (MCP: `kaiken_oob`), `python_exec` (MCP: `kaiken_sandbox`), `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/api/me", headers={"Authorization": "Bearer <token>"})`; for an approved login test `http_request(method="POST", url="{target_url}/login", headers={"Content-Type": "application/json"}, body="{\"username\":\"test-user\",\"password\":\"...\"}", hypothesis_id="H-1")`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body (including login POST and token exchange) needs the `http-write` approval; active tests need a hypothesis approval; concurrent attempts with `http_batch` need an active-tests or write-tests grant; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).

## Sources
- RFC 7519, JSON Web Token: https://www.rfc-editor.org/rfc/rfc7519
- RFC 7515, JSON Web Signature: https://www.rfc-editor.org/rfc/rfc7515
- RFC 7517, JSON Web Key: https://www.rfc-editor.org/rfc/rfc7517
- RFC 8725, JSON Web Token Best Current Practices: https://www.rfc-editor.org/rfc/rfc8725
- OWASP JSON Web Token Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html
- PortSwigger Web Security Academy, JWT attacks: https://portswigger.net/web-security/jwt
