---
name: cors
description: "Load when a target emits Access-Control-* headers or you need to test origin reflection, credentialed cross-origin reads, null origin and preflight policy."
---

# Cross-origin resource sharing

## When to use
- An API, SPA or sensitive endpoint emits `Access-Control-Allow-Origin` or responds to `OPTIONS` preflight requests.
- You suspect origin reflection, wildcard with credentials, suffix or prefix allowlist bugs, null origin trust or over-broad allowed methods and headers.
- Only test targets in recorded scope. Use an origin you control or the loopback callback listener; do not rely on a third-party site.

## Read the policy first
1. Send a normal request with `http_request` and record `Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials`, `Access-Control-Allow-Methods`, `Access-Control-Allow-Headers`, `Access-Control-Expose-Headers` and `Vary`.
2. Send a read-only GET with an `Origin` header from a test origin you control, for example `https://kaiken-test.example`. Expected safe result: no `Access-Control-Allow-Origin`, or only an explicit allowlisted origin; the test origin is not reflected. Vulnerable header pattern: the exact request origin is reflected together with `Access-Control-Allow-Credentials: true`.
3. `traffic_checks` reports passive CORS reflection over recorded responses as `Lead, not proof`. Use it to find candidates, then confirm in a browser.
4. A wildcard `Access-Control-Allow-Origin: *` without credentials is normal for public, unauthenticated data. It is not a finding unless the endpoint serves sensitive or user-specific data.

## Test steps and payload shapes
- Expected result baseline: the policy is checked against the exact request Origin and against a real browser read; a header alone is not proof of a cross-origin exposure.
### Origin reflection and allowlist bypasses
- Try these Origin values one at a time and compare answers with `http_diff`:
```text
Origin: https://kaiken-test.example
Origin: null
Origin: https://target.test.kaiken-test.example
Origin: https://kaiken-test.example.target.test
Origin: https://target.test:8443
Origin: https://target.test@kaiken-test.example
```
- Expected safe result: `Access-Control-Allow-Origin` is either absent or exactly matches a configured trusted origin; the preflight does not grant credentials to the test origin. Vulnerable result: the server reflects the test origin or matches it with a loose suffix, prefix or regex and allows credentials.
- `Origin: null` comes from sandboxed iframes, data URLs and some redirects. If the server reflects `null` with credentials, that is suspicious, but proof still needs a browser read from a null-origin context you control.

### Preflight
- Send an approved `OPTIONS` preflight with `Access-Control-Request-Method: PUT` or `DELETE` and `Access-Control-Request-Headers: authorization, content-type`. `OPTIONS` is read-only for `http_request` if it has no body and no test-like input; add approval if the preflight carries active-test headers.
- Expected safe result: only configured methods and headers are allowed, and `Access-Control-Allow-Credentials` is not paired with a wildcard. Vulnerable result: any origin with credentials can use write methods or sensitive headers. A permissive preflight is a lead until a cross-origin browser request actually reads private data or changes state.

### Browser proof
- Start the loopback callback listener with a controlled HTML page that fetches the target with credentials:
```text
oob_start(reply_content_type="text/html", reply_body="<script>fetch('{target_url}/api/me',{credentials:'include'}).then(r=>r.text()).then(t=>{document.title='READ:'+t.slice(0,80)})</script>")
oob_new_url(label="cors")
```
- Open the page with `browser(action="goto", url="...")`, then read `browser(action="evaluate", script="document.title")` and `snapshot`. Expected safe result: the browser blocks reading the response because `Access-Control-Allow-Origin` does not match the page origin; console shows a CORS error and the title stays unset. Vulnerable result: the title shows response data from the target, proving a credentialed cross-origin read from a page you control.
- The `browser` proxy allows the run's own loopback callback page and blocks other out-of-scope origins. It also enforces `http-write` for state-changing browser requests. Remember SameSite: a cross-site page from a different origin usually does not receive a `SameSite=Lax` or `Strict` cookie, so a credentialed read may fail even when the CORS header is permissive. Record the cookie's SameSite value and whether the cookie was sent. For non-cookie bearer auth, a cross-origin page cannot read the victim's storage automatically; state that precondition.

## Proof rule
- Proof requires a real browser cross-origin read or action with credentials from an origin you control: the response body is visible to the attacker page, or a state-changing cross-origin request succeeds. Capture the request headers, response CORS headers, browser console or DOM result, cookie behavior and request ids.
- A reflected `Access-Control-Allow-Origin` header without a browser-visible read or action is a lead. A public endpoint with `*` and no credentials is not a finding.
- Pair the exploit with a control request using a clean origin that the server rejects, and show that the victim test session was actually used.

## False positive check
- The endpoint is unauthenticated and serves public data.
- `Access-Control-Allow-Origin: *` is sent without `Access-Control-Allow-Credentials: true`.
- The server reflects an origin only on an error page or preflight from an origin it still rejects for the real request.
- The browser blocked the read because the origin did not match; a header in a raw curl-like response can look permissive while the browser still enforces it.
- The cookie was not sent because of SameSite, Secure or domain scope.
- The response was cached and served from a shared cache, not read cross-origin.
- The reflected value came from your own proxy or test fixture.

## Limitations
- The scope-checked `browser` blocks out-of-scope pages. Use the loopback callback listener with a custom HTML reply or a second in-scope origin; you cannot use an arbitrary external origin.
- The sandbox and browser do not provide a separate null-origin or sandboxed-iframe harness by default. Use `browser(action="evaluate")` to construct a sandboxed iframe from the controlled loopback page when needed, and record the result.
- `http_request` can send an `Origin` header but does not enforce CORS; only the browser proof shows what a real browser exposes.

## Retest property
- The server returns `Access-Control-Allow-Origin` only for exact configured origins, never pairs `*` with credentials, does not reflect `null`, restricts methods and headers, and sends `Vary: Origin`. The old browser read fails while legitimate cross-origin clients still work.

## Reporting notes
- Include the endpoint, request `Origin`, response CORS headers, cookie attributes, browser version, console result and whether a credentialed read or action occurred.
- State the impact in terms of the data or action reached, and note the SameSite or auth condition.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`) with an `Origin` header, `http_diff` (MCP: `kaiken_http_diff`), `traffic_checks` (MCP: `kaiken_traffic_checks`), `browser` (MCP: `kaiken_browser`), `oob_start` and `oob_new_url` (MCP: `kaiken_oob`), `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/api/me", headers={"Origin": "https://kaiken-test.example"})`; then `http_diff(baseline_id="REQ-1", comparison_id="REQ-2")`; for the browser proof run the `oob_start` page and `browser(action="goto", url="...")`.
- Approval: read-only GET and OPTIONS requests with no body need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).

## Sources
- WHATWG Fetch, CORS protocol: https://fetch.spec.whatwg.org/#http-cors-protocol
- MDN Cross-Origin Resource Sharing: https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS
- PortSwigger Web Security Academy, CORS: https://portswigger.net/web-security/cors
- OWASP WSTG, Testing Cross Origin Resource Sharing: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing
