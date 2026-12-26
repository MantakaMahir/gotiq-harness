---
name: header-injection
description: "Load for CRLF injection, HTTP response splitting, header injection through Location, Set-Cookie or Content-Disposition, and Host header poisoning of links, routing and caches."
---

# Header injection and response splitting

## When to use
- User input reaches a response header: `Location`, `Set-Cookie`, `Content-Disposition`, `Link`, `Refresh`, custom headers, redirect parameters or download file names.
- Input is reflected into an outbound header by a proxy, app framework, mailer or webhook.
- The app builds absolute links from `Host`, `X-Forwarded-Host`, `Forwarded`, `X-Forwarded-Server` or a base URL setting, for password reset, invite, OAuth or redirect flows.
- Only test targets in recorded scope. Do not poison a shared production cache or send resets to real users. Use your own test account and an isolated path.

## Test steps and payload shapes
- Expected result baseline: the safe response encodes or rejects line breaks and keeps links on the configured host; a vulnerable response adds a header, splits the body or changes a generated link. Compare every probe with a clean control that contains no line break or injected host.
### CRLF and response splitting
1. Find a parameter that appears in a response header: redirect `next` or `return` parameter, cookie values, download `filename`, `q` reflected in a header, or a webhook callback URL.
2. Baseline the request with `http_request` and record exact response headers. Expected normal result: one `Location` or one header line with the input encoded.
3. Send encoded line-break payloads one at a time:
```text
%0d%0aX-Kaiken-Injected: 1
%0aX-Kaiken-Injected: 1
%0d%0a%0d%0a<html><body>KAIKEN-SPLIT</body></html>
%250d%250aX-Kaiken-Injected: 1
%E5%98%8A%E5%98%8DX-Kaiken-Injected: 1
```
- Expected safe result: the server rejects the request, strips the line breaks or percent-encodes the value in the header, and the response contains no `X-Kaiken-Injected` header and no attacker-controlled body split. Vulnerable result: the response headers contain `X-Kaiken-Injected`, or the body contains `KAIKEN-SPLIT` outside the normal HTML as a second response.
- The last two lines test double decoding and Unicode line-break normalization. Use them only if the earlier single-encoded payload suggests the app decodes the value.
- If `http_request` refuses an encoded control character in the path or query as a test input, record the hypothesis and get approval. If the tool still refuses a raw control character, use `python_exec` or `terminal` with a raw `python3` socket to the recorded host and port after `shell-network` approval. `http_request` does not allow raw CR or LF in a header value.

### Header value injection
- Try injecting a second header through cookie values, `Set-Cookie` attributes, download `filename`, `Content-Disposition`, `Link` or `Refresh`. Expected safe result: quotes, semicolons and line breaks are encoded or rejected. Vulnerable result: an extra cookie attribute, a second header name or a changed `Location` appears.
- Check whether the injected value reflects in a raw response header but is later encoded by a proxy. Record which layer answered with a header such as `Server`, `Via` or proxy-specific names.

### Host header poisoning
- Test only hosts that are in recorded scope. `http_request` allows a `Host` header override only when the supplied host[:port] is itself in recorded scope; a Host for an out-of-scope host is refused. Test `X-Forwarded-Host`, `X-Forwarded-Server`, `Forwarded: host=...` and `X-Forwarded-Proto`.
- Check where the host value appears: password reset or invite links, account emails, absolute redirects, canonical URLs, cache keys, OAuth issuer or routing to an internal host. Expected safe result: generated links use a configured base URL and ignore request headers; routing ignores untrusted forwarded headers. Vulnerable result: a link or redirect you receive for your own test account points to the injected host, or the response body/headers contain the injected host in a security-relevant URL.
- For a reset link test, request a reset only for your own test account, capture the delivered link from your own test inbox or mail preview, and confirm the host. Do not request resets for real users. Record a control request with the normal Host and compare.
- Cache poisoning through a host header is covered with cache rules in the `cache-host-header-redirect` pack. A reflected host on an uncached error page with no link is not proof.

## Proof rule
- For CRLF or header injection, show the raw response bytes or recorded response headers containing the injected header or split body, with a distinct control without the encoded line break. A browser-confirmed second response or a server-side action caused by the injected header is proof.
- For Host header poisoning, show a real generated link or redirect for your own test account that points to the injected in-scope host, or show a second clean request receiving a cached poisoned response. Include both request ids and the host values used.
- A reflected host name in the body, an error string or a single `Location` echo is a lead, not proof, unless it changes a link, credential flow or cache response.

## False positive check
- The server percent-encodes or rejects the line breaks and no injected header appears.
- The injected text appears only in the body or a JSON string, not as a separate header or split response.
- A proxy or WAF stripped the header before the app saw it; record which layer blocked it.
- The Host value came from your own `Host` header to a host that is in scope, and the link points to that same normal host.
- The cache stores a separate key per host or includes `Vary: Host`/`Vary: X-Forwarded-Host`.
- The response is a static error page with no link, email or credential action.

## Limitations
- `http_request` blocks raw CR or LF in header values and hop-by-hop headers, and treats encoded control characters in paths as invalid. Use approved test-input requests for encoded query forms and a sandbox socket script for raw bytes; sandbox network needs the `shell-network` approval.
- `Host` header overrides through `http_request` must match an in-scope host[:port]. You cannot point `Host` at an out-of-scope attacker domain through Kaiken; use an in-scope test host as the attacker stand-in and record that condition.
- `X-Original-URL` and `X-Rewrite-URL` are path override headers, not host headers. They are refused while a path scope or deny rule exists. Do not confuse them with `Host` poisoning.

## Retest property
- Response headers encode or reject CR and LF, generated links use a configured base URL rather than request headers, forwarded headers are ignored for routing and links, and cache keys include every input that changes the response. The old injected header, split response or poisoned link no longer occurs while normal redirects and resets work.

## Reporting notes
- Include the exact request, encoded payload, raw response headers or body excerpt, reflected link, cache state if any, request ids and account used. Redact cookies, tokens and email addresses.
- Name the layer that injected or accepted the header and whether other users could be affected.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `http_history` (MCP: `kaiken_http_history`), `http_diff` (MCP: `kaiken_http_diff`), `http_body` (MCP: `kaiken_http_body`), `python_exec` and `terminal` (MCP: `kaiken_sandbox`) for raw socket CRLF probes, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/redirect?next=kaiken-baseline")`; after approval `http_request(method="GET", url="{target_url}/redirect?next=%0d%0aX-Kaiken-Injected%3A%201", hypothesis_id="H-1")`; for a Host test only an in-scope host: `http_request(method="GET", url="{target_url}/reset", headers={"Host": "test-host-in-scope.test"})`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; sandbox raw probes need `shell-network`; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).

## Sources
- OWASP HTTP Response Splitting: https://owasp.org/www-community/attacks/HTTP_Response_Splitting
- CWE-113, Improper Neutralization of CRLF Sequences in HTTP Headers: https://cwe.mitre.org/data/definitions/113.html
- CWE-93, Improper Neutralization of CRLF Sequences: https://cwe.mitre.org/data/definitions/93.html
- RFC 9110, HTTP Semantics: https://www.rfc-editor.org/rfc/rfc9110.html
- PortSwigger Web Security Academy, Host header attacks: https://portswigger.net/web-security/host-header
