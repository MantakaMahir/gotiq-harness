---
name: cache-host-header-redirect
description: "Load when a target sits behind a cache or CDN, builds URLs from headers, or has redirects and reset links."
---

# Cache, host headers and redirects

## When to use
- The app is behind a CDN or reverse proxy and emits cache headers.
- Password reset, invite, verification or OAuth links are built from request headers.
- Endpoints accept a redirect, next, return or callback parameter.
- Cache poisoning and host header attacks can affect other users. Get approval and use an isolated path or test account.

## Host header probes
- Send the request with the normal Host, then test `X-Forwarded-Host`, `X-Forwarded-Server`, `Forwarded` and `X-Forwarded-Proto`.
- `Host` header changes: `http_request` allows a `Host` override only when the supplied host[:port] is itself in recorded scope; an out-of-scope Host is refused. Switch between two valid in-scope hosts to see which one the server trusts.
- `X-Original-URL` and `X-Rewrite-URL` are path override headers, not a host header. They are refused while a path scope or deny rule exists, and they belong to path routing tests, not Host header poisoning.
- Check where the host value appears: password reset links, account emails, absolute links, canonical URLs, cache keys, redirects, OAuth issuer or routing.
- For reset poisoning, request a reset for your own test account, capture the delivered link and confirm the host is attacker-controlled in the in-scope test sense. Do not request resets for real users.
- Record whether a configured base URL or `Host`/forwarded header wins; compare a normal Host control request.

## Cache poisoning and deception
- Read cache headers: `Age`, `Cache-Control`, `Vary`, `X-Cache`, `CF-Cache-Status` and server-specific markers.
- Identify unkeyed inputs: extra headers, query parameters, cookies, method overrides and path normalization differences.
- Use a cache-buster on every request: a unique benign query parameter such as `?kaiken-cb=<random>` and a unique path when possible, so you do not hit or fill a shared cached entry. Record whether the response still shows `Age` or a cache hit.
- Compare a request with a unique benign marker and check whether a second clean request with the same cache-buster receives the cached marker. Never test shared production cache poisoning without explicit written approval.
- Check web cache deception: a private page requested with a static suffix or path confusion technique. Only use your own test account and session.
- Never leave a poisoned response in a shared cache. Use a harmless marker, a unique test path and cache-buster, and verify cleanup or wait for expiry.

## Open redirects
- Test common redirect parameters and form fields with a same-site path, a relative path, and an external URL only when it is your own controlled host in scope.
- Try path tricks: double slashes, backslashes, encoded characters, `@` authority tricks, scheme-relative values, `javascript:` or data schemes, CRLF where accepted.
- Check client-side redirects in scripts and meta refresh tags too.
- Chain open redirect with OAuth, password reset or SSO flows to see whether it becomes code or token theft.

## Prove it
- Cache poisoning proof: a clean second request receives the attacker-injected response. Show two request ids and the cache header transition.
- Host header proof: a real email or link your test account receives points to the injected host.
- Open redirect proof: the server responds with the redirect to the out-of-origin destination. If it only redirects to your own in-scope host, check whether chaining with a real credential flow raises impact.
- A reflected Host header on an error page with no cache and no link is not proof of impact.

## Retest property
- Cache keys include every input that changes the response, untrusted headers are not used for generated links, redirect targets are validated against an allowlist, and the old request no longer changes another user's response or link.

## Reporting notes
- Include the injected header or parameter, response markers and timing or cache state. Redact tokens and emails.
- Note whether other users could be affected and what cleanup was done.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `http_history` (MCP: `kaiken_http_history`), `http_diff` (MCP: `kaiken_http_diff`), `browser` (MCP: `kaiken_browser`) for redirect chains, `traffic_checks` (MCP: `kaiken_traffic_checks`) for passive header leads, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/redirect?next=kaiken-baseline&kaiken-cb=1")`; an approved host-header test uses only an in-scope host: `http_request(method="GET", url="{target_url}/reset?kaiken-cb=2", headers={"X-Forwarded-Host": "in-scope-test.test"})`; compare with `http_diff(baseline_id="REQ-1", comparison_id="REQ-2")`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
