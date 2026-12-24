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
- Send the request with the normal Host, then test `X-Forwarded-Host`, `X-Forwarded-Server`, `Forwarded`, `X-Original-URL` and `Host` changes only if scope and rules allow.
- Check where the value appears: password reset links, account emails, absolute links, canonical URLs, cache keys, redirects, OAuth issuer or routing.
- For reset poisoning, request a reset for your own test account, capture the delivered link and confirm the host is attacker-controlled. Do not request resets for real users.
- Switch between two valid hosts in scope to see which one the server trusts.

## Cache poisoning and deception
- Read cache headers: `Age`, `Cache-Control`, `Vary`, `X-Cache`, `CF-Cache-Status` and server-specific markers.
- Identify unkeyed inputs: extra headers, query parameters, cookies, method overrides and path normalization differences.
- Compare a request with a unique benign marker and check whether a second clean request receives the cached marker.
- Check web cache deception: a private page requested with a static suffix or path confusion technique. Only use your own test account and session.
- Never leave a poisoned response in a shared cache. Use a harmless marker, a unique test path where possible, and verify cleanup.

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
