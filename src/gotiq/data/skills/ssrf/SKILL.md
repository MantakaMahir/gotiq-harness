---
name: ssrf
description: "Load when a feature makes the server fetch a URL, host, webhook, image, feed or file import."
---

# Server-side request forgery

## When to use
- URL fetch features: webhooks, link previews, image import, PDF renderers, feed readers.
- File or cloud storage imports from a URL.
- Inputs that accept hostnames, ports or redirects.
- Only test targets listed in recorded scope.

## Understand the surface
- Find every parameter that makes the server fetch a URL: url, uri, link, src, callback, avatar, webhook, import.
- Check validation: blocklist, allowlist, DNS lookup, scheme check, redirect handling.
- Note internal services reachable from the app: metadata endpoints, localhost ports, internal hostnames.
- Look for partial URLs where the server adds the scheme, and for parameters that join into one URL.

## High-value probes
- Use a callback listener you control, or a request bin provided by the program. Never point the target at third-party systems.
- Start with `http://127.0.0.1:1/` and look for timing or error differences that show a connection attempt.
- Confirm server-side fetch with a unique hostname or path on your listener.
- Test alternate schemes to see if the server accepts them: `file://`, `gopher://`, `dict://`, `ftp://`.
- Redirect test: a URL you control answers 302 to `http://127.0.0.1:1/`. Check whether the server follows it.
- Blocklist bypass shapes: decimal or hex IP (`2130706433`), IPv6 `[::1]`, DNS names resolving to loopback, `@` and fragment tricks, mixed case schemes.
- Try embedded credentials in the URL (`http://user@127.0.0.1:1/`) and trailing dots in hostnames.
- For cloud targets, check whether the metadata address is reachable. Confirm connectivity only. Do not attempt credential theft.

## Prove it
- An out-of-band callback from the target server is the cleanest proof. Capture timestamp, source IP and path.
- For blind SSRF, show a unique hostname or path hit that only the server could generate.
- For localhost access, show a differing response or timing that confirms a connection attempt.
- DNS-only callbacks prove resolution and are weaker. State that limit.
- Error messages naming internal hosts can support the finding.

## Retest property
- The server rejects or ignores internal, loopback, link-local and non-allowed destinations, including after redirects. The old callback or timing proof no longer occurs.

## Reporting notes
- Include the request, redirect chain and callback log. Redact internal hostnames and any metadata content.
- Avoid claiming cloud credential access without a demonstrated credential response. Keep impact to what was actually fetched.
