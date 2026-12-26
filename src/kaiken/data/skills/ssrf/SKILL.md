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
- Use the Kaiken callback listener: `oob_start()` to start it, `oob_new_url(label="ssrf")` for a unique URL, `oob_poll()` to watch hits and `oob_stop()` when finished. You can also use an in-scope controlled callback host provided by the program. Never point the target at third-party systems.
- Listener limits: it accepts HTTP only and binds to loopback by default (`127.0.0.1` or `::1`). It cannot receive DNS callbacks. A remote target cannot call back to loopback unless the operator starts the MCP server with `--oob-network` and a reachable `public_url`; otherwise use an in-scope HTTP callback host.
- Start with `http://127.0.0.1:1/` in the vulnerable parameter and look for timing or error differences that show a connection attempt against the target's own loopback, not your listener. Keep the control request with a normal URL.
- Confirm server-side fetch with a unique path on the listener or in-scope callback host. Expected safe result: the server blocks the internal address and no callback arrives. Vulnerable result: the listener records a request with your token, timestamp and source address.
- Test alternate schemes to see if the server accepts them: `file://`, `gopher://`, `dict://`, `ftp://`. A `gopher://` hit to an approved in-scope service is a lead; do not pivot to third-party hosts.
- Redirect test: start `oob_start(reply_status=302, reply_location="http://127.0.0.1:1/")` or use an approved in-scope redirect endpoint. Check whether the server follows the redirect to the internal target. Expected safe result: redirect destinations are revalidated or blocked.
- Blocklist bypass shapes: decimal or hex IP (`2130706433`), IPv6 `[::1]`, DNS names resolving to loopback, `@` and fragment tricks, mixed case schemes.
- Try embedded credentials in the URL (`http://user@127.0.0.1:1/`) and trailing dots in hostnames.
- For cloud targets, check whether the metadata address is reachable only when it is explicitly in recorded scope. Confirm connectivity or a single safe identity field only. Do not attempt credential theft. See the `cloud-and-secrets` and `cloud-providers` packs for the AWS IMDSv1 versus IMDSv2, GCP `Metadata-Flavor: Google` and Azure `Metadata: true` differences.

## Prove it
- An out-of-band HTTP callback from the target server to your listener or in-scope callback host is the cleanest proof. Capture timestamp, source address and path, and keep the control request with a non-callback URL.
- For blind SSRF, show a unique path or token hit that only the server could generate.
- For localhost access, show a differing response or timing that confirms a connection attempt, with a control; a timing difference alone is weaker than a callback.
- DNS-only callbacks are not available with the Kaiken listener. State that limit instead of claiming a DNS hit.
- Error messages naming internal hosts can support the finding.

## Retest property
- The server rejects or ignores internal, loopback, link-local and non-allowed destinations, including after redirects. The old callback or timing proof no longer occurs.

## Reporting notes
- Include the request, redirect chain and callback log. Redact internal hostnames and any metadata content.
- Avoid claiming cloud credential access without a demonstrated credential response. Keep impact to what was actually fetched.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`) for baseline and approved fetch requests, `oob_start`, `oob_new_url`, `oob_poll` and `oob_stop` (MCP: `kaiken_oob`), `http_diff` (MCP: `kaiken_http_diff`), `terminal` and `python_exec` (MCP: `kaiken_sandbox`) for an approved in-scope redirect test, `load_skill`.
- Ready call: `oob_start()` then `oob_new_url(label="ssrf")`; send the returned URL in an approved vulnerable parameter with `http_request(method="GET", url="{target_url}/fetch?url=<encoded-listener-url>", hypothesis_id="H-1")`, then `oob_poll()` and `oob_stop()`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; sandbox network commands need `shell-network`; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
