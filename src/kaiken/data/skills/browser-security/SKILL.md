---
name: browser-security
description: "Load when exploitability depends on browser origins, postMessage, XS-Leaks, service workers, navigation, CSP, CORS or client-side path handling."
---

# Browser security

## When to use
- A finding depends on what a browser sends, caches, renders or allows across origins, not only on HTML injection.
- The target uses `postMessage`, popups, iframes, OAuth redirects, service workers, client-side routers or cross-origin embeds.
- Use a controlled browser profile and test accounts. Do not run timing floods, cookie inflation, redirect loops or cache exhaustion outside an isolated lab.

## Model the browsing context
- Record origin and site for every window, iframe, popup and worker. Track opener, parent, child, named targets and retained references.
- Record sandbox flags, CSP `frame-ancestors`, COOP, COEP, CORP, X-Frame-Options, CORS headers and cookie SameSite.
- Record storage: cookies, local and session storage, IndexedDB, Cache API and service worker scope.
- Record navigation type: HTTP redirect, JavaScript, form, meta refresh and history entries.
- Note user activation requirements and browser family/version when behavior depends on them.

## High-value checks
- `postMessage`: enumerate listeners and senders. Check the origin test after URL parsing and canonicalization, not a raw string prefix or suffix. Check `event.source` when sender identity matters. Check message schema and the sink reached (HTML, URL, state change, navigation, storage).
- Window relationships: predictable `window.open()` target names, iframe names and retained references can be reused. Check whether a popup or opener relationship survives navigation or a blocked frame.
- Client-side path traversal: trace browser URL to router parser to accessor to app interpolation to fetch or XHR to final URL. Test `%2F`, `%5C`, `%2E` and double encoding separately. Confirm the final request URL in a controlled browser, not by reading the code only.
- Tool limits for encoded paths: `http_request` allows dot segments and encoded delimiters only when the whole origin is in scope, no path deny rule applies, and an approved hypothesis whose target fits the URL or an active-tests grant exists. Otherwise it refuses the path with a reason. Test the encoded form through the scope-checked `browser` when a client-side router is involved, or through `python_exec`/`terminal` with `curl --path-as-is` after the operator records `shell-network` approval. `http_request` refuses hop-by-hop headers and raw control characters.
- XS-Leaks: inventory observable signals such as load and error events, timing, frame count, window references, history length, cache state and status-dependent error pages. Validate with authenticated and unauthenticated controls. Treat timing tests as bounded experiments, not high-rate floods.
- Service workers and caches: map registration scope, update lifecycle and fetch handler. Check whether writable cache entries can replace HTML or script for another origin path or user.
- CSP and CORS: check whether CSP actually blocks the sink, whether `frame-ancestors` is absent, and whether CORS reflects an attacker origin with credentials. A permissive CORS header on a public endpoint with no credentials is not a finding.
- DOM sinks: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `location`, `jQuery.html`, template engines, `postMessage` handlers and `eval` or `Function` with data.
- DOM clobbering: named elements or ids that shadow global variables or form properties used by script. Check whether the script trusts `window.X` or a property of a form field.
- Open redirects and OAuth flows: check redirect URI allowlists, `next`/`return` parameters and popup callbacks. A redirect chain can leak a token, code or referrer.
- Navigation policy: check `window.opener`, `noopener`, `rel` handling, `target=_blank`, `beforeunload`, iframe sandbox escapes and allowed `window.open` features.

## Safety and evidence
- Keep requests scoped. The scope-checked Kaiken browser blocks out-of-scope navigation, but injected pages and third-party embeds may still try to load external hosts. Do not interact with out-of-scope origins.
- Restore patched browser APIs and unregister test workers or caches after validation.
- Redact tokens, cookies, message contents, storage values and personal data from screenshots, console captures and reports.

## Prove it
- Show the attacker origin or context, the exact action, and the browser-observed effect: a message delivered to a trust sink, a cross-origin read, a request with credentials, a token leak, script execution or a popup navigation.
- Pair with a control from a benign origin or without the vulnerable context. A theoretical missing CSP or `postMessage` listener with no reachable sink is a lead, not a finding.
- If exploitability depends on a patched browser version, state the version tested and what you could not verify.

## Retest property
- Origin checks parse and compare origins correctly, messages have explicit schema and source checks, CSP and frame rules block the sink, cross-origin reads are denied, and service workers or caches cannot be poisoned. The old browser interaction fails while normal flows work.

## Reporting notes
- Include the attacker origin, victim origin, exact payload or message, browser version, request or console evidence and the broken control.
- Distinguish client-side impact (script execution, data read, action) from a missing header with no proven exploit path.

## With Kaiken
- Tools: `browser` (MCP: `kaiken_browser`) for scope-checked navigation, DOM reads and dialogs, `http_request` (MCP: `kaiken_http_request`), `http_diff` (MCP: `kaiken_http_diff`), `traffic_checks` (MCP: `kaiken_traffic_checks`) for passive header leads, `oob_start` and `oob_new_url` (MCP: `kaiken_oob`) for an in-scope controlled page or callback, `python_exec` and `terminal` (MCP: `kaiken_sandbox`) for encoded path probes, `load_skill`.
- Ready call: `browser(action="goto", url="{target_url}/app")`, `browser(action="snapshot")`, `browser(action="evaluate", script="window.origin")`; for a recorded page check `http_request(method="GET", url="{target_url}/app")` then `traffic_checks()`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; browser writes need `http-write`; sandbox network probes need `shell-network`; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
