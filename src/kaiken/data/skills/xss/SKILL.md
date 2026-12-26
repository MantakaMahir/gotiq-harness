---
name: xss
description: "Load when user input is reflected, stored or written into HTML, attributes, script blocks, CSS or DOM sinks, or when CSP may block or allow execution."
---

# Cross-site scripting

## When to use
- Reflected values in HTML, attributes, JS strings, JSON embedded in pages, CSS or URLs.
- Stored fields: profiles, comments, tickets, file names, support messages and uploaded metadata.
- DOM sources and sinks: `location`, hash, query, `postMessage`, `innerHTML`, `document.write`, `eval`, `setTimeout`.
- Framework-rendered output, sanitizers, mutation XSS and Content Security Policy.
- Only test targets listed in recorded scope.

## Understand the context before payloads
1. Trace each input to its output context: HTML text, quoted or unquoted attribute, URL attribute, script block, JSON inside a script, CSS, DOM sink or template rendering.
2. Note encoding at the sink: HTML entities, attribute quotes, JavaScript escapes, URL encoding, sanitizer output and browser parsing, for example whether the value is inside a template literal or a JSON string.
3. For stored XSS, find who views the data: another user, an admin, a bot, or only the author. Self-XSS is not a finding.
4. Read the `Content-Security-Policy` response header and meta tag. `Content-Security-Policy-Report-Only` does not block. Note whether inline script, eval, data URLs, remote scripts and base tags are allowed.
5. Use `browser` (MCP: `kaiken_browser`) to load the page and read the rendered DOM. Do not decide from raw HTML alone.

## High-value probes
### Marker and encoding
- Send harmless markers first: `kaikenxss1` and `"kaikenxss2` in one parameter at a time. Expected result: the page shows where the value reflects and what encoding is applied. If it appears as literal text or entities, record the context and do not escalate blindly.

### HTML body context
- Try a benign tag first: `<b>kaiken</b>`. Expected result: if it renders bold in the DOM, HTML is parsed raw.
- Then a marker execution payload:
```html
<img src=x onerror="document.body.dataset.kaiken='xss'">
<svg onload="document.body.dataset.kaiken='xss'"></svg>
```
- Expected result: the element loads, the handler runs and `document.body.dataset.kaiken` equals `xss` in the rendered DOM. If the markup shows as text or is removed, it is encoded or sanitized, not XSS.

### Attribute context
- Quoted attribute breakout:
```html
" autofocus onfocus="document.body.dataset.kaiken='xss'" x="
' onmouseover='document.body.dataset.kaiken="xss"'
```
- Unquoted attribute or tag injection: close the tag or add an event handler, for example `x onmouseover=...` when the value sits unquoted.
- URL attribute: `javascript:document.body.dataset.kaiken='xss'` in a value rendered as `href` or `src`. Expected result: clicking or navigating the link runs the marker, or the value is blocked or rewritten to a safe scheme. Browsers strip whitespace and control characters in schemes, so test encoded forms only where the app accepts them.
- Expected result for all attribute probes: the marker appears in the DOM and the event fires when the user action occurs, or the value is quoted, escaped or rejected. A reflected string in HTML source is not proof.

### Script and JSON context
- Inside a single-quoted JS string: `';document.body.dataset.kaiken='xss';//`
- Closing a script block: `</script><script>document.body.dataset.kaiken='xss'</script>`
- Template literal or escaped JSON string: test `${...}` interpolation, backslash escapes and `\u003c` or `\x3c` encodings. Expected safe result: the string stays inside the string literal and no script runs. Vulnerable result: the marker executes.

### DOM and postMessage context
- Look for sources reaching sinks: hash, query parameter, `postMessage` data, `document.referrer`, storage, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `Function`.
- Test hash and query input with `#<img src=x onerror="document.body.dataset.kaiken='xss'">` or the matching encoded query value. Expected result: the sink parses it as markup and executes, or the browser stays inert.
- For `postMessage`, inspect the listener for origin checks and sinks. Send a message from a second in-scope page or the browser console only when you own the origin. Expected safe result: the listener rejects messages from another origin or validates the schema. Vulnerable result: a message from another origin changes the DOM or navigates.

### Stored and blind XSS
- Save the marker payload in your own test record, then view the page as a second test account or an admin role. Expected safe result: the value is encoded or rendered inert for every viewer. Vulnerable result: it executes for a viewer with different privileges.
- Check uploaded file names, ticket subjects, profile fields, order notes and support messages that get rendered in listings.
- For blind XSS where a reviewer or admin bot views the record, use a callback payload with a harmless marker:
```html
<img src="http://127.0.0.1:PORT/kaiken-xss-token" onerror="this.remove()">
```
- Start the Kaiken callback listener with `oob_start`, get a unique URL with `oob_new_url`, and poll with `oob_poll`. Expected result for a vulnerable blind path: the listener receives a request from the viewer's browser. Expected safe result: the payload is stored inert and no callback arrives.
- Listener limits: it accepts HTTP only and binds to loopback by default. There are no DNS callbacks. A remote admin bot cannot reach `127.0.0.1` on your machine unless the operator starts the MCP server with `--oob-network` and a reachable `public_url`, or you use an in-scope controlled callback host. Do not point payloads at third-party systems.
- For the Kaiken-controlled browser on the same machine, the browser allows the run's own loopback callback port while the listener is running.

## CSP checks and bypasses
- Record the exact policy and whether it is enforcing. Note directives: `default-src`, `script-src`, `style-src`, `object-src`, `base-uri`, `form-action`, `frame-ancestors`.
- Common bypass conditions to test with a harmless marker:
  - `script-src` allows `'unsafe-inline'` or lacks a script restriction and `default-src` is missing, so inline handlers run. Expected result: marker executes; proof records the policy.
  - `script-src` allows a host with a JSONP endpoint, an open redirect to attacker-controlled script, or a library with a known gadget. Test only an in-scope allowed host and show the marker executing.
  - `script-src 'self'` with a writable script or upload path on the same origin, or a missing `base-uri` that lets a base tag redirect relative script loads. Expected result: marker executes only if the browser loads the script you control.
  - Nonces or hashes: check whether a weak or reused nonce appears in the page; do not claim a bypass without a recorded execution.
- If CSP blocks the payload, record the raw injection and the CSP. Report it only with a working bypass, as a weaker finding. A blocked payload is not proof of XSS.

## Mutation XSS and sanitizer checks
- Sanitizers that parse HTML with one parser and re-serialize it for another can change meaning. Test with namespace-confusion and round-trip shapes, for example:
```html
<math><mtext><table><mglyph><style><img src=x onerror="document.body.dataset.kaiken='xss'"></style></mglyph></table></mtext></math>
<noscript><p title="</noscript><img src=x onerror='document.body.dataset.kaiken="xss"'>">
```
- These are probe shapes, not guaranteed payloads. Parse the sanitized result in the real browser with `browser(action="evaluate", script="...")` and check whether the marker executed. Use the sanitizer's current public test suite and version as reference; older sanitizer versions may have public bypasses, but prove execution in the target browser.
- Expected safe result: the browser DOM has no executable element and `dataset.kaiken` stays unset. Vulnerable result: the marker executes after sanitization.

## Framework notes
- React escapes text by default. Look for `dangerouslySetInnerHTML`, `innerHTML` refs and URL attributes.
- Angular sanitizes HTML by default; look for `bypassSecurityTrustHtml`, `bypassSecurityTrustUrl` and template injection.
- Vue `v-html` renders raw HTML; check whether the value is sanitized.
- Server-side templates belong to the `ssti-and-deserialization` pack. Do not confuse template injection with client XSS.
- `document.cookie` may be HttpOnly; proof of script execution is still XSS, but stealing the session cookie needs a non-HttpOnly cookie or another action.

## Browser proof steps
1. Open the target page with `browser(action="goto", url="...")`.
2. Read the rendered element or DOM state with `browser(action="evaluate", script="document.body.dataset.kaiken")`.
3. If a dialog fires, the browser reports it; `dialog` defaults to `dismiss` and can be `accept`. Use a DOM marker or console event as the primary proof so a dismissed dialog does not hide it.
4. Read console messages and page errors from the result. Redact cookies, tokens and personal data.
5. For stored XSS, load the viewing page in a fresh browser context or as the second test account, then repeat the DOM check. Use `screenshot` if the UI effect matters.

## Proof rule
- Show execution in a real or headless browser: the marker appears in the DOM, a console event or a dialog, or a request leaves the page through your payload, and the same page without the payload or with an encoded control does not execute it.
- For stored XSS, show the payload persisted and then executing for a viewer with different privileges, with the viewing session request id and the stored write request id.
- For blind XSS, show the callback arrived at your listener or in-scope controlled host, with a unique token, timestamp and source, and a control without the payload that receives nothing.
- If CSP blocks execution, record the raw injection and the CSP. Report it only with a working bypass, as a weaker finding.
- Output that is encoded and renders as inert text is not XSS. Inspect the rendered DOM.

## False positive check
- The marker appears only in HTML source, a JSON response or an attribute that the browser does not execute.
- The payload was sanitized or encoded and the rendered DOM has no executable element.
- The dialog or DOM change came from your own console, a browser extension, a previous page or a control input.
- CSP actually blocked the script; console shows the CSP violation and no marker ran.
- The callback came from your own test client or preview fetcher, not from the target page.
- Only self-XSS works, or the value is stored but never viewed by another role.
- The app uses a strict nonce or hash policy and the marker never executed.

## Retest property
- The payload is rejected, encoded or rendered as inert text in every context, and the old marker no longer executes in a browser. For stored XSS, both the saved value and the viewing page are clean, and the fix does not break legitimate rich content.

## Reporting notes
- Include request, stored state, viewing session, browser version, screenshot or console/DOM log. State victim role and required interaction: click, hover or view.
- Avoid calling self-XSS a finding, and avoid claiming admin takeover unless an admin session actually executes the payload.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `browser` (MCP: `kaiken_browser`) for execution and dialog proof, `oob_start`, `oob_new_url` and `oob_poll` (MCP: `kaiken_oob`) for callback proof, `http_body` (MCP: `kaiken_http_body`) to inspect a stored response, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/search?q=kaikenxss1")`; then `browser(action="goto", url="{target_url}/search?q=kaikenxss1")` and `browser(action="evaluate", script="document.body.innerText")`; for a stored payload, `http_request(method="POST", url="{target_url}/comments", headers={"Content-Type": "application/json"}, body="{\"text\":\"<img src=x onerror=\\\"document.body.dataset.kaiken='xss'\\\">\"}", hypothesis_id="H-1")` after approval.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body (including storing a payload) needs the `http-write` approval; active tests need a hypothesis approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).

## Sources
- OWASP Cross Site Scripting Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
- OWASP Content Security Policy Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
- MDN Content Security Policy: https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
- W3C Content Security Policy Level 3: https://www.w3.org/TR/CSP3/
- HTML Living Standard: https://html.spec.whatwg.org/
- PortSwigger Web Security Academy, Cross-site scripting: https://portswigger.net/web-security/cross-site-scripting
