---
name: xss
description: "Load when user input is reflected, stored or written into HTML, attributes, script blocks or DOM sinks."
---

# Cross-site scripting

## When to use
- Reflected values in HTML, attributes, JS strings, JSON embedded in pages.
- Stored fields: profiles, comments, tickets, file names, support messages.
- DOM sinks: innerHTML, document.write, location hash handling, eval.
- Only test targets listed in recorded scope.

## Understand the surface
- Trace each input to its output context: HTML body, attribute, URL, script block, CSS, JSON.
- Note encoding: HTML entities, JS escapes, URL encoding, sanitizers and CSP.
- Read the CSP header and whether it allows inline script.
- For stored XSS, find who views the data: another user, an admin, or only the author.

## High-value probes
- Send harmless markers first: `gotiqxss1` and `"gotiqxss2`, to see if and how the value reflects.
- HTML context: `<b>gotiq</b>` then `<img src=x onerror=alert(1)>`.
- Attribute context: break out with `" autofocus onfocus=alert(1) x="`.
- Script string context: `';alert(1);//` and `</script><script>alert(1)</script>`.
- URL context: `javascript:alert(1)` in fields rendered as links.
- Stored paths: save the payload, then view the page as a second account or an admin.
- DOM paths: check hash, query params and postMessage inputs that reach sinks. Confirm in the browser console.
- Check uploaded file names and metadata that get rendered in listings.

## Prove it
- Show execution in a real or headless browser: a marker appears in console, alert dialog or DOM change.
- For stored XSS, show the payload persisted and then executing for a viewer with different privileges.
- If CSP blocks execution, record the raw injection and the CSP. Report it only with a working bypass, as a weaker finding.
- Output that is encoded and renders as inert text is not XSS. Inspect the rendered DOM.

## Retest property
- The payload is rejected or renders as inert text in every context, and the old marker no longer executes in a browser.

## Reporting notes
- Include request, stored state, viewing session and a screenshot or console log. State victim role and required interaction: click, hover or view.
- Avoid calling self-XSS a finding, and avoid claiming admin takeover unless an admin session actually executes the payload.
