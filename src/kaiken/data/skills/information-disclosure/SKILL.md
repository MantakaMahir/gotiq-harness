---
name: information-disclosure
description: "Load when verbose errors, debug pages, exposed artifacts or leaked fields may reveal sensitive data."
---

# Information disclosure

## When to use
- Verbose errors, debug pages, stack traces, source maps, exposed files.
- API responses with extra fields, internal ids or other users' data.
- When recon finds `.git`, `.env`, backups or config artifacts.
- Only test targets listed in recorded scope. Read only what is needed to prove the exposure.

## Understand the surface
- Check what the app exposes by default: headers, error formats, robots.txt, security.txt, sitemap, source maps.
- Note client bundles and public config files.
- Note where errors come from: malformed input, wrong content types, missing auth, large payloads.
- Check cache behavior: pages or responses that may be shared across users.

## High-value probes
- Send malformed JSON, wrong types and empty required fields. Read the error structure.
- Request common artifacts only if scope allows, with a short list: `/.git/config`, `/.env`, `/backup.zip`, `/actuator`, `/swagger.json`, and `.map` files next to JS bundles.
- Read response headers for server and framework versions, debug flags and internal hostnames.
- Compare responses from two accounts for leaked fields: email, phone, internal notes, tokens.
- Look in API errors for SQL, filesystem paths, class names or secret names.
- Test unauthenticated access to docs, health, metrics and debug endpoints.
- Do not download or print secrets. Confirm presence with a masked excerpt and stop.

## Prove it
- Show sensitive content in the response as a short masked excerpt: a path, a key name, or a config value that should not be public.
- A generic 404 or a SPA catch-all HTML page is not exposure. Check the body.
- Headers alone are usually low severity. Pair them with an exploit path or label them as hardening.
- For exposed secrets, confirm liveness only safely, for example one read call if scope allows. Never use a found credential beyond the minimum proof.

## Retest property
- The same request returns a generic error or denial and the artifact is no longer reachable. The old proof fails while normal errors still help legitimate users.

## Reporting notes
- Mask all secret values in evidence and reports. Record URL, status, content type and a redacted snippet.
- Avoid overclaiming version banners or public email addresses as high severity. State the practical impact.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `http_body` (MCP: `kaiken_http_body`), `http_history` (MCP: `kaiken_http_history`), `http_diff` (MCP: `kaiken_http_diff`), `js_routes` (MCP: `kaiken_js_routes`), `traffic_checks` (MCP: `kaiken_traffic_checks`), `terminal` (MCP: `kaiken_sandbox`) for `gitleaks` and `rg` over workspace files, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/.env")` (mask secret values immediately) and `http_request(method="GET", url="{target_url}/")` for header baseline; `http_request(method="GET", url="{target_url}/api/errors?test=kaiken-baseline")` for error format.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
