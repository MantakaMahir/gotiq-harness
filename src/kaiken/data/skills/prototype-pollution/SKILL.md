---
name: prototype-pollution
description: "Load when a JavaScript or Node.js target merges user objects, parses query strings or JSON, or uses deep merge, clone or config helpers."
---

# Prototype pollution

## When to use
- Node.js, Express, NestJS, Fastify, Next.js or browser JavaScript apps.
- User input reaches object merge, extend, clone, defaults, query parsing or JSON import.
- Client-side state hydration, analytics config, feature flags or routing.
- Only test targets in recorded scope. Do not use denial of service or destructive gadget chains without approval.

## Find merge sinks
- Client bundle or source: search recursive merge helpers such as `lodash.merge` (older vulnerable versions), `defaultsDeep`, `deepmerge`, `qs.parse`, custom recursive merge functions and path-setting helpers, plus `JSON.parse` followed by a recursive merge.
- `Object.assign` is common for shallow copies and is not the usual global prototype pollution sink. Copying an own `__proto__` key onto a target can change that target's prototype at most, so do not claim prototype pollution from `Object.assign` alone without a second request that observes changed behavior. Search for the recursive merge helpers first.
- Server source: the same recursive merge patterns plus config loaders, `req.query` or `req.body` passed to merge helpers, and template options.
- Input channels: JSON body, query string, form fields, multipart, WebSocket message, GraphQL variables, YAML or JSON import.
- Check Node and library versions only after a sink is found; a version alone is not a finding.

## Probe shapes
- JSON body: `{"__proto__": {"polluted": "yes"}}`, `{"constructor": {"prototype": {"polluted": "yes"}}}`.
- Dot key: `{"__proto__.polluted": "yes"}`.
- Query or form encoding: `__proto__[polluted]=yes`, `constructor[prototype][polluted]=yes`.
- Check for an observable effect in a later response on the same process: a new default property, an auth or role flag, a bypassed check, a reflected script or a crash.
- Client side: look for a gadget that reads the polluted property into a URL, script src, innerHTML, template or auth check. Stay harmless: set a marker and observe it, do not hijack the session of another user.

## Server-side impact
- Logic bypass: pollute a property the app reads as a default for admin, role, verified, plan or limit checks.
- Template or child_process gadgets can lead to RCE. Only confirm with approval and a controlled callback or a safe arithmetic proof. Never run a destructive command.
- Denial of service through property overwrites is out of scope for a report unless explicitly authorized. Stop if the app becomes unstable and note it.

## Prove it
- Show the exact request, the polluted property and a separate request that observes the changed behavior. Keep a clean control request.
- For RCE, show the controlled callback or output from one benign command with the approval reference.
- A rejected payload or an error about `__proto__` is not proof. Confirm the property actually changed behavior.

## Retest property
- Merge helpers ignore or reject `__proto__`, `constructor` and `prototype` keys, or input is validated against a schema. The old request no longer changes behavior while normal input still works.

## Reporting notes
- Name the endpoint or channel, the sink, the populated property and the impact. Redact tokens and personal data.
- Note any side effects and whether the process was restarted or cleaned up.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `http_diff` (MCP: `kaiken_http_diff`), `http_body` (MCP: `kaiken_http_body`), `js_routes` (MCP: `kaiken_js_routes`) to find client bundles, `browser` (MCP: `kaiken_browser`) for a client-side marker, `python_exec` (MCP: `kaiken_sandbox`) for JSON checks, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/api/config")` for the baseline; after approval `http_request(method="POST", url="{target_url}/api/settings", headers={"Content-Type": "application/json"}, body="{\"__proto__\":{\"polluted_marker\":\"1\"}}", hypothesis_id="H-1")`; then repeat the baseline with `http_request` and compare with `http_diff(baseline_id="REQ-1", comparison_id="REQ-2")`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
