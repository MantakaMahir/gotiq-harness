---
name: api-surface-testing
description: "Load when an API has many endpoints and you need a full inventory, per-route tests and recorded coverage."
---

# API surface testing

## When to use
- An API with more routes than you can track from memory.
- A spec, collection, GraphQL schema or JS bundle that lists endpoints.
- Before the report stage, to check that no discovered route was forgotten.
- Only test targets listed in recorded scope. A route in a spec is not in scope just because the spec lists it.
- For payload ideas on one API feature, load `api-security`. This pack covers the inventory and the order of work.

## Understand the surface
- Read the spec first: OpenAPI or Swagger JSON, Postman collections, GraphQL schema or introspection.
- Read JS bundles (`js_routes` does this in one call) for paths, base URLs and route names the spec leaves out. Compare the two lists.
- Write one entry per method and path. `GET /orders/{id}` and `DELETE /orders/{id}` are two entries.
- For GraphQL, list each query and mutation as its own entry. They share one URL but not one permission check.
- Note for each entry: parameters, body fields, expected role, and whether it reads or changes state.
- Track the inventory: `kaiken_surface` lists every read-only route discovered from API docs and whether it was probed or skipped. Check it before you write the report.
- Treat the spec as a claim. It may list dead routes and miss live ones.

## Baseline each endpoint
- Send one normal request with valid values. Record status, content type, body size and main fields.
- For read-only routes, repeat it with no credentials, then with a second account if you have one.
- Learn what a missing route looks like. Some apps return 200 with the same HTML page for every path.
- Use real ids from your own test accounts. A 404 on a made-up id tells you little about access control.
- Without a baseline, a later difference means nothing.

## Coverage rules
- Probe every discovered read-only GET endpoint. Use `surface_sweep` to send them in one logged batch and get one compact line per route: status, size, record count and sensitive field names. Replay a request id to inspect a suspect body. If you do not probe a route, skip it with `kaiken_surface_skip` and a reason.
- A good reason is specific: out of scope, needs a role you do not have, or changes state. "Not interesting" is not a reason.
- Never probe a GET path that changes state. Watch for words like `delete`, `reset`, `logout`, `send`, `approve`, `run` and `unsubscribe`.
- If you cannot tell whether a GET changes state, treat it as if it does. Skip it and say why.
- Do not send POST, PUT, PATCH or DELETE to fill coverage. Those need a hypothesis with the right risk level and recorded approval.
- Stay inside the request budget. If it runs low, test the high-priority routes first and record what is left.
- The report surface gate checks for discovered routes that were neither probed nor skipped. Clear it with real probes or honest skips.
- Testing a route is not the same as assessing it. If a tested route returns account data, credentials or private records without authorization, prove a separate hypothesis for that route with its own evidence.

## What to test first
- Debug, admin and internal routes: `/debug`, `/admin`, `/internal`, `/metrics`, `/actuator`.
- User and account routes that return profiles, roles or lists of people.
- Object routes with an id, slug or file name in the path or query.
- Routes that return personal data, payment data, tokens or keys.
- Export, report, backup and download routes. One missing check there can expose many records.
- Old versions of a route that also exists in a newer version.

## High-value probes
- Authorization: call the route with no session, a low role and a high role. Compare bodies, not only status codes.
- IDOR: from account A, request an object owned by account B. Check nested ids and list filters too.
- Information disclosure: compare returned fields with what the client needs. Look for hashes, tokens, internal notes and stack traces.
- Mass assignment: compare read fields with write fields. With approval, send one protected field on your own object and read it back.
- Injection: send a single quote or a wrong type in one parameter at a time. Compare with the baseline before trying more.
- SSRF: find parameters that take a URL, host, webhook or import source. Use a callback host you control and that scope allows.
- Pick probes that fit the route. A health check does not need an IDOR test.

## Prove it
- Show the exact request and the response that breaks the rule. State the rule in one sentence.
- Show the control next to it: the baseline, the denied request, or the owner's own view.
- Repeat the request once to rule out caching or a one-time error.
- A 200 status alone is not proof. Read the body and confirm it holds data the caller should not have.
- A route being listed in a spec, or reachable without login, is not a finding unless it exposes something that matters.
- If one missing check affects many routes that return the same data, prove it on one or two and list the rest as likely affected. Routes that return different sensitive data are separate findings: a credential dump, a user directory and an inventory listing each get their own hypothesis and proof.

## Retest property
- Every route in the affected group enforces the same check, for every method and version, while permitted callers still succeed. The old request fails.

## Reporting notes
- Record coverage: routes found, routes probed, routes skipped, and the reason for each skip.
- Capture method, path, parameters, account used, status and a short masked body excerpt.
- Say what was not tested. A probed route is not a safe route. It only means the listed checks were run.
- Avoid overclaiming by counting endpoints as findings. Tie each finding to one observed response.

## With Kaiken
- Tools: `kaiken_surface` (MCP: `kaiken_surface`), `surface_sweep` (MCP: `kaiken_surface_sweep`), `http_request` (MCP: `kaiken_http_request`), `http_body` (MCP: `kaiken_http_body`), `http_replay` (MCP: `kaiken_http_replay`), `js_routes` (MCP: `kaiken_js_routes`), `crawl_site` (MCP: `kaiken_crawl`), `kaiken_coverage` (MCP: `kaiken_coverage`), `load_skill`.
- Ready call: `kaiken_surface()` to list untested read-only routes, then `surface_sweep(limit=10)` for one compact logged batch; replay a returned request id with `http_request` or inspect its body with `http_body(request_id="REQ-3")`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
