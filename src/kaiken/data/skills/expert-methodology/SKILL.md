---
name: expert-methodology
description: "Load at the start of an assessment for planning, source-aware thinking, chaining and token-efficient triage."
---

# Expert methodology

## When to use
- At the start of any target, before picking leads.
- When a target feels large and you need to choose the highest-value next test.
- Before you write the report, to run a triage and completeness pass.
- Only test targets listed in recorded scope. Read-only is the default.

## The loop expert testers run
1. **Frame:** read the scope, rules, auth state, accounts available, tech stack and business purpose. Write the trust boundaries in `map`.
2. **Map:** collect entry points, API docs, scripts, routes, auth flows and roles. Use the endpoint ledger, not memory.
3. **Rank:** order leads by impact, likelihood and request cost. Test the cheapest high-impact check first.
4. **Prove:** send the smallest request that shows the broken rule. Pair it with a control request that should pass or fail.
5. **Triage:** try to disprove your own finding. Check severity, dedupe and whether a protected resource or state was truly reached.
6. **Report:** record coverage, skips and limits. Another tester should be able to reproduce every finding from your steps.

## Source-aware thinking
- If source code is in the workspace, trace each route through middleware, authorization decorators, validators and data access before testing.
- Make a list of missing or weak checks, then confirm each one with a real request. Source review is a map, not proof.
- Pay attention to older API versions, admin and internal blueprints, debug flags and custom auth decorators.
- With no source, infer the framework from headers, cookies, error wording, route layout and scripts, then load the matching pack.

## Black-box heuristics
- Follow every documented read-only endpoint. Use `kaiken_surface` and `surface_sweep`, then replay only endpoints whose compact line shows sensitive fields or unusual behavior.
- Read linked docs, `robots.txt`, sitemaps, scripts and source maps before guessing paths.
- Compare three views of the same route: no credentials, a normal test user, and a privileged user or header the docs describe.
- Ask what the server trusts from the client: ids, prices, roles, tenant, host, redirect target, template text, file paths, URLs.
- Look for debug, health, metrics, admin, export, backup, import and internal routes. They are often less protected than the main API.
- Read error messages. A verbose stack trace or framework error can reveal routes, versions and parameters.

## Chaining
- Info leak to access: a username, email, token or id from one response can unlock another test.
- Open redirect plus OAuth or reset flow can become token or code theft.
- SSRF plus cloud metadata or internal admin routes can become data access or credentials.
- Weak session or reset flow plus user enumeration can become account takeover.
- Keep every link in the chain as its own observation with its own request id before claiming the combined impact.

## Token and time discipline
- One compact batch beats many single calls: use `surface_sweep` for the untested read-only surface and `http_diff` for two-request comparisons.
- Do not ask the model to paste large bodies it does not need. Replay a specific request id when a body is suspect.
- Keep state in the case fields, hypotheses and evidence, not in a hidden scratchpad.
- Test the strongest two or three leads fully. Record the rest in coverage instead of drifting through low-value paths.
- Stop a path when two equivalent probes add no new information. Spend the budget where a difference would change the report.

## Classic mistakes to avoid
- Stopping after the first finding. A tested endpoint that returned sensitive data still needs its own hypothesis, proof and evidence.
- Treating HTTP 200 as proof. Read the body and confirm the caller should not have that data or action.
- Calling a missing header, verbose banner or version string a high finding without an attack path.
- Bundling different endpoints or data sets into one finding.
- Forgetting `/users` style endpoints after finding a debug dump, or the debug dump after finding a list endpoint.
- Ignoring `/robots.txt`, `/sitemap.xml`, API docs, scripts and `401` versus `403` differences.
- Reporting an authenticated-only page as broken access control when no data was exposed.

## Final triage pass
- Check each proven finding: what exact rule broke, what did the server return, what is the impact, what is the smallest fix, how would a retest confirm the fix?
- Check each untested endpoint: test it or skip it with a reason.
- Check coverage notes: what was tested, what was skipped and why, and the honest statement that no finding in an area is not a clean bill of health.

## With Kaiken
- Tools: `kaiken_status`, `kaiken_next`, `kaiken_surface`, `surface_sweep` (MCP: `kaiken_surface_sweep`), `http_diff` (MCP: `kaiken_http_diff`), `http_request` (MCP: `kaiken_http_request`), `js_routes` (MCP: `kaiken_js_routes`), `crawl_site` (MCP: `kaiken_crawl`), `spawn_agent` (read-only helpers), `load_skill`.
- Ready call: `kaiken_status()` and `kaiken_next()` to read stage blockers; `surface_sweep(limit=10)` for the read-only surface; `spawn_agent(task="Review auth guards in src/auth", skills="source-audit-playbook")` for a bounded read-only helper task.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
