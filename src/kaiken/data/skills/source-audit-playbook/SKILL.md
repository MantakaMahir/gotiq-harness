---
name: source-audit-playbook
description: "Load when source code is in scope: white-box recon, route and guard tracing, candidate discipline, delegation and testable hypothesis formation."
---

# Source audit playbook

## When to use
- A repository, source tree or source archive is in the workspace and part of the engagement.
- You need to turn code into a small set of testable live hypotheses instead of reading endlessly.
- You coordinate helpers or split review by component, route or vulnerability class.

## White-box sequence
1. **Orient:** record languages, frameworks, entry points, services, data stores, auth providers, deployment config, test data and run commands.
2. **Map sources and sinks:** routes, handlers, jobs, message consumers, CLI commands, file watchers and webhooks. List dangerous sinks: queries, process calls, file paths, URL fetches, templates, XML, deserializers, crypto and HTML output.
3. **Map guards:** auth middleware, role decorators, ownership filters, tenant filters, validators, allowlists, CSRF and signature checks. Note where each guard is attached and in what order it runs.
4. **Build candidates:** for each unguarded or weakly guarded source-to-sink path, record the route, file and symbol, input, guard status, expected side effect and the minimal live witness.
5. **Validate live:** send the smallest in-scope request. Source review is a map; only a live response, state change or controlled effect proves the finding.
6. **Sweep families:** after one hit, search every route or sibling that loads the same resource, calls the same helper, sits on the same mount or duplicates the pattern. One patched handler does not prove the others are safe.

## Guard analysis
- Trace backward from the side effect until a sufficient guard dominates all paths, or report the missing guard.
- Horizontal guard: binds the session user or tenant to the object in the same query or check; membership is validated; the check runs before the side effect and cannot be bypassed by a parameter value.
- Vertical guard: explicit role or capability check for the privileged operation, before the side effect, on every code path.
- Workflow guard: checks the current state and sequence (order ownership, payment status, invite acceptance, quota, one-time token) server-side, not only from a hidden field or client flag.
- A route-level auth guard says who may call. It does not prove which record they may read. Quote the line that enforces ownership or tenant scope; a shared helper is only coverage if its body checks the caller.
- Check error and fallback paths, async jobs, retries, internal redirects and background workers that skip the controller middleware.

## Candidate discipline
- Keep each candidate separate: route, method, input, guard gap and side effect. Do not merge different routes or sinks into one vague lead.
- Safe siblings prove nothing. A properly guarded handler next to a missing one is useful comparison, not counterevidence for the unguarded one.
- Check cross-boundary fields: values written by one component and read by another (URL to file path, MIME to handler, alias to package, query fragment to expression). Follow normal and error transformations.
- Rank candidates by impact, likelihood and request cost. Test the cheapest high-impact path first.
- Stop reading when a candidate has enough detail to test. Return to source after a live result narrows the search.

## Delegation and coordination
- When helpers are available, split by component (auth, payments, admin, API version) or vulnerability class, with explicit file scope and a concrete question. Helpers return evidence, not edits.
- Keep a coverage list: component, route group, bug classes checked, live requests and unresolved gaps.
- Avoid duplicate probes. Share exact source locations and request IDs across helpers.
- Synthesize: deduplicate by root cause, keep separate findings for separate data sets or endpoints when the impact differs.

## Task formation
- Write each task with the class boundary, target endpoint, known facts, files to inspect, the question to answer and the expected output: guarded, candidate with minimal witness, or blocked.
- For an active or write test, record the exact approval and side effect first. Read-only is the default.
- A task that cannot be reached live gets recorded as a source lead with the reason, not as a proven finding.

## Prove and report
- Cite file and symbol as context, then request ID and response excerpt as proof.
- Name the broken guard, the data or action reached and the smallest repository-native fix.
- List what source and live testing did not cover, especially code paths that were unreachable in the test environment.

## With Kaiken
- Tools: `read_file`, `search_files`, `http_request` (MCP: `kaiken_http_request`), `http_diff` (MCP: `kaiken_http_diff`), `terminal` (MCP: `kaiken_sandbox`) for `opengrep` and `rg`, `spawn_agent` and `wait_agent` for read-only helpers, `load_skill`.
- Ready call: `search_files(query="def login", glob="*.py")` and `read_file(path="src/app.py", start_line=1, max_lines=120)`; `terminal("opengrep scan --config /opt/kaiken/rules/opengrep-minimal.yml --quiet /workspace")`; turn a candidate into a live request with `http_request(method="GET", url="{target_url}/api/orders/1")`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
