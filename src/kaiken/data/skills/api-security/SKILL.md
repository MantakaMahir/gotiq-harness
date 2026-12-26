---
name: api-security
description: "Load when mapping and testing REST, GraphQL or versioned API backends. Load the grpc pack for gRPC endpoints."
---

# API security

## When to use
- REST, GraphQL and mobile backend endpoints.
- Versioned APIs, API keys, gateway rules and mass assignment.
- When mapping a single-page app's backend calls.
- For gRPC endpoints, load the `grpc` pack. This pack gives no gRPC steps, and the sandbox ships no gRPC client.
- Only test targets listed in recorded scope.

## Understand the surface
- Find the spec: OpenAPI or Swagger, GraphQL schema or introspection, Postman collections, JS bundles.
- List versions (`/v1`, `/v2`, `/beta`) and compare old and new behavior.
- Note the auth model: API key, bearer token, cookie, mTLS. Note rate limits and quotas.
- Compare fields the server returns with fields it accepts. Extra response fields hint at what you can send.
- For GraphQL, list queries, mutations, subscriptions, persisted queries and field-level checks.

## High-value probes
- Mass assignment: add fields the UI never sends (`role`, `isAdmin`, `verified`, `ownerId`, `balance`) to create and update calls.
- Enumeration and batching: numeric ids in sequence, bulk endpoints, and `?fields=` or `?expand=` parameters.
- Method and content-type switching: send JSON to a form endpoint, or GET to a mutation endpoint.
- GraphQL: fetch another type's node, batch with aliases, request fields hidden in the UI, and test whether introspection is reachable.
- Error handling: malformed JSON, wrong types, null values, oversized values. Check for stack traces and internal paths.
- Rate limits: run a small burst on a non-destructive endpoint and note thresholds. Do not lock real accounts.
- API keys: check whether keys appear in URLs, logs or client bundles, and whether they still work after revocation.
- Shadow endpoints: compare `v1` and `v2` authorization on the same resource.

## Prove it
- Show a concrete authorization or integrity failure: another user's data, a field you should not control, or an admin function reachable by a normal user.
- For mass assignment, read the object back to show the value persisted.
- For verbose errors, show internal details that matter and label them as information disclosure.
- Extra headers or chatty responses are not findings unless they expose sensitive data.

## Retest property
- The API ignores protected fields, enforces object and field authorization on every version, and returns the same denial for unowned and missing objects. The old proof fails.

## Reporting notes
- Capture endpoint, method, version, request and response, and the account used. Mask keys and tokens.
- Avoid overclaiming by listing endpoints without impact. Tie every finding to an observed response.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `http_diff` (MCP: `kaiken_http_diff`), `js_routes` (MCP: `kaiken_js_routes`), `surface_sweep` (MCP: `kaiken_surface_sweep`), `kaiken_surface` (MCP: `kaiken_surface`), `http_batch` (MCP: `kaiken_http_batch`), `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/openapi.json")` then `kaiken_surface` to see the read-only endpoint ledger; for a single endpoint `http_request(method="GET", url="{target_url}/api/items/1", headers={"Authorization": "Bearer ..."})`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; `http_batch` needs an active-tests or write-tests grant; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
