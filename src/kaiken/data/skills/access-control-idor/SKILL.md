---
name: access-control-idor
description: "Load when testing object references, roles, tenants, admin functions or GraphQL authorization."
---

# Access control and IDOR

## When to use
- Object ids in paths, query strings, JSON bodies or headers.
- Multi-tenant apps, roles, admin panels, export and download endpoints.
- GraphQL node lookups and bulk endpoints.
- Only test targets listed in recorded scope.

## Understand the surface
- Create two accounts in different roles or tenants when the program allows self-registration.
- Map object identifiers: sequential ids, UUIDs, slugs, invoice numbers, file names.
- List every action per object: read, update, delete, share, export, comment.
- Note enforcement style: middleware, per-handler checks, query filters, client-side checks only.
- For GraphQL, check global ids and list filters that may ignore ownership.

## High-value probes
- Swap an object id in each request from account A to account B's object. Compare status, length and body.
- Change ids in nested fields, not only the top-level one. Try arrays and duplicate keys such as `?id=1&id=2`.
- Remove the Authorization header. Send account A's cookie with a header or field naming account B.
- Send role fields in profile updates: `role=admin`, `isAdmin=true`, `tenant_id=other`.
- Test other methods on the same path: PUT, PATCH, DELETE, and `X-HTTP-Method-Override`.
- On GraphQL, fetch another user's node by global id and request fields the UI hides.
- Send mixed ids to bulk endpoints. Check whether one unowned id blocks the whole batch.
- Compare responses for existing and missing ids. Both should look the same to limit enumeration.

## Prove it
- Show account A's session receiving account B's private data, or account A writing to account B's object.
- Put a unique marker in an object owned by account B so the proof is unambiguous.
- Repeat without authentication. If it still works, the impact is higher.
- For blind writes, confirm by reading the object back as account B.
- A 403 that reveals object existence has lower impact than data access. Label it accurately.

## Retest property
- For every object route, a request from another user or tenant returns a denial or no data, while the owner still succeeds. The old id-swap proof fails.

## Reporting notes
- Capture both sides: account A's request and response, and account B's own view or setup. Redact personal data.
- Avoid overclaiming sequential ids as a finding by themselves, or public profile fields as private data exposure.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `http_diff` (MCP: `kaiken_http_diff`), `http_replay` (MCP: `kaiken_http_replay`), `http_history` (MCP: `kaiken_http_history`), `http_batch` (MCP: `kaiken_http_batch`), `websocket` (MCP: `kaiken_websocket`), `load_skill`.
- Ready call: request the object as account A (`http_request(method="GET", url="{target_url}/api/orders/2", headers={"Authorization": "Bearer <user-a-token>"}, identity="custom")`) and as account B, then `http_diff(baseline_id="REQ-1", comparison_id="REQ-2")` to compare status and body fields.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; `http_batch` needs an active-tests or write-tests grant; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
