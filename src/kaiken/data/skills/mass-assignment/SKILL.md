---
name: mass-assignment
description: "Load when API create, update, profile, signup or admin forms bind JSON or form fields into a model and may accept hidden fields."
---

# Mass assignment and field binding

## When to use
- Profile, signup, invite, settings, billing, role, tenant or admin update endpoints.
- REST or GraphQL create and update mutations with JSON, form or multipart bodies.
- Sparse updates, JSON Patch, JSON Merge Patch, bulk endpoints.
- Only test targets in recorded scope. Any field change is a write; get approval and use your own test account.

## Map the writable fields
- Read the API docs, GraphQL schema, client bundle, mobile app and sample responses for field names.
- Compare what the response returns with what the form sends. Extra response fields are candidates: `role`, `is_admin`, `is_staff`, `verified`, `email_verified`, `active`, `status`, `plan`, `tier`, `credit_balance`, `owner_id`, `user_id`, `tenant_id`, `org_id`, `permissions`, `features`.
- Note nested objects and relations: profile, settings, organization, subscription, billing.
- Identify the object you own and your current values before sending anything.

## High-value probes
- Add one extra field to a legitimate update and check whether the response or a fresh GET reflects it.
- Try role and privilege fields first: `role: "admin"`, `is_admin: true`, `permissions: ["*"]`, `verified: true`.
- Try ownership and tenancy fields: move a test object to another test account you own.
- Try limits and billing fields: quota, seat count, credit balance, price, trial end.
- Try alternate shapes: nested object, dot path `profile.role`, bracket path `profile[role]`, duplicate JSON keys, array of objects, bulk update.
- Try alternate content types: JSON, form encoded, multipart, text/plain. Frameworks parse some of them into the same model.
- GraphQL: add fields to the input object and request the extra field back. Check field-level authorization too.

## Prove it
- Show a before value, the update request with the extra field, the after state and the concrete effect: admin access reached, another test account's object changed, quota raised or price lowered.
- A field echoed by a lenient serializer is not proof unless it changes state or access.
- Keep a control update without the extra field so the effect is clearly caused by it.
- Restore your test account state when done.

## Retest property
- The server binds only explicitly allowed fields per role and action. The old extra field is ignored or rejected while the normal form still works.

## Reporting notes
- Name the endpoint, the accepted field, the role or object it affects and the impact.
- Include the exact body, request ids and redacted before and after excerpts.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `http_diff` (MCP: `kaiken_http_diff`), `http_body` (MCP: `kaiken_http_body`), `http_history` (MCP: `kaiken_http_history`), `load_skill`.
- Ready call: baseline `http_request(method="GET", url="{target_url}/api/me")`; after approval `http_request(method="PATCH", url="{target_url}/api/me", headers={"Content-Type": "application/json"}, body="{\"display_name\":\"kaiken-test\",\"role\":\"admin\"}", hypothesis_id="H-1")`; then read `/api/me` again and compare with `http_diff`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
