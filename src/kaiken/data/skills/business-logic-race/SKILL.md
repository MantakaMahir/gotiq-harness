---
name: business-logic-race
description: "Load when a workflow enforces prices, limits, quotas, single-use tokens or multi-step state."
---

# Business logic and race conditions

## When to use
- Checkout, coupons, refunds, transfers, points, referral credits, quota limits.
- Multi-step flows: signup, invites, verification, approval.
- Endpoints that enforce limits: one-time use, per-user caps, balance checks.
- Only test targets listed in recorded scope, with write approval for state changes.

## Understand the surface
- Draw the flow as steps. Note what each step trusts from the client: price, quantity, currency, user id, coupon state.
- Find where limits are checked: client-side, before a write, inside a transaction, or not at all.
- List single-use artifacts: coupons, tokens, invites, gift cards, verification codes.
- Note numeric fields and rounding: decimals, negative values, zero, very large values.
- Check operation order: reserve then pay, or pay then check stock.

## High-value probes
- Tamper with price and quantity: negative, zero, fractional or huge values. See what the server computes.
- Switch currency codes, or send minor units where major units are expected.
- Coupon stacking: apply one, then another, or replay the same coupon in parallel.
- Limit bypass: change the parameter that represents the actor (user id, device id, forwarded IP header) and check if per-user caps reset.
- Skip steps: call step 3 directly, replay step 1 after step 2, or confirm without payment.
- Race probes: send one single-use request concurrently. Use a small burst and stop at the first state change.
- Partial updates: change role or status fields through generic profile or order endpoints.
- Automated payment and transfer changes need explicit approval. Use test accounts and test payment modes.

## Prove it
- Show the server accepted an invalid state: a discount below zero, a coupon used twice, a balance above the allowed value, or two approvals from one request.
- For races, show two or more successes with server state confirming both, such as two ledger rows or an inflated balance.
- One extra success during a burst can be timing noise. Verify persisted state through a separate read.
- A different price shown in the browser is not a finding on its own.

## Retest property
- The server recomputes price, quantity and eligibility from trusted state, and single-use actions succeed at most once under concurrency. The old replay or parallel proof yields one success and no extra state.

## Reporting notes
- Include the request sequence, timing or concurrency setup, and before and after balance or ledger. Use test accounts.
- Avoid overclaiming theoretical abuse without a confirmed state change. Note any cleanup or rollback you performed.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`) sends one request at a time, `http_batch` (MCP: `kaiken_http_batch`) sends 1 to 8 concurrent requests, `http_replay` (MCP: `kaiken_http_replay`), `http_diff` (MCP: `kaiken_http_diff`), `http_history` (MCP: `kaiken_http_history`), `load_skill`.
- Ready call: baseline `http_request(method="GET", url="{target_url}/api/cart")`; for an approved race `http_batch(requests=[{"method": "POST", "url": "{target_url}/api/coupon", "body": "{\"code\":\"TEST\"}"}, {"method": "POST", "url": "{target_url}/api/coupon", "body": "{\"code\":\"TEST\"}"}])` with at most 8 items, then read the ledger or balance with a separate `http_request`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; `http_batch` needs an active-tests or write-tests grant; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
