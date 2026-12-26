---
name: fix-verification
description: "Load when proposing, applying or verifying a code fix: ordered gates, coverage inventory, sibling paths and legitimate behavior."
---

# Fix verification

## When to use
- You are about to propose a patch, apply a fix or run a retest after a fix.
- A report needs a precise fix and verification, not generic advice.
- An automated patch or agent suggestion is offered for a security finding.

## Judge in order
1. The current state is correctly classified: vulnerable, already safe or unproven.
2. The fix completely closes the broken security boundary.
3. Legitimate behavior, public API and error semantics still work.
4. Relevant repository checks and tests pass.
5. The change follows repository conventions and reuses existing helpers.
6. The patch is the smallest repository-native change that satisfies all of the above.

Never trade an earlier property for a later one. A shorter, cleaner patch that leaves a path open is a failure.

## Before editing
- Reproduce the issue and state the security invariant in one sentence, for example: "Only the owning tenant may read this record" or "The resolved path must stay inside the upload directory."
- Identify the attacker input, the preconditions and the broken control. If you cannot state the invariant, you cannot verify the fix.
- Find the narrowest place the invariant can be enforced: a central query filter, authorization dependency, path resolver, command argument builder or output encoder.
- Identify legitimate workflows, error codes, API contracts and public behavior that must survive.
- Look for existing repository helpers and precedents for this kind of control. Prefer them over a new ad hoc check.

## Coverage inventory
- List every route, handler, resolver, job, mutation and sink the finding names, plus every sibling in the same file, router or mount with the same shape.
- Load the same resource, call the same helper or share the same middleware: each one is in scope for the fix.
- After the patch, quote the exact `file:line` that enforces the control for every entry in the inventory. Two things do not count:
  - A route guard that only authenticates. Knowing who may call does not bind which record they may read.
  - A shared helper the handler calls, unless you quote the line inside the helper that checks identity against the resource.
- An entry with no enforcing line gets its own fix or is listed as unfixed with a reason.
- For leaked secrets or personal data, find every other place the same value is logged, returned, cached, sent to telemetry or embedded in an error. Fix those consumers too.
- For a parser or canonicalization bug, cover every consumer of the value, including proxies, caches, background jobs and the browser.

## Testing
- Keep a regression test that fails on the vulnerable code and passes on the fixed code.
- Test the security property, not only the original payload. Alternate spellings, encodings, methods and sibling routes should also be denied.
- Keep at least one legitimate workflow test passing, including errors and edge cases.
- For a path fix, test traversal, encoded traversal, symlinks and legitimate nested files.
- For an authorization fix, test owner, other user, missing auth and admin roles as applicable.
- Run the repository's real formatter, linter, type checker and test suite.

## Retest verdict
- Reproduce the old proof first: if the old request still succeeds, the fix failed.
- Run the security property check: the intended access works and the unauthorized access fails.
- Record both results in the retest truth table. A blocked payload alone is not proof of a fix.
- If the target cannot run or the fix cannot be verified, say so and do not mark it fixed.

## Withhold or revise
- Do not attach a patch when the current state is unproven, the invariant is unclear, the patch breaks legitimate behavior or the checks do not pass.
- Keep prose remediation when source is unavailable. Never invent line numbers or framework APIs.
- In the report, name the exact control point, the sibling coverage and the retest property.

## Reporting
- Show the broken path, the fix at the control point and the evidence that the old proof fails while the legitimate flow passes.
- Note any unfixed sibling, residual risk or untested environment honestly.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `http_replay` (MCP: `kaiken_http_replay`), `http_diff` (MCP: `kaiken_http_diff`), `kaiken_add_evidence` (MCP: `kaiken_add_evidence`), `kaiken_prove` (MCP: `kaiken_prove`), `read_file`, `search_files`, `terminal` (MCP: `kaiken_sandbox`) for `opengrep` and tests, `load_skill`.
- Ready call: repeat the old proof with `http_request(method="GET", url="{target_url}/api/orders/2", headers={"Authorization": "Bearer <user-a-token>"})` and the legitimate flow with `http_request(method="GET", url="{target_url}/api/orders/1", headers={"Authorization": "Bearer <user-a-token>"})`; add fresh retest evidence with `kaiken_add_evidence` after the fix.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; applying or retesting a fix needs the matching approval scope; never self-approve. The user records approvals with `kaiken approve fix --reason "why" --by NAME` or `kaiken approve H-1 --reason "why" --by NAME`.

<!-- Adapted from Strix (Apache-2.0) and changed. See THIRD_PARTY_NOTICES.md. -->
