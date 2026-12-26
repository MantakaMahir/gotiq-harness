---
name: planner-executor-discipline
description: "Load for planning and execution discipline: one evidence-backed task at a time, plan validation, receipts, retries and completion criteria."
---

# Planner and executor discipline

## When to use
- A scan or assessment is drifting across many ideas without closing any.
- You run long multi-step work, resume an interrupted run or coordinate helpers.
- You need to decide whether a task is ready, failed, retryable or complete.

## Two roles
- **Planner:** chooses at most one smallest evidence-backed task for the next turn. It reads recorded state, open hypotheses, coverage and recent results. It does not invent a speculative backlog.
- **Executor:** performs only the supplied task, with the allowed tools and scope. It captures exact evidence, reports the outcome and stops when the task's completion condition is met or blocked.
- Keeping the roles separate stops the executor from wandering and stops the planner from testing without a reason.

## Task contract
Write every task with these parts before running it:
- **Goal:** one sentence about the evidence or boundary to establish.
- **Basis:** the exact prior observation, response ID or file location that makes this task next.
- **Scope and approval:** target URL, identity, method class, budget and whether active or write approval exists.
- **Steps:** a short ordered list with one unknown per step.
- **Completion evidence:** what exact output, status or state would prove success, failure or blocked.
- **Stop rule:** request or turn limit, lockout rule, retry limit and what ends the task early.

A task without a basis or completion evidence is not ready. Do not run it.

## Plan validation
- Validate scope, method, budget, approval and required evidence before the first request.
- Prefer read-only and the smallest request that can change the decision.
- If the task needs a new approval, stop and name the exact approval the user must record. Never self-approve.
- If the task depends on an unproven assumption, test the assumption first or mark the task blocked.

## Evidence receipts
- Keep exact evidence: request ID, method and URL, relevant status and headers, the minimal response excerpt and timestamp.
- Quote evidence verbatim for the fact it proves. Do not rely on chat memory, a summary or a model claim.
- Mark secrets and personal data redacted. Remove values you do not need before storing.
- A failed attempt is recorded with its error. Failed tasks are closed; reopen only when new evidence gives a reason.

## Retries and completion
- Do not repeat the same request or idea without a change. After two or three equivalent failures, change representation, path or approach, or resolve the hypothesis.
- Retry transient errors (timeouts, 429, 5xx) with a small backoff and a cap. Respect rate limits.
- Complete when the completion evidence is captured, not when the budget runs out or the model feels done.
- If blocked by scope, approval, missing credentials or unreachable target, record the exact blocker and move to the next ready task.

## Memory and trace
- Append-only events and case fields are the memory. Every turn and tool result is recorded with IDs.
- Keep the map, hypotheses, evidence, coverage and report fields current so a fresh run can resume from state instead of asking for history.
- Context compaction must drop old conversation text, never the authoritative case facts or citations.

## For Kaiken runs
- Use `kaiken_status`, `kaiken_next` and `kaiken_case` to read state.
- Record hypotheses before active probes and link evidence by ID.
- Resolve weak leads honestly with a reason; do not leave stale leads open.
- Stop when the report gate is recorded or the case is closed, with the exact evidence list and limits.

## With Kaiken
- Tools: `kaiken_status`, `kaiken_next`, `kaiken_case`, `kaiken_add_hypothesis`, `kaiken_add_evidence`, `kaiken_prove`, `kaiken_resolve`, `http_request` (MCP: `kaiken_http_request`), `load_skill`.
- Ready call: `kaiken_status()` and `kaiken_next()` at the start of every turn; record one task basis with `kaiken_add_hypothesis(title="...", bug_class="...", target="GET /api/orders/{id}", why="...", impact="...", test_plan="...", risk="read_only")`; close a weak lead with `kaiken_resolve(hypothesis_id="H-1", status="inconclusive", note="needs missing role")`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
