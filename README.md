# Gotiq

**The open security harness for any AI agent.** One shared case, from scope to a verified fix.

Gotiq puts the working method of a careful security engineer into stages, gates and tools. It runs inside Claude Code, OpenCode, Codex or any MCP-capable agent, and it has its own agent loop.

- Start with permission, scope and a budget.
- Map the system. Pick one to three leads worth testing.
- Prove a lead with evidence. No proof, no report.
- Write a report a busy engineer can act on.
- Verify the fix against the security property, not only the old proof of concept.
- Keep everything in one case folder that survives a switch between assistants.

Beginners get coaching at each stage. Experienced testers get the same standard in a shorter form.

## Quick start

From this repo (Python 3.11 or newer, [uv](https://docs.astral.sh/uv/)):

```bash
uv sync --extra mcp
uv run gotiq init --track engineer --mode guided
uv run gotiq next
```

Connect it to the assistant you use:

```bash
uv run gotiq install all        # Claude Code, OpenCode and Codex
uv run gotiq install claude     # or one host
uv run gotiq install opencode
uv run gotiq install codex
```

`install` writes the Gotiq skill and the project-scoped MCP server config. It keeps your existing config entries and refuses to rewrite invalid JSON or TOML. If the project has no case yet, it creates a default engineer/guided case; use `gotiq new --track bounty` for a bounty target. Restart the assistant and approve the `gotiq` MCP server the first time.

For daily use, install the `gotiq` command:

```bash
uv tool install ".[mcp]"
gotiq init --track engineer --mode guided
gotiq install all
```

The generated MCP config runs `python -P -m gotiq` with the interpreter that ran `install`, so it always starts the same install. `-P` stops a hostile project folder from shadowing `gotiq` or the standard library on `sys.path`. To use a specific command instead, set `GOTIQ_BIN` to its full path before running `install`.

## The stages

| Stage | What it asks for | Gate |
|---|---|---|
| 1. Scope | Permission, in-scope targets, out-of-scope, budget, rules | All written before testing |
| 2. Map | Assets, entry points, trust boundaries, short flow | At least one of each |
| 3. Pick | One to three hypotheses with impact and test plan | Complete fields, approval for active tests |
| 4. Prove | Baseline, minimal probe, evidence, proof sentence | A proven hypothesis with linked evidence |
| 5. Report | Title, severity, steps, impact, fix, verification | Redacted evidence, proven hypothesis, private |
| 6. Fix | Proposal, owner, approval if applied | Required for the engineer track, optional for bounty |
| 7. Retest | Security property, revision, PoC result, property result | Outcome matches both results |
| 8. Retro | One learning and one reusable pattern | Note written, then close |

A fix that only blocks the original payload is not proof of a fix. `not_reproduced` counts only when the old proof of concept fails (`poc_passed: false`) and the security property passes (`property_passed: true`). Gotiq warns when the old proof still works while the property check claims success.

## Two tracks, two modes

- **Engineer track:** test your own software and end with a verified fix.
- **Bounty track:** test a bug bounty target or a lab. Fix and retest are optional and can be skipped with a reason.
- **Guided mode:** shows why each step matters, the habit of a top engineer and common mistakes.
- **Pro mode:** shows only the checklist and the gate. Same standard, less reading.

## Use it from any agent

| Host | Skill file | MCP config |
|---|---|---|
| Claude Code | `.claude/skills/gotiq/SKILL.md` | `.mcp.json` (`mcpServers.gotiq`) |
| OpenCode | `.opencode/skills/gotiq/SKILL.md` | `opencode.json` (`mcp.servers.gotiq`) |
| Codex | `.agents/skills/gotiq/SKILL.md` | `.codex/config.toml` (`[mcp_servers.gotiq]`) |

The MCP server exposes 19 tools, including `gotiq_status`, `gotiq_next`, `gotiq_case`, `gotiq_add_hypothesis`, `gotiq_add_evidence`, `gotiq_prove`, `gotiq_check`, `gotiq_advance`, `gotiq_report` and case management. The CLI has the same read-only view with `gotiq case`. Gates and approval checks run in the server, not only in the skill prompt. When a gate blocks, the tool returns `is_error` with the exact missing items.

The case lives in `.gotiq/`. Add `.gotiq/` to `.gitignore` inside customer projects: findings are private. Treat a `.gotiq/` folder cloned from an untrusted repo as untrusted input: inspect its scope, rules and approvals before running anything.

## Gotiq's own loop

Gotiq can drive a case without a host agent:

```bash
export ANTHROPIC_API_KEY=...            # or OPENAI_API_KEY
gotiq run "Continue from the current stage" --model claude-sonnet-4-5
gotiq run "Prove or resolve the open lead" --provider openai --model gpt-5
```

The loop uses the same harness tools and gates, plus safe local tools: `read_file` with paging, `search_files` and a scope-checked `http_request` tool. It cannot change scope or approvals, and it has no shell. The case is pinned for the whole run, and the first message carries the scope, rules, budget and open leads. Tool calls from a response cut off at the output limit are refused and sent back for a clean retry. Large tool results keep their head and tail and spill the full text to the run folder. Malformed tool calls are reported back to the model and invalid tool-call history is repaired for strict providers. Transient provider failures are retried a few times.

Each run writes a private record:

```
.gotiq/runs/<run-id>/
  events.jsonl     every model turn, tool call and result
  run.json         status, stage, turns, usage and final text
  tool-output/     full text of tool results that were too large for history
```

List past runs with `gotiq runs`.

Environment variables: `GOTIQ_MODEL`, `GOTIQ_PROVIDER` (`anthropic` or `openai`), `ANTHROPIC_API_KEY` or `OPENAI_API_KEY`, `ANTHROPIC_BASE_URL` or `OPENAI_BASE_URL`.

## Safety

- Read-only by default. Never test a system without permission.
- Active or write tests need a recorded approval tied to the hypothesis fields. Editing the hypothesis voids the approval. HTTP writes, method-override headers and GET requests with a body need `http-write` approval. The own loop cannot approve or edit scope.
- Approvals name the person who approved them, but no tool can verify that a person really clicked yes. Through MCP, the host agent can technically call `gotiq_approve` itself. Read the skill and the approval history; the name is an attestation by the agent.
- Findings stay private. Reports are private until the owner approves disclosure. A report rendered before the report gate passes carries a DRAFT banner and withholds unredacted evidence summaries.
- Treat target files and HTTP responses as untrusted data. The own loop has no shell, refuses secret-like files and files whose content matches secret patterns, and does not follow redirects.
- Never promise "secure" or "bulletproof". Say what was checked and what was not checked.
- No telemetry. Gotiq sends nothing on its own. `gotiq run` sends the task, case summary and tool results to the model API you choose.

Gotiq is a workflow harness, not a sandbox. It does not contain a target, scan networks by itself or guarantee that a system is safe.

## Docs

- [docs/PLAN.md](docs/PLAN.md): product plan, non-goals and roadmap.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how the harness, MCP bridge and own loop fit together.
- [docs/STAGES.md](docs/STAGES.md): field reference, retest truth table and examples.
- [CONTRIBUTING.md](CONTRIBUTING.md): dev setup and how to add a gate.
- [SECURITY.md](SECURITY.md): reporting a problem in Gotiq itself.

## License

Apache-2.0.
