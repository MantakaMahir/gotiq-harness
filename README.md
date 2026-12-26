<a href="https://gotiq.co/kaiken/"><img src="docs/assets/banner.png" alt="Kaiken. Small blade. Real proof. The open security harness for any AI agent, by Gotiq Labs." width="100%"></a>

# Kaiken

[![CI](https://github.com/GotiqLab/kaiken/actions/workflows/ci.yml/badge.svg)](https://github.com/GotiqLab/kaiken/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-e9b93c.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-e9b93c.svg)](pyproject.toml)

**Kaiken is an open-source, autonomous security-testing agent for authorized pentesting and bug bounty.** Give it to any AI coding agent and it works like a careful security engineer. Your agent finds the bugs. Kaiken makes it prove them, and prove the fix. Safety gates written in plain code hold the line, so unproven findings cannot pass.

For pentesters, bug bounty hunters and AppSec engineers who drive an AI agent and want findings they can trust. It covers web apps, APIs, and LLM, AI agent and MCP-server targets.

[Website](https://gotiq.co/kaiken/) · [Docs](https://gotiq.co/kaiken/docs/) · [Reference](docs/REFERENCE.md) · [Benchmark](docs/BENCHMARK.md) · [Discussions](https://github.com/GotiqLab/kaiken/discussions)

<img src="docs/assets/demo.gif" alt="A recorded case. Without proof the gate refuses the bug. Patch 1 blocks the reported attack but two variations still work, so the case cannot close as fixed. Patch 2 stops all of them and the case closes." width="100%">

*A real case on the practice API that ships with Kaiken. The output is shortened.*

## Give Kaiken to your agent

Copy this into Claude Code, Codex, Cursor, OpenCode, Gemini CLI or any other agent that can run commands:

```text
Set up Kaiken in this project and use it for security work.

1. Check for Python 3.11 or newer, uv and git. Then run:
   uv tool install "kaiken[mcp]"
2. From this project, run: kaiken install <host>
   Use your own host name: claude, opencode, codex, cursor, gemini, copilot, windsurf or agents.
3. Add .kaiken/ to .gitignore. Cases hold private findings.
4. Read the skill file it wrote. Then ask me to restart you and approve the kaiken MCP server.
5. Before any test, ask me who gave permission, what is in scope, what is out of scope,
   the budget and the rules. Do not guess them.
```

Kaiken is an alpha, on PyPI as [`kaiken`](https://pypi.org/project/kaiken/) (v0.8.0, [changes](CHANGELOG.md)). To pin a release or take the newest code without PyPI, use `uv tool install "kaiken[mcp] @ git+https://github.com/GotiqLab/kaiken@v0.8.0"` and swap `@v0.8.0` for `@main`.

## How it works

Every test is one **case** in your project. It moves through eight stages, and each stage has a gate made of plain code. The agent cannot talk its way past a gate.

| Stage | What must be true to move on |
|---|---|
| **Scope** | Permission, targets, budget and rules are written down before any test |
| **Map** | The app's parts, entry points and trust boundaries are listed |
| **Pick** | At least one lead, each with a reason, an impact and a test plan |
| **Prove** | The bug has linked evidence. High and critical findings also need a recorded attack, a control request and a second check. Code-decided findings skip the second check |
| **Report** | Steps, impact and fix are written, secrets are hidden, and no found endpoint is silently left out |
| **Fix** | There is a proposal and an owner |
| **Retest** | The old attack, at least two variations and a normal request run again. Only a retest Kaiken ran itself can be reported as fixed |
| **Retro** | One lesson is written, then the case closes |

- **54 MCP tools** for your agent: scoped requests, crawling, API maps, code-decided checks, retests and reports.
- **56 skill packs** the agent loads when it needs them, from access control and injection to LLM and AI apps, MCP servers and cloud. `kaiken skills list` shows them.
- **33 gate checks** you can read in [`gates.py`](src/kaiken/gates.py).
- **Reports** in Markdown, HTML, JSON, CSV and SARIF.

It works in Claude Code, OpenCode, Codex, Cursor, Gemini CLI, GitHub Copilot, Windsurf and any agent that reads SKILL.md files or speaks MCP. [All hosts and config files](docs/REFERENCE.md#use-it-from-any-agent).

## How it compares

- **Versus raw scanners** (nuclei, ZAP, Burp, sqlmap): those print alerts you still have to confirm by hand. Kaiken makes the agent reproduce the bug with recorded evidence and refuses findings that have no proof, which cuts false positives. Kaiken is the workflow layer, not another scanner engine. The optional sandbox can still run those tools.
- **Versus a bare AI agent:** a plain agent can invent a finding or call a patch "fixed" with no check. Kaiken's gates are plain code the agent cannot argue past. Every high or critical finding needs a recorded attack, a control request and a retest the tool ran itself. The [benchmark](docs/BENCHMARK.md) shows more known bugs found with proof, at a higher token cost.

## Quick start

Try it on the practice API. You need Python 3.11 or newer, [uv](https://docs.astral.sh/uv/) and a copy of this repo.

```bash
# terminal 1: start the bundled practice range
uv run python -m kaiken.range --port 8765

# terminal 2: install the MCP extra, set a model provider key, and run a complete scan
uv sync --extra mcp                   # adds the MCP server dependency
export ANTHROPIC_API_KEY=...          # or OPENAI_API_KEY
uv run --extra mcp kaiken setup       # create a case and connect your coding agent
uv run --extra mcp kaiken doctor      # optional: check environment, provider, MCP extra and Docker
uv run --extra mcp kaiken scan --target http://127.0.0.1:8765 --authorized-by "Your Name" \
  --model YOUR-MODEL --no-sandbox
```

Replace `YOUR-MODEL` with a model id your provider offers, or set `KAIKEN_MODEL`. On PowerShell set the key with `$env:ANTHROPIC_API_KEY = "..."`. `--no-sandbox` skips Docker and the shell tools. Drop it after `kaiken sandbox build`.

The proof gates hold with any model, but Kaiken hands the judgment to the one you pick: what to report, how severe it is, and how far to look. A capable, current model finds more and rates it better. A weaker one misses leads and under-rates severity even when the gates pass. Use the strongest model you can, and raise `KAIKEN_REASONING_EFFORT` (low, medium, high) when recall matters.

To run the steps by hand instead:

```bash
uv run kaiken init --track engineer --mode guided
uv run kaiken next                    # what to do now, with example commands
```

## Scan without a coding agent

Kaiken also has its own agent loop. Scan only what you own or have written permission to test:

```bash
kaiken scan --target https://staging.example.test --authorized-by "Your Name" --model YOUR-MODEL
```

Scans are read-only unless you add `--allow-active` or `--allow-write`. Exit codes for CI: `0` no proven finding at or above `--fail-on`, `1` error, `2` a proven finding, `3` unfinished scan, `64` usage or argument error, `130` stopped. [Every flag](docs/REFERENCE.md#autonomous-scan).

## Benchmark

Known bugs found in practice apps on 26 December 2026, with the same model (`gpt-6-luna`) on both sides. Kaiken 0.8.0 ran six times per app and the model alone three times:

| Practice app | With Kaiken | Model alone |
|---|---|---|
| VAmPI, a public practice API | **92%** | 67% |
| `range` | **67%** | 25% |
| `spa_lab` | 67% | 67% |
| `stack_lab` | **33%** | 22% |
| `clean_app`, which has no bugs | 0 junk findings | 0 junk findings |

Every known bug it reported came with recorded proof. It also costs more: about 1 million tokens and 2 to 3 minutes per run, where the model alone needs about 40,000 tokens at most and under a minute. Kaiken still misses bugs, and four of these five apps are our own. Kaiken found none of the scored bugs on Juice Shop with `gpt-6-luna`, on either 0.4.0 or 0.8.0: it flags a public-by-design config endpoint and misses the file-exposure bugs, so a stronger model is likely needed there. Every run, the raw files and the other tools we tested are in [docs/BENCHMARK.md](docs/BENCHMARK.md).

## Safety

- **Read-only by default.** Active and write tests need a person's approval, typed in a terminal or given as a scan flag such as `--allow-active`.
- **Scope is checked on every request** Kaiken sends. It cannot check your agent's other tools.
- **Cases stay in your project.** No telemetry. `kaiken run`, `kaiken scan` and `kaiken verify` send case data and results to the model you choose.
- **No promise of "secure".** Reports say what was checked and what was not.

Kaiken is a workflow harness. The host package does not ship scanner engines. The optional Docker sandbox installs common open-source tools. Never test a system without permission. [All safety rules](docs/REFERENCE.md#safety).

## Docs

- [docs/REFERENCE.md](docs/REFERENCE.md): setup, hosts, scan flags, tools and safety rules.
- [docs/STAGES.md](docs/STAGES.md): every field, the retest table and a worked example.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how the harness, MCP server, loop and sandbox fit together.
- [docs/LIVE_SCAN_RUNBOOK.md](docs/LIVE_SCAN_RUNBOOK.md): checklist before you scan a live target.
- [docs/CI.md](docs/CI.md): run Kaiken in a CI pipeline (GitHub Actions, GitLab CI).
- [docs/EVALUATION.md](docs/EVALUATION.md) and [docs/BENCHMARK.md](docs/BENCHMARK.md): how we measure, and the results.
- [docs/RELEASING.md](docs/RELEASING.md): how to verify a downloaded release.
- [docs/VISION.md](docs/VISION.md) and [docs/PLAN.md](docs/PLAN.md): where Kaiken is going.

## Contribute

[CONTRIBUTING.md](CONTRIBUTING.md) has the dev setup and how to add a gate. Report a security problem in Kaiken itself through [SECURITY.md](SECURITY.md). Be kind: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). What is left before a stable release is in [issue #8](https://github.com/GotiqLab/kaiken/issues/8).

## License

Apache-2.0. Kaiken (KYE-ken, 懐剣) is a small dagger carried for protection. It was called Gotiq before 0.8.0. Gotiq Labs is the lab that makes it.
