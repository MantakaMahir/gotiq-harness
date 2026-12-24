---
name: tooling-code-and-browser
description: "Load for repeatable Hurl tests, Hypothesis differentials, Python helpers, Opengrep or AST source mapping and controlled browser automation."
---

# Code and browser tooling

## When to use
- A manual probe should become a repeatable regression request or script.
- Source code is in the workspace and you need a fast map of routes, guards and dangerous sinks.
- A finding needs differential testing across inputs, roles or states.
- Use only in-scope targets and a test workspace. Do not run unbounded fuzzers or write scripts that change state without approval.

## Repeatable tests with Hurl
- Use Hurl to capture a chain: login or setup, control request, probe request, assertion on status, body field or header.
- Keep requests minimal and assert the security property, not only HTTP 200. A probe request that expects 403 after a fix is a useful retest.
- Store test variables in environment files with fake values. Never commit real cookies, tokens or customer data.
- Verify the chain passes against the vulnerable build and fails against the fixed build before attaching it to a report.

## Differential testing with Hypothesis
- Start from an invariant: for example, every role should see only its own tenant, or a parser and the validator should agree on a path.
- Build a small harness that runs the same request or function on two paths and compares the security-relevant outcome, not random noise.
- Vary one axis at a time: encoding, normalization, casing, duplicate keys, ordering or object shape. Bound examples, time and request rate.
- Shrink a failing case to the smallest reproducible input. A flaky or timing-only difference is a lead until repeated with controls.
- Record the seed and exact input for reproduction.

## Python helpers in the sandbox
- Python is for bounded parsing, HMAC/signature checks, payload encoding, response diffing and small HTTP scripts. Use the Gotiq HTTP tool when you want scope, budget, logging and redaction built in.
- Set timeouts, retry limits and a small request ceiling. Handle errors and print only a compact result.
- Do not install packages from untrusted indexes or run unknown scripts from the target. Treat target-provided code as harmful.
- For a proof script, keep the final request sequence and output excerpt in evidence, not a long dump.

## Source mapping with Opengrep and AST tools
- First identify stack and entry points. Then run a fast static pass with the repository's own rules or a standard security ruleset.
- Use AST-grep or Tree-sitter to list routes, handlers, middleware and dangerous calls without dumping the whole repository.
- Map each candidate to a source-to-sink path: user input, decoding or validation, guard, sink and authorization context.
- Search families, not single lines: all routes that load the same resource, all callers of a risky helper, all places a secret is logged or returned.
- Cross-component fields matter: a value checked in one layer and consumed in another may change meaning. Record the checked and consumed representations.
- Convert static candidates into live requests; static analysis alone is not proof. If the target cannot run, report the static lead and the limit.

## Controlled browser automation
- Use Gotiq's scope-checked browser for navigation, snapshot, click, fill, press, evaluate, screenshot, back, forward, reload and scroll.
- For a flow, first snapshot and read the interactive elements, then act one step at a time. Re-snapshot after navigation because element references change.
- Use evaluate for small DOM reads or a controlled fetch from the page origin. Do not paste large page HTML into context; read only the selectors you need.
- Capture network requests and storage keys only when relevant, and redact tokens and personal data.
- Restore any page state you change and do not register persistent service workers or caches.

## Reporting and retest
- Keep the smallest working request, script or chain as an artifact. State the exact assertion that proves the issue and the one that proves the fix.
- Name the tool version when a template or rule set matters. A tool warning is not a finding until the behavior is confirmed.

## Safety notes
- Scope, approval and budget rules apply to scripts exactly as they do to manual tools. A script that bypasses Gotiq's HTTP tool must still respect the recorded scope.
- Never run denial-of-service, credential spray or destructive tests through a helper script unless the engagement explicitly approves it with strict limits.
