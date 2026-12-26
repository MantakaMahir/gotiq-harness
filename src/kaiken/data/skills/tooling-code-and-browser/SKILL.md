---
name: tooling-code-and-browser
description: "Load for repeatable Python or curl regression tests, deterministic differential matrices, Opengrep and text source mapping, and controlled scope-checked browser automation."
---

# Code and browser tooling

## When to use
- A manual probe should become a repeatable regression request or a small script.
- Source code is in the workspace and you need a fast map of routes, guards and dangerous sinks before probing.
- A finding needs a deterministic differential check across encodings, roles or states.
- Only use in-scope targets and a test workspace. Do not run unbounded fuzzers, stress tests or scripts that change state without approval.

## Repeatable tests with Python or curl
- The sandbox has `python3`, `curl`, `sh` and `jq`. It does not need an external test runner to capture a clean proof chain.
- Keep a regression test that **fails on the vulnerable build and passes on the fixed build**. The test asserts the security property, for example that an unauthorized role gets a denial. On the vulnerable build the assertion fails; on the fixed build it passes.
- Put the control request next to the probe request in the same script. Use fake values in environment variables or a local config; never commit real cookies, tokens or customer data.
- A short Python standard-library script inside the sandbox can capture status and response fields:
```python
import http.client, json, os


def call(method, path, token, body=None):
    conn = http.client.HTTPSConnection(os.environ["TARGET_HOST"], timeout=10)
    headers = {"Authorization": "Bearer " + token}
    payload = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        payload = json.dumps(body)
    conn.request(method, path, body=payload, headers=headers)
    res = conn.getresponse()
    data = res.read(4000).decode("utf-8", "replace")
    conn.close()
    return res.status, data


# On the vulnerable build this assertion fails. On the fixed build it passes.
status, _ = call("GET", "/api/orders/2", os.environ["USER_A_TOKEN"])
assert status in (403, 404), "user A can read order 2"
status, _ = call("GET", "/api/orders/1", os.environ["USER_A_TOKEN"])
assert status == 200, "owner access must still work"
```
- Expected result: on the fixed build the script exits 0 and the old probe request receives a denial while the owner request still succeeds. On the vulnerable build the denial assertion fails and the script exits non-zero. That is the regression test direction to record.
- Run the script with `python_exec` or write it to a workspace file and run it with `terminal`. Sandbox network is off until the operator records the `shell-network` approval; only recorded scope host and port pairs are reachable, and relayed connections count toward the budget.
- For a pure HTTP request that Kaiken should log, use `http_request` first and use the recorded request id in evidence. Put the repeatable script in the case notes, not a long raw dump.

## Deterministic differential checks
- Start from an invariant, for example: every role sees only its own tenant, or a path validator and a file resolver agree on the same value.
- Use a small explicit matrix instead of random fuzzing. Vary one axis at a time: encoding, casing, duplicate keys, slash direction, trailing dot or whitespace.
```python
import base64, json, urllib.parse

base = "order/2"
variants = [
    base,
    "order%2f2",
    "order%2F2",
    "order/./2",
    "order/%2e/2",
    "order//2",
    "order\\2",
]
for value in variants:
    encoded = urllib.parse.quote(value, safe="")
    print(value, "->", encoded)
```
- Expected result: a table of exact inputs and security outcomes. The vulnerable case differs from the control case in a security-relevant way; a difference in HTML size or an error string alone is not enough.
- Reduce a failing case to the shortest input that still differs. Record the matrix rows, the seed or script version and the exact control. Re-run the smallest case twice before reporting.
- Timing-only differences need three repeated trials against a baseline, with short delays. Treat a flaky difference as a lead.

## Python helpers in the sandbox
- Use `python_exec` for bounded parsing, encoding, token structure checks with standard-library `hmac` and `hashlib`, response diffing and small HTTP clients.
- Set timeouts, retry limits and a small request ceiling. Print only a compact result and handle errors without swallowing them.
- Do not install packages from untrusted indexes and do not execute target-provided scripts. Treat target code as hostile.
- Prefer `http_request` when you want Kaiken scope, budget, approval, traffic logging and redaction built in. A sandbox script is still bound by the same scope and budget rules and must not be used to bypass them.

## Source mapping with Opengrep and text search
- First identify the stack, entry points and configuration files with `read_file` and `search_files`. Do not read secret-like files; Kaiken blocks them.
- Run the shipped multi-language Opengrep rules over the project mounted read-only at `/workspace`:
```bash
opengrep scan --config /opt/kaiken/rules/opengrep-minimal.yml --quiet /workspace
```
- Expected result: file and line hits for risky patterns such as eval, command execution, raw SQL or unsafe deserialization. Each hit is a lead, not proof.
- The sandbox has `rg` (ripgrep) for fast text search. Use it to find route decorators, middleware, guards, callers of a risky helper and places a secret is logged or returned:
```bash
rg -n "login_required|require_role|check_owner|raw_sql|child_process|eval\(" /workspace
```
- There is no syntax-tree parser in the image. Use `rg` and small Python parsers from the standard library when you need structure; do not invent a dependency that is not installed.
- Map each candidate to a source-to-sink path: input, decoding or validation, guard, sink and authorization context. Search families, not single lines: all routes that load the same resource, all callers of a risky helper, all places a secret is logged.
- Cross-component fields matter: a value checked in one layer and consumed in another may change meaning. Record both representations, for example the raw path checked by a proxy and the decoded path used by the framework.
- Convert static candidates into live requests with `http_request`. Static analysis alone is not proof. If the target cannot run, report the static lead and the limit.

## Controlled browser automation
- Use Kaiken's scope-checked browser: `browser` in the own loop or `kaiken_browser` over MCP. Actions are `goto`, `snapshot`, `click`, `fill`, `press`, `wait`, `evaluate`, `screenshot`, `back`, `forward`, `reload` and `scroll`. `dialog` is `dismiss` by default or `accept`.
- Start with `snapshot` to read interactive elements, then act one step at a time. Re-snapshot after navigation because element references change.
- Use `evaluate` for small DOM reads or a controlled same-origin fetch. Do not paste large page HTML into context; read only the selector or property you need.
- The browser enforces recorded scope for navigations, redirects, WebSockets and subresources. State-changing methods and writes need the `http-write` approval, the same as `http_request`. While the run's own callback listener is running, only its loopback port is allowed outside recorded scope.
- Outputs dialogs, console messages, page errors and page-load requests masked and labelled untrusted. Capture storage keys only when relevant and redact tokens and personal data.
- Restore page state you change and do not register persistent service workers or caches.

## Proof rule
- A scanner hit, code pattern, script print or browser observation is a lead until it shows the broken security boundary with a control.
- Proof is one of: a recorded request and response showing the unauthorized data or action; a regression script that fails on the vulnerable build and passes on the fixed build with the control branch still passing; or a browser-observed effect such as a dialog, DOM change or callback that a clean control does not produce.
- Keep the smallest working script or request chain, its request ids, and the exact assertion that proves the issue and the one that proves the fix.

## False positive check
- The Opengrep hit is unreachable, dead code, a test fixture or an escaped value that never reaches the sink.
- The assertion failed because of a bad login, timeout, wrong host or missing test data, not because of the vulnerability.
- The script passes on the vulnerable build too, or fails on both builds for an unrelated reason.
- The browser effect came from a cached page, an extension, your own test page or a previous session. Repeat in a clean context.
- The timing difference disappears across three repeated control trials.
- A tool warning or version banner is not proof of exploitability.

## Retest property
- The regression test passes on the fixed build and still fails on the vulnerable build. The old proof no longer produces the unauthorized effect while the legitimate flow assertion still passes.

## Reporting notes
- Name the tool and version when a rule set or browser build matters. Include the exact script or request, the assertion, the control result and the redacted output excerpt.
- State what you did not check: files not read, routes not exercised, browser engines or viewports not tested.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `http_diff` (MCP: `kaiken_http_diff`), `python_exec` and `terminal` (MCP: `kaiken_sandbox`), `read_file`, `search_files`, `browser` (MCP: `kaiken_browser`), `load_skill`.
- Ready call: `python_exec("print('ready')")` for a local calculation; `browser(action="snapshot")` after `browser(action="goto", url="{target_url}")`; `http_request(method="GET", url="{target_url}/api/orders/1", headers={"Authorization": "Bearer ..."})`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; sandbox network scripts need the `shell-network` approval; never self-approve. The user records approvals with `kaiken approve SCOPE --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).

## Sources
- Python standard library http.client: https://docs.python.org/3/library/http.client.html
- curl documentation: https://curl.se/docs/
- Opengrep documentation: https://github.com/opengrep/opengrep
- Playwright browser automation: https://playwright.dev/python/docs/intro
- RFC 9110, HTTP Semantics: https://www.rfc-editor.org/rfc/rfc9110.html
