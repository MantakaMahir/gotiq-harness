---
name: argument-and-parser-edge-cases
description: "Load for shell-free argument injection, option smuggling and parser or semantic confusion between proxies, routers, validators, caches and back ends."
---

# Argument injection and parser confusion

## When to use
- Input reaches a CLI program without a shell, or changes a target program's options, operands, config file, response file or downstream parser state.
- Two or more components consume the same attacker value: proxy, framework router, validator, cache, filesystem, interpreter, browser, queue or authorization layer.
- The target has duplicate headers, normalization steps, forwarded headers, Unicode or IDNA handling, or overloaded field meanings.
- Only use in-scope targets. Keep argument and parser tests bounded and stop on instability.

## Argument injection without a shell
- The question is not only "is there a shell" but whether attacker data changes the target program's options, operands, config file, response file, subcommand or downstream parser state.
- Build the real chain: request value, application validation, argv builder or command string, process API, child argv, option parser, downstream file or URL parser.
- List-form process APIs keep array boundaries; shell strings add shell splitting; Windows process creation serializes and reparses the command line with its own quoting rules. Some tools reparse an argument as `@file`, a config file, URL or nested command.
- Test option smuggling where an operand becomes an option: output or log path, upload or extraction path, config override, proxy or alternate URL scheme, certificate or credential file, plugin or helper program, working directory and search path.
- Check whether `--` ends options before the untrusted operand and whether a subcommand starts a second parser.
- Check argument-boundary breakout only where a wrapper joins and later splits arguments, or where quoting differs between runtimes. Capture the child's real argv with a wrapper, debugger, audit trace or `/proc/<pid>/cmdline`, because logs render arrays as strings.
- Example probe shapes for a value passed to a file tool or downloader:
```text
--output=/workspace/kaiken-out.txt
--config=/workspace/kaiken.cfg
@/workspace/kaiken-args.txt
-o /workspace/kaiken-out.txt
```
- Expected safe result: the value is passed as a positional operand after `--` or validated against an allowlist; the tool treats it as data. Vulnerable result: a harmless canary file is written, read or fetched from an unintended path, or the tool contacts your in-scope callback URL. Prove the changed option set and a safe effect only.

## Semantic confusion
- Use when two or more components consume the same attacker value. Map the transformation graph and compare what was checked with what is consumed.
- Record exact input, component and version, transformation or fallback, when the security decision happens, and whether both forms remain available.
- **Parser differentials:** duplicate or comma-joined headers, first-match versus last-match, invalid token recovery, quoting, comments, empty members, JSON or multipart confusion, forwarded headers, cookies and URL parsing.
- **Normalization drift:** percent-decoding rounds, slash and backslash handling, dot segments, case folding, Unicode normalization and replacement, IDNA, numeric IP forms and trailing dots. Test path, query and fragment separately.
- **Email and identity drift:** the address is both a principal and a delivery target. Trace normalization, collation, database lookup, selected local user, token binding and final recipient. Check reset, invite, magic link, email change and account linking with two test accounts.
- **Overloaded fields:** a value changes semantic type between layers, such as filename to URL, MIME type to handler, alias to package or external to internal route. Follow normal, error, retry, subrequest and internal redirect paths.
- **State and lifecycle drift:** two views of an object disagree after a partial update, role change, cache fill or async job. Confirm with a read after the write.
- Example duplicate-header and encoding matrix:
```text
X-Forwarded-Host: a.example
X-Forwarded-Host: b.example
Transfer-Encoding: chunked
Transfer-Encoding: identity
path: /admin%2f..%2fadmin
path: /admin/../admin
```
- Expected safe result: every consumer parses the same canonical value or rejects the ambiguous request. Vulnerable result: one layer authorizes the first value while the sink acts on the second, or the router sees a public path while the file handler resolves another path.

## Proof rule
- For argument injection, show the changed option set and a safe effect: an extra file read, a different output location in a test directory, a proxy hit to your canary or a helper path reached. Capture the child's real argv or filesystem effect, not only a log line.
- For parser confusion, show the same minimal input reaching two different security decisions, with a control input that both layers parse the same way. State which boundary misinterpreted the value and what was reached.
- A difference in status, length or error text alone is a lead. Proof needs a protected read, write, bypass or callback.

## False positive check
- The tool rejected the option-like value, or `--` ended option parsing and the value stayed an operand.
- Both layers normalize or reject the same input consistently.
- The canary effect came from your own test client or a debug feature.
- The error page differs but no authorization, file or data boundary was crossed.
- The difference happens only on a local mock that lacks the production proxy or middleware.

## Retest property
- Arguments are passed as fixed option values with proper `--` and allowlists, every consumer parses the value the same way, and ambiguous or duplicate inputs are rejected. The old input no longer changes the option, decision or result while legitimate cases still work.

## Reporting notes
- State the exact parser, runner or query engine, version, input representation and boundary that failed. Keep payloads minimal, redact secrets and personal data, and separate a robustness bug from a security boundary crossing.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`) for normal and approved malformed requests, `http_diff` (MCP: `kaiken_http_diff`) to compare two recorded outcomes, `http_history` (MCP: `kaiken_http_history`), `terminal` and `python_exec` (MCP: `kaiken_sandbox`) for argv and filesystem canaries, `load_skill`.
- Ready call: `http_request(method="GET", url="{target_url}/files?name=kaiken-baseline")` then an approved test-input request with a path or duplicate-header variant; `http_diff(baseline_id="REQ-1", comparison_id="REQ-2")`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; sandbox network probes need `shell-network`; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).

## Sources
- OWASP WSTG, Testing for HTTP Parameter Pollution: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/04-Testing_for_HTTP_Parameter_Pollution
- RFC 9110, HTTP Semantics: https://www.rfc-editor.org/rfc/rfc9110.html
- CWE-88, Argument Injection: https://cwe.mitre.org/data/definitions/88.html
- CWE-436, Interpretation Conflict: https://cwe.mitre.org/data/definitions/436.html
- WHATWG URL Standard: https://url.spec.whatwg.org/
