---
name: command-injection-rce
description: "Load when input may reach a shell, system tool, template engine or unsafe deserializer."
---

# Command injection and RCE

## When to use
- Features that call system tools: ping, DNS lookup, file conversion, backup, git, archive, image processing.
- Parameters passed to shells, templates, deserialization or dynamic loaders.
- Only test targets listed in recorded scope. Command execution is high risk. Ask before any write or persistent probe.

## Understand the surface
- Look for shell wrappers: exec, system, popen, subprocess with shell=True, backticks, Runtime.exec, ProcessBuilder.
- Identify whether input reaches a command argument, a file name, an environment variable or a template.
- Check template engines: user input rendered as a template rather than as data.
- Check deserialization sinks: cookies, tokens, message queues, RPC.
- Note sandboxes and containers. Keep claimed impact within the boundary you can verify.

## High-value probes
- Template math probes first: `${7*7}`, `{{7*7}}`, `<%= 7*7 %>`. A rendered `49` shows evaluation.
- Command contexts, only with approval: separator probes `;`, `|`, `&&`, newline and backticks with a benign marker command like `echo kaiken`.
- Timing probe in a command context: a short sleep and compare with baseline across repeated trials.
- Argument injection without a shell: values starting with `-` for tools like git, curl, tar, convert.
- Out-of-band confirmation: make the server send an HTTP request to the Kaiken callback listener (`oob_start`, `oob_new_url`, `oob_poll`, `oob_stop`) or an in-scope controlled HTTP callback host, for example through a shell separator plus `curl` with a unique token in the path. Expected result: a listener hit with your token and timestamp proves execution; no hit means blocked, wrong context or unreachable listener. The listener is HTTP only and loopback by default, with no DNS callbacks. A remote target cannot call loopback unless the operator starts the MCP server with `--oob-network` and a reachable `public_url`; use an in-scope HTTP callback host otherwise. Do not rely on DNS lookup arguments, because a DNS callback can never arrive at the Kaiken listener.
- Log paths: log lines that reach a shell or template during failed logins or processing.
- Deserialization: fingerprint the library and use detection payloads only. No weaponized chains unless approved.

## Prove it
- Show output of a harmless command you choose (`id`, `hostname`, `echo <marker>`) in the response, or an OOB callback caused by a command.
- Template math proves template injection. Escalate to command execution only with controlled command output or a file read.
- A timing-only signal needs repeated trials and a baseline. Keep delays short and call it likely.
- Do not modify files or spawn shells. Clean up any artifact you created.

## Retest property
- User input reaches the command or template only as inert data. The old marker output, template math or timing difference disappears while the feature still works for valid input.

## Reporting notes
- Include the vulnerable parameter, payload, command used and observed output. Redact internal hostnames and environment values.
- Avoid claiming RCE from template math or from a sandboxed run without describing the permissions observed.

## With Kaiken
- Tools: `http_request` (MCP: `kaiken_http_request`), `http_diff` (MCP: `kaiken_http_diff`), `oob_start`, `oob_new_url`, `oob_poll` and `oob_stop` (MCP: `kaiken_oob`), `terminal` and `python_exec` (MCP: `kaiken_sandbox`) for encoding payloads, `load_skill`.
- Ready call: `oob_start()` then `oob_new_url(label="rce")`; after approval send one marker payload through `http_request(method="GET", url="{target_url}/ping?host=kaiken-baseline", hypothesis_id="H-1")` then the approved probe; poll with `oob_poll()`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
