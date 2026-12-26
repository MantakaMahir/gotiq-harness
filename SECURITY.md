# Security policy

Kaiken is a security harness. Problems in Kaiken itself matter, especially:

- a way for the own loop, subagent or scan setup to edit scope, record
  approvals it was not given or bypass a gate;
- a URL, path, header, browser route or symlink check that lets `http_request`,
  `http_history`, `http_replay`, `browser`, `read_file` or `search_files` reach
  outside its allowed boundary;
- a sandbox boundary gap: host environment or files exposed to the container,
  writable project mount without `--workspace-write`, or a container left
  running after the run;
- leaking secrets or private case data into logs, run files, screenshots,
  reports or provider requests beyond what the user chose to send;
- host installer bugs that overwrite unrelated config or write through
  symlinks.

## Reporting a problem

Report privately. Use GitHub Security Advisories for this repository:

<https://github.com/GotiqLab/kaiken/security/advisories/new>

If that is not available, email hello@gotiq.co and ask for a private channel
before sharing details.

Please include:

- the version or commit;
- the steps to reproduce;
- what you expected and what happened;
- any proof of concept, with secrets and personal data removed.

Do not open a public issue for a vulnerability. Do not test systems you do not
own or have written permission to test.

## Scope

In scope: the `kaiken` package, CLI, MCP server, installers and own loop in this
repository.

Out of scope: targets a user puts in scope for their own testing; third-party
model providers; bugs that need a compromised local account or already-planted
malware; missing hardening with no concrete impact path.

## What to expect

This is a small project maintained by one person. Reports are read as soon as
possible. A fix, a regression test and credit in the release notes are the
normal outcome for a valid report. Please allow time for a fix before public
disclosure.

## Design limits worth knowing

Kaiken is a workflow harness with an optional Docker sandbox for its own loop. It
can send HTTP requests to targets the user put in scope, run sandboxed shell and
Python commands, and drive a headless browser when the `[browser]` extra is
installed. Host agents bring their own tools, which Kaiken does not control.

The Docker sandbox is a container, not a virtual machine. It mounts the project
read-only by default, passes no host environment, applies memory, CPU and PID
limits, sets `no-new-privileges` and removes the container at the end of the
run. `--workspace-write` opts into a writable project mount. `--no-sandbox`
disables terminal and Python tools. It does not isolate the model provider or
protect against a container or kernel escape.

The container starts with `--network none`. Shell and Python traffic is off until a
person approves `shell-network`. After that, a relay offers the in-scope hosts and
ports on the container's loopback interface. The other end of that relay runs in the
Kaiken process and checks recorded scope before it opens each connection, so code
inside the container cannot widen it. Each connection uses one request from the
budget. The relay checks host and port only: a sandbox command can request any path
or method on an in-scope host. `--open-egress` gives the container a normal network
and needs the same approval. Use it only where the network itself is isolated.

The browser checks the URL and method of every request, redirect hop, WebSocket
and service worker fetch against recorded scope. Chromium has no direct network
path: a loopback proxy in the Kaiken process checks each connection again, and
WebRTC cannot send UDP around it. State-changing methods need the `http-write`
approval. Popups are reported and not opened. `about:`, `data:` and `blob:` URLs
are allowed for normal page operation. One limit remains: when a service worker
follows an HTTPS redirect, only the host and port are checked, not the path. The
browser runs on the host as the current user, not in the sandbox.

Approvals need a person at a terminal. `kaiken approve` shows the test and the
scope, asks the person to type the scope value back and refuses scripts and
agent shells that have no interactive terminal. The MCP tool `kaiken_approve`
only returns that command. Approvals for a hypothesis are fingerprinted, so
editing the hypothesis voids them. Scope-wide `active-tests` and `write-tests`
grants come only from `kaiken scan` flags or `kaiken approve`. Over MCP, scope
cannot be widened after the scope stage. The own loop has no approve tool and
cannot edit scope.

This stops an agent from approving its own tests through Kaiken. It does not stop
a program that already runs as your user from faking a terminal, starting a scan
with `--allow-active`, or editing files in `.kaiken/`. If you do not trust the
agent with your user account, run it under another account or in a container.
`kaiken mcp --lab-approvals` turns the human step off for local labs. Those
approvals are marked as not verified by a person. Subagents have a read-only tool belt but can still send scoped HTTP
requests and use the shared sandbox subject to its mount mode.

A `.kaiken/` folder cloned from another repo is untrusted input. Kaiken refuses
symlinks and junctions, skips corrupt case files and never executes case text,
but case fields still reach the model through the brief and tool output. Check
scope, rules and approvals before running a cloned case.
