# Security policy

Gotiq is a security harness. Problems in Gotiq itself matter, especially:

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

<https://github.com/MantakaMahir/gotiq-harness/security/advisories/new>

If that is not available, contact the maintainer directly and ask for a
private channel before sharing details.

Please include:

- the version or commit;
- the steps to reproduce;
- what you expected and what happened;
- any proof of concept, with secrets and personal data removed.

Do not open a public issue for a vulnerability. Do not test systems you do not
own or have written permission to test.

## Scope

In scope: the `gotiq` package, CLI, MCP server, installers and own loop in this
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

Gotiq is a workflow harness with an optional Docker sandbox for its own loop. It
can send HTTP requests to targets the user put in scope, run sandboxed shell and
Python commands, and drive a headless browser when the `[browser]` extra is
installed. Host agents bring their own tools, which Gotiq does not control.

The Docker sandbox is a container, not a virtual machine. It mounts the project
read-only by default, passes no host environment, applies memory, CPU and PID
limits, sets `no-new-privileges` and removes the container at the end of the
run. `--workspace-write` opts into a writable project mount. `--no-sandbox`
disables terminal and Python tools. It does not isolate the model provider or
protect against a container or kernel escape.

The browser route handler checks every request against the recorded scope and
aborts out-of-scope URLs. `about:`, `data:` and `blob:` URLs are allowed for
normal page operation. The browser runs on the host as the current user, not in
the sandbox.

`gotiq_approve` records the name it is given and relies on the host agent
asking the user first. An MCP agent can call the tool itself; the approval name
is an attestation, not proof. Approvals for a hypothesis are fingerprinted, so
editing the hypothesis voids them. Scope-wide `active-tests` and `write-tests`
grants are recorded only by `gotiq scan` flags or an explicit CLI/MCP approve
call from the authorising person. The own loop has no approve tool and cannot
edit scope. Subagents have a read-only tool belt but can still send scoped HTTP
requests and use the shared sandbox subject to its mount mode.

A `.gotiq/` folder cloned from another repo is untrusted input. Gotiq refuses
symlinks and junctions, skips corrupt case files and never executes case text,
but case fields still reach the model through the brief and tool output. Check
scope, rules and approvals before running a cloned case.
