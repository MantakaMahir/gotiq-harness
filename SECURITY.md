# Security policy

Gotiq is a security harness. Problems in Gotiq itself matter, especially:

- a way for the own loop to edit scope, record approvals or bypass a gate;
- a URL, path, header or symlink check that lets `http_request`, `read_file`
  or `search_files` reach outside its allowed boundary;
- leaking secrets or private case data into logs, run files, reports or
  provider requests beyond what the user chose to send;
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

Gotiq is a workflow harness, not a sandbox. The own loop has no shell, but it
can send HTTP requests to targets the user put in scope. Host agents bring
their own tools, which Gotiq does not control.

`gotiq_approve` records the name it is given and relies on the host agent
asking the user first. An MCP agent can call the tool itself; the approval name
is an attestation, not proof. Approvals for a hypothesis are fingerprinted, so
editing the hypothesis voids them. The own loop has no approve tool and cannot
edit scope.

A `.gotiq/` folder cloned from another repo is untrusted input. Gotiq refuses
symlinks and junctions, skips corrupt case files and never executes case text,
but case fields still reach the model through the brief and tool output. Check
scope, rules and approvals before running a cloned case.
