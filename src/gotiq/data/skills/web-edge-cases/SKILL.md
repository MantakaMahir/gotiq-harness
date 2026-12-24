---
name: web-edge-cases
description: "Load for argument injection, parser semantic confusion, weak or default password tests, and query-language injection in JSONPath, XPath, LDAP, OData or Lucene."
---

# Web edge cases

## When to use
- Input reaches a CLI program without a shell, two components parse the same value, you are checking authentication strength, or a scalar becomes part of a query expression.
- Use only in-scope targets. Keep weak-password and parser tests bounded and stop on lockout, rate limit or instability.

## Argument injection (shell-free)
- The question is not only "is there a shell" but whether attacker data changes the target program's options, operands, config file, response file, subcommand or downstream parser state.
- Build the real chain: request value, application validation, argv builder or command string, process API, child argv, option parser, downstream file or URL parser.
- List-form process APIs keep array boundaries; shell strings add shell splitting; Windows process creation serializes and reparses the command line with its own quoting rules. Some tools reparse an argument as `@file`, a config file, URL or nested command.
- Test option smuggling where an operand becomes an option: output or log path, upload or extraction path, config override, proxy or alternate URL scheme, certificate or credential file, plugin or helper program, working directory and search path.
- Check whether `--` ends options before the untrusted operand and whether a subcommand starts a second parser.
- Check argument-boundary breakout only where a wrapper joins and later splits arguments, or where quoting differs between runtimes. Capture the child's real argv with a wrapper, debugger, audit trace or `/proc/<pid>/cmdline`, because logs render arrays as strings.
- Prove the changed option set and a safe effect: an extra file read, a different output location in a test directory, a proxy hit to your canary or a helper path reached. Do not use dangerous hooks or write outside the test area.

## Semantic confusion
- Use when two or more components consume the same attacker value: proxy, framework router, validator, cache, filesystem, interpreter, browser, queue or authorization layer.
- Map the transformation graph and compare what was checked with what is consumed. Record exact input, component and version, transformation or fallback, when the security decision happens, and whether both forms remain available.
- Parser differentials: duplicate or comma-joined headers, first-match versus last-match, invalid-token recovery, quoting, comments, empty members, JSON or multipart confusion, forwarded headers, cookies and URL parsing.
- Normalization drift: percent-decoding rounds, slash and backslash handling, dot segments, case folding, Unicode normalization and replacement, IDNA, numeric IP forms and trailing dots. Test path, query and fragment separately.
- Email and identity drift: the address is both a principal and a delivery target. Trace normalization, collation, database lookup, selected local user, token binding and final recipient. Check reset, invite, magic link, email change and account linking with two test accounts.
- Overloaded fields: a value that changes semantic type between layers, such as filename to URL, MIME type to handler, alias to package or external to internal route. Follow normal, error, retry, subrequest and internal redirect paths.
- State and lifecycle drift: two views of an object disagree after a partial update, role change, cache fill or async job. Confirm with a read after the write.
- Prove the disagreement with one minimal input and a control that the check and sink agree on. State which boundary misinterpreted the value.

## Weak password and credential checks
- Test default and weak credentials only on test accounts or explicitly approved login endpoints. Do not spray production or use breached credential lists against real users.
- Enumerate username policy separately from password strength. Check login error differences, registration availability, reset responses and timing carefully; a single timing sample is not proof.
- Before any password guess sequence, check rate limit, lockout, CAPTCHA, MFA and account recovery. Use a small approved list and stop on lockout. Report missing rate limiting only if the attempt budget and impact are demonstrated.
- Password policy baseline: minimum length for single-factor use, screening against common and breached passwords, no forced composition rules, support for long passphrases and no silent truncation. Missing complexity rules alone are not a vulnerability.
- Check generated passwords, invite tokens, reset tokens and API keys for entropy, expiry, single use and scope.
- Prove weak credentials by logging in with the test account and reaching only the data that account owns. Never use another person's account or password.

## Query-language injection
- Applies when a search, filter, sort, selector, authorization rule or export input is interpolated into JSONPath, JMESPath, XPath, LDAP filter, OData, Lucene, Cypher or a custom filter DSL.
- Map the scalar path and record a known-match value and a known-no-match value. Keep auth, sibling fields, pagination and ordering fixed.
- For each scalar, run a four-cell matrix using the input's own accepted value `V` around true and false clauses for both quote styles, for example `V' || @.status == @.status || 'V` and `V' && @.status != @.status && 'V`. Replace the property with the actual record property. The OR/true cells should broaden and the AND/false cells should narrow; compare returned object identities, not just status or length.
- Infer the expression grammar from documentation, errors, client code or source. Test query parameters, JSON and form fields, headers, cookies, GraphQL arguments and WebSocket messages.
- Do not close a scalar as safe until the matrix is complete or a control proves the value never reaches expression construction.
- Prove with a structural diff that returned records or authorization decisions changed. A quote causing a 500 is a lead, not injection proof.

## Retest property
- Arguments are passed as fixed option values with proper `--` and allowlists, every consumer parses the value the same way, authentication enforces lockout and breach screening, and query inputs stay data through a parameterized parser. The old input no longer changes the option, decision or result while legitimate cases still work.

## Reporting notes
- State the exact parser, runner or query engine, version, input representation and boundary that failed.
- Keep payloads minimal, redact secrets and personal data, and separate a robustness bug from a security boundary crossing.
