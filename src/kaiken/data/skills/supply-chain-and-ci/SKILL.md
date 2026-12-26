---
name: supply-chain-and-ci
description: "Load for dependency CVEs, lockfiles, package runner identity confusion (npx, pnpm dlx, yarn dlx, bunx, deno) and CI or build-pipeline exposure."
---

# Supply chain and CI

## When to use
- Source, lockfiles, package manifests, build configs or CI files are in scope.
- The target invokes package runners, installs dependencies in privileged workflows or publishes artifacts.
- A leaked registry token, CI secret or service account appears in code or logs.
- Read and test only in-scope repositories and workflows. Do not publish packages, open PRs to third parties or trigger production deployments without explicit approval.

## Dependency and CVE scanning
- Inventory manifests and lockfiles for the real package managers and versions in use. Note workspace packages, vendored code, container base images and language runtimes.
- Use the sandbox `osv-scanner` with the offline PyPI database. It does not query the public OSV API and its offline database covers PyPI only:
```bash
osv-scanner scan source -r /workspace --offline-vulnerabilities --offline --format table
```
- Expected result: a table of affected PyPI packages with vulnerability ids and fixed versions, or a clear message that the database is missing. If the output says the lookup failed or the network is unreachable, the results are incomplete; do not call the project clean.
- The sandbox has no scanner database for npm, Go, Java, container images or other ecosystems, and no package-manager audit commands. For those, ask the operator to run a read-only scan outside the sandbox and provide the output, or approve egress and a local offline database. Record the database date; a stale database is a blind spot.
- Use `gitleaks` for workspace secrets and `opengrep` with `/opt/kaiken/rules/opengrep-minimal.yml` for risky patterns. Their output is a lead.
- Attribute transitive packages to the direct dependency that pulls them in so the fix is actionable.
- Reachability matters: check whether the vulnerable package is imported by shipped code, whether the vulnerable symbol is called, and whether user input can reach the sink.
- Classify each advisory as reachable, not reachable or not applicable with a short reason. Do not file every CVE in the dependency tree as an exploitable finding.
- A dependency CVE needs a version match, a reachable path or clear exposure evidence, and a safe proof. Patch level, overrides and vendor backports can make a version non-vulnerable.

## Package runner identity confusion
- This section is static analysis of workflow and configuration files. The sandbox does not install Node package runners, so do not try to run them inside the sandbox. Read manifests and CI files with `read_file`, `search_files`, `rg` and `opengrep`.
- Understand the actual runner from its documented behaviour: npx and npm exec resolve local binaries, then global and cache, then treat the token as a package spec; bunx has its own local then registry fallback; pnpm dlx, yarn dlx and deno run with npm specifiers fetch by design and have different provider flags.
- The risky pattern is a bare executable or ambiguous package token in a privileged workflow where the intended package or executable name differs from what the registry resolves.
- Record npm or runner version, working directory, workspace and global `node_modules/.bin`, cache, configured registry and scope registries, command flags and CI state from lockfiles and workflow files.
- Check for an exact version pin, lockfile integrity and `--package` binding. Mutable tags and ranges are selectors, not pins.
- Prove the condition: the intended binary is missing from the real local context, the runner resolves an unintended package, that package's executable runs, and the workflow gives it meaningful authority (secrets, write token, deploy or internal network). If you cannot run the workflow safely, use a synthetic canary supplied by the operator or report the static provenance mismatch as a lead.
- A public third-party package being outside the target's ownership is not a bug. The finding is the mismatch between intended provenance and actual resolution, with proof of execution and impact.

## CI and build pipeline exposure
- Read workflow files with `read_file` and `search_files`; the sandbox cannot run CI workflows on a host runner.
- Check workflow files for untrusted input in scripts: pull request titles, branch names, issue bodies, commit messages and `${{ }}` expressions interpolated into `run:`.
- Check `pull_request_target` and workflows that check out and run untrusted code with secrets or write tokens.
- Check self-hosted runners, artifact upload and download, cache poisoning, environment protection rules and OIDC trust policies that allow broad repository or branch claims.
- Check logs and artifacts for printed secrets, tokens, environment dumps, test credentials and internal URLs. Use `http_request` only for artifact URLs inside recorded scope. Rotate any real secret before reporting details.
- Check container images for root user, secrets in layers, mutable base tags and missing signature verification. Keep proof read-only unless the engagement allows registry changes.
- Check deployment configs for public storage buckets, open admin endpoints, default credentials and writable infrastructure state.

## Prove it
- For a dependency issue, show the import or call path, the vulnerable component, the minimal triggering input and the safe effect (for example a controlled exception or file read), plus the lockfile line and version.
- For package confusion, show the real runner resolution from the workflow or lockfile, the fetched package and the authority it inherited. Use a synthetic canary if the operator can run the intended workflow safely.
- For CI exposure, show the untrusted field reaching a privileged command or token. Do not trigger destructive workflows; reproduce with a harmless echo or OOB canary where possible, or cite the static workflow lines plus an operator-provided run log.
- Redact secrets, tokens and internal hostnames that are not needed to prove the issue.

## Retest property
- The direct dependency is upgraded or patched, the vulnerable path is removed, the package runner binds an exact reviewed version or provider, and untrusted workflow input is passed through environment variables or validated. The old resolution or workflow path fails while normal builds pass.

## Reporting notes
- Name the manifest, lockfile, workflow or image, the exact package or action, the version, the reachability verdict and the smallest fix.
- Separate a vulnerable dependency with no reachable path from a proven exploit. State clearly which one you found.

## With Kaiken
- Tools: `terminal` (MCP: `kaiken_sandbox`) for `osv-scanner`, `gitleaks`, `opengrep` and `rg` against `/workspace`, `read_file`, `search_files`, `http_request` (MCP: `kaiken_http_request`) for in-scope artifact URLs, `http_diff` (MCP: `kaiken_http_diff`), `load_skill`.
- Ready call: `terminal("osv-scanner scan source -r /workspace --offline-vulnerabilities --offline --format table")`; `terminal("gitleaks dir /workspace --no-banner --redact --exit-code 0 --verbose")`; `search_files(query="pull_request_target", glob=".github/workflows/*.yml")`.
- Approval: read-only GET requests need no approval. Any write request, method override or request with a body needs the `http-write` approval; active tests need a hypothesis approval; sandbox network commands need `shell-network` approval (project scans in `/workspace` do not need network); never self-approve. The user records approvals with `kaiken approve H-1 --reason "why" --by NAME` (or `--allow-active` / `--allow-write` on `kaiken scan`).
