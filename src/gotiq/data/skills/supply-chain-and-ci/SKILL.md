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
- Use OSV, Trivy, govulncheck, npm audit or the repository's scanner when available. Record the vulnerability database age; a stale database is a blind spot.
- Attribute transitive packages to the direct dependency that pulls them in so the fix is actionable.
- Reachability matters: check whether the vulnerable package is imported by shipped code, whether the vulnerable symbol is called, and whether user input can reach the sink.
- Classify each advisory as reachable, not reachable or not applicable with a short reason. Do not file every CVE in the dependency tree as an exploitable finding.
- A dependency CVE needs a version match, a reachable path or clear exposure evidence, and a safe proof. Patch level, overrides and vendor backports can make a version non-vulnerable.

## Package runner identity confusion
- Understand the actual runner: `npx` and `npm exec` resolve local binaries, then global and cache, then treat the token as a package spec; `bunx` has its own local then registry fallback; `pnpm dlx`, `yarn dlx` and `deno run npm:` fetch by design and have different provider flags.
- The risky pattern is a bare executable or ambiguous package token in a privileged workflow where the intended package or executable name differs from what the registry resolves.
- Record npm or runner version, working directory, workspace and global `node_modules/.bin`, cache, configured registry and scope registries, command flags and CI state.
- Check for an exact version pin, lockfile integrity and `--package` binding. Mutable tags and ranges are selectors, not pins.
- Prove the condition: the intended binary is missing from the real local context, the runner resolves an unintended package, that package's executable runs, and the workflow gives it meaningful authority (secrets, write token, deploy or internal network).
- A public third-party package being outside the target's ownership is not a bug. The finding is the mismatch between intended provenance and actual resolution, with proof of execution and impact.

## CI and build pipeline exposure
- Check workflow files for untrusted input in scripts: pull request titles, branch names, issue bodies, commit messages and `${{ }}` expressions interpolated into `run:`.
- Check `pull_request_target` and workflows that check out and run untrusted code with secrets or write tokens.
- Check self-hosted runners, artifact upload and download, cache poisoning, environment protection rules and OIDC trust policies that allow broad repository or branch claims.
- Check logs and artifacts for printed secrets, tokens, environment dumps, test credentials and internal URLs. Rotate any real secret before reporting details.
- Check container images for root user, secrets in layers, mutable base tags and missing signature verification. Keep proof read-only unless the engagement allows registry changes.
- Check deployment configs for public storage buckets, open admin endpoints, default credentials and writable infrastructure state.

## Prove it
- For a dependency issue, show the import or call path, the vulnerable component, the minimal triggering input and the safe effect (for example a controlled exception or file read).
- For package confusion, show the real runner resolution, the fetched package and the authority it inherited. Use a synthetic canary if you cannot run the intended workflow safely.
- For CI exposure, show the untrusted field reaching a privileged command or token. Do not trigger destructive workflows; reproduce with a harmless echo or OOB canary where possible.
- Redact secrets, tokens and internal hostnames that are not needed to prove the issue.

## Retest property
- The direct dependency is upgraded or patched, the vulnerable path is removed, the package runner binds an exact reviewed version or provider, and untrusted workflow input is passed through environment variables or validated. The old resolution or workflow path fails while normal builds pass.

## Reporting notes
- Name the manifest, lockfile, workflow or image, the exact package or action, the version, the reachability verdict and the smallest fix.
- Separate a vulnerable dependency with no reachable path from a proven exploit. State clearly which one you found.
