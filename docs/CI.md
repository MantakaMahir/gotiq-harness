# Run Kaiken in CI

Kaiken's `scan` command is built for pipelines: it is read-only by default,
scope-gated, and returns [exit codes](#exit-codes) a CI job can act on. This page
shows how to wire it into GitHub Actions and GitLab CI. Copy-paste snippets live in
[`examples/ci/`](../examples/ci/).

Before anything runs:

- **A model key is required, and it must be a CI secret.** `kaiken scan` drives a
  model through your provider's API, so the job needs a provider key
  (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `OPENROUTER_API_KEY`, ...). Store it as a
  CI secret and pass it through the job environment. Never commit a key and never
  put it on the command line.
- **Scope must list only systems you are allowed to test.** `--target` /
  `--target-list` and the scope file name the targets. Point them at your own
  staging or preview deployment, never a third party you have no permission to test.
  `--authorized-by` is required and is recorded in the case.
- **A reachable target.** The scan runs a preflight GET against each HTTP target and
  exits `3` if it does not answer, so deploy or start the target first.

## GitHub Actions

Use the composite action at
[`.github/actions/kaiken-scan`](../.github/actions/kaiken-scan/action.yml). It
installs a pinned Kaiken release, runs `kaiken scan` read-only against your scope,
writes a SARIF file, and fails the step with the real scan exit code. Full workflow:
[`examples/ci/github-actions.yml`](../examples/ci/github-actions.yml).

```yaml
jobs:
  kaiken:
    runs-on: ubuntu-latest
    env:
      ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }} # a CI secret
    steps:
      - uses: actions/checkout@v4
      - name: Kaiken scan
        uses: GotiqLab/kaiken/.github/actions/kaiken-scan@v0.8.0
        with:
          version: v0.8.0
          authorized-by: "Platform Security"
          target: https://staging.example.test
          provider: anthropic
          model: your-model-id
          fail-on: high
          sarif: kaiken.sarif
      - name: Upload SARIF to code scanning
        if: always() && hashFiles('kaiken.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: kaiken.sarif
```

The provider key is set as **job-level `env`**. Composite-action steps inherit the
job and workflow environment, so the key reaches the scan without ever being an
action input (inputs show up in logs; a secret should not). Set only the one key
that matches your provider.

### Action inputs

| Input | Default | Meaning |
|---|---|---|
| `version` | `v0.8.0` | Kaiken release tag to install. Pin it. |
| `authorized-by` | (required) | Who authorised the scan and its scope. |
| `target` | - | A single in-scope target URL, host or path. |
| `target-list` | - | Path to a scope file, one in-scope target per line. |
| `provider` | - | `anthropic`, `openai`, `openai-compatible`, `openrouter` or `ollama`. Inferred from the model when unset. |
| `model` | - | Model id. Optional if `KAIKEN_MODEL` is in the env. |
| `fail-on` | `info` | Severity at or above which a proven finding fails the job (exit `2`). |
| `mode` | `standard` | Budget profile: `quick`, `standard` or `deep`. |
| `sandbox` | `false` | `false` passes `--no-sandbox` (read-only HTTP scan, no shell tools). |
| `sarif` | `kaiken.sarif` | Where to write the SARIF file. Empty to skip. |
| `extra-args` | - | Extra arguments appended to `kaiken scan` verbatim. |

Outputs: `exit-code` (the real scan exit code) and `sarif` (the SARIF path).

### Uploading SARIF to code scanning

`kaiken export --format sarif` writes SARIF 2.1.0 with CWE rule ids, rule help and a
`security-severity` when a CVSS score is recorded. The action always writes it, even
when the scan fails on findings, and the upload step runs with `if: always()` so the
report still lands in the Security tab.

One honest caveat: web findings without a recorded file and line carry
`logicalLocations` only, which **GitHub code scanning does not accept as a physical
location** and may reject. Kaiken notes this in the run output. A real upload to
GitHub code scanning has not yet been verified end to end, so treat the upload step
as best-effort and check the first run. The SARIF file itself is always a valid,
downloadable artifact.

## GitLab CI

GitLab has no composite actions, so the job installs Kaiken and runs the scan
directly. Full job: [`examples/ci/gitlab-ci.yml`](../examples/ci/gitlab-ci.yml).

```yaml
kaiken-scan:
  image: python:3.12-slim
  variables:
    KAIKEN_VERSION: "v0.8.0"
    KAIKEN_PROVIDER: "anthropic"
    KAIKEN_MODEL: "your-model-id"
  before_script:
    - apt-get update -qq && apt-get install -y --no-install-recommends git
    - pip install --quiet uv
    - export PATH="$HOME/.local/bin:$PATH"
    - uv tool install "kaiken @ git+https://github.com/GotiqLab/kaiken@${KAIKEN_VERSION}"
  script:
    - |
      kaiken scan \
        --target-list ci/kaiken-scope.txt \
        --authorized-by "Platform Security" \
        --fail-on high \
        --no-sandbox \
        --quiet
  after_script:
    - export PATH="$HOME/.local/bin:$PATH"
    - kaiken export --out kaiken.sarif --format sarif || true
    - kaiken export --out kaiken-report.md || true
  artifacts:
    when: always
    paths: [kaiken.sarif, kaiken-report.md]
    expire_in: 30 days
```

Set `ANTHROPIC_API_KEY` (or your provider's key) as a **masked, protected CI/CD
variable**, not in the file. GitLab's security dashboard ingests its own SAST report
format rather than SARIF, so the SARIF here is a downloadable artifact, not a parsed
dashboard feed.

## Exit codes

`kaiken scan` returns (from `kaiken scan --help`):

| Code | Meaning |
|---|---|
| `0` | Completed scan, no proven finding at or above `--fail-on`, report recorded (or case closed with a reason), at least one answered request. |
| `1` | Error: missing model or provider key, Docker unavailable, or another setup error. |
| `2` | A proven finding at or above `--fail-on`. |
| `3` | Unfinished scan: target did not answer preflight, report gate not recorded, case not closed, or no HTTP answer. Returned `3` even if a finding was proven. |
| `64` | Usage or argument error (unknown option or bad value). |
| `130` | Stopped with Ctrl+C. |

`--fail-on` takes `none`, `info`, `low`, `medium`, `high` or `critical` and defaults
to `info`. `--fail-on none` disables only the finding code (`2`), not the unfinished
code (`3`). The action keeps that same default, so the CI path never weakens a gate:
a scan that cannot finish, or proves a finding at your threshold, fails the job.

## Why a composite action, not a reusable workflow

A composite action drops into an existing job as one step, so you can run the scan
right after your own build/deploy-to-staging steps and reuse that job's environment
and secrets. A reusable workflow (`workflow_call`) would own a whole job and make
passing the already-deployed target and the provider secret clumsier. If you prefer
to centralise the whole job, the GitLab-style "install and run `kaiken scan`"
approach also works as a reusable workflow; the commands are identical.
