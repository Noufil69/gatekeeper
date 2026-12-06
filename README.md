# Gatekeeper

A reusable security gate for CI/CD pipelines: scans a repo for leaked
secrets and known-vulnerable dependencies on every push and pull request,
and blocks the pipeline if it finds either — the same way a failing test
blocks a merge, just security-flavored.

## Why

CI/CD without a security step will happily build, test, and deploy a
commit that contains a hardcoded API key or an outdated dependency with a
public CVE. Gatekeeper adds that missing check as a required pipeline
step, so a problem is caught before it reaches production, not after.

## What it checks

- **Secrets** — common patterns for AWS keys, GitHub tokens, Slack tokens,
  Stripe keys, private key blocks, and generic API-key assignments,
  scanned across the working tree (excluding `node_modules`, build output,
  and similar noise). A line can be allowlisted with a trailing
  `# pragma: allowlist secret` comment for documented false positives.
- **Dependency vulnerabilities** — `npm audit` for Node projects
  (`package-lock.json`), `pip-audit` for Python projects
  (`requirements.txt`), normalized into one report with a configurable
  severity threshold (default: `high`).

Both checks run as one Python tool (`scanner/`), with unit tests in
`tests/`.

## Using it on this repo

Already wired up: `.github/workflows/security-gate.yml` runs the tests and
the gate on every push and PR.

```
pip install -r requirements.txt
python -m scanner.run --target-dir . --severity-threshold high
```

## Using it on another repo

Rather than copy the scanner into every project, other repos can call this
one as a reusable workflow. Drop this into that repo's
`.github/workflows/security-gate.yml`:

```yaml
name: Security Gate
on: [push, pull_request]
jobs:
  scan:
    uses: Noufil69/gatekeeper/.github/workflows/security-gate-reusable.yml@main
    with:
      target-dir: .
      severity-threshold: high
```

No copy-pasting the scanner itself — it's pulled in fresh from this repo
on every run, so a fix here benefits every repo using it.

## Seeing it actually fail

See [`demo/README.md`](demo/README.md) for a deliberately-vulnerable
example (fake secrets + a real known-vulnerable lodash version) and the
steps to push it to a throwaway branch and watch the gate catch it live.

## Stack

Python (scanner + tests), GitHub Actions (pipeline), `npm audit` /
`pip-audit` (vulnerability data sources).
