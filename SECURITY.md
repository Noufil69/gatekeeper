# Security

Gatekeeper is a portfolio/learning project, not a production security
product — treat its findings as a useful signal, not a guarantee.

## Scope and limitations

- **Secret detection is pattern-based**, not a full entropy/ML-based
  detector. It catches common, recognizable token formats; it will miss
  secrets that don't match a known pattern and can occasionally flag a
  non-secret that happens to match one (use the
  `# pragma: allowlist secret` marker for documented false positives).
- **It scans the working tree, not git history.** A secret committed and
  later removed can still be recovered from history; this tool doesn't
  check for that.
- **Dependency scanning relies entirely on `npm audit` and `pip-audit`**,
  which query public vulnerability databases (the npm registry's advisory
  database and OSV respectively). It can only flag what's already been
  published as a known vulnerability.

## Reporting an issue with the tool itself

This is a personal project without a formal disclosure process. If you
find a bug (including a pattern that should be flagged and isn't, or a
false positive that keeps recurring), open a GitHub issue.
