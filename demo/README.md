# Demo: watching the gate catch something

This folder holds deliberately-planted, fake problems — not real secrets,
not a real vulnerable dependency you'd actually run — used only to prove
the scanner works and to produce a "failing run" screenshot/GIF for a
portfolio or demo. It's excluded from the normal scan (see `EXCLUDED_DIRS`
in `scanner/patterns.py`) so the main branch's own pipeline stays green.

What's in here:

- `vulnerable-example/fake-secrets.js` — two fake credentials (a GitHub
  token and an AWS key) matching the secret scanner's patterns. None of
  these were ever real. (A fake Stripe key was deliberately left out —
  Stripe's live-key format has no checksum, so a placeholder is
  indistinguishable from a real one to GitHub's own push-protection
  scanner, which blocks the push outright.)
- `vulnerable-example/package.json` + `package-lock.json` — pins `lodash`
  to `4.17.4`, a version with a known, published critical vulnerability
  (prototype pollution, GHSA-fvqr-27wr-82fm). `npm audit` genuinely flags
  this; it isn't a fabricated result.

## How to actually trigger a failing run

The scanner only sees what's under its `--target-dir`, and `demo/` is on
the exclusion list, so these files won't fail your main branch's pipeline
just by existing. To produce a real failing run for a screenshot:

```
git checkout -b demo-failing-run
cp demo/vulnerable-example/fake-secrets.js .
cp demo/vulnerable-example/package.json .
cp demo/vulnerable-example/package-lock.json .
git add fake-secrets.js package.json package-lock.json
git commit -m "Demo: trigger a failing security gate run"
git push -u origin demo-failing-run
```

Open the Actions tab on GitHub, watch it fail with the secrets and the
lodash vulnerability both reported, screenshot/record it, then delete the
branch:

```
git checkout main
git branch -D demo-failing-run
git push origin --delete demo-failing-run
```
