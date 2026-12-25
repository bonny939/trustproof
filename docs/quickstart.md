# Quickstart

TrustProof proves whether one user, role, or tenant can reach another's data.
This gets you from zero to a signed report in a few minutes.

## 1. Install

Download a release binary, or build from source:

```
go build -o trustproof .
```

Check it:

```
trustproof version
```

## 2. See it work

Run the built-in demo. It stands up a small app with planted authorization
flaws, tests it, and writes a report:

```
trustproof demo --out demo-report
open demo-report/report.html
```

The exit code tells CI what happened: `0` all rules held, `1` a bypass was
found, `2` could not run, `3` no bypass found but the proof is incomplete.

## 3. Point it at your app

You need a policy: who the test users are, which records they own, which
operations exist, and who is allowed to do what. Draft one automatically from
real traffic, a route list, or an API spec:

```
trustproof init --har traffic.har       # from a browser HAR export
trustproof init --laravel routes.json   # from: php artisan route:list --json
trustproof init --openapi api.json      # from an OpenAPI 3 spec
```

This writes `trustproof.yml`. Open it and fill in the lines marked `TODO`. If you
miss one, the next command lists it. For each kind of data you need two records,
one per customer account, with the "canary" text saved inside them.

Set each test user's token, using the names in the draft, then check the plan.
It sends nothing:

```
export ADMIN_A_TOKEN=...
trustproof run --plan
```

Now run it:

```
trustproof keygen --out key                       # once, to sign reports
trustproof run --key key.key --out report
```

If a token is wrong or a record cannot be found, the output ends with a short
list of what to fix first.

You get `report/report.html`, `results.sarif` for CI, a signed evidence
bundle, and `reproduce.sh` - a standalone proof of concept for each finding.

## 4. Verify a report wasn't edited

```
trustproof verify report --pub key.pub
```

## 5. In CI

See [`ci-example.yml`](ci-example.yml) for a GitHub Actions workflow that runs
TrustProof, uploads SARIF to code scanning, and fails the build on findings.

## Flags worth knowing

- `--allow-writes` - also test writes (mass-assignment / BOPLA, maker-checker). Never runs against `environment: production`.
- `--rate-check` - opt-in bounded burst to check for rate limiting (API4).
- `--src app/` - also run white-box source analysis for missing authorization.
- `--browser` - drive a real browser for screenshot proof and a signed PDF.
- `--baseline evidence.json` - only *new* findings fail the build.

See the [policy cookbook](policy-cookbook.md) for the full policy format.
