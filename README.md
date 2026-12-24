# TrustProof (working name)

## Editions

The command-line tool is free and open source. Paid tiers cover running it for
you and standing behind it. See [MONETIZATION.md](MONETIZATION.md) for the model
and [COMMERCIAL.md](COMMERCIAL.md) for hosting, enterprise licensing, and
assessments.

- Community - free, open-source CLI (this repository)
- Cloud / Team - hosted scans and report history (subscription)
- Enterprise - commercial license, on-prem, support (contact)
- Assessments - done-for-you testing delivered as a signed report

## License

Open-core: the CLI is licensed under AGPL-3.0-or-later (see `LICENSE`). A
competitor cannot run it as a closed hosted service without open-sourcing their
changes. A separate commercial license is available for organizations that
cannot accept the AGPL terms (see `COMMERCIAL.md`).

## Documentation

- [Quickstart](docs/quickstart.md) - install, draft a policy, run, read the report
- [Policy cookbook](docs/policy-cookbook.md) - the full policy format with examples
- [CI example](docs/ci-example.yml) - GitHub Actions: run, upload SARIF, gate the build

Website and `llms.txt` (for AI assistants): see [`docs/`](docs/) - enable GitHub Pages (Settings → Pages → Deploy from branch → `main` / `/docs`) to publish the landing page and `/llms.txt`.

TrustProof checks that an application really enforces its own permission rules. You write down who may do what. It then tries everything as every user, through the web pages, the API and the tools the application offers to AI agents (MCP), and writes a signed report that can be handed to a customer or an auditor.

One program, no installation, no third-party libraries.

## Try it in one minute (Windows)

```
trustproof.exe demo
```

This starts a small invoicing app with five planted flaws, tests it, and writes `trustproof-demo\report.html`. Then test the corrected version against that result:

```
trustproof.exe demo --fixed --out fixed --baseline trustproof-demo\evidence.json
```

## Test a Laravel app

1. Draft a policy from your routes:

   ```
   php artisan route:list --json > routes.json
   trustproof.exe init --laravel routes.json
   ```

   PowerShell 5 saves that file in a format other programs cannot read. Use Command Prompt for the first line.

2. Open `trustproof.yml` and finish the lines marked TODO. You need two test users per role in two tenants, and one record per tenant with its canary text saved inside it (in a note or description field, for example). Use a staging copy, never real customer data.

3. See what will be tested. Nothing is sent:

   ```
   trustproof.exe run --plan
   ```

4. Put each token in the environment variable named in the policy, then run:

   ```
   trustproof.exe run
   trustproof.exe run --allow-writes
   ```

   The second form also tests operations that change data.

For any other framework, use `init --openapi api.json`, or draft straight from a running system:

```
trustproof init --openapi-url https://staging.example.com/openapi.json
trustproof init --graphql-url https://staging.example.com/graphql   # uses schema introspection
trustproof init --har capture.har --mobile    # a phone capture (mitmproxy/Charles/Burp), telemetry stripped
```

A mobile app is tested through its backend: the authorization boundary lives in the API the app calls, so capture the app's traffic and point `init --mobile` at it.

## The policy

`internal/demo/policy.yml` is a complete example. The main rule: whatever is not allowed under `permissions` must be refused.

| Setting | Meaning |
| --- | --- |
| `where` | `same-tenant` (default), `own` or `any` |
| `except: own` | Two-person rule: not on a record the user created |
| `hide` | Fields this role must never receive |
| `check` | The read operation used to see whether a change landed |
| `web`, `http`, `mcp` | The ways in: a web page, the API, an agent tool. List the same operation under several and the report shows where they disagree |
| `release` | Version being tested. Can also be given as `--release` |
| `reset` | A call that puts test data back. Strongly recommended for write tests |
| `refused_status` | Extra status codes that count as a refusal in your app |
| `concurrency` | Requests in flight at once (the rate limit still applies). 0 or 1 is sequential |
| `max_requests` | Hard ceiling on total requests to the target (0 = no ceiling) |
| `workflows` | Multi-step checks: `setup` operations run first, then `step` is attempted `as` an identity and judged against `expect` (catches self-approval and other sequenced breaks) |
| `reachability` | Segmentation checks: whether an identity (or `anonymous`) can reach a `url` it should not. Declared host by host, not a scanner |
| identity `groups` | Directory (AD/LDAP) or app groups. A permission's `allow` matches an identity's role or any of its groups, so group-based authorization is tested like role-based |
| identity `auth.oauth2` | Fetch a bearer token with the client-credentials or password grant. `refresh_seconds` renews it during long runs |
| identity `auth.hmac` | Sign every request (template over `{method} {path} {body} {ts}`), for signed APIs |
| operation `grpc` | Test a gRPC service over Connect / gRPC-Web JSON: `{ service, method, message }`. No `.proto` needed |
| target `client_cert` / `client_key` / `client_ca` | Client certificate for mutual TLS, when the target requires it |

## What the results mean

| Result | Meaning |
| --- | --- |
| Held | Had to be refused and was, and a permitted user could do the same thing the same way |
| Worked | Had to be allowed and was |
| Violation | Someone got through, shown by the private marker or by a changed record |
| Suspected | Looks wrong, a person should decide |
| Broken | Your policy allows it, but the app refused |
| Inconclusive | Nothing proven either way. Never counted as a pass |

Exit codes: 0 all rules held, 1 a new way past the rules, 2 could not run, 3 proof incomplete.

## Black-box and whitebox

TrustProof tests two ways and lines the results up:

- **Black box** (default): it drives the running application as each user, through the API, the web interface and the AI-agent tools, with no access to the source. This is every `run` shown above.
- **Whitebox** (`--src`): it reads the application's source and flags endpoints whose code shows no authorization or ownership check. It is Laravel-aware today. Each lead carries a file and line.

```
trustproof.exe whitebox --src C:\path\to\laravel-app --routes routes.json
trustproof.exe run --policy policy.yml --src C:\path\to\laravel-app --routes routes.json
```

Generate `routes.json` with `php artisan route:list --json > routes.json`. When you pass it, endpoints already guarded by role, permission or can middleware are not flagged, which removes most false positives. Whitebox findings are leads to verify: a lead that the black-box run also reaches is a confirmed problem, and the source location tells you where to fix it.

## Posture checks and reconnaissance

Every run also checks the target's security posture and does a read-only sweep for exposed files, all scoped to the host in your policy. It reports, with a fix for each:

- Transport: HTTP instead of HTTPS, obsolete TLS versions, an expired or soon-to-expire certificate.
- Response headers: missing Content-Security-Policy, HSTS, clickjacking protection, X-Content-Type-Options, Referrer-Policy.
- Cookies: session cookies missing Secure, HttpOnly or SameSite.
- Cross-origin sharing: a reflected or wildcard origin combined with credentials.
- Information disclosure: server and framework version banners.
- Exposed files: a short, GET-only sweep for .env, .git, Laravel logs, Spring actuator, phpinfo and similar, each confirmed by its content so a single-page app that returns 200 for everything is not a false alarm.

These are passive, non-exploit checks. They never send payloads or try to break anything. Turn the file sweep off with `--no-recon`, or the whole layer off with `--no-posture`. A critical or high posture finding makes the run exit 1, like a permission bypass.

## Browser proof: screenshots and a signed PDF

Add `--browser` to any run. TrustProof drives a real Chrome (or Edge) as the offending user, navigates to the page, and saves a screenshot showing exactly what that user could see, for example another tenant's invoice. It also prints the whole report to a PDF and stamps it. Both the screenshots and the PDF are covered by the same signature.

```
trustproof.exe run --policy trustproof.yml --browser --key mycompany.key
trustproof.exe demo --browser
```

This needs Chrome or Edge on the machine. If none is found, the run still produces the HTML report and skips the screenshots and PDF. To point at a specific browser, set `TRUSTPROOF_CHROME` to its path.

For a page that signs in with a cookie session instead of a token, give the identity a `browser_login` block and TrustProof will type the user name and password into the form and click submit, like a person:

```yaml
identities:
  - name: member_a
    tenant: sacco
    role: member
    browser_login:
      url: https://staging.example.com/login
      user: member_a@example.com
      user_selector: "#email"
      password_selector: "#password"
      password_env: MEMBER_A_PASS
      submit_selector: "button[type=submit]"
```

## Proof of concept for each finding

Every run writes `reproduce.sh` into the report folder. It is a standalone script that replays each confirmed finding and reports, one by one, whether it still happens. It needs `curl`, plus `jq` when a user signs in and `openssl` when requests are signed. No secret is written into it: it reads the environment variables the policy uses, and for a credential typed straight into the policy it says which variable to set. Forged-token, mass-assignment and multi-step findings are listed for repeating by hand.

```
bash trustproof-report/reproduce.sh
```

Point it at another environment, for example to confirm a fix on staging:

```
TP_BASE=https://staging.example.com bash trustproof-report/reproduce.sh
```

It exits 0 when nothing reproduces and 1 when something still does, so it also works as a retest in a pipeline. This is the artifact to hand a developer: they run it and watch the bypass happen, or watch it stop after the fix.

## Signed reports

```
trustproof.exe keygen --out mycompany
trustproof.exe run --key mycompany.key
trustproof.exe verify trustproof-report --pub mycompany.pub
```

Keep the `.key` file secret and out of Git. Share the `.pub` file. The signature shows that nobody edited the report. It does not prove that the signer is independent.

## Run it on every release (GitHub Actions)

```yaml
- run: ./trustproof run --policy trustproof.yml --allow-writes --release ${{ github.sha }}
  env:
    ADMIN_A_TOKEN: ${{ secrets.ADMIN_A_TOKEN }}
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with: { sarif_file: trustproof-report/results.sarif }
```

## Built-in limits and guardrails

- It only contacts the hosts named in the policy (base, MCP, GraphQL) and never follows redirects; a request to any other host is refused before it is sent.
- `target.max_requests` (or `--max-requests`) caps the total requests a run may send, so a large matrix cannot turn into an accidental load test.
- Screenshots and the PDF are produced by a local Chrome you already have; nothing is sent anywhere.
- It will not touch production unless told to, and never runs write tests there.
- Write tests are off unless you pass `--allow-writes`.
- Credentials are removed from every file it writes. Record content is not, so use invented data.

## Speed, false positives, and CI

- `target.concurrency` sends requests through a bounded worker pool while keeping the global `requests_per_second` rate, so large matrices finish faster without hitting the target harder. Results are identical to a sequential run.
- Leaks found by reads and lists are requested again (the confirm pass), and any that will not reproduce are downgraded to "suspected" rather than reported as confirmed. Turn it off with `--no-confirm`.
- `--baseline evidence.json` fails the build only on findings that are new since that run.
- `--waivers file.txt` lists accepted finding IDs (`TP-XXXXXXXX`, one per line, optional reason); they stay visible in the report but no longer fail CI.
- Alongside the SARIF, each run writes `results.junit.xml`; under GitHub Actions, findings also print as inline annotations.

## What it does not do yet

- Creating a record inside another tenant is only partly covered: it reports "suspected", because there is no record to read back.
- Lists are checked on the first page only. If a record is not there, the result is "inconclusive".
- Markers inside PDF, Excel or zip downloads are not found.
- Cookie sessions work when the login is a single JSON request: the `Set-Cookie` and an optional CSRF token (`login.csrf_field` / `csrf_header`) are captured and replayed, and `login.refresh_seconds` re-signs in on a cadence for long runs. Per-request CSRF rotation mid-scan is not followed.
- The reproduction script covers the findings only, not every test. For the full retest, run `trustproof run` again.
- On web pages it searches for the marker and for hidden values it knows from the API. It does not click through pages or run scripts.
- Agent tools are tested over HTTP. Tools that need `x-mcp-header` parameters are not supported.
- It is not a full penetration test and does not test prompt injection.

## Build and test

Needs Go 1.23 or newer.

```
go test ./...
go build -o trustproof.exe .
```

## Bypass battery: proving a refusal cannot be picked

A 403 is not proof that authorization is enforced. When a direct request is
correctly refused and a control proves the record was reachable by an allowed
user, TrustProof retries the request with the documented bypass transforms
attackers use to defeat access control: HTTP method flipping, static-extension
swaps, trailing-slash and path-case tricks, HTTP parameter pollution,
path-traversal secondary context, and URL-override headers. Any transform that
returns the victim's private marker is reported, per technique, as a critical
bypass with a reproducible proof. It runs read-only and rate-limited. Turn it
off with `--no-bypass`.

See `docs/MODERN-TACTICS.md` for the methodology and sources behind every
technique the engine implements.

## Hosted application (`trustproof serve`)

TrustProof also ships as a web application so teams can use it without the CLI.
It offers both delivery models:

**Model 1, upload signed evidence.** A customer runs the CLI themselves and
uploads the bundle it produced (`evidence.json`, `report.html`, `results.sarif`,
`reproduce.sh`, `signature.json`). The server re-verifies the Ed25519 signature
and every file hash before it stores or renders anything, so a tampered report
is rejected. The server trusts the signature, not the uploader.

**Model 2, server-run scans.** A customer adds a target, proves they control the
host by publishing a token at `/.well-known/trustproof-verify.txt`, and then the
server runs read-only authorization and posture tests against that verified host
on demand. Every address in a policy must be on the verified host, and private or loopback
addresses are refused at connection time as well. Hosted policies cannot use
`${...}` variables, client certificates or browser sign-in; those need the CLI. Write tests stay on the self-hosted runner the customer
controls; the hosted service never changes data.

Accounts use PBKDF2-HMAC-SHA256 password hashing (stdlib only, like the rest of
the tool). Plans and limits are enforced in the store (targets per account,
scans per month).

### Running it

    trustproof serve --addr :8080 --data ./trustproof-data --base-url https://app.example.com --secure-cookies

### Billing

Billing uses Paystack. Prices are $49 (Pro) and $199 (Team) a month.
Keys come from the environment, never the source or the command line:

    export PAYSTACK_SECRET_KEY=sk_test_xxx
    export PAYSTACK_PUBLIC_KEY=pk_test_xxx
    export PAYSTACK_CURRENCY=USD        # default
    export PAYSTACK_PLAN_PRO=PLN_xxx    # optional, makes checkout a subscription
    export PAYSTACK_PLAN_TEAM=PLN_xxx

Or put them in a `.env` file next to the binary (see `.env.example`); `serve`
reads it automatically and never takes keys on the command line. The `.env`
file is gitignored, so real keys stay out of version control.

Webhook events are rejected unless their `x-paystack-signature` HMAC-SHA512 is
valid, and a payment counts only if its currency and amount cover the plan. Each
payment buys one month, and access ends shortly after the paid time runs out. Without keys set, the app runs
normally on the free plan and the upgrade buttons are hidden.

Security built in: PBKDF2 password hashing, HttpOnly SameSite=Lax session
cookies, CSRF tokens on every state-changing form, failed-login throttling, and
webhook signature verification. Server-side scans are gated on domain-ownership
verification and refuse private or loopback hosts.

Scans run in the background, so closing the page does not stop one. New accounts
confirm their email and can reset a password once `SMTP_HOST` and the other mail
settings in [DEPLOY.md](DEPLOY.md) are set. The app runs on one server and keeps
its data in a file. Put TLS in front of it and start it with --secure-cookies.

## Coverage mapped to OWASP API Security Top 10 (2023)

TrustProof is built around the finding class that scanners miss and that leads
the 2023 list: authorization. A broken-authorization request is authenticated,
returns a normal 200, and differs only in whose data comes back, so TrustProof
detects it by testing every operation as every identity and confirming each
leak with the record's private marker against a control request.

- API1 Broken Object Level Authorization (BOLA/IDOR): cross-user and
  cross-tenant object access, confirmed by canary markers and a control.
- API3 Broken Object Property Level Authorization (BOPLA): field-level
  exposure (a role receiving fields it should not see) via per-permission
  hidden fields, plus the mass-assignment tactic (run with `--allow-writes`):
  on a write a user is allowed to make on their own record, TrustProof injects
  server-controlled properties (`role`, `tenant_id`, `balance`, `approved`...)
  and confirms through a read-back whether any persisted. A property that
  survives the round-trip is a confirmed privilege-escalation-on-write.
- API2 Broken Authentication: when an identity uses a JWT bearer, the JWT
  tactic forges an alg:none token and a stripped-signature token against a
  control and reports acceptance as a critical signature-verification failure
  (an attacker could mint any identity). Opaque tokens are skipped.
- GraphQL authorization: declare a `graphql` query on an operation and a
  `graphql_url` on the target, and the same matrix runs over GraphQL - a leak
  is the victim's canary in the response, and a refusal is read from the
  GraphQL error envelope (200 + errors), not the status line.
- API5 Broken Function Level Authorization: role-to-function checks, plus the
  bypass battery's HTTP method flipping.
- CWE-639 tenant-isolation bypass through a user-controlled key: the
  tenant-key tactic. Where a direct cross-tenant request is correctly refused,
  TrustProof retries with the victim's tenant named in the declared tenant key
  (for example an `X-Tenant-ID` header, a `tenant_id` query parameter, or a
  body field) and reports a confirmed bypass if the victim's marker returns.
  This is the failure behind most multi-tenant SaaS breaches and is invisible
  to single-identity scanners.

The bypass battery (on by default, `--no-bypass` turns it off; requests that
could change data are sent only with `--allow-writes`) turns a correctly refused request into
the documented follow-ups attackers use to defeat a control anyway: HTTP method
flipping, static-extension and trailing-slash routing gaps, path-case
normalization, HTTP parameter pollution, secondary-context path traversal,
URL-override headers (`X-Original-URL`, `X-Rewrite-URL`), and tenant-key
spoofing. Each is tried only after the front-door check already held and behind
a real control, so a reported bypass is the lock being picked, not a wrong
address. Every confirmed finding carries request/response evidence, a `read_back`
where a write changed data, an optional browser screenshot, and a `reproduce.sh`
proof of concept.
