> For a private pilot, follow [PILOT.md](PILOT.md) first. Keep customer billing disabled. Any provider setup below belongs in an isolated test environment until provider validation is complete.

# Deploying TrustProof

Three separate things. The CLI is installed by users, not deployed. The website
is static. The hosted app is a service.

## 1. Website (marketing site + llms.txt)

Served from `docs/` by GitHub Pages at https://bonny939.github.io/trustproof/.

GitHub: Settings, Pages, Deploy from branch, `main`, `/docs`. The file for AI
assistants is then at https://bonny939.github.io/trustproof/llms.txt.

To use your own domain later, enter it under Settings, Pages, Custom domain.
At your registrar, add four A records for the apex domain and one CNAME:

    A   @   185.199.108.153
    A   @   185.199.109.153
    A   @   185.199.110.153
    A   @   185.199.111.153
    CNAME www bonny939.github.io

Turn on "Enforce HTTPS" once the certificate is issued, and update the
`homepage` lines in `.goreleaser.yaml`.

## 2. Hosted app (trustproof serve)

Replace `example.com` below with a domain you own. Runs on a small Linux VPS. Build or copy the linux binary to the server.

Environment, in `/etc/trustproof.env` (never commit this):

    PAYSTACK_SECRET_KEY=sk_live_xxx
    PAYSTACK_PUBLIC_KEY=pk_live_xxx
    PAYSTACK_CURRENCY=USD
    PAYSTACK_PLAN_PRO=PLN_xxx
    PAYSTACK_PLAN_TEAM=PLN_xxx
    SMTP_HOST=smtp.your-provider.com
    SMTP_PORT=587
    SMTP_USER=xxx
    SMTP_PASS=xxx
    MAIL_FROM=TrustProof <no-reply@example.com>

systemd unit, `/etc/systemd/system/trustproof.service`:

    [Unit]
    Description=TrustProof hosted app
    After=network.target
    [Service]
    EnvironmentFile=/etc/trustproof.env
    ExecStart=/usr/local/bin/trustproof serve --addr 127.0.0.1:8080 \
      --base-url https://app.example.com --data /var/lib/trustproof --secure-cookies
    Restart=always
    User=trustproof
    [Install]
    WantedBy=multi-user.target

Then: `systemctl enable --now trustproof`.

TLS with Caddy, `/etc/caddy/Caddyfile`:

    app.example.com {
        reverse_proxy 127.0.0.1:8080
    }

Caddy obtains and renews the certificate automatically. Point an A record for
`app.example.com` at the server IP.

Paystack: in the dashboard, set the webhook to
`https://app.example.com/billing/webhook`. That is what upgrades a customer's
plan after payment. Confirm USD is enabled on the account.

Recurring billing: create two monthly plans in the Paystack dashboard, $49 (Pro)
and $199 (Team), and put their plan codes in the two `PAYSTACK_PLAN_` settings.
Checkout then starts a subscription that renews by itself, and customers cancel
from their billing page. Without the codes, each payment buys one month and does
not renew. A payment is accepted only if it is in `PAYSTACK_CURRENCY` and covers
the price in `internal/web/billing.go`, so keep the two prices the same. Access
stops three days after the last paid month ends.

Before taking real money, make one payment and one cancellation with Paystack's
test keys, then set the live keys. Rejected payments are recorded in `audit.log`
under `--data`.

When the app is running, change the "Request early access" link in
`docs/index.html` to `https://app.example.com/signup`.

Email: any provider that offers SMTP works, for example Brevo, Mailgun, Amazon
SES or Google Workspace. Verify your sending domain with them first (SPF and
DKIM), or the messages land in spam. With `SMTP_HOST` set, new accounts must
confirm their email and people can reset a password. Without it the app runs in
pilot mode, with neither.

Data: everything is in `store.json` under `--data`, with 14 daily copies in
`backups/`. Copy that folder to another machine every day. In a test with 2,000
users and 40,000 reports one save took about 0.2 seconds, so one server is enough
to start. Running several servers needs a shared database, which is not built.

## 3. CLI release (so `go install` works)

`go install github.com/bonny939/trustproof@main` already works without a release.

Two ways:

**Manual (one-off).** In the GitHub UI: Releases, Draft a new release, create
tag `v1.0.0` on `main`, attach the prebuilt binaries, publish. After the tag
exists, `go install github.com/bonny939/trustproof@latest` works.

**Automated (recommended going forward).** Pushing a `v*` tag triggers
`.github/workflows/release.yml`, which runs GoReleaser (`.goreleaser.yaml`) to
build all platforms and produce, for each release:

- a checksummed archive per OS and processor type,
- a CycloneDX SBOM per archive,
- a keyless cosign signature over the checksums (verifiable against the
  GitHub OIDC issuer),
- SLSA build provenance (`multiple.intoto.jsonl`),
- Homebrew and Scoop manifests.

First-time setup:

1. Create two repos under your account: `homebrew-tap` and `scoop-bucket`.
2. Add a repository secret `TAP_TOKEN` (a fine-grained token with
   contents:write on those two repos). Without it the release still publishes
   the binaries, SBOM, signature and provenance, and skips those two uploads.
3. Validate the config locally once: `goreleaser check`, then a dry run with
   `goreleaser release --snapshot --clean`.
4. Tag and push: `git tag v1.1.0 && git push origin v1.1.0`.

Users can then `brew install bonny939/tap/trustproof`, `scoop install
trustproof`, or `go install github.com/bonny939/trustproof@latest`, and verify a
download with the `cosign verify-blob` line printed in the release notes.
