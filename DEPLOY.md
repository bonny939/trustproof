# Deploying TrustProof

Three separate things. The CLI is installed by users, not deployed. The website
is static. The hosted app is a service.

## 1. Website (marketing site + llms.txt)

Served from `docs/` by GitHub Pages at the domain in `docs/CNAME`
(trustproof.dev).

GitHub: Settings, Pages, Deploy from branch, `main`, `/docs`. Then enable
"Enforce HTTPS" once the certificate is issued.

DNS at your registrar for an apex domain (trustproof.dev), four A records to
GitHub Pages:

    A   @   185.199.108.153
    A   @   185.199.109.153
    A   @   185.199.110.153
    A   @   185.199.111.153
    CNAME www bonny939.github.io

Propagation takes minutes to a few hours. After it resolves, llms.txt is live at
https://trustproof.dev/llms.txt, which is what AI assistants look for.

## 2. Hosted app (trustproof serve)

Runs on a small Linux VPS. Build or copy the linux binary to the server.

Environment, in `/etc/trustproof.env` (never commit this):

    PAYSTACK_SECRET_KEY=sk_live_xxx
    PAYSTACK_PUBLIC_KEY=pk_live_xxx
    PAYSTACK_CURRENCY=USD
    PAYSTACK_PLAN_PRO=PLN_xxx
    PAYSTACK_PLAN_TEAM=PLN_xxx

systemd unit, `/etc/systemd/system/trustproof.service`:

    [Unit]
    Description=TrustProof hosted app
    After=network.target
    [Service]
    EnvironmentFile=/etc/trustproof.env
    ExecStart=/usr/local/bin/trustproof serve --addr 127.0.0.1:8080 \
      --base-url https://app.trustproof.dev --data /var/lib/trustproof --secure-cookies
    Restart=always
    User=trustproof
    [Install]
    WantedBy=multi-user.target

Then: `systemctl enable --now trustproof`.

TLS with Caddy, `/etc/caddy/Caddyfile`:

    app.trustproof.dev {
        reverse_proxy 127.0.0.1:8080
    }

Caddy obtains and renews the certificate automatically. Point an A record for
`app.trustproof.dev` at the server IP.

Paystack: in the dashboard, set the webhook to
`https://app.trustproof.dev/billing/webhook`. That is what upgrades a customer's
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
`docs/index.html` to `https://app.trustproof.dev/signup`.

Data: the store is a JSON file under `--data`. Fine for a pilot. Move to
Postgres before serious load.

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
