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

Data: the store is a JSON file under `--data`. Fine for a pilot. Move to
Postgres before serious load.

## 3. CLI release (so `go install` works)

This cannot be done from the assistant session (the GitHub release API is
blocked there). Do it once in the GitHub UI: Releases, Draft a new release,
create tag `v1.0.0` on `main`, attach the prebuilt binaries, publish. After the
tag exists, `go install github.com/bonny939/trustproof@latest` works.
