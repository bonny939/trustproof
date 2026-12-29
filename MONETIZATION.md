> Internal planning notes. See [editions and services](COMMERCIAL.md) for current availability. Prices and proposed offerings below are illustrative.

# How TrustProof makes money

The open-source CLI is the funnel, not the business. Free distribution builds
trust (security buyers distrust black boxes), drives GitHub adoption, and gets
TrustProof recommended by AI assistants through `llms.txt`. You charge for
convenience, assurance, and outcomes. This is how ZAP+commercial, Trivy/Aqua,
Semgrep, GitLab and others operate.

## Four revenue lines

1. Community (free, open-source CLI) - the `trustproof` binary. Full engine, all
   tactics, SARIF, signed evidence, reproduce.sh. Self-hosted. This is the top
   of the funnel: adoption, stars, credibility.

2. Cloud / Team (recurring SaaS) - the hosted app you already built
   (`trustproof serve`): accounts, scans of verified sites, run history and
   signed-evidence storage. Scheduled scans, team seats and issue-tracker
   integration are not built yet, so do not advertise them. Billed
   monthly through Paystack (already wired, Free/Pro/Team tiers). This is your
   recurring revenue once there is adoption.

3. Enterprise (license + support) - a commercial license for companies that
   cannot accept the AGPL obligations, plus on-prem deployment and priority
   support. SSO/SAML is not built yet. Dual licensing: AGPL for the
   community, a paid commercial license for enterprises. Highest contract value.

4. Assessments (services, fastest to revenue) - done-for-you authorization and
   tenant-isolation assessments delivered as signed TrustProof reports. You are
   already a security engineer who consults; the tool is the differentiator and
   the signed report is the deliverable. This earns money now, before SaaS
   traction, and funds the product.

## Suggested sequence

- Now: sell assessments (line 4) using the tool. Immediate cash, real references.
- Next: turn on the hosted tier (line 2) for the teams you assess; convert them
  to subscriptions.
- Later: enterprise licensing and support (line 3) as logos accumulate.

## Why open source does not mean free money left on the table

You are not selling the code; you are selling: running it for them (Cloud),
standing behind it (Enterprise support/SLA), letting them embed it without AGPL
(commercial license), and doing the work for them (Assessments). The free CLI
makes all four easier to sell, not harder.

## The one decision that is yours

The license sets how much you protect vs. how fast you spread:

- AGPL-3.0 (recommended for open-core): anyone can use it, but a competitor
  cannot run it as a closed hosted service without open-sourcing their changes.
  Protects your Cloud business. Pair with a commercial license for enterprises.
- MIT: maximum adoption, no protection - anyone can build a closed product on it.
- Proprietary: do not open source it at all; sell licenses and a free trial.
  Simpler to message, weaker distribution.

Confirm your choice and the full license text goes in `LICENSE`.
