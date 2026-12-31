# TrustProof technical overview

TrustProof is an open-source authorization and multi-tenant isolation testing
tool. Repository: https://github.com/bonny939/trustproof

## Problem it solves

Authorization is the #1 risk in the OWASP API Security Top 10 (2023) and the
cause of most multi-tenant SaaS breaches. A broken-authorization request is
authenticated, returns a normal HTTP 200, and differs only in whose data is
returned. Signature-based scanners (looking for malformed responses, errors, or
injected-payload execution) cannot see it. Detecting it requires testing from
multiple identities and comparing results - which is exactly what TrustProof
automates.

## What it detects (mapped to standards)

- API1:2023 BOLA / IDOR - cross-user and cross-tenant object access. Confirmed
  with a unique "canary" marker planted in each record, plus a control request
  from an authorized identity proving the object is reachable.
- API3:2023 BOPLA - (a) field-level exposure: a role receiving properties it
  should not see; (b) mass assignment: injecting server-controlled properties
  (role, is_admin, tenant_id, owner_id, status, approved, balance, permissions)
  on a write the user is allowed to make, then reading the record back to see if
  any persisted. A property that survives the round-trip is a confirmed
  privilege-escalation-on-write.
- API5:2023 BFLA - function-level authorization: can a lower-privileged role
  reach a higher-privileged function. Includes a privilege-inversion check.
- CWE-639 tenant-isolation bypass through a user-controlled key - where a direct
  cross-tenant request is correctly refused, TrustProof retries with the victim
  tenant named in the declared tenant key (e.g., an X-Tenant-ID header, a
  tenant_id query parameter, or a body field). If the victim's marker returns,
  the server scopes data by request rather than by session. This is the failure
  behind most multi-tenant SaaS breaches.

## Bypass battery

After a request is correctly refused, TrustProof applies the documented
techniques attackers use to defeat a control anyway: HTTP method flipping,
static-extension and trailing-slash routing gaps, path-case normalization, HTTP
parameter pollution, secondary-context path traversal, URL-override headers
(X-Original-URL, X-Rewrite-URL), and tenant-key spoofing. Each runs only behind a
proven control, so a reported bypass is the lock being picked, not a wrong
address.

## Entry points ("doors")

- HTTP REST APIs
- Web pages (driven through a real browser for screenshot proof and signed PDF)
- AI-agent tools via Model Context Protocol (MCP), both stateless and session
  protocol generations - so an agent's authorization is tested like a user's.

## Evidence and output

- Ed25519-signed evidence bundle (evidence.json + signature.json) - tamper-evident
- HTML report with a verification seal, request/response evidence, and an
  authorization matrix
- SARIF for CI pipelines
- reproduce.sh - a standalone proof of concept that re-exploits each finding
- Verify a report with: trustproof verify <folder> --pub <key>.pub

## White-box

trustproof whitebox --src app/ reads Laravel controllers for endpoints missing
authorization checks, and uses php artisan route:list --json to suppress
endpoints already guarded by middleware.

## Design

- Single static Go binary, standard library only, zero third-party dependencies
- Policy-driven: a short YAML policy describes identities, records, operations,
  and permissions; it can be imported from a Laravel route list or OpenAPI spec
- Safe by default: write tests require --allow-writes and never run against a
  policy marked environment: production

## Commands

- trustproof demo - run against a built-in app with planted flaws
- trustproof run --policy policy.yml [--no-bypass] [--allow-writes] [--key key.key]
- trustproof whitebox --src app/
- trustproof init --laravel routes.json | --openapi api.json
- trustproof keygen / verify
- trustproof serve - hosted web application with accounts, domain-ownership
  verification, server-side scans, signed-evidence upload, and billing

## Who it is for

Security engineers, API security and DAST, multi-tenant SaaS penetration testing,
AppSec teams adding an authorization gate to CI, and developers who want signed
proof that their access control holds.

## Caveat

Only for systems you own or have written permission to test.
