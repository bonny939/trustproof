# Modern authorization-testing tactics, and how TrustProof applies them

This note records the techniques TrustProof implements and why, drawn from
current (2023 to 2026) authorization-testing practice. It is written for a
reviewer deciding whether the tool reflects real expertise rather than a
checklist.

## The core problem: a refusal is not proof

Authorization flaws are the top risk in modern applications: Broken Object
Level Authorization (BOLA) is API1 in the OWASP API Security Top 10 (2023), and
Broken Access Control is A01 in the OWASP Web Top 10. The defining property of
these flaws is that they are invisible from a single session. A scanner that
logs in as one user cannot tell an enforced boundary from a missing one; the
flaw only appears when a second identity tries to reach the first one's data.

Two consequences shape TrustProof's design:

1. **Control comparison is mandatory.** A 403 or 404 means nothing on its own:
   the address could be wrong, or the test account broken. TrustProof only
   treats a refusal as proof when a permitted identity reached the same record
   the same way (the "control"). This is why automated BOLA detection has such
   a high false-positive rate in tools that skip it; published studies put
   LLM-only IDOR detection around a 22% true-positive rate. TrustProof reports
   `inconclusive`, not `held`, when no control exists.

2. **A private marker ("canary") is the evidence.** A record carries a unique
   value. If an unauthorized identity's response contains that marker and we did
   not send it ourselves, that is a confirmed leak, not a guess.

## The two-tenant rule (OWASP ASVS 5.0, 8.4.1)

Tenant isolation cannot be tested from one tenant. ASVS 8.4.1 requires that a
consumer's operations never affect tenants it has no permission for. Isolation
checks are routinely applied in one direction or for one role only: a check
that blocks tenant A reaching B may not block B reaching A, and one that covers
admins may skip standard users. TrustProof runs every operation as every
identity against every record, so both directions and every role pair are
covered, and reports each as its own test with its relationship
(own / same-tenant / cross-tenant) labelled.

## BOLA, BFLA, and BOPLA

- **BOLA (object level):** can identity X read/List/change an object it does not
  own. Tested across read and list operations, horizontally (peer) and
  vertically (lower role reaching an admin-owned object).
- **BFLA (function level):** can a role reach a function it should not. Tested
  through the permission matrix per operation.
- **BOPLA (object property level), new in 2023:** merges excessive data exposure
  and mass assignment. TrustProof's field-level checks flag when a response
  carries a property the identity should not see (`hide`), and the policy can
  mark write-only properties that must not be settable.

## The bypass battery: picking the lock after the door holds

This is TrustProof's distinguishing capability. When a direct request is
correctly refused *and a control proves the record was reachable by someone*,
TrustProof retries the request with the documented transforms attackers use to
turn a 403 into a 200. Any transform that returns the victim's marker is a
confirmed bypass, reported per technique as critical. The transforms:

| Technique | What it exploits |
|---|---|
| HTTP method flip (GET→POST/PUT/PATCH/HEAD/OPTIONS/DELETE) | guards bound to one verb (OWASP WSTG verb tampering) |
| Static-extension swap (`.json`, `.xml`, `;.json`) | an unguarded static/content handler mapped over the guarded route |
| Trailing slash / path case | path-exact or case-sensitive guards |
| HTTP parameter pollution (duplicate id) | routers that read the query over the path (OWASP WSTG HPP) |
| Path-traversal secondary context (`/own/../victim`) | a guard at the front controller, not the resolved path |
| URL-override headers (`X-Original-URL`, `X-Rewrite-URL`) | front controllers that route by an override header |

The last two only run when the attacker legitimately owns a record of the same
type, so the pivot starts from a path they are allowed to reach. TrustProof runs
the battery read-only and rate-limited, and never as a substitute for the
front-door check: it is additive proof that the control cannot be trivially
defeated.

## Black box and white box, together

Black box proves what actually happens over the wire, with evidence. White box
(Laravel controller analysis, route-middleware awareness) finds endpoints that
*look* unguarded in source. They are complementary: the black-box result is the
arbiter, and white-box leads that the black-box run proved safe are reported as
such, not as vulnerabilities. This avoids the false-positive trap that pure
static or pure LLM analysis falls into.

## Evidence a reviewer or customer can use

Every run produces a signed evidence bundle: a human report, a machine
`evidence.json`, SARIF for code scanning dashboards, screenshots for web
findings, and a `reproduce.sh` that re-issues each confirmed finding (including
each bypass transform) so anyone can reproduce it independently. The bundle is
Ed25519-signed so a report cannot be altered after the fact.
