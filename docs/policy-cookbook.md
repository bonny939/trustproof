# Policy cookbook

A policy is a short YAML file describing the authorization rules TrustProof
should hold your app to. The golden rule: **whatever is not allowed under
`permissions` must be refused.**

## Skeleton

```yaml
version: 1
app: My App
environment: staging          # never "production" for write tests
authorized_by: Jane Doe       # who authorized this test
target:
  base_url: https://staging.example.com
  requests_per_second: 10
```

## Identities — two users per role, in two tenants

Testing isolation needs at least two tenants and two roles, so the engine can
tell "refused because of tenant" from "refused because of role".

```yaml
identities:
  - { name: amina,  tenant: baobab,  role: manager, headers: { Authorization: "Bearer ${AMINA}" } }
  - { name: brian,  tenant: baobab,  role: clerk,   headers: { Authorization: "Bearer ${BRIAN}" } }
  - { name: chebet, tenant: savanna, role: manager, headers: { Authorization: "Bearer ${CHEBET}" } }
```

`${AMINA}` is read from the environment, so tokens stay out of the file.

## Records — with a canary

A canary is unique text actually stored inside the record. If it comes back to
someone who should not see it, that is proof of a leak.

```yaml
records:
  - name: baobab invoice
    type: invoice
    tenant: baobab
    owner: amina
    canary: MARKER-BAOBAB-5QX2
    fields: { id: 1001 }
```

## Operations — the ways in

An operation can be tested through several "doors": an API call, a web page, an
AI-agent (MCP) tool, or a GraphQL query.

```yaml
operations:
  - name: view invoice
    acts_on: invoice
    kind: read
    http: { method: GET, path: "/api/invoices/{id}" }
  - name: edit invoice
    acts_on: invoice
    kind: write
    check: view invoice        # how to read the record back after a write
    http: { method: PATCH, path: "/api/invoices/{id}", body: { note: "x" } }
```

## Permissions — the rules

```yaml
permissions:
  - allow: [manager]
    to: [view invoice, edit invoice]
    where: same-tenant         # own | same-tenant | any
  - allow: [clerk]
    to: [view invoice]
    where: same-tenant
    hide: [margin]             # a field this role must not see
```

## Multi-tenant isolation (CWE-639)

Declare the tenant key and each identity's tenant value, and TrustProof will
test whether naming another tenant in that key defeats the session scoping.

```yaml
target:
  tenant_key: X-Tenant-ID      # or a query/body field with tenant_key_in
identities:
  - { name: amina, tenant: baobab, tenant_id: "baobab-uuid", role: manager, headers: {...} }
```

## Mass assignment (BOPLA, with --allow-writes)

Properties a client must never set on itself. Injected on writes and confirmed
via read-back. Omit to use the built-in default list.

```yaml
target:
  protected_fields: [role, is_admin, tenant_id, owner_id, status, balance]
```

## GraphQL

```yaml
target:
  graphql_url: /graphql
operations:
  - name: view invoice
    acts_on: invoice
    kind: read
    graphql:
      query: "query($id: ID!){ invoice(id:$id){ id margin } }"
      variables: { id: "{id}" }
```

## Reset (for write tests)

A call that puts the test data back, so each write test starts clean:

```yaml
reset:
  method: POST
  path: /test/reset
  headers: { X-Reset-Token: "${RESET}" }
```

Run `trustproof run --policy policy.yml --plan` to see exactly what would be
tested before sending anything.
