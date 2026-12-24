package engine

import (
	"github.com/bonny939/trustproof/internal/door"
	"github.com/bonny939/trustproof/internal/policy"
)

// foreignLeaks looks for a different tenant's records embedded in a reply the
// identity legitimately received. A BOLA check only asks whether the record in
// the URL leaked; but multi-tenant leaks often hide one level down, in a nested
// object or a related-records array (an order that carries another tenant's
// customer, a dashboard that joins across tenants). Here we scan the whole
// reply for the private marker of any record that belongs to a tenant other
// than this identity's, excluding the record that was requested and any marker
// the request itself carried. Each (identity, leaked record) pair is reported
// once.
func (x *runner) foreignLeaks(d string, op policy.Operation, id policy.Identity, rep *door.Reply, requested *policy.Record) {
	if rep == nil || rep.Outcome != door.OK || id.Tenant == "" {
		return
	}
	for i := range x.p.Records {
		other := &x.p.Records[i]
		if other.Canary == "" || other.Tenant == "" || other.Tenant == id.Tenant {
			continue // same tenant or no tenant: not a cross-tenant leak
		}
		if requested != nil && other.Name == requested.Name {
			continue
		}
		if x.maySee(id, other) {
			continue // support staff and platform admins may see several tenants
		}
		if !contains(rep, other.Canary) || echoed(rep, other.Canary) {
			continue
		}
		seen := id.Name + "|" + op.Name + "|" + other.Name + "|" + d
		if x.foreignSeen[seen] {
			continue
		}
		x.foreignSeen[seen] = true
		t := &Test{Door: d, Operation: op.Name, Kind: op.Kind, Identity: id.Name, Role: id.Role,
			Tenant: id.Tenant, Record: other.Name, Relation: policy.Other, Expected: "refuse",
			Technique: "cross-tenant-reference"}
		t.Evidence = x.evidence(rep, other.Canary)
		breach(t, "read", "the reply to an allowed request embedded record "+other.Name+
			", which belongs to tenant "+other.Tenant+", not this caller's tenant "+id.Tenant+
			" (nested cross-tenant data leak)", nil)
		x.tests = append(x.tests, t)
	}
}

// maySee reports whether the policy lets this user read the record through any
// read or list operation.
func (x *runner) maySee(id policy.Identity, r *policy.Record) bool {
	for _, op := range x.p.Operations {
		if op.Kind != "read" && op.Kind != "list" || op.On != r.Type {
			continue
		}
		if ok, _ := x.p.Decide(id, op.Name, r); ok {
			return true
		}
	}
	return false
}
