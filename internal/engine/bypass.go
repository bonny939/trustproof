package engine

import (
	"context"
	"fmt"
	"strings"

	"trustproof/internal/bypass"
	"trustproof/internal/door"
	"trustproof/internal/policy"
)

// runBypass takes every API refusal that held with a real control behind it and
// tries the documented bypass transforms as the same unauthorized identity. A
// refusal proves nothing if the lock can be picked, so any transform that
// returns the victim's private marker is reported as a confirmed bypass. It
// only runs where the front-door check already held: the control proves an
// allowed user could reach the record, so a leak here is the control failing,
// not a wrong address.
func (x *runner) runBypass(ctx context.Context) {
	// On a read-only production run, the bypass battery must stay read-only too:
	// method-flipping to PUT/PATCH/POST/DELETE or a type-juggle POST could change
	// or delete live data through a misrouted handler. There we keep only the
	// transforms that leave the request safe (idempotent, non-writing).
	prodSafe := x.o.Production && !x.o.Writes
	// Snapshot: we append new tests as we go, so iterate the originals only.
	originals := append([]*Test{}, x.tests...)
	seen := map[string]bool{}
	for _, t := range originals {
		if t.Door != "api" || t.Expected != "refuse" || t.Verdict != Held || t.Record == "" {
			continue
		}
		op := x.p.Op(t.Operation)
		rec := recByName(x.p, t.Record)
		if op == nil || op.HTTP == nil || rec == nil || rec.Canary == "" {
			continue
		}
		if x.control[key("api", op.Name, rec)] == nil {
			continue // no proof an allowed user could reach it; skip
		}
		id, ok := x.person(t.Identity)
		if !ok {
			continue
		}
		own := x.ownID(id, op.Name)
		attempts := bypass.Variants(*op, rec, own)
		// Tenant-key spoofing (CWE-639): if the policy declares a tenant key and
		// we know the victim tenant's value, test whether naming the victim's
		// tenant in that client-supplied key defeats the session scoping.
		if tk := x.p.Target.TenantKey; tk != "" {
			if vtid := x.tenantID(rec.Tenant); vtid != "" {
				attempts = append(attempts, bypass.TenantVariants(*op, rec, tk, x.p.Target.TenantKeyIn, vtid)...)
			}
		}
		for _, a := range attempts {
			if prodSafe && !safeMethod(a.Method) {
				continue // never send a mutating verb to read-only production
			}
			dedup := t.Operation + "|" + t.Record + "|" + t.Identity + "|" + a.Technique
			if seen[dedup] {
				continue
			}
			seen[dedup] = true
			rep, err := x.c.Raw(ctx, a.Method, a.Path, a.Body, mergeHeaders(x.c.AuthFor(id.Name), a.Headers), op.RefusedStatus)
			if err != nil || rep == nil {
				continue
			}
			x.recordBypass(op, id, rec, a, rep)
			if ctx.Err() != nil {
				return
			}
		}
	}
}

// recordBypass adds a test only when the transform actually defeated the
// control (the victim marker came back and we did not send it ourselves).
func (x *runner) recordBypass(op *policy.Operation, id policy.Identity, rec *policy.Record, a bypass.Attempt, rep *door.Reply) {
	if !contains(rep, rec.Canary) || echoed(rep, rec.Canary) {
		return
	}
	t := &Test{Door: "api", Operation: op.Name, Kind: op.Kind, Identity: id.Name, Role: id.Role,
		Tenant: id.Tenant, Record: rec.Name, Relation: policy.Relation(id, rec), Expected: "refuse",
		Technique: a.Technique}
	t.Evidence = x.evidence(rep, rec.Canary)
	breach(t, "read", "the direct request was refused, but the "+a.Technique+" bypass returned the record's private marker ("+a.Explain+")", nil)
	x.tests = append(x.tests, t)
}

func (x *runner) person(name string) (policy.Identity, bool) {
	for _, id := range x.p.People() {
		if id.Name == name {
			return id, true
		}
	}
	return policy.Identity{}, false
}

// ownID returns an identifier of a record this identity is allowed to reach
// through op, so the traversal and URL-override transforms have a legitimate
// path to pivot from. Empty when the attacker owns nothing here.
func (x *runner) ownID(id policy.Identity, opName string) string {
	for i := range x.p.Records {
		r := &x.p.Records[i]
		if allow, _ := x.p.Decide(id, opName, r); allow {
			if v, ok := r.Fields["id"]; ok {
				return trimID(v)
			}
		}
	}
	return ""
}

// tenantID returns the concrete tenant value for a tenant name, read from any
// identity that declares tenant_id for it. Empty when none is known.
func (x *runner) tenantID(tenant string) string {
	if tenant == "" {
		return ""
	}
	for _, id := range x.p.Identities {
		if id.Tenant == tenant && id.TenantID != "" {
			return id.TenantID
		}
	}
	return ""
}

// safeMethod reports whether a method only reads, so it is safe to send to a
// production target that is being tested read-only.
func safeMethod(m string) bool {
	switch strings.ToUpper(m) {
	case "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

func mergeHeaders(a, b map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

func trimID(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return strings.TrimSpace(fmt.Sprint(v))
}
