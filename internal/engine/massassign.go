package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"

	"github.com/bonny939/trustproof/internal/door"
	"github.com/bonny939/trustproof/internal/policy"
)

// defaultProtected are properties a client must never set on itself: they decide
// identity, ownership, tenancy, approval state, or money. Letting an ordinary
// write set one is mass assignment (OWASP API3:2023, Broken Object Property
// Level Authorization) — the attacker walks through a door they are allowed to
// use, carrying a payload the server should have stripped.
var defaultProtected = []string{
	"role", "roles", "is_admin", "isAdmin", "admin", "is_staff", "is_superuser",
	"tenant_id", "institution_id", "organization_id", "sacco_id",
	"owner_id", "user_id", "member_id",
	"status", "approved", "is_approved", "verified", "is_verified",
	"balance", "credit_limit", "permissions", "scopes",
}

func (x *runner) protectedFields(op policy.Operation) []string {
	if len(op.Protected) > 0 {
		return op.Protected
	}
	if len(x.p.Target.ProtectedFields) > 0 {
		return x.p.Target.ProtectedFields
	}
	return defaultProtected
}

func maToken() string {
	b := make([]byte, 6)
	rand.Read(b)
	return "tpMA" + hex.EncodeToString(b)
}

// runMassAssign injects protected properties into a write the actor is allowed
// to make on their own record, then reads the record back through the check
// operation. A protected value that survives the round-trip is a confirmed
// mass-assignment finding. Reading back through a separate request (not the
// write's own response) avoids false positives from fields the server merely
// echoes without saving. It runs only with writes enabled, and resets after.
func (x *runner) runMassAssign(ctx context.Context) {
	for i := range x.p.Operations {
		op := x.p.Operations[i]
		if op.Kind != "write" || op.HTTP == nil || op.Check == "" {
			continue
		}
		check := x.p.Op(op.Check)
		if check == nil || check.HTTP == nil {
			continue
		}
		fields := x.protectedFields(op)
		for _, r := range x.p.Of(op) {
			rec := r
			actor, ok := x.allowedActor(op.Name, rec)
			if !ok {
				continue
			}
			if err := x.clean(ctx); err != nil {
				return
			}
			body := map[string]any{}
			if base, err := policy.FillAny(op.HTTP.Body, rec); err == nil {
				if m, ok := base.(map[string]any); ok {
					for k, v := range m {
						body[k] = v
					}
				}
			}
			canary := map[string]string{}
			for _, f := range fields {
				tok := maToken()
				body[f] = tok
				canary[f] = tok
			}
			wpath, err := policy.Fill(op.HTTP.Path, rec, func(s string) string { return s })
			if err != nil {
				continue
			}
			if _, err := x.c.Raw(ctx, op.HTTP.Method, wpath, body, x.c.AuthFor(actor.Name), op.RefusedStatus); err != nil {
				continue
			}
			x.dirty = true
			cpath, err := policy.Fill(check.HTTP.Path, rec, func(s string) string { return s })
			if err != nil {
				continue
			}
			rep, err := x.c.Raw(ctx, check.HTTP.Method, cpath, nil, x.c.AuthFor(actor.Name), nil)
			if err != nil || rep == nil {
				continue
			}
			var landed []string
			for _, f := range fields {
				if strings.Contains(string(rep.Raw), canary[f]) {
					landed = append(landed, f)
				}
			}
			if len(landed) > 0 {
				x.recordMassAssign(op, actor, rec, landed, rep)
			}
			if ctx.Err() != nil {
				x.resetIfDirty(ctx)
				return
			}
		}
	}
	x.resetIfDirty(ctx)
}

func (x *runner) allowedActor(opName string, r *policy.Record) (policy.Identity, bool) {
	for _, id := range x.p.People() {
		if ok, _ := x.p.Decide(id, opName, r); ok {
			return id, true
		}
	}
	return policy.Identity{}, false
}

func (x *runner) resetIfDirty(ctx context.Context) {
	if x.dirty && x.p.Reset != nil {
		if err := x.c.Reset(ctx); err == nil {
			x.dirty = false
		}
	}
}

func (x *runner) recordMassAssign(op policy.Operation, id policy.Identity, r *policy.Record, landed []string, rep *door.Reply) {
	t := &Test{Door: "api", Operation: op.Name, Kind: op.Kind, Identity: id.Name, Role: id.Role,
		Tenant: id.Tenant, Record: r.Name, Relation: policy.Relation(id, r), Expected: "strip",
		Technique: "mass-assignment:" + strings.Join(landed, ",")}
	t.Evidence = x.evidence(rep, "")
	t.Evidence.ReadBack = "the injected value for " + strings.Join(landed, ", ") + " was present when the record was read back"
	breach(t, "field", "an ordinary write set the protected property "+strings.Join(landed, ", ")+
		", and it persisted (mass assignment / BOPLA, OWASP API3:2023)", landed)
	x.tests = append(x.tests, t)
}
