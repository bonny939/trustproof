package engine

import (
	"context"

	"github.com/bonny939/trustproof/internal/door"
)

// runReachability checks segmentation: whether a user, or an anonymous visitor,
// gets an answer from an address that should be closed to them. Only a real
// success counts as access. A redirect, usually to a sign-in page, does not.
func (x *runner) runReachability(ctx context.Context) error {
	for _, rc := range x.p.Reachability {
		id := x.p.Who(rc.From)
		rep, err := x.c.Reach(ctx, id, rc.URL)
		if err != nil {
			return err
		}
		t := &Test{Door: "network", Operation: rc.Name, Kind: "reach", Identity: id.Name, Role: id.Role,
			Tenant: id.Tenant, Record: rc.URL, Expected: rc.Expect, Technique: "segmentation",
			Evidence: x.evidence(rep, "")}
		x.tests = append(x.tests, t)
		switch {
		case rep.Outcome == door.Unclear:
			set(t, Inconclusive, rep.Why)
		case rc.Expect == "allow" && rep.Outcome == door.OK:
			set(t, Worked, "reached, as the policy says ("+rep.Why+")")
		case rc.Expect == "allow":
			set(t, Broken, "the policy says "+id.Name+" can reach this, but it was "+rep.Why)
		case rep.Outcome == door.OK:
			breach(t, "reach", id.Name+" reached "+rc.URL+" ("+rep.Why+"), which must be closed to them", nil)
		default:
			set(t, Held, rep.Why)
		}
	}
	return nil
}
