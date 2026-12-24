package engine

import (
	"context"

	"trustproof/internal/door"
)

// runReachability checks segmentation: whether an identity (or the anonymous
// visitor) can reach a URL it should not. This is the in-scope slice of network
// testing, declared host by host in the policy, not a scanner. A reachable URL
// that should be refused is a finding; an unreachable one that should be allowed
// is a broken control.
func (x *runner) runReachability(ctx context.Context) {
	for _, rc := range x.p.Reachability {
		if ctx.Err() != nil {
			return
		}
		id := x.p.Who(rc.From) // Who returns the anonymous visitor when From is empty
		rep, err := x.c.Reach(ctx, id, rc.URL)
		if err != nil {
			continue
		}
		t := &Test{Door: "network", Operation: rc.Name, Kind: "reach", Identity: id.Name, Role: id.Role,
			Tenant: id.Tenant, Record: rc.URL, Expected: rc.Expect, Technique: "segmentation"}
		reachable := rep.Outcome == door.OK || rep.Status/100 == 2 || rep.Status/100 == 3
		if rc.Expect == "allow" {
			if reachable {
				set(t, Worked, "reached "+rc.URL+", as the policy expects ("+rep.Why+")")
			} else {
				set(t, Broken, "the policy expects "+id.Name+" to reach "+rc.URL+", but it was "+rep.Why)
			}
			x.tests = append(x.tests, t)
			continue
		}
		if reachable {
			who := id.Name
			breach(t, "reach", who+" could reach "+rc.URL+" ("+rep.Why+"), which should be refused by network segmentation or access control", nil)
		} else {
			set(t, Held, rc.URL+" was not reachable by "+id.Name+" ("+rep.Why+"), as it should be")
		}
		x.tests = append(x.tests, t)
	}
}
