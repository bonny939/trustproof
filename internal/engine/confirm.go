package engine

import (
	"context"

	"trustproof/internal/door"
)

// confirmRetries is how many extra times a leak is reproduced before it is
// trusted. A real authorization break is deterministic; a one-off that will not
// repeat is more likely a cached page, a race, or a shared public value that
// slipped the noise filters. Requiring the marker to come back on retry is the
// cheapest way to keep a false positive out of a customer's report.
const confirmRetries = 2

// confirm re-runs every front-door read/list violation and downgrades any that
// does not reproduce. It only touches findings it can replay faithfully through
// the policy (api, web, graphql, agent reads of a known record); bypass, JWT
// and mass-assignment findings carry transformed or redacted requests and are
// left as proven. Downgraded findings become Suspected, never silently dropped,
// so a reviewer still sees them.
func (x *runner) confirm(ctx context.Context) {
	for _, t := range x.tests {
		if t.Verdict != Violation || t.Breach != "read" || t.Record == "" || t.Technique != "" {
			continue
		}
		switch t.Door {
		case "api", "web", "graphql", "agent":
		default:
			continue
		}
		op := x.p.Op(t.Operation)
		rec := recByName(x.p, t.Record)
		id, ok := x.person(t.Identity)
		if op == nil || rec == nil || !ok {
			continue
		}
		got := 0
		for i := 0; i < confirmRetries; i++ {
			if ctx.Err() != nil {
				return
			}
			rep, err := x.call(ctx, t.Door, id, *op, rec)
			if err == nil && rep.Outcome != door.Unclear && contains(rep, rec.Canary) && !echoed(rep, rec.Canary) {
				got++
			}
		}
		if got == 0 {
			set(t, Suspected, "the record's marker appeared once but did not reproduce on "+
				itoa(confirmRetries)+" retries, so it may have been a cached or transient answer; confirm by hand. Original: "+t.Reason)
			t.Breach, t.Fields = "", nil
		} else if t.Evidence != nil {
			t.Evidence.ReadBack = "leak reproduced on retry (" + itoa(got) + "/" + itoa(confirmRetries) + ")"
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
