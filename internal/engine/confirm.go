package engine

import (
	"context"
	"fmt"

	"github.com/bonny939/trustproof/internal/door"
	"github.com/bonny939/trustproof/internal/policy"
)

// confirmRetries is how many extra times a leak is requested before it is
// trusted.
const confirmRetries = 2

// confirm re-runs every leak found by a plain read or list and downgrades the
// ones that a real answer contradicts. It runs before anything changes data, so
// a record deleted by a later test cannot make a true finding look false. It
// never replays an operation that changes data. A retry that fails to get an
// answer proves nothing either way and leaves the finding as it was.
func (x *runner) confirm(ctx context.Context) {
	for _, t := range x.tests {
		if t.Verdict != Violation || t.Breach != "read" || t.Record == "" || t.Technique != "" ||
			(t.Kind != "read" && t.Kind != "list") {
			continue
		}
		op := x.p.Op(t.Operation)
		rec := recByName(x.p, t.Record)
		id, ok := x.person(t.Identity)
		if op == nil || rec == nil || !ok {
			continue
		}
		var target *policy.Record
		if t.Kind == "read" {
			target = rec
		}
		seen, answered := 0, 0
		for i := 0; i < confirmRetries; i++ {
			rep, err := x.call(ctx, t.Door, id, *op, target)
			if err != nil {
				return
			}
			switch {
			case contains(rep, rec.Canary) && !echoed(rep, rec.Canary):
				seen++
				answered++
			case rep.Outcome != door.Unclear:
				answered++
			}
		}
		switch {
		case answered == 0:
			t.Evidence.ReadBack = "seen once; the retries got no usable answer"
		case seen == 0:
			set(t, Suspected, fmt.Sprintf("the record's marker appeared once, but not on %d retries. It may have been a cached or passing answer, so check by hand", answered))
			t.Breach, t.Fields = "", nil
		default:
			t.Evidence.ReadBack = fmt.Sprintf("seen again on %d of %d retries", seen, answered)
		}
	}
}
