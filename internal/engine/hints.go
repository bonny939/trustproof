package engine

import (
	"fmt"

	"github.com/bonny939/trustproof/internal/policy"
)

// hints turns a pattern of failed tests into the likely mistake behind it. When
// a test account or a record is set up wrong, dozens of tests fail for the same
// reason, and a new user needs to hear that reason once.
func hints(p *policy.Policy, tests []*Test) []string {
	type tally struct{ all, denied, missing, unmarked int }
	people, records := map[string]*tally{}, map[string]*tally{}
	at := func(m map[string]*tally, k string) *tally {
		if m[k] == nil {
			m[k] = &tally{}
		}
		return m[k]
	}
	for _, t := range tests {
		if t.Expected != "allow" || t.Kind != "read" || t.Evidence == nil || t.Evidence.Status == 0 {
			continue
		}
		for _, c := range []*tally{at(people, t.Identity), at(records, t.Record)} {
			c.all++
			switch {
			case t.Evidence.Status == 401:
				c.denied++
			case t.Evidence.Status == 404:
				c.missing++
			case t.Verdict == Broken && t.Evidence.Status/100 == 2:
				c.unmarked++
			}
		}
	}
	var out []string
	for _, id := range p.Identities {
		if c := people[id.Name]; c != nil && c.denied == c.all {
			out = append(out, fmt.Sprintf("%s was not signed in: every request they may make was answered 401. Check that their credential is right and has not expired", id.Name))
		}
	}
	for _, r := range p.Records {
		c := records[r.Name]
		if c == nil {
			continue
		}
		switch c.all {
		case c.missing:
			out = append(out, fmt.Sprintf("Nobody could open %q: every request for it was answered 404. Check its fields and the address of the operation", r.Name))
		case c.unmarked:
			out = append(out, fmt.Sprintf("%q opens, but the text %s is not in it. Save that text inside the record, for example in a note, so a leak can be recognised", r.Name, r.Canary))
		}
	}
	return out
}
