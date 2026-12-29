package report

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/bonny939/trustproof/internal/posture"
	"github.com/bonny939/trustproof/internal/whitebox"
)

// The JUnit file must fail exactly when the command does.
func TestJUnitAgreesWithExitCode(t *testing.T) {
	seen := map[int]int{}
	for i := 0; i < 1<<8; i++ {
		on := func(bit int) bool { return i&(1<<bit) != 0 }
		d := &Doc{App: "app", Counts: map[string]int{"held": 1}, Compared: on(0)}
		if on(1) {
			d.Findings = append(d.Findings, &Finding{ID: "new", Title: "new", New: true})
		}
		if on(2) && d.Compared {
			d.Findings = append(d.Findings, &Finding{ID: "known", Title: "known"})
		}
		if on(3) {
			d.Counts["inconclusive"] = 1
		}
		if on(4) {
			d.Untested = []*Finding{{ID: "old", Title: "old"}}
		}
		if on(5) {
			d.AttachWhitebox([]whitebox.Finding{{Title: "source lead", Severity: "high"}})
		} else {
			d.AttachWhitebox([]whitebox.Finding{{Title: "minor lead", Severity: "medium"}})
		}
		if on(6) {
			d.Posture = []posture.Finding{{ID: "p", Severity: "high", Title: "posture"}}
		}
		d.decideResult()
		if on(7) {
			d.ApplyWaivers(map[string]string{"new": "accepted", "p": "accepted"})
		}
		code := d.ExitCode()
		seen[code]++
		out := JUnit(d)
		if red := bytes.Contains(out, []byte("<failure")); red != (code != 0) {
			t.Fatalf("case %s: exit %d but JUnit failing=%v\n%s", fmt.Sprintf("%08b", i), code, red, out)
		}
	}
	if seen[0] == 0 || seen[1] == 0 || seen[3] == 0 {
		t.Fatalf("not every outcome was covered: %v", seen)
	}
}
