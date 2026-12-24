package report

import (
	"strings"
	"testing"

	"github.com/bonny939/trustproof/internal/demo"
)

func TestWaiversSuppressFindingButKeepItVisible(t *testing.T) {
	d, _ := runDemo(t, demo.New(false), nil, string(demo.PolicyYAML))
	if len(d.Findings) == 0 {
		t.Fatal("the vulnerable demo produced no findings to waive")
	}
	before := d.NewFindings()
	target := d.Findings[0].ID

	d.ApplyWaivers(map[string]string{target: "accepted for the test"})

	if d.NewFindings() != before-1 {
		t.Errorf("waiving one finding should drop NewFindings by one: before %d, after %d", before, d.NewFindings())
	}
	if !d.Waived[target] {
		t.Errorf("the finding was not marked waived")
	}
	// It must still be present in the report, so the accepted risk is auditable.
	found := false
	for _, f := range d.Findings {
		if f.ID == target {
			found = true
		}
	}
	if !found {
		t.Errorf("a waived finding disappeared from the report instead of being labelled")
	}
	// JUnit should mark it skipped, not failed.
	if x := string(JUnit(d)); !strings.Contains(x, "[waived]") {
		t.Errorf("JUnit did not label the waived finding as skipped")
	}
}

func TestAcceptedRiskIsLabelledInTheReport(t *testing.T) {
	d, _ := runDemo(t, demo.New(false), nil, string(demo.PolicyYAML))
	all := map[string]string{}
	for _, f := range d.Findings {
		all[f.ID] = "accepted by the board"
	}
	d.ApplyWaivers(all)
	page, err := HTML(d, "")
	if err != nil {
		t.Fatal(err)
	}
	s := string(page)
	if strings.Contains(s, "Every permission rule held") || !strings.Contains(s, "risks already accepted") {
		t.Error("a report with only accepted risks reads like a clean one")
	}
	if strings.Count(s, "Accepted risk<") != len(d.Findings) || !strings.Contains(s, "accepted by the board") {
		t.Error("the accepted findings are not labelled")
	}
}
