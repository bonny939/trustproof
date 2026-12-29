package report

import (
	"encoding/xml"
	"testing"
)

func TestJUnitRunStatus(t *testing.T) {
	for _, tc := range []struct {
		name, result    string
		waived, active  bool
		failures, skips int
	}{
		{"pass", "passed", false, false, 0, 0},
		{"missing", "", false, false, 1, 0},
		{"unknown", "other", false, false, 1, 0},
		{"incomplete", "incomplete", false, false, 1, 0},
		{"failed", "failed", false, false, 1, 0},
		{"waived", "passed", true, false, 0, 1},
		{"partial-waived", "incomplete", true, false, 1, 1},
		{"active", "failed", false, true, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &Doc{App: "A & <B>", Result: tc.result, Started: "2026-01-01T01:00:00Z", Finished: "2026-01-01T00:00:00Z"}
			if tc.waived || tc.active {
				d.Findings = []*Finding{{ID: "1", Title: "example"}}
				d.Waived = map[string]bool{"1": tc.waived}
			}
			var j struct {
				Tests    int    `xml:"tests,attr"`
				Failures int    `xml:"failures,attr"`
				Skipped  int    `xml:"skipped,attr"`
				Time     string `xml:"time,attr"`
				Suites   []struct {
					Tests    int `xml:"tests,attr"`
					Failures int `xml:"failures,attr"`
					Skipped  int `xml:"skipped,attr"`
					Cases    []struct {
						Failure *struct{} `xml:"failure"`
						Skipped *struct{} `xml:"skipped"`
					} `xml:"testcase"`
				} `xml:"testsuite"`
			}
			data := JUnit(d)
			if err := xml.Unmarshal(data, &j); err != nil {
				t.Fatal(err)
			}
			if len(j.Suites) != 1 || j.Time != "0" || j.Failures != tc.failures || j.Skipped != tc.skips || j.Tests != max(1, tc.failures+tc.skips) {
				t.Fatalf("%s", data)
			}
			s := j.Suites[0]
			f, k := 0, 0
			for _, c := range s.Cases {
				if c.Failure != nil {
					f++
				}
				if c.Skipped != nil {
					k++
				}
			}
			if f != s.Failures || k != s.Skipped || s.Tests != len(s.Cases) || s.Tests != j.Tests || f != j.Failures || k != j.Skipped {
				t.Fatalf("%s", data)
			}
		})
	}
}
