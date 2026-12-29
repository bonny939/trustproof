package report

import (
	"encoding/xml"
	"fmt"
	"time"
)

// JUnitFile is an unsigned CI convenience artifact: most CI systems render a
// JUnit file as inline pass/fail checks on the build. It is deliberately not
// part of the signed evidence bundle, so it never affects the signature or the
// hosted upload contract.
const JUnitFile = "results.junit.xml"

type junitSuites struct {
	XMLName  xml.Name     `xml:"testsuites"`
	Tests    int          `xml:"tests,attr"`
	Skipped  int          `xml:"skipped,attr"`
	Failures int          `xml:"failures,attr"`
	Time     string       `xml:"time,attr"`
	Suites   []junitSuite `xml:"testsuite"`
}

type junitSuite struct {
	Name     string      `xml:"name,attr"`
	Tests    int         `xml:"tests,attr"`
	Skipped  int         `xml:"skipped,attr"`
	Failures int         `xml:"failures,attr"`
	Cases    []junitCase `xml:"testcase"`
}

type junitCase struct {
	Name      string        `xml:"name,attr"`
	Classname string        `xml:"classname,attr"`
	Failure   *junitFailure `xml:"failure,omitempty"`
	Skipped   *struct{}     `xml:"skipped,omitempty"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Body    string `xml:",chardata"`
}

// JUnit renders the report as a JUnit test report: one test case per
// authorization finding (failing), plus the posture findings, so a CI run shows
// each broken rule as a failed check with the detail inline. Waived findings
// and those already in the baseline are reported as skipped, not failed.
func JUnit(d *Doc) []byte {
	suite := junitSuite{Name: "TrustProof authorization: " + d.App}
	for _, f := range d.Findings {
		c := junitCase{Name: f.Title, Classname: f.Operation}
		if d.Waived[f.ID] {
			c.Skipped = &struct{}{}
			c.Name = "[waived] " + c.Name
		} else if d.Compared && !f.New {
			c.Skipped = &struct{}{}
			c.Name = "[in baseline] " + c.Name
		} else {
			c.Failure = &junitFailure{Message: f.What, Type: f.Severity,
				Body: fmt.Sprintf("%s\nseverity: %s\nwho: %v\nfix: %s", f.What, f.Severity, f.Who, f.Fix)}
			suite.Failures++
		}
		suite.Cases = append(suite.Cases, c)
	}
	for _, p := range d.Posture {
		c := junitCase{Name: "posture: " + p.Title, Classname: p.Area}
		if (p.Severity == "critical" || p.Severity == "high") && !d.Waived[p.ID] {
			c.Failure = &junitFailure{Message: p.Detail, Type: p.Severity, Body: p.Detail + "\nfix: " + p.Fix}
			suite.Failures++
		} else {
			c.Skipped = &struct{}{}
		}
		suite.Cases = append(suite.Cases, c)
	}
	for _, w := range d.Whitebox {
		c := junitCase{Name: "source: " + w.Title, Classname: "source review"}
		if w.Severity == "high" {
			c.Failure = &junitFailure{Message: w.Title, Type: w.Severity, Body: w.Detail}
			suite.Failures++
		} else {
			c.Skipped = &struct{}{}
		}
		suite.Cases = append(suite.Cases, c)
	}
	for _, f := range d.Untested {
		suite.Cases = append(suite.Cases, junitCase{Name: "no longer proven: " + f.Title, Classname: f.Operation,
			Failure: &junitFailure{Type: "unproven", Message: "The baseline had this finding and this run could not settle whether it is fixed."}})
		suite.Failures++
	}
	// A lack of findings does not imply the run completed. With a baseline, a
	// "failed" result whose findings are all known is a pass.
	settled := d.ExitCode() == 0 && (d.Result == "passed" || d.Compared && d.Result == "failed")
	if !settled && suite.Failures == 0 {
		suite.Failures++
		suite.Cases = append(suite.Cases, junitCase{Name: "authorization result requires review", Classname: d.App,
			Failure: &junitFailure{Type: "run_status", Message: fmt.Sprintf("Expected a completed pass, got %q. Review the full report.", d.Result)}})
	} else if len(suite.Cases) == 0 {
		suite.Cases = append(suite.Cases, junitCase{Name: "configured authorization checks passed", Classname: d.App})
	}
	suite.Tests = len(suite.Cases)
	for _, c := range suite.Cases {
		if c.Skipped != nil {
			suite.Skipped++
		}
	}

	doc := junitSuites{Tests: suite.Tests, Skipped: suite.Skipped, Failures: suite.Failures,
		Time: fmt.Sprintf("%.0f", suiteSeconds(d)), Suites: []junitSuite{suite}}
	b, _ := xml.MarshalIndent(doc, "", "  ")
	return append([]byte(xml.Header), append(b, '\n')...)
}

func suiteSeconds(d *Doc) float64 {
	s, err1 := time.Parse(time.RFC3339, d.Started)
	f, err2 := time.Parse(time.RFC3339, d.Finished)
	if err1 != nil || err2 != nil || f.Before(s) {
		return 0
	}
	return f.Sub(s).Seconds()
}
