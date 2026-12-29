// Package report turns a run into the files people use: a readable report,
// machine-readable evidence, code-scanning alerts, and a signature.
package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/bonny939/trustproof/internal/engine"
	"github.com/bonny939/trustproof/internal/policy"
	"github.com/bonny939/trustproof/internal/posture"
	"github.com/bonny939/trustproof/internal/whitebox"
)

type Doc struct {
	Format         int                `json:"format"`
	App            string             `json:"app"`
	Release        string             `json:"release,omitempty"`
	Environment    string             `json:"environment"`
	BaseURL        string             `json:"base_url"`
	MCPURL         string             `json:"mcp_url,omitempty"`
	AuthorizedBy   string             `json:"authorized_by"`
	Authorization  string             `json:"authorization,omitempty"`
	PolicySHA256   string             `json:"policy_sha256"`
	Started        string             `json:"started"`
	Finished       string             `json:"finished"`
	Requests       int                `json:"requests"`
	Result         string             `json:"result"` // passed, failed or incomplete
	Counts         map[string]int     `json:"counts"`
	Findings       []*Finding         `json:"findings"`
	Fixed          []*Finding         `json:"fixed_since_baseline,omitempty"`
	Untested       []*Finding         `json:"no_longer_proven,omitempty"`
	Compared       bool               `json:"compared_with_baseline"`
	Disagreements  []Disagreement     `json:"entry_points_disagree,omitempty"`
	Posture        []posture.Finding  `json:"posture,omitempty"`
	PostureCounts  map[string]int     `json:"posture_counts,omitempty"`
	Whitebox       []whitebox.Finding `json:"whitebox,omitempty"`
	WhiteboxCounts map[string]int     `json:"whitebox_counts,omitempty"`
	Hints          []string           `json:"hints,omitempty"`
	Skipped        []string           `json:"not_run,omitempty"`
	Waived         map[string]bool    `json:"waived,omitempty"`
	WaiveReasons   map[string]string  `json:"waive_reasons,omitempty"`
	Tests          []*engine.Test     `json:"tests"`
}

// Disagreement is one rule that holds through some ways in but not others.
// It usually means the check lives in one entry point, not in the application.
type Disagreement struct {
	Operation string   `json:"operation"`
	Holds     []string `json:"holds_through"`
	Fails     []string `json:"fails_through"`
	Who       []string `json:"who"`
}

func disagree(tests []*engine.Test) []Disagreement {
	type group struct{ holds, fails []string }
	groups := map[string]*group{}
	var ops []string
	byOp := map[string]*Disagreement{}
	k := func(t *engine.Test) string { return t.Operation + "\x00" + t.Identity + "\x00" + t.Record }
	for _, t := range tests {
		g := groups[k(t)]
		if g == nil {
			g = &group{}
			groups[k(t)] = g
		}
		switch t.Verdict {
		case engine.Held, engine.Worked:
			g.holds = append(g.holds, DoorName(t.Door))
		case engine.Violation:
			g.fails = append(g.fails, DoorName(t.Door))
		}
	}
	add := func(l *[]string, from ...string) {
		for _, x := range from {
			if !contains(*l, x) {
				*l = append(*l, x)
			}
		}
	}
	for _, t := range tests {
		g := groups[k(t)]
		if len(g.holds) == 0 || len(g.fails) == 0 {
			continue
		}
		// Keep opposite patterns on the same operation as separate entries.
		key := t.Operation + "\x00" + strings.Join(g.holds, ",") + "\x00" + strings.Join(g.fails, ",")
		x := byOp[key]
		if x == nil {
			x = &Disagreement{Operation: t.Operation}
			byOp[key] = x
			ops = append(ops, key)
		}
		add(&x.Holds, g.holds...)
		add(&x.Fails, g.fails...)
		add(&x.Who, t.Identity)
	}
	var out []Disagreement
	for _, o := range ops {
		out = append(out, *byOp[o])
	}
	return out
}

type Finding struct {
	ID         string   `json:"id"`
	Severity   string   `json:"severity"`
	Title      string   `json:"title"`
	Door       string   `json:"door"`
	Operation  string   `json:"operation"`
	Relation   string   `json:"relation"`
	Breach     string   `json:"breach"`
	Field      string   `json:"-"`
	Who        []string `json:"who"`
	What       string   `json:"what_happened"`
	Fix        string   `json:"fix"`
	Repro      string   `json:"reproduce,omitempty"`
	Technique  string   `json:"bypass_technique,omitempty"`
	Screenshot string   `json:"screenshot,omitempty"`
	OnScreen   bool     `json:"marker_on_screen,omitempty"`
	Tests      []string `json:"tests"`
	New        bool     `json:"new"`
}

var rank = map[string]int{"critical": 0, "high": 1, "medium": 2}

func DoorName(d string) string {
	if d == "web" {
		return "Web interface"
	}
	if d == "agent" {
		return "AI agent tools"
	}
	if d == "grpc" {
		return "gRPC"
	}
	if d == "graphql" {
		return "GraphQL"
	}
	if d == "network" {
		return "Network"
	}
	return "API"
}

func Build(p *policy.Policy, run *engine.Run, base *Doc) *Doc {
	d := &Doc{Format: 1, App: p.App, Release: p.Release, Disagreements: disagree(run.Tests), Environment: p.Environment, BaseURL: p.Target.BaseURL, MCPURL: p.Target.MCPURL,
		AuthorizedBy: p.AuthorizedBy, Authorization: p.Authorization, PolicySHA256: p.SHA256,
		Started: run.Started.Format(time.RFC3339), Finished: run.Finished.Format(time.RFC3339),
		Requests: run.Requests, Tests: run.Tests, Skipped: run.Skipped, Counts: map[string]int{}, Findings: []*Finding{}}
	d.Posture = run.Posture
	d.Hints = run.Hints
	d.PostureCounts = map[string]int{}
	for _, f := range run.Posture {
		d.PostureCounts[f.Severity]++
	}
	by := map[string]*Finding{}
	for _, t := range run.Tests {
		d.Counts[string(t.Verdict)]++
		if t.Verdict != engine.Violation {
			continue
		}
		rel := t.Relation
		if t.Role == policy.Anonymous {
			rel = policy.Anonymous
		}
		k := strings.Join([]string{t.Door, t.Operation, t.Breach, rel, strings.Join(t.Fields, ",")}, "|")
		if t.Breach != "field" {
			k = strings.Join([]string{t.Door, t.Operation, t.Breach, rel}, "|")
		}
		if t.Technique != "" {
			// A bypass of a control that otherwise held is its own finding, one
			// per technique, so each defeated check is reported distinctly.
			k = strings.Join([]string{t.Door, t.Operation, "bypass", rel, t.Technique}, "|")
		}
		f := by[k]
		if f == nil {
			sum := sha256.Sum256([]byte(k))
			f = &Finding{ID: "TP-" + strings.ToUpper(hex.EncodeToString(sum[:4])), Door: t.Door, Operation: t.Operation,
				Relation: rel, Breach: t.Breach, What: t.Reason, Severity: severity(t.Breach, rel), New: true}
			f.Title, f.Fix = words(t, rel)
			if t.Technique != "" {
				f.Technique = t.Technique
				f.Severity = "critical" // defeating a control that otherwise held is critical
				f.Title = "Authorization bypass via " + t.Technique + " — " + f.Title
			}
			if len(t.Fields) > 0 {
				f.Field = t.Fields[0]
			}
			f.Repro = repro(p, t)
			by[k] = f
			d.Findings = append(d.Findings, f)
		}
		if f.Screenshot == "" && t.Evidence != nil && t.Evidence.Shot != "" {
			f.Screenshot, f.OnScreen = t.Evidence.Shot, t.Evidence.OnScreen
		}
		f.Tests = append(f.Tests, t.ID)
		who := t.Identity
		if t.Role != policy.Anonymous {
			who += " (" + t.Role + ", " + t.Tenant + ")"
		}
		if !contains(f.Who, who) {
			f.Who = append(f.Who, who)
		}
	}
	sort.SliceStable(d.Findings, func(i, j int) bool { return rank[d.Findings[i].Severity] < rank[d.Findings[j].Severity] })
	if base != nil {
		d.compare(base)
	}
	d.decideResult()
	return d
}

// decideResult sets passed/failed/incomplete from the current findings, honoring
// waivers: a run whose only findings are waived is not "failed".
func (d *Doc) decideResult() {
	active := 0
	for _, f := range d.Findings {
		if !d.Waived[f.ID] {
			active++
		}
	}
	open := d.Counts["suspected"] + d.Counts["inconclusive"] + d.Counts["broken"]
	switch {
	case active > 0:
		d.Result = "failed"
	case open > 0 || len(d.Skipped) > 0 || d.Counts["held"] == 0:
		d.Result = "incomplete"
	default:
		d.Result = "passed"
	}
}

// ApplyWaivers marks findings and posture items whose ID appears in the waiver
// set as accepted, so they no longer fail the build. Waived findings stay in the
// report (visible, labelled, with the reason) rather than vanishing, so an
// accepted risk is auditable. Call it right after Build.
func (d *Doc) ApplyWaivers(waivers map[string]string) {
	if len(waivers) == 0 {
		return
	}
	d.Waived = map[string]bool{}
	d.WaiveReasons = map[string]string{}
	for id, reason := range waivers {
		d.Waived[id] = true
		d.WaiveReasons[id] = reason
	}
	for _, f := range d.Findings {
		if d.Waived[f.ID] {
			f.New = false // a waived finding never counts as new
		}
	}
	d.decideResult()
}

// compare marks what is new, and only calls something fixed when the same
// operation, door and relationship was tested again and fully held.
func (d *Doc) compare(base *Doc) {
	d.Compared = true
	now := map[string]bool{}
	for _, f := range d.Findings {
		now[f.ID] = true
	}
	for _, old := range base.Findings {
		if now[old.ID] {
			for _, f := range d.Findings {
				if f.ID == old.ID {
					f.New = false
				}
			}
			continue
		}
		good, total := 0, 0
		for _, t := range d.Tests {
			rel := t.Relation
			if t.Role == policy.Anonymous {
				rel = policy.Anonymous
			}
			if t.Door != old.Door || t.Operation != old.Operation || rel != old.Relation {
				continue
			}
			if (t.Expected == "allow") != (old.Breach == "field") {
				continue
			}
			total++
			if t.Verdict == engine.Held || t.Verdict == engine.Worked {
				good++
			}
		}
		if total > 0 && good == total {
			d.Fixed = append(d.Fixed, old)
		} else {
			d.Untested = append(d.Untested, old)
		}
	}
}

// AttachWhitebox adds source-analysis findings to the report.
func (d *Doc) AttachWhitebox(fs []whitebox.Finding) {
	d.Whitebox = fs
	d.WhiteboxCounts = map[string]int{}
	for _, f := range fs {
		d.WhiteboxCounts[f.Severity]++
	}
}

// SevereWhitebox is true when the source analysis found a high-severity lead.
func (d *Doc) SevereWhitebox() bool { return d.WhiteboxCounts["high"] > 0 }

// SeverePosture is true when a non-waived posture check found a critical or
// high issue.
func (d *Doc) SeverePosture() bool {
	for _, p := range d.Posture {
		if (p.Severity == "critical" || p.Severity == "high") && !d.Waived[p.ID] {
			return true
		}
	}
	return false
}

// ExitCode is the verdict a build acts on: 0 pass, 1 a new way past the rules,
// 3 the proof is incomplete. The command and the CI files all use it, so they
// cannot disagree.
func (d *Doc) ExitCode() int {
	switch {
	case d.NewFindings() > 0 || d.SeverePosture() || d.SevereWhitebox():
		return 1
	case d.Result == "incomplete" || len(d.Untested) > 0:
		return 3
	}
	return 0
}

// NewFindings counts findings the baseline did not have and that are not waived.
func (d *Doc) NewFindings() int {
	n := 0
	for _, f := range d.Findings {
		if f.New && !d.Waived[f.ID] {
			n++
		}
	}
	return n
}

func (f *Finding) fieldName() string { return f.Field }

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func severity(breach, rel string) string {
	switch {
	case breach == "field":
		return "medium"
	case rel == policy.Other || rel == policy.Anonymous:
		return "critical"
	}
	return "high"
}

func words(t *engine.Test, rel string) (title, fix string) {
	who := map[string]string{
		policy.Anonymous: "someone who is not signed in",
		policy.Other:     "a user from another tenant",
		policy.Same:      "a colleague without permission",
		policy.Own:       "the person who created the record",
		policy.NoneRe:    "a user without the right role",
	}[rel]
	via := "the API"
	if t.Door == "web" {
		via = "the web interface"
	}
	if t.Door == "agent" {
		via = "the AI agent tools"
	}
	if t.Door == "grpc" {
		via = "the gRPC service"
	}
	if t.Door == "network" {
		via = "the network"
	}
	switch t.Breach {
	case "reach":
		title = fmt.Sprintf("%s: %s can reach %s", t.Operation, who, t.Record)
		fix = "Block this path at the network or gateway, or require authorization the caller does not have. A service reachable by the wrong caller is reachable by an attacker who takes that caller's place."
		return title, fix
	case "field":
		title = fmt.Sprintf("%s: hidden field %s is shown through %s", t.Operation, strings.Join(t.Fields, ", "), via)
		fix = "Choose the fields to send according to the role, on the server. Hiding a field on the screen does not protect it, because the answer still carries it."
	case "change":
		title = fmt.Sprintf("%s: works for %s through %s", t.Operation, who, via)
		fix = "Check permission before anything is saved, in the same place that loads the record."
		if rel == policy.Own {
			fix = "Refuse the action when the signed-in user created the record, and check this on the server before saving. A second person must do it."
		}
	default:
		title = fmt.Sprintf("%s: open to %s through %s", t.Operation, who, via)
		fix = "Check the signed-in user's role on the server before answering."
		if t.Record != "" {
			fix = "Limit the query to the signed-in user's tenant when records are loaded. Take the tenant from the session, never from the request, and answer 404 for anything outside it."
			if rel == policy.Same || rel == policy.Own {
				fix = "Check the role as well as the tenant when the record is loaded, and answer 403 or 404 when the role may not see it."
			}
		}
	}
	if t.Door == "agent" {
		fix += " Run the tool as the person using the agent, not as a shared service account, and send it through the same permission check as the API."
	}
	return title, fix
}

var envOnly = regexp.MustCompile(`^[A-Za-z ]*\$\{[A-Za-z_][A-Za-z0-9_]*\}$`)

func shell(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// repro writes a command that repeats the request. It never holds a
// credential: only variable names from the policy are used.
func repro(p *policy.Policy, t *engine.Test) string {
	e := t.Evidence
	if e == nil || e.Status == 0 {
		return ""
	}
	out := []string{"curl -i -X " + e.Method + " " + shell(e.URL)}
	for _, id := range p.Identities {
		if id.Name != t.Identity {
			continue
		}
		var names []string
		for k := range id.Headers {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			v := string(id.Headers[k])
			if !envOnly.MatchString(v) {
				v = "(credential for " + id.Name + ")"
			}
			out = append(out, `-H "`+k+": "+v+`"`)
		}
		if id.Login != nil {
			out = append(out, `-H "Authorization: Bearer (token for `+id.Name+`)"`)
		}
	}
	if e.Body != "" {
		out = append(out, "-H 'Content-Type: application/json'")
		if t.Door == "agent" {
			out = append(out, "-H 'Accept: application/json, text/event-stream'")
			var m struct {
				Params struct {
					Name string         `json:"name"`
					Meta map[string]any `json:"_meta"`
				} `json:"params"`
			}
			if json.Unmarshal([]byte(e.Body), &m) == nil && m.Params.Meta != nil {
				out = append(out, "-H 'MCP-Protocol-Version: 2026-07-28'", "-H 'Mcp-Method: tools/call'", "-H "+shell("Mcp-Name: "+m.Params.Name))
			}
		}
		out = append(out, "--data "+shell(e.Body))
	}
	return strings.Join(out, " \\\n  ")
}
