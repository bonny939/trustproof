package report

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"strings"
	"time"

	"github.com/bonny939/trustproof/internal/engine"
	"github.com/bonny939/trustproof/internal/policy"
)

//go:embed report.tmpl
var page string

type cell struct {
	Label, Class string
}

type row struct {
	Operation, Door string
	Cells           []cell
}

type view struct {
	*Doc
	Finger   string
	Headline string
	Summary  string
	Date     string
	Columns  []string
	Rows     []row
	Open     []*engine.Test
	Proven   int
	MustHold int
	First    map[string]*engine.Test
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func HTML(d *Doc, finger string) ([]byte, error) {
	v := &view{Doc: d, Finger: finger, First: map[string]*engine.Test{}}
	if t, err := time.Parse(time.RFC3339, d.Finished); err == nil {
		v.Date = t.Format("2 January 2006, 15:04 UTC")
	}
	for _, t := range d.Tests {
		v.First[t.ID] = t
		if t.Expected == "refuse" {
			v.MustHold++
			if t.Verdict == engine.Held {
				v.Proven++
			}
		}
		switch t.Verdict {
		case engine.Suspected, engine.Broken, engine.Inconclusive:
			v.Open = append(v.Open, t)
		}
	}
	open := len(v.Open)
	switch d.Result {
	case "failed":
		v.Headline = plural(len(d.Findings), "way past the permission rules", "ways past the permission rules")
		v.Summary = fmt.Sprintf("%s was tested as every kind of user against its own permission policy. In %d of %d attempts that should have been refused, the user got through or could not be shown to be stopped. Each finding below was confirmed by what came back or by what changed, not by a guess.",
			d.App, v.MustHold-v.Proven, v.MustHold)
	case "passed":
		v.Headline = "Every permission rule held"
		v.Summary = fmt.Sprintf("%s was tested as every kind of user against its own permission policy. All %d attempts that should have been refused were refused. For each one, a permitted user made the same request successfully, which shows the refusal came from a permission check and not from a broken test.",
			d.App, v.MustHold)
	default:
		v.Headline = "No bypass found, but the proof is incomplete"
		v.Summary = fmt.Sprintf("%d of %d attempts that should have been refused are proven to have been. %s below still need attention before this report can be relied on.",
			v.Proven, v.MustHold, plural(open+len(d.Skipped), "item", "items"))
	}
	accepted, remaining := 0, 0
	for _, f := range d.Findings {
		if d.Waived[f.ID] {
			accepted++
		} else {
			remaining++
		}
	}
	if accepted > 0 {
		// Accepted risks are still real findings and must never read as a clean result.
		if remaining == 0 {
			v.Headline = "No findings beyond the risks already accepted"
			v.Summary = d.App + " was tested as every kind of user against its own permission policy."
		} else {
			v.Headline = plural(remaining, "way past the permission rules", "ways past the permission rules")
		}
		v.Summary += " " + plural(accepted, "finding is a risk", "findings are risks") + " that the waiver file accepts. They still work and are listed below."
	}
	v.matrix()
	tpl, err := template.New("report").Funcs(template.FuncMap{
		"join":  strings.Join,
		"door":  DoorName,
		"upper": upperFirst,
		"rel":   relWords,
		"when":  func(s string) string { return strings.Replace(strings.TrimSuffix(s, "Z"), "T", " ", 1) },
	}).Parse(page)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	err = tpl.Execute(&b, v)
	return b.Bytes(), err
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func relWords(s string) string {
	switch s {
	case policy.Own:
		return "own record"
	case policy.Same:
		return "same tenant"
	case policy.Other:
		return "other tenant"
	}
	return "any"
}

// matrix shows, for each operation and door, the worst thing that happened to
// each kind of user.
func (v *view) matrix() {
	bad := []engine.Verdict{engine.Violation, engine.Suspected, engine.Broken, engine.Inconclusive}
	var rowKeys []string
	tests := map[string]map[string][]*engine.Test{}
	seen := map[string]bool{}
	var roles []string
	for _, t := range v.Tests {
		rk := t.Operation + "\x00" + t.Door
		if tests[rk] == nil {
			tests[rk] = map[string][]*engine.Test{}
			rowKeys = append(rowKeys, rk)
		}
		if !contains(roles, t.Role) {
			roles = append(roles, t.Role)
		}
		c := column(t.Role, t.Relation)
		seen[c] = true
		tests[rk][c] = append(tests[rk][c], t)
	}
	last := column(policy.Anonymous, "")
	for _, rel := range []string{policy.Own, policy.Same, policy.Other, policy.NoneRe} {
		for _, r := range roles {
			if c := column(r, rel); seen[c] && c != last && !contains(v.Columns, c) {
				v.Columns = append(v.Columns, c)
			}
		}
	}
	v.Columns = append(v.Columns, last)
	for _, rk := range rowKeys {
		op, d, _ := strings.Cut(rk, "\x00")
		r := row{Operation: op, Door: DoorName(d)}
		for _, c := range v.Columns {
			list := tests[rk][c]
			if len(list) == 0 {
				r.Cells = append(r.Cells, cell{"", "none"})
				continue
			}
			got := map[engine.Verdict]int{}
			for _, t := range list {
				got[t.Verdict]++
			}
			x := cell{"Refused", "held"}
			if got[engine.Worked] > 0 {
				x = cell{"Allowed", "worked"}
				if got[engine.Held] > 0 {
					x = cell{"As ruled", "held"}
				}
			}
			for _, b := range bad {
				if got[b] > 0 {
					x = cell{map[engine.Verdict]string{engine.Violation: "Got through", engine.Suspected: "Check",
						engine.Broken: "Not working", engine.Inconclusive: "Not proven"}[b], string(b)}
					break
				}
			}
			r.Cells = append(r.Cells, x)
		}
		v.Rows = append(v.Rows, r)
	}
}

func column(role, rel string) string {
	switch {
	case role == policy.Anonymous:
		return "Not signed in"
	case rel == policy.NoneRe:
		return role
	}
	return role + ", " + relWords(rel)
}
