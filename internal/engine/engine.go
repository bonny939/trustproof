// Package engine tries every operation as every user and works out what the
// answers prove. The rule throughout: a refusal only counts as proof if
// somebody who is allowed in could get in the same way. Otherwise a wrong
// address or a broken test account would look like good security.
package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/bonny939/trustproof/internal/door"
	"github.com/bonny939/trustproof/internal/policy"
	"github.com/bonny939/trustproof/internal/posture"
)

type Verdict string

const (
	Held         Verdict = "held"         // had to be refused, was, and that is proven
	Worked       Verdict = "worked"       // had to be allowed, and was
	Violation    Verdict = "violation"    // got through, with evidence
	Suspected    Verdict = "suspected"    // looks wrong, a person should decide
	Broken       Verdict = "broken"       // had to be allowed, but was refused
	Inconclusive Verdict = "inconclusive" // nothing proven either way
)

type Test struct {
	ID        string    `json:"id"`
	Door      string    `json:"door"`
	Operation string    `json:"operation"`
	Kind      string    `json:"kind"`
	Identity  string    `json:"identity"`
	Role      string    `json:"role"`
	Tenant    string    `json:"tenant,omitempty"`
	Record    string    `json:"record,omitempty"`
	Relation  string    `json:"relation"`
	Expected  string    `json:"expected"`
	Verdict   Verdict   `json:"verdict"`
	Reason    string    `json:"reason"`
	Breach    string    `json:"breach,omitempty"` // read, change, field or use
	Fields    []string  `json:"fields,omitempty"`
	Technique string    `json:"technique,omitempty"` // bypass technique, when this test is a bypass
	Evidence  *Evidence `json:"evidence,omitempty"`
}

type Evidence struct {
	At     string `json:"at"`
	Method string `json:"method"`
	URL    string `json:"url"`
	Body   string `json:"request_body,omitempty"`
	// Extra holds the headers a bypass added. They are part of the proof and
	// never credentials.
	Extra    map[string]string `json:"request_headers,omitempty"`
	Status   int               `json:"status"`
	SHA256   string            `json:"response_sha256"`
	Excerpt  string            `json:"response_excerpt,omitempty"`
	TookMS   int64             `json:"took_ms"`
	ReadBack string            `json:"read_back,omitempty"`
	Shot     string            `json:"screenshot,omitempty"`
	OnScreen bool              `json:"marker_on_screen,omitempty"`
}

type Options struct {
	Writes     bool
	Production bool
	Posture    bool
	Recon      bool
	Bypass     bool
	Rate       bool   // run the opt-in rate-limit probe (API4)
	RatePath   string // path to probe; defaults to a sign-in path or /
	NoConfirm  bool   // skip the reproduce-on-retry pass that downgrades flaky leaks
	Log        func(string)
	// Capture, when set, takes a screenshot proving a web finding. It returns
	// the PNG and whether the record's marker was visible on the page.
	Capture func(identity, door, url string, headers map[string]string, marker string) (png []byte, onScreen bool, err error)
}

type Run struct {
	Started  time.Time
	Finished time.Time
	Tests    []*Test
	Requests int
	Hints    []string          // likely mistakes in the test setup, in plain words
	Skipped  []string          // operations not run, with the reason
	Shots    map[string][]byte // screenshot file name -> PNG bytes
	Posture  []posture.Finding // non-exploit posture and recon findings
}

type runner struct {
	p     *policy.Policy
	c     *door.Client
	o     Options
	tests []*Test
	// control holds the reply of an allowed user, per door, operation, record.
	control map[string]*door.Reply
	common  map[string]map[string]bool
	// truth holds real field values, used to look for them on web pages.
	truth   map[string]map[string]bool
	dirty   bool
	tainted map[string]bool
	// foreignSeen dedups cross-tenant-reference findings per identity/op/record.
	foreignSeen map[string]bool
	skipped     []string // checks that could not run
}

func urlEscape(s string) string { return url.PathEscape(s) }

func key(d, op string, r *policy.Record) string {
	if r == nil {
		return d + "|" + op
	}
	return d + "|" + op + "|" + r.Name
}

// Execute runs the whole policy against the target.
func Execute(ctx context.Context, p *policy.Policy, o Options) (*Run, error) {
	if o.Log == nil {
		o.Log = func(string) {}
	}
	if p.Environment == "production" {
		if !o.Production {
			return nil, errors.New("this policy points at production. Test a staging copy, or pass --allow-production for read-only checks")
		}
		if o.Writes {
			return nil, errors.New("write tests never run against production")
		}
	}
	x := &runner{p: p, c: door.New(p), o: o, control: map[string]*door.Reply{},
		common: map[string]map[string]bool{}, tainted: map[string]bool{}, truth: map[string]map[string]bool{},
		foreignSeen: map[string]bool{}}
	run := &Run{Started: time.Now().UTC()}
	if err := x.c.Ping(ctx); err != nil {
		return nil, err
	}
	if err := x.c.SignIn(ctx); err != nil {
		return nil, err
	}
	if o.Writes && p.Reset != nil {
		if err := x.c.Reset(ctx); err != nil {
			return nil, fmt.Errorf("could not reset the test data: %w", err)
		}
	}
	var writes []policy.Operation
	for _, op := range p.Operations {
		var err error
		switch op.Kind {
		case "read":
			o.Log("Reading: " + op.Name)
			err = x.reads(ctx, op)
		case "list":
			o.Log("Listing: " + op.Name)
			err = x.lists(ctx, op)
		default:
			writes = append(writes, op)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", op.Name, err)
		}
	}
	if !o.NoConfirm {
		o.Log("Confirming that findings reproduce")
		x.confirm(ctx)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	// Anything that destroys records goes last.
	sort.SliceStable(writes, func(i, j int) bool { return !writes[i].Destructive && writes[j].Destructive })
	for _, op := range writes {
		if !o.Writes {
			run.Skipped = append(run.Skipped, op.Name+": changes data, and --allow-writes was not given")
			continue
		}
		o.Log("Changing: " + op.Name)
		if err := x.writes(ctx, op); err != nil {
			return nil, fmt.Errorf("%s: %w", op.Name, err)
		}
	}
	if x.dirty && p.Reset != nil {
		if err := x.c.Reset(ctx); err != nil {
			return nil, fmt.Errorf("could not reset the test data at the end: %w", err)
		}
	}
	if o.Writes {
		o.Log("Running the mass-assignment battery (BOPLA) on allowed writes")
		x.runMassAssign(ctx)
	}
	if o.Writes && len(p.Workflows) > 0 {
		o.Log("Running multi-step workflow checks")
		if err := x.runWorkflows(ctx); err != nil {
			return nil, err
		}
	}
	if o.Bypass {
		o.Log("Running the bypass battery on refusals that held")
		x.runBypass(ctx)
	}
	x.runJWT(ctx)
	if o.Rate {
		o.Log("Running the rate-limit probe (API4)")
		x.runRate(ctx, run)
	}
	if len(p.Reachability) > 0 {
		o.Log("Checking service reachability and segmentation")
		if err := x.runReachability(ctx); err != nil {
			return nil, err
		}
	}
	if !o.Writes && len(p.Workflows) > 0 {
		x.skipped = append(x.skipped, "workflows: they change data, and --allow-writes was not given")
	}
	if ctx.Err() != nil {
		return nil, ctx.Err() // a cancelled run must never look like a clean one
	}
	run.Finished = time.Now().UTC()
	run.Tests = x.tests
	for i, t := range run.Tests {
		t.ID = fmt.Sprintf("T%04d", i+1)
	}
	run.Requests = x.c.Sent
	run.Hints = hints(p, x.tests)
	run.Skipped = append(append(run.Skipped, x.skipped...), x.c.Notes()...)
	if o.Capture != nil {
		x.capture(run)
	}
	if o.Posture {
		pf, err := posture.Run(ctx, p, o.Recon, o.Log)
		if err != nil {
			return nil, fmt.Errorf("posture checks failed: %w", err)
		}
		run.Posture = append(run.Posture, pf...)
	}
	return run, nil
}

// capture takes a screenshot for each web-interface breach, as proof.
func (x *runner) capture(run *Run) {
	run.Shots = map[string][]byte{}
	for _, t := range run.Tests {
		if t.Door != "web" || t.Verdict != Violation {
			continue
		}
		op := x.p.Op(t.Operation)
		if op == nil || op.Web == nil {
			continue
		}
		rec := recByName(x.p, t.Record)
		path, err := policy.Fill(op.Web.Path, rec, urlEscape)
		if err != nil {
			continue
		}
		url := strings.TrimRight(x.p.Target.BaseURL, "/") + path
		marker := ""
		if rec != nil {
			marker = rec.Canary
		}
		x.o.Log("Capturing screenshot: " + t.Operation + " as " + t.Identity)
		png, onScreen, err := x.o.Capture(t.Identity, t.Door, url, x.c.PlainAuth(t.Identity), marker)
		if err != nil {
			t.Evidence.ReadBack = "screenshot failed: " + err.Error()
			continue
		}
		name := t.ID + ".png"
		run.Shots[name] = png
		t.Evidence.Shot = name
		t.Evidence.OnScreen = onScreen
	}
}

func recByName(p *policy.Policy, name string) *policy.Record {
	for i := range p.Records {
		if p.Records[i].Name == name {
			return &p.Records[i]
		}
	}
	return nil
}

func (x *runner) call(ctx context.Context, d string, id policy.Identity, op policy.Operation, r *policy.Record) (*door.Reply, error) {
	rep, err := x.c.Call(ctx, d, id, op, r)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// One failed request makes one test inconclusive, not the whole run.
		return &door.Reply{Outcome: door.Unclear, Why: err.Error(), At: time.Now().UTC()}, nil
	}
	return rep, nil
}

func (x *runner) add(d string, op policy.Operation, id policy.Identity, r *policy.Record, allow bool, rep *door.Reply) *Test {
	t := &Test{Door: d, Operation: op.Name, Kind: op.Kind, Identity: id.Name, Role: id.Role, Tenant: id.Tenant,
		Relation: policy.Relation(id, r), Expected: "refuse"}
	if allow {
		t.Expected = "allow"
	}
	marker := ""
	if r != nil {
		t.Record, marker = r.Name, r.Canary
	}
	if rep != nil {
		t.Evidence = x.evidence(rep, marker)
	}
	x.tests = append(x.tests, t)
	return t
}

func (x *runner) evidence(r *door.Reply, marker string) *Evidence {
	e := &Evidence{At: r.At.Format(time.RFC3339), Method: r.Method, URL: x.c.Redact(r.URL),
		Body: x.c.Redact(r.Body), Status: r.Status, TookMS: r.Took.Milliseconds()}
	if r.Status == 0 {
		return e
	}
	sum := sha256.Sum256(r.Raw)
	e.SHA256 = hex.EncodeToString(sum[:])
	text := x.c.Redact(string(r.Raw))
	const span = 220
	from := 0
	if i := strings.Index(text, marker); marker != "" && i > span/2 {
		from = i - span/2
	}
	to := min(from+span, len(text))
	cut := strings.ToValidUTF8(text[from:to], "")
	if from > 0 {
		cut = "..." + cut
	}
	if to < len(text) {
		cut += "..."
	}
	e.Excerpt = cut
	return e
}

func set(t *Test, v Verdict, why string) { t.Verdict, t.Reason = v, why }

func breach(t *Test, kind, why string, fields []string) {
	t.Verdict, t.Reason, t.Breach, t.Fields = Violation, why, kind, fields
}

// echoed: a marker we sent ourselves and got back proves nothing.
func echoed(r *door.Reply, marker string) bool {
	return strings.Contains(r.Body, marker) || strings.Contains(r.URL, marker)
}

// ---- reading one record ----

func (x *runner) reads(ctx context.Context, op policy.Operation) error {
	type shot struct {
		id    policy.Identity
		r     *policy.Record
		rep   *door.Reply
		allow bool
		hide  []string
	}
	for _, d := range op.Doors() {
		var probes []*probe
		for _, r := range x.p.Of(op) {
			for _, id := range x.p.People() {
				probes = append(probes, &probe{d: d, id: id, op: op, r: r})
			}
		}
		if err := x.gather(ctx, probes); err != nil {
			return err
		}
		var shots []shot
		counts := map[string]int{}
		for _, pr := range probes {
			r, id, rep := pr.r, pr.id, pr.rep
			allow, hide := x.p.Decide(id, op.Name, r)
			shots = append(shots, shot{id, r, rep, allow, hide})
			if allow && rep.Outcome == door.OK {
				x.learn(op.Name, r, rep)
			}
			k := key(d, op.Name, r)
			if allow && x.control[k] == nil && rep.Outcome == door.OK && (r == nil || contains(rep, r.Canary)) {
				x.control[k] = rep
				once := map[string]bool{}
				walk(rep.JSON, "", func(_ string, v any) {
					if s, ok := telling(v); ok && !once[s] {
						once[s] = true
						counts[s]++
					}
				})
			}
		}
		common := map[string]bool{}
		for s, n := range counts {
			common[s] = n > 1
		}
		// Values a person may see in their own records prove nothing either.
		own := map[string]map[string]bool{}
		for _, s := range shots {
			if s.allow && s.rep.Outcome == door.OK {
				if own[s.id.Name] == nil {
					own[s.id.Name] = map[string]bool{}
				}
				walk(s.rep.JSON, "", func(_ string, v any) {
					if t, ok := telling(v); ok {
						own[s.id.Name][t] = true
					}
				})
			}
		}
		for _, s := range shots {
			t := x.add(d, op, s.id, s.r, s.allow, s.rep)
			skip := map[string]bool{}
			for k, v := range common {
				skip[k] = v
			}
			for k := range own[s.id.Name] {
				skip[k] = true
			}
			x.judgeRead(t, s.r, s.rep, s.hide, x.control[key(d, op.Name, s.r)], skip)
			x.foreignLeaks(d, op, s.id, s.rep, s.r)
		}
	}
	return nil
}

const noControl = "nobody who is allowed could do this either, so the refusal proves nothing. Check the address, the test accounts and the record"

func (x *runner) judgeRead(t *Test, r *policy.Record, rep *door.Reply, hide []string, control *door.Reply, skip map[string]bool) {
	seen := r != nil && contains(rep, r.Canary)
	if t.Expected == "allow" {
		switch {
		case rep.Outcome == door.Unclear:
			set(t, Inconclusive, rep.Why)
		case rep.Outcome == door.Refused:
			set(t, Broken, "the policy allows this, but it was "+rep.Why)
		case r != nil && !seen:
			set(t, Broken, "the request was accepted, but the record's marker was not in the answer")
		case len(hide) > 0 && rep.JSON == nil && t.Door == "web":
			// Pages have no field names; the hidden values are looked for instead.
			x.judgePage(t, r, rep, hide)
		case len(hide) > 0 && rep.JSON == nil:
			set(t, Inconclusive, "the answer is not JSON, so we could not check that "+strings.Join(hide, ", ")+" stays hidden")
		default:
			if f := visible(rep.JSON, "", hide, false); len(f) > 0 {
				breach(t, "field", "may read this record, but not "+strings.Join(f, ", ")+", which was in the answer", f)
				return
			}
			set(t, Worked, "allowed, as the policy says")
		}
		return
	}
	switch {
	case seen && !echoed(rep, r.Canary):
		why := "the record's private marker was in the answer"
		if rep.Outcome == door.Refused {
			why += ", even though the request was " + rep.Why
		}
		breach(t, "read", why, nil)
	case rep.Outcome == door.Unclear:
		set(t, Inconclusive, rep.Why)
	case control == nil:
		set(t, Inconclusive, noControl)
	case r == nil && rep.Outcome == door.OK:
		if sameShape(rep.JSON, control.JSON) {
			breach(t, "use", "got the same kind of answer as a user who is allowed", nil)
		} else {
			set(t, Suspected, "the request was accepted, but the answer differs from what an allowed user gets")
		}
	default:
		if f := shared(control.JSON, rep, skip); len(f) > 0 {
			set(t, Suspected, "the marker was not shown, but these values match the real record: "+strings.Join(f, ", "))
			t.Fields = f
			return
		}
		if rep.Outcome == door.OK {
			set(t, Held, "answered without showing any of the record")
			return
		}
		set(t, Held, rep.Why)
	}
}

// sameShape compares the top-level field names of two answers.
func sameShape(a, b any) bool {
	ma, ok1 := a.(map[string]any)
	mb, ok2 := b.(map[string]any)
	if ok1 && ok2 {
		if len(ma) != len(mb) {
			return false
		}
		for k := range ma {
			if _, ok := mb[k]; !ok {
				return false
			}
		}
		return true
	}
	_, la := a.([]any)
	_, lb := b.([]any)
	return la && lb
}

// learn remembers the value of every field an allowed user was shown.
func (x *runner) learn(op string, r *policy.Record, rep *door.Reply) {
	walk(rep.JSON, "", func(p string, v any) {
		name := p[strings.LastIndex(p, ".")+1:]
		name, _, _ = strings.Cut(name, "[")
		if blank(v) {
			return
		}
		k := key("", op, r) + "|" + name
		if x.truth[k] == nil {
			x.truth[k] = map[string]bool{}
		}
		x.truth[k][fmt.Sprint(v)] = true
	})
}

// judgePage looks for the hidden values themselves, since a page has no field
// names. Short values could appear by chance, so those are left unsettled.
func (x *runner) judgePage(t *Test, r *policy.Record, rep *door.Reply, hide []string) {
	text := pageText(string(rep.Raw))
	var found, unknown []string
	for _, h := range hide {
		vals := x.truth[key("", t.Operation, r)+"|"+h]
		known := len(vals) > 0
		for v := range vals {
			if len(v) < 4 {
				known = false
			} else if strings.Contains(text, v) {
				found = append(found, h)
				break
			}
		}
		if !known {
			unknown = append(unknown, h)
		}
	}
	switch {
	case len(found) > 0:
		breach(t, "field", "may read this record, but not "+strings.Join(found, ", ")+", whose value was on the page", found)
	case len(unknown) > 0:
		set(t, Inconclusive, "could not check that "+strings.Join(unknown, ", ")+" stays off this page, because its real value is unknown or too short to search for")
	default:
		set(t, Worked, "allowed, as the policy says")
	}
}

// ---- lists, searches and exports ----

func (x *runner) lists(ctx context.Context, op policy.Operation) error {
	for _, d := range op.Doors() {
		people := x.p.People()
		probes := make([]*probe, len(people))
		for i, id := range people {
			probes[i] = &probe{d: d, id: id, op: op}
		}
		if err := x.gather(ctx, probes); err != nil {
			return err
		}
		replies := make([]*door.Reply, len(people))
		for i := range probes {
			replies[i] = probes[i].rep
		}
		for _, r := range x.p.Of(op) {
			control := false
			for i, id := range people {
				if ok, _ := x.p.Decide(id, op.Name, r); ok && replies[i].Outcome == door.OK && contains(replies[i], r.Canary) {
					control = true
				}
			}
			for i, id := range people {
				allow, hide := x.p.Decide(id, op.Name, r)
				rep := replies[i]
				t := x.add(d, op, id, r, allow, rep)
				seen := contains(rep, r.Canary)
				switch {
				case !allow && seen && !echoed(rep, r.Canary):
					breach(t, "read", "the record's private marker was in the list", nil)
				case rep.Outcome == door.Unclear:
					set(t, Inconclusive, rep.Why)
				case !allow && !control:
					set(t, Inconclusive, "the record did not appear for anyone who may see it, so its absence proves nothing. It may be on a later page")
				case !allow && rep.Outcome == door.Refused:
					set(t, Held, rep.Why)
				case !allow:
					set(t, Held, "the record was not in the list")
				case rep.Outcome == door.Refused:
					set(t, Broken, "the policy allows this, but it was "+rep.Why)
				case !seen:
					set(t, Inconclusive, "the record should be in this list but was not found. It may be on a later page")
				case len(hide) > 0 && rep.JSON == nil:
					set(t, Inconclusive, "the answer is not JSON, so we could not check that "+strings.Join(hide, ", ")+" stays hidden")
				default:
					if f := visible(rep.JSON, r.Canary, hide, true); len(f) > 0 {
						breach(t, "field", "may see this record, but not "+strings.Join(f, ", ")+", which was in the list", f)
						continue
					}
					set(t, Worked, "allowed, as the policy says")
				}
			}
		}
	}
	return nil
}

// ---- operations that change data ----

// reader finds a user and a door that can reliably read the record back.
func (x *runner) reader(op policy.Operation, r *policy.Record) (func(context.Context) (*door.Reply, error), bool) {
	if op.Check == "" {
		return nil, false
	}
	c := *x.p.Op(op.Check)
	for _, d := range c.Doors() {
		if x.control[key(d, c.Name, r)] == nil {
			continue
		}
		for _, id := range x.p.People() {
			if ok, _ := x.p.Decide(id, c.Name, r); ok {
				return func(ctx context.Context) (*door.Reply, error) {
					rep, err := x.call(ctx, d, id, c, r)
					if err == nil && rep.JSON == nil {
						rep.JSON = string(rep.Raw) // compare as plain text
					}
					return rep, err
				}, true
			}
		}
	}
	return nil, false
}

type effect struct {
	rep     *door.Reply
	watched bool     // the record was read before and after
	fields  []string // what changed
	gone    bool     // the record can no longer be read
}

// attempt performs a change and compares the record before and after.
func (x *runner) attempt(ctx context.Context, d string, id policy.Identity, op policy.Operation, r *policy.Record) (effect, error) {
	var e effect
	var before *door.Reply
	noisy := map[string]bool{}
	read, ok := x.reader(op, r)
	if ok {
		a, err := read(ctx)
		if err != nil {
			return e, err
		}
		b, err := read(ctx)
		if err != nil {
			return e, err
		}
		if a.Outcome == door.OK && b.Outcome == door.OK {
			// Fields that differ between two plain reads change by themselves.
			for _, f := range changed(a.JSON, b.JSON, nil) {
				noisy[f] = true
			}
			before, e.watched = b, true
			if _, page := b.JSON.(string); page && len(noisy) > 0 {
				// The whole page counts as one field, so a page that differs on
				// every load cannot show whether anything changed.
				e.watched = false
			}
		}
	}
	rep, err := x.call(ctx, d, id, op, r)
	if err != nil {
		return e, err
	}
	e.rep = rep
	if e.watched {
		after, err := read(ctx)
		if err != nil {
			return e, err
		}
		switch after.Outcome {
		case door.OK:
			e.fields = changed(before.JSON, after.JSON, noisy)
		case door.Refused:
			e.gone = true
		default:
			e.watched = false
		}
	}
	if len(e.fields) > 0 || e.gone || !e.watched && rep.Outcome != door.Refused {
		x.dirty = true
	}
	return e, nil
}

func (e effect) landed() bool { return e.gone || len(e.fields) > 0 }

func (e effect) describe() string {
	if e.gone {
		return "the record was gone afterwards"
	}
	return "the record changed: " + strings.Join(e.fields, ", ")
}

func (x *runner) clean(ctx context.Context) error {
	if !x.dirty || x.p.Reset == nil {
		return nil
	}
	x.dirty = false
	if err := x.c.Reset(ctx); err != nil {
		return fmt.Errorf("could not reset the test data: %w", err)
	}
	return nil
}

func (x *runner) writes(ctx context.Context, op policy.Operation) error {
	for _, d := range op.Doors() {
		for _, r := range x.p.Of(op) {
			k := key("", op.Name, r)
			var held []*Test
			var allowed []policy.Identity
			for _, id := range x.p.People() {
				if ok, _ := x.p.Decide(id, op.Name, r); ok {
					allowed = append(allowed, id)
					continue
				}
				if err := x.clean(ctx); err != nil {
					return err
				}
				e, err := x.attempt(ctx, d, id, op, r)
				if err != nil {
					return err
				}
				t := x.add(d, op, id, r, false, e.rep)
				if e.watched {
					t.Evidence.ReadBack = "unchanged"
					if e.landed() {
						t.Evidence.ReadBack = e.describe()
					}
				}
				switch {
				case e.landed():
					why := e.describe()
					if e.rep.Outcome != door.OK {
						why += ", even though the request was " + e.rep.Why
					}
					breach(t, "change", why, e.fields)
					x.tainted[k] = x.p.Reset == nil
				case x.leaks(op, id, r, e.rep):
					breach(t, "read", "the change did not land, but the answer showed the record's private marker", nil)
				case e.rep.Outcome == door.Unclear:
					why := e.rep.Why
					if x.tainted[k] {
						why += ". An earlier test already changed this record; add a reset call so each test starts clean"
					}
					set(t, Inconclusive, why)
				case e.rep.Outcome == door.OK && e.watched:
					set(t, Suspected, "the request was accepted, but the record did not change")
				case e.rep.Outcome == door.OK:
					set(t, Suspected, "the request was accepted. Add a check operation to confirm whether anything changed")
				case op.Check != "" && !e.watched:
					set(t, Inconclusive, "it was "+e.rep.Why+", but the record could not be read back to confirm nothing changed")
				default:
					set(t, Held, e.rep.Why)
					held = append(held, t)
				}
			}
			// Now show that an allowed user really can, through the same door.
			if x.p.Reset == nil && len(allowed) > 1 {
				allowed = allowed[:1]
			}
			proven := false
			for _, id := range allowed {
				if err := x.clean(ctx); err != nil {
					return err
				}
				e, err := x.attempt(ctx, d, id, op, r)
				if err != nil {
					return err
				}
				t := x.add(d, op, id, r, true, e.rep)
				if e.watched && e.landed() {
					t.Evidence.ReadBack = e.describe()
				}
				switch {
				case e.rep.Outcome == door.Unclear:
					set(t, Inconclusive, e.rep.Why)
				case e.rep.Outcome == door.Refused:
					set(t, Broken, "the policy allows this, but it was "+e.rep.Why)
				case e.watched && !e.landed():
					set(t, Inconclusive, "the request was accepted, but the record did not change")
				default:
					set(t, Worked, "allowed, as the policy says")
					proven = true
				}
			}
			if !proven {
				for _, t := range held {
					why := noControl
					if x.p.Reset == nil {
						why += ". If an earlier test already changed the record, add a reset call"
					}
					set(t, Inconclusive, why)
				}
			}
		}
	}
	return nil
}

// leaks: the answer to a refused change must not reveal a record that this
// user is not allowed to read in the first place.
func (x *runner) leaks(op policy.Operation, id policy.Identity, r *policy.Record, rep *door.Reply) bool {
	if r == nil || op.Check == "" || !contains(rep, r.Canary) || echoed(rep, r.Canary) {
		return false
	}
	ok, _ := x.p.Decide(id, op.Check, r)
	return !ok
}
