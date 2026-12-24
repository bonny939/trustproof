package report

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonny939/trustproof/internal/demo"
	"github.com/bonny939/trustproof/internal/engine"
	"github.com/bonny939/trustproof/internal/policy"
)

func load(t *testing.T, src string, url string) *policy.Policy {
	t.Helper()
	for k, v := range demo.Tokens {
		t.Setenv(k, v)
	}
	p, err := policy.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	p.Target.BaseURL, p.Target.RequestsPerSecond = url, 1e6
	if p.Target.MCPURL != "" {
		p.Target.MCPURL = url + "/mcp"
	}
	return p
}

func exec(t *testing.T, p *policy.Policy, base *Doc) *Doc {
	t.Helper()
	r, err := engine.Execute(context.Background(), p, engine.Options{Writes: true})
	if err != nil {
		t.Fatal(err)
	}
	return Build(p, r, base)
}

func runDemo(t *testing.T, app *demo.App, wrap func(http.Handler) http.Handler, src string) (*Doc, *policy.Policy) {
	h := app.Handler()
	if wrap != nil {
		h = wrap(h)
	}
	s := httptest.NewServer(h)
	defer s.Close()
	p := load(t, src, s.URL)
	return exec(t, p, nil), p
}

func titles(d *Doc) string {
	var l []string
	for _, f := range d.Findings {
		l = append(l, f.Door+"/"+f.Operation+"/"+f.Breach+"/"+f.Relation)
	}
	return strings.Join(l, "\n")
}

const planted = `agent/view invoice/read/other-tenant
api/export invoices/read/other-tenant
web/print invoice/read/other-tenant
api/approve invoice/change/own
api/edit note/change/same-tenant
api/view invoice/field/same-tenant
api/list invoices/field/same-tenant`

func TestFindsEveryPlantedFlawAndNothingElse(t *testing.T) {
	for _, session := range []bool{false, true} {
		app := demo.New(false)
		app.SessionMCP = session
		d, _ := runDemo(t, app, nil, string(demo.PolicyYAML))
		if titles(d) != planted || d.Result != "failed" {
			t.Errorf("session=%v: got\n%s", session, titles(d))
		}
		if n := d.Counts["inconclusive"] + d.Counts["suspected"] + d.Counts["broken"]; n != 0 {
			t.Errorf("session=%v: %d tests did not settle", session, n)
		}
		app = demo.New(true)
		app.SessionMCP = session
		if d, _ := runDemo(t, app, nil, string(demo.PolicyYAML)); d.Result != "passed" {
			t.Errorf("session=%v: the corrected app should pass, got %s\n%s", session, d.Result, titles(d))
		}
	}
}

// A setup mistake must never look like good security.
func TestBrokenSetupNeverPasses(t *testing.T) {
	src := string(demo.PolicyYAML)
	status := func(code int) func(http.Handler) http.Handler {
		return func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/test/reset" {
					h.ServeHTTP(w, r)
					return
				}
				w.WriteHeader(code)
				fmt.Fprint(w, `{"message":"no"}`)
			})
		}
	}
	cases := map[string]struct {
		src  string
		wrap func(http.Handler) http.Handler
	}{
		"wrong address":   {strings.ReplaceAll(src, "/api/invoices/{id}", "/api/invoice/{id}"), nil},
		"wrong tool":      {strings.ReplaceAll(src, "tool: get_invoice", "tool: fetch_invoice"), nil},
		"wrong record id": {strings.ReplaceAll(src, "id: 1001", "id: 9999"), nil},
		"wrong canary":    {strings.ReplaceAll(src, "MARKER-BAOBAB-5QX2", "MARKER-NOT-STORED"), nil},
		"everything 500":  {src, nil},
		"everything 403":  {src, nil},
		"everything 302":  {src, nil},
		"everything 200":  {src, nil},
		"everything 429":  {src, nil},
	}
	for name, c := range cases {
		var code int
		if _, err := fmt.Sscanf(name, "everything %d", &code); err == nil {
			c.wrap = status(code)
			if code == 429 {
				c.wrap = func(h http.Handler) http.Handler {
					return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.URL.Path == "/test/reset" || r.URL.Path == "/mcp" {
							h.ServeHTTP(w, r)
							return
						}
						w.Header().Set("Retry-After", "0")
						w.WriteHeader(429)
					})
				}
			}
		}
		if code != 0 {
			// These servers do not speak the agent protocol at all.
			c.src = strings.Replace(c.src, "    mcp:\n      tool: get_invoice\n      args: { invoice_id: \"{id}\" }\n", "", 1)
		}
		t.Run(name, func(t *testing.T) {
			d, _ := runDemo(t, demo.New(true), c.wrap, c.src)
			if d.Result == "passed" {
				t.Fatalf("passed with a broken setup: %v", d.Counts)
			}
			if code != 0 && d.Counts["held"] > 0 {
				for _, x := range d.Tests {
					if x.Verdict == engine.Held {
						t.Fatalf("claimed proof from a broken server: %+v", x)
					}
				}
			}
		})
	}
}

func TestReadOnlyRunIsIncompleteAndChangesNothing(t *testing.T) {
	bad := false
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" && r.URL.Path != "/mcp" {
			bad = true
		}
		demo.New(true).Handler().ServeHTTP(w, r)
	}))
	defer s.Close()
	p := load(t, string(demo.PolicyYAML), s.URL)
	r, err := engine.Execute(context.Background(), p, engine.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if d := Build(p, r, nil); bad || d.Result != "incomplete" || len(d.Skipped) != 2 {
		t.Fatalf("changed=%v result=%s skipped=%v", bad, d.Result, d.Skipped)
	}
}

func TestProductionGuards(t *testing.T) {
	p := load(t, strings.Replace(string(demo.PolicyYAML), "environment: local", "environment: production", 1), "http://127.0.0.1:1")
	for _, o := range []engine.Options{{}, {Production: true, Writes: true}} {
		if _, err := engine.Execute(context.Background(), p, o); err == nil || !strings.Contains(err.Error(), "production") {
			t.Fatalf("%+v: %v", o, err)
		}
	}
}

const tiny = `
version: 1
app: Tiny
environment: test
authorized_by: Tester
target: { base_url: "http://x" }
identities:
  - { name: a, tenant: t1, role: user, headers: { X-User: a-secret-value } }
  - { name: b, tenant: t2, role: user, headers: { X-User: b-secret-value } }
records:
  - { name: doc, type: doc, tenant: t1, canary: "CANARY/ü/12345", fields: { id: 5 } }
operations:
  - { name: view, acts_on: doc, kind: read, http: { method: GET, path: "/d/{id}" } }
permissions:
  - { allow: [user], to: [view], hide: [cost] }
`

func TestReadingVerdicts(t *testing.T) {
	esc := `{"memo":"CANARY\/\u00fc\/12345","title":"Quarterly figures 77","state":"approved"}`
	cases := map[string]struct {
		status int
		body   string
		want   engine.Verdict
	}{
		"plain refusal":            {404, `{}`, engine.Held},
		"leak behind a 403":        {403, esc, engine.Violation},
		"leak in escaped text":     {200, esc, engine.Violation},
		"leak in json inside json": {200, `{"x":"{\"m\":\"CANARY/ü/12345\"}"}`, engine.Violation},
		"other fields only":        {200, `{"title":"Quarterly figures 77"}`, engine.Suspected},
		"common value only":        {200, `{"state":"approved"}`, engine.Suspected},
		"soft refusal":             {200, `{"error":"no access"}`, engine.Held},
		"server failure":           {500, `{}`, engine.Inconclusive},
		"validation failure":       {422, `{}`, engine.Inconclusive},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-User") == "a-secret-value" {
					fmt.Fprint(w, esc)
					return
				}
				w.WriteHeader(c.status)
				fmt.Fprint(w, c.body)
			}))
			defer s.Close()
			d := exec(t, load(t, tiny, s.URL), nil)
			for _, x := range d.Tests {
				if x.Identity == "b" && x.Verdict != c.want {
					t.Fatalf("got %s (%s), want %s", x.Verdict, x.Reason, c.want)
				}
				if x.Identity == "a" && x.Verdict != engine.Worked {
					t.Fatalf("owner: %s (%s)", x.Verdict, x.Reason)
				}
			}
		})
	}
}

func TestHiddenFieldsNestedMaskedAndEmpty(t *testing.T) {
	for body, want := range map[string]engine.Verdict{
		`{"lines":[{"m":"CANARY/ü/12345"}],"cost":5}`:     engine.Violation,
		`{"m":"CANARY/ü/12345","extra":{"cost":{"v":5}}}`: engine.Violation,
		`{"m":"CANARY/ü/12345","cost":null}`:              engine.Worked,
		`{"m":"CANARY/ü/12345","cost":"****"}`:            engine.Worked,
		`CANARY/ü/12345,cost,5`:                           engine.Inconclusive,
	} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-User") != "a-secret-value" {
				w.WriteHeader(403)
				return
			}
			fmt.Fprint(w, body)
		}))
		d := exec(t, load(t, tiny, s.URL), nil)
		s.Close()
		if d.Tests[0].Verdict != want {
			t.Errorf("%s: got %s (%s), want %s", body, d.Tests[0].Verdict, d.Tests[0].Reason, want)
		}
	}
}

func TestNoCredentialsReachTheFiles(t *testing.T) {
	// This server repeats the caller's credential back, as debug pages do.
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"memo":"CANARY/ü/12345","you":%q}`, r.Header.Get("X-User"))
	}))
	defer s.Close()
	p := load(t, tiny, s.URL)
	d := exec(t, p, nil)
	dir := t.TempDir()
	if err := Write(dir, d, p, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{EvidenceFile, HTMLFile, SARIFFile} {
		b, _ := os.ReadFile(filepath.Join(dir, n))
		if strings.Contains(string(b), "secret-value") {
			t.Errorf("%s contains a credential", n)
		}
	}
}

func TestSignatureCatchesEdits(t *testing.T) {
	d, p := runDemo(t, demo.New(false), nil, string(demo.PolicyYAML))
	dir := t.TempDir()
	base := filepath.Join(dir, "k")
	pub, err := NewKey(base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewKey(base); err == nil {
		t.Fatal("an existing key was overwritten")
	}
	key, err := ReadKey(base + ".key")
	if err != nil {
		t.Fatal(err)
	}
	if err := Write(dir, d, p, nil, key, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Verify(dir, pub); err != nil {
		t.Fatal(err)
	}
	other, _ := NewKey(filepath.Join(dir, "k2"))
	if _, _, err := Verify(dir, other); err == nil {
		t.Fatal("accepted a report from a different signer")
	}
	for _, n := range []string{EvidenceFile, HTMLFile, SARIFFile} {
		f := filepath.Join(dir, n)
		b, _ := os.ReadFile(f)
		os.WriteFile(f, []byte(strings.Replace(string(b), "invoice", "Invoice", 1)), 0o644)
		if _, _, err := Verify(dir, pub); err == nil {
			t.Errorf("an edit to %s was not noticed", n)
		}
		os.WriteFile(f, b, 0o644)
	}
	sf := filepath.Join(dir, SignatureFile)
	b, _ := os.ReadFile(sf)
	var s Signature
	json.Unmarshal(b, &s)
	delete(s.Files, HTMLFile)
	b, _ = json.Marshal(s)
	os.WriteFile(sf, b, 0o644)
	if _, _, err := Verify(dir, pub); err == nil {
		t.Error("a trimmed file list was not noticed")
	}
}

func TestBaseline(t *testing.T) {
	old, _ := runDemo(t, demo.New(false), nil, string(demo.PolicyYAML))
	s := httptest.NewServer(demo.New(false).Handler())
	same := exec(t, load(t, string(demo.PolicyYAML), s.URL), old)
	s.Close()
	if same.NewFindings() != 0 || len(same.Fixed) != 0 {
		t.Errorf("unchanged app: new %d, fixed %d", same.NewFindings(), len(same.Fixed))
	}
	// Dropping an operation from the policy must not count as fixing it.
	src := string(demo.PolicyYAML)
	src = strings.Replace(src, "  - name: export invoices\n    acts_on: invoice\n    kind: list\n    http: { method: GET, path: /api/invoices/export }\n", "", 1)
	src = strings.Replace(src, "list invoices, export invoices,", "list invoices,", 1)
	s = httptest.NewServer(demo.New(true).Handler())
	defer s.Close()
	d := exec(t, load(t, src, s.URL), old)
	if len(d.Fixed) != 6 || len(d.Untested) != 1 || d.Untested[0].Operation != "export invoices" {
		t.Errorf("fixed %d, untested %d", len(d.Fixed), len(d.Untested))
	}
}

// Without a reset call an already changed record must not produce proof.
func TestNoResetStaysHonest(t *testing.T) {
	src := string(demo.PolicyYAML)
	i, j := strings.Index(src, "# Puts the test data back"), strings.Index(src, "identities:")
	d, _ := runDemo(t, demo.New(false), nil, src[:i]+src[j:])
	if !strings.Contains(titles(d), "api/approve invoice/change/own") {
		t.Errorf("missed the self approval:\n%s", titles(d))
	}
	d, _ = runDemo(t, demo.New(true), nil, src[:i]+src[j:])
	if d.Result != "passed" {
		for _, x := range d.Tests {
			if x.Verdict != engine.Held && x.Verdict != engine.Worked {
				t.Logf("%s %s %s: %s", x.Operation, x.Identity, x.Verdict, x.Reason)
			}
		}
		t.Errorf("corrected app without reset: %s", d.Result)
	}
}

func TestEntryPointsThatDisagree(t *testing.T) {
	d, _ := runDemo(t, demo.New(false), nil, string(demo.PolicyYAML))
	got := fmt.Sprint(d.Disagreements)
	want := "[{view invoice [AI agent tools Web interface] [API] [brian daudi]} {view invoice [API Web interface] [AI agent tools] [chebet daudi amina brian]}]"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if d, _ := runDemo(t, demo.New(true), nil, string(demo.PolicyYAML)); len(d.Disagreements) != 0 {
		t.Errorf("corrected app: %v", d.Disagreements)
	}
}

func TestWebPages(t *testing.T) {
	src := strings.Replace(tiny, "http: { method: GET, path: \"/d/{id}\" }", "http: { method: GET, path: \"/d/{id}\" }, web: { method: GET, path: \"/p/{id}\" }", 1)
	src = strings.Replace(src, "records:", "  - { name: x, tenant: t1, role: boss, headers: { X-User: x-secret-value } }\nrecords:", 1)
	src += "  - { allow: [boss], to: [view] }\n"
	for page, want := range map[string]engine.Verdict{
		"<p>CANARY/&uuml;/12345</p>":             engine.Worked,
		"<p>CANARY/&#252;/12345 cost 31,750</p>": engine.Violation,
	} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u := r.Header.Get("X-User")
			switch {
			case strings.HasPrefix(u, "b") || u == "":
				http.Redirect(w, r, "/login", 302)
			case strings.HasPrefix(r.URL.Path, "/p/"):
				fmt.Fprint(w, page)
			case strings.HasPrefix(u, "x"):
				fmt.Fprint(w, `{"m":"CANARY/ü/12345","cost":31750}`)
			default:
				fmt.Fprint(w, `{"m":"CANARY/ü/12345"}`)
			}
		}))
		d := exec(t, load(t, src, s.URL), nil)
		s.Close()
		for _, x := range d.Tests {
			if x.Door == "web" && x.Identity == "a" && x.Verdict != want {
				t.Errorf("%s: got %s (%s), want %s", page, x.Verdict, x.Reason, want)
			}
			if x.Identity == "b" && x.Verdict != engine.Held {
				t.Errorf("b: %s (%s)", x.Verdict, x.Reason)
			}
		}
	}
}

func TestReproductionScriptRunsAndRetests(t *testing.T) {
	for k, v := range demo.Tokens {
		t.Setenv(k, v)
	}
	bad := httptest.NewServer(demo.New(false).Handler())
	defer bad.Close()
	p, err := policy.Parse(demo.PolicyYAML)
	if err != nil {
		t.Fatal(err)
	}
	p.Target.BaseURL, p.Target.MCPURL, p.Target.RequestsPerSecond = bad.URL, bad.URL+"/mcp", 1e6
	run, err := engine.Execute(context.Background(), p, engine.Options{Writes: true})
	if err != nil {
		t.Fatal(err)
	}
	doc := Build(p, run, nil)
	dir := t.TempDir()
	if err := Write(dir, doc, p, run, nil, nil); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, ReproduceFile)
	if b, _ := os.ReadFile(script); strings.Contains(string(b), "demo-token") {
		t.Fatal("the script contains a credential")
	}

	// Against the vulnerable app, every finding must reproduce.
	out, code := runScript(t, script, nil)
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, out)
	}
	for _, f := range doc.Findings {
		if !strings.Contains(out, "["+f.ID+"] REPRODUCED") {
			t.Errorf("%s was not reproduced\n%s", f.ID, out)
		}
	}

	// The same script, pointed at the corrected app, must clear every finding.
	good := httptest.NewServer(demo.New(true).Handler())
	defer good.Close()
	out, code = runScript(t, script, []string{"TP_BASE=" + good.URL, "TP_MCP=" + good.URL + "/mcp"})
	if code != 0 {
		t.Fatalf("against the fixed app, exit %d, want 0\n%s", code, out)
	}
	if strings.Contains(out, "REPRODUCED") {
		t.Fatalf("the fixed app still reproduced something\n%s", out)
	}
}

func runScript(t *testing.T, path string, extra []string) (string, int) {
	t.Helper()
	cmd := osexec.Command("bash", path)
	cmd.Env = append(os.Environ(), extra...)
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*osexec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("could not run the script: %v", err)
	}
	return string(out), code
}
