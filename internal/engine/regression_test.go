package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bonny939/trustproof/internal/policy"
)

const (
	c1 = "CANARY-ONE-AAAA"
	c2 = "CANARY-TWO-BBBB"
)

type opts struct{ target, people, ops, perms, extra string }

func parse(t *testing.T, base string, o opts) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(`
version: 1
app: a
environment: local
authorized_by: me
target: { base_url: "` + base + `", requests_per_second: 5000` + o.target + ` }
identities:
  - { name: al, tenant: one, role: staff, headers: { A: al } }
  - { name: bo, tenant: two, role: staff, headers: { A: bo } }
` + o.people + `records:
  - { name: r1, type: inv, tenant: one, owner: al, canary: ` + c1 + `, fields: { id: "1001" } }
  - { name: r2, type: inv, tenant: two, owner: bo, canary: ` + c2 + `, fields: { id: "2002" } }
operations:
  - { name: view, acts_on: inv, kind: read, http: { method: GET, path: "/inv/{id}" } }
` + o.ops + `permissions:
  - { allow: [staff], to: [view], where: own }
` + o.perms + o.extra))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func execute(t *testing.T, h http.HandlerFunc, o opts, eo Options) *Run {
	t.Helper()
	s := httptest.NewServer(h)
	defer s.Close()
	o.extra = strings.ReplaceAll(o.extra, "BASE", s.URL)
	r, err := Execute(context.Background(), parse(t, s.URL, o), eo)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func marker(path string) string {
	if strings.Contains(path, "1001") {
		return c1
	}
	return c2
}

// guarded serves each record to its owner only.
func guarded(w http.ResponseWriter, r *http.Request) {
	own := map[string]string{"al": c1, "bo": c2}[r.Header.Get("A")]
	if own == "" || own != marker(r.URL.Path) {
		w.WriteHeader(403)
		return
	}
	json.NewEncoder(w).Encode(map[string]string{"note": own})
}

func open(w http.ResponseWriter, r *http.Request) {
	json.NewEncoder(w).Encode(map[string]string{"note": marker(r.URL.Path)})
}

func count(r *Run, v Verdict) (n int) {
	for _, t := range r.Tests {
		if t.Verdict == v {
			n++
		}
	}
	return
}

func only(t *testing.T, r *Run, technique string) []*Test {
	t.Helper()
	var out []*Test
	for _, x := range r.Tests {
		if strings.HasPrefix(x.Technique, technique) {
			out = append(out, x)
		}
	}
	return out
}

func TestNoMutatingRequestWithoutWrites(t *testing.T) {
	execute(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" && r.Method != "HEAD" && r.Method != "OPTIONS" {
			t.Errorf("%s %s was sent although writes are off", r.Method, r.URL.Path)
		}
		guarded(w, r)
	}, opts{}, Options{Bypass: true, Posture: true, Recon: true, Rate: true})
}

func TestLeakSurvivesTheRequestLimit(t *testing.T) {
	r := execute(t, open, opts{target: ", max_requests: 7"}, Options{})
	if count(r, Violation) == 0 || count(r, Suspected) != 0 {
		t.Errorf("retries that never ran changed the verdict: %d violations, %d suspected", count(r, Violation), count(r, Suspected))
	}
	if len(r.Skipped) == 0 || !strings.Contains(strings.Join(r.Skipped, " "), "limit of 7") {
		t.Errorf("the run does not say it was cut short: %v", r.Skipped)
	}
}

func TestConfirmNeverRepeatsAChange(t *testing.T) {
	deletes := map[bool]int{}
	for _, off := range []bool{true, false} {
		execute(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "DELETE" {
				deletes[off]++
				w.WriteHeader(403)
				w.Write([]byte(marker(r.URL.Path)))
				return
			}
			guarded(w, r)
		}, opts{ops: "  - { name: del, acts_on: inv, kind: write, check: view, http: { method: DELETE, path: \"/inv/{id}\" } }\n"},
			Options{Writes: true, NoConfirm: off})
	}
	if deletes[true] == 0 || deletes[true] != deletes[false] {
		t.Errorf("deletes without confirm %d, with confirm %d", deletes[true], deletes[false])
	}
}

func TestNestedTenantLeak(t *testing.T) {
	both := func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("A") == "root" || r.Header.Get("A") == "al" && marker(r.URL.Path) == c1 {
			json.NewEncoder(w).Encode(map[string]string{"note": c1, "related": c2})
			return
		}
		guarded(w, r)
	}
	r := execute(t, both, opts{
		people: "  - { name: root, tenant: hq, role: platform, headers: { A: root } }\n",
		perms:  "  - { allow: [platform], to: [view], where: any }\n"}, Options{})
	found := only(t, r, "cross-tenant-reference")
	if len(found) != 1 || found[0].Identity != "al" {
		t.Errorf("want only al reported, because root may see every tenant; got %d", len(found))
	}
}

const flowOps = `  - { name: submit, acts_on: inv, kind: write, check: view, http: { method: POST, path: "/inv/{id}/submit" } }
  - { name: approve, acts_on: inv, kind: write, check: view, http: { method: POST, path: "/inv/{id}/approve" } }
`

func flow(t *testing.T, submitStatus int, approve func(who string) (status int, lands bool)) *Test {
	t.Helper()
	state := "draft"
	r := execute(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/reset":
			state = "draft"
		case strings.HasSuffix(r.URL.Path, "/submit"):
			if submitStatus == 200 {
				state = "submitted"
			}
			w.WriteHeader(submitStatus)
		case strings.HasSuffix(r.URL.Path, "/approve"):
			s, lands := approve(r.Header.Get("A"))
			if lands {
				state = "approved"
			}
			w.WriteHeader(s)
		case r.Header.Get("A") == "":
			w.WriteHeader(401)
		default:
			json.NewEncoder(w).Encode(map[string]string{"note": marker(r.URL.Path), "state": state})
		}
	}, opts{
		people: "  - { name: boss, tenant: one, role: manager, headers: { A: boss } }\n",
		ops:    flowOps,
		perms:  "  - { allow: [staff], to: [submit], where: own }\n  - { allow: [manager], to: [view, approve], where: same-tenant }\n",
		extra:  "reset: { method: POST, path: /reset }\nworkflows:\n  - { name: self, record: r1, setup: [submit], step: approve, as: al }\n",
	}, Options{Writes: true})
	x := only(t, r, "workflow:")
	if len(x) != 1 {
		t.Fatalf("got %d workflow tests", len(x))
	}
	return x[0]
}

func TestWorkflowVerdicts(t *testing.T) {
	anyone := func(string) (int, bool) { return 200, true }
	manager := func(who string) (int, bool) {
		if who == "boss" {
			return 200, true
		}
		return 403, false
	}
	for name, c := range map[string]struct {
		submit  int
		approve func(string) (int, bool)
		want    Verdict
	}{
		"self-approval works":             {200, anyone, Violation},
		"refused, and a manager can":      {200, manager, Held},
		"refused for everybody":           {200, func(string) (int, bool) { return 403, false }, Inconclusive},
		"accepted without visible effect": {200, func(string) (int, bool) { return 200, false }, Suspected},
		"setup failed":                    {500, anyone, Inconclusive},
	} {
		if x := flow(t, c.submit, c.approve); x.Verdict != c.want {
			t.Errorf("%s: got %s (%s), want %s", name, x.Verdict, x.Reason, c.want)
		}
	}
}

func TestReachabilityVerdicts(t *testing.T) {
	r := execute(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/login", http.StatusFound)
		case "/closed":
			w.WriteHeader(403)
		case "/failing":
			w.WriteHeader(502)
		case "/exposed":
		default:
			guarded(w, r)
		}
	}, opts{extra: `reachability:
  - { name: redirect, url: "BASE/redirect" }
  - { name: closed, url: "BASE/closed" }
  - { name: failing, url: "BASE/failing" }
  - { name: exposed, url: "BASE/exposed" }
  - { name: typo, url: "http://no-such-host.invalid/" }
`}, Options{})
	want := map[string]Verdict{"redirect": Held, "closed": Held, "failing": Inconclusive, "exposed": Violation, "typo": Inconclusive}
	for _, x := range only(t, r, "segmentation") {
		if x.Operation == "typo" && x.Verdict == Held {
			t.Skip("a proxy on this machine answers for unknown hosts")
		}
		if x.Verdict != want[x.Operation] {
			t.Errorf("%s: got %s (%s), want %s", x.Operation, x.Verdict, x.Reason, want[x.Operation])
		}
	}
}

func TestRateFindingIsKeptNextToPosture(t *testing.T) {
	r := execute(t, open, opts{}, Options{Rate: true, Posture: true})
	for _, f := range r.Posture {
		if f.ID == "RATE-01" {
			return
		}
	}
	t.Error("the rate-limit finding was lost")
}

func TestSigningSecretNeverLeaves(t *testing.T) {
	var signed atomic.Bool
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range r.Header {
			if strings.HasPrefix(k, "X-Tp-Hmac") || strings.Contains(strings.Join(v, ""), "the-signing-secret") {
				t.Errorf("%s was sent to the target", k)
			}
		}
		if r.Header.Get("X-Signature") != "" {
			signed.Store(true)
		}
		guarded(w, r)
	}))
	defer s.Close()
	p := parse(t, s.URL, opts{people: "  - { name: signer, tenant: one, role: staff, auth: { hmac: { secret: the-signing-secret, template: \"{method} {path}\" } } }\n"})
	// The rate probe signs in as the first user, so put the signer there.
	p.Identities = []policy.Identity{p.Identities[2], p.Identities[0], p.Identities[1]}
	if _, err := Execute(context.Background(), p, Options{Rate: true, Bypass: true, Posture: true}); err != nil {
		t.Fatal(err)
	}
	if !signed.Load() {
		t.Error("no request was signed; the test proves nothing")
	}
}

func TestOAuthOnAnotherHostAndRenewal(t *testing.T) {
	var issued atomic.Int32
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issued.Add(1)
		if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.FormValue("client_id") != "c" {
			t.Error("the token request is not a form")
		}
		json.NewEncoder(w).Encode(map[string]string{"access_token": "token-value"})
	}))
	defer idp.Close()
	var seen atomic.Bool
	execute(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer token-value" {
			seen.Store(true)
		}
		time.Sleep(60 * time.Millisecond)
		guarded(w, r)
	}, opts{target: ", concurrency: 4", people: "  - { name: o, tenant: one, role: staff, auth: { oauth2: { token_url: \"" + idp.URL + "/t\", client_id: c, client_secret: s, refresh_seconds: 1 } } }\n"},
		Options{Bypass: true})
	if !seen.Load() {
		t.Error("the token was not used")
	}
	if issued.Load() < 2 {
		t.Errorf("the token was never renewed during a long run (issued %d)", issued.Load())
	}
}

func TestCookieOnlyLogin(t *testing.T) {
	r := execute(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "session-value"})
			return
		}
		if c, err := r.Cookie("sid"); err == nil && c.Value == "session-value" {
			r.Header.Set("A", "al")
		}
		guarded(w, r)
	}, opts{people: "  - { name: cookie, tenant: one, role: viewer, login: { path: /login, body: { u: x } } }\n",
		perms: "  - { allow: [viewer], to: [view], where: same-tenant }\n"}, Options{})
	for _, x := range r.Tests {
		if x.Identity == "cookie" && x.Record == "r1" && x.Verdict != Worked {
			t.Errorf("got %s: %s", x.Verdict, x.Reason)
		}
	}
}

func TestCancelledRunIsAnError(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(time.Millisecond)
		guarded(w, r)
	}))
	defer s.Close()
	for i := 0; i < 25; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(i*200)*time.Microsecond)
		r, err := Execute(ctx, parse(t, s.URL, opts{target: ", concurrency: 4"}), Options{Bypass: true})
		if err == nil && ctx.Err() != nil && r.Finished.IsZero() {
			t.Error("a cancelled run was returned as complete")
		}
		cancel()
	}
}
