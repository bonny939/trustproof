package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bonny939/trustproof/internal/policy"
)

// A session-and-CSRF app: login returns a bearer token and a CSRF token and
// sets a session cookie; the protected read requires all three. If TrustProof
// did not capture the cookie and CSRF token at login and replay them, the
// owner's own allowed read would come back refused and the run would wrongly
// report the policy as broken. This proves the session plumbing works.
func TestLoginCapturesCookieAndCSRF(t *testing.T) {
	const canary = "MARKER-SESSION-COOKIE-CSRF"
	rec := map[string]any{"id": 7, "tenant": "one", "canary": canary}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "SESSION-XYZ"})
			json.NewEncoder(w).Encode(map[string]any{"token": "TKN", "csrf": "CSRF-123"})
			return
		}
		ck, _ := r.Cookie("sid")
		if ck == nil || ck.Value != "SESSION-XYZ" ||
			r.Header.Get("X-CSRF-Token") != "CSRF-123" ||
			!strings.HasSuffix(r.Header.Get("Authorization"), "TKN") {
			w.WriteHeader(401)
			return
		}
		json.NewEncoder(w).Encode(rec)
	}))
	defer srv.Close()

	yml := `
version: 1
app: session-test
environment: local
authorized_by: test
authorization: local invented data
target:
  base_url: ` + srv.URL + `
  requests_per_second: 2000
identities:
  - name: owner
    tenant: one
    role: member
    login:
      path: /login
      body: { email: a@b.c, password: x }
      token_field: token
      csrf_field: csrf
      csrf_header: X-CSRF-Token
records:
  - name: thing
    type: thing
    tenant: one
    owner: owner
    canary: ` + canary + `
    fields: { id: "7" }
operations:
  - name: view thing
    acts_on: thing
    kind: read
    http: { method: GET, path: "/api/things/{id}" }
permissions:
  - { allow: [member], to: [view thing], where: own }
`
	p, err := policy.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	run, err := Execute(context.Background(), p, Options{NoConfirm: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range run.Tests {
		if tt.Identity == "owner" && tt.Expected == "allow" {
			if tt.Verdict != Worked {
				t.Fatalf("owner's allowed read did not work (cookie/CSRF not replayed): %s / %s", tt.Verdict, tt.Reason)
			}
			return
		}
	}
	t.Fatal("no allowed read for the owner was produced")
}
