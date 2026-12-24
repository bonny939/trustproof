package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/bonny939/trustproof/internal/policy"
)

func ratePolicy(url string) *policy.Policy {
	p, _ := policy.Parse([]byte(`
version: 1
app: rate-test
environment: local
authorized_by: test
authorization: local
target: { base_url: ` + url + `, requests_per_second: 1000 }
identities:
  - { name: a, tenant: t, role: r, headers: { Authorization: "Bearer tok" } }
records:
  - { name: rec, type: thing, tenant: t, owner: a, canary: CANARY-RATE-1, fields: { id: "1" } }
operations:
  - { name: read thing, acts_on: thing, kind: read, http: { method: GET, path: "/api/thing/{id}" } }
permissions:
  - { allow: [r], to: [read thing], where: own }
`))
	return p
}

func TestRateLimitMissing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	p := ratePolicy(srv.URL)
	run, err := Execute(context.Background(), p, Options{Rate: true, RatePath: "/api/thing/1"})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, f := range run.Posture {
		if f.ID == "RATE-01" && f.Severity == "low" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected a 'no rate limiting' finding")
	}
}

func TestRateLimitPresent(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) > 10 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(429)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	p := ratePolicy(srv.URL)
	run, err := Execute(context.Background(), p, Options{Rate: true, RatePath: "/api/thing/1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range run.Posture {
		if f.ID == "RATE-01" && f.Severity == "low" {
			t.Fatal("rate limiting is present; should not flag a finding")
		}
	}
}
