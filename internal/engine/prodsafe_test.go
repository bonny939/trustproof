package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/bonny939/trustproof/internal/policy"
)

// On a read-only production run the bypass battery must never send a mutating
// verb. The server records every method it sees; after the run, only read verbs
// may be present.
func TestProductionRunStaysReadOnly(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	rec := map[string]any{"id": 1001, "tenant": "one", "note": "CANARY-ONE-PROD-SAFE"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		if r.Header.Get("Authorization") == "Bearer owner" && r.Method == "GET" {
			json.NewEncoder(w).Encode(rec) // control: owner can read
			return
		}
		w.WriteHeader(403) // everyone else is refused (so the bypass battery fires)
	}))
	defer srv.Close()

	yml := `
version: 1
app: prod-safe
environment: production
authorized_by: me
authorization: written permission on file
target:
  base_url: ` + srv.URL + `
  requests_per_second: 5000
identities:
  - { name: owner, tenant: one, role: staff, headers: { Authorization: "Bearer owner" } }
  - { name: outsider, tenant: two, role: staff, headers: { Authorization: "Bearer outsider" } }
records:
  - { name: r1, type: inv, tenant: one, owner: owner, canary: CANARY-ONE-PROD-SAFE, fields: { id: "1001" } }
operations:
  - { name: view, acts_on: inv, kind: read, http: { method: GET, path: "/api/inv/{id}" } }
permissions:
  - { allow: [staff], to: [view], where: own }
`
	p, err := policy.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), p, Options{Production: true, Bypass: true}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, m := range methods {
		switch strings.ToUpper(m) {
		case "GET", "HEAD", "OPTIONS":
		default:
			t.Fatalf("a %s request was sent to a read-only production target", m)
		}
	}
	if len(methods) == 0 {
		t.Fatal("no requests were sent; the test is not exercising the engine")
	}
}
