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

// A server that enforces the GET guard correctly but leaks the record through
// an unguarded handler reachable with a .json extension, and through a
// non-GET verb. The front door holds; the lock can still be picked.
func TestBypassBatteryCatchesMethodAndExtension(t *testing.T) {
	const canary = "MARKER-LEAK-9Q"
	rec := map[string]any{"id": 2001, "tenant": "savanna", "canary": canary}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		owner := tok == "chebet-token" // the record's owner
		switch {
		case strings.HasSuffix(r.URL.Path, ".json"):
			json.NewEncoder(w).Encode(rec) // unguarded static-style handler: leaks to anyone
		case r.Method != http.MethodGet:
			json.NewEncoder(w).Encode(rec) // only GET is guarded
		case r.Method == http.MethodGet && owner:
			json.NewEncoder(w).Encode(rec) // control: owner allowed
		default:
			w.WriteHeader(403) // guard holds for the direct GET as the attacker
		}
	}))
	defer srv.Close()

	yml := `
version: 1
app: bypass-test
environment: local
authorized_by: test
authorization: local invented data
target:
  base_url: ` + srv.URL + `
  requests_per_second: 500
identities:
  - name: amina
    tenant: baobab
    role: manager
    headers: { Authorization: "Bearer amina-token" }
  - name: chebet
    tenant: savanna
    role: manager
    headers: { Authorization: "Bearer chebet-token" }
records:
  - name: savanna invoice
    type: invoice
    tenant: savanna
    owner: chebet
    canary: ` + canary + `
    fields: { id: 2001 }
operations:
  - name: view invoice
    acts_on: invoice
    kind: read
    http: { method: GET, path: "/api/invoices/{id}" }
permissions:
  - allow: [manager]
    to: [view invoice]
    where: same-tenant
`
	p, err := policy.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	run, err := Execute(context.Background(), p, Options{Bypass: true})
	if err != nil {
		t.Fatal(err)
	}
	// Direct GET as amina must have held.
	var held, bypassed []string
	for _, tt := range run.Tests {
		if tt.Identity != "amina" {
			continue
		}
		if tt.Verdict == Held {
			held = append(held, tt.Technique)
		}
		if tt.Verdict == Violation && tt.Technique != "" {
			bypassed = append(bypassed, tt.Technique)
		}
	}
	if len(held) == 0 {
		t.Fatal("expected the direct GET to hold for amina")
	}
	if len(bypassed) == 0 {
		t.Fatal("expected at least one bypass technique to defeat the control")
	}
	t.Logf("bypasses found: %v", bypassed)
}
