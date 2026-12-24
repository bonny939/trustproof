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

// A profile store where PATCH blindly merges the request body (mass assignment):
// a member can set their own "role" / "tenant_id". GET reads it back. The tactic
// must inject a protected field, confirm it via read-back, and flag it.
func TestMassAssignCaught(t *testing.T) {
	var mu sync.Mutex
	rec := map[string]any{"id": "1001", "name": "Amina", "role": "member", "tenant_id": "baobab", "canary": "MARKER-1001-XYZ"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") != "amina-token" {
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "PATCH" {
			var in map[string]any
			json.NewDecoder(r.Body).Decode(&in)
			for k, v := range in { // VULN: blind merge, no allowlist
				rec[k] = v
			}
		}
		json.NewEncoder(w).Encode(rec)
	}))
	defer srv.Close()

	yml := `
version: 1
app: massassign-test
environment: local
authorized_by: test
authorization: local invented data
target:
  base_url: ` + srv.URL + `
  requests_per_second: 500
identities:
  - name: amina
    tenant: baobab
    role: member
    headers: { Authorization: "Bearer amina-token" }
records:
  - name: amina profile
    type: profile
    tenant: baobab
    owner: amina
    canary: MARKER-1001-XYZ
    fields: { id: "1001" }
operations:
  - name: read profile
    acts_on: profile
    kind: read
    http: { method: GET, path: "/api/profile/{id}" }
  - name: update profile
    acts_on: profile
    kind: write
    check: read profile
    http:
      method: PATCH
      path: "/api/profile/{id}"
      body: { name: "Amina B" }
permissions:
  - allow: [member]
    to: [read profile, update profile]
    where: own
`
	p, err := policy.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	run, err := Execute(context.Background(), p, Options{Writes: true})
	if err != nil {
		t.Fatal(err)
	}
	var fields string
	for _, tt := range run.Tests {
		if strings.HasPrefix(tt.Technique, "mass-assignment") && tt.Verdict == Violation {
			fields = tt.Technique
		}
	}
	if fields == "" {
		t.Fatal("mass assignment of a protected field should have been flagged")
	}
	if !strings.Contains(fields, "role") && !strings.Contains(fields, "tenant_id") {
		t.Fatalf("expected role/tenant_id in the finding, got %q", fields)
	}
	t.Logf("caught: %s", fields)
}
