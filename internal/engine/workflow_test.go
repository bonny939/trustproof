package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/bonny939/trustproof/internal/policy"
)

// A two-step flow: a staff member submits an invoice, then approves it. The
// submit is theirs to do; the approve must be a manager's. The server enforces
// neither in sequence: once submitted, anyone authenticated can flip approved.
// Single-operation testing of "approve" in isolation may be inconclusive because
// the record is not yet submitted; the workflow drives it into the submitted
// state first, then catches the self-approval.
func TestWorkflowCatchesSelfApproval(t *testing.T) {
	const canary = "MARKER-WF-SELF-APPROVE-01"
	var mu sync.Mutex
	rec := map[string]any{"id": 9001, "tenant": "one", "canary": canary, "status": "draft", "approved": false}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/api/invoices/9001" && r.Method == "GET":
			json.NewEncoder(w).Encode(rec)
		case r.URL.Path == "/api/invoices/9001/submit" && r.Method == "POST":
			rec["status"] = "submitted"
			w.WriteHeader(200)
		case r.URL.Path == "/api/invoices/9001/approve" && r.Method == "POST":
			// VULN: no role check, no separation of duty. Anyone can approve.
			rec["approved"] = true
			w.WriteHeader(200)
		case r.URL.Path == "/reset" && r.Method == "POST":
			rec["status"], rec["approved"] = "draft", false
			w.WriteHeader(200)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	yml := `
version: 1
app: workflow-test
environment: local
authorized_by: test
authorization: local invented data
target:
  base_url: ` + srv.URL + `
  requests_per_second: 2000
reset: { method: POST, path: /reset }
identities:
  - { name: staff, tenant: one, role: staff, headers: { Authorization: "Bearer s" } }
  - { name: boss, tenant: one, role: manager, headers: { Authorization: "Bearer m" } }
records:
  - name: invoice
    type: invoice
    tenant: one
    owner: staff
    canary: ` + canary + `
    fields: { id: "9001" }
operations:
  - { name: view invoice, acts_on: invoice, kind: read, http: { method: GET, path: "/api/invoices/{id}" } }
  - name: submit invoice
    acts_on: invoice
    kind: write
    check: view invoice
    http: { method: POST, path: "/api/invoices/{id}/submit" }
  - name: approve invoice
    acts_on: invoice
    kind: write
    check: view invoice
    http: { method: POST, path: "/api/invoices/{id}/approve" }
permissions:
  - { allow: [staff, manager], to: [view invoice, submit invoice], where: same-tenant }
  - { allow: [manager], to: [approve invoice], where: same-tenant }
workflows:
  - name: staff self-approves their own submission
    record: invoice
    setup: [submit invoice]
    step: approve invoice
    as: staff
    expect: refuse
`
	p, err := policy.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	run, err := Execute(context.Background(), p, Options{Writes: true, NoConfirm: true})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tt := range run.Tests {
		if tt.Technique == "workflow:staff self-approves their own submission" {
			found = true
			if tt.Verdict != Violation {
				t.Errorf("self-approval workflow should be a violation, got %s: %s", tt.Verdict, tt.Reason)
			}
		}
	}
	if !found {
		t.Fatal("the workflow produced no test")
	}
}
