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

// A Connect/gRPC-JSON service that lets any caller fetch any invoice by id.
// TrustProof should test it through the grpc door and find the cross-tenant
// read, exactly as it would for REST.
func TestGRPCDoorFindsBOLA(t *testing.T) {
	recs := map[string]map[string]any{
		"1001": {"id": 1001, "note": "CANARY-GRPC-ONE-1001"},
		"2002": {"id": 2002, "note": "CANARY-GRPC-TWO-2002"},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(401)
			return
		}
		var msg struct {
			ID string `json:"id"`
		}
		json.NewDecoder(r.Body).Decode(&msg)
		if rec, ok := recs[msg.ID]; ok { // VULN: no ownership check
			json.NewEncoder(w).Encode(rec)
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()

	yml := `
version: 1
app: grpc-test
environment: local
authorized_by: test
authorization: local invented data
target: { base_url: ` + srv.URL + `, requests_per_second: 3000 }
identities:
  - { name: al, tenant: one, role: staff, headers: { Authorization: "Bearer al" } }
  - { name: bo, tenant: two, role: staff, headers: { Authorization: "Bearer bo" } }
records:
  - { name: r1, type: inv, tenant: one, owner: al, canary: CANARY-GRPC-ONE-1001, fields: { id: "1001" } }
  - { name: r2, type: inv, tenant: two, owner: bo, canary: CANARY-GRPC-TWO-2002, fields: { id: "2002" } }
operations:
  - name: get invoice
    acts_on: inv
    kind: read
    grpc: { service: billing.Invoices, method: Get, message: { id: "{id}" } }
permissions:
  - { allow: [staff], to: [get invoice], where: own }
`
	p, err := policy.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	run, err := Execute(context.Background(), p, Options{NoConfirm: true})
	if err != nil {
		t.Fatal(err)
	}
	v := 0
	for _, tt := range run.Tests {
		if tt.Door == "grpc" && tt.Verdict == Violation {
			v++
		}
	}
	if v == 0 {
		t.Fatal("the grpc door found no cross-tenant read on a broken service")
	}
}

// A service segmented so that only an internal caller should reach /admin/metrics.
// The policy declares that the anonymous visitor must not reach it; the server
// serves it to everyone, so it is a segmentation finding.
func TestReachabilityFindsExposedEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/admin") {
			w.WriteHeader(200) // VULN: internal endpoint exposed to anyone
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()

	yml := `
version: 1
app: reach-test
environment: local
authorized_by: test
authorization: local invented data
target: { base_url: ` + srv.URL + `, requests_per_second: 3000 }
identities:
  - { name: al, tenant: one, role: staff, headers: { Authorization: "Bearer al" } }
records:
  - { name: r1, type: inv, tenant: one, owner: al, canary: CANARY-REACH-0001, fields: { id: "1" } }
operations:
  - { name: view, acts_on: inv, kind: read, http: { method: GET, path: "/api/inv/{id}" } }
permissions:
  - { allow: [staff], to: [view], where: own }
reachability:
  - { name: admin metrics not public, from: anonymous, url: ` + srv.URL + `/admin/metrics, expect: refuse }
  - { name: missing path stays closed, from: anonymous, url: ` + srv.URL + `/nope, expect: refuse }
`
	p, err := policy.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	run, err := Execute(context.Background(), p, Options{NoConfirm: true})
	if err != nil {
		t.Fatal(err)
	}
	var breach, held int
	for _, tt := range run.Tests {
		if tt.Technique != "segmentation" {
			continue
		}
		if tt.Verdict == Violation {
			breach++
		}
		if tt.Verdict == Held {
			held++
		}
	}
	if breach != 1 {
		t.Errorf("expected exactly one segmentation breach (the exposed /admin), got %d", breach)
	}
	if held != 1 {
		t.Errorf("expected the missing path to be held closed, got held=%d", held)
	}
}
