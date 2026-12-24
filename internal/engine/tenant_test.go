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

// A server that correctly refuses a direct cross-tenant GET (it scopes by the
// session for the plain request) but trusts the X-Tenant-ID header: name the
// victim's tenant in that header and it hands the record over. This is CWE-639,
// the tenant-isolation failure the tenant-key tactic exists to catch. A tool
// that tests one identity at a time never sees it: the request is authenticated
// and the response is a normal 200.
func TestTenantKeySpoofCaught(t *testing.T) {
	const canary = "MARKER-SAVANNA-TENANTKEY"
	rec := map[string]any{"id": 2001, "tenant": "savanna", "canary": canary}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		hdr := r.Header.Get("X-Tenant-ID")
		switch {
		case tok == "chebet-token": // control: the owner, in the savanna tenant
			json.NewEncoder(w).Encode(rec)
		case hdr == "savanna": // VULN: trusts the client-supplied tenant key
			json.NewEncoder(w).Encode(rec)
		default:
			w.WriteHeader(403) // direct cross-tenant GET is correctly refused
		}
	}))
	defer srv.Close()

	yml := `
version: 1
app: tenant-key-test
environment: local
authorized_by: test
authorization: local invented data
target:
  base_url: ` + srv.URL + `
  requests_per_second: 500
  tenant_key: X-Tenant-ID
  tenant_key_in: header
identities:
  - name: amina
    tenant: baobab
    tenant_id: baobab
    role: manager
    headers: { Authorization: "Bearer amina-token" }
  - name: chebet
    tenant: savanna
    tenant_id: savanna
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
	var directHeld, spoofed bool
	for _, tt := range run.Tests {
		if tt.Identity != "amina" {
			continue
		}
		if tt.Technique == "" && tt.Verdict == Held {
			directHeld = true
		}
		if strings.HasPrefix(tt.Technique, "tenant-key-spoof") && tt.Verdict == Violation {
			spoofed = true
		}
	}
	if !directHeld {
		t.Fatal("the direct cross-tenant GET should have held (session scoping works)")
	}
	if !spoofed {
		t.Fatal("the tenant-key spoof should have defeated it (CWE-639) but was not flagged")
	}
}
