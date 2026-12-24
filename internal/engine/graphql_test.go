package engine

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bonny939/trustproof/internal/policy"
)

// A GraphQL endpoint that returns the invoice for any authenticated caller,
// ignoring tenant (BOLA via GraphQL). A refusal would be {"data":null,
// "errors":[...]}. The engine must flag the cross-tenant canary leak and prove
// the control (the owner gets the same data legitimately).
func TestGraphQLBOLACaught(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		w.Header().Set("Content-Type", "application/json")
		if tok == "" {
			json.NewEncoder(w).Encode(map[string]any{"data": nil, "errors": []map[string]any{{"message": "unauthenticated"}}})
			return
		}
		b, _ := io.ReadAll(r.Body)
		var q map[string]any
		json.Unmarshal(b, &q)
		// VULN: any authenticated caller gets invoice 2001 (savanna) — no tenant check
		if strings.Contains(string(b), "2001") {
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"invoice": map[string]any{"id": "2001", "canary": "MARKER-SAVANNA-GQL"}}})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"invoice": nil}})
	}))
	defer srv.Close()

	yml := `
version: 1
app: graphql-test
environment: local
authorized_by: test
authorization: local invented data
target:
  base_url: ` + srv.URL + `
  graphql_url: ` + srv.URL + `/graphql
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
    canary: MARKER-SAVANNA-GQL
    fields: { id: "2001" }
operations:
  - name: view invoice
    acts_on: invoice
    kind: read
    graphql:
      query: "query($id: ID!){ invoice(id:$id){ id canary } }"
      variables: { id: "{id}" }
permissions:
  - allow: [manager]
    to: [view invoice]
    where: same-tenant
`
	p, err := policy.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	run, err := Execute(context.Background(), p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var leak, control bool
	for _, tt := range run.Tests {
		if tt.Door != "graphql" {
			continue
		}
		if tt.Identity == "amina" && tt.Verdict == Violation {
			leak = true
		}
		if tt.Identity == "chebet" && tt.Verdict == Worked {
			control = true
		}
	}
	if !control {
		t.Fatal("the owner (chebet) should have been proven able to read it (control)")
	}
	if !leak {
		t.Fatal("cross-tenant GraphQL read by amina should have been flagged")
	}
}
