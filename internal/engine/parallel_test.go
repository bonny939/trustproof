package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bonny939/trustproof/internal/policy"
)

// A broken multi-tenant API: any authenticated caller can read any invoice by
// id. Run the same scan sequentially and with concurrency 8 (under -race) and
// the set of findings must be identical. Concurrency is a speed-up, never a
// change in result.
func TestConcurrencyMatchesSequential(t *testing.T) {
	recs := map[string]map[string]any{
		"1001": {"id": 1001, "tenant": "baobab", "canary": "MARK-BAOBAB-0001"},
		"2001": {"id": 2001, "tenant": "savanna", "canary": "MARK-SAVANNA-2001"},
		"3001": {"id": 3001, "tenant": "miti", "canary": "MARK-MITI-0003001"},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(401)
			return
		}
		id := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
		if rec, ok := recs[id]; ok { // VULN: no ownership check at all
			json.NewEncoder(w).Encode(rec)
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()

	build := func(conc int) *policy.Policy {
		yml := fmt.Sprintf(`
version: 1
app: conc-test
environment: local
authorized_by: test
authorization: local invented data
target:
  base_url: %s
  requests_per_second: 2000
  concurrency: %d
identities:
  - { name: amina, tenant: baobab, role: member, headers: { Authorization: "Bearer a" } }
  - { name: brian, tenant: savanna, role: member, headers: { Authorization: "Bearer b" } }
  - { name: chebet, tenant: miti, role: member, headers: { Authorization: "Bearer c" } }
records:
  - { name: baobab inv, type: invoice, tenant: baobab, owner: amina, canary: MARK-BAOBAB-0001, fields: { id: "1001" } }
  - { name: savanna inv, type: invoice, tenant: savanna, owner: brian, canary: MARK-SAVANNA-2001, fields: { id: "2001" } }
  - { name: miti inv, type: invoice, tenant: miti, owner: chebet, canary: MARK-MITI-0003001, fields: { id: "3001" } }
operations:
  - name: view invoice
    acts_on: invoice
    kind: read
    http: { method: GET, path: "/api/invoices/{id}" }
permissions:
  - { allow: [member], to: [view invoice], where: own }
`, srv.URL, conc)
		p, err := policy.Parse([]byte(yml))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	violations := func(conc int) map[string]bool {
		run, err := Execute(context.Background(), build(conc), Options{NoConfirm: true})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, tt := range run.Tests {
			if tt.Verdict == Violation {
				out[tt.Identity+"|"+tt.Record+"|"+tt.Door] = true
			}
		}
		return out
	}

	seq := violations(1)
	conc := violations(8)
	if len(seq) == 0 {
		t.Fatal("the broken API produced no findings; test is not exercising anything")
	}
	if fmt.Sprint(seq) != fmt.Sprint(conc) {
		t.Errorf("concurrency changed the findings:\n sequential %v\n concurrent %v", seq, conc)
	}
}
