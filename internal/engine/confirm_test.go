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

// A server that leaks the victim's record to an unauthorized caller exactly
// once, then refuses. The first read records a violation; the confirm pass
// re-runs it, cannot reproduce the leak, and downgrades it to Suspected instead
// of shipping a false positive. This is the behaviour that lets a customer
// trust a red result.
func TestConfirmDowngradesFlakyLeak(t *testing.T) {
	const canary = "MARKER-FLAKY-ONCE-ONLY"
	rec := map[string]any{"id": 5001, "tenant": "savanna", "canary": canary}
	var mu sync.Mutex
	attackerHits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if tok == "owner-token" { // control: always allowed
			json.NewEncoder(w).Encode(rec)
			return
		}
		if r.URL.Path == "/" {
			return // the check that the target answers at all
		}
		mu.Lock()
		attackerHits++
		first := attackerHits == 1
		mu.Unlock()
		if first { // flaky leak: leaks once, then behaves
			json.NewEncoder(w).Encode(rec)
			return
		}
		w.WriteHeader(403)
	}))
	defer srv.Close()

	yml := `
version: 1
app: confirm-test
environment: local
authorized_by: test
authorization: local invented data
target:
  base_url: ` + srv.URL + `
  requests_per_second: 500
identities:
  - name: attacker
    tenant: baobab
    role: manager
    headers: { Authorization: "Bearer attacker-token" }
  - name: owner
    tenant: savanna
    role: manager
    headers: { Authorization: "Bearer owner-token" }
records:
  - name: savanna invoice
    type: invoice
    tenant: savanna
    owner: owner
    canary: ` + canary + `
    fields: { id: "5001" }
operations:
  - name: view invoice
    acts_on: invoice
    kind: read
    http: { method: GET, path: "/api/invoices/{id}" }
permissions:
  - allow: [manager]
    to: [view invoice]
    where: own
`
	p, err := policy.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	run, err := Execute(context.Background(), p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var violation, suspected int
	for _, tt := range run.Tests {
		if tt.Identity != "attacker" {
			continue
		}
		switch tt.Verdict {
		case Violation:
			violation++
		case Suspected:
			suspected++
		}
	}
	if violation != 0 {
		t.Errorf("a non-reproducing leak was reported as a confirmed violation")
	}
	if suspected == 0 {
		t.Errorf("the flaky leak was dropped entirely instead of being flagged for review")
	}

	// With the confirm pass off, the same one-off leak is reported as a
	// violation: proof the downgrade is doing the work.
	attackerHits = 0
	run2, err := Execute(context.Background(), p, Options{NoConfirm: true})
	if err != nil {
		t.Fatal(err)
	}
	got := false
	for _, tt := range run2.Tests {
		if tt.Identity == "attacker" && tt.Verdict == Violation {
			got = true
		}
	}
	if !got {
		t.Errorf("expected the raw run to report the one-off leak as a violation")
	}
}
