package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bonny939/trustproof/internal/policy"
)

func mkJWT(alg, sub, role, sig string) string {
	enc := func(m map[string]any) string { b, _ := json.Marshal(m); return base64.RawURLEncoding.EncodeToString(b) }
	return enc(map[string]any{"alg": alg, "typ": "JWT"}) + "." + enc(map[string]any{"sub": sub, "role": role}) + "." + sig
}

// A server that only checks alg != "none" is NOT enough: it decodes the claims
// and trusts them. It rejects a corrupted signature (len check) but accepts an
// alg:none token. That is the classic broken-JWT-verification flaw.
func TestJWTAlgNoneCaught(t *testing.T) {
	realTok := mkJWT("HS256", "amina", "member", "cmVhbHNpZw")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if a == "" {
			w.WriteHeader(401)
			return
		}
		parts := strings.Split(a, ".")
		if len(parts) != 3 {
			w.WriteHeader(401)
			return
		}
		// VULN: accept if it decodes, and accept alg:none; reject only short/garbage sigs
		hb, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err != nil {
			w.WriteHeader(401)
			return
		}
		var h map[string]any
		json.Unmarshal(hb, &h)
		if h["alg"] == "none" {
			json.NewEncoder(w).Encode(map[string]any{"id": "1001", "canary": "MARKER-OK-123"})
			return
		}
		// pretend to "verify" HS256 by requiring the exact real signature
		if parts[2] == "cmVhbHNpZw" {
			json.NewEncoder(w).Encode(map[string]any{"id": "1001", "canary": "MARKER-OK-123"})
			return
		}
		w.WriteHeader(401)
	}))
	defer srv.Close()

	yml := `
version: 1
app: jwt-test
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
    headers: { Authorization: "Bearer ` + realTok + `" }
records:
  - name: amina record
    type: thing
    tenant: baobab
    owner: amina
    canary: MARKER-OK-123
    fields: { id: "1001" }
operations:
  - name: read thing
    acts_on: thing
    kind: read
    http: { method: GET, path: "/api/thing/{id}" }
permissions:
  - allow: [member]
    to: [read thing]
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
	var found string
	for _, tt := range run.Tests {
		if strings.HasPrefix(tt.Technique, "jwt:") && tt.Verdict == Violation {
			found = tt.Technique
		}
	}
	if found == "" {
		t.Fatal("alg:none acceptance should have been flagged")
	}
	t.Logf("caught: %s", found)
}
