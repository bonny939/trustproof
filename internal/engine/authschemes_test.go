package engine

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bonny939/trustproof/internal/policy"
)

func ownerReadWorked(t *testing.T, run *Run) {
	t.Helper()
	for _, tt := range run.Tests {
		if tt.Identity == "owner" && tt.Expected == "allow" {
			if tt.Verdict != Worked {
				t.Fatalf("owner's allowed read did not work: %s / %s", tt.Verdict, tt.Reason)
			}
			return
		}
	}
	t.Fatal("no allowed read for owner was produced")
}

// OAuth2 client-credentials: the owner authenticates by fetching a token, and
// the protected read requires that exact bearer. If TrustProof did not run the
// token flow, the owner's own read would be refused and the policy wrongly
// reported broken.
func TestOAuth2ClientCredentials(t *testing.T) {
	const canary = "CANARY-OAUTH-OWNER-01"
	rec := map[string]any{"id": 5, "note": canary}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth/token" {
			json.NewEncoder(w).Encode(map[string]any{"access_token": "GOOD-TOKEN", "token_type": "bearer"})
			return
		}
		if r.Header.Get("Authorization") == "Bearer GOOD-TOKEN" {
			json.NewEncoder(w).Encode(rec)
			return
		}
		w.WriteHeader(401)
	}))
	defer srv.Close()

	yml := `
version: 1
app: oauth-test
environment: local
authorized_by: test
authorization: local invented data
target: { base_url: ` + srv.URL + `, requests_per_second: 3000 }
identities:
  - name: owner
    tenant: one
    role: staff
    auth:
      oauth2:
        token_url: ` + srv.URL + `/oauth/token
        client_id: cid
        client_secret: csecret
        grant: client_credentials
records:
  - { name: r1, type: inv, tenant: one, owner: owner, canary: ` + canary + `, fields: { id: "5" } }
operations:
  - { name: view, acts_on: inv, kind: read, http: { method: GET, path: "/api/inv/{id}" } }
permissions:
  - { allow: [staff], to: [view], where: own }
`
	p, err := policy.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	run, err := Execute(context.Background(), p, Options{NoConfirm: true})
	if err != nil {
		t.Fatal(err)
	}
	ownerReadWorked(t, run)
}

// HMAC request signing: the endpoint recomputes the signature over method, path
// and body and rejects anything unsigned. The owner's read works only if
// TrustProof signed the request.
func TestHMACSigning(t *testing.T) {
	const canary = "CANARY-HMAC-OWNER-01"
	const secret = "shhh-secret"
	rec := map[string]any{"id": 9, "note": canary}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		signing := strings.ToUpper(r.Method) + "\n" + r.URL.RequestURI() + "\n" + string(b)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(signing))
		want := hex.EncodeToString(mac.Sum(nil))
		if r.Header.Get("X-Signature") != want {
			w.WriteHeader(401)
			return
		}
		json.NewEncoder(w).Encode(rec)
	}))
	defer srv.Close()

	yml := `
version: 1
app: hmac-test
environment: local
authorized_by: test
authorization: local invented data
target: { base_url: ` + srv.URL + `, requests_per_second: 3000 }
identities:
  - name: owner
    tenant: one
    role: staff
    auth:
      hmac: { secret: ` + secret + `, header: X-Signature, algo: sha256 }
records:
  - { name: r1, type: inv, tenant: one, owner: owner, canary: ` + canary + `, fields: { id: "9" } }
operations:
  - { name: view, acts_on: inv, kind: read, http: { method: GET, path: "/api/inv/{id}" } }
permissions:
  - { allow: [staff], to: [view], where: own }
`
	p, err := policy.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	run, err := Execute(context.Background(), p, Options{NoConfirm: true})
	if err != nil {
		t.Fatal(err)
	}
	ownerReadWorked(t, run)
}
