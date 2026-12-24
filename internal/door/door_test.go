package door

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bonny939/trustproof/internal/policy"
)

func TestGuardrails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()
	p := &policy.Policy{Target: policy.Target{BaseURL: srv.URL, RequestsPerSecond: 1000, TimeoutSeconds: 5, MaxRequests: 2}}
	c := New(p)

	// Off-host requests are refused before they are sent.
	if _, err := c.Raw(context.Background(), "GET", "/ok", nil, nil, nil); err != nil {
		t.Fatalf("on-host request errored: %v", err)
	}
	rep, _ := c.send(context.Background(), "GET", "http://evil.example.net/x", nil, nil)
	if rep != nil {
		t.Errorf("expected an off-host request to be refused")
	}

	// The request ceiling aborts once it is reached. One request is already
	// spent above; the ceiling is 2, so the next is allowed and the one after
	// is refused.
	c.Raw(context.Background(), "GET", "/a", nil, nil, nil)
	r := mustRaw(t, c)
	if r.Outcome != Unclear || !strings.Contains(r.Why, "ceiling") {
		t.Errorf("expected the request ceiling to abort, got %q (%s)", r.Outcome, r.Why)
	}
}

func mustRaw(t *testing.T, c *Client) *Reply {
	t.Helper()
	r, err := c.Raw(context.Background(), "GET", "/b", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
