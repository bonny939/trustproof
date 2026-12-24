package bypass

import (
	"strings"
	"testing"

	"github.com/bonny939/trustproof/internal/policy"
)

func TestVariantsCoverKnownVectors(t *testing.T) {
	op := policy.Operation{Name: "view", Kind: "read", HTTP: &policy.HTTPCall{Method: "GET", Path: "/api/invoices/{id}"}}
	rec := &policy.Record{Name: "inv", Canary: "X", Fields: map[string]policy.Str{"id": "2001"}}
	got := Variants(op, rec, "1001")
	want := []string{"method-flip:PUT", "method-flip:DELETE", "extension:.json", "trailing-slash", "param-pollution", "param-array-wrap", "wildcard-id:*", "type-juggle", "path-traversal", "url-override:X-Original-URL"}
	have := map[string]bool{}
	for _, a := range got {
		have[a.Technique] = true
		if !strings.Contains(a.Path, "invoices") {
			t.Errorf("attempt %s has odd path %q", a.Technique, a.Path)
		}
	}
	for _, w := range want {
		if !have[w] {
			t.Errorf("missing technique %q", w)
		}
	}
	// Without an owned id, traversal and override must not appear.
	none := Variants(op, rec, "")
	for _, a := range none {
		if strings.HasPrefix(a.Technique, "path-traversal") || strings.HasPrefix(a.Technique, "url-override") {
			t.Errorf("tier-B technique %q should not appear without an owned id", a.Technique)
		}
	}
}

func TestIDInVersionedPath(t *testing.T) {
	if got := replaceLast("/api/v1/invoices/1", "1", "*"); got != "/api/v1/invoices/*" {
		t.Errorf("got %s", got)
	}
}
