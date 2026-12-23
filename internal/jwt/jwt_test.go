package jwt

import "testing"

const sample = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbWluYSIsInJvbGUiOiJtZW1iZXIifQ.c2lnbmF0dXJlX2hlcmU"

func TestParseAndForge(t *testing.T) {
	if !IsJWT(sample) {
		t.Fatal("sample should parse as JWT")
	}
	_, p, _, _ := Parse(sample)
	if p["role"] != "member" {
		t.Fatalf("role claim: %v", p["role"])
	}
	none := AlgNone(sample, "none")
	h, _, sig, ok := Parse(none)
	if !ok || h["alg"] != "none" || sig != "" {
		t.Fatalf("alg:none malformed: %q", none)
	}
	tam := Tampered(sample, map[string]any{"role": "admin"})
	_, tp, _, _ := Parse(tam)
	if tp["role"] != "admin" {
		t.Fatal("tampered claim not applied")
	}
	if Stripped(sample) == sample || Corrupted(sample) == sample {
		t.Fatal("stripped/corrupted should differ from original")
	}
	if c, ok := HasPrivilegeClaim(p); !ok || c != "role" {
		t.Fatalf("privilege claim detection: %q %v", c, ok)
	}
	if IsJWT("not.a.jwt") || IsJWT("opaque-sanctum-token") {
		t.Fatal("non-JWT should not parse")
	}
}
