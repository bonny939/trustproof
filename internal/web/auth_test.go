package web

import "testing"

func TestPasswordHashRoundTrip(t *testing.T) {
	h := HashPassword("correct horse battery")
	if !CheckPassword("correct horse battery", h) {
		t.Fatal("correct password rejected")
	}
	if CheckPassword("wrong", h) {
		t.Fatal("wrong password accepted")
	}
	if h == HashPassword("correct horse battery") {
		t.Fatal("two hashes of the same password are identical (salt not random)")
	}
	if CheckPassword("x", "not-a-hash") || CheckPassword("x", "pbkdf2$sha256$bad$bad$bad") {
		t.Fatal("malformed stored hash accepted")
	}
}

// Cross-check our PBKDF2 against a known RFC-style vector length and determinism.
func TestPBKDF2Deterministic(t *testing.T) {
	a := pbkdf2([]byte("pw"), []byte("salt"), 1000, 32)
	b := pbkdf2([]byte("pw"), []byte("salt"), 1000, 32)
	if len(a) != 32 || string(a) != string(b) {
		t.Fatal("pbkdf2 not deterministic or wrong length")
	}
	if string(pbkdf2([]byte("pw"), []byte("salt2"), 1000, 32)) == string(a) {
		t.Fatal("different salt gave same key")
	}
}
