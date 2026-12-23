// Package jwt reads and rewrites JSON Web Tokens for authorization testing. It
// is stdlib-only and does no cryptography: it exists to forge the tokens a
// correctly configured server must reject (alg:none, a stripped signature, a
// tampered claim), so TrustProof can prove whether the server actually verifies
// them. It never signs anything.
package jwt

import (
	"encoding/base64"
	"encoding/json"
	"strings"
)

// IsJWT reports whether s looks like a JWT: three dot-separated parts whose
// first two base64url-decode to JSON objects with a typical header.
func IsJWT(s string) bool {
	h, _, _, ok := Parse(s)
	if !ok {
		return false
	}
	_, hasAlg := h["alg"]
	return hasAlg
}

// Parse splits a token into its header and payload objects and raw signature.
func Parse(s string) (header, payload map[string]any, sig string, ok bool) {
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) != 3 {
		return nil, nil, "", false
	}
	header = decodeObj(parts[0])
	payload = decodeObj(parts[1])
	if header == nil || payload == nil {
		return nil, nil, "", false
	}
	return header, payload, parts[2], true
}

func decodeObj(seg string) map[string]any {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		if b, err = base64.StdEncoding.DecodeString(seg); err != nil {
			return nil
		}
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	return m
}

func encodeObj(m map[string]any) string {
	b, _ := json.Marshal(m)
	return base64.RawURLEncoding.EncodeToString(b)
}

// AlgNone rebuilds the token with alg set to none and an empty signature, the
// claims unchanged. A server that accepts it is not verifying signatures.
func AlgNone(s string, algCase string) string {
	_, payload, _, ok := Parse(s)
	if !ok {
		return ""
	}
	if algCase == "" {
		algCase = "none"
	}
	h := map[string]any{"alg": algCase, "typ": "JWT"}
	return encodeObj(h) + "." + encodeObj(payload) + "."
}

// Stripped keeps the original header and claims but removes the signature.
func Stripped(s string) string {
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) != 3 {
		return ""
	}
	return parts[0] + "." + parts[1] + "."
}

// Tampered edits claims and keeps the ORIGINAL signature. A server that honors
// the new claims is not verifying the signature over the payload.
func Tampered(s string, edits map[string]any) string {
	_, payload, sig, ok := Parse(s)
	if !ok {
		return ""
	}
	np := map[string]any{}
	for k, v := range payload {
		np[k] = v
	}
	for k, v := range edits {
		np[k] = v
	}
	parts := strings.Split(strings.TrimSpace(s), ".")
	return parts[0] + "." + encodeObj(np) + "." + sig
}

// Corrupted flips the signature so it is definitely invalid. It is the negative
// control: a server that rejects this but accepts AlgNone is selectively
// trusting unsigned tokens.
func Corrupted(s string) string {
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) != 3 {
		return ""
	}
	sig := parts[2]
	if sig == "" {
		sig = "AAAA"
	}
	b := []byte(sig)
	b[len(b)-1] ^= 0x01
	if b[len(b)-1] == '.' || b[len(b)-1] == '/' {
		b[len(b)-1] = 'A'
	}
	return parts[0] + "." + parts[1] + "." + string(b)
}

// PrivilegeClaims lists claim names that commonly carry authority, used to build
// a tampered token when one is present.
var PrivilegeClaims = []string{"role", "roles", "is_admin", "isAdmin", "admin", "is_staff", "scope", "scopes", "permissions", "typ_user"}

// HasPrivilegeClaim returns the first privilege claim present in the payload.
func HasPrivilegeClaim(payload map[string]any) (string, bool) {
	for _, c := range PrivilegeClaims {
		if _, ok := payload[c]; ok {
			return c, true
		}
	}
	return "", false
}
