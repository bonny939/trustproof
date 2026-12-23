package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Password hashing uses PBKDF2-HMAC-SHA256, implemented on the standard library
// so the project keeps zero third-party dependencies. Stored form:
//
//	pbkdf2$sha256$<iter>$<salt-b64>$<hash-b64>
const pbkdfIter = 210000

func pbkdf2(password, salt []byte, iter, keyLen int) []byte {
	h := sha256.New
	hashLen := sha256.Size
	blocks := (keyLen + hashLen - 1) / hashLen
	var out []byte
	for block := 1; block <= blocks; block++ {
		mac := hmac.New(h, password)
		mac.Write(salt)
		mac.Write([]byte{byte(block >> 24), byte(block >> 16), byte(block >> 8), byte(block)})
		u := mac.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iter; i++ {
			mac = hmac.New(h, password)
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

func HashPassword(password string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	dk := pbkdf2([]byte(password), salt, pbkdfIter, 32)
	return fmt.Sprintf("pbkdf2$sha256$%d$%s$%s", pbkdfIter,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(dk))
}

func CheckPassword(password, stored string) bool {
	p := strings.Split(stored, "$")
	if len(p) != 5 || p[0] != "pbkdf2" || p[1] != "sha256" {
		return false
	}
	iter, err := strconv.Atoi(p[2])
	if err != nil || iter < 1000 || iter > 5000000 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(p[3])
	want, err2 := base64.RawStdEncoding.DecodeString(p[4])
	if err1 != nil || err2 != nil {
		return false
	}
	got := pbkdf2([]byte(password), salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

var ErrWeak = errors.New("password must be at least 10 characters")

func ValidPassword(p string) error {
	if len(p) < 10 {
		return ErrWeak
	}
	return nil
}
