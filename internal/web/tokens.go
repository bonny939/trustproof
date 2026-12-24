package web

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"
)

const (
	purposeVerify = "verify"
	purposeReset  = "reset"
)

// Token is a one-time email link. Only its hash is stored, so a copy of the
// data file cannot be used to take over an account.
type Token struct {
	UserID  string    `json:"user_id"`
	Purpose string    `json:"purpose"`
	Expires time.Time `json:"expires"`
}

func tokenHash(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

// NewToken creates a link secret and cancels earlier ones for the same purpose.
func (s *Store) NewToken(uid, purpose string, expires time.Time) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.d.Users[uid] == nil {
		return "", errors.New("no such user")
	}
	for k, t := range s.d.Tokens {
		if t.UserID == uid && t.Purpose == purpose || time.Now().After(t.Expires) {
			delete(s.d.Tokens, k)
		}
	}
	tok := id() + id()
	s.d.Tokens[tokenHash(tok)] = &Token{UserID: uid, Purpose: purpose, Expires: expires}
	return tok, s.flush()
}

// UseToken spends a link once and applies the change in the same write. It
// returns the user's ID, or "" when the link is unknown, used or expired.
func (s *Store) UseToken(tok, purpose string, now time.Time, change func(*User)) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := tokenHash(tok)
	t := s.d.Tokens[k]
	if t == nil || t.Purpose != purpose || now.After(t.Expires) || s.d.Users[t.UserID] == nil {
		return ""
	}
	delete(s.d.Tokens, k)
	change(s.d.Users[t.UserID])
	if s.flush() != nil {
		return ""
	}
	return t.UserID
}

// dropSessions signs a user out everywhere. The caller holds the lock.
func (s *Store) dropSessions(uid string) {
	for k, x := range s.d.Sessions {
		if x.UserID == uid {
			delete(s.d.Sessions, k)
		}
	}
}
