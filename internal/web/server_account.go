package web

import (
	"net/http"
	"net/url"
	"time"
)

const (
	verifyLife = 48 * time.Hour
	resetLife  = time.Hour
)

// post sends an email in the background, so that the time a page takes does not
// show whether an address has an account.
func (s *Server) post(to, subject, body, uid string) {
	s.jobs.Add(1)
	go func() {
		defer s.jobs.Done()
		if err := s.mail.send(to, subject, body); err != nil {
			s.store.Audit("mail.fail", uid, subject+": "+err.Error())
		}
	}()
}

func (s *Server) sendVerification(u *User) error {
	tok, err := s.store.NewToken(u.ID, purposeVerify, time.Now().Add(verifyLife))
	if err != nil {
		return err
	}
	s.post(u.Email, "Confirm your email for TrustProof", "Confirm your email address to start using TrustProof:\n\n"+
		s.baseURL+"/confirm?token="+url.QueryEscape(tok)+"\n\nThe link works for 48 hours. If you did not create an account, ignore this message.\n", u.ID)
	return nil
}

// ready reports whether the account may use features that cost money or send
// traffic. Without email set up there is nothing to confirm.
func (s *Server) ready(u *User) bool { return (s.mail == nil && s.invites == nil) || u.EmailVerified }

// confirmed wraps a handler that needs a confirmed email address.
func (s *Server) confirmed(h func(http.ResponseWriter, *http.Request, *User)) func(http.ResponseWriter, *http.Request, *User) {
	return func(w http.ResponseWriter, r *http.Request, u *User) {
		if !s.ready(u) {
			w.WriteHeader(http.StatusForbidden)
			s.render(w, r, noticePage, map[string]any{"User": u, "Title": "Confirm your email first",
				"Text": "We sent a link to " + u.Email + ". Open it, then try again.", "Resend": true})
			return
		}
		h(w, r, u)
	}
}

func (s *Server) resend(w http.ResponseWriter, r *http.Request, u *User) {
	if s.mail == nil || u.EmailVerified {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if s.mails.blocked(u.Email) {
		w.WriteHeader(http.StatusTooManyRequests)
		s.render(w, r, noticePage, map[string]any{"User": u, "Title": "Too many emails", "Text": "Wait an hour before asking for another link."})
		return
	}
	s.mails.fail(u.Email)
	if err := s.sendVerification(u); err != nil {
		http.Error(w, "could not save, please try again", 500)
		return
	}
	s.render(w, r, noticePage, map[string]any{"User": u, "Title": "Check your inbox", "Text": "We sent a new link to " + u.Email + "."})
}

// The link opens a page with a button. Mail scanners open links on their own,
// so opening one must not confirm or change anything by itself.
func (s *Server) confirmPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, confirmPageName, map[string]any{"Token": r.URL.Query().Get("token")})
}

func (s *Server) confirm(w http.ResponseWriter, r *http.Request) {
	uid := s.store.UseToken(r.FormValue("token"), purposeVerify, time.Now(), func(u *User) { u.EmailVerified = true })
	if uid == "" {
		s.badLink(w, r)
		return
	}
	s.store.Audit("email.confirmed", uid, "")
	s.render(w, r, noticePage, map[string]any{"Title": "Email confirmed", "Text": "Your account is ready.", "Home": true})
}

func (s *Server) badLink(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusBadRequest)
	s.render(w, r, noticePage, map[string]any{"Title": "This link no longer works", "Text": "It has expired or was already used. Ask for a new one."})
}

func (s *Server) forgotPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, forgotPageName, map[string]any{"Mail": s.mail != nil})
}

func (s *Server) forgot(w http.ResponseWriter, r *http.Request) {
	email, ip := cleanEmail(r.FormValue("email")), clientIP(r)
	if s.mail == nil {
		s.forgotPage(w, r)
		return
	}
	// The answer is the same whether or not the account exists.
	if email != "" && !s.mails.blocked(email) && !s.mails.blocked(ip) {
		s.mails.fail(email)
		s.mails.fail(ip)
		if u := s.store.UserByEmail(email); u != nil {
			tok, err := s.store.NewToken(u.ID, purposeReset, time.Now().Add(resetLife))
			if err == nil {
				s.store.Audit("password.reset.request", u.ID, "from "+ip)
				s.post(u.Email, "Reset your TrustProof password", "Choose a new password:\n\n"+s.baseURL+"/reset?token="+url.QueryEscape(tok)+
					"\n\nThe link works for one hour. If you did not ask for this, ignore this message and your password stays the same.\n", u.ID)
			}
		}
	}
	s.render(w, r, noticePage, map[string]any{"Title": "Check your inbox", "Text": "If that address has an account, a link to choose a new password is on its way."})
}

func (s *Server) resetPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, resetPageName, map[string]any{"Token": r.URL.Query().Get("token")})
}

func (s *Server) reset(w http.ResponseWriter, r *http.Request) {
	tok, pass := r.FormValue("token"), r.FormValue("password")
	if err := ValidPassword(pass); err != nil {
		s.render(w, r, resetPageName, map[string]any{"Token": tok, "Error": err.Error()})
		return
	}
	hash := HashPassword(pass)
	uid := s.store.UseToken(tok, purposeReset, time.Now(), func(u *User) {
		u.PassHash = hash
		u.EmailVerified = true // the link proves they read this mailbox
		s.store.dropSessions(u.ID)
	})
	if uid == "" {
		s.badLink(w, r)
		return
	}
	s.store.Audit("password.reset", uid, "from "+clientIP(r))
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
