package web

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonny939/trustproof/internal/engine"
	"github.com/bonny939/trustproof/internal/policy"
	"github.com/bonny939/trustproof/internal/report"
)

type Server struct {
	store    *Store
	pay      *Paystack
	mux      *http.ServeMux
	secure   bool   // set Secure on cookies (true behind HTTPS)
	baseURL  string // public base URL, for payment callbacks
	throttle *throttler
	signups  *throttler
}

func NewServer(store *Store, baseURL string, secure bool) *Server {
	s := &Server{store: store, pay: NewPaystack(), mux: http.NewServeMux(), secure: secure,
		baseURL: strings.TrimRight(baseURL, "/"), throttle: newThrottler(), signups: &throttler{hits: map[string][]time.Time{}, maxFails: 10, window: time.Hour}}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler { return s.guard(s.mux) }

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	s.mux.HandleFunc("GET /", s.home)
	s.mux.HandleFunc("GET /signup", s.page(signupPage, nil))
	s.mux.HandleFunc("POST /signup", s.signup)
	s.mux.HandleFunc("GET /login", s.page(loginPage, nil))
	s.mux.HandleFunc("POST /login", s.login)
	s.mux.HandleFunc("POST /logout", s.need(s.logout))
	s.mux.HandleFunc("GET /targets/new", s.need(s.newTarget))
	s.mux.HandleFunc("POST /targets", s.need(s.createTarget))
	s.mux.HandleFunc("GET /targets/{id}", s.need(s.targetDetail))
	s.mux.HandleFunc("POST /targets/{id}/verify", s.need(s.verifyTarget))
	s.mux.HandleFunc("POST /targets/{id}/scan", s.need(s.scanTarget))
	s.mux.HandleFunc("POST /targets/{id}/upload", s.need(s.uploadEvidence))
	s.mux.HandleFunc("GET /reports/{id}", s.need(s.viewReport))
	s.mux.HandleFunc("GET /billing", s.need(s.billing))
	s.mux.HandleFunc("GET /billing/checkout", s.need(s.checkout))
	s.mux.HandleFunc("GET /billing/callback", s.need(s.billingCallback))
	s.mux.HandleFunc("GET /billing/manage", s.need(s.manageBilling))
	s.mux.HandleFunc("POST /billing/webhook", s.webhook)
}

// maxRequest covers the largest upload, an evidence bundle.
const maxRequest = 40 << 20

// guard sets the headers every page needs and limits the size of a request.
func (s *Server) guard(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d := w.Header()
		d.Set("X-Content-Type-Options", "nosniff")
		d.Set("X-Frame-Options", "DENY")
		d.Set("Referrer-Policy", "same-origin")
		d.Set("Cache-Control", "no-store")
		d.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		if s.secure {
			d.Set("Strict-Transport-Security", "max-age=31536000")
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxRequest)
		h.ServeHTTP(w, r)
	})
}

// --- auth plumbing ---

const cookieName = "trustproof_session"

func (s *Server) currentSession(r *http.Request) *Session {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil
	}
	return s.store.Session(c.Value)
}

func (s *Server) current(r *http.Request) *User {
	sess := s.currentSession(r)
	if sess == nil {
		return nil
	}
	return s.store.UserByID(sess.UserID)
}

func (s *Server) setSession(w http.ResponseWriter, uid string) error {
	sess, err := s.store.NewSession(uid)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: sess.ID, Path: "/",
		HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteLaxMode, Expires: sess.Expires})
	return nil
}

type ctxKey int

const csrfKey ctxKey = 0

func (s *Server) need(h func(http.ResponseWriter, *http.Request, *User)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := s.currentSession(r)
		if sess == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		u := s.store.UserByID(sess.UserID)
		if u == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		// Every state-changing action behind need requires a matching CSRF token,
		// so a cross-site form post with the user's cookie cannot act for them.
		if r.Method == http.MethodPost {
			if tok := r.FormValue("csrf"); tok == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(sess.CSRF)) != 1 {
				http.Error(w, "invalid or missing CSRF token; reload the page and try again", http.StatusForbidden)
				return
			}
		}
		r = r.WithContext(context.WithValue(r.Context(), csrfKey, sess.CSRF))
		h(w, r, u)
	}
}

func csrfToken(r *http.Request) string {
	t, _ := r.Context().Value(csrfKey).(string)
	return t
}

// --- handlers ---

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	sess := s.currentSession(r)
	if sess == nil {
		s.render(w, r, landingPage, map[string]any{})
		return
	}
	u := s.store.UserByID(sess.UserID)
	if u == nil {
		s.render(w, r, landingPage, map[string]any{})
		return
	}
	s.render(w, r, dashboardPage, map[string]any{"User": u, "Targets": s.store.TargetsOf(u.ID), "CSRF": sess.CSRF})
}

func (s *Server) page(tmpl string, _ any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { s.render(w, r, tmpl, map[string]any{}) }
}

func (s *Server) signup(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	pass := r.FormValue("password")
	if ip := clientIP(r); s.signups.blocked(ip) {
		w.WriteHeader(http.StatusTooManyRequests)
		s.render(w, r, signupPage, map[string]any{"Error": "Too many new accounts from your network. Try again in an hour."})
		return
	}
	if !strings.Contains(email, "@") {
		s.render(w, r, signupPage, map[string]any{"Error": "Enter a valid email."})
		return
	}
	if err := ValidPassword(pass); err != nil {
		s.render(w, r, signupPage, map[string]any{"Error": err.Error()})
		return
	}
	u, err := s.store.CreateUser(email, HashPassword(pass))
	if err != nil {
		s.render(w, r, signupPage, map[string]any{"Error": err.Error()})
		return
	}
	s.signups.fail(clientIP(r))
	s.store.Audit("signup", u.ID, email+" from "+clientIP(r))
	s.setSession(w, u.ID)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	key := clientIP(r) + "|" + email
	if s.throttle.blocked(key) {
		w.WriteHeader(http.StatusTooManyRequests)
		s.render(w, r, loginPage, map[string]any{"Error": "Too many attempts. Wait a minute and try again."})
		return
	}
	u := s.store.UserByEmail(email)
	if u == nil || !CheckPassword(r.FormValue("password"), u.PassHash) {
		s.throttle.fail(key)
		s.store.Audit("login.fail", "", email+" from "+clientIP(r))
		s.render(w, r, loginPage, map[string]any{"Error": "Email or password is wrong."})
		return
	}
	s.throttle.reset(key)
	s.store.Audit("login", u.ID, "from "+clientIP(r))
	s.setSession(w, u.ID)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// clientIP is the source address used for throttling. X-Forwarded-For is
// believed only when the connection comes from a proxy on this machine, and only
// its last entry, which that proxy added. Anything earlier is the client's word.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			return strings.TrimSpace(xff[strings.LastIndexByte(xff, ',')+1:])
		}
	}
	return host
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, _ *User) {
	if c, err := r.Cookie(cookieName); err == nil {
		s.store.DeleteSession(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) newTarget(w http.ResponseWriter, r *http.Request, u *User) {
	s.render(w, r, newTargetPage, map[string]any{"User": u})
}

func (s *Server) createTarget(w http.ResponseWriter, r *http.Request, u *User) {
	name := strings.TrimSpace(r.FormValue("name"))
	base := strings.TrimSpace(r.FormValue("base_url"))
	host, err := hostOf(base, os.Getenv("TRUSTPROOF_ALLOW_PRIVATE") == "1")
	if err != nil {
		s.render(w, r, newTargetPage, map[string]any{"User": u, "Error": err.Error()})
		return
	}
	if name == "" {
		name = host
	}
	t, err := s.store.CreateTarget(u.ID, name, base, host)
	if err != nil {
		s.render(w, r, newTargetPage, map[string]any{"User": u, "Error": err.Error()})
		return
	}
	s.store.Audit("target.create", u.ID, host)
	http.Redirect(w, r, "/targets/"+t.ID, http.StatusSeeOther)
}

func (s *Server) owned(r *http.Request, u *User) *Target {
	t := s.store.Target(r.PathValue("id"))
	if t == nil || t.UserID != u.ID {
		return nil
	}
	return t
}

func (s *Server) targetDetail(w http.ResponseWriter, r *http.Request, u *User) {
	t := s.owned(r, u)
	if t == nil {
		http.NotFound(w, r)
		return
	}
	s.render(w, r, targetPage, map[string]any{"User": u, "T": t, "Reports": s.store.ReportsOf(u.ID, t.ID),
		"WellKnown": WellKnownPath, "Paystack": s.pay.Configured()})
}

func (s *Server) verifyTarget(w http.ResponseWriter, r *http.Request, u *User) {
	t := s.owned(r, u)
	if t == nil {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	ok, err := VerifyOwnership(ctx, t)
	if ok {
		s.store.MarkVerified(t.ID)
		s.store.Audit("target.verify", u.ID, t.Host)
		http.Redirect(w, r, "/targets/"+t.ID, http.StatusSeeOther)
		return
	}
	msg := "Token not found yet."
	if err != nil {
		msg = err.Error()
	}
	s.render(w, r, targetPage, map[string]any{"User": u, "T": t, "Reports": s.store.ReportsOf(u.ID, t.ID),
		"WellKnown": WellKnownPath, "Paystack": s.pay.Configured(), "VerifyError": msg})
}

// scanTarget runs a server-side scan (model 2) against a verified target.
func (s *Server) scanTarget(w http.ResponseWriter, r *http.Request, u *User) {
	t := s.owned(r, u)
	if t == nil {
		http.NotFound(w, r)
		return
	}
	fail := func(msg string) {
		s.render(w, r, targetPage, map[string]any{"User": u, "T": t, "Reports": s.store.ReportsOf(u.ID, t.ID),
			"WellKnown": WellKnownPath, "Paystack": s.pay.Configured(), "ScanError": msg})
	}
	if !t.Verified {
		fail("Verify ownership of this target before scanning it.")
		return
	}
	p, err := policy.Parse([]byte(r.FormValue("policy")))
	if err != nil {
		fail("Policy problem: " + err.Error())
		return
	}
	if err := lockDown(p, t.Host); err != nil {
		fail("Policy problem: " + err.Error() + ".")
		return
	}
	if err := s.store.BumpScan(u.ID); err != nil {
		fail(err.Error())
		return
	}
	// The hosted service runs read-only, never write tests, and never production
	// writes. Writes stay on the self-hosted runner the customer controls.
	run, err := engine.Execute(r.Context(), p, engine.Options{Posture: true, Recon: true})
	if err != nil {
		fail("Scan could not run: " + err.Error())
		return
	}
	doc := report.Build(p, run, nil)
	dir := filepath.Join(s.store.ReportsDir(), id())
	if err := report.Write(dir, doc, p, run, nil, nil); err != nil {
		fail("Could not write the report: " + err.Error())
		return
	}
	s.store.AddReport(&Report{UserID: u.ID, TargetID: t.ID, Source: "server-run", Result: doc.Result,
		Findings: len(doc.Findings), HTMLPath: filepath.Join(dir, report.HTMLFile)})
	s.store.Audit("scan", u.ID, t.Host+" result="+doc.Result)
	http.Redirect(w, r, "/targets/"+t.ID, http.StatusSeeOther)
}

func (s *Server) viewReport(w http.ResponseWriter, r *http.Request, u *User) {
	rep := s.store.Report(r.PathValue("id"))
	if rep == nil || rep.UserID != u.ID {
		http.NotFound(w, r)
		return
	}
	b, err := os.ReadFile(rep.HTMLPath)
	if err != nil {
		http.Error(w, "report file missing", 404)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Uploaded reports are somebody's HTML. The sandbox stops it from acting on
	// this site with the reader's session.
	w.Header().Set("Content-Security-Policy", "sandbox allow-popups; script-src 'none'")
	w.Write(b)
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, name string, data map[string]any) {
	if _, ok := data["CSRF"]; !ok {
		data["CSRF"] = csrfToken(r)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := pages.ExecuteTemplate(w, name, data); err != nil {
		http.Error(w, err.Error(), 500)
	}
}

var _ = fmt.Sprintf
