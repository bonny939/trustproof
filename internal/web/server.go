package web

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bonny939/trustproof/internal/policy"
)

type Server struct {
	store    *Store
	pay      *Paystack
	polar    *polarSandbox
	invites  map[string]bool
	mux      *http.ServeMux
	secure   bool   // set Secure on cookies (true behind HTTPS)
	baseURL  string // public base URL, for payment callbacks
	throttle *throttler
	signups  *throttler
	mails    *throttler
	mail     *Mailer // nil when email is not set up
	slots    chan struct{}
	jobs     sync.WaitGroup // background scans and emails
}

func NewServer(store *Store, baseURL string, secure bool) *Server {
	s := &Server{store: store, pay: NewPaystack(), mux: http.NewServeMux(), secure: secure,
		baseURL: strings.TrimRight(baseURL, "/"), throttle: newThrottler(), signups: &throttler{hits: map[string][]time.Time{}, maxFails: 10, window: time.Hour},
		mails: &throttler{hits: map[string][]time.Time{}, maxFails: 5, window: time.Hour}, slots: make(chan struct{}, maxScans)}
	s.invites = pilotInvites()
	s.polar = loadPolarSandbox(s.pay)
	if s.invites != nil && (!s.pay.testMode() || s.pay.currency != "USD") {
		s.pay.secret = ""
	}
	s.routes()
	return s
}

// UseMail turns on email verification and password reset.
func (s *Server) UseMail(m *Mailer) { s.mail = m }

// Drain waits for running scans and emails, up to a limit.
func (s *Server) Drain(limit time.Duration) {
	done := make(chan struct{})
	go func() { s.jobs.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(limit):
	}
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
	s.mux.HandleFunc("GET /confirm", s.confirmPage)
	s.mux.HandleFunc("POST /confirm", s.confirm)
	s.mux.HandleFunc("POST /confirm/resend", s.need(s.resend))
	s.mux.HandleFunc("GET /forgot", s.forgotPage)
	s.mux.HandleFunc("POST /forgot", s.forgot)
	s.mux.HandleFunc("GET /reset", s.resetPage)
	s.mux.HandleFunc("POST /reset", s.reset)
	s.mux.HandleFunc("GET /targets/new", s.need(s.confirmed(s.newTarget)))
	s.mux.HandleFunc("POST /targets", s.need(s.confirmed(s.createTarget)))
	s.mux.HandleFunc("GET /targets/{id}", s.need(s.targetDetail))
	s.mux.HandleFunc("POST /targets/{id}/verify", s.need(s.verifyTarget))
	s.mux.HandleFunc("POST /targets/{id}/scan", s.need(s.confirmed(s.scanTarget)))
	s.mux.HandleFunc("POST /targets/{id}/upload", s.need(s.uploadEvidence))
	s.mux.HandleFunc("GET /reports/{id}", s.need(s.viewReport))
	s.mux.HandleFunc("POST /reports/{id}/delete", s.need(s.deleteReport))
	s.mux.HandleFunc("GET /billing", s.need(s.billing))
	s.mux.HandleFunc("GET /billing/checkout", s.need(s.confirmed(s.checkout)))
	s.mux.HandleFunc("GET /billing/callback", s.need(s.billingCallback))
	s.mux.HandleFunc("GET /billing/manage", s.need(s.manageBilling))
	s.mux.HandleFunc("POST /billing/webhook", s.webhook)
	s.mux.HandleFunc("POST /billing/polar/events", s.polarEvents)
	s.mux.HandleFunc("POST /billing/polar/{action}", s.need(s.confirmed(s.polarRedirect)))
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
	targets := s.store.TargetsOf(u.ID)
	verified := false
	for _, target := range targets {
		if target.Verified {
			verified = true
			break
		}
	}
	s.render(w, r, dashboardPage, map[string]any{"User": u, "Targets": targets, "Verified": verified, "Pilot": s.invites != nil, "CSRF": sess.CSRF, "Unconfirmed": !s.ready(u)})
}

func (s *Server) page(tmpl string, _ any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { s.render(w, r, tmpl, map[string]any{}) }
}

func (s *Server) signup(w http.ResponseWriter, r *http.Request) {
	email := cleanEmail(r.FormValue("email"))
	pass := r.FormValue("password")
	if ip := clientIP(r); s.signups.blocked(ip) {
		w.WriteHeader(http.StatusTooManyRequests)
		s.render(w, r, signupPage, map[string]any{"Error": "Too many new accounts from your network. Try again in an hour."})
		return
	}
	if email == "" {
		s.render(w, r, signupPage, map[string]any{"Error": "Enter a valid email."})
		return
	}
	if s.invites != nil && (s.mail == nil || !s.invites[email]) {
		w.WriteHeader(http.StatusForbidden)
		s.render(w, r, signupPage, map[string]any{"Error": "Pilot registration requires an invitation and email confirmation. Contact your pilot coordinator."})
		return
	}
	if err := ValidPassword(pass); err != nil {
		s.render(w, r, signupPage, map[string]any{"Error": err.Error()})
		return
	}
	u, err := s.store.CreateUser(email, HashPassword(pass))
	if err != nil && err != ErrExists {
		http.Error(w, "Registration is temporarily unavailable. Please try again later.", 503)
		return
	}
	if err != nil {
		s.render(w, r, signupPage, map[string]any{"Error": err.Error()})
		return
	}
	s.signups.fail(clientIP(r))
	s.store.Audit("signup", u.ID, email+" from "+clientIP(r))
	if s.mail != nil {
		s.mails.fail(u.Email)
		if err := s.sendVerification(u); err != nil {
			s.store.Audit("mail.fail", u.ID, err.Error())
		}
	}
	if err := s.setSession(w, u.ID); err != nil {
		http.Error(w, "Your account exists, but we could not start a session. Please sign in again later.", 503)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

var unknownHash = HashPassword(id())

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	email := cleanEmail(r.FormValue("email"))
	key := clientIP(r) + "|" + email
	if s.throttle.blocked(key) {
		w.WriteHeader(http.StatusTooManyRequests)
		s.render(w, r, loginPage, map[string]any{"Error": "Too many attempts. Wait a minute and try again."})
		return
	}
	u := s.store.UserByEmail(email)
	stored := unknownHash // do the same work for an unknown address
	if u != nil {
		stored = u.PassHash
	}
	if ok := CheckPassword(r.FormValue("password"), stored); u == nil || !ok {
		s.throttle.fail(key)
		s.store.Audit("login.fail", "", email+" from "+clientIP(r))
		s.render(w, r, loginPage, map[string]any{"Error": "Email or password is wrong."})
		return
	}
	s.throttle.reset(key)
	s.store.Audit("login", u.ID, "from "+clientIP(r))
	if err := s.setSession(w, u.ID); err != nil {
		http.Error(w, "Your account exists, but we could not start a session. Please sign in again later.", 503)
		return
	}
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
	host, err := hostOf(base, allowPrivate())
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
	s.showTarget(w, r, u, t, nil)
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
	s.showTarget(w, r, u, t, map[string]any{"VerifyError": msg})
}

// showTarget draws a target's page, with anything the caller adds.
func (s *Server) showTarget(w http.ResponseWriter, r *http.Request, u *User, t *Target, more map[string]any) {
	reports := s.store.ReportsOf(u.ID, t.ID)
	running := false
	for _, x := range reports {
		running = running || x.Result == "running"
	}
	data := map[string]any{"User": u, "T": t, "Reports": reports, "Running": running, "WellKnown": WellKnownPath,
		"Paystack": s.pay.Configured(), "Policy": starterPolicy(t)}
	for k, v := range more {
		data[k] = v
	}
	s.render(w, r, targetPage, data)
}

// starterPolicy is a small complete example, so that a new user edits a policy
// that works and does not have to write one from nothing.
func starterPolicy(t *Target) string {
	return `version: 1
app: ` + strconv.Quote(t.Name) + `
environment: staging
authorized_by: ` + strconv.Quote("TODO who gave permission for this test") + `

target:
  base_url: ` + t.BaseURL + `

# Two test users in two different customer accounts, with short-lived tokens.
identities:
  - name: user-a
    tenant: customer-a
    role: member
    headers: { Authorization: "Bearer PASTE-TOKEN-A" }
  - name: user-b
    tenant: customer-b
    role: member
    headers: { Authorization: "Bearer PASTE-TOKEN-B" }

# One record per customer. Save the canary text inside each record first.
records:
  - name: order of customer a
    type: order
    tenant: customer-a
    owner: user-a
    canary: CANARY-ORDER-A-7Q4Z
    fields: { id: TODO }
  - name: order of customer b
    type: order
    tenant: customer-b
    owner: user-b
    canary: CANARY-ORDER-B-7Q4Z
    fields: { id: TODO }

operations:
  - name: view order
    acts_on: order
    kind: read
    http: { method: GET, path: "/api/orders/{id}" }

# Everything not allowed here must be refused.
permissions:
  - allow: [member]
    to: [view order]
    where: same-tenant
`
}

// scanTarget starts a server-side scan (model 2) of a verified target. The
// hosted service runs read-only: write tests stay in the CLI.
func (s *Server) scanTarget(w http.ResponseWriter, r *http.Request, u *User) {
	t := s.owned(r, u)
	if t == nil {
		http.NotFound(w, r)
		return
	}
	text := r.FormValue("policy")
	fail := func(msg string) {
		// Hand the text back, so a typing mistake does not cost the whole policy.
		s.showTarget(w, r, u, t, map[string]any{"ScanError": msg, "Policy": text})
	}
	if !t.Verified {
		fail("Verify ownership of this target before scanning it.")
		return
	}
	p, err := policy.Parse([]byte(text))
	if err != nil {
		fail("Policy problem: " + err.Error())
		return
	}
	if strings.Contains(text, "PASTE-TOKEN-") {
		fail("Replace PASTE-TOKEN-A and PASTE-TOKEN-B with your test users' tokens.")
		return
	}
	if err := lockDown(p, t.Host); err != nil {
		fail("Policy problem: " + err.Error() + ".")
		return
	}
	rid, err := s.store.StartScan(u.ID, t.ID)
	if err != nil {
		fail(upper(err.Error()) + ".")
		return
	}
	s.jobs.Add(1)
	go s.runScan(rid, t, u.ID, p)
	http.Redirect(w, r, "/targets/"+t.ID, http.StatusSeeOther)
}

func upper(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

func (s *Server) viewReport(w http.ResponseWriter, r *http.Request, u *User) {
	rep := s.store.Report(r.PathValue("id"))
	if rep == nil || rep.UserID != u.ID {
		http.NotFound(w, r)
		return
	}
	if rep.HTMLPath == "" {
		http.Error(w, "this scan has no report", http.StatusNotFound)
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
