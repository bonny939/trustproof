package web

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

type outbox struct {
	sync.Mutex
	to, body []string
}

func (o *outbox) link(t *testing.T, s *Server, path string) string {
	t.Helper()
	s.jobs.Wait()
	o.Lock()
	defer o.Unlock()
	for i := len(o.body) - 1; i >= 0; i-- {
		if m := regexp.MustCompile(path + `\?token=(\w+)`).FindStringSubmatch(o.body[i]); m != nil {
			return m[1]
		}
	}
	t.Fatalf("no %s link was sent", path)
	return ""
}

func mailServer(t *testing.T) (*Server, *outbox) {
	t.Helper()
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s, box := NewServer(st, "https://app.example.com", false), &outbox{}
	s.UseMail(&Mailer{from: &mail.Address{Address: "x@y.z"}, send: func(to, _, body string) error {
		box.Lock()
		defer box.Unlock()
		box.to, box.body = append(box.to, to), append(box.body, body)
		return nil
	}})
	return s, box
}

type visitor struct {
	s  *Server
	ck *http.Cookie
}

func (v *visitor) do(method, path string, f url.Values) *httptest.ResponseRecorder {
	if v.ck != nil && f != nil {
		if x := v.s.store.Session(v.ck.Value); x != nil {
			f.Set("csrf", x.CSRF)
		}
	}
	r := httptest.NewRequest(method, path, strings.NewReader(f.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if v.ck != nil {
		r.AddCookie(v.ck)
	}
	w := httptest.NewRecorder()
	v.s.Handler().ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if c.Name == cookieName {
			v.ck = c
		}
	}
	return w
}

func TestEmailMustBeConfirmed(t *testing.T) {
	s, box := mailServer(t)
	v := &visitor{s: s}
	v.do("POST", "/signup", url.Values{"email": {"New@Shop.test"}, "password": {"longenoughpw"}})
	target := url.Values{"name": {"x"}, "base_url": {"https://a.test"}}
	if c := v.do("POST", "/targets", target).Code; c != http.StatusForbidden {
		t.Errorf("an unconfirmed account added a target: %d", c)
	}
	if b := v.do("GET", "/", nil).Body.String(); !strings.Contains(b, "new@shop.test") || !strings.Contains(b, "Confirm your email") {
		t.Error("the dashboard does not say what to do")
	}
	tok := box.link(t, s, "/confirm")
	v.do("GET", "/confirm?token="+tok, nil) // a mail scanner opening the link
	if s.store.UserByEmail("new@shop.test").EmailVerified {
		t.Error("only opening the link confirmed the address")
	}
	if c := v.do("POST", "/confirm", url.Values{"token": {tok}}).Code; c != 200 {
		t.Errorf("confirming failed: %d", c)
	}
	if c := v.do("POST", "/confirm", url.Values{"token": {tok}}).Code; c != 400 {
		t.Errorf("the link worked twice: %d", c)
	}
	if c := v.do("POST", "/targets", target).Code; c != http.StatusSeeOther {
		t.Errorf("a confirmed account could not add a target: %d", c)
	}
}

func TestPasswordReset(t *testing.T) {
	s, box := mailServer(t)
	u, _ := s.store.CreateUser("a@b.test", HashPassword("the-old-password"))
	thief := &visitor{s: s}
	thief.do("POST", "/login", url.Values{"email": {"a@b.test"}, "password": {"the-old-password"}})
	if s.store.Session(thief.ck.Value) == nil {
		t.Fatal("could not sign in")
	}

	v := &visitor{s: s}
	known := v.do("POST", "/forgot", url.Values{"email": {"a@b.test"}})
	unknown := v.do("POST", "/forgot", url.Values{"email": {"nobody@b.test"}})
	if known.Body.String() != unknown.Body.String() || known.Code != unknown.Code {
		t.Error("the page shows whether an address has an account")
	}
	tok := box.link(t, s, "/reset")
	if len(box.to) != 1 {
		t.Errorf("sent to %v", box.to)
	}
	b, _ := os.ReadFile(s.store.path)
	if strings.Contains(string(b), tok) {
		t.Error("the link itself is stored")
	}
	if c := v.do("POST", "/confirm", url.Values{"token": {tok}}).Code; c != 400 {
		t.Error("a reset link worked for another purpose")
	}
	if b := v.do("POST", "/reset", url.Values{"token": {tok}, "password": {"short"}}).Body.String(); !strings.Contains(b, "at least 10") || !strings.Contains(b, tok) {
		t.Error("a weak password must be explained without losing the link")
	}
	if c := v.do("POST", "/reset", url.Values{"token": {tok}, "password": {"a-brand-new-one"}}).Code; c != http.StatusSeeOther {
		t.Fatalf("reset failed: %d", c)
	}
	if s.store.Session(thief.ck.Value) != nil {
		t.Error("old sessions survived the reset")
	}
	if c := v.do("POST", "/reset", url.Values{"token": {tok}, "password": {"another-new-one"}}).Code; c != 400 {
		t.Error("the link worked twice")
	}
	now := s.store.UserByID(u.ID)
	if CheckPassword("the-old-password", now.PassHash) || !CheckPassword("a-brand-new-one", now.PassHash) {
		t.Error("the password did not change")
	}

	old, _ := s.store.NewToken(u.ID, purposeReset, time.Now().Add(-time.Minute))
	if s.store.UseToken(old, purposeReset, time.Now(), func(*User) {}) != "" {
		t.Error("an expired link worked")
	}
	for i := 0; i < 20; i++ {
		v.do("POST", "/forgot", url.Values{"email": {"a@b.test"}})
	}
	s.jobs.Wait()
	if len(box.to) > 6 {
		t.Errorf("%d emails were sent to one person", len(box.to))
	}
}

func TestCleanEmail(t *testing.T) {
	for in, want := range map[string]string{" A@B.test ": "a@b.test", "a@b.test\r\nBcc: x@y.z": "", "Bob <a@b.test>": "", "nope": "", "": ""} {
		if got := cleanEmail(in); got != want {
			t.Errorf("%q: got %q", in, got)
		}
	}
}

func TestSMTPDelivery(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"}, NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	for _, encrypted := range []bool{true, false} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		got := make(chan string, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			var log strings.Builder
			defer func() { got <- log.String() }()
			say := func(s string) { conn.Write([]byte(s + "\r\n")) }
			rd := bufio.NewReader(conn)
			say("220 hi")
			for {
				l, err := rd.ReadString('\n')
				if err != nil {
					return
				}
				log.WriteString(l)
				switch cmd := strings.ToUpper(strings.Fields(l + " x")[0]); cmd {
				case "EHLO":
					if encrypted {
						say("250-localhost\r\n250-STARTTLS\r\n250 AUTH PLAIN")
					} else {
						say("250 localhost")
					}
				case "STARTTLS":
					say("220 go")
					conn = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
					rd = bufio.NewReader(conn)
				case "AUTH":
					say("235 ok")
				case "DATA":
					say("354 go")
					for {
						l, _ := rd.ReadString('\n')
						if l == ".\r\n" || l == "" {
							break
						}
						log.WriteString(l)
					}
					say("250 ok")
				case "QUIT":
					say("221 bye")
					return
				default:
					say("250 ok")
				}
			}
		}()
		_, port, _ := net.SplitHostPort(ln.Addr().String())
		t.Setenv("SMTP_HOST", "localhost")
		t.Setenv("SMTP_PORT", port)
		t.Setenv("SMTP_USER", "me")
		t.Setenv("SMTP_PASS", "pw")
		t.Setenv("MAIL_FROM", "TrustProof <no-reply@app.test>")
		m, err := NewMailer()
		if err != nil {
			t.Fatal(err)
		}
		m.tls.RootCAs = pool
		err = m.send("a@b.test", "Héllo", "line one\nline two\n")
		log := <-got
		ln.Close()
		if !encrypted {
			if err == nil || strings.Contains(log, "line one") {
				t.Error("a message went out without encryption")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"RCPT TO:<a@b.test>", "From: \"TrustProof\" <no-reply@app.test>", "line one\r\nline two", "AUTH PLAIN"} {
			if !strings.Contains(log, want) {
				t.Errorf("missing %q in\n%s", want, log)
			}
		}
	}
}
