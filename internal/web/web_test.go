package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestVerifyOwnership(t *testing.T) {
	tok := "trustproof-verify=abc123"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == WellKnownPath {
			w.Write([]byte(tok + "\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	tgt := &Target{Host: host, VerifyTok: tok}
	ok, err := VerifyOwnership(context.Background(), tgt)
	if !ok || err != nil {
		t.Fatalf("expected verified, got ok=%v err=%v", ok, err)
	}
	tgt2 := &Target{Host: host, VerifyTok: "trustproof-verify=WRONG"}
	if ok, _ := VerifyOwnership(context.Background(), tgt2); ok {
		t.Fatal("wrong token must not verify")
	}
}

func TestWebhookSignature(t *testing.T) {
	os.Setenv("PAYSTACK_SECRET_KEY", "sk_test_secret")
	defer os.Unsetenv("PAYSTACK_SECRET_KEY")
	p := NewPaystack()
	body := []byte(`{"event":"charge.success","data":{"metadata":{"plan":"pro","email":"a@b.c"}}}`)
	mac := hmac.New(sha512.New, []byte("sk_test_secret"))
	mac.Write(body)
	good := hex.EncodeToString(mac.Sum(nil))
	if !p.VerifyWebhook(good, body) {
		t.Fatal("valid signature rejected")
	}
	if p.VerifyWebhook("deadbeef", body) {
		t.Fatal("forged signature accepted")
	}
	ev, evID, email, plan := p.ParseEvent(body)
	if ev != "charge.success" || email != "a@b.c" || plan != PlanPro {
		t.Fatalf("parse: %q %q %q", ev, email, plan)
	}
	_ = evID

	// Idempotency: the first sighting of an event id is new, the second is not.
	dir := t.TempDir()
	st, _ := OpenStore(dir)
	if st.SeenEvent("evt-123") {
		t.Fatal("a fresh event id should not be seen yet")
	}
	if !st.SeenEvent("evt-123") {
		t.Fatal("a repeated event id must be reported as already seen")
	}
}

func TestPlanGating(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := st.CreateUser("x@y.z", HashPassword("longenoughpw"))
	if _, err := st.CreateTarget(u.ID, "a", "https://a.test", "a.test"); err != nil {
		t.Fatalf("first target should be allowed: %v", err)
	}
	// Free plan allows 1 target; the second must be refused.
	if _, err := st.CreateTarget(u.ID, "b", "https://b.test", "b.test"); err == nil {
		t.Fatal("second target on free plan should be refused")
	}
	st.SetPlan(u.ID, PlanPro)
	if _, err := st.CreateTarget(u.ID, "b", "https://b.test", "b.test"); err != nil {
		t.Fatalf("pro plan should allow a second target: %v", err)
	}
}

func TestHostOfRejectsPrivate(t *testing.T) {
	for _, bad := range []string{"http://localhost:9000", "https://127.0.0.1", "https://192.168.1.10", "notaurl"} {
		if _, err := hostOf(bad, false); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
	if h, err := hostOf("https://staging.example.com/app", false); err != nil || h != "staging.example.com" {
		t.Fatalf("good host: %q %v", h, err)
	}
}

func TestSignupLoginFlow(t *testing.T) {
	dir := t.TempDir()
	st, _ := OpenStore(dir)
	srv := NewServer(st, "http://localhost:8080", false)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	jar := &cookieJar{}
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// signup
	resp, err := client.PostForm(ts.URL+"/signup", map[string][]string{"email": {"a@b.c"}, "password": {"longenoughpw"}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("signup status %d", resp.StatusCode)
	}
	// dashboard should now load authenticated
	req, _ := http.NewRequest("GET", ts.URL+"/", nil)
	resp2, _ := client.Do(req)
	b := make([]byte, 4096)
	n, _ := resp2.Body.Read(b)
	if !strings.Contains(string(b[:n]), "Your targets") {
		t.Fatal("expected authenticated dashboard after signup")
	}
}

// minimal cookie jar for the test
type cookieJar struct{ c []*http.Cookie }

func (j *cookieJar) SetCookies(_ *url.URL, cookies []*http.Cookie) { j.c = append(j.c, cookies...) }
func (j *cookieJar) Cookies(_ *url.URL) []*http.Cookie             { return j.c }

func TestCSRFProtection(t *testing.T) {
	dir := t.TempDir()
	st, _ := OpenStore(dir)
	srv := NewServer(st, "http://localhost", false)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	jar := &cookieJar{}
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	client.PostForm(ts.URL+"/signup", map[string][]string{"email": {"c@d.e"}, "password": {"longenoughpw"}})
	// A state-changing POST without a CSRF token must be refused.
	resp, _ := client.PostForm(ts.URL+"/targets", map[string][]string{"name": {"x"}, "base_url": {"https://a.test"}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST without CSRF should be 403, got %d", resp.StatusCode)
	}
	// With the session's token it succeeds.
	var tok string
	for _, s := range st.d.Sessions {
		tok = s.CSRF
	}
	resp2, _ := client.PostForm(ts.URL+"/targets", map[string][]string{"csrf": {tok}, "name": {"x"}, "base_url": {"https://a.test"}})
	if resp2.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST with CSRF should redirect (303), got %d", resp2.StatusCode)
	}
}

func TestLoginThrottle(t *testing.T) {
	dir := t.TempDir()
	st, _ := OpenStore(dir)
	st.CreateUser("t@h.r", HashPassword("longenoughpw"))
	srv := NewServer(st, "http://localhost", false)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var lastBlocked bool
	for i := 0; i < 12; i++ {
		resp, _ := client.PostForm(ts.URL+"/login", map[string][]string{"email": {"t@h.r"}, "password": {"wrongpass00"}})
		if resp.StatusCode == http.StatusTooManyRequests {
			lastBlocked = true
		}
	}
	if !lastBlocked {
		t.Fatal("repeated failed logins should eventually be throttled (429)")
	}
}
