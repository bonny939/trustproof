package posture

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/bonny939/trustproof/internal/policy"
)

func run(t *testing.T, srv *httptest.Server, recon bool) map[string][]Finding {
	t.Helper()
	insecureTLS = true
	t.Cleanup(func() { insecureTLS = false })
	u, _ := url.Parse(srv.URL)
	p := &policy.Policy{App: "T"}
	p.Target.BaseURL = srv.URL
	p.Target.RequestsPerSecond = 1e6
	p.Target.TimeoutSeconds = 10
	_ = u
	fs, err := Run(context.Background(), p, recon, nil)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string][]Finding{}
	for _, f := range fs {
		by[f.Area] = append(by[f.Area], f)
	}
	return by
}

func has(fs []Finding, sev string) bool {
	for _, f := range fs {
		if f.Severity == sev {
			return true
		}
	}
	return false
}

func TestWeakTargetIsFlagged(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "" {
			w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.Header().Set("Server", "nginx/1.18.0")
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "x"})
		fmt.Fprint(w, "<html>ok</html>")
	})
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "APP_KEY=base64:abcd\nDB_PASSWORD=secret\n")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	by := run(t, srv, true)
	if has(by["transport"], "high") {
		t.Error("plain HTTP on this machine is normal and must not fail a local test")
	}
	if !has(by["headers"], "medium") {
		t.Error("missing security headers not flagged")
	}
	if !has(by["cookies"], "medium") {
		t.Error("cookie without flags not flagged")
	}
	if !has(by["cors"], "high") {
		t.Error("reflected CORS with credentials not flagged")
	}
	if !has(by["disclosure"], "low") {
		t.Error("server banner not flagged")
	}
	if !has(by["exposure"], "critical") {
		t.Error("exposed .env not flagged")
	}
}

// A single-page app that answers 200 for every path must not cause false
// exposure findings.
func TestSpaCatchAllNoFalseExposure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin")
		fmt.Fprint(w, "<!DOCTYPE html><html><body>app shell</body></html>")
	}))
	defer srv.Close()
	by := run(t, srv, true)
	for _, f := range by["exposure"] {
		if f.Severity == "critical" || f.Severity == "high" {
			t.Errorf("false exposure on a catch-all app: %s", f.Title)
		}
	}
}

// A well-configured HTTPS target yields no critical or high posture findings.
func TestCleanHttpsTarget(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "strict-origin")
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "x", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		fmt.Fprint(w, "<html>ok</html>")
	})
	mux.HandleFunc("/.well-known/security.txt", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "Contact: mailto:security@example.com\n")
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	fs := flat(run(t, srv, true))
	for _, f := range fs {
		if f.Severity == "critical" || f.Severity == "high" {
			t.Errorf("clean target produced %s: %s (%s)", f.Severity, f.Title, f.Evidence)
		}
	}
	if !strings.Contains(srv.URL, "https") {
		t.Fatal("expected https test server")
	}
}

func flat(by map[string][]Finding) []Finding {
	var out []Finding
	for _, v := range by {
		out = append(out, v...)
	}
	return out
}

func TestPlainHTTPIsSeriousOnARealHost(t *testing.T) {
	base, _ := url.Parse("http://shop.example")
	s := &scanner{p: &policy.Policy{Target: policy.Target{BaseURL: base.String()}}, base: base}
	s.transport(context.Background())
	if len(s.out) != 1 || s.out[0].Severity != "high" {
		t.Errorf("got %+v", s.out)
	}
}
