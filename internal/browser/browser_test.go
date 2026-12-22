package browser

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func chrome(t *testing.T) *Chrome {
	t.Helper()
	path := Find()
	if path == "" {
		t.Skip("no Chrome installed")
	}
	c, err := Launch(path, 1000, 700, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Header injection + navigation + screenshot + reading the page text.
func TestHeaderAuthAndScreenshot(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-xyz" {
			w.WriteHeader(401)
			fmt.Fprint(w, "<h1>Please sign in</h1>")
			return
		}
		fmt.Fprint(w, "<h1>Invoice</h1><p>MARKER-LEAK-55AA</p>")
	}))
	defer srv.Close()
	c := chrome(t)
	defer c.Close()
	s, err := c.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.SetHeaders(map[string]string{"Authorization": "Bearer secret-xyz"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Navigate(srv.URL + "/invoice/1"); err != nil {
		t.Fatal(err)
	}
	text, err := s.Text()
	if err != nil || !strings.Contains(text, "MARKER-LEAK-55AA") {
		t.Fatalf("page text = %q, err %v", text, err)
	}
	png, err := s.Screenshot()
	if err != nil || len(png) < 1000 {
		t.Fatalf("screenshot %d bytes, err %v", len(png), err)
	}
}

// Each tab is an isolated context, so one tab's header does not leak to another.
func TestContextsAreIsolated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<p>auth=%s</p>", r.Header.Get("Authorization"))
	}))
	defer srv.Close()
	c := chrome(t)
	defer c.Close()
	a, _ := c.Open()
	defer a.Close()
	a.SetHeaders(map[string]string{"Authorization": "Bearer AAA"})
	b, _ := c.Open()
	defer b.Close()
	a.Navigate(srv.URL)
	b.Navigate(srv.URL)
	ta, _ := a.Text()
	tb, _ := b.Text()
	if !strings.Contains(ta, "AAA") || strings.Contains(tb, "AAA") {
		t.Fatalf("isolation failed: a=%q b=%q", ta, tb)
	}
}

// A real UI login: type into fields, click submit, then see the private page.
func TestTypedLoginWithMouseClick(t *testing.T) {
	mux := http.NewServeMux()
	html := func(w http.ResponseWriter) { w.Header().Set("Content-Type", "text/html; charset=utf-8") }
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		html(w)
		if r.Method == "POST" {
			r.ParseForm()
			if r.FormValue("user") == "ann" && r.FormValue("pass") == "pw-123456" {
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "ok-ann", Path: "/"})
				http.Redirect(w, r, "/secret", 302)
				return
			}
			fmt.Fprint(w, "<p>bad login</p>")
			return
		}
		fmt.Fprint(w, `<form method="post" action="/login">
			<input id="u" name="user"><input id="p" name="pass" type="password">
			<button id="go" type="submit">Sign in</button></form>`)
	})
	mux.HandleFunc("/secret", func(w http.ResponseWriter, r *http.Request) {
		html(w)
		ck, err := r.Cookie("sid")
		if err != nil || ck.Value != "ok-ann" {
			w.WriteHeader(403)
			fmt.Fprint(w, "<p>no</p>")
			return
		}
		fmt.Fprint(w, "<h1>MARKER-AFTER-LOGIN-77BB</h1>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := chrome(t)
	defer c.Close()
	s, _ := c.Open()
	defer s.Close()
	if err := s.Navigate(srv.URL + "/login"); err != nil {
		t.Fatal(err)
	}
	if err := s.Type("#u", "ann"); err != nil {
		t.Fatal(err)
	}
	if err := s.Type("#p", "pw-123456"); err != nil {
		t.Fatal(err)
	}
	if err := s.Click("#go"); err != nil {
		t.Fatal(err)
	}
	if err := s.waitEvent("Page.loadEventFired", 10*time.Second); err != nil {
		t.Fatal(err)
	}
	s.Navigate(srv.URL + "/secret")
	text, _ := s.Text()
	if !strings.Contains(text, "MARKER-AFTER-LOGIN-77BB") {
		t.Fatalf("after login the private page was not reachable: %q", text)
	}
}
