package report

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonny939/trustproof/internal/browser"
	"github.com/bonny939/trustproof/internal/demo"
	"github.com/bonny939/trustproof/internal/engine"
	"github.com/bonny939/trustproof/internal/policy"
)

// The whole evidence chain: run the demo, drive a real browser to screenshot
// the web leak, render a signed PDF, and confirm the signature covers both.
func TestBrowserEvidenceAndSignedPDF(t *testing.T) {
	path := browser.Find()
	if path == "" {
		t.Skip("no Chrome installed")
	}
	for k, v := range demo.Tokens {
		t.Setenv(k, v)
	}
	srv := httptest.NewServer(demo.New(false).Handler())
	defer srv.Close()
	p, err := policy.Parse(demo.PolicyYAML)
	if err != nil {
		t.Fatal(err)
	}
	p.Target.BaseURL, p.Target.MCPURL, p.Target.RequestsPerSecond = srv.URL, srv.URL+"/mcp", 1e6

	ch, err := browser.Launch(path, 1100, 800, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	capture := func(identity, door, url string, headers map[string]string, marker string) ([]byte, bool, error) {
		s, err := ch.Open()
		if err != nil {
			return nil, false, err
		}
		defer s.Close()
		if err := s.SetHeaders(headers); err != nil {
			return nil, false, err
		}
		if err := s.Navigate(url); err != nil {
			return nil, false, err
		}
		text, _ := s.Text()
		png, err := s.Screenshot()
		return png, marker != "" && strings.Contains(text, marker), err
	}
	run, err := engine.Execute(context.Background(), p, engine.Options{Writes: true, Capture: capture})
	if err != nil {
		t.Fatal(err)
	}
	if len(run.Shots) == 0 {
		t.Fatal("no screenshots were captured for the web finding")
	}
	onScreen := false
	for _, tst := range run.Tests {
		if tst.Evidence != nil && tst.Evidence.OnScreen {
			onScreen = true
		}
	}
	if !onScreen {
		t.Fatal("the leaked marker was never detected on screen")
	}

	dir := t.TempDir()
	pub, err := NewKey(filepath.Join(dir, "k"))
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ReadKey(filepath.Join(dir, "k.key"))
	doc := Build(p, run, nil)
	if err := Write(dir, doc, p, run, key, ch.RenderPDF); err != nil {
		t.Fatal(err)
	}
	pdf, err := os.ReadFile(filepath.Join(dir, PDFFile))
	if err != nil || len(pdf) < 2000 || string(pdf[:5]) != "%PDF-" {
		t.Fatalf("report.pdf missing or not a PDF: %d bytes, err %v", len(pdf), err)
	}
	// A finding must carry its screenshot, and the PDF and PNGs must be signed.
	shot := false
	for _, f := range doc.Findings {
		if f.Screenshot != "" {
			shot = true
		}
	}
	if !shot {
		t.Fatal("no finding references a screenshot")
	}
	sig, _, err := Verify(dir, pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := sig.Files[PDFFile]; !ok {
		t.Fatal("the PDF is not covered by the signature")
	}
	foundPNG := false
	for n := range sig.Files {
		if strings.HasPrefix(n, "evidence/") && strings.HasSuffix(n, ".png") {
			foundPNG = true
		}
	}
	if !foundPNG {
		t.Fatal("no screenshot is covered by the signature")
	}

	// Editing the PDF after signing must be caught.
	os.WriteFile(filepath.Join(dir, PDFFile), append(pdf, '!'), 0o644)
	if _, _, err := Verify(dir, pub); err == nil {
		t.Fatal("a changed PDF passed verification")
	}
}
