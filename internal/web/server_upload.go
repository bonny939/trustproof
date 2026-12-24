package web

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"github.com/bonny939/trustproof/internal/report"
)

// uploadEvidence is model 1: the customer runs the CLI themselves, then uploads
// the signed evidence bundle. The server re-verifies the Ed25519 signature and
// the file hashes before it will store or render anything, so a tampered report
// is rejected. The server trusts the math, not the uploader.
func (s *Server) uploadEvidence(w http.ResponseWriter, r *http.Request, u *User) {
	t := s.owned(r, u)
	if t == nil {
		http.NotFound(w, r)
		return
	}
	fail := func(msg string) {
		s.render(w, r, targetPage, map[string]any{"User": u, "T": t, "Reports": s.store.ReportsOf(u.ID, t.ID),
			"WellKnown": WellKnownPath, "Paystack": s.pay.Configured(), "UploadError": msg})
	}
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		fail("Upload too large or malformed.")
		return
	}
	dir := filepath.Join(s.store.ReportsDir(), id())
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fail(err.Error())
		return
	}
	// Required files, plus the optional ones the CLI also signs. Everything the
	// signature covers must be present, so reproduce.sh is saved when uploaded;
	// report.pdf is accepted too when the bundle was produced with --browser.
	want := map[string]bool{report.EvidenceFile: true, report.HTMLFile: true,
		report.SARIFFile: true, report.SignatureFile: true}
	optional := []string{report.ReproduceFile, report.PDFFile}
	saved := map[string]bool{}
	candidates := append([]string{}, optional...)
	for n := range want {
		candidates = append(candidates, n)
	}
	for _, name := range candidates {
		f, _, err := r.FormFile(name)
		if err != nil {
			continue
		}
		dst, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			f.Close()
			fail(err.Error())
			return
		}
		io.Copy(dst, f)
		dst.Close()
		f.Close()
		saved[name] = true
	}
	for n := range want {
		if !saved[n] {
			os.RemoveAll(dir)
			fail("Missing " + n + ". Upload the whole bundle the CLI produced (evidence.json, report.html, results.sarif, signature.json, reproduce.sh).")
			return
		}
	}
	// The gate: verify the signature and every covered hash.
	sig, pub, err := report.Verify(dir, nil)
	if err != nil {
		os.RemoveAll(dir)
		fail("Signature check failed: " + err.Error() + ". The bundle was changed after signing, or is not a TrustProof bundle.")
		return
	}
	var doc report.Doc
	if b, err := os.ReadFile(filepath.Join(dir, report.EvidenceFile)); err == nil {
		json.Unmarshal(b, &doc)
	}
	s.store.AddReport(&Report{UserID: u.ID, TargetID: t.ID, Source: "uploaded",
		Result: doc.Result, Findings: len(doc.Findings),
		HTMLPath: filepath.Join(dir, report.HTMLFile), Signed: true, Signer: report.Fingerprint(pub)})
	s.store.Audit("evidence.upload", u.ID, t.Host+" signer="+report.Fingerprint(pub))
	_ = sig
	http.Redirect(w, r, "/targets/"+t.ID, http.StatusSeeOther)
}
